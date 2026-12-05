from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from sqlcipher3 import dbapi2 as sqlcipher

from wechat_archive.capture.manifest import (
    CaptureError,
    build_manifest,
    hash_stable_file,
    is_reparse_point,
)
from wechat_archive.capture.publish import publish_staging
from wechat_archive.experiments.pc_local_key import (
    CLIENT_VERSION,
    EXPECTED_DLL_SHA256,
    EXPECTED_EXE_SHA256,
    PAGE_SIZE,
    A5Error,
    MutableSecret,
    ScanCounters,
    derive_v4_page_keys,
    discover_db_storage_directories,
    enumerate_process_targets,
    extract_dll_key_candidates,
    scan_processes,
    select_probe_pages,
    sha256_file,
    validate_v4_page1_hmac,
    _read_stable_page,
    _scan_report,
)


MAX_POC_DATABASE_BYTES = 64 * 1024 * 1024
MAX_POC_DATABASE_PROBES = 8
SQLITE_HEADER = b"SQLite format 3\x00"
_HMAC_PAGE_FAILURE = re.compile(r"^HMAC verification failed for page ([0-9]+)$")
SOURCE_VIEW_ISOLATED_FULL_COPY = "isolated_full_copy"
SOURCE_VIEW_ISOLATED_TRIMMED_ZERO_TAIL = (
    "isolated_trimmed_preallocated_zero_tail"
)


class A6Error(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


@dataclass(frozen=True)
class DatabaseSelection:
    path: Path
    locator_digest: str
    size: int
    wal_present: bool
    shm_present: bool


@dataclass(frozen=True)
class ExportEvidence:
    source_schema_objects: int
    source_physical_page_count: int
    source_verified_main_page_count: int
    source_logical_page_count: int
    source_preallocated_zero_tail_pages: int
    source_view_strategy: str
    output_schema_objects: int
    output_page_count: int
    output_size: int
    output_sha256: str
    cipher_integrity_ok: bool
    quick_check_ok: bool
    integrity_check_ok: bool


def _latest_account_root() -> Path:
    accounts = discover_db_storage_directories()

    def latest_mtime(root: Path) -> int:
        return max(
            (
                path.stat().st_mtime_ns
                for path in root.rglob("*.db")
                if path.is_file() and path.stat().st_size >= PAGE_SIZE
            ),
            default=0,
        )

    return max(accounts, key=latest_mtime)


def _path_chain_is_regular(root: Path, path: Path) -> bool:
    current = path
    while True:
        if is_reparse_point(current):
            return False
        if current == root:
            return True
        if root not in current.parents:
            return False
        current = current.parent


def select_poc_databases(
    key: bytes | bytearray,
) -> tuple[DatabaseSelection, ...]:
    root = _latest_account_root().resolve(strict=True)
    if is_reparse_point(root):
        raise A6Error("source_reparse_point", "PC 本地数据库根目录是 reparse point")

    candidates: list[Path] = []
    for path in root.rglob("*.db"):
        try:
            metadata = path.stat()
        except OSError:
            continue
        if (
            path.is_file()
            and PAGE_SIZE <= metadata.st_size <= MAX_POC_DATABASE_BYTES
            and metadata.st_size % PAGE_SIZE == 0
        ):
            candidates.append(path)
    candidates.sort(
        key=lambda item: (
            item.stat().st_size,
            item.relative_to(root).as_posix().casefold(),
        )
    )

    selected: list[DatabaseSelection] = []
    for path in candidates:
        if not _path_chain_is_regular(root, path):
            raise A6Error("source_reparse_point", "候选数据库路径包含 reparse point")
        page = _read_stable_page(path)
        try:
            if not validate_v4_page1_hmac(page.value, key):
                continue
        finally:
            page.clear()
        relative = path.relative_to(root).as_posix()
        selected.append(
            DatabaseSelection(
                path=path.resolve(strict=True),
                locator_digest=hashlib.sha256(relative.encode("utf-8")).hexdigest(),
                size=path.stat().st_size,
                wal_present=Path(f"{path}-wal").is_file(),
                shm_present=Path(f"{path}-shm").is_file(),
            )
        )
        if len(selected) == MAX_POC_DATABASE_PROBES:
            break
    if selected:
        return tuple(selected)
    raise A6Error(
        "no_bounded_database_match",
        "没有不超过 64 MiB 且通过第一页 HMAC 的数据库",
    )


def _all_checks_ok(connection: sqlite3.Connection, pragma: str) -> bool:
    rows = connection.execute(f"PRAGMA {pragma}").fetchall()
    return rows == [("ok",)]


def _open_cipher_connection(
    source_path: Path,
    raw_hex: str,
) -> sqlcipher.Connection:
    connection = sqlcipher.connect(
        source_path.resolve(strict=True).as_uri() + "?mode=ro",
        uri=True,
        timeout=5.0,
    )
    try:
        connection.execute(f"""PRAGMA key = "x'{raw_hex}'" """)
        connection.execute("PRAGMA busy_timeout = 5000")
        return connection
    except Exception:
        connection.close()
        raise


def _physical_page_count(source_path: Path) -> int:
    size = source_path.stat().st_size
    if size < PAGE_SIZE or size % PAGE_SIZE != 0:
        raise A6Error(
            "source_cipher_integrity_failed",
            "SQLCipher 源库完整性检查未通过",
        )
    return size // PAGE_SIZE


def _validated_main_prefix(
    source_path: Path,
    cipher_integrity_rows: Sequence[tuple[object, ...]],
) -> tuple[int, int]:
    physical_pages = _physical_page_count(source_path)
    failed_pages: list[int] = []
    for row in cipher_integrity_rows:
        if len(row) != 1 or not isinstance(row[0], str):
            raise A6Error(
                "source_cipher_integrity_failed",
                "SQLCipher 源库完整性检查未通过",
            )
        match = _HMAC_PAGE_FAILURE.fullmatch(row[0])
        if match is None:
            raise A6Error(
                "source_cipher_integrity_failed",
                "SQLCipher 源库完整性检查未通过",
            )
        page_number = int(match.group(1))
        if page_number < 1 or page_number > physical_pages:
            raise A6Error(
                "source_cipher_integrity_failed",
                "SQLCipher 源库完整性检查未通过",
            )
        failed_pages.append(page_number)
    if not failed_pages or len(failed_pages) != len(set(failed_pages)):
        raise A6Error(
            "source_cipher_integrity_failed",
            "SQLCipher 源库完整性检查未通过",
        )
    failed_pages.sort()
    verified_pages = failed_pages[0] - 1
    if verified_pages < 1 or failed_pages != list(
        range(verified_pages + 1, physical_pages + 1)
    ):
        raise A6Error(
            "source_cipher_integrity_failed",
            "SQLCipher 源库完整性检查未通过",
        )

    zero_tail_bytes = (physical_pages - verified_pages) * PAGE_SIZE
    try:
        with source_path.open("rb", buffering=0) as source:
            source.seek(verified_pages * PAGE_SIZE)
            remaining = zero_tail_bytes
            while remaining:
                chunk = source.read(min(4 * 1024 * 1024, remaining))
                if not chunk or any(chunk):
                    raise A6Error(
                        "source_cipher_integrity_failed",
                        "SQLCipher 源库完整性检查未通过",
                    )
                remaining -= len(chunk)
    except OSError as exc:
        raise A6Error(
            "source_view_prepare_failed",
            "SQLCipher 临时只读视图准备失败",
        ) from exc
    return verified_pages, physical_pages


def _copy_prefix(source_path: Path, output_path: Path, size: int) -> None:
    try:
        with source_path.open("rb", buffering=0) as source, output_path.open(
            "xb",
            buffering=0,
        ) as output:
            remaining = size
            while remaining:
                chunk = source.read(min(4 * 1024 * 1024, remaining))
                if not chunk:
                    raise A6Error(
                        "source_view_prepare_failed",
                        "SQLCipher 临时只读视图准备失败",
                    )
                output.write(chunk)
                remaining -= len(chunk)
            output.flush()
            os.fsync(output.fileno())
    except OSError as exc:
        raise A6Error(
            "source_view_prepare_failed",
            "SQLCipher 临时只读视图准备失败",
        ) from exc


def _copy_sidecar(source_path: Path, output_path: Path) -> None:
    if is_reparse_point(source_path) or not source_path.is_file():
        raise A6Error(
            "source_view_prepare_failed",
            "SQLCipher 临时只读视图准备失败",
        )
    try:
        shutil.copyfile(source_path, output_path)
        with output_path.open("r+b") as copied:
            os.fsync(copied.fileno())
    except OSError as exc:
        raise A6Error(
            "source_view_prepare_failed",
            "SQLCipher 临时只读视图准备失败",
        ) from exc


def _prepare_isolated_source_view(
    source_path: Path,
    output_parent: Path,
) -> tuple[Path, tempfile.TemporaryDirectory[str]]:
    output_parent.mkdir(parents=True, exist_ok=True)
    temporary = tempfile.TemporaryDirectory(
        prefix=".a7b-source-view-",
        dir=output_parent,
    )
    try:
        view = Path(temporary.name) / "database.db"
        _copy_prefix(source_path, view, source_path.stat().st_size)
        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{source_path}{suffix}")
            if sidecar.exists():
                _copy_sidecar(sidecar, Path(f"{view}{suffix}"))
        return view, temporary
    except Exception:
        temporary.cleanup()
        raise


def _trim_preallocated_zero_tail(
    source_view_path: Path,
    cipher_integrity_rows: Sequence[tuple[object, ...]],
) -> tuple[int, int]:
    verified_pages, physical_pages = _validated_main_prefix(
        source_view_path,
        cipher_integrity_rows,
    )
    try:
        with source_view_path.open("r+b", buffering=0) as source_view:
            source_view.truncate(verified_pages * PAGE_SIZE)
            source_view.flush()
            os.fsync(source_view.fileno())
    except OSError as exc:
        raise A6Error(
            "source_view_prepare_failed",
            "SQLCipher 临时只读视图准备失败",
        ) from exc
    return verified_pages, physical_pages


def export_consistent_plain_database(
    source: Path,
    output: Path,
    key_material: bytes | bytearray,
    *,
    require_schema: bool = True,
) -> ExportEvidence:
    source_path = Path(source).resolve(strict=True)
    output_path = Path(output)
    if output_path.exists():
        raise A6Error("output_exists", "A6 明文临时输出已存在")
    if source_path == output_path.resolve(strict=False):
        raise A6Error("source_output_collision", "A6 输出不能指向源数据库")

    page = _read_stable_page(source_path)
    enc_key: bytes | None = None
    hmac_key: bytes | None = None
    raw_hex = ""
    source_connection: sqlcipher.Connection | None = None
    source_view: tempfile.TemporaryDirectory[str] | None = None
    attached = False
    in_transaction = False
    completed = False
    try:
        if not validate_v4_page1_hmac(page.value, key_material):
            raise A6Error("selected_page_key_mismatch", "所选数据库第一页不再匹配临时 key")
        salt = bytes(page.value[:16])
        enc_key, hmac_key = derive_v4_page_keys(key_material, salt)
        raw_hex = (enc_key + salt).hex()

        source_view_path, source_view = _prepare_isolated_source_view(
            source_path,
            output_path.parent,
        )
        source_connection = _open_cipher_connection(source_view_path, raw_hex)
        cipher_integrity_rows = source_connection.execute(
            "PRAGMA cipher_integrity_check"
        ).fetchall()
        source_physical_page_count = _physical_page_count(source_view_path)
        source_verified_main_page_count = source_physical_page_count
        source_preallocated_zero_tail_pages = 0
        source_view_strategy = SOURCE_VIEW_ISOLATED_FULL_COPY
        source_logical_page_count = int(
            source_connection.execute("PRAGMA page_count").fetchone()[0]
        )
        original_schema_objects = int(
            source_connection.execute(
                "SELECT count(*) FROM main.sqlite_master"
            ).fetchone()[0]
        )
        if cipher_integrity_rows:
            source_connection.close()
            source_connection = None
            (
                source_verified_main_page_count,
                source_physical_page_count,
            ) = _trim_preallocated_zero_tail(
                source_view_path,
                cipher_integrity_rows,
            )
            source_preallocated_zero_tail_pages = (
                source_physical_page_count - source_verified_main_page_count
            )
            source_view_strategy = SOURCE_VIEW_ISOLATED_TRIMMED_ZERO_TAIL
            source_connection = _open_cipher_connection(
                source_view_path,
                raw_hex,
            )
            if source_connection.execute(
                "PRAGMA cipher_integrity_check"
            ).fetchall():
                raise A6Error(
                    "source_cipher_integrity_failed",
                    "SQLCipher 源库完整性检查未通过",
                )
            if (
                int(source_connection.execute("PRAGMA page_count").fetchone()[0])
                != source_logical_page_count
                or int(
                    source_connection.execute(
                        "SELECT count(*) FROM main.sqlite_master"
                    ).fetchone()[0]
                )
                != original_schema_objects
            ):
                raise A6Error(
                    "source_view_state_mismatch",
                    "SQLCipher 临时只读视图与原 WAL 状态不一致",
                )
        cipher_integrity_ok = True

        output_path.parent.mkdir(parents=True, exist_ok=True)
        source_connection.execute(
            "ATTACH DATABASE ? AS plaintext KEY ''",
            (str(output_path),),
        )
        attached = True
        source_connection.execute("BEGIN")
        in_transaction = True
        source_schema_objects = int(
            source_connection.execute(
                "SELECT count(*) FROM main.sqlite_master"
            ).fetchone()[0]
        )
        if require_schema and source_schema_objects < 1:
            raise A6Error("source_schema_empty", "SQLCipher 源库没有可物化 Schema")
        source_connection.execute("SELECT sqlcipher_export('plaintext')").fetchone()
        source_connection.execute("COMMIT")
        in_transaction = False
        source_connection.execute("DETACH DATABASE plaintext")
        attached = False
        source_connection.close()
        source_connection = None

        with output_path.open("rb") as output_stream:
            header = output_stream.read(len(SQLITE_HEADER))
        if header != SQLITE_HEADER:
            raise A6Error("plaintext_header_invalid", "明文输出缺少标准 SQLite 文件头")

        output_uri = output_path.resolve(strict=True).as_uri() + "?mode=ro&immutable=1"
        plain = sqlite3.connect(output_uri, uri=True)
        try:
            quick_check_ok = _all_checks_ok(plain, "quick_check")
            integrity_check_ok = _all_checks_ok(plain, "integrity_check")
            output_schema_objects = int(
                plain.execute("SELECT count(*) FROM sqlite_master").fetchone()[0]
            )
            output_page_count = int(plain.execute("PRAGMA page_count").fetchone()[0])
        finally:
            plain.close()
        if (
            not quick_check_ok
            or not integrity_check_ok
            or (require_schema and output_schema_objects < 1)
            or output_page_count < 1
        ):
            raise A6Error(
                "plaintext_integrity_failed",
                "独立 SQLite 完整性检查未通过",
            )

        output_record = hash_stable_file(output_path, display_name="database-001.db")
        evidence = ExportEvidence(
            source_schema_objects=source_schema_objects,
            source_physical_page_count=source_physical_page_count,
            source_verified_main_page_count=source_verified_main_page_count,
            source_logical_page_count=source_logical_page_count,
            source_preallocated_zero_tail_pages=(
                source_preallocated_zero_tail_pages
            ),
            source_view_strategy=source_view_strategy,
            output_schema_objects=output_schema_objects,
            output_page_count=output_page_count,
            output_size=int(output_record["size"]),
            output_sha256=str(output_record["sha256"]),
            cipher_integrity_ok=cipher_integrity_ok,
            quick_check_ok=quick_check_ok,
            integrity_check_ok=integrity_check_ok,
        )
        completed = True
        return evidence
    except (A5Error, CaptureError) as exc:
        raise A6Error("source_read_failed", "A6 无法稳定读取所选源数据库") from exc
    except sqlcipher.Error as exc:
        raise A6Error("sqlcipher_export_failed", "SQLCipher 一致导出失败") from exc
    except sqlite3.Error as exc:
        raise A6Error("plaintext_validation_failed", "标准 SQLite 独立验证失败") from exc
    finally:
        if source_connection is not None:
            try:
                if in_transaction:
                    source_connection.execute("ROLLBACK")
                if attached:
                    source_connection.execute("DETACH DATABASE plaintext")
            except sqlcipher.Error:
                pass
            source_connection.close()
        if source_view is not None:
            source_view.cleanup()
        page.clear()
        raw_hex = ""
        enc_key = None
        hmac_key = None
        if not completed and output_path.is_file():
            output_path.unlink()


def acquire_validated_key(
    exe: Path,
    dll: Path,
) -> tuple[MutableSecret, dict[str, object]]:
    if not exe.is_file() or not dll.is_file():
        raise A6Error("fixed_install_not_found", "固定版本微信安装目录不存在")
    exe_hash = sha256_file(exe)
    dll_hash = sha256_file(dll)
    if exe_hash != EXPECTED_EXE_SHA256 or dll_hash != EXPECTED_DLL_SHA256:
        raise A6Error("binary_hash_mismatch", "微信二进制哈希已变化")

    dll_data = bytearray(dll.read_bytes())
    pages = None
    verified: list[MutableSecret] = []
    counters = ScanCounters()
    try:
        dll_candidates = extract_dll_key_candidates(dll_data)
        if len(dll_candidates) != 2:
            raise A6Error(
                "dll_candidate_count_mismatch",
                "DLL 内部常量候选数量不是预期的 2",
            )
        pages = select_probe_pages()
        targets = enumerate_process_targets(exe.resolve())
        verified = scan_processes(
            targets,
            [candidate.value for candidate in dll_candidates],
            [page.value for page in pages.pages],
            counters,
        )
        if len(verified) != 1:
            raise A6Error("no_unique_key", "A6 未能重新取得唯一双页验证 key")
        selected = verified.pop()
        return selected, {
            "weixin_exe_sha256": exe_hash,
            "weixin_dll_sha256": dll_hash,
            "probe_page_count": len(pages.pages),
            "probe_pages_stable": pages.stable,
            "probe_salts_distinct": pages.distinct_salts,
            "scan": {
                **_scan_report(counters),
                "unique_verified_keys": 1,
            },
        }
    except A5Error as exc:
        raise A6Error(exc.code, exc.public_message) from exc
    finally:
        for item in verified:
            item.clear()
        if pages is not None:
            pages.clear()
        dll_data[:] = b"\x00" * len(dll_data)


def _write_json(path: Path, value: object) -> bytes:
    encoded = json.dumps(
        value,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    path.write_bytes(encoded)
    return encoded


def _safe_remove_staging(staging: Path, staging_root: Path) -> None:
    try:
        resolved_root = staging_root.resolve(strict=True)
        resolved_staging = staging.resolve(strict=True)
    except OSError:
        return
    if resolved_staging.parent != resolved_root:
        raise A6Error("cleanup_boundary_failed", "拒绝清理工作区边界之外的目录")
    shutil.rmtree(resolved_staging)


def run_a6(
    exe: Path,
    dll: Path,
    workspace: Path,
) -> tuple[bool, str, Path | None]:
    started = time.monotonic()
    root = Path(workspace).resolve(strict=True)
    staging_root = root / "staging"
    snapshots_root = root / "snapshots"
    if (
        root != Path(r"X:\path\to\wechat-archive-kit-data").resolve(strict=True)
        or not staging_root.is_dir()
        or not snapshots_root.is_dir()
        or is_reparse_point(root)
        or is_reparse_point(staging_root)
        or is_reparse_point(snapshots_root)
    ):
        raise A6Error("workspace_boundary_failed", "A6 只允许写入固定 G 盘工作区")

    run_id = f"pc-local-a6-{time.strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:8]}"
    staging = staging_root / run_id
    staging.mkdir()
    key: MutableSecret | None = None
    try:
        key, acquisition = acquire_validated_key(exe, dll)
        selections = select_poc_databases(key.value)
        temporary_output = staging / "materialized" / "account-1" / "database-001.tmp"
        final_output = temporary_output.with_suffix(".db")
        selected: DatabaseSelection | None = None
        evidence: ExportEvidence | None = None
        for selection in selections:
            try:
                evidence = export_consistent_plain_database(
                    selection.path,
                    temporary_output,
                    key.value,
                )
            except A6Error as exc:
                if exc.code == "source_schema_empty":
                    continue
                raise
            selected = selection
            break
        if selected is None or evidence is None:
            raise A6Error(
                "no_nonempty_database_match",
                "限定探测范围内没有包含 Schema 的匹配数据库",
            )
        os.replace(temporary_output, final_output)

        report = {
            "schema_version": 1,
            "experiment": "A6_pc_local_single_database_materialization",
            "client_version": CLIENT_VERSION,
            "success": True,
            "result_code": "consistent_plaintext_sqlite_export",
            "source_kind": "pc_local_database_logical_snapshot",
            "source_locator_sha256": selected.locator_digest,
            "source_base_size": selected.size,
            "source_wal_present": selected.wal_present,
            "source_shm_present": selected.shm_present,
            "limits": {
                "max_database_bytes": MAX_POC_DATABASE_BYTES,
                "database_count": 1,
                "max_database_probes": MAX_POC_DATABASE_PROBES,
            },
            "database_probes": selections.index(selected) + 1,
            "key_persisted": False,
            "memory_zeroization": (
                "best_effort_mutable_buffers; interpreter_sqlcipher_and_crypto_"
                "library_temporaries_not_guaranteed"
            ),
            "key_acquisition": acquisition,
            "materialized": {
                "relative_path": "materialized/account-1/database-001.db",
                "source_schema_objects": evidence.source_schema_objects,
                "output_schema_objects": evidence.output_schema_objects,
                "output_page_count": evidence.output_page_count,
                "output_size": evidence.output_size,
                "output_sha256": evidence.output_sha256,
                "cipher_integrity_ok": evidence.cipher_integrity_ok,
                "quick_check_ok": evidence.quick_check_ok,
                "integrity_check_ok": evidence.integrity_check_ok,
            },
            "elapsed_ms": round((time.monotonic() - started) * 1000),
        }
        _write_json(staging / "experiment-report.json", report)
        manifest = build_manifest(staging)
        manifest_bytes = _write_json(staging / "manifest.json", manifest)
        manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
        published = publish_staging(
            staging,
            snapshots_root,
            snapshot_id=run_id,
            manifest_sha256=manifest_hash,
        )
        return True, "单个 PC 本地数据库已物化为一致明文 SQLite", published
    except Exception:
        if staging.exists():
            _safe_remove_staging(staging, staging_root)
        raise
    finally:
        if key is not None:
            key.clear()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the authorized A6 single-database materialization",
    )
    parser.add_argument(
        "--exe-path",
        type=Path,
        default=Path(r"C:\Program Files\Tencent\Weixin\Weixin.exe"),
    )
    parser.add_argument(
        "--dll-path",
        type=Path,
        default=Path(r"C:\Program Files\Tencent\Weixin\4.1.11.54\Weixin.dll"),
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path(r"X:\path\to\wechat-archive-kit-data"),
    )
    args = parser.parse_args(argv)
    try:
        success, message, published = run_a6(
            args.exe_path.resolve(),
            args.dll_path.resolve(),
            args.workspace.resolve(),
        )
    except A6Error as exc:
        print(f"A6 FAILED: {exc.public_message}")
        return 2
    except Exception:
        print("A6 FAILED: 未分类错误已去敏")
        return 3
    print(f"A6 {'SUCCESS' if success else 'FAILED'}: {message}")
    print(f"Published snapshot: {published}")
    return 0 if success else 2


if __name__ == "__main__":
    sys.exit(main())
