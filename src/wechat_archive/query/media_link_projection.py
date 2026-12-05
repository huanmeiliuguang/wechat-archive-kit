from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

from PIL import Image, UnidentifiedImageError

from wechat_archive.analysis.real_artifact import (
    RealDiscoveryError,
    build_and_verify_staging_manifest,
    canonical_json,
    prepare_derived_root,
    publish_staging_directory,
    read_manifest_bound_canonical_json,
    resolve_safe_path,
    validate_commit,
    validate_sha256,
    validate_token,
    verify_staging_manifest,
    write_json,
)
from wechat_archive.analysis.verified_input import (
    load_verified_input_lock_receipt,
)
from wechat_archive.capture.manifest import is_reparse_point
from wechat_archive.query.archive_version import (
    DEFAULT_IO_RATE_LIMIT_BPS,
    _OperationLock,
    _control_only_artifact,
    _copy_manifest_payload,
    _sqlite_uri,
)
from wechat_archive.query.navigator import prepare_local_query_cache
from wechat_archive.query.semantic_archive import (
    _read_summary,
    _verified_semantic_receipt,
)
from wechat_archive.query.v4_image_decoder import (
    decode_v4_image_bytes,
    is_v4_dat_header,
)


MEDIA_LINK_CONTRACT = "snapshot-local-media-link-projection-v1"
MEDIA_LINK_VERIFIER_VERSION = "snapshot-local-media-link-verifier-v1"
SELECTED_DATABASES = {
    "databases/db_storage/hardlink/hardlink.db": "hardlink.db",
    "databases/db_storage/message/message_resource.db": "message_resource.db",
}
CONTROL_PAYLOADS = {
    "media-link-contract.json",
    "media-link-summary.json",
    "media-links.sqlite",
}
LOCATOR_TOKEN = re.compile(
    rb"(?<![0-9A-Fa-f])([0-9A-Fa-f]{32})(?![0-9A-Fa-f])"
)
IMAGE_SIGNATURES = (
    ("jpeg", b"\xff\xd8\xff"),
    ("png", b"\x89PNG\r\n\x1a\n"),
    ("gif", b"GIF87a"),
    ("gif", b"GIF89a"),
    ("webp", b"RIFF"),
)


def _fail(code: str, message: str) -> None:
    raise RealDiscoveryError(code, message)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _identifier(value: object) -> str:
    return (
        "media-link-projection-"
        + hashlib.sha256(canonical_json(value)).hexdigest()[:32]
    )


def _open_readonly(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(_sqlite_uri(path), uri=True)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only=ON")
    return connection


def extract_locator_token(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, bytes):
        _fail(
            "media_locator_value_invalid",
            "WP-21-R3 locator 字段编码无效",
        )
    matches = {item.decode("ascii").lower() for item in LOCATOR_TOKEN.findall(value)}
    return next(iter(matches)) if len(matches) == 1 else None


def detect_image_encoding(header: bytes) -> tuple[str, int] | None:
    if is_v4_dat_header(header):
        return "v4_container", 0
    for image_format, signature in IMAGE_SIGNATURES:
        if image_format == "webp":
            if len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WEBP":
                return image_format, 0
            continue
        if header.startswith(signature):
            return image_format, 0
    if not header:
        return None
    for image_format, signature in IMAGE_SIGNATURES:
        key = header[0] ^ signature[0]
        decoded = bytes(byte ^ key for byte in header[: len(signature)])
        if decoded != signature:
            continue
        if image_format == "webp":
            if len(header) < 12:
                continue
            decoded_twelve = bytes(byte ^ key for byte in header[:12])
            if decoded_twelve[8:12] != b"WEBP":
                continue
        return image_format, key
    return None


class _RateLimiter:
    def __init__(self, bytes_per_second: int | None) -> None:
        if bytes_per_second is not None and bytes_per_second <= 0:
            raise ValueError("rate limit must be positive")
        self.bytes_per_second = bytes_per_second
        self.started = time.monotonic()
        self.total = 0

    def add(self, size: int) -> None:
        self.total += size
        if self.bytes_per_second is None:
            return
        delay = self.total / self.bytes_per_second - (
            time.monotonic() - self.started
        )
        if delay > 0:
            time.sleep(delay)


def _create_database(path: Path, metadata: dict[str, str]) -> sqlite3.Connection:
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.executescript(
        """
        PRAGMA page_size=4096;
        PRAGMA journal_mode=DELETE;
        PRAGMA synchronous=FULL;
        CREATE TABLE metadata(
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE source_files(
            file_id TEXT PRIMARY KEY,
            association_basis TEXT NOT NULL,
            source_sha256 TEXT NOT NULL,
            source_size INTEGER NOT NULL,
            source_path_digest TEXT NOT NULL UNIQUE,
            filename_claim TEXT NOT NULL,
            decode_selected INTEGER NOT NULL DEFAULT 0,
            decode_state TEXT NOT NULL DEFAULT 'not_selected',
            encoded_format TEXT,
            xor_key INTEGER,
            decoded_sha256 TEXT,
            decoded_size INTEGER,
            width INTEGER,
            height INTEGER,
            role_state TEXT NOT NULL DEFAULT 'unknown'
        );
        CREATE TABLE message_media_links(
            snapshot_local_message_id TEXT NOT NULL,
            resource_occurrence_id TEXT NOT NULL,
            match_basis TEXT NOT NULL,
            resource_message_id INTEGER,
            locator_digest TEXT,
            association_status TEXT NOT NULL,
            hardlink_type INTEGER,
            exact_file_id TEXT,
            related_variant_count INTEGER NOT NULL DEFAULT 0,
            original_role_verified INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(snapshot_local_message_id,resource_occurrence_id)
        );
        CREATE TABLE link_variants(
            resource_occurrence_id TEXT NOT NULL,
            file_id TEXT NOT NULL,
            association_basis TEXT NOT NULL,
            PRIMARY KEY(resource_occurrence_id,file_id)
        );
        CREATE INDEX media_links_message
        ON message_media_links(snapshot_local_message_id);
        CREATE INDEX media_links_status
        ON message_media_links(association_status);
        CREATE INDEX media_files_decoded
        ON source_files(decode_state,decoded_sha256);
        """
    )
    connection.executemany(
        "INSERT INTO metadata(key,value) VALUES(?,?)",
        sorted(metadata.items()),
    )
    return connection


def _validated_snapshot_records(
    snapshot: Path,
    *,
    expected_manifest_sha256: str,
) -> tuple[list[dict[str, Any]], str]:
    root = resolve_safe_path(
        snapshot,
        code="media_snapshot_unsafe",
        public_message="WP-21-R3 Snapshot 路径不安全",
    )
    try:
        raw = (root / "manifest.json").read_bytes()
    except OSError as exc:
        _fail("media_snapshot_manifest_invalid", "WP-21-R3 Snapshot Manifest 无效")
        raise AssertionError from exc
    actual_hash = hashlib.sha256(raw).hexdigest()
    if actual_hash != expected_manifest_sha256:
        _fail(
            "media_snapshot_binding_invalid",
            "WP-21-R3 Snapshot Manifest 绑定错误",
        )
    try:
        complete_path = root / "COMPLETE"
        if (
            is_reparse_point(complete_path)
            or not stat.S_ISREG(complete_path.lstat().st_mode)
        ):
            raise OSError("COMPLETE is not regular")
        complete = json.loads(complete_path.read_bytes())
    except (OSError, json.JSONDecodeError) as exc:
        raise RealDiscoveryError(
            "media_snapshot_control_invalid",
            "WP-21-R3 Snapshot COMPLETE 无效",
        ) from exc
    if complete != {
        "schema_version": 1,
        "manifest_sha256": expected_manifest_sha256,
    }:
        _fail(
            "media_snapshot_control_invalid",
            "WP-21-R3 Snapshot COMPLETE 与 Manifest 不匹配",
        )
    try:
        manifest = json.loads(raw)
    except json.JSONDecodeError as exc:
        _fail("media_snapshot_manifest_invalid", "WP-21-R3 Snapshot Manifest 无效")
        raise AssertionError from exc
    files = manifest.get("files") if isinstance(manifest, dict) else None
    if (
        not isinstance(files, list)
        or manifest.get("file_count") != len(files)
        or manifest.get("total_size")
        != sum(item.get("size", -1) for item in files if isinstance(item, dict))
    ):
        _fail("media_snapshot_manifest_invalid", "WP-21-R3 Snapshot Manifest 无效")
    folded: set[str] = set()
    validated: list[dict[str, Any]] = []
    for item in files:
        path = item.get("path") if isinstance(item, dict) else None
        candidate = PurePosixPath(path) if isinstance(path, str) else None
        if (
            not isinstance(item, dict)
            or set(item) != {"path", "size", "mtime_ns", "sha256"}
            or candidate is None
            or candidate.is_absolute()
            or not candidate.parts
            or any(part in {"", ".", ".."} for part in candidate.parts)
            or "\\" in path
            or type(item.get("size")) is not int
            or item["size"] < 0
            or type(item.get("mtime_ns")) is not int
            or item["mtime_ns"] < 0
        ):
            _fail(
                "media_snapshot_manifest_invalid",
                "WP-21-R3 Snapshot Manifest record 无效",
            )
        try:
            validate_sha256(item.get("sha256"), field="source_sha256")
        except ValueError as exc:
            raise RealDiscoveryError(
                "media_snapshot_manifest_invalid",
                "WP-21-R3 Snapshot Manifest hash 无效",
            ) from exc
        key = path.casefold()
        if key in folded:
            _fail(
                "media_snapshot_case_conflict",
                "WP-21-R3 Snapshot 路径存在大小写冲突",
            )
        folded.add(key)
        validated.append(item)
    return validated, actual_hash


def _source_context(
    *,
    input_lock: Path,
    semantic_artifact: Path,
    materializations_root: Path,
    snapshots_root: Path,
    expected_semantic_manifest_sha256: str,
    semantic_runtime_root: Path,
) -> dict[str, Any]:
    lock, lock_manifest, _records, wrapper = load_verified_input_lock_receipt(
        input_lock,
        expected_input_lock_id=input_lock.name,
    )
    receipt = wrapper["receipt"]
    assertions = receipt.get("assertions", {})
    if (
        assertions.get("database_materialization_complete") is not True
        or assertions.get("source_object_coverage_complete") is not False
        or assertions.get("semantic_interpretation") != "none"
    ):
        _fail(
            "media_input_lock_invalid",
            "WP-21-R3 input lock 完成状态无效",
        )
    snapshot_binding = receipt["snapshot"]
    materialization_binding = receipt["materialization"]
    snapshot_id = str(snapshot_binding["artifact_id"])
    if (
        materialization_binding.get("artifact_id") != snapshot_id
        or materialization_binding.get("complete") is not True
        or materialization_binding.get("failed_count") != 0
        or materialization_binding.get("partial_count") != 0
    ):
        _fail(
            "media_input_lock_invalid",
            "WP-21-R3 Snapshot 与 Materialization 绑定错误",
        )
    materialization, materialization_manifest, materialization_records = (
        _control_only_artifact(
            Path(materializations_root) / snapshot_id,
            expected_manifest_sha256=str(
                materialization_binding["manifest_sha256"]
            ),
            code="media_materialization_binding_invalid",
            public_message="WP-21-R3 Materialization 控制文件无效",
        )
    )
    if not SELECTED_DATABASES.keys() <= materialization_records.keys():
        _fail(
            "media_materialization_scope_invalid",
            "WP-21-R3 Materialization 缺少受审查数据库",
        )
    snapshot = Path(snapshots_root) / snapshot_id
    snapshot_records, snapshot_manifest = _validated_snapshot_records(
        snapshot,
        expected_manifest_sha256=str(snapshot_binding["manifest_sha256"]),
    )
    semantic, semantic_manifest, semantic_summary = _read_summary(
        semantic_artifact,
        expected_manifest_sha256=expected_semantic_manifest_sha256,
    )
    _verified_semantic_receipt(
        semantic_runtime_root,
        artifact_id=semantic.name,
        manifest_sha256=semantic_manifest,
    )
    return {
        "input_lock": lock,
        "input_lock_manifest_sha256": lock_manifest,
        "snapshot": resolve_safe_path(
            snapshot,
            code="media_snapshot_unsafe",
            public_message="WP-21-R3 Snapshot 路径不安全",
        ),
        "snapshot_id": snapshot_id,
        "snapshot_manifest_sha256": snapshot_manifest,
        "snapshot_records": snapshot_records,
        "materialization": materialization,
        "materialization_manifest_sha256": materialization_manifest,
        "materialization_records": materialization_records,
        "semantic": semantic,
        "semantic_manifest_sha256": semantic_manifest,
        "semantic_summary": semantic_summary,
    }


def _copy_sources(
    context: dict[str, Any],
    destination: Path,
    *,
    rate_limit_bps: int | None,
) -> None:
    destination.mkdir()
    for relative_path, name in sorted(SELECTED_DATABASES.items()):
        _copy_manifest_payload(
            context["materialization"],
            relative_path,
            context["materialization_records"][relative_path],
            destination / name,
            rate_limit_bps=rate_limit_bps,
        )


def _file_id(snapshot_id: str, record: dict[str, Any]) -> str:
    return (
        "source-file-"
        + hashlib.sha256(
            canonical_json(
                {
                    "snapshot_id": snapshot_id,
                    "path": record["path"],
                    "sha256": record["sha256"],
                }
            )
        ).hexdigest()[:32]
    )


def _path_digest(path: str) -> str:
    return hashlib.sha256(path.encode("utf-8")).hexdigest()


def _insert_source_file(
    output: sqlite3.Connection,
    *,
    snapshot_id: str,
    record: dict[str, Any],
    association_basis: str,
    filename_claim: str,
) -> str:
    file_id = _file_id(snapshot_id, record)
    output.execute(
        """
        INSERT OR IGNORE INTO source_files(
            file_id,association_basis,source_sha256,source_size,
            source_path_digest,filename_claim
        ) VALUES(?,?,?,?,?,?)
        """,
        (
            file_id,
            association_basis,
            record["sha256"],
            record["size"],
            _path_digest(record["path"]),
            filename_claim,
        ),
    )
    return file_id


def build_media_link_database(
    *,
    semantic_database: Path,
    message_resource_database: Path,
    hardlink_database: Path,
    snapshot_id: str,
    snapshot_records: Iterable[dict[str, Any]],
    output_database: Path,
    metadata: dict[str, str],
) -> tuple[dict[str, Any], dict[str, tuple[dict[str, Any], str]]]:
    semantic = _open_readonly(semantic_database)
    resources = _open_readonly(message_resource_database)
    hardlinks = _open_readonly(hardlink_database)
    output = _create_database(output_database, metadata)
    source_records: dict[str, tuple[dict[str, Any], str]] = {}
    try:
        attach_by_name: dict[str, list[dict[str, Any]]] = defaultdict(list)
        attach_by_path: dict[str, dict[str, Any]] = {}
        for record in snapshot_records:
            path = str(record["path"])
            lowered = path.casefold()
            parts = tuple(part.casefold() for part in PurePosixPath(path).parts)
            if (
                not lowered.endswith(".dat")
                or "msg" not in parts
                or "attach" not in parts
                or "img" not in parts
            ):
                continue
            attach_by_name[PurePosixPath(path).name.casefold()].append(record)
            attach_by_path[lowered] = record

        resource_info: dict[int, str | None] = {}
        for message_id, packed_info in resources.execute(
            "SELECT message_id,packed_info FROM MessageResourceInfo"
        ):
            resource_info[int(message_id)] = extract_locator_token(packed_info)

        hardlink_by_stem: dict[str, list[tuple[str, int]]] = defaultdict(list)
        for file_name, hardlink_type in hardlinks.execute(
            "SELECT file_name,type FROM image_hardlink_info_v4"
        ):
            if not isinstance(file_name, str):
                continue
            pure_name = PurePosixPath(file_name)
            if (
                len(pure_name.parts) != 1
                or file_name in {"", ".", ".."}
                or "\\" in file_name
            ):
                _fail(
                    "media_hardlink_filename_unsafe",
                    "WP-21-R3 hardlink filename 路径不安全",
                )
            hardlink_by_stem[pure_name.stem.casefold()].append(
                (file_name, int(hardlink_type))
            )

        rows = semantic.execute(
            """
            SELECT l.snapshot_local_message_id,l.resource_occurrence_id,
                   l.match_basis,r.message_id
            FROM message_resource_links l
            JOIN resource_messages r
              ON r.occurrence_id=l.resource_occurrence_id
            ORDER BY l.snapshot_local_message_id,l.resource_occurrence_id
            """
        )
        for message_id, resource_occurrence, match_basis, resource_message_id in rows:
            token = (
                resource_info.get(int(resource_message_id))
                if resource_message_id is not None
                else None
            )
            locator_digest = (
                hashlib.sha256(token.encode("ascii")).hexdigest()
                if token is not None
                else None
            )
            status = "locator_token_unavailable"
            hardlink_type: int | None = None
            exact_file_id: str | None = None
            related_count = 0
            if token is not None:
                matches = hardlink_by_stem.get(token.casefold(), [])
                if not matches:
                    status = "hardlink_candidate_missing"
                elif len(matches) > 1:
                    status = "hardlink_candidate_ambiguous"
                else:
                    file_name, hardlink_type = matches[0]
                    snapshot_matches = attach_by_name.get(
                        file_name.casefold(), []
                    )
                    if not snapshot_matches:
                        status = "snapshot_file_missing"
                    elif len(snapshot_matches) > 1:
                        status = "snapshot_file_ambiguous"
                    else:
                        record = snapshot_matches[0]
                        status = "exact_snapshot_file_link"
                        exact_file_id = _insert_source_file(
                            output,
                            snapshot_id=snapshot_id,
                            record=record,
                            association_basis="exact_hardlink_filename",
                            filename_claim="base_locator_name",
                        )
                        source_records[exact_file_id] = (
                            record,
                            "exact_hardlink_filename",
                        )
                        output.execute(
                            "INSERT OR IGNORE INTO link_variants VALUES(?,?,?)",
                            (
                                resource_occurrence,
                                exact_file_id,
                                "exact_hardlink_filename",
                            ),
                        )
                        parent = PurePosixPath(str(record["path"])).parent
                        sibling_path = str(
                            parent / f"{token}_h.dat"
                        ).casefold()
                        sibling = attach_by_path.get(sibling_path)
                        if sibling is not None:
                            sibling_id = _insert_source_file(
                                output,
                                snapshot_id=snapshot_id,
                                record=sibling,
                                association_basis=(
                                    "same_directory_h_suffix_candidate"
                                ),
                                filename_claim="h_suffix_candidate",
                            )
                            source_records[sibling_id] = (
                                sibling,
                                "same_directory_h_suffix_candidate",
                            )
                            output.execute(
                                "INSERT OR IGNORE INTO link_variants VALUES(?,?,?)",
                                (
                                    resource_occurrence,
                                    sibling_id,
                                    "same_directory_h_suffix_candidate",
                                ),
                            )
                            related_count = 1
            output.execute(
                """
                INSERT INTO message_media_links VALUES(?,?,?,?,?,?,?,?,?,0)
                """,
                (
                    message_id,
                    resource_occurrence,
                    match_basis,
                    resource_message_id,
                    locator_digest,
                    status,
                    hardlink_type,
                    exact_file_id,
                    related_count,
                ),
            )
        output.commit()
        integrity = output.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            _fail(
                "media_projection_integrity_failed",
                "WP-21-R3 projection SQLite 完整性失败",
            )
        return _association_summary(output), source_records
    finally:
        semantic.close()
        resources.close()
        hardlinks.close()
        output.close()


def _association_summary(connection: sqlite3.Connection) -> dict[str, Any]:
    statuses = {
        str(status): int(count)
        for status, count in connection.execute(
            """
            SELECT association_status,count(*)
            FROM message_media_links
            GROUP BY association_status ORDER BY association_status
            """
        )
    }
    return {
        "resource_link_count": int(
            connection.execute(
                "SELECT count(*) FROM message_media_links"
            ).fetchone()[0]
        ),
        "resource_linked_message_count": int(
            connection.execute(
                """
                SELECT count(DISTINCT snapshot_local_message_id)
                FROM message_media_links
                """
            ).fetchone()[0]
        ),
        "association_status_counts": statuses,
        "exact_file_link_count": statuses.get(
            "exact_snapshot_file_link", 0
        ),
        "unique_exact_source_file_count": int(
            connection.execute(
                """
                SELECT count(DISTINCT exact_file_id)
                FROM message_media_links WHERE exact_file_id IS NOT NULL
                """
            ).fetchone()[0]
        ),
        "unique_source_file_count": int(
            connection.execute(
                "SELECT count(*) FROM source_files"
            ).fetchone()[0]
        ),
        "exact_source_total_bytes": int(
            connection.execute(
                """
                SELECT coalesce(sum(source_size),0) FROM source_files
                WHERE association_basis='exact_hardlink_filename'
                """
            ).fetchone()[0]
        ),
        "related_variant_candidate_count": int(
            connection.execute(
                """
                SELECT count(*) FROM source_files
                WHERE association_basis=
                    'same_directory_h_suffix_candidate'
                """
            ).fetchone()[0]
        ),
        "related_variant_candidate_bytes": int(
            connection.execute(
                """
                SELECT coalesce(sum(source_size),0) FROM source_files
                WHERE association_basis=
                    'same_directory_h_suffix_candidate'
                """
            ).fetchone()[0]
        ),
    }


def _decode_source(
    *,
    snapshot_root: Path,
    record: dict[str, Any],
    temporary: Path,
    limiter: _RateLimiter,
) -> dict[str, Any]:
    source = resolve_safe_path(
        snapshot_root / str(record["path"]),
        code="media_source_path_unsafe",
        public_message="WP-21-R3 媒体来源路径不安全",
    )
    try:
        if is_reparse_point(source):
            raise OSError("source is a reparse point")
        with source.open("rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise OSError("source is not regular")
            header = stream.read(16)
            stream.seek(0)
            detected = detect_image_encoding(header)
            source_digest = hashlib.sha256()
            decoded_digest = hashlib.sha256()
            decoded_size = 0
            output = None
            v4_fmt = None
            v4_xor_key = None
            v4_unconfigured = False
            try:
                if detected is not None:
                    temporary.parent.mkdir(parents=True, exist_ok=True)
                    if detected[0] == "v4_container":
                        v4_raw = stream.read()
                        source_digest.update(v4_raw)
                        limiter.add(len(v4_raw))
                        aes_key = os.environ.get("WECHAT_ARCHIVE_IMAGE_AES_KEY", "").strip()
                        xor_key_str = os.environ.get("WECHAT_ARCHIVE_IMAGE_XOR_KEY", "").strip()
                        if not aes_key or not xor_key_str:
                            v4_unconfigured = True
                        else:
                            xor_key_val = int(xor_key_str, 0)
                            decoded_bytes, v4_fmt = decode_v4_image_bytes(v4_raw, aes_key, xor_key_val)
                            temporary.write_bytes(decoded_bytes)
                            decoded_digest.update(decoded_bytes)
                            decoded_size = len(decoded_bytes)
                            v4_xor_key = xor_key_val
                    else:
                        output = temporary.open("xb")
                        while chunk := stream.read(1024 * 1024):
                            source_digest.update(chunk)
                            limiter.add(len(chunk))
                            key = detected[1]
                            decoded = (
                                chunk
                                if key == 0
                                else bytes(value ^ key for value in chunk)
                            )
                            output.write(decoded)
                            decoded_digest.update(decoded)
                            decoded_size += len(decoded)
                else:
                    while chunk := stream.read(1024 * 1024):
                        source_digest.update(chunk)
                        limiter.add(len(chunk))
                if output is not None:
                    output.flush()
                    os.fsync(output.fileno())
            finally:
                if output is not None:
                    output.close()
            after_handle = os.fstat(stream.fileno())
        after_path = source.lstat()
    except OSError as exc:
        temporary.unlink(missing_ok=True)
        raise RealDiscoveryError(
            "media_source_read_failed",
            "WP-21-R3 媒体来源顺序读取失败",
        ) from exc
    identity = (before.st_size, before.st_mtime_ns, before.st_ino)
    if (
        identity
        != (
            after_handle.st_size,
            after_handle.st_mtime_ns,
            after_handle.st_ino,
        )
        or identity
        != (
            after_path.st_size,
            after_path.st_mtime_ns,
            after_path.st_ino,
        )
        or before.st_size != record["size"]
        or before.st_mtime_ns != record["mtime_ns"]
        or source_digest.hexdigest() != record["sha256"]
    ):
        temporary.unlink(missing_ok=True)
        _fail(
            "media_source_manifest_mismatch",
            "WP-21-R3 媒体来源与 Snapshot Manifest 不一致",
        )
    if detected is None:
        return {
            "decode_state": "unsupported_or_opaque",
            "encoded_format": None,
            "xor_key": None,
            "decoded_sha256": None,
            "decoded_size": None,
            "width": None,
            "height": None,
        }
    if detected[0] == "v4_container" and v4_unconfigured:
        temporary.unlink(missing_ok=True)
        return {
            "decode_state": "v4_key_unconfigured",
            "encoded_format": "v4_container",
            "xor_key": None,
            "decoded_sha256": None,
            "decoded_size": None,
            "width": None,
            "height": None,
        }
    if detected[0] == "v4_container" and v4_fmt == "wxgf":
        return {
            "decode_state": "decoded_wxgf_emoticon",
            "encoded_format": "wxgf",
            "xor_key": v4_xor_key,
            "decoded_sha256": decoded_digest.hexdigest(),
            "decoded_size": decoded_size,
            "width": 0,
            "height": 0,
        }
    try:
        with Image.open(temporary) as image:
            image.verify()
        with Image.open(temporary) as image:
            image.load()
            width, height = image.size
            actual_format = (image.format or "").lower()
    except (OSError, ValueError, UnidentifiedImageError, Image.DecompressionBombError):
        temporary.unlink(missing_ok=True)
        return {
            "decode_state": "signature_recognized_decode_failed",
            "encoded_format": detected[0],
            "xor_key": detected[1] if detected[0] != "v4_container" else v4_xor_key,
            "decoded_sha256": None,
            "decoded_size": None,
            "width": None,
            "height": None,
        }
    if width <= 0 or height <= 0 or actual_format not in {
        "jpeg",
        "png",
        "gif",
        "webp",
    }:
        temporary.unlink(missing_ok=True)
        return {
            "decode_state": "signature_recognized_decode_failed",
            "encoded_format": detected[0],
            "xor_key": detected[1] if detected[0] != "v4_container" else v4_xor_key,
            "decoded_sha256": None,
            "decoded_size": None,
            "width": None,
            "height": None,
        }
    return {
        "decode_state": "decoded_static_image",
        "encoded_format": actual_format,
        "xor_key": detected[1] if detected[0] != "v4_container" else v4_xor_key,
        "decoded_sha256": decoded_digest.hexdigest(),
        "decoded_size": decoded_size,
        "width": width,
        "height": height,
    }


def _decode_selected_sources(
    *,
    database_path: Path,
    source_records: dict[str, tuple[dict[str, Any], str]],
    snapshot_root: Path,
    artifact_candidate: Path,
    variant_sample_limit: int,
    rate_limit_bps: int | None,
    status_callback: Any | None = None,
) -> None:
    if variant_sample_limit < 0:
        raise ValueError("variant_sample_limit must be non-negative")
    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    limiter = _RateLimiter(rate_limit_bps)
    try:
        exact_ids = [
            str(row[0])
            for row in connection.execute(
                """
                SELECT file_id FROM source_files
                WHERE association_basis='exact_hardlink_filename'
                ORDER BY source_path_digest
                """
            )
        ]
        variant_ids = [
            str(row[0])
            for row in connection.execute(
                """
                SELECT file_id FROM source_files
                WHERE association_basis=
                    'same_directory_h_suffix_candidate'
                ORDER BY source_path_digest
                LIMIT ?
                """,
                (variant_sample_limit,),
            )
        ]
        selected = exact_ids + variant_ids
        connection.executemany(
            "UPDATE source_files SET decode_selected=1 WHERE file_id=?",
            ((file_id,) for file_id in selected),
        )
        connection.commit()
        temporary_root = artifact_candidate / ".decode-tmp"
        objects_root = artifact_candidate / "objects"
        temporary_root.mkdir()
        objects_root.mkdir()
        for index, file_id in enumerate(selected, start=1):
            record, _basis = source_records[file_id]
            temporary = temporary_root / file_id
            evidence = _decode_source(
                snapshot_root=snapshot_root,
                record=record,
                temporary=temporary,
                limiter=limiter,
            )
            decoded_sha256 = evidence["decoded_sha256"]
            if decoded_sha256 is not None:
                destination = (
                    objects_root
                    / decoded_sha256[:2]
                    / decoded_sha256
                )
                destination.parent.mkdir(exist_ok=True)
                if destination.exists():
                    if (
                        destination.stat().st_size
                        != evidence["decoded_size"]
                    ):
                        _fail(
                            "media_cas_collision",
                            "WP-21-R3 派生媒体 CAS 冲突",
                        )
                    temporary.unlink()
                else:
                    os.replace(temporary, destination)
            connection.execute(
                """
                UPDATE source_files
                SET decode_state=?,encoded_format=?,xor_key=?,
                    decoded_sha256=?,decoded_size=?,width=?,height=?
                WHERE file_id=?
                """,
                (
                    evidence["decode_state"],
                    evidence["encoded_format"],
                    evidence["xor_key"],
                    decoded_sha256,
                    evidence["decoded_size"],
                    evidence["width"],
                    evidence["height"],
                    file_id,
                ),
            )
            if index % 250 == 0:
                connection.commit()
                if status_callback is not None:
                    status_callback(index, len(selected), limiter.total)
        connection.commit()
        shutil.rmtree(temporary_root)
        _assign_variant_roles(connection)
        connection.commit()
    finally:
        connection.close()


def _assign_variant_roles(connection: sqlite3.Connection) -> None:
    connection.execute(
        """
        UPDATE source_files
        SET role_state=CASE
            WHEN association_basis='exact_hardlink_filename'
                 AND decode_state='decoded_static_image'
                THEN 'single_available_variant'
            WHEN association_basis='same_directory_h_suffix_candidate'
                THEN 'h_suffix_role_unresolved'
            ELSE 'unknown'
        END
        """
    )
    pairs = connection.execute(
        """
        SELECT DISTINCT base.file_id,variant.file_id,
               base.width,base.height,variant.width,variant.height,
               base.decode_state,variant.decode_state
        FROM message_media_links link
        JOIN source_files base ON base.file_id=link.exact_file_id
        JOIN link_variants relation
          ON relation.resource_occurrence_id=link.resource_occurrence_id
         AND relation.association_basis=
             'same_directory_h_suffix_candidate'
        JOIN source_files variant ON variant.file_id=relation.file_id
        ORDER BY base.file_id,variant.file_id
        """
    ).fetchall()
    for base_id, variant_id, bw, bh, vw, vh, base_state, variant_state in pairs:
        if (
            base_state != "decoded_static_image"
            or variant_state != "decoded_static_image"
        ):
            continue
        base_area = int(bw) * int(bh)
        variant_area = int(vw) * int(vh)
        if variant_area <= base_area:
            base_role = "highest_available_variant"
            variant_role = "thumbnail_variant_supported"
        else:
            base_role = "lower_resolution_variant"
            variant_role = "higher_resolution_variant"
        connection.execute(
            "UPDATE source_files SET role_state=? WHERE file_id=?",
            (base_role, base_id),
        )
        connection.execute(
            "UPDATE source_files SET role_state=? WHERE file_id=?",
            (variant_role, variant_id),
        )


def _decode_summary(connection: sqlite3.Connection) -> dict[str, Any]:
    states = {
        str(state): int(count)
        for state, count in connection.execute(
            """
            SELECT decode_state,count(*) FROM source_files
            GROUP BY decode_state ORDER BY decode_state
            """
        )
    }
    roles = {
        str(state): int(count)
        for state, count in connection.execute(
            """
            SELECT role_state,count(*) FROM source_files
            GROUP BY role_state ORDER BY role_state
            """
        )
    }
    return {
        "decode_state_counts": states,
        "variant_role_counts": roles,
        "decode_selected_file_count": int(
            connection.execute(
                "SELECT count(*) FROM source_files WHERE decode_selected=1"
            ).fetchone()[0]
        ),
        "decode_selected_source_bytes": int(
            connection.execute(
                """
                SELECT coalesce(sum(source_size),0) FROM source_files
                WHERE decode_selected=1
                """
            ).fetchone()[0]
        ),
        "decoded_source_file_count": states.get("decoded_static_image", 0),
        "decoded_source_total_bytes": int(
            connection.execute(
                """
                SELECT coalesce(sum(source_size),0) FROM source_files
                WHERE decode_state='decoded_static_image'
                """
            ).fetchone()[0]
        ),
        "decoded_unique_object_count": int(
            connection.execute(
                """
                SELECT count(DISTINCT decoded_sha256) FROM source_files
                WHERE decoded_sha256 IS NOT NULL
                """
            ).fetchone()[0]
        ),
        "decoded_unique_object_bytes": int(
            connection.execute(
                """
                SELECT coalesce(sum(decoded_size),0) FROM (
                    SELECT decoded_sha256,max(decoded_size) AS decoded_size
                    FROM source_files WHERE decoded_sha256 IS NOT NULL
                    GROUP BY decoded_sha256
                )
                """
            ).fetchone()[0]
        ),
    }


def _write_status(
    path: Path,
    *,
    operation_id: str,
    state: str,
    phase: str,
    input_lock_id: str,
    semantic_id: str,
    code_commit: str,
    started_at: str,
    completed_files: int,
    selected_files: int,
    source_bytes_read: int,
    artifact_id: str | None = None,
    manifest_sha256: str | None = None,
    error_code: str | None = None,
) -> None:
    write_json(
        path,
        {
            "schema_version": 1,
            "operation_id": operation_id,
            "state": state,
            "phase": phase,
            "pid": os.getpid(),
            "started_at": started_at,
            "updated_at": _now(),
            "input_lock_id": input_lock_id,
            "archive_version_id": semantic_id,
            "code_commit": code_commit,
            "completed_files": completed_files,
            "selected_files": selected_files,
            "source_bytes_read": source_bytes_read,
            "artifact_id": artifact_id,
            "manifest_sha256": manifest_sha256,
            "error_code": error_code,
            "stdout_log": "stdout.log",
            "stderr_log": "stderr.log",
        },
    )


def build_media_link_projection(
    *,
    input_lock: Path,
    semantic_artifact: Path,
    expected_semantic_manifest_sha256: str,
    materializations_root: Path,
    snapshots_root: Path,
    projections_root: Path,
    staging_root: Path,
    local_scratch_root: Path,
    semantic_runtime_root: Path,
    runtime_root: Path,
    code_commit: str,
    operation_id: str,
    io_rate_limit_bps: int | None = DEFAULT_IO_RATE_LIMIT_BPS,
    variant_sample_limit: int = 256,
) -> Path:
    try:
        validate_commit(code_commit, field="code_commit")
        validate_token(operation_id, field="operation_id")
        validate_sha256(
            expected_semantic_manifest_sha256,
            field="expected_semantic_manifest_sha256",
        )
    except ValueError as exc:
        raise RealDiscoveryError(
            "media_operation_binding_invalid",
            "WP-21-R3 operation binding 无效",
        ) from exc
    context = _source_context(
        input_lock=input_lock,
        semantic_artifact=semantic_artifact,
        materializations_root=materializations_root,
        snapshots_root=snapshots_root,
        expected_semantic_manifest_sha256=(
            expected_semantic_manifest_sha256
        ),
        semantic_runtime_root=semantic_runtime_root,
    )
    artifact_id = _identifier(
        {
            "media_link_contract": MEDIA_LINK_CONTRACT,
            "input_lock_id": context["input_lock"].name,
            "input_lock_manifest_sha256": context[
                "input_lock_manifest_sha256"
            ],
            "snapshot_id": context["snapshot_id"],
            "snapshot_manifest_sha256": context[
                "snapshot_manifest_sha256"
            ],
            "materialization_manifest_sha256": context[
                "materialization_manifest_sha256"
            ],
            "archive_version_id": context["semantic"].name,
            "archive_version_manifest_sha256": context[
                "semantic_manifest_sha256"
            ],
            "code_commit": code_commit,
            "variant_sample_limit": variant_sample_limit,
        }
    )
    forbidden = (
        context["input_lock"],
        context["snapshot"],
        context["materialization"],
        context["semantic"],
    )
    output_root = prepare_derived_root(
        projections_root,
        forbidden_roots=forbidden,
    )
    staging_parent = prepare_derived_root(
        staging_root,
        forbidden_roots=forbidden,
    )
    scratch_parent = prepare_derived_root(
        local_scratch_root,
        forbidden_roots=forbidden,
    )
    staging = staging_parent / operation_id
    scratch = scratch_parent / operation_id
    destination = output_root / artifact_id
    if any(os.path.lexists(path) for path in (staging, scratch, destination)):
        _fail(
            "media_operation_conflict",
            "WP-21-R3 operation 或发布目标已存在",
        )
    runtime = Path(runtime_root)
    runtime.mkdir(parents=True, exist_ok=True)
    operation_runtime = runtime / operation_id
    operation_runtime.mkdir(exist_ok=True)
    unexpected_runtime_files = {
        item.name for item in operation_runtime.iterdir()
    } - {"stdout.log", "stderr.log"}
    if unexpected_runtime_files:
        _fail(
            "media_operation_runtime_conflict",
            "WP-21-R3 operation runtime 已存在其他状态",
        )
    for name in ("stdout.log", "stderr.log"):
        (operation_runtime / name).touch(exist_ok=True)
    status_path = operation_runtime / "status.json"
    started_at = _now()
    _write_status(
        status_path,
        operation_id=operation_id,
        state="running",
        phase="binding",
        input_lock_id=context["input_lock"].name,
        semantic_id=context["semantic"].name,
        code_commit=code_commit,
        started_at=started_at,
        completed_files=0,
        selected_files=0,
        source_bytes_read=0,
        artifact_id=artifact_id,
    )
    with _OperationLock(runtime / "media-link-projection.lock"):
        try:
            staging.mkdir()
            scratch.mkdir()
            sources = scratch / "sources"
            candidate = staging
            _write_status(
                status_path,
                operation_id=operation_id,
                state="running",
                phase="source_copy",
                input_lock_id=context["input_lock"].name,
                semantic_id=context["semantic"].name,
                code_commit=code_commit,
                started_at=started_at,
                completed_files=0,
                selected_files=0,
                source_bytes_read=0,
                artifact_id=artifact_id,
            )
            _copy_sources(
                context,
                sources,
                rate_limit_bps=io_rate_limit_bps,
            )
            semantic_cache = prepare_local_query_cache(
                context["semantic"],
                Path(semantic_runtime_root) / "query-cache",
                rate_limit_bps=io_rate_limit_bps,
            )
            metadata = {
                "media_link_contract": MEDIA_LINK_CONTRACT,
                "artifact_id": artifact_id,
                "input_lock_id": context["input_lock"].name,
                "input_lock_manifest_sha256": context[
                    "input_lock_manifest_sha256"
                ],
                "snapshot_id": context["snapshot_id"],
                "snapshot_manifest_sha256": context[
                    "snapshot_manifest_sha256"
                ],
                "materialization_manifest_sha256": context[
                    "materialization_manifest_sha256"
                ],
                "archive_version_id": context["semantic"].name,
                "archive_version_manifest_sha256": context[
                    "semantic_manifest_sha256"
                ],
                "code_commit": code_commit,
            }
            association, source_records = build_media_link_database(
                semantic_database=semantic_cache,
                message_resource_database=sources / "message_resource.db",
                hardlink_database=sources / "hardlink.db",
                snapshot_id=context["snapshot_id"],
                snapshot_records=context["snapshot_records"],
                output_database=candidate / "media-links.sqlite",
                metadata=metadata,
            )
            selected_count = (
                association["unique_exact_source_file_count"]
                + min(
                    variant_sample_limit,
                    association["related_variant_candidate_count"],
                )
            )

            def progress(done: int, total: int, read_bytes: int) -> None:
                _write_status(
                    status_path,
                    operation_id=operation_id,
                    state="running",
                    phase="media_decode",
                    input_lock_id=context["input_lock"].name,
                    semantic_id=context["semantic"].name,
                    code_commit=code_commit,
                    started_at=started_at,
                    completed_files=done,
                    selected_files=total,
                    source_bytes_read=read_bytes,
                    artifact_id=artifact_id,
                )

            _write_status(
                status_path,
                operation_id=operation_id,
                state="running",
                phase="media_decode",
                input_lock_id=context["input_lock"].name,
                semantic_id=context["semantic"].name,
                code_commit=code_commit,
                started_at=started_at,
                completed_files=0,
                selected_files=selected_count,
                source_bytes_read=0,
                artifact_id=artifact_id,
            )
            _decode_selected_sources(
                database_path=candidate / "media-links.sqlite",
                source_records=source_records,
                snapshot_root=context["snapshot"],
                artifact_candidate=candidate,
                variant_sample_limit=variant_sample_limit,
                rate_limit_bps=io_rate_limit_bps,
                status_callback=progress,
            )
            connection = sqlite3.connect(candidate / "media-links.sqlite")
            try:
                decode = _decode_summary(connection)
            finally:
                connection.close()
            contract = {
                "schema_version": 1,
                "media_link_contract": MEDIA_LINK_CONTRACT,
                "association_chain": [
                    "semantic_exact_resource_link",
                    "opaque_locator_token",
                    "unique_image_hardlink_filename",
                    "unique_snapshot_manifest_payload",
                ],
                "decode_policy": (
                    "all_exact_files_plus_deterministic_h_suffix_sample"
                ),
                "variant_sample_limit": variant_sample_limit,
                "video_payload_read": False,
                "original_role_verified": False,
                "raw_path_published": False,
            }
            summary = {
                "schema_version": 1,
                "artifact_kind": "media_link_projection",
                "artifact_id": artifact_id,
                "media_link_contract": MEDIA_LINK_CONTRACT,
                "verifier_version": MEDIA_LINK_VERIFIER_VERSION,
                "operation_id": operation_id,
                "created_at": _now(),
                **metadata,
                **association,
                **decode,
                "variant_sample_limit": variant_sample_limit,
                "original_role_verified": False,
                "thumbnail_role_rule": (
                    "h_suffix_plus_verified_dimension_comparison"
                ),
                "video_content_read": False,
                "media_payload_recovery_complete": False,
                "cross_snapshot_stable_media_identity": False,
                "resource_isolation": (
                    "rate_limited_source_read_local_projection_build"
                ),
                "io_rate_limit_bps": io_rate_limit_bps,
            }
            write_json(candidate / "media-link-contract.json", contract)
            write_json(candidate / "media-link-summary.json", summary)
            manifest_sha256 = build_and_verify_staging_manifest(staging)
            verify_staging_manifest(
                staging,
                expected_manifest_sha256=manifest_sha256,
            )
            published = publish_staging_directory(
                staging,
                destination,
                manifest_sha256=manifest_sha256,
            )
            shutil.rmtree(scratch)
            _write_status(
                status_path,
                operation_id=operation_id,
                state="success",
                phase="published",
                input_lock_id=context["input_lock"].name,
                semantic_id=context["semantic"].name,
                code_commit=code_commit,
                started_at=started_at,
                completed_files=selected_count,
                selected_files=selected_count,
                source_bytes_read=decode["decode_selected_source_bytes"],
                artifact_id=artifact_id,
                manifest_sha256=manifest_sha256,
            )
            return published
        except Exception as exc:
            _write_status(
                status_path,
                operation_id=operation_id,
                state="failed",
                phase="failed",
                input_lock_id=context["input_lock"].name,
                semantic_id=context["semantic"].name,
                code_commit=code_commit,
                started_at=started_at,
                completed_files=0,
                selected_files=0,
                source_bytes_read=0,
                artifact_id=artifact_id,
                error_code=str(
                    getattr(exc, "code", "unclassified_error")
                ),
            )
            raise


def _read_projection(
    artifact: Path,
) -> tuple[
    Path,
    str,
    dict[str, dict[str, Any]],
    dict[str, Any],
    dict[str, Any],
]:
    root, manifest, records = _control_only_artifact(
        artifact,
        code="media_projection_invalid",
        public_message="WP-21-R3 projection 控制文件无效",
    )
    if not CONTROL_PAYLOADS <= records.keys():
        _fail(
            "media_projection_scope_invalid",
            "WP-21-R3 projection 缺少控制 payload",
        )
    summary, _ = read_manifest_bound_canonical_json(
        root / "media-link-summary.json",
        records["media-link-summary.json"],
        code="media_projection_summary_invalid",
        public_message="WP-21-R3 projection summary 无效",
    )
    contract, _ = read_manifest_bound_canonical_json(
        root / "media-link-contract.json",
        records["media-link-contract.json"],
        code="media_projection_contract_invalid",
        public_message="WP-21-R3 projection contract 无效",
    )
    if (
        not isinstance(summary, dict)
        or summary.get("artifact_id") != root.name
        or summary.get("media_link_contract") != MEDIA_LINK_CONTRACT
        or not isinstance(contract, dict)
        or contract.get("media_link_contract") != MEDIA_LINK_CONTRACT
        or contract.get("video_payload_read") is not False
        or contract.get("original_role_verified") is not False
    ):
        _fail(
            "media_projection_binding_invalid",
            "WP-21-R3 projection binding 无效",
        )
    return root, manifest, records, summary, contract


def media_link_projection_bindings(artifact: Path) -> dict[str, str]:
    root, manifest, _records, summary, _contract = _read_projection(artifact)
    return {
        "media_link_projection_id": root.name,
        "media_link_projection_manifest_sha256": manifest,
        "input_lock_id": str(summary["input_lock_id"]),
        "archive_version_id": str(summary["archive_version_id"]),
        "archive_version_manifest_sha256": str(
            summary["archive_version_manifest_sha256"]
        ),
    }


def _association_digest(connection: sqlite3.Connection) -> str:
    digest = hashlib.sha256()
    queries = (
        """
        SELECT file_id,association_basis,source_sha256,source_size,
               source_path_digest,filename_claim
        FROM source_files ORDER BY file_id
        """,
        """
        SELECT snapshot_local_message_id,resource_occurrence_id,match_basis,
               resource_message_id,locator_digest,association_status,
               hardlink_type,exact_file_id,related_variant_count,
               original_role_verified
        FROM message_media_links
        ORDER BY snapshot_local_message_id,resource_occurrence_id
        """,
        """
        SELECT resource_occurrence_id,file_id,association_basis
        FROM link_variants ORDER BY resource_occurrence_id,file_id
        """,
    )
    for query in queries:
        for row in connection.execute(query):
            digest.update(canonical_json(list(row)))
            digest.update(b"\n")
    return digest.hexdigest()


def _verify_manifest_file(
    path: Path,
    record: dict[str, Any],
    *,
    code: str,
    message: str,
) -> Path:
    target = resolve_safe_path(path, code=code, public_message=message)
    digest = hashlib.sha256()
    try:
        with target.open("rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise OSError("payload is not regular")
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
            after_handle = os.fstat(stream.fileno())
        after_path = target.lstat()
    except OSError as exc:
        raise RealDiscoveryError(code, message) from exc
    identity = (before.st_size, before.st_mtime_ns, before.st_ino)
    if (
        identity
        != (
            after_handle.st_size,
            after_handle.st_mtime_ns,
            after_handle.st_ino,
        )
        or identity
        != (
            after_path.st_size,
            after_path.st_mtime_ns,
            after_path.st_ino,
        )
        or before.st_size != record.get("size")
        or before.st_mtime_ns != record.get("mtime_ns")
        or digest.hexdigest() != record.get("sha256")
    ):
        _fail(code, message)
    return target


def _verify_decoded_objects(
    root: Path,
    records: dict[str, dict[str, Any]],
    connection: sqlite3.Connection,
) -> None:
    expected_objects: set[str] = set()
    for (
        decoded_sha256,
        decoded_size,
        width,
        height,
        image_format,
    ) in connection.execute(
        """
        SELECT DISTINCT decoded_sha256,decoded_size,width,height,
                        encoded_format
        FROM source_files
        WHERE decode_state='decoded_static_image'
        ORDER BY decoded_sha256
        """
    ):
        validate_sha256(decoded_sha256, field="decoded_sha256")
        relative_path = f"objects/{decoded_sha256[:2]}/{decoded_sha256}"
        record = records.get(relative_path)
        if (
            not isinstance(record, dict)
            or record.get("sha256") != decoded_sha256
            or record.get("size") != decoded_size
        ):
            _fail(
                "media_decoded_object_binding_invalid",
                "WP-21-R3 派生媒体对象绑定错误",
            )
        path = _verify_manifest_file(
            root / relative_path,
            record,
            code="media_decoded_object_unsafe",
            message="WP-21-R3 派生媒体对象与 Manifest 不一致",
        )
        try:
            with Image.open(path) as image:
                image.verify()
            with Image.open(path) as image:
                image.load()
                observed_size = image.size
                observed_format = (image.format or "").lower()
        except (OSError, ValueError, UnidentifiedImageError):
            _fail(
                "media_decoded_object_invalid",
                "WP-21-R3 派生媒体对象解码校验失败",
            )
        if (
            observed_size != (width, height)
            or observed_format != image_format
        ):
            _fail(
                "media_decoded_object_invalid",
                "WP-21-R3 派生媒体对象元数据不一致",
            )
        expected_objects.add(relative_path)
    actual_objects = {
        name for name in records if name.startswith("objects/")
    }
    if actual_objects != expected_objects:
        _fail(
            "media_decoded_object_scope_invalid",
            "WP-21-R3 派生媒体对象范围不闭合",
        )


def verify_media_link_projection(
    artifact: Path,
    *,
    input_locks_root: Path,
    materializations_root: Path,
    snapshots_root: Path,
    archive_versions_root: Path,
    semantic_runtime_root: Path,
    local_scratch_root: Path,
    io_rate_limit_bps: int | None = DEFAULT_IO_RATE_LIMIT_BPS,
) -> dict[str, Any]:
    root, manifest, records, summary, contract = _read_projection(artifact)
    context = _source_context(
        input_lock=Path(input_locks_root) / summary["input_lock_id"],
        semantic_artifact=(
            Path(archive_versions_root) / summary["archive_version_id"]
        ),
        materializations_root=materializations_root,
        snapshots_root=snapshots_root,
        expected_semantic_manifest_sha256=summary[
            "archive_version_manifest_sha256"
        ],
        semantic_runtime_root=semantic_runtime_root,
    )
    for key, expected in (
        ("input_lock_manifest_sha256", context["input_lock_manifest_sha256"]),
        ("snapshot_id", context["snapshot_id"]),
        ("snapshot_manifest_sha256", context["snapshot_manifest_sha256"]),
        (
            "materialization_manifest_sha256",
            context["materialization_manifest_sha256"],
        ),
        ("archive_version_id", context["semantic"].name),
        (
            "archive_version_manifest_sha256",
            context["semantic_manifest_sha256"],
        ),
    ):
        if summary.get(key) != expected:
            _fail(
                "media_projection_source_binding_invalid",
                "WP-21-R3 projection 来源绑定错误",
            )
    scratch_parent = prepare_derived_root(
        local_scratch_root,
        forbidden_roots=(
            root,
            context["snapshot"],
            context["materialization"],
            context["semantic"],
        ),
    )
    scratch = scratch_parent / f"verify-{root.name}"
    if os.path.lexists(scratch):
        _fail(
            "media_verifier_scratch_exists",
            "WP-21-R3 verifier scratch 已存在",
        )
    scratch.mkdir()
    sources = scratch / "sources"
    try:
        _copy_sources(
            context,
            sources,
            rate_limit_bps=io_rate_limit_bps,
        )
        semantic_cache = prepare_local_query_cache(
            context["semantic"],
            Path(semantic_runtime_root) / "query-cache",
            rate_limit_bps=io_rate_limit_bps,
        )
        metadata = {
            "media_link_contract": MEDIA_LINK_CONTRACT,
            "artifact_id": root.name,
            "input_lock_id": context["input_lock"].name,
            "input_lock_manifest_sha256": context[
                "input_lock_manifest_sha256"
            ],
            "snapshot_id": context["snapshot_id"],
            "snapshot_manifest_sha256": context[
                "snapshot_manifest_sha256"
            ],
            "materialization_manifest_sha256": context[
                "materialization_manifest_sha256"
            ],
            "archive_version_id": context["semantic"].name,
            "archive_version_manifest_sha256": context[
                "semantic_manifest_sha256"
            ],
            "code_commit": str(summary["code_commit"]),
        }
        expected_association, _ = build_media_link_database(
            semantic_database=semantic_cache,
            message_resource_database=sources / "message_resource.db",
            hardlink_database=sources / "hardlink.db",
            snapshot_id=context["snapshot_id"],
            snapshot_records=context["snapshot_records"],
            output_database=scratch / "expected.sqlite",
            metadata=metadata,
        )
        published_database = _verify_manifest_file(
            root / "media-links.sqlite",
            records["media-links.sqlite"],
            code="media_projection_database_invalid",
            message="WP-21-R3 projection SQLite 与 Manifest 不一致",
        )
        published = _open_readonly(published_database)
        expected = _open_readonly(scratch / "expected.sqlite")
        try:
            if (
                published.execute("PRAGMA integrity_check").fetchone()[0]
                != "ok"
                or _association_digest(published)
                != _association_digest(expected)
                or any(
                    summary.get(key) != value
                    for key, value in expected_association.items()
                )
            ):
                _fail(
                    "media_projection_verification_failed",
                    "WP-21-R3 projection 独立重算不一致",
                )
            decode = _decode_summary(published)
            if any(summary.get(key) != value for key, value in decode.items()):
                _fail(
                    "media_projection_summary_mismatch",
                    "WP-21-R3 projection decode 汇总不一致",
                )
            _verify_decoded_objects(root, records, published)
        finally:
            published.close()
            expected.close()
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return {
        **summary,
        "manifest_sha256": manifest,
        "verifier_conclusion": "success",
        "verifier_version": MEDIA_LINK_VERIFIER_VERSION,
        "contract": contract["media_link_contract"],
    }


def mark_media_link_projection_verified(
    runtime_root: Path,
    *,
    artifact_id: str,
    manifest_sha256: str,
) -> None:
    receipts = Path(runtime_root) / "verified"
    receipts.mkdir(parents=True, exist_ok=True)
    write_json(
        receipts / f"{artifact_id}.json",
        {
            "schema_version": 1,
            "artifact_id": artifact_id,
            "manifest_sha256": manifest_sha256,
            "state": "verified",
            "verifier_conclusion": "success",
            "verifier_version": MEDIA_LINK_VERIFIER_VERSION,
            "verified_at": _now(),
        },
    )


def activate_media_link_projection(
    artifact: Path,
    *,
    runtime_root: Path,
    active_pointer: Path,
) -> dict[str, str]:
    root, manifest, _records, summary, _contract = _read_projection(artifact)
    receipt_path = (
        Path(runtime_root) / "verified" / f"{root.name}.json"
    )
    try:
        receipt = json.loads(receipt_path.read_bytes())
    except (OSError, json.JSONDecodeError) as exc:
        raise RealDiscoveryError(
            "media_projection_not_verified",
            "WP-21-R3 projection 未独立验证",
        ) from exc
    if (
        not isinstance(receipt, dict)
        or receipt.get("artifact_id") != root.name
        or receipt.get("manifest_sha256") != manifest
        or receipt.get("verifier_conclusion") != "success"
    ):
        _fail(
            "media_projection_not_verified",
            "WP-21-R3 projection verifier receipt 无效",
        )
    pointer = {
        "schema_version": 1,
        "media_link_projection_id": root.name,
        "media_link_projection_manifest_sha256": manifest,
        "archive_version_id": summary["archive_version_id"],
        "archive_version_manifest_sha256": summary[
            "archive_version_manifest_sha256"
        ],
    }
    destination = Path(active_pointer)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".tmp")
    if os.path.lexists(temporary):
        temporary.unlink()
    write_json(temporary, pointer)
    os.replace(temporary, destination)
    return {
        "media_link_projection_id": root.name,
        "media_link_projection_manifest_sha256": manifest,
    }


def read_active_media_link_projection(
    projections_root: Path,
    *,
    runtime_root: Path,
    active_pointer: Path,
    archive_version_id: str,
    archive_version_manifest_sha256: str,
) -> Path:
    try:
        pointer = json.loads(Path(active_pointer).read_bytes())
    except (OSError, json.JSONDecodeError) as exc:
        raise RealDiscoveryError(
            "active_media_projection_invalid",
            "WP-21-R3 active media projection pointer 无效",
        ) from exc
    if not isinstance(pointer, dict):
        _fail(
            "active_media_projection_invalid",
            "WP-21-R3 active media projection pointer 无效",
        )
    artifact_id = pointer.get("media_link_projection_id")
    manifest = pointer.get("media_link_projection_manifest_sha256")
    if (
        not isinstance(artifact_id, str)
        or not isinstance(manifest, str)
        or pointer.get("archive_version_id") != archive_version_id
        or pointer.get("archive_version_manifest_sha256")
        != archive_version_manifest_sha256
    ):
        _fail(
            "active_media_projection_invalid",
            "WP-21-R3 active media projection binding 无效",
        )
    root, actual_manifest, _records, summary, _contract = _read_projection(
        Path(projections_root) / artifact_id
    )
    receipt_path = (
        Path(runtime_root) / "verified" / f"{artifact_id}.json"
    )
    try:
        receipt = json.loads(receipt_path.read_bytes())
    except (OSError, json.JSONDecodeError) as exc:
        raise RealDiscoveryError(
            "active_media_projection_invalid",
            "WP-21-R3 active media projection 未验证",
        ) from exc
    if (
        actual_manifest != manifest
        or summary.get("archive_version_id") != archive_version_id
        or summary.get("archive_version_manifest_sha256")
        != archive_version_manifest_sha256
        or receipt.get("artifact_id") != artifact_id
        or receipt.get("manifest_sha256") != manifest
        or receipt.get("verifier_conclusion") != "success"
    ):
        _fail(
            "active_media_projection_invalid",
            "WP-21-R3 active media projection verifier binding 无效",
        )
    return root


def run_media_link_query(
    artifact: Path,
    *,
    message_id: str,
) -> dict[str, Any]:
    if not isinstance(message_id, str) or not message_id or len(message_id) > 180:
        _fail(
            "media_link_query_invalid",
            "WP-21-R3 media query 请求无效",
        )
    root, _manifest, records, _summary, _contract = _read_projection(artifact)
    database = _verify_manifest_file(
        root / "media-links.sqlite",
        records["media-links.sqlite"],
        code="media_projection_database_invalid",
        message="WP-21-R3 projection SQLite 与 Manifest 不一致",
    )
    connection = _open_readonly(database)
    try:
        rows = [
            dict(row)
            for row in connection.execute(
                """
                SELECT link.resource_occurrence_id,
                       link.association_status,
                       link.related_variant_count,
                       file.decode_state,file.encoded_format,
                       file.decoded_sha256,file.width,file.height,
                       file.role_state,
                       link.original_role_verified
                FROM message_media_links link
                LEFT JOIN source_files file
                  ON file.file_id=link.exact_file_id
                WHERE link.snapshot_local_message_id=?
                ORDER BY link.resource_occurrence_id
                """,
                (message_id,),
            )
        ]
        for row in rows:
            digest = row.get("decoded_sha256")
            row["media_url"] = (
                f"/media/{digest}" if isinstance(digest, str) else None
            )
            row.pop("decoded_sha256", None)
        return {
            "schema_version": 1,
            "mode": "media_link",
            "result_count": len(rows),
            "results": rows,
            "original_role_verified": False,
            "video_content_read": False,
        }
    finally:
        connection.close()


def resolve_media_object(
    artifact: Path,
    object_sha256: str,
) -> tuple[Path, str]:
    try:
        validate_sha256(object_sha256, field="object_sha256")
    except ValueError as exc:
        raise RealDiscoveryError(
            "media_object_invalid",
            "WP-21-R3 media object ID 无效",
        ) from exc
    root, _manifest, records, _summary, _contract = _read_projection(artifact)
    database = _verify_manifest_file(
        root / "media-links.sqlite",
        records["media-links.sqlite"],
        code="media_projection_database_invalid",
        message="WP-21-R3 projection SQLite 与 Manifest 不一致",
    )
    connection = _open_readonly(database)
    try:
        row = connection.execute(
            """
            SELECT encoded_format FROM source_files
            WHERE decoded_sha256=?
              AND decode_state='decoded_static_image'
            LIMIT 1
            """,
            (object_sha256,),
        ).fetchone()
    finally:
        connection.close()
    if row is None:
        _fail("media_object_missing", "WP-21-R3 media object 不存在")
    relative_path = f"objects/{object_sha256[:2]}/{object_sha256}"
    record = records.get(relative_path)
    if not isinstance(record, dict):
        _fail("media_object_missing", "WP-21-R3 media object 不存在")
    path = _verify_manifest_file(
        root / relative_path,
        record,
        code="media_object_unsafe",
        message="WP-21-R3 media object 与 Manifest 不一致",
    )
    content_type = {
        "jpeg": "image/jpeg",
        "png": "image/png",
        "gif": "image/gif",
        "webp": "image/webp",
    }.get(str(row[0]))
    if content_type is None:
        _fail("media_object_invalid", "WP-21-R3 media object 格式无效")
    return path, content_type
