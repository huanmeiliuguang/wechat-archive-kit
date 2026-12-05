"""DPAPI keyring and Schema-only verification for official Backup.db."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

from sqlcipher3 import dbapi2 as sqlcipher

from wechat_archive.analysis.real_artifact import (
    RealDiscoveryError,
    build_and_verify_staging_manifest,
    canonical_json,
    ensure_no_reparse_components,
    parse_canonical_json,
    publish_staging_directory,
    read_manifest_bound_canonical_json,
    verified_artifact,
    verify_staging_manifest,
    write_json,
)
from wechat_archive.capture.manifest import CaptureError, is_reparse_point
from wechat_archive.experiments.legacy_backup import (
    PAGE_SIZE,
    normalize_legacy_passphrase,
    validate_legacy_page1_hmac,
)
from wechat_archive.experiments.official_backup_key import (
    INTAKE_ID_PATTERN,
    MAX_CANDIDATES,
    MAX_PROCESSES,
    MAX_TOTAL_PRIVATE_BYTES,
    REVIEWED_CLIENT_VERSION,
    REVIEWED_DLL_SHA256,
    REVIEWED_EXE_SHA256,
    SOURCE_ID_PATTERN,
    MutableSecret,
    OfficialBackupKeyError,
    ProcessTarget,
    ScanCounters,
    _bind_intake,
    _GlobalObservationLock,
    _reject_sensitive_output,
    _safe_output_root,
    _stable_first_page,
    _stable_sha256,
    _validate_code_commit,
    _validate_fixed_binaries,
    _validate_hash,
    _validate_id,
    acquire_process_key,
    enumerate_process_targets,
)
from wechat_archive.security.keyring import (
    KeyringError,
    audit_file_acl,
    clear_mutable,
    protect_current_user,
    restrict_file_acl,
    unprotect_current_user,
)


SOURCE_TYPE = "official_backup"
KEYRING_ARTIFACT_KIND = "official_backup_keyring"
SCHEMA_ARTIFACT_KIND = "official_backup_schema"
KEYRING_ID_PATTERN = re.compile(
    r"^official-backup-keyring-[A-Za-z0-9][A-Za-z0-9._-]{0,119}$"
)
SCHEMA_ID_PATTERN = re.compile(
    r"^official-backup-schema-[A-Za-z0-9][A-Za-z0-9._-]{0,119}$"
)
KEY_EPOCH_PATTERN = re.compile(
    r"^official-epoch-[0-9a-f]{16}$"
)
SECURE_OPERATION_ID_PATTERN = re.compile(
    r"^wp31-k[45]-[A-Za-z0-9][A-Za-z0-9._-]{0,99}$"
)
MAX_KEYRING_BYTES = 64 * 1024
COPY_CHUNK_SIZE = 4 * 1024 * 1024
PROFILE = "legacy_4096_64000_hmac_sha1"
TRIPLET = {
    "database": "Backup.db",
    "wal": "Backup.db-wal",
    "shm": "Backup.db-shm",
}


class OfficialBackupSecureError(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


@dataclass(frozen=True)
class OfficialKeyringMetadata:
    schema_version: int
    protection: str
    source_id: str
    intake_artifact_id: str
    intake_manifest_sha256: str
    backup_db_sha256: str
    client_version: str
    weixin_exe_sha256: str
    weixin_dll_sha256: str
    keyring_id: str
    key_epoch_id: str
    created_at: str


def _convert_error(
    exc: Exception,
    *,
    code: str,
    public_message: str,
) -> OfficialBackupSecureError:
    return OfficialBackupSecureError(code, public_message)


def _validate_keyring_id(value: str) -> str:
    return _validate_id(value, KEYRING_ID_PATTERN, "keyring_id")


def _validate_schema_id(value: str) -> str:
    return _validate_id(value, SCHEMA_ID_PATTERN, "schema_id")


def _operation_directory(
    output_root: Path,
    *,
    operation_id: str,
    artifact_id: str,
    intake_id: str,
    code_commit: str,
    phase: str,
) -> Path:
    operation = output_root / "runtime" / operation_id
    if os.path.lexists(operation):
        raise OfficialBackupSecureError(
            "operation_id_conflict",
            "official backup secure operation ID 已存在",
        )
    try:
        operation.mkdir(parents=True)
        (operation / "stdout.log").write_bytes(b"")
        (operation / "stderr.log").write_bytes(b"")
        write_json(
            operation / "state.json",
            {
                "artifact_id": artifact_id,
                "code_commit": code_commit,
                "ended_at": None,
                "error_code": None,
                "intake_id": intake_id,
                "operation_id": operation_id,
                "phase": phase,
                "pid": os.getpid(),
                "schema_version": 1,
                "started_at": time.time_ns(),
                "state": "running",
                "stderr_file": "stderr.log",
                "stdout_file": "stdout.log",
            },
        )
    except (OSError, RealDiscoveryError) as exc:
        raise _convert_error(
            exc,
            code="operation_state_failed",
            public_message="official backup secure operation 状态无法落盘",
        ) from exc
    return operation


def _finish_operation(
    operation: Path,
    *,
    state: str,
    error_code: str | None,
    stdout_line: str,
) -> None:
    try:
        current = parse_canonical_json(
            (operation / "state.json").read_bytes(),
            code="operation_state_failed",
            public_message="official backup secure operation 状态无效",
        )
        if not isinstance(current, dict):
            raise OSError("invalid state")
        current["ended_at"] = time.time_ns()
        current["error_code"] = error_code
        current["state"] = state
        write_json(operation / "state.json", current)
        (operation / "stdout.log").write_text(
            stdout_line,
            encoding="utf-8",
            newline="\n",
        )
        (operation / "stderr.log").write_text(
            "" if error_code is None else f"error_code={error_code}\n",
            encoding="utf-8",
            newline="\n",
        )
    except (OSError, RealDiscoveryError) as exc:
        raise _convert_error(
            exc,
            code="operation_state_failed",
            public_message="official backup secure operation 状态无法落盘",
        ) from exc


def _safe_keyring_path(output: Path, keyring_id: str) -> Path:
    try:
        secrets = output / "secrets"
        secrets.mkdir(parents=True, exist_ok=True)
        secrets = ensure_no_reparse_components(
            secrets,
            code="keyring_path_unsafe",
            public_message="official backup keyring 路径不安全",
        ).resolve(strict=True)
        target = secrets / f"{keyring_id}.json.dpapi"
        ensure_no_reparse_components(
            target,
            code="keyring_path_unsafe",
            public_message="official backup keyring 路径不安全",
        )
    except (OSError, RealDiscoveryError) as exc:
        raise _convert_error(
            exc,
            code="keyring_path_unsafe",
            public_message="official backup keyring 路径不安全",
        ) from exc
    if os.path.lexists(target):
        raise OfficialBackupSecureError(
            "keyring_exists",
            "official backup keyring 已存在，拒绝覆盖",
        )
    return target


def _validate_keyring_outer(value: Any) -> dict[str, Any]:
    expected = {
        "backup_db_sha256",
        "ciphertext",
        "client_version",
        "created_at",
        "intake_artifact_id",
        "intake_manifest_sha256",
        "key_epoch_id",
        "keyring_id",
        "protection",
        "schema_version",
        "source_id",
        "weixin_dll_sha256",
        "weixin_exe_sha256",
    }
    if not isinstance(value, dict) or set(value) != expected:
        raise OfficialBackupSecureError(
            "keyring_schema_invalid",
            "official backup keyring Schema 无效",
        )
    if (
        value["schema_version"] != 1
        or value["protection"] != "windows-dpapi-current-user"
        or value["client_version"] != REVIEWED_CLIENT_VERSION
    ):
        raise OfficialBackupSecureError(
            "keyring_schema_invalid",
            "official backup keyring Schema 无效",
        )
    for field in (
        "backup_db_sha256",
        "intake_manifest_sha256",
        "weixin_dll_sha256",
        "weixin_exe_sha256",
    ):
        _validate_hash(value[field], field)
    _validate_id(value["source_id"], SOURCE_ID_PATTERN, "source_id")
    _validate_id(
        value["intake_artifact_id"],
        INTAKE_ID_PATTERN,
        "intake_id",
    )
    _validate_keyring_id(value["keyring_id"])
    if (
        not isinstance(value["key_epoch_id"], str)
        or KEY_EPOCH_PATTERN.fullmatch(value["key_epoch_id"]) is None
        or not isinstance(value["created_at"], str)
        or not value["created_at"]
        or not isinstance(value["ciphertext"], str)
        or not value["ciphertext"]
        or len(value["ciphertext"]) > MAX_KEYRING_BYTES
    ):
        raise OfficialBackupSecureError(
            "keyring_metadata_invalid",
            "official backup keyring 元数据无效",
        )
    return value


def _metadata_from_outer(outer: dict[str, Any]) -> OfficialKeyringMetadata:
    return OfficialKeyringMetadata(
        **{
            field: outer[field]
            for field in OfficialKeyringMetadata.__dataclass_fields__
        }
    )


def save_official_keyring(
    path: Path,
    key: MutableSecret,
    *,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    backup_db_sha256: str,
    keyring_id: str,
    key_epoch_id: str,
    client_version: str,
    exe_sha256: str,
    dll_sha256: str,
) -> OfficialKeyringMetadata:
    if len(key.value) != 32:
        raise OfficialBackupSecureError(
            "key_length_invalid",
            "official backup key 长度无效",
        )
    normalize_legacy_passphrase(key.value)
    target = Path(path)
    if os.path.lexists(target):
        raise OfficialBackupSecureError(
            "keyring_exists",
            "official backup keyring 已存在，拒绝覆盖",
        )
    ciphertext = bytearray()
    temporary = target.with_name(
        f".{target.name}.{uuid.uuid4().hex}.pending"
    )
    try:
        ciphertext = protect_current_user(key.value)
        outer = {
            "backup_db_sha256": backup_db_sha256,
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
            "client_version": client_version,
            "created_at": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ",
                time.gmtime(),
            ),
            "intake_artifact_id": intake_id,
            "intake_manifest_sha256": intake_manifest_sha256,
            "key_epoch_id": key_epoch_id,
            "keyring_id": keyring_id,
            "protection": "windows-dpapi-current-user",
            "schema_version": 1,
            "source_id": source_id,
            "weixin_dll_sha256": dll_sha256,
            "weixin_exe_sha256": exe_sha256,
        }
        _validate_keyring_outer(outer)
        with temporary.open("xb") as stream:
            stream.write(canonical_json(outer))
            stream.flush()
            os.fsync(stream.fileno())
        restrict_file_acl(temporary)
        metadata, round_trip = load_official_keyring(temporary)
        try:
            if round_trip.value != key.value:
                raise OfficialBackupSecureError(
                    "keyring_round_trip_mismatch",
                    "official backup keyring DPAPI 回读不一致",
                )
        finally:
            round_trip.clear()
        # Windows rename is atomic and refuses an existing destination, so an
        # unrelated keyring can never be silently replaced after the last check.
        os.rename(temporary, target)
        audit_file_acl(target)
        return metadata
    except OfficialBackupSecureError:
        raise
    except (KeyringError, OSError, ValueError) as exc:
        raise _convert_error(
            exc,
            code="keyring_write_failed",
            public_message="official backup keyring 写入或验证失败",
        ) from exc
    finally:
        clear_mutable(ciphertext)
        if temporary.exists():
            try:
                temporary.unlink()
            except OSError:
                pass


def load_official_keyring(
    path: Path,
) -> tuple[OfficialKeyringMetadata, MutableSecret]:
    target = Path(path)
    ciphertext = bytearray()
    try:
        safe = ensure_no_reparse_components(
            target,
            code="keyring_path_unsafe",
            public_message="official backup keyring 路径不安全",
        ).resolve(strict=True)
        if (
            is_reparse_point(safe)
            or not stat.S_ISREG(safe.lstat().st_mode)
            or safe.stat().st_size > MAX_KEYRING_BYTES
        ):
            raise OSError("unsafe keyring")
        audit_file_acl(safe)
        with safe.open("rb") as stream:
            before = os.fstat(stream.fileno())
            raw = stream.read()
            after = os.fstat(stream.fileno())
        if (
            before.st_size,
            before.st_mtime_ns,
            before.st_ino,
        ) != (
            after.st_size,
            after.st_mtime_ns,
            after.st_ino,
        ):
            raise OSError("unstable keyring")
        outer = _validate_keyring_outer(
            parse_canonical_json(
                raw,
                code="keyring_invalid",
                public_message="official backup keyring 无效",
            )
        )
        ciphertext = bytearray(
            base64.b64decode(outer["ciphertext"], validate=True)
        )
        plaintext = unprotect_current_user(ciphertext)
        normalize_legacy_passphrase(plaintext)
        return _metadata_from_outer(outer), MutableSecret(plaintext)
    except OfficialBackupSecureError:
        raise
    except (
        KeyringError,
        OSError,
        RealDiscoveryError,
        ValueError,
    ) as exc:
        raise _convert_error(
            exc,
            code="keyring_read_failed",
            public_message="official backup keyring 无法读取或验证",
        ) from exc
    finally:
        clear_mutable(ciphertext)


def _validate_keyring_binding(
    metadata: OfficialKeyringMetadata,
    *,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    database_sha256: str,
) -> None:
    if (
        metadata.source_id != source_id
        or metadata.intake_artifact_id != intake_id
        or metadata.intake_manifest_sha256 != intake_manifest_sha256
        or metadata.keyring_id != keyring_id
        or metadata.backup_db_sha256 != database_sha256
        or metadata.client_version != REVIEWED_CLIENT_VERSION
        or metadata.weixin_exe_sha256 != REVIEWED_EXE_SHA256
        or metadata.weixin_dll_sha256 != REVIEWED_DLL_SHA256
    ):
        raise OfficialBackupSecureError(
            "keyring_binding_mismatch",
            "official backup keyring 与输入绑定不一致",
        )


def _read_staging_report(
    staging: Path,
    name: str,
) -> tuple[dict[str, Any], bytes]:
    path = staging / name
    try:
        if is_reparse_point(path) or not stat.S_ISREG(path.lstat().st_mode):
            raise OSError("unsafe report")
        raw = path.read_bytes()
        value = parse_canonical_json(
            raw,
            code="report_invalid",
            public_message="official backup secure report 无效",
        )
    except (OSError, RealDiscoveryError) as exc:
        raise _convert_error(
            exc,
            code="report_invalid",
            public_message="official backup secure report 无效",
        ) from exc
    if not isinstance(value, dict):
        raise OfficialBackupSecureError(
            "report_invalid",
            "official backup secure report 无效",
        )
    return value, raw


def _validate_keyring_report(
    report: Any,
    *,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
) -> dict[str, Any]:
    expected_keys = {
        "artifact_kind",
        "client",
        "code_commit",
        "coverage",
        "intake_artifact_id",
        "intake_manifest_sha256",
        "key_epoch_id",
        "keyring_id",
        "oracle",
        "result",
        "scan",
        "schema_version",
        "source_id",
        "source_type",
    }
    if not isinstance(report, dict) or set(report) != expected_keys:
        raise OfficialBackupSecureError(
            "report_schema_invalid",
            "official backup keyring report 字段无效",
        )
    if (
        report["schema_version"] != 1
        or report["artifact_kind"] != KEYRING_ARTIFACT_KIND
        or report["source_type"] != SOURCE_TYPE
        or report["source_id"] != source_id
        or report["intake_artifact_id"] != intake_id
        or report["intake_manifest_sha256"] != intake_manifest_sha256
        or report["keyring_id"] != keyring_id
    ):
        raise OfficialBackupSecureError(
            "source_binding_mismatch",
            "official backup keyring report 输入绑定错误",
        )
    _validate_code_commit(report["code_commit"])
    if (
        not isinstance(report["key_epoch_id"], str)
        or KEY_EPOCH_PATTERN.fullmatch(report["key_epoch_id"]) is None
        or report["client"]
        != {
            "binary_hashes_verified": True,
            "client_version": REVIEWED_CLIENT_VERSION,
            "process_identity_verified": True,
            "weixin_dll_sha256": REVIEWED_DLL_SHA256,
            "weixin_exe_sha256": REVIEWED_EXE_SHA256,
        }
        or report["coverage"]
        != {
            "business_rows_read": False,
            "full_backup_snapshot_verified": False,
            "key_persisted": True,
            "log_payload_read": False,
            "media_payload_read": False,
            "memory_dump_created": False,
            "process_memory_written": False,
            "schema_read": False,
            "semantic_interpretation": "none",
            "text_payload_read": False,
        }
        or report["result"]
        != {
            "dpapi_round_trip_verified": True,
            "key_status": "available_dpapi_current_user",
            "page_hmac_match": True,
            "restricted_acl_verified": True,
        }
    ):
        raise OfficialBackupSecureError(
            "report_claim_invalid",
            "official backup keyring report 声明无效",
        )
    oracle = report["oracle"]
    if (
        not isinstance(oracle, dict)
        or set(oracle)
        != {
            "backup_db_sha256",
            "historical_profile",
            "page_bytes",
        }
        or oracle["historical_profile"] != PROFILE
        or oracle["page_bytes"] != PAGE_SIZE
    ):
        raise OfficialBackupSecureError(
            "report_oracle_invalid",
            "official backup keyring oracle 无效",
        )
    _validate_hash(oracle["backup_db_sha256"], "backup_db_sha256")
    scan = report["scan"]
    scan_keys = {
        "bytes_read",
        "duplicate_candidates",
        "enumerated_private_bytes",
        "hex_records",
        "oracle_candidates",
        "process_count",
        "region_count",
        "verified_matches",
    }
    if (
        not isinstance(scan, dict)
        or set(scan) != scan_keys
        or any(type(scan[key]) is not int or scan[key] < 0 for key in scan_keys)
        or scan["verified_matches"] != 1
        or not 1 <= scan["process_count"] <= MAX_PROCESSES
        or scan["enumerated_private_bytes"] > MAX_TOTAL_PRIVATE_BYTES
        or scan["bytes_read"] > scan["enumerated_private_bytes"]
        or scan["oracle_candidates"] > MAX_CANDIDATES
        or scan["oracle_candidates"] + scan["duplicate_candidates"]
        > scan["hex_records"]
    ):
        raise OfficialBackupSecureError(
            "report_scan_invalid",
            "official backup keyring scan 计数无效",
        )
    _reject_sensitive_output(report)
    return report


def acquire_official_backup_keyring(
    *,
    intake_root: Path,
    output_root: Path,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    operation_id: str,
    code_commit: str,
    client_version: str,
    exe_path: Path,
    dll_path: Path,
    expected_exe_sha256: str,
    expected_dll_sha256: str,
    target_provider: Callable[[Path], Sequence[ProcessTarget]] = (
        enumerate_process_targets
    ),
    key_acquirer: Callable[
        [Sequence[ProcessTarget], bytes | bytearray, ScanCounters],
        MutableSecret,
    ] = acquire_process_key,
) -> dict[str, Any]:
    source_id = _validate_id(source_id, SOURCE_ID_PATTERN, "source_id")
    intake_id = _validate_id(intake_id, INTAKE_ID_PATTERN, "intake_id")
    keyring_id = _validate_keyring_id(keyring_id)
    operation_id = _validate_id(
        operation_id,
        SECURE_OPERATION_ID_PATTERN,
        "operation_id",
    )
    intake_manifest_sha256 = _validate_hash(
        intake_manifest_sha256,
        "intake_manifest_sha256",
    )
    code_commit = _validate_code_commit(code_commit)
    if (
        client_version != REVIEWED_CLIENT_VERSION
        or expected_exe_sha256 != REVIEWED_EXE_SHA256
        or expected_dll_sha256 != REVIEWED_DLL_SHA256
    ):
        raise OfficialBackupSecureError(
            "unreviewed_client_profile",
            "微信客户端版本或 hash 不在 K4 方向审查范围",
        )
    output = _safe_output_root(output_root, intake_root)
    staging = output / "staging" / keyring_id
    destination = output / "derived" / keyring_id
    if os.path.lexists(staging) or os.path.lexists(destination):
        raise OfficialBackupSecureError(
            "keyring_id_conflict",
            "official backup keyring artifact ID 已存在",
        )
    keyring_path = _safe_keyring_path(output, keyring_id)
    operation = _operation_directory(
        output,
        operation_id=operation_id,
        artifact_id=keyring_id,
        intake_id=intake_id,
        code_commit=code_commit,
        phase="keyring_acquire",
    )
    page: MutableSecret | None = None
    key: MutableSecret | None = None
    try:
        with _GlobalObservationLock():
            database, intake_report = _bind_intake(
                intake_root=intake_root,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
            )
            exe, _ = _validate_fixed_binaries(
                exe_path=exe_path,
                dll_path=dll_path,
                expected_exe_sha256=expected_exe_sha256,
                expected_dll_sha256=expected_dll_sha256,
            )
            page = _stable_first_page(database)
            targets = tuple(target_provider(exe))
            counters = ScanCounters()
            key = key_acquirer(targets, page.value, counters)
            if (
                counters.processes != len(targets)
                or counters.verified_matches != 1
                or not validate_legacy_page1_hmac(page.value, key.value)
            ):
                raise OfficialBackupSecureError(
                    "key_acquisition_invalid",
                    "official backup key 获取结果未通过唯一页 HMAC 验证",
                )
            database_sha256 = intake_report["database_triplet"]["members"][
                "database"
            ]["sha256"]
            epoch = f"official-epoch-{uuid.uuid4().hex[:16]}"
            metadata = save_official_keyring(
                keyring_path,
                key,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                backup_db_sha256=database_sha256,
                keyring_id=keyring_id,
                key_epoch_id=epoch,
                client_version=client_version,
                exe_sha256=expected_exe_sha256,
                dll_sha256=expected_dll_sha256,
            )
            report = {
                "artifact_kind": KEYRING_ARTIFACT_KIND,
                "client": {
                    "binary_hashes_verified": True,
                    "client_version": client_version,
                    "process_identity_verified": True,
                    "weixin_dll_sha256": expected_dll_sha256,
                    "weixin_exe_sha256": expected_exe_sha256,
                },
                "code_commit": code_commit,
                "coverage": {
                    "business_rows_read": False,
                    "full_backup_snapshot_verified": False,
                    "key_persisted": True,
                    "log_payload_read": False,
                    "media_payload_read": False,
                    "memory_dump_created": False,
                    "process_memory_written": False,
                    "schema_read": False,
                    "semantic_interpretation": "none",
                    "text_payload_read": False,
                },
                "intake_artifact_id": intake_id,
                "intake_manifest_sha256": intake_manifest_sha256,
                "key_epoch_id": metadata.key_epoch_id,
                "keyring_id": keyring_id,
                "oracle": {
                    "backup_db_sha256": database_sha256,
                    "historical_profile": PROFILE,
                    "page_bytes": PAGE_SIZE,
                },
                "result": {
                    "dpapi_round_trip_verified": True,
                    "key_status": "available_dpapi_current_user",
                    "page_hmac_match": True,
                    "restricted_acl_verified": True,
                },
                "scan": {
                    "bytes_read": counters.bytes_read,
                    "duplicate_candidates": counters.duplicate_candidates,
                    "enumerated_private_bytes": (
                        counters.enumerated_private_bytes
                    ),
                    "hex_records": counters.hex_records,
                    "oracle_candidates": counters.oracle_candidates,
                    "process_count": counters.processes,
                    "region_count": counters.regions,
                    "verified_matches": counters.verified_matches,
                },
                "schema_version": 1,
                "source_id": source_id,
                "source_type": SOURCE_TYPE,
            }
            _validate_keyring_report(
                report,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_id=keyring_id,
            )
            staging.mkdir(parents=True)
            write_json(staging / "keyring-report.json", report)
        _finish_operation(
            operation,
            state="staging_ready",
            error_code=None,
            stdout_line=(
                f"keyring_id={keyring_id} "
                "key_status=available_dpapi_current_user "
                "page_hmac_match=true staging_ready=true published=false\n"
            ),
        )
        return {
            "keyring_id": keyring_id,
            "key_status": "available_dpapi_current_user",
            "page_hmac_match": True,
            "published": False,
            "staging_ready": True,
        }
    except (OfficialBackupKeyError, OfficialBackupSecureError) as exc:
        code = getattr(exc, "code", "keyring_acquisition_failed")
        _finish_operation(
            operation,
            state="failed",
            error_code=code,
            stdout_line="",
        )
        if isinstance(exc, OfficialBackupSecureError):
            raise
        raise _convert_error(
            exc,
            code=code,
            public_message=exc.public_message,
        ) from exc
    except Exception as exc:
        _finish_operation(
            operation,
            state="failed",
            error_code="unclassified_keyring_failure",
            stdout_line="",
        )
        raise _convert_error(
            exc,
            code="unclassified_keyring_failure",
            public_message="official backup keyring 未分类失败，已去敏停止",
        ) from exc
    finally:
        if key is not None:
            key.clear()
        if page is not None:
            page.clear()


def verify_and_publish_official_backup_keyring(
    *,
    intake_root: Path,
    output_root: Path,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    operation_id: str,
    code_commit: str,
    exe_path: Path,
    dll_path: Path,
) -> dict[str, Any]:
    source_id = _validate_id(source_id, SOURCE_ID_PATTERN, "source_id")
    intake_id = _validate_id(intake_id, INTAKE_ID_PATTERN, "intake_id")
    keyring_id = _validate_keyring_id(keyring_id)
    operation_id = _validate_id(
        operation_id,
        SECURE_OPERATION_ID_PATTERN,
        "operation_id",
    )
    intake_manifest_sha256 = _validate_hash(
        intake_manifest_sha256,
        "intake_manifest_sha256",
    )
    code_commit = _validate_code_commit(code_commit)
    output = _safe_output_root(output_root, intake_root)
    staging = output / "staging" / keyring_id
    destination = output / "derived" / keyring_id
    operation = _operation_directory(
        output,
        operation_id=operation_id,
        artifact_id=keyring_id,
        intake_id=intake_id,
        code_commit=code_commit,
        phase="keyring_verify",
    )
    key: MutableSecret | None = None
    page: MutableSecret | None = None
    try:
        with _GlobalObservationLock():
            report, report_raw = _read_staging_report(
                staging,
                "keyring-report.json",
            )
            report = _validate_keyring_report(
                report,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_id=keyring_id,
            )
            if {
                entry.name for entry in os.scandir(staging)
            } != {"keyring-report.json"}:
                raise OfficialBackupSecureError(
                    "staging_membership_mismatch",
                    "official backup keyring staging 成员不闭合",
                )
            database, intake_report = _bind_intake(
                intake_root=intake_root,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
            )
            _validate_fixed_binaries(
                exe_path=exe_path,
                dll_path=dll_path,
                expected_exe_sha256=REVIEWED_EXE_SHA256,
                expected_dll_sha256=REVIEWED_DLL_SHA256,
            )
            metadata, key = load_official_keyring(
                output / "secrets" / f"{keyring_id}.json.dpapi"
            )
            database_sha256 = intake_report["database_triplet"]["members"][
                "database"
            ]["sha256"]
            _validate_keyring_binding(
                metadata,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_id=keyring_id,
                database_sha256=database_sha256,
            )
            page = _stable_first_page(database)
            if not validate_legacy_page1_hmac(page.value, key.value):
                raise OfficialBackupSecureError(
                    "keyring_page_hmac_mismatch",
                    "official backup keyring 未通过独立页 HMAC 复核",
                )
            receipt = {
                "intake_artifact_id": intake_id,
                "intake_manifest_sha256": intake_manifest_sha256,
                "keyring_id": keyring_id,
                "keyring_report_sha256": hashlib.sha256(
                    report_raw
                ).hexdigest(),
                "result": "success",
                "schema_version": 1,
                "verifier_code_commit": code_commit,
            }
            _reject_sensitive_output(receipt)
            write_json(staging / "verification-receipt.json", receipt)
            manifest_sha256 = build_and_verify_staging_manifest(staging)
            verify_staging_manifest(
                staging,
                expected_manifest_sha256=manifest_sha256,
            )
            destination.parent.mkdir(parents=True, exist_ok=True)
            publish_staging_directory(
                staging,
                destination,
                manifest_sha256=manifest_sha256,
            )
        _finish_operation(
            operation,
            state="verified_published",
            error_code=None,
            stdout_line=(
                f"keyring_id={keyring_id} "
                f"manifest_sha256={manifest_sha256} "
                "verifier_result=success published=true\n"
            ),
        )
        return {
            "keyring_id": keyring_id,
            "key_status": report["result"]["key_status"],
            "manifest_sha256": manifest_sha256,
            "published": True,
            "verifier_result": "success",
        }
    except (OfficialBackupKeyError, OfficialBackupSecureError) as exc:
        code = getattr(exc, "code", "keyring_verification_failed")
        _finish_operation(
            operation,
            state="failed",
            error_code=code,
            stdout_line="",
        )
        if isinstance(exc, OfficialBackupSecureError):
            raise
        raise _convert_error(
            exc,
            code=code,
            public_message=exc.public_message,
        ) from exc
    except (CaptureError, KeyringError, OSError, RealDiscoveryError) as exc:
        for name in ("COMPLETE", "manifest.json", "verification-receipt.json"):
            try:
                (staging / name).unlink(missing_ok=True)
            except OSError:
                pass
        _finish_operation(
            operation,
            state="failed",
            error_code="keyring_verification_failed",
            stdout_line="",
        )
        raise _convert_error(
            exc,
            code="keyring_verification_failed",
            public_message="official backup keyring 独立验证失败",
        ) from exc
    finally:
        if key is not None:
            key.clear()
        if page is not None:
            page.clear()


def _triplet_members(
    intake_root: Path,
    intake_report: dict[str, Any],
) -> list[tuple[str, Path, int, str]]:
    result: list[tuple[str, Path, int, str]] = []
    try:
        members = intake_report["database_triplet"]["members"]
        root = intake_root.resolve(strict=True) / "copies"
        for category, name in TRIPLET.items():
            record = members[category]
            if record["present"] is True:
                result.append(
                    (
                        name,
                        root / name,
                        record["size"],
                        record["sha256"],
                    )
                )
    except (KeyError, OSError, TypeError) as exc:
        raise _convert_error(
            exc,
            code="intake_triplet_invalid",
            public_message="official backup intake triplet 无效",
        ) from exc
    if not result or result[0][0] != "Backup.db":
        raise OfficialBackupSecureError(
            "intake_triplet_invalid",
            "official backup intake triplet 无效",
        )
    return result


def _copy_triplet_to_scratch(
    *,
    intake_root: Path,
    intake_report: dict[str, Any],
    scratch: Path,
) -> dict[str, dict[str, Any]]:
    if os.path.lexists(scratch):
        raise OfficialBackupSecureError(
            "scratch_conflict",
            "official backup Schema scratch 已存在",
        )
    try:
        scratch.mkdir(parents=True)
        scratch = ensure_no_reparse_components(
            scratch,
            code="scratch_unsafe",
            public_message="official backup Schema scratch 不安全",
        ).resolve(strict=True)
    except (OSError, RealDiscoveryError) as exc:
        raise _convert_error(
            exc,
            code="scratch_create_failed",
            public_message="official backup Schema scratch 无法创建",
        ) from exc
    result: dict[str, dict[str, Any]] = {}
    for name, source, expected_size, expected_sha in _triplet_members(
        intake_root,
        intake_report,
    ):
        target = scratch / name
        digest = hashlib.sha256()
        try:
            safe_source = ensure_no_reparse_components(
                source,
                code="intake_triplet_unsafe",
                public_message="official backup intake triplet 路径不安全",
            ).resolve(strict=True)
            if (
                is_reparse_point(safe_source)
                or not stat.S_ISREG(safe_source.lstat().st_mode)
            ):
                raise OSError("unsafe source")
            with safe_source.open("rb") as input_stream:
                before = os.fstat(input_stream.fileno())
                with target.open("xb") as output_stream:
                    while True:
                        chunk = input_stream.read(COPY_CHUNK_SIZE)
                        if not chunk:
                            break
                        digest.update(chunk)
                        output_stream.write(chunk)
                    output_stream.flush()
                    os.fsync(output_stream.fileno())
                ensure_no_reparse_components(
                    target,
                    code="scratch_unsafe",
                    public_message="official backup Schema scratch 不安全",
                )
                after = os.fstat(input_stream.fileno())
            current = safe_source.lstat()
        except (OSError, RealDiscoveryError) as exc:
            raise _convert_error(
                exc,
                code="triplet_copy_failed",
                public_message="official backup triplet 私有复制失败",
            ) from exc
        identity = (before.st_size, before.st_mtime_ns, before.st_ino)
        if (
            identity
            != (after.st_size, after.st_mtime_ns, after.st_ino)
            or identity
            != (current.st_size, current.st_mtime_ns, current.st_ino)
            or before.st_size != expected_size
            or digest.hexdigest() != expected_sha
            or _stable_sha256(target) != expected_sha
        ):
            raise OfficialBackupSecureError(
                "triplet_copy_mismatch",
                "official backup triplet 私有复制不一致",
            )
        result[name] = {
            "sha256": expected_sha,
            "size": expected_size,
        }
    return result


def _configure_legacy_sqlcipher(
    connection: Any,
    key: MutableSecret,
) -> None:
    passphrase = normalize_legacy_passphrase(key.value).decode("ascii")
    connection.execute(f"PRAGMA key = '{passphrase}'")
    connection.execute("PRAGMA kdf_iter = 64000")
    connection.execute("PRAGMA cipher_page_size = 4096")
    connection.execute("PRAGMA cipher_hmac_algorithm = HMAC_SHA1")
    connection.execute("PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA1")
    connection.execute("PRAGMA query_only = ON")


def _safe_identifier(value: Any, *, field: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 512
        or any(ord(character) < 32 for character in value)
        or any(token in value.casefold() for token in ("wxid_", "file://"))
        or "\\" in value
        or "/" in value
        or ":" in value
    ):
        raise OfficialBackupSecureError(
            "schema_identifier_unsafe",
            f"official backup Schema {field} 包含不允许输出的内容",
        )
    return value


def _quoted_identifier(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def _read_schema_only(
    database: Path,
    key: MutableSecret,
) -> dict[str, Any]:
    connection: Any = None
    try:
        connection = sqlcipher.connect(str(database))
        _configure_legacy_sqlcipher(connection, key)
        cipher_rows = connection.execute(
            "PRAGMA cipher_integrity_check"
        ).fetchall()
        if cipher_rows != []:
            raise OfficialBackupSecureError(
                "cipher_integrity_failed",
                "Backup.db SQLCipher 完整性检查失败",
            )
        integrity_rows = connection.execute(
            "PRAGMA integrity_check"
        ).fetchall()
        if integrity_rows != [("ok",)]:
            raise OfficialBackupSecureError(
                "sqlite_integrity_failed",
                "Backup.db SQLite 完整性检查失败",
            )
        master_rows = connection.execute(
            "SELECT type,name,tbl_name,sql "
            "FROM sqlite_master ORDER BY type,name,tbl_name"
        ).fetchall()
        objects: list[dict[str, Any]] = []
        total_columns = 0
        total_foreign_keys = 0
        total_index_refs = 0
        for object_type, name, table_name, ddl in master_rows:
            object_type = _safe_identifier(
                object_type,
                field="object_type",
            )
            if object_type not in {"table", "index", "view", "trigger"}:
                raise OfficialBackupSecureError(
                    "schema_object_type_invalid",
                    "official backup Schema object type 无效",
                )
            name = _safe_identifier(name, field="name")
            table_name = _safe_identifier(
                table_name,
                field="table_name",
            )
            if ddl is not None and not isinstance(ddl, str):
                raise OfficialBackupSecureError(
                    "schema_ddl_invalid",
                    "official backup Schema DDL 类型无效",
                )
            record: dict[str, Any] = {
                "ddl_present": ddl is not None,
                "ddl_sha256": (
                    hashlib.sha256(ddl.encode("utf-8")).hexdigest()
                    if isinstance(ddl, str)
                    else None
                ),
                "name": name,
                "table_name": table_name,
                "type": object_type,
            }
            if object_type in {"table", "view"}:
                columns = connection.execute(
                    f"PRAGMA table_xinfo({_quoted_identifier(name)})"
                ).fetchall()
                column_records: list[dict[str, Any]] = []
                for (
                    cid,
                    column_name,
                    declared_type,
                    not_null,
                    default_value,
                    primary_key,
                    hidden,
                ) in columns:
                    column_records.append(
                        {
                            "cid": int(cid),
                            "default_present": default_value is not None,
                            "hidden": int(hidden),
                            "name": _safe_identifier(
                                column_name,
                                field="column_name",
                            ),
                            "not_null": bool(not_null),
                            "primary_key_ordinal": int(primary_key),
                            "type": (
                                _safe_identifier(
                                    declared_type,
                                    field="declared_type",
                                )
                                if declared_type
                                else ""
                            ),
                        }
                    )
                foreign_keys = connection.execute(
                    f"PRAGMA foreign_key_list({_quoted_identifier(name)})"
                ).fetchall()
                indexes = connection.execute(
                    f"PRAGMA index_list({_quoted_identifier(name)})"
                ).fetchall()
                record["columns"] = column_records
                record["foreign_key_count"] = len(foreign_keys)
                record["index_reference_count"] = len(indexes)
                total_columns += len(column_records)
                total_foreign_keys += len(foreign_keys)
                total_index_refs += len(indexes)
            objects.append(record)
        type_counts = {
            item: sum(record["type"] == item for record in objects)
            for item in ("index", "table", "trigger", "view")
        }
        return {
            "counts": {
                "column_count": total_columns,
                "foreign_key_count": total_foreign_keys,
                "index_count": type_counts["index"],
                "index_reference_count": total_index_refs,
                "object_count": len(objects),
                "table_count": type_counts["table"],
                "trigger_count": type_counts["trigger"],
                "view_count": type_counts["view"],
            },
            "objects": objects,
        }
    except OfficialBackupSecureError:
        raise
    except (sqlcipher.DatabaseError, UnicodeError, ValueError) as exc:
        raise _convert_error(
            exc,
            code="sqlcipher_open_failed",
            public_message=(
                "Backup.db 无法按已审查的历史 SQLCipher profile 完整打开"
            ),
        ) from exc
    finally:
        if connection is not None:
            connection.close()


def _validate_schema_report(
    report: Any,
    *,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
) -> dict[str, Any]:
    expected = {
        "artifact_kind",
        "code_commit",
        "coverage",
        "integrity",
        "intake_artifact_id",
        "intake_manifest_sha256",
        "key_epoch_id",
        "keyring_id",
        "schema",
        "schema_artifact_id",
        "schema_version",
        "source_id",
        "source_type",
        "triplet",
    }
    if not isinstance(report, dict) or set(report) != expected:
        raise OfficialBackupSecureError(
            "schema_report_invalid",
            "official backup Schema report 字段无效",
        )
    if (
        report["schema_version"] != 1
        or report["artifact_kind"] != SCHEMA_ARTIFACT_KIND
        or report["source_type"] != SOURCE_TYPE
        or report["source_id"] != source_id
        or report["intake_artifact_id"] != intake_id
        or report["intake_manifest_sha256"] != intake_manifest_sha256
        or report["keyring_id"] != keyring_id
        or report["schema_artifact_id"] != schema_id
    ):
        raise OfficialBackupSecureError(
            "source_binding_mismatch",
            "official backup Schema report 输入绑定错误",
        )
    _validate_code_commit(report["code_commit"])
    if (
        not isinstance(report["key_epoch_id"], str)
        or KEY_EPOCH_PATTERN.fullmatch(report["key_epoch_id"]) is None
        or report["coverage"]
        != {
            "business_rows_read": False,
            "full_backup_snapshot_verified": False,
            "log_payload_read": False,
            "media_payload_read": False,
            "plaintext_database_exported": False,
            "schema_read": True,
            "semantic_interpretation": "none",
            "text_payload_read": False,
        }
        or report["integrity"]
        != {
            "cipher_integrity_check": "success",
            "historical_profile": PROFILE,
            "page_hmac_match": True,
            "schema_read": True,
            "sqlite_integrity_check": "ok",
        }
    ):
        raise OfficialBackupSecureError(
            "schema_claim_invalid",
            "official backup Schema report 声明无效",
        )
    triplet = report["triplet"]
    if (
        not isinstance(triplet, dict)
        or set(triplet)
        != {"member_count", "members", "source_stable", "total_bytes"}
        or triplet["source_stable"] is not True
        or type(triplet["member_count"]) is not int
        or type(triplet["total_bytes"]) is not int
        or not isinstance(triplet["members"], dict)
        or triplet["member_count"] != len(triplet["members"])
        or triplet["total_bytes"]
        != sum(item["size"] for item in triplet["members"].values())
    ):
        raise OfficialBackupSecureError(
            "schema_triplet_invalid",
            "official backup Schema triplet 计数不闭合",
        )
    for name, record in triplet["members"].items():
        if name not in TRIPLET.values() or set(record) != {"sha256", "size"}:
            raise OfficialBackupSecureError(
                "schema_triplet_invalid",
                "official backup Schema triplet 成员无效",
            )
        _validate_hash(record["sha256"], "triplet_sha256")
        if type(record["size"]) is not int or record["size"] < 0:
            raise OfficialBackupSecureError(
                "schema_triplet_invalid",
                "official backup Schema triplet 成员无效",
            )
    schema = report["schema"]
    count_keys = {
        "column_count",
        "foreign_key_count",
        "index_count",
        "index_reference_count",
        "object_count",
        "table_count",
        "trigger_count",
        "view_count",
    }
    if (
        not isinstance(schema, dict)
        or set(schema) != {"counts", "objects"}
        or not isinstance(schema["objects"], list)
        or not isinstance(schema["counts"], dict)
        or set(schema["counts"]) != count_keys
        or any(
            type(schema["counts"][field]) is not int
            or schema["counts"][field] < 0
            for field in count_keys
        )
        or schema["counts"].get("object_count") != len(schema["objects"])
    ):
        raise OfficialBackupSecureError(
            "schema_inventory_invalid",
            "official backup Schema inventory 无效",
        )
    recomputed_types = {
        item: sum(
            isinstance(record, dict) and record.get("type") == item
            for record in schema["objects"]
        )
        for item in ("index", "table", "trigger", "view")
    }
    recomputed_columns = 0
    recomputed_foreign_keys = 0
    recomputed_index_references = 0
    for record in schema["objects"]:
        if not isinstance(record, dict):
            raise OfficialBackupSecureError(
                "schema_inventory_invalid",
                "official backup Schema inventory 无效",
            )
        object_type = record.get("type")
        common_keys = {
            "ddl_present",
            "ddl_sha256",
            "name",
            "table_name",
            "type",
        }
        expected_record_keys = (
            common_keys
            | {"columns", "foreign_key_count", "index_reference_count"}
            if object_type in {"table", "view"}
            else common_keys
        )
        if (
            set(record) != expected_record_keys
            or object_type not in {"index", "table", "trigger", "view"}
            or type(record["ddl_present"]) is not bool
            or (
                record["ddl_sha256"] is not None
                and _validate_hash(record["ddl_sha256"], "ddl_sha256")
                != record["ddl_sha256"]
            )
            or record["ddl_present"]
            != (record["ddl_sha256"] is not None)
        ):
            raise OfficialBackupSecureError(
                "schema_inventory_invalid",
                "official backup Schema inventory 无效",
            )
        _safe_identifier(record["name"], field="name")
        _safe_identifier(record["table_name"], field="table_name")
        if object_type in {"table", "view"}:
            if (
                not isinstance(record["columns"], list)
                or type(record["foreign_key_count"]) is not int
                or record["foreign_key_count"] < 0
                or type(record["index_reference_count"]) is not int
                or record["index_reference_count"] < 0
            ):
                raise OfficialBackupSecureError(
                    "schema_inventory_invalid",
                    "official backup Schema inventory 无效",
                )
            for column in record["columns"]:
                if (
                    not isinstance(column, dict)
                    or set(column)
                    != {
                        "cid",
                        "default_present",
                        "hidden",
                        "name",
                        "not_null",
                        "primary_key_ordinal",
                        "type",
                    }
                    or type(column["cid"]) is not int
                    or type(column["default_present"]) is not bool
                    or type(column["hidden"]) is not int
                    or type(column["not_null"]) is not bool
                    or type(column["primary_key_ordinal"]) is not int
                    or not isinstance(column["type"], str)
                ):
                    raise OfficialBackupSecureError(
                        "schema_inventory_invalid",
                        "official backup Schema inventory 无效",
                    )
                _safe_identifier(column["name"], field="column_name")
                if column["type"]:
                    _safe_identifier(
                        column["type"],
                        field="declared_type",
                    )
            recomputed_columns += len(record["columns"])
            recomputed_foreign_keys += record["foreign_key_count"]
            recomputed_index_references += record[
                "index_reference_count"
            ]
    if schema["counts"] != {
        "column_count": recomputed_columns,
        "foreign_key_count": recomputed_foreign_keys,
        "index_count": recomputed_types["index"],
        "index_reference_count": recomputed_index_references,
        "object_count": len(schema["objects"]),
        "table_count": recomputed_types["table"],
        "trigger_count": recomputed_types["trigger"],
        "view_count": recomputed_types["view"],
    }:
        raise OfficialBackupSecureError(
            "schema_inventory_invalid",
            "official backup Schema inventory 计数不闭合",
        )
    _reject_sensitive_output(report)
    return report


def _schema_report(
    *,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    code_commit: str,
    key_epoch_id: str,
    triplet: dict[str, dict[str, Any]],
    schema: dict[str, Any],
) -> dict[str, Any]:
    report = {
        "artifact_kind": SCHEMA_ARTIFACT_KIND,
        "code_commit": code_commit,
        "coverage": {
            "business_rows_read": False,
            "full_backup_snapshot_verified": False,
            "log_payload_read": False,
            "media_payload_read": False,
            "plaintext_database_exported": False,
            "schema_read": True,
            "semantic_interpretation": "none",
            "text_payload_read": False,
        },
        "integrity": {
            "cipher_integrity_check": "success",
            "historical_profile": PROFILE,
            "page_hmac_match": True,
            "schema_read": True,
            "sqlite_integrity_check": "ok",
        },
        "intake_artifact_id": intake_id,
        "intake_manifest_sha256": intake_manifest_sha256,
        "key_epoch_id": key_epoch_id,
        "keyring_id": keyring_id,
        "schema": schema,
        "schema_artifact_id": schema_id,
        "schema_version": 1,
        "source_id": source_id,
        "source_type": SOURCE_TYPE,
        "triplet": {
            "member_count": len(triplet),
            "members": triplet,
            "source_stable": True,
            "total_bytes": sum(item["size"] for item in triplet.values()),
        },
    }
    return _validate_schema_report(
        report,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_id=keyring_id,
        schema_id=schema_id,
    )


def _run_schema_analysis(
    *,
    intake_root: Path,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_path: Path,
    keyring_id: str,
    schema_id: str,
    code_commit: str,
    scratch: Path,
) -> dict[str, Any]:
    database, intake_report = _bind_intake(
        intake_root=intake_root,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
    )
    database_sha256 = intake_report["database_triplet"]["members"][
        "database"
    ]["sha256"]
    metadata, key = load_official_keyring(keyring_path)
    page: MutableSecret | None = None
    try:
        _validate_keyring_binding(
            metadata,
            source_id=source_id,
            intake_id=intake_id,
            intake_manifest_sha256=intake_manifest_sha256,
            keyring_id=keyring_id,
            database_sha256=database_sha256,
        )
        page = _stable_first_page(database)
        if not validate_legacy_page1_hmac(page.value, key.value):
            raise OfficialBackupSecureError(
                "keyring_page_hmac_mismatch",
                "official backup keyring 未通过页 HMAC 复核",
            )
        triplet = _copy_triplet_to_scratch(
            intake_root=intake_root,
            intake_report=intake_report,
            scratch=scratch,
        )
        schema = _read_schema_only(scratch / "Backup.db", key)
        for _name, source, expected_size, expected_sha in _triplet_members(
            intake_root,
            intake_report,
        ):
            if (
                source.stat().st_size != expected_size
                or _stable_sha256(source) != expected_sha
            ):
                raise OfficialBackupSecureError(
                    "intake_source_changed",
                    "official backup intake triplet 在 Schema 期间发生变化",
                )
        return _schema_report(
            source_id=source_id,
            intake_id=intake_id,
            intake_manifest_sha256=intake_manifest_sha256,
            keyring_id=keyring_id,
            schema_id=schema_id,
            code_commit=code_commit,
            key_epoch_id=metadata.key_epoch_id,
            triplet=triplet,
            schema=schema,
        )
    finally:
        key.clear()
        if page is not None:
            page.clear()


def create_official_backup_schema(
    *,
    intake_root: Path,
    output_root: Path,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_path: Path,
    keyring_id: str,
    schema_id: str,
    operation_id: str,
    code_commit: str,
) -> dict[str, Any]:
    source_id = _validate_id(source_id, SOURCE_ID_PATTERN, "source_id")
    intake_id = _validate_id(intake_id, INTAKE_ID_PATTERN, "intake_id")
    keyring_id = _validate_keyring_id(keyring_id)
    schema_id = _validate_schema_id(schema_id)
    operation_id = _validate_id(
        operation_id,
        SECURE_OPERATION_ID_PATTERN,
        "operation_id",
    )
    intake_manifest_sha256 = _validate_hash(
        intake_manifest_sha256,
        "intake_manifest_sha256",
    )
    code_commit = _validate_code_commit(code_commit)
    output = _safe_output_root(output_root, intake_root)
    staging = output / "staging" / schema_id
    destination = output / "derived" / schema_id
    if os.path.lexists(staging) or os.path.lexists(destination):
        raise OfficialBackupSecureError(
            "schema_id_conflict",
            "official backup Schema artifact ID 已存在",
        )
    operation = _operation_directory(
        output,
        operation_id=operation_id,
        artifact_id=schema_id,
        intake_id=intake_id,
        code_commit=code_commit,
        phase="schema_create",
    )
    try:
        with _GlobalObservationLock():
            report = _run_schema_analysis(
                intake_root=intake_root,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_path=keyring_path,
                keyring_id=keyring_id,
                schema_id=schema_id,
                code_commit=code_commit,
                scratch=output / "scratch" / operation_id,
            )
            staging.mkdir(parents=True)
            write_json(staging / "schema-report.json", report)
        _finish_operation(
            operation,
            state="staging_ready",
            error_code=None,
            stdout_line=(
                f"schema_artifact_id={schema_id} schema_read=true "
                "business_rows_read=false staging_ready=true published=false\n"
            ),
        )
        return {
            "schema_artifact_id": schema_id,
            "schema_read": True,
            "business_rows_read": False,
            "staging_ready": True,
            "published": False,
        }
    except (OfficialBackupKeyError, OfficialBackupSecureError) as exc:
        code = getattr(exc, "code", "schema_create_failed")
        _finish_operation(
            operation,
            state="failed",
            error_code=code,
            stdout_line="",
        )
        if isinstance(exc, OfficialBackupSecureError):
            raise
        raise _convert_error(
            exc,
            code=code,
            public_message=exc.public_message,
        ) from exc
    except Exception as exc:
        _finish_operation(
            operation,
            state="failed",
            error_code="unclassified_schema_failure",
            stdout_line="",
        )
        raise _convert_error(
            exc,
            code="unclassified_schema_failure",
            public_message="official backup Schema 未分类失败，已去敏停止",
        ) from exc


def verify_and_publish_official_backup_schema(
    *,
    intake_root: Path,
    output_root: Path,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_path: Path,
    keyring_id: str,
    schema_id: str,
    operation_id: str,
    code_commit: str,
) -> dict[str, Any]:
    source_id = _validate_id(source_id, SOURCE_ID_PATTERN, "source_id")
    intake_id = _validate_id(intake_id, INTAKE_ID_PATTERN, "intake_id")
    keyring_id = _validate_keyring_id(keyring_id)
    schema_id = _validate_schema_id(schema_id)
    operation_id = _validate_id(
        operation_id,
        SECURE_OPERATION_ID_PATTERN,
        "operation_id",
    )
    intake_manifest_sha256 = _validate_hash(
        intake_manifest_sha256,
        "intake_manifest_sha256",
    )
    code_commit = _validate_code_commit(code_commit)
    output = _safe_output_root(output_root, intake_root)
    staging = output / "staging" / schema_id
    destination = output / "derived" / schema_id
    operation = _operation_directory(
        output,
        operation_id=operation_id,
        artifact_id=schema_id,
        intake_id=intake_id,
        code_commit=code_commit,
        phase="schema_verify",
    )
    try:
        with _GlobalObservationLock():
            report, report_raw = _read_staging_report(
                staging,
                "schema-report.json",
            )
            report = _validate_schema_report(
                report,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_id=keyring_id,
                schema_id=schema_id,
            )
            if {
                entry.name for entry in os.scandir(staging)
            } != {"schema-report.json"}:
                raise OfficialBackupSecureError(
                    "staging_membership_mismatch",
                    "official backup Schema staging 成员不闭合",
                )
            independently_recomputed = _run_schema_analysis(
                intake_root=intake_root,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_path=keyring_path,
                keyring_id=keyring_id,
                schema_id=schema_id,
                code_commit=code_commit,
                scratch=output / "scratch" / operation_id,
            )
            if canonical_json(independently_recomputed) != report_raw:
                raise OfficialBackupSecureError(
                    "independent_schema_mismatch",
                    "official backup Schema 独立重算与 staging 不一致",
                )
            receipt = {
                "independent_recalculation": True,
                "intake_artifact_id": intake_id,
                "intake_manifest_sha256": intake_manifest_sha256,
                "keyring_id": keyring_id,
                "result": "success",
                "schema_artifact_id": schema_id,
                "schema_report_sha256": hashlib.sha256(
                    report_raw
                ).hexdigest(),
                "schema_version": 1,
                "verifier_code_commit": code_commit,
            }
            _reject_sensitive_output(receipt)
            write_json(staging / "verification-receipt.json", receipt)
            manifest_sha256 = build_and_verify_staging_manifest(staging)
            verify_staging_manifest(
                staging,
                expected_manifest_sha256=manifest_sha256,
            )
            destination.parent.mkdir(parents=True, exist_ok=True)
            publish_staging_directory(
                staging,
                destination,
                manifest_sha256=manifest_sha256,
            )
        _finish_operation(
            operation,
            state="verified_published",
            error_code=None,
            stdout_line=(
                f"schema_artifact_id={schema_id} "
                f"manifest_sha256={manifest_sha256} "
                "verifier_result=success published=true\n"
            ),
        )
        return {
            "manifest_sha256": manifest_sha256,
            "schema_artifact_id": schema_id,
            "schema_object_count": report["schema"]["counts"][
                "object_count"
            ],
            "published": True,
            "verifier_result": "success",
        }
    except (OfficialBackupKeyError, OfficialBackupSecureError) as exc:
        code = getattr(exc, "code", "schema_verification_failed")
        _finish_operation(
            operation,
            state="failed",
            error_code=code,
            stdout_line="",
        )
        if isinstance(exc, OfficialBackupSecureError):
            raise
        raise _convert_error(
            exc,
            code=code,
            public_message=exc.public_message,
        ) from exc
    except (CaptureError, KeyringError, OSError, RealDiscoveryError) as exc:
        for name in ("COMPLETE", "manifest.json", "verification-receipt.json"):
            try:
                (staging / name).unlink(missing_ok=True)
            except OSError:
                pass
        _finish_operation(
            operation,
            state="failed",
            error_code="schema_verification_failed",
            stdout_line="",
        )
        raise _convert_error(
            exc,
            code="schema_verification_failed",
            public_message="official backup Schema 独立验证失败",
        ) from exc


def verify_published_official_backup_secure_artifact(
    artifact: Path,
    *,
    artifact_kind: str,
    artifact_id: str,
    expected_source_id: str,
    expected_intake_id: str,
    expected_intake_manifest_sha256: str,
    expected_keyring_id: str,
    expected_manifest_sha256: str,
) -> dict[str, Any]:
    try:
        root, manifest_sha256, records = verified_artifact(artifact)
        if manifest_sha256 != expected_manifest_sha256:
            raise OSError("manifest mismatch")
        report_name = (
            "keyring-report.json"
            if artifact_kind == KEYRING_ARTIFACT_KIND
            else "schema-report.json"
        )
        report, report_raw = read_manifest_bound_canonical_json(
            root / report_name,
            records[report_name],
            code="report_invalid",
            public_message="official backup secure report 无效",
        )
        receipt, _ = read_manifest_bound_canonical_json(
            root / "verification-receipt.json",
            records["verification-receipt.json"],
            code="receipt_invalid",
            public_message="official backup secure receipt 无效",
        )
        if set(records) != {report_name, "verification-receipt.json"}:
            raise OSError("unexpected member")
    except (KeyError, OSError, RealDiscoveryError) as exc:
        raise _convert_error(
            exc,
            code="artifact_invalid",
            public_message="official backup secure artifact 无效",
        ) from exc
    if artifact_kind == KEYRING_ARTIFACT_KIND:
        _validate_keyring_report(
            report,
            source_id=expected_source_id,
            intake_id=expected_intake_id,
            intake_manifest_sha256=expected_intake_manifest_sha256,
            keyring_id=expected_keyring_id,
        )
        expected_report_id = report["keyring_id"]
        hash_field = "keyring_report_sha256"
        expected_receipt_keys = {
            "intake_artifact_id",
            "intake_manifest_sha256",
            "keyring_id",
            "keyring_report_sha256",
            "result",
            "schema_version",
            "verifier_code_commit",
        }
    elif artifact_kind == SCHEMA_ARTIFACT_KIND:
        _validate_schema_report(
            report,
            source_id=expected_source_id,
            intake_id=expected_intake_id,
            intake_manifest_sha256=expected_intake_manifest_sha256,
            keyring_id=expected_keyring_id,
            schema_id=artifact_id,
        )
        expected_report_id = report["schema_artifact_id"]
        hash_field = "schema_report_sha256"
        expected_receipt_keys = {
            "independent_recalculation",
            "intake_artifact_id",
            "intake_manifest_sha256",
            "keyring_id",
            "result",
            "schema_artifact_id",
            "schema_report_sha256",
            "schema_version",
            "verifier_code_commit",
        }
    else:
        raise OfficialBackupSecureError(
            "artifact_kind_invalid",
            "official backup secure artifact kind 无效",
        )
    if (
        expected_report_id != artifact_id
        or not isinstance(receipt, dict)
        or set(receipt) != expected_receipt_keys
        or receipt.get("schema_version") != 1
        or receipt.get("result") != "success"
        or receipt.get("intake_artifact_id") != expected_intake_id
        or receipt.get("intake_manifest_sha256")
        != expected_intake_manifest_sha256
        or receipt.get("keyring_id") != expected_keyring_id
        or receipt.get(hash_field)
        != hashlib.sha256(report_raw).hexdigest()
    ):
        raise OfficialBackupSecureError(
            "artifact_binding_invalid",
            "official backup secure artifact 绑定无效",
        )
    if artifact_kind == KEYRING_ARTIFACT_KIND:
        if receipt.get("keyring_id") != artifact_id:
            raise OfficialBackupSecureError(
                "artifact_binding_invalid",
                "official backup secure artifact 绑定无效",
            )
    elif (
        receipt.get("schema_artifact_id") != artifact_id
        or receipt.get("independent_recalculation") is not True
    ):
        raise OfficialBackupSecureError(
            "artifact_binding_invalid",
            "official backup secure artifact 绑定无效",
        )
    _validate_code_commit(receipt.get("verifier_code_commit"))
    _reject_sensitive_output(receipt)
    return {
        "artifact_id": artifact_id,
        "artifact_kind": artifact_kind,
        "manifest_sha256": manifest_sha256,
        "verifier_result": "success",
    }
