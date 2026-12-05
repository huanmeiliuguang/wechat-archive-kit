"""One-range TEXT format oracle for the official backup E2 path."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
import subprocess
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
from wechat_archive.experiments.official_backup_e1 import (
    MAX_PROTOBUF_MESSAGES,
    MAX_TEXT_CIPHERTEXT_BYTES,
    OfficialBackupE1Error,
    _bind_e1_inputs,
    _copy_exact_range,
    _count_conflicting_heavy_operations,
    _ensure_output_not_forbidden,
    _ensure_source_output_separate,
    _open_selection_database,
    _require_no_heavy_operation,
    _source_record,
    decrypt_legacy_segment,
)
from wechat_archive.experiments.official_backup_e2 import (
    SQLITE_MAX_INTEGER,
    TEXT_CONTAINER_PATTERN,
    TEXT_EXTENT_SELECTOR_SHA256,
    OfficialBackupE2Error,
    TextExtent,
    select_text_extent,
)
from wechat_archive.experiments.official_backup_e2_d2 import (
    PUBLIC_REPORT_NAME as D2_PUBLIC_REPORT_NAME,
    OfficialBackupE2D2Error,
    _remove_publication_controls,
    verify_published_official_backup_e2_locator_topology,
)
from wechat_archive.experiments.official_backup_key import (
    INTAKE_ID_PATTERN,
    SOURCE_ID_PATTERN,
    MutableSecret,
    OfficialBackupKeyError,
    _GlobalObservationLock,
    _reject_sensitive_output,
    _safe_output_root,
    _validate_code_commit,
    _validate_hash,
    _validate_id,
)
from wechat_archive.experiments.official_backup_secure import (
    KEYRING_ID_PATTERN,
    SCHEMA_ID_PATTERN,
    OfficialBackupSecureError,
    _finish_operation,
    _operation_directory,
)
from wechat_archive.security.keyring import (
    SYSTEM_SID,
    KeyringError,
    _current_user_sid,
    audit_file_acl,
    clear_mutable,
    restrict_file_acl,
)
from wechat_archive.sources.official_backup import (
    OfficialBackupError,
    _count_weixin_processes,
    _probe_conflicting_lock,
    _require_weixin_stopped,
    _safe_existing_directory,
    _same_topology,
    _scan_source,
    _topology_summary,
)


SOURCE_TYPE = "official_backup"
ARTIFACT_KIND = "official_backup_e2_text_format_sample"
P1_ID_PATTERN = re.compile(
    r"^official-backup-e2-text-format-sample-"
    r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}$"
)
OPERATION_ID_PATTERN = re.compile(
    r"^wp31-e2-p1-[A-Za-z0-9][A-Za-z0-9._-]{0,96}$"
)
D1_ID_PATTERN = re.compile(
    r"^official-backup-e1-locator-oracle-"
    r"[A-Za-z0-9][A-Za-z0-9._-]{0,103}$"
)
D2_ID_PATTERN = re.compile(
    r"^official-backup-e2-locator-topology-"
    r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}$"
)
PUBLIC_REPORT_NAME = "text-format-report.json"
PRIVATE_CIPHERTEXT_NAME = "text.cipher"
PRIVATE_PLAN_NAME = "plan.json"
PRIVATE_SOURCE_RECEIPT_NAME = "source-copy-receipt.json"
PRIVATE_MEMBERS = {
    PRIVATE_CIPHERTEXT_NAME,
    PRIVATE_PLAN_NAME,
    PRIVATE_SOURCE_RECEIPT_NAME,
}
PRIVATE_JSON_MAX_BYTES = 16 * 1024
PUBLIC_REPORT_MAX_BYTES = 64 * 1024
TOP_LEVEL_MAX_FIELDS = MAX_PROTOBUF_MESSAGES + 1024
MESSAGE_MAX_FIELDS = 4096
NESTED_MAX_FIELDS = 256
PRIVATE_COMMITMENT_DOMAIN = b"wechat-archive:e2-p1:private-evidence:v1\x00"
FORMAT_PROFILE = "aes_128_ecb_pkcs7_bak_chat_msg_list_proto2"


class OfficialBackupE2P1Error(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


@dataclass(frozen=True)
class StructuralValidation:
    message_count: int


def _convert_error(
    exc: Exception,
    *,
    code: str,
    public_message: str,
) -> OfficialBackupE2P1Error:
    return OfficialBackupE2P1Error(code, public_message)


def _convert_e1_error(exc: OfficialBackupE1Error) -> OfficialBackupE2P1Error:
    return OfficialBackupE2P1Error(
        exc.code,
        exc.public_message.replace("E1", "E2-P1"),
    )


def _validate_p1_id(value: str) -> str:
    return _validate_id(value, P1_ID_PATTERN, "p1_id")


def _validate_operation_id(value: str) -> str:
    return _validate_id(value, OPERATION_ID_PATTERN, "operation_id")


def _validate_d1_id(value: str) -> str:
    return _validate_id(value, D1_ID_PATTERN, "d1_id")


def _validate_d2_id(value: str) -> str:
    return _validate_id(value, D2_ID_PATTERN, "d2_id")


def _read_varint_structure(
    payload: memoryview,
    offset: int,
) -> tuple[int, int]:
    value = 0
    for index in range(10):
        if offset >= len(payload):
            raise OfficialBackupE2P1Error(
                "protobuf_truncated",
                "official backup E2-P1 protobuf 截断",
            )
        byte = payload[offset]
        offset += 1
        if index == 9 and byte > 1:
            raise OfficialBackupE2P1Error(
                "protobuf_varint_invalid",
                "official backup E2-P1 protobuf varint 无效",
            )
        value |= (byte & 0x7F) << (index * 7)
        if not byte & 0x80:
            return value, offset
    raise OfficialBackupE2P1Error(
        "protobuf_varint_invalid",
        "official backup E2-P1 protobuf varint 无效",
    )


def _parse_wire_fields_structure(
    payload: bytes | bytearray | memoryview,
    *,
    maximum_fields: int,
) -> tuple[tuple[int, int, Any], ...]:
    if type(maximum_fields) is not int or maximum_fields < 1:
        raise OfficialBackupE2P1Error(
            "protobuf_field_budget_invalid",
            "official backup E2-P1 protobuf field budget 无效",
        )
    data = memoryview(payload)
    offset = 0
    fields: list[tuple[int, int, Any]] = []
    while offset < len(data):
        tag, offset = _read_varint_structure(data, offset)
        field_number = tag >> 3
        wire_type = tag & 7
        if (
            field_number == 0
            or field_number > 0x1FFFFFFF
            or wire_type in {3, 4, 6, 7}
        ):
            raise OfficialBackupE2P1Error(
                "protobuf_wire_invalid",
                "official backup E2-P1 protobuf wire format 无效",
            )
        if wire_type == 0:
            value, offset = _read_varint_structure(data, offset)
        elif wire_type == 1:
            end = offset + 8
            if end > len(data):
                raise OfficialBackupE2P1Error(
                    "protobuf_truncated",
                    "official backup E2-P1 protobuf 截断",
                )
            value = data[offset:end]
            offset = end
        elif wire_type == 2:
            length, offset = _read_varint_structure(data, offset)
            end = offset + length
            if end < offset or end > len(data):
                raise OfficialBackupE2P1Error(
                    "protobuf_truncated",
                    "official backup E2-P1 protobuf 截断",
                )
            value = data[offset:end]
            offset = end
        elif wire_type == 5:
            end = offset + 4
            if end > len(data):
                raise OfficialBackupE2P1Error(
                    "protobuf_truncated",
                    "official backup E2-P1 protobuf 截断",
                )
            value = data[offset:end]
            offset = end
        else:  # pragma: no cover - guarded above
            raise AssertionError("unreachable")
        if len(fields) >= maximum_fields:
            raise OfficialBackupE2P1Error(
                "protobuf_field_budget_exceeded",
                "official backup E2-P1 protobuf field budget 超限",
            )
        fields.append((field_number, wire_type, value))
    return tuple(fields)


def _validate_builtin_string_structure(value: memoryview) -> None:
    fields = _parse_wire_fields_structure(
        value,
        maximum_fields=NESTED_MAX_FIELDS,
    )
    if any(number == 1 and wire_type != 2 for number, wire_type, _ in fields):
        raise OfficialBackupE2P1Error(
            "protobuf_nested_string_invalid",
            "official backup E2-P1 protobuf nested string 无效",
        )
    matches = [
        item
        for number, wire_type, item in fields
        if number == 1 and wire_type == 2
    ]
    if len(matches) > 1:
        raise OfficialBackupE2P1Error(
            "protobuf_nested_string_invalid",
            "official backup E2-P1 protobuf nested string 无效",
        )


def _validate_builtin_uint32_structure(value: memoryview) -> None:
    fields = _parse_wire_fields_structure(
        value,
        maximum_fields=NESTED_MAX_FIELDS,
    )
    number = _single_required_structure(fields, 1, 0)
    if number > 0xFFFFFFFF:
        raise OfficialBackupE2P1Error(
            "protobuf_uint32_invalid",
            "official backup E2-P1 protobuf uint32 无效",
        )


def _single_required_structure(
    fields: Sequence[tuple[int, int, Any]],
    field_number: int,
    wire_type: int,
) -> Any:
    occurrences = [
        (observed_wire_type, value)
        for number, observed_wire_type, value in fields
        if number == field_number
    ]
    if len(occurrences) != 1 or occurrences[0][0] != wire_type:
        raise OfficialBackupE2P1Error(
            "protobuf_required_field_invalid",
            "official backup E2-P1 protobuf required field 无效",
        )
    return occurrences[0][1]


def validate_bak_chat_msg_list_structure(
    plaintext: bytes | bytearray | memoryview,
) -> StructuralValidation:
    """Validate protobuf structure without decoding or returning field values."""

    try:
        fields = _parse_wire_fields_structure(
            plaintext,
            maximum_fields=TOP_LEVEL_MAX_FIELDS,
        )
        count = _single_required_structure(fields, 1, 0)
        messages = [
            value
            for number, wire_type, value in fields
            if number == 2 and wire_type == 2
        ]
        if (
            count != len(messages)
            or count == 0
            or count > MAX_PROTOBUF_MESSAGES
        ):
            raise OfficialBackupE2P1Error(
                "protobuf_count_mismatch",
                "official backup E2-P1 protobuf count/list 不闭合",
            )
        for message in messages:
            item_fields = _parse_wire_fields_structure(
                message,
                maximum_fields=MESSAGE_MAX_FIELDS,
            )
            message_type = _single_required_structure(item_fields, 1, 0)
            if message_type > 0xFFFFFFFF:
                raise OfficialBackupE2P1Error(
                    "protobuf_uint32_invalid",
                    "official backup E2-P1 protobuf uint32 无效",
                )
            for number in (3, 4, 5):
                _validate_builtin_string_structure(
                    _single_required_structure(item_fields, number, 2)
                )
            for number in (6, 7, 9):
                value = _single_required_structure(item_fields, number, 0)
                if value > 0xFFFFFFFF:
                    raise OfficialBackupE2P1Error(
                        "protobuf_uint32_invalid",
                        "official backup E2-P1 protobuf uint32 无效",
                    )
            _single_required_structure(item_fields, 8, 2)
            for number, wire_type, value in item_fields:
                if number == 11 and wire_type == 2:
                    _validate_builtin_string_structure(value)
                elif number == 12 and wire_type == 2:
                    _validate_builtin_uint32_structure(value)
        return StructuralValidation(message_count=count)
    except OfficialBackupE2P1Error:
        raise
    except MemoryError as exc:
        raise OfficialBackupE2P1Error(
            "protobuf_memory_budget_exceeded",
            "official backup E2-P1 protobuf memory budget 超限",
        ) from exc
    except OfficialBackupE1Error as exc:
        raise _convert_e1_error(exc) from exc


def _audit_private_directory(path: Path) -> Path:
    try:
        root = ensure_no_reparse_components(
            path,
            code="private_sample_path_unsafe",
            public_message="official backup E2-P1 私有目录不安全",
        ).resolve(strict=True)
        if (
            is_reparse_point(root)
            or not stat.S_ISDIR(root.lstat().st_mode)
        ):
            raise OSError("private root is not a directory")
        current_sid = _current_user_sid()
        environment = os.environ.copy()
        environment["WECHAT_ARCHIVE_PRIVATE_ROOT"] = str(root)
        audited = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                (
                    "$ErrorActionPreference='Stop';"
                    "$acl=[System.IO.Directory]::GetAccessControl("
                    "$env:WECHAT_ARCHIVE_PRIVATE_ROOT);"
                    "$rules=@($acl.Access | ForEach-Object {"
                    "@{sid=$_.IdentityReference.Translate("
                    "[System.Security.Principal.SecurityIdentifier]).Value;"
                    "inherited=$_.IsInherited;"
                    "access_type=$_.AccessControlType.ToString();"
                    "rights=$_.FileSystemRights.ToString()}});"
                    "@{inheritance_protected=$acl.AreAccessRulesProtected;"
                    "rules=$rules} | ConvertTo-Json -Compress -Depth 4"
                ),
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
            env=environment,
        )
        if audited.returncode != 0:
            raise OSError("private root ACL audit failed")
        evidence = json.loads(audited.stdout)
        rules = evidence.get("rules")
        if isinstance(rules, dict):
            rules = [rules]
        expected_sids = {current_sid, SYSTEM_SID}
        if (
            evidence.get("inheritance_protected") is not True
            or not isinstance(rules, list)
            or {item.get("sid") for item in rules} != expected_sids
            or any(
                item.get("inherited") is not False
                or item.get("access_type") != "Allow"
                or "FullControl" not in item.get("rights", "")
                for item in rules
            )
        ):
            raise OSError("private root ACL contract mismatch")
        return root
    except (
        json.JSONDecodeError,
        KeyringError,
        OSError,
        subprocess.TimeoutExpired,
    ) as exc:
        raise _convert_error(
            exc,
            code="private_sample_acl_failed",
            public_message="official backup E2-P1 私有目录 ACL 验证失败",
        ) from exc


def _restrict_private_directory(path: Path) -> Path:
    try:
        root = ensure_no_reparse_components(
            path,
            code="private_sample_path_unsafe",
            public_message="official backup E2-P1 私有目录不安全",
        ).resolve(strict=True)
        current_sid = _current_user_sid()
        completed = subprocess.run(
            [
                "icacls.exe",
                str(root),
                "/inheritance:r",
                "/grant:r",
                f"*{current_sid}:(OI)(CI)(F)",
                f"*{SYSTEM_SID}:(OI)(CI)(F)",
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if completed.returncode != 0:
            raise OSError("private root ACL restriction failed")
    except (
        KeyringError,
        OSError,
        RealDiscoveryError,
        subprocess.TimeoutExpired,
    ) as exc:
        raise _convert_error(
            exc,
            code="private_sample_acl_failed",
            public_message="official backup E2-P1 私有目录 ACL 设置失败",
        ) from exc
    return _audit_private_directory(root)


def _create_private_root(output: Path, p1_id: str) -> Path:
    root = output / "private" / p1_id
    if os.path.lexists(root):
        raise OfficialBackupE2P1Error(
            "private_sample_conflict",
            "official backup E2-P1 私有样本已存在",
        )
    try:
        root.mkdir(parents=True)
    except OSError as exc:
        raise _convert_error(
            exc,
            code="private_sample_create_failed",
            public_message="official backup E2-P1 私有目录创建失败",
        ) from exc
    return _restrict_private_directory(root)


def _audit_private_file(path: Path) -> None:
    try:
        target = ensure_no_reparse_components(
            path,
            code="private_sample_path_unsafe",
            public_message="official backup E2-P1 私有文件不安全",
        ).resolve(strict=True)
        observed = target.lstat()
        if (
            is_reparse_point(target)
            or not stat.S_ISREG(observed.st_mode)
            or observed.st_nlink != 1
        ):
            raise OSError("private member is unsafe")
        audit_file_acl(target)
    except (KeyringError, OSError, RealDiscoveryError) as exc:
        raise _convert_error(
            exc,
            code="private_sample_acl_failed",
            public_message="official backup E2-P1 私有文件 ACL 验证失败",
        ) from exc


def _read_stable_private_member(
    path: Path,
    *,
    maximum_size: int,
) -> bytes:
    try:
        target = ensure_no_reparse_components(
            path,
            code="private_sample_path_unsafe",
            public_message="official backup E2-P1 私有文件不安全",
        ).resolve(strict=True)
        _audit_private_file(target)
        with target.open("rb", buffering=0) as stream:
            before = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_nlink != 1
                or before.st_size < 1
                or before.st_size > maximum_size
            ):
                raise OSError("private member size/type invalid")
            raw = stream.read(maximum_size + 1)
            after = os.fstat(stream.fileno())
        current = target.lstat()
        identity = (
            before.st_size,
            before.st_mtime_ns,
            before.st_ino,
            before.st_nlink,
        )
        if (
            identity
            != (
                after.st_size,
                after.st_mtime_ns,
                after.st_ino,
                after.st_nlink,
            )
            or identity
            != (
                current.st_size,
                current.st_mtime_ns,
                current.st_ino,
                current.st_nlink,
            )
            or len(raw) != before.st_size
        ):
            raise OSError("private member changed")
        _audit_private_file(target)
        return raw
    except (
        KeyringError,
        OSError,
        RealDiscoveryError,
    ) as exc:
        raise _convert_error(
            exc,
            code="private_evidence_invalid",
            public_message="official backup E2-P1 私有证据无效",
        ) from exc


def _read_stable_public_member(
    path: Path,
    *,
    maximum_size: int,
) -> bytes:
    try:
        target = ensure_no_reparse_components(
            path,
            code="p1_staging_unsafe",
            public_message="official backup E2-P1 staging 不安全",
        ).resolve(strict=True)
        with target.open("rb", buffering=0) as stream:
            before = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_nlink != 1
                or before.st_size < 1
                or before.st_size > maximum_size
            ):
                raise OSError("public member size/type invalid")
            raw = stream.read(maximum_size + 1)
            after = os.fstat(stream.fileno())
        current = target.lstat()
        identity = (
            before.st_size,
            before.st_mtime_ns,
            before.st_ino,
            before.st_nlink,
        )
        if (
            identity
            != (
                after.st_size,
                after.st_mtime_ns,
                after.st_ino,
                after.st_nlink,
            )
            or identity
            != (
                current.st_size,
                current.st_mtime_ns,
                current.st_ino,
                current.st_nlink,
            )
            or len(raw) != before.st_size
        ):
            raise OSError("public member changed")
        ensure_no_reparse_components(
            target,
            code="p1_staging_unsafe",
            public_message="official backup E2-P1 staging 不安全",
        )
        return raw
    except (OSError, RealDiscoveryError) as exc:
        raise _convert_error(
            exc,
            code="p1_staging_invalid",
            public_message="official backup E2-P1 staging 无效",
        ) from exc


def _read_private_cipher_stable(
    path: Path,
    *,
    expected_size: int,
    expected_sha256: str,
) -> bytearray:
    if (
        type(expected_size) is not int
        or not 16 <= expected_size <= MAX_TEXT_CIPHERTEXT_BYTES
        or expected_size % 16
    ):
        raise OfficialBackupE2P1Error(
            "private_cipher_size_invalid",
            "official backup E2-P1 私有 ciphertext 大小无效",
        )
    _validate_hash(expected_sha256, "private_ciphertext_sha256")
    raw = bytearray(
        _read_stable_private_member(
            path,
            maximum_size=expected_size,
        )
    )
    if (
        len(raw) != expected_size
        or hashlib.sha256(raw).hexdigest() != expected_sha256
    ):
        clear_mutable(raw)
        raise OfficialBackupE2P1Error(
            "private_cipher_invalid",
            "official backup E2-P1 私有 ciphertext 无效",
        )
    return raw


def _commit_private_temp(temp: Path, destination: Path) -> None:
    try:
        restrict_file_acl(temp)
        audit_file_acl(temp)
        if temp.lstat().st_nlink != 1:
            raise OSError("private temp has hard links")
        os.replace(temp, destination)
        _audit_private_file(destination)
    except (KeyringError, OSError) as exc:
        raise _convert_error(
            exc,
            code="private_sample_publish_failed",
            public_message="official backup E2-P1 私有文件发布失败",
        ) from exc


def _write_private_json(path: Path, payload: dict[str, Any]) -> bytes:
    raw = canonical_json(payload)
    temp = path.with_name(path.name + ".tmp")
    try:
        with temp.open("xb", buffering=0) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        _commit_private_temp(temp, path)
        return raw
    except Exception:
        try:
            temp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _read_private_bundle(
    private_root: Path,
) -> tuple[dict[str, Any], bytes, dict[str, Any], bytes]:
    try:
        root = _audit_private_directory(private_root)
        if {entry.name for entry in os.scandir(root)} != PRIVATE_MEMBERS:
            raise OSError("private sample membership mismatch")
        for name in PRIVATE_MEMBERS:
            _audit_private_file(root / name)
        plan_raw = _read_stable_private_member(
            root / PRIVATE_PLAN_NAME,
            maximum_size=PRIVATE_JSON_MAX_BYTES,
        )
        receipt_raw = _read_stable_private_member(
            root / PRIVATE_SOURCE_RECEIPT_NAME,
            maximum_size=PRIVATE_JSON_MAX_BYTES,
        )
        plan = parse_canonical_json(
            plan_raw,
            code="private_plan_invalid",
            public_message="official backup E2-P1 私有 plan 无效",
        )
        source_receipt = parse_canonical_json(
            receipt_raw,
            code="private_source_receipt_invalid",
            public_message="official backup E2-P1 私有 source receipt 无效",
        )
        if {entry.name for entry in os.scandir(root)} != PRIVATE_MEMBERS:
            raise OSError("private sample membership changed")
        _audit_private_directory(root)
    except (
        OSError,
        OfficialBackupE2P1Error,
        RealDiscoveryError,
    ):
        raise
    if not isinstance(plan, dict) or not isinstance(source_receipt, dict):
        raise OfficialBackupE2P1Error(
            "private_evidence_invalid",
            "official backup E2-P1 私有证据无效",
        )
    return plan, plan_raw, source_receipt, receipt_raw


def _validate_private_plan(plan: Any) -> TextExtent:
    if (
        not isinstance(plan, dict)
        or set(plan)
        != {
            "commitment_nonce",
            "schema_version",
            "selector_sql_sha256",
            "text",
        }
        or plan["schema_version"] != 1
        or plan["selector_sql_sha256"]
        != TEXT_EXTENT_SELECTOR_SHA256
        or not isinstance(plan["commitment_nonce"], str)
        or re.fullmatch(r"[0-9a-f]{64}", plan["commitment_nonce"])
        is None
        or not isinstance(plan["text"], dict)
        or set(plan["text"])
        != {"ciphertext_sha256", "container", "length", "offset"}
    ):
        raise OfficialBackupE2P1Error(
            "private_plan_invalid",
            "official backup E2-P1 私有 plan 无效",
        )
    text = plan["text"]
    try:
        ciphertext_sha256 = _validate_hash(
            text["ciphertext_sha256"],
            "private_ciphertext_sha256",
        )
        extent = TextExtent(
            container=text["container"],
            length=text["length"],
            offset=text["offset"],
        )
    except (OfficialBackupKeyError, TypeError) as exc:
        raise _convert_error(
            exc,
            code="private_plan_invalid",
            public_message="official backup E2-P1 私有 plan 无效",
        ) from exc
    if (
        not isinstance(extent.container, str)
        or TEXT_CONTAINER_PATTERN.fullmatch(extent.container) is None
        or type(extent.length) is not int
        or not 16 <= extent.length <= MAX_TEXT_CIPHERTEXT_BYTES
        or extent.length % 16
        or type(extent.offset) is not int
        or not 0 <= extent.offset <= SQLITE_MAX_INTEGER - extent.length
        or text
        != {
            **extent.private_record(),
            "ciphertext_sha256": ciphertext_sha256,
        }
    ):
        raise OfficialBackupE2P1Error(
            "private_plan_invalid",
            "official backup E2-P1 私有 plan 无效",
        )
    return extent


def _validate_source_receipt(
    source_receipt: Any,
    *,
    extent: TextExtent,
    ciphertext_sha256: str,
) -> None:
    expected = {
        "ciphertext_sha256",
        "container",
        "length",
        "offset",
        "schema_version",
        "selected_file_identity",
        "selected_file_link_count",
        "source_stable_during_copy",
        "source_topology_commitment_sha256",
    }
    if (
        not isinstance(source_receipt, dict)
        or set(source_receipt) != expected
        or source_receipt["schema_version"] != 1
        or source_receipt["ciphertext_sha256"]
        != ciphertext_sha256
        or source_receipt["container"] != extent.container
        or source_receipt["offset"] != extent.offset
        or source_receipt["length"] != extent.length
        or source_receipt["source_stable_during_copy"] is not True
        or not isinstance(
            source_receipt["source_topology_commitment_sha256"],
            str,
        )
        or re.fullmatch(
            r"[0-9a-f]{64}",
            source_receipt["source_topology_commitment_sha256"],
        )
        is None
        or not isinstance(
            source_receipt["selected_file_identity"],
            list,
        )
        or len(source_receipt["selected_file_identity"]) != 3
        or source_receipt["selected_file_link_count"] != 1
        or any(
            type(value) is not int or value < 0
            for value in source_receipt["selected_file_identity"]
        )
    ):
        raise OfficialBackupE2P1Error(
            "private_source_receipt_invalid",
            "official backup E2-P1 私有 source receipt 无效",
        )


def _private_commitment(
    *,
    nonce: str,
    plan_raw: bytes,
    source_receipt_raw: bytes,
    ciphertext_sha256: str,
) -> str:
    digest = hashlib.sha256()
    digest.update(PRIVATE_COMMITMENT_DOMAIN)
    digest.update(bytes.fromhex(nonce))
    digest.update(hashlib.sha256(plan_raw).digest())
    digest.update(hashlib.sha256(source_receipt_raw).digest())
    digest.update(bytes.fromhex(ciphertext_sha256))
    return digest.hexdigest()


def _load_bound_d2_report(
    d2_root: Path,
    *,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    d1_id: str,
    d1_manifest_sha256: str,
    d2_id: str,
    d2_manifest_sha256: str,
    d2_creator_operation_id: str,
    d2_verifier_operation_id: str,
) -> dict[str, Any]:
    try:
        verify_published_official_backup_e2_locator_topology(
            d2_root,
            expected_source_id=source_id,
            expected_intake_id=intake_id,
            expected_intake_manifest_sha256=intake_manifest_sha256,
            expected_keyring_id=keyring_id,
            expected_schema_id=schema_id,
            expected_schema_manifest_sha256=schema_manifest_sha256,
            expected_d1_id=d1_id,
            expected_d1_manifest_sha256=d1_manifest_sha256,
            expected_topology_id=d2_id,
            expected_creator_operation_id=d2_creator_operation_id,
            expected_verifier_operation_id=d2_verifier_operation_id,
            expected_manifest_sha256=d2_manifest_sha256,
        )
        root, manifest_sha256, records = verified_artifact(d2_root)
        if manifest_sha256 != d2_manifest_sha256:
            raise OSError("D2 manifest mismatch")
        report, _ = read_manifest_bound_canonical_json(
            root / D2_PUBLIC_REPORT_NAME,
            records[D2_PUBLIC_REPORT_NAME],
            code="d2_report_invalid",
            public_message="official backup E2-P1 D2 report 无效",
        )
    except (
        KeyError,
        OSError,
        OfficialBackupE2D2Error,
        RealDiscoveryError,
    ) as exc:
        raise _convert_error(
            exc,
            code="d2_artifact_invalid",
            public_message="official backup E2-P1 D2 artifact 无效",
        ) from exc
    if (
        report["decision_status"] != "resolved_conditional"
        or report["conclusion"]
        != "selected_extent_candidate_closed"
        or report["aggregates"]["selected_extent_alias_count"] != 1
        or report["aggregates"][
            "selected_extent_nonidentical_overlap_count"
        ]
        != 0
    ):
        raise OfficialBackupE2P1Error(
            "d2_gate_not_satisfied",
            "official backup E2-P1 D2 topology gate 未满足",
        )
    return report


def _bind_p1_inputs(
    *,
    intake_root: Path,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_path: Path,
    keyring_id: str,
    schema_root: Path,
    schema_id: str,
    schema_manifest_sha256: str,
    d1_id: str,
    d1_manifest_sha256: str,
    d2_root: Path,
    d2_id: str,
    d2_manifest_sha256: str,
    d2_creator_operation_id: str,
    d2_verifier_operation_id: str,
    scratch: Path,
) -> tuple[dict[str, Any], MutableSecret, TextExtent]:
    _load_bound_d2_report(
        d2_root,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_id=keyring_id,
        schema_id=schema_id,
        schema_manifest_sha256=schema_manifest_sha256,
        d1_id=d1_id,
        d1_manifest_sha256=d1_manifest_sha256,
        d2_id=d2_id,
        d2_manifest_sha256=d2_manifest_sha256,
        d2_creator_operation_id=d2_creator_operation_id,
        d2_verifier_operation_id=d2_verifier_operation_id,
    )
    key: MutableSecret | None = None
    connection: Any = None
    try:
        intake_report, key = _bind_e1_inputs(
            intake_root=intake_root,
            source_id=source_id,
            intake_id=intake_id,
            intake_manifest_sha256=intake_manifest_sha256,
            keyring_path=keyring_path,
            keyring_id=keyring_id,
            schema_root=schema_root,
            schema_id=schema_id,
            schema_manifest_sha256=schema_manifest_sha256,
            scratch=scratch,
        )
        connection = _open_selection_database(
            scratch / "Backup.db",
            key,
        )
        extent = select_text_extent(connection)
        return intake_report, key, extent
    except (OfficialBackupE1Error, OfficialBackupE2Error) as exc:
        if key is not None:
            key.clear()
        if isinstance(exc, OfficialBackupE1Error):
            raise _convert_e1_error(exc) from exc
        raise OfficialBackupE2P1Error(
            exc.code,
            exc.public_message.replace("E2", "E2-P1"),
        ) from exc
    except Exception:
        if key is not None:
            key.clear()
        raise
    finally:
        if connection is not None:
            try:
                connection.close()
            except Exception as exc:
                if key is not None:
                    key.clear()
                raise _convert_error(
                    exc,
                    code="selection_database_close_failed",
                    public_message=(
                        "official backup E2-P1 selector DB 关闭失败"
                    ),
                ) from exc


def _coverage(
    *,
    source_payload_bytes: int,
) -> dict[str, Any]:
    return {
        "application_mutable_buffers_cleared_best_effort": True,
        "backupfiles_source_accessed": True,
        "chat_body_exported": False,
        "existing_official_keyring_used": True,
        "full_backup_snapshot_verified": False,
        "key_reacquired": False,
        "locator_values_returned": False,
        "log_payload_read": False,
        "media_payload_read": False,
        "message_values_returned": False,
        "plaintext_persisted": False,
        "process_memory_read": False,
        "raw_rows_exported": False,
        "schema_requeried": False,
        "selected_plaintext_structurally_traversed": True,
        "semantic_interpretation": "protobuf_structure_only",
        "source_payload_bytes": source_payload_bytes,
        "source_payload_ranges_read": 1,
        "text_payload_read": True,
    }


def _build_report(
    *,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    d1_id: str,
    d1_manifest_sha256: str,
    d2_id: str,
    d2_manifest_sha256: str,
    d2_creator_operation_id: str,
    d2_verifier_operation_id: str,
    p1_id: str,
    creator_operation_id: str,
    code_commit: str,
    source_file_count: int,
    ciphertext_bytes: int,
    message_count: int,
    private_evidence_commitment: str,
) -> dict[str, Any]:
    report = {
        "artifact_kind": ARTIFACT_KIND,
        "bindings": {
            "creator_operation_id": creator_operation_id,
            "d1_artifact_id": d1_id,
            "d1_manifest_sha256": d1_manifest_sha256,
            "d2_artifact_id": d2_id,
            "d2_creator_operation_id": d2_creator_operation_id,
            "d2_manifest_sha256": d2_manifest_sha256,
            "d2_verifier_operation_id": d2_verifier_operation_id,
            "intake_artifact_id": intake_id,
            "intake_manifest_sha256": intake_manifest_sha256,
            "keyring_id": keyring_id,
            "schema_artifact_id": schema_id,
            "schema_manifest_sha256": schema_manifest_sha256,
            "source_id": source_id,
        },
        "code_commit": code_commit,
        "coverage": _coverage(
            source_payload_bytes=ciphertext_bytes,
        ),
        "format_status": "verified_exact_single_text_extent",
        "p1_artifact_id": p1_id,
        "private_evidence_commitment": private_evidence_commitment,
        "schema_version": 1,
        "selector_contract": {
            "identifier_columns_used": False,
            "sql_sha256": TEXT_EXTENT_SELECTOR_SHA256,
        },
        "source": {
            "creator_source_stability_verified": True,
            "full_container_read": False,
            "generation_file_count": source_file_count,
            "selected_range_exact": True,
            "source_payload_bytes": ciphertext_bytes,
            "source_payload_ranges_read": 1,
        },
        "source_type": SOURCE_TYPE,
        "validation": {
            "aes_128_ecb_verified": True,
            "ciphertext_block_aligned": True,
            "ciphertext_bytes": ciphertext_bytes,
            "format_profile": FORMAT_PROFILE,
            "protobuf_count_verified": True,
            "protobuf_full_consume_verified": True,
            "protobuf_message_count": message_count,
            "protobuf_required_verified": True,
            "strict_pkcs7_verified": True,
        },
    }
    return _validate_report(
        report,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_id=keyring_id,
        schema_id=schema_id,
        schema_manifest_sha256=schema_manifest_sha256,
        d1_id=d1_id,
        d1_manifest_sha256=d1_manifest_sha256,
        d2_id=d2_id,
        d2_manifest_sha256=d2_manifest_sha256,
        d2_creator_operation_id=d2_creator_operation_id,
        d2_verifier_operation_id=d2_verifier_operation_id,
        p1_id=p1_id,
        creator_operation_id=creator_operation_id,
    )


def _validate_report(
    report: Any,
    *,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    d1_id: str,
    d1_manifest_sha256: str,
    d2_id: str,
    d2_manifest_sha256: str,
    d2_creator_operation_id: str,
    d2_verifier_operation_id: str,
    p1_id: str,
    creator_operation_id: str,
) -> dict[str, Any]:
    expected = {
        "artifact_kind",
        "bindings",
        "code_commit",
        "coverage",
        "format_status",
        "p1_artifact_id",
        "private_evidence_commitment",
        "schema_version",
        "selector_contract",
        "source",
        "source_type",
        "validation",
    }
    if not isinstance(report, dict) or set(report) != expected:
        raise OfficialBackupE2P1Error(
            "p1_report_invalid",
            "official backup E2-P1 report 字段无效",
        )
    if (
        report["schema_version"] != 1
        or report["artifact_kind"] != ARTIFACT_KIND
        or report["source_type"] != SOURCE_TYPE
        or report["p1_artifact_id"] != p1_id
        or report["format_status"]
        != "verified_exact_single_text_extent"
    ):
        raise OfficialBackupE2P1Error(
            "p1_report_binding_invalid",
            "official backup E2-P1 report 绑定无效",
        )
    _validate_code_commit(report["code_commit"])
    if report["bindings"] != {
        "creator_operation_id": creator_operation_id,
        "d1_artifact_id": d1_id,
        "d1_manifest_sha256": d1_manifest_sha256,
        "d2_artifact_id": d2_id,
        "d2_creator_operation_id": d2_creator_operation_id,
        "d2_manifest_sha256": d2_manifest_sha256,
        "d2_verifier_operation_id": d2_verifier_operation_id,
        "intake_artifact_id": intake_id,
        "intake_manifest_sha256": intake_manifest_sha256,
        "keyring_id": keyring_id,
        "schema_artifact_id": schema_id,
        "schema_manifest_sha256": schema_manifest_sha256,
        "source_id": source_id,
    }:
        raise OfficialBackupE2P1Error(
            "p1_report_binding_invalid",
            "official backup E2-P1 report 输入绑定无效",
        )
    if (
        not isinstance(report["private_evidence_commitment"], str)
        or re.fullmatch(
            r"[0-9a-f]{64}",
            report["private_evidence_commitment"],
        )
        is None
    ):
        raise OfficialBackupE2P1Error(
            "private_commitment_invalid",
            "official backup E2-P1 私有证据 commitment 无效",
        )
    validation = report["validation"]
    if (
        not isinstance(validation, dict)
        or set(validation)
        != {
            "aes_128_ecb_verified",
            "ciphertext_block_aligned",
            "ciphertext_bytes",
            "format_profile",
            "protobuf_count_verified",
            "protobuf_full_consume_verified",
            "protobuf_message_count",
            "protobuf_required_verified",
            "strict_pkcs7_verified",
        }
        or validation["aes_128_ecb_verified"] is not True
        or validation["ciphertext_block_aligned"] is not True
        or validation["strict_pkcs7_verified"] is not True
        or validation["protobuf_required_verified"] is not True
        or validation["protobuf_count_verified"] is not True
        or validation["protobuf_full_consume_verified"] is not True
        or validation["format_profile"] != FORMAT_PROFILE
        or type(validation["ciphertext_bytes"]) is not int
        or not 16
        <= validation["ciphertext_bytes"]
        <= MAX_TEXT_CIPHERTEXT_BYTES
        or validation["ciphertext_bytes"] % 16
        or type(validation["protobuf_message_count"]) is not int
        or not 1
        <= validation["protobuf_message_count"]
        <= MAX_PROTOBUF_MESSAGES
    ):
        raise OfficialBackupE2P1Error(
            "p1_validation_invalid",
            "official backup E2-P1 validation 声明无效",
        )
    ciphertext_bytes = validation["ciphertext_bytes"]
    source = report["source"]
    if (
        report["coverage"]
        != _coverage(source_payload_bytes=ciphertext_bytes)
        or not isinstance(source, dict)
        or set(source)
        != {
            "creator_source_stability_verified",
            "full_container_read",
            "generation_file_count",
            "selected_range_exact",
            "source_payload_bytes",
            "source_payload_ranges_read",
        }
        or source["creator_source_stability_verified"] is not True
        or source["full_container_read"] is not False
        or type(source["generation_file_count"]) is not int
        or source["generation_file_count"] < 1
        or source["selected_range_exact"] is not True
        or source["source_payload_bytes"] != ciphertext_bytes
        or source["source_payload_ranges_read"] != 1
        or report["selector_contract"]
        != {
            "identifier_columns_used": False,
            "sql_sha256": TEXT_EXTENT_SELECTOR_SHA256,
        }
    ):
        raise OfficialBackupE2P1Error(
            "p1_claim_invalid",
            "official backup E2-P1 report 声明无效",
        )
    try:
        _reject_sensitive_output(report)
    except OfficialBackupKeyError as exc:
        raise _convert_error(
            exc,
            code="sensitive_output",
            public_message="official backup E2-P1 report 包含敏感内容",
        ) from exc
    return report


def _validate_common_inputs(
    *,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    d1_id: str,
    d1_manifest_sha256: str,
    d2_id: str,
    d2_manifest_sha256: str,
    d2_creator_operation_id: str,
    d2_verifier_operation_id: str,
    p1_id: str,
    operation_id: str,
    code_commit: str,
) -> tuple[str, ...]:
    return (
        _validate_id(source_id, SOURCE_ID_PATTERN, "source_id"),
        _validate_id(intake_id, INTAKE_ID_PATTERN, "intake_id"),
        _validate_hash(
            intake_manifest_sha256,
            "intake_manifest_sha256",
        ),
        _validate_id(keyring_id, KEYRING_ID_PATTERN, "keyring_id"),
        _validate_id(schema_id, SCHEMA_ID_PATTERN, "schema_id"),
        _validate_hash(
            schema_manifest_sha256,
            "schema_manifest_sha256",
        ),
        _validate_d1_id(d1_id),
        _validate_hash(d1_manifest_sha256, "d1_manifest_sha256"),
        _validate_d2_id(d2_id),
        _validate_hash(d2_manifest_sha256, "d2_manifest_sha256"),
        _validate_id(
            d2_creator_operation_id,
            re.compile(r"^wp31-e2-d2-[A-Za-z0-9][A-Za-z0-9._-]{0,96}$"),
            "d2_creator_operation_id",
        ),
        _validate_id(
            d2_verifier_operation_id,
            re.compile(r"^wp31-e2-d2-[A-Za-z0-9][A-Za-z0-9._-]{0,96}$"),
            "d2_verifier_operation_id",
        ),
        _validate_p1_id(p1_id),
        _validate_operation_id(operation_id),
        _validate_code_commit(code_commit),
    )


def _safe_output(
    output_root: Path,
    *,
    intake_root: Path,
    schema_root: Path,
    keyring_path: Path,
    d2_root: Path,
    forbidden_output_roots: Sequence[Path],
) -> Path:
    try:
        output_candidate = ensure_no_reparse_components(
            output_root,
            code="output_root_unsafe",
            public_message="official backup E2-P1 output root 不安全",
        )
        _ensure_output_not_forbidden(
            output_candidate,
            (
                intake_root,
                schema_root,
                keyring_path,
                d2_root,
                *forbidden_output_roots,
            ),
        )
        output = _safe_output_root(output_root, intake_root)
        _ensure_output_not_forbidden(
            output,
            (
                schema_root,
                keyring_path,
                d2_root,
                *forbidden_output_roots,
            ),
        )
        return output
    except (
        OfficialBackupE1Error,
        OfficialBackupError,
        OfficialBackupKeyError,
    ) as exc:
        raise _convert_error(
            exc,
            code=getattr(exc, "code", "output_root_unsafe"),
            public_message=getattr(
                exc,
                "public_message",
                "official backup E2-P1 output root 不安全",
            ).replace("E1", "E2-P1"),
        ) from exc


def _audit_source_single_links(records: Sequence[Any]) -> None:
    try:
        for record in records:
            current = record.path.lstat()
            if (
                not stat.S_ISREG(current.st_mode)
                or current.st_nlink != 1
                or (
                    current.st_size,
                    current.st_mtime_ns,
                    current.st_ino,
                )
                != record.identity
            ):
                raise OSError("source hardlink/identity contract failed")
    except OSError as exc:
        raise _convert_error(
            exc,
            code="source_link_contract_invalid",
            public_message=(
                "official backup E2-P1 source hardlink/identity 合同无效"
            ),
        ) from exc


def _reject_full_container_extent(
    extent: TextExtent,
    record: Any,
) -> None:
    if extent.offset == 0 and extent.length == record.size:
        raise OfficialBackupE2P1Error(
            "full_container_read_forbidden",
            "official backup E2-P1 禁止读取完整 TEXT container",
        )


def _preflight_source_output(
    source_root: Path,
    output_root: Path,
) -> tuple[Path, Path]:
    try:
        source = _safe_existing_directory(
            source_root,
            code="source_root_unsafe",
            public_message="official backup E2-P1 source root 不安全",
        )
        output_candidate = ensure_no_reparse_components(
            output_root,
            code="output_root_unsafe",
            public_message="official backup E2-P1 output root 不安全",
        )
        _ensure_source_output_separate(source, output_candidate)
        return source, output_candidate
    except (
        OfficialBackupE1Error,
        OfficialBackupError,
        RealDiscoveryError,
    ) as exc:
        raise _convert_error(
            exc,
            code=getattr(exc, "code", "source_output_overlap"),
            public_message=getattr(
                exc,
                "public_message",
                "official backup E2-P1 source/output 不安全",
            ).replace("E1", "E2-P1"),
        ) from exc


def create_official_backup_e2_text_format_sample(
    *,
    source_root: Path,
    intake_root: Path,
    output_root: Path,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_path: Path,
    keyring_id: str,
    schema_root: Path,
    schema_id: str,
    schema_manifest_sha256: str,
    d1_id: str,
    d1_manifest_sha256: str,
    d2_root: Path,
    d2_id: str,
    d2_manifest_sha256: str,
    d2_creator_operation_id: str,
    d2_verifier_operation_id: str,
    p1_id: str,
    operation_id: str,
    code_commit: str,
    process_counter: Callable[[], int] = _count_weixin_processes,
    heavy_operation_counter: Callable[
        [], int
    ] = _count_conflicting_heavy_operations,
    conflicting_lock_paths: Sequence[Path] = (),
    forbidden_output_roots: Sequence[Path] = (),
) -> dict[str, Any]:
    (
        source_id,
        intake_id,
        intake_manifest_sha256,
        keyring_id,
        schema_id,
        schema_manifest_sha256,
        d1_id,
        d1_manifest_sha256,
        d2_id,
        d2_manifest_sha256,
        d2_creator_operation_id,
        d2_verifier_operation_id,
        p1_id,
        operation_id,
        code_commit,
    ) = _validate_common_inputs(
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_id=keyring_id,
        schema_id=schema_id,
        schema_manifest_sha256=schema_manifest_sha256,
        d1_id=d1_id,
        d1_manifest_sha256=d1_manifest_sha256,
        d2_id=d2_id,
        d2_manifest_sha256=d2_manifest_sha256,
        d2_creator_operation_id=d2_creator_operation_id,
        d2_verifier_operation_id=d2_verifier_operation_id,
        p1_id=p1_id,
        operation_id=operation_id,
        code_commit=code_commit,
    )
    source_preflight, _ = _preflight_source_output(
        source_root,
        output_root,
    )
    output = _safe_output(
        output_root,
        intake_root=intake_root,
        schema_root=schema_root,
        keyring_path=keyring_path,
        d2_root=d2_root,
        forbidden_output_roots=forbidden_output_roots,
    )
    staging = output / "staging" / p1_id
    destination = output / "derived" / p1_id
    if os.path.lexists(staging) or os.path.lexists(destination):
        raise OfficialBackupE2P1Error(
            "p1_artifact_conflict",
            "official backup E2-P1 artifact ID 已存在",
        )
    operation = _operation_directory(
        output,
        operation_id=operation_id,
        artifact_id=p1_id,
        intake_id=intake_id,
        code_commit=code_commit,
        phase="e2_p1_create",
    )
    private_root: Path | None = None
    key: MutableSecret | None = None
    plaintext: bytearray | None = None
    try:
        with _GlobalObservationLock():
            _require_no_heavy_operation(heavy_operation_counter)
            for lock_path in conflicting_lock_paths:
                _probe_conflicting_lock(lock_path)
            _require_weixin_stopped(process_counter)
            source = _safe_existing_directory(
                source_root,
                code="source_root_unsafe",
                public_message="official backup E2-P1 source root 不安全",
            )
            if source != source_preflight:
                raise OfficialBackupE2P1Error(
                    "source_root_changed",
                    "official backup E2-P1 source root 发生变化",
                )
            _ensure_source_output_separate(source, output)
            before = _scan_source(source)
            _audit_source_single_links(before)
            observed_topology = _topology_summary(before, source_id)
            intake_report, key, extent = _bind_p1_inputs(
                intake_root=intake_root,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_path=keyring_path,
                keyring_id=keyring_id,
                schema_root=schema_root,
                schema_id=schema_id,
                schema_manifest_sha256=schema_manifest_sha256,
                d1_id=d1_id,
                d1_manifest_sha256=d1_manifest_sha256,
                d2_root=d2_root,
                d2_id=d2_id,
                d2_manifest_sha256=d2_manifest_sha256,
                d2_creator_operation_id=d2_creator_operation_id,
                d2_verifier_operation_id=d2_verifier_operation_id,
                scratch=output / "scratch" / operation_id,
            )
            if observed_topology != intake_report["topology"]:
                raise OfficialBackupE2P1Error(
                    "source_intake_topology_mismatch",
                    "official backup E2-P1 source 与 intake topology 不一致",
                )
            _require_no_heavy_operation(heavy_operation_counter)
            _require_weixin_stopped(process_counter)
            private_root = _create_private_root(output, p1_id)
            record = _source_record(
                before,
                container=extent.container,
                category="text",
            )
            _reject_full_container_extent(extent, record)
            cipher_temp = private_root / (
                PRIVATE_CIPHERTEXT_NAME + ".tmp"
            )
            cipher_path = private_root / PRIVATE_CIPHERTEXT_NAME
            with cipher_temp.open("xb", buffering=0) as stream:
                ciphertext_sha256 = _copy_exact_range(
                    record,
                    offset=extent.offset,
                    length=extent.length,
                    output=stream,
                    process_counter=process_counter,
                    require_single_link=True,
                )
                stream.flush()
                os.fsync(stream.fileno())
            _require_weixin_stopped(process_counter)
            after = _scan_source(source)
            _audit_source_single_links(after)
            if not _same_topology(before, after):
                raise OfficialBackupE2P1Error(
                    "source_changed_during_p1",
                    "official backup source 在 E2-P1 窗口内发生变化",
                )
            _commit_private_temp(cipher_temp, cipher_path)
            nonce = secrets.token_hex(32)
            plan = {
                "commitment_nonce": nonce,
                "schema_version": 1,
                "selector_sql_sha256": TEXT_EXTENT_SELECTOR_SHA256,
                "text": {
                    **extent.private_record(),
                    "ciphertext_sha256": ciphertext_sha256,
                },
            }
            source_receipt = {
                "ciphertext_sha256": ciphertext_sha256,
                "container": extent.container,
                "length": extent.length,
                "offset": extent.offset,
                "schema_version": 1,
                "selected_file_identity": list(record.identity),
                "selected_file_link_count": 1,
                "source_stable_during_copy": True,
                "source_topology_commitment_sha256": observed_topology[
                    "topology_commitment_sha256"
                ],
            }
            plan_raw = _write_private_json(
                private_root / PRIVATE_PLAN_NAME,
                plan,
            )
            source_receipt_raw = _write_private_json(
                private_root / PRIVATE_SOURCE_RECEIPT_NAME,
                source_receipt,
            )
            ciphertext = _read_private_cipher_stable(
                cipher_path,
                expected_size=extent.length,
                expected_sha256=ciphertext_sha256,
            )
            try:
                plaintext = decrypt_legacy_segment(
                    ciphertext,
                    key.value,
                )
            finally:
                clear_mutable(ciphertext)
            validation = validate_bak_chat_msg_list_structure(
                plaintext
            )
            commitment = _private_commitment(
                nonce=nonce,
                plan_raw=plan_raw,
                source_receipt_raw=source_receipt_raw,
                ciphertext_sha256=ciphertext_sha256,
            )
            report = _build_report(
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_id=keyring_id,
                schema_id=schema_id,
                schema_manifest_sha256=schema_manifest_sha256,
                d1_id=d1_id,
                d1_manifest_sha256=d1_manifest_sha256,
                d2_id=d2_id,
                d2_manifest_sha256=d2_manifest_sha256,
                d2_creator_operation_id=d2_creator_operation_id,
                d2_verifier_operation_id=d2_verifier_operation_id,
                p1_id=p1_id,
                creator_operation_id=operation_id,
                code_commit=code_commit,
                source_file_count=len(before),
                ciphertext_bytes=extent.length,
                message_count=validation.message_count,
                private_evidence_commitment=commitment,
            )
            staging.mkdir(parents=True)
            write_json(staging / PUBLIC_REPORT_NAME, report)
        _finish_operation(
            operation,
            state="staging_ready",
            error_code=None,
            stdout_line=(
                f"p1_artifact_id={p1_id} "
                f"text_ciphertext_bytes={extent.length} "
                "source_payload_ranges_read=1 "
                "source_stable=true plaintext_persisted=false "
                "staging_ready=true published=false\n"
            ),
        )
        return {
            "p1_artifact_id": p1_id,
            "source_stable": True,
            "staging_ready": True,
            "text_ciphertext_bytes": extent.length,
        }
    except OfficialBackupE1Error as exc:
        converted = _convert_e1_error(exc)
        _finish_operation(
            operation,
            state="failed",
            error_code=converted.code,
            stdout_line="",
        )
        raise converted from exc
    except (
        OfficialBackupE2P1Error,
        OfficialBackupError,
        OfficialBackupKeyError,
        OfficialBackupSecureError,
    ) as exc:
        code = getattr(exc, "code", "p1_create_failed")
        _finish_operation(
            operation,
            state="failed",
            error_code=code,
            stdout_line="",
        )
        if isinstance(exc, OfficialBackupE2P1Error):
            raise
        raise _convert_error(
            exc,
            code=code,
            public_message=getattr(
                exc,
                "public_message",
                "official backup E2-P1 创建失败",
            ),
        ) from exc
    except (
        CaptureError,
        KeyringError,
        MemoryError,
        OSError,
        RealDiscoveryError,
        sqlcipher.DatabaseError,
    ) as exc:
        _finish_operation(
            operation,
            state="failed",
            error_code="p1_create_failed",
            stdout_line="",
        )
        raise _convert_error(
            exc,
            code="p1_create_failed",
            public_message="official backup E2-P1 创建失败",
        ) from exc
    finally:
        if plaintext is not None:
            clear_mutable(plaintext)
        if key is not None:
            key.clear()


def verify_and_publish_official_backup_e2_text_format_sample(
    *,
    intake_root: Path,
    output_root: Path,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_path: Path,
    keyring_id: str,
    schema_root: Path,
    schema_id: str,
    schema_manifest_sha256: str,
    d1_id: str,
    d1_manifest_sha256: str,
    d2_root: Path,
    d2_id: str,
    d2_manifest_sha256: str,
    d2_creator_operation_id: str,
    d2_verifier_operation_id: str,
    p1_id: str,
    creator_operation_id: str,
    operation_id: str,
    code_commit: str,
    heavy_operation_counter: Callable[
        [], int
    ] = _count_conflicting_heavy_operations,
    forbidden_output_roots: Sequence[Path] = (),
) -> dict[str, Any]:
    creator_operation_id = _validate_operation_id(
        creator_operation_id
    )
    (
        source_id,
        intake_id,
        intake_manifest_sha256,
        keyring_id,
        schema_id,
        schema_manifest_sha256,
        d1_id,
        d1_manifest_sha256,
        d2_id,
        d2_manifest_sha256,
        d2_creator_operation_id,
        d2_verifier_operation_id,
        p1_id,
        operation_id,
        code_commit,
    ) = _validate_common_inputs(
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_id=keyring_id,
        schema_id=schema_id,
        schema_manifest_sha256=schema_manifest_sha256,
        d1_id=d1_id,
        d1_manifest_sha256=d1_manifest_sha256,
        d2_id=d2_id,
        d2_manifest_sha256=d2_manifest_sha256,
        d2_creator_operation_id=d2_creator_operation_id,
        d2_verifier_operation_id=d2_verifier_operation_id,
        p1_id=p1_id,
        operation_id=operation_id,
        code_commit=code_commit,
    )
    output = _safe_output(
        output_root,
        intake_root=intake_root,
        schema_root=schema_root,
        keyring_path=keyring_path,
        d2_root=d2_root,
        forbidden_output_roots=forbidden_output_roots,
    )
    staging = output / "staging" / p1_id
    destination = output / "derived" / p1_id
    private_root = output / "private" / p1_id
    operation = _operation_directory(
        output,
        operation_id=operation_id,
        artifact_id=p1_id,
        intake_id=intake_id,
        code_commit=code_commit,
        phase="e2_p1_verify",
    )
    key: MutableSecret | None = None
    plaintext: bytearray | None = None
    published_commit = False

    def finish(
        *,
        report: dict[str, Any],
        manifest_sha256: str,
        recovered: bool,
    ) -> dict[str, Any]:
        operation_state_recorded = True
        try:
            _finish_operation(
                operation,
                state=(
                    "verified_published_recovered"
                    if recovered
                    else "verified_published"
                ),
                error_code=None,
                stdout_line=(
                    f"p1_artifact_id={p1_id} "
                    f"manifest_sha256={manifest_sha256} "
                    "verifier_result=success published=true "
                    f"post_commit_recovered="
                    f"{str(recovered).lower()}\n"
                ),
            )
        except OfficialBackupSecureError:
            operation_state_recorded = False
        return {
            "format_status": report["format_status"],
            "manifest_sha256": manifest_sha256,
            "operation_state_recorded": operation_state_recorded,
            "p1_artifact_id": p1_id,
            "post_commit_recovered": recovered,
            "published": True,
            "text_ciphertext_bytes": report["validation"][
                "ciphertext_bytes"
            ],
            "verifier_result": "success",
        }

    def recover(
        *,
        report: dict[str, Any],
        manifest_sha256: str,
    ) -> dict[str, Any]:
        verify_published_official_backup_e2_text_format_sample(
            destination,
            expected_source_id=source_id,
            expected_intake_id=intake_id,
            expected_intake_manifest_sha256=intake_manifest_sha256,
            expected_keyring_id=keyring_id,
            expected_schema_id=schema_id,
            expected_schema_manifest_sha256=schema_manifest_sha256,
            expected_d1_id=d1_id,
            expected_d1_manifest_sha256=d1_manifest_sha256,
            expected_d2_id=d2_id,
            expected_d2_manifest_sha256=d2_manifest_sha256,
            expected_d2_creator_operation_id=(
                d2_creator_operation_id
            ),
            expected_d2_verifier_operation_id=(
                d2_verifier_operation_id
            ),
            expected_p1_id=p1_id,
            expected_creator_operation_id=creator_operation_id,
            expected_verifier_operation_id=operation_id,
            expected_manifest_sha256=manifest_sha256,
        )
        return finish(
            report=report,
            manifest_sha256=manifest_sha256,
            recovered=True,
        )

    try:
        with _GlobalObservationLock():
            _require_no_heavy_operation(heavy_operation_counter)
            try:
                if (
                    is_reparse_point(staging)
                    or not stat.S_ISDIR(staging.lstat().st_mode)
                    or {entry.name for entry in os.scandir(staging)}
                    != {PUBLIC_REPORT_NAME}
                ):
                    raise OSError("invalid staging membership")
                report_raw = _read_stable_public_member(
                    staging / PUBLIC_REPORT_NAME,
                    maximum_size=PUBLIC_REPORT_MAX_BYTES,
                )
                report = parse_canonical_json(
                    report_raw,
                    code="p1_report_invalid",
                    public_message="official backup E2-P1 report 无效",
                )
            except (OSError, RealDiscoveryError) as exc:
                raise _convert_error(
                    exc,
                    code="p1_staging_invalid",
                    public_message="official backup E2-P1 staging 无效",
                ) from exc
            report = _validate_report(
                report,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_id=keyring_id,
                schema_id=schema_id,
                schema_manifest_sha256=schema_manifest_sha256,
                d1_id=d1_id,
                d1_manifest_sha256=d1_manifest_sha256,
                d2_id=d2_id,
                d2_manifest_sha256=d2_manifest_sha256,
                d2_creator_operation_id=d2_creator_operation_id,
                d2_verifier_operation_id=d2_verifier_operation_id,
                p1_id=p1_id,
                creator_operation_id=creator_operation_id,
            )
            intake_report, key, extent = _bind_p1_inputs(
                intake_root=intake_root,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_path=keyring_path,
                keyring_id=keyring_id,
                schema_root=schema_root,
                schema_id=schema_id,
                schema_manifest_sha256=schema_manifest_sha256,
                d1_id=d1_id,
                d1_manifest_sha256=d1_manifest_sha256,
                d2_root=d2_root,
                d2_id=d2_id,
                d2_manifest_sha256=d2_manifest_sha256,
                d2_creator_operation_id=d2_creator_operation_id,
                d2_verifier_operation_id=d2_verifier_operation_id,
                scratch=output / "scratch" / operation_id,
            )
            plan, plan_raw, source_receipt, source_receipt_raw = (
                _read_private_bundle(private_root)
            )
            plan_extent = _validate_private_plan(plan)
            if plan_extent.private_record() != extent.private_record():
                raise OfficialBackupE2P1Error(
                    "independent_text_selection_mismatch",
                    "official backup E2-P1 TEXT 独立选择不一致",
                )
            ciphertext_sha256 = plan["text"]["ciphertext_sha256"]
            _validate_source_receipt(
                source_receipt,
                extent=extent,
                ciphertext_sha256=ciphertext_sha256,
            )
            if (
                source_receipt["source_topology_commitment_sha256"]
                != intake_report["topology"][
                    "topology_commitment_sha256"
                ]
            ):
                raise OfficialBackupE2P1Error(
                    "source_receipt_binding_mismatch",
                    "official backup E2-P1 source receipt 绑定无效",
                )
            ciphertext = _read_private_cipher_stable(
                private_root / PRIVATE_CIPHERTEXT_NAME,
                expected_size=extent.length,
                expected_sha256=ciphertext_sha256,
            )
            try:
                plaintext = decrypt_legacy_segment(
                    ciphertext,
                    key.value,
                )
            finally:
                clear_mutable(ciphertext)
            validation = validate_bak_chat_msg_list_structure(
                plaintext
            )
            commitment = _private_commitment(
                nonce=plan["commitment_nonce"],
                plan_raw=plan_raw,
                source_receipt_raw=source_receipt_raw,
                ciphertext_sha256=ciphertext_sha256,
            )
            recomputed = _build_report(
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_id=keyring_id,
                schema_id=schema_id,
                schema_manifest_sha256=schema_manifest_sha256,
                d1_id=d1_id,
                d1_manifest_sha256=d1_manifest_sha256,
                d2_id=d2_id,
                d2_manifest_sha256=d2_manifest_sha256,
                d2_creator_operation_id=d2_creator_operation_id,
                d2_verifier_operation_id=d2_verifier_operation_id,
                p1_id=p1_id,
                creator_operation_id=creator_operation_id,
                code_commit=code_commit,
                source_file_count=intake_report["topology"][
                    "total_file_count"
                ],
                ciphertext_bytes=extent.length,
                message_count=validation.message_count,
                private_evidence_commitment=commitment,
            )
            if canonical_json(recomputed) != report_raw:
                raise OfficialBackupE2P1Error(
                    "independent_p1_report_mismatch",
                    "official backup E2-P1 独立重算与 staging 不一致",
                )
            receipt = {
                "creator_operation_id": creator_operation_id,
                "d2_artifact_id": d2_id,
                "d2_manifest_sha256": d2_manifest_sha256,
                "independent_private_recalculation": True,
                "intake_artifact_id": intake_id,
                "intake_manifest_sha256": intake_manifest_sha256,
                "keyring_id": keyring_id,
                "p1_artifact_id": p1_id,
                "p1_report_sha256": hashlib.sha256(
                    report_raw
                ).hexdigest(),
                "result": "success",
                "schema_artifact_id": schema_id,
                "schema_manifest_sha256": schema_manifest_sha256,
                "schema_version": 1,
                "source_ciphertext_reread": False,
                "verifier_code_commit": code_commit,
                "verifier_operation_id": operation_id,
                "verifier_private_ciphertext_verified": True,
            }
            try:
                _reject_sensitive_output(receipt)
            except OfficialBackupKeyError as exc:
                raise _convert_error(
                    exc,
                    code="sensitive_output",
                    public_message=(
                        "official backup E2-P1 receipt 包含敏感内容"
                    ),
                ) from exc
            write_json(staging / "verification-receipt.json", receipt)
            manifest_sha256 = build_and_verify_staging_manifest(staging)
            verify_staging_manifest(
                staging,
                expected_manifest_sha256=manifest_sha256,
            )
            destination.parent.mkdir(parents=True, exist_ok=True)
            _finish_operation(
                operation,
                state="verified_publish_ready",
                error_code=None,
                stdout_line=(
                    f"p1_artifact_id={p1_id} "
                    f"manifest_sha256={manifest_sha256} "
                    "verifier_result=success publish_pending=true\n"
                ),
            )
            publish_staging_directory(
                staging,
                destination,
                manifest_sha256=manifest_sha256,
            )
            published_commit = True
        return finish(
            report=report,
            manifest_sha256=manifest_sha256,
            recovered=False,
        )
    except OfficialBackupE1Error as exc:
        converted = _convert_e1_error(exc)
        if published_commit:
            return recover(
                report=report,
                manifest_sha256=manifest_sha256,
            )
        _remove_publication_controls(staging)
        _finish_operation(
            operation,
            state="failed",
            error_code=converted.code,
            stdout_line="",
        )
        raise converted from exc
    except (
        OfficialBackupE2P1Error,
        OfficialBackupError,
        OfficialBackupKeyError,
        OfficialBackupSecureError,
    ) as exc:
        if published_commit:
            return recover(
                report=report,
                manifest_sha256=manifest_sha256,
            )
        code = getattr(exc, "code", "p1_verification_failed")
        _remove_publication_controls(staging)
        _finish_operation(
            operation,
            state="failed",
            error_code=code,
            stdout_line="",
        )
        if isinstance(exc, OfficialBackupE2P1Error):
            raise
        raise _convert_error(
            exc,
            code=code,
            public_message=getattr(
                exc,
                "public_message",
                "official backup E2-P1 独立验证失败",
            ),
        ) from exc
    except (
        CaptureError,
        KeyringError,
        MemoryError,
        OSError,
        RealDiscoveryError,
        sqlcipher.DatabaseError,
    ) as exc:
        if published_commit:
            return recover(
                report=report,
                manifest_sha256=manifest_sha256,
            )
        _remove_publication_controls(staging)
        _finish_operation(
            operation,
            state="failed",
            error_code="p1_verification_failed",
            stdout_line="",
        )
        raise _convert_error(
            exc,
            code="p1_verification_failed",
            public_message="official backup E2-P1 独立验证失败",
        ) from exc
    finally:
        if plaintext is not None:
            clear_mutable(plaintext)
        if key is not None:
            key.clear()


def verify_published_official_backup_e2_text_format_sample(
    artifact: Path,
    *,
    expected_source_id: str,
    expected_intake_id: str,
    expected_intake_manifest_sha256: str,
    expected_keyring_id: str,
    expected_schema_id: str,
    expected_schema_manifest_sha256: str,
    expected_d1_id: str,
    expected_d1_manifest_sha256: str,
    expected_d2_id: str,
    expected_d2_manifest_sha256: str,
    expected_d2_creator_operation_id: str,
    expected_d2_verifier_operation_id: str,
    expected_p1_id: str,
    expected_creator_operation_id: str,
    expected_verifier_operation_id: str,
    expected_manifest_sha256: str,
) -> dict[str, Any]:
    expected_creator_operation_id = _validate_operation_id(
        expected_creator_operation_id
    )
    expected_verifier_operation_id = _validate_operation_id(
        expected_verifier_operation_id
    )
    try:
        root, manifest_sha256, records = verified_artifact(artifact)
        if (
            manifest_sha256 != expected_manifest_sha256
            or set(records)
            != {PUBLIC_REPORT_NAME, "verification-receipt.json"}
        ):
            raise OSError("manifest or membership mismatch")
        report, report_raw = read_manifest_bound_canonical_json(
            root / PUBLIC_REPORT_NAME,
            records[PUBLIC_REPORT_NAME],
            code="p1_report_invalid",
            public_message="official backup E2-P1 report 无效",
        )
        receipt, _ = read_manifest_bound_canonical_json(
            root / "verification-receipt.json",
            records["verification-receipt.json"],
            code="p1_receipt_invalid",
            public_message="official backup E2-P1 receipt 无效",
        )
    except (KeyError, OSError, RealDiscoveryError) as exc:
        raise _convert_error(
            exc,
            code="p1_artifact_invalid",
            public_message="official backup E2-P1 artifact 无效",
        ) from exc
    report = _validate_report(
        report,
        source_id=expected_source_id,
        intake_id=expected_intake_id,
        intake_manifest_sha256=expected_intake_manifest_sha256,
        keyring_id=expected_keyring_id,
        schema_id=expected_schema_id,
        schema_manifest_sha256=expected_schema_manifest_sha256,
        d1_id=expected_d1_id,
        d1_manifest_sha256=expected_d1_manifest_sha256,
        d2_id=expected_d2_id,
        d2_manifest_sha256=expected_d2_manifest_sha256,
        d2_creator_operation_id=expected_d2_creator_operation_id,
        d2_verifier_operation_id=expected_d2_verifier_operation_id,
        p1_id=expected_p1_id,
        creator_operation_id=expected_creator_operation_id,
    )
    expected_receipt_fields = {
        "creator_operation_id",
        "d2_artifact_id",
        "d2_manifest_sha256",
        "independent_private_recalculation",
        "intake_artifact_id",
        "intake_manifest_sha256",
        "keyring_id",
        "p1_artifact_id",
        "p1_report_sha256",
        "result",
        "schema_artifact_id",
        "schema_manifest_sha256",
        "schema_version",
        "source_ciphertext_reread",
        "verifier_code_commit",
        "verifier_operation_id",
        "verifier_private_ciphertext_verified",
    }
    if (
        not isinstance(receipt, dict)
        or set(receipt) != expected_receipt_fields
        or receipt["schema_version"] != 1
        or receipt["result"] != "success"
        or receipt["independent_private_recalculation"] is not True
        or receipt["source_ciphertext_reread"] is not False
        or receipt["verifier_private_ciphertext_verified"] is not True
        or receipt["creator_operation_id"]
        != expected_creator_operation_id
        or receipt["verifier_operation_id"]
        != expected_verifier_operation_id
        or receipt["d2_artifact_id"] != expected_d2_id
        or receipt["d2_manifest_sha256"]
        != expected_d2_manifest_sha256
        or receipt["intake_artifact_id"] != expected_intake_id
        or receipt["intake_manifest_sha256"]
        != expected_intake_manifest_sha256
        or receipt["keyring_id"] != expected_keyring_id
        or receipt["schema_artifact_id"] != expected_schema_id
        or receipt["schema_manifest_sha256"]
        != expected_schema_manifest_sha256
        or receipt["p1_artifact_id"] != expected_p1_id
        or receipt["p1_report_sha256"]
        != hashlib.sha256(report_raw).hexdigest()
        or receipt["verifier_code_commit"] != report["code_commit"]
    ):
        raise OfficialBackupE2P1Error(
            "p1_receipt_invalid",
            "official backup E2-P1 receipt 绑定无效",
        )
    _validate_code_commit(receipt["verifier_code_commit"])
    try:
        _reject_sensitive_output(receipt)
    except OfficialBackupKeyError as exc:
        raise _convert_error(
            exc,
            code="sensitive_output",
            public_message="official backup E2-P1 receipt 包含敏感内容",
        ) from exc
    return {
        "format_status": report["format_status"],
        "manifest_sha256": manifest_sha256,
        "p1_artifact_id": expected_p1_id,
        "protobuf_message_count": report["validation"][
            "protobuf_message_count"
        ],
        "text_ciphertext_bytes": report["validation"][
            "ciphertext_bytes"
        ],
        "verifier_result": "success",
    }
