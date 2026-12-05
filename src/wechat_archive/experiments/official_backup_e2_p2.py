"""Source-free protobuf compatibility oracle for official backup E2."""

from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

from wechat_archive.analysis.real_artifact import (
    RealDiscoveryError,
    build_and_verify_staging_manifest,
    canonical_json,
    ensure_no_reparse_components,
    parse_canonical_json,
    publish_staging_directory,
    read_manifest_bound_canonical_json,
    verified_artifact,
    verify_canonical_controls,
    verify_staging_manifest,
    write_json,
)
from wechat_archive.capture.manifest import is_reparse_point
from wechat_archive.experiments.official_backup_e1 import (
    MAX_PROTOBUF_MESSAGES,
    OfficialBackupE1Error,
    _count_conflicting_heavy_operations,
    _ensure_output_not_forbidden,
    _require_no_heavy_operation,
    decrypt_legacy_segment,
)
from wechat_archive.experiments.official_backup_e1_d1 import (
    verify_published_official_backup_e1_locator_oracle,
)
from wechat_archive.experiments.official_backup_e2_d2 import (
    _remove_publication_controls,
    verify_published_official_backup_e2_locator_topology,
)
from wechat_archive.experiments.official_backup_e2_p1 import (
    D1_ID_PATTERN,
    D2_ID_PATTERN,
    PRIVATE_CIPHERTEXT_NAME,
    PRIVATE_MEMBERS,
    P1_ID_PATTERN,
    OfficialBackupE2P1Error,
    _audit_private_directory,
    _private_commitment,
    _read_private_bundle,
    _read_private_cipher_stable,
    _read_stable_public_member,
    _validate_private_plan,
    _validate_source_receipt,
    _parse_wire_fields_structure,
)
from wechat_archive.experiments.official_backup_key import (
    INTAKE_ID_PATTERN,
    SOURCE_ID_PATTERN,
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
    SCHEMA_ARTIFACT_KIND,
    SCHEMA_ID_PATTERN,
    OfficialBackupSecureError,
    _finish_operation,
    _operation_directory,
    _validate_keyring_binding,
    load_official_keyring,
    verify_published_official_backup_secure_artifact,
)
from wechat_archive.security.keyring import clear_mutable
from wechat_archive.sources.official_backup import (
    OfficialBackupError,
    _validate_report as _validate_intake_report,
)
from wechat_archive.verification import (
    ArtifactVerificationError,
    _verify_manifest_artifact,
)


SOURCE_TYPE = "official_backup"
ARTIFACT_KIND = "official_backup_e2_protobuf_compatibility"
P2_ID_PATTERN = re.compile(
    r"^official-backup-e2-protobuf-compatibility-"
    r"[A-Za-z0-9][A-Za-z0-9._-]{0,96}$"
)
OPERATION_ID_PATTERN = re.compile(
    r"^wp31-e2-p2-[A-Za-z0-9][A-Za-z0-9._-]{0,96}$"
)
P1_OPERATION_ID_PATTERN = re.compile(
    r"^wp31-e2-p1-[A-Za-z0-9][A-Za-z0-9._-]{0,96}$"
)
D2_OPERATION_ID_PATTERN = re.compile(
    r"^wp31-e2-d2-[A-Za-z0-9][A-Za-z0-9._-]{0,96}$"
)
PUBLIC_REPORT_NAME = "protobuf-compatibility-report.json"
PUBLIC_REPORT_MAX_BYTES = 64 * 1024
PROFILE = "compatibility_profile_v1"
FORMAT_PROFILE = "aes_128_ecb_pkcs7_bak_chat_msg_list_proto2"
HISTORICAL_EXACT = "historical_wire_profile_exact_match"
HISTORICAL_PARTIAL = "historical_wire_profile_partial_field8_absent"
HISTORICAL_INCOMPATIBLE = "historical_wire_profile_incompatible"
TOP_LEVEL_MAX_FIELDS = MAX_PROTOBUF_MESSAGES + 1024
MESSAGE_MAX_FIELDS = 4096
NESTED_MAX_FIELDS = 256


class OfficialBackupE2P2Error(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


@dataclass(frozen=True)
class CompatibilityValidation:
    message_count: int
    recognition_complete_count: int
    field8_present_count: int
    field8_absent_count: int
    historical_wire_profile_status: str


def _error(code: str, message: str) -> OfficialBackupE2P2Error:
    return OfficialBackupE2P2Error(
        code,
        f"official backup E2-P2 {message}",
    )


def _single(
    fields: Sequence[tuple[int, int, Any]],
    number: int,
    wire_type: int,
    *,
    required: bool,
) -> Any | None:
    occurrences = [
        (observed_wire, value)
        for observed_number, observed_wire, value in fields
        if observed_number == number
    ]
    expected_count = 1 if required else len(occurrences)
    if (
        (required and len(occurrences) != 1)
        or (not required and len(occurrences) > 1)
        or (occurrences and occurrences[0][0] != wire_type)
        or expected_count > 1
    ):
        raise _error(
            "protobuf_cardinality_or_wire_invalid",
            "protobuf cardinality/wire 无效",
        )
    return occurrences[0][1] if occurrences else None


def _repeated(
    fields: Sequence[tuple[int, int, Any]],
    number: int,
    wire_type: int,
) -> tuple[Any, ...]:
    occurrences = [
        (observed_wire, value)
        for observed_number, observed_wire, value in fields
        if observed_number == number
    ]
    if any(observed_wire != wire_type for observed_wire, _ in occurrences):
        raise _error(
            "protobuf_known_wire_invalid",
            "protobuf known field wire 无效",
        )
    return tuple(value for _, value in occurrences)


def _uint32(value: Any) -> None:
    if type(value) is not int or not 0 <= value <= 0xFFFFFFFF:
        raise _error("protobuf_uint32_invalid", "protobuf uint32 无效")


def _uint64(value: Any) -> None:
    if type(value) is not int or not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise _error("protobuf_uint64_invalid", "protobuf uint64 无效")


def _builtin_string(value: memoryview) -> None:
    fields = _parse_wire_fields_structure(
        value,
        maximum_fields=NESTED_MAX_FIELDS,
    )
    _single(fields, 1, 2, required=False)


def _builtin_uint32(value: memoryview) -> None:
    fields = _parse_wire_fields_structure(
        value,
        maximum_fields=NESTED_MAX_FIELDS,
    )
    _uint32(_single(fields, 1, 0, required=True))


def _builtin_buffer(value: memoryview) -> None:
    fields = _parse_wire_fields_structure(
        value,
        maximum_fields=NESTED_MAX_FIELDS,
    )
    _uint32(_single(fields, 1, 0, required=True))
    _single(fields, 2, 2, required=False)


def validate_bak_chat_msg_list_compatibility(
    plaintext: bytes | bytearray | memoryview,
) -> CompatibilityValidation:
    """Validate only the bounded protobuf wire contract; return no values."""

    try:
        fields = _parse_wire_fields_structure(
            plaintext,
            maximum_fields=TOP_LEVEL_MAX_FIELDS,
        )
        count = _single(fields, 1, 0, required=True)
        _uint32(count)
        messages = _repeated(fields, 2, 2)
        if (
            count != len(messages)
            or count < 1
            or count > MAX_PROTOBUF_MESSAGES
        ):
            raise _error(
                "protobuf_count_mismatch",
                "protobuf count/list 不闭合",
            )

        field8_present = 0
        for message in messages:
            item = _parse_wire_fields_structure(
                message,
                maximum_fields=MESSAGE_MAX_FIELDS,
            )
            _uint32(_single(item, 1, 0, required=True))
            _single(item, 2, 2, required=False)
            for number in (3, 4, 5):
                _builtin_string(
                    _single(item, number, 2, required=True)
                )
            for number in (6, 7, 9):
                _uint32(_single(item, number, 0, required=True))
            if _single(item, 8, 2, required=False) is not None:
                field8_present += 1
            for number in (10, 14, 15, 17, 19):
                value = _single(item, number, 0, required=False)
                if value is not None:
                    _uint32(value)
            for value in _repeated(item, 11, 2):
                _builtin_string(value)
            for value in _repeated(item, 12, 2):
                _builtin_uint32(value)
            buffer_value = _single(item, 13, 2, required=False)
            if buffer_value is not None:
                _builtin_buffer(buffer_value)
            for number in (16, 18):
                value = _single(item, number, 0, required=False)
                if value is not None:
                    _uint64(value)

        absent = count - field8_present
        status = HISTORICAL_EXACT if absent == 0 else HISTORICAL_PARTIAL
        return CompatibilityValidation(
            message_count=count,
            recognition_complete_count=count,
            field8_present_count=field8_present,
            field8_absent_count=absent,
            historical_wire_profile_status=status,
        )
    except OfficialBackupE2P2Error:
        raise
    except OfficialBackupE2P1Error as exc:
        raise _error(exc.code, "protobuf wire format 无效") from exc
    except OfficialBackupE1Error as exc:
        raise _error(
            getattr(exc, "code", "protobuf_invalid"),
            "protobuf wire format 无效",
        ) from exc
    except MemoryError as exc:
        raise _error(
            "protobuf_memory_budget_exceeded",
            "protobuf memory budget 超限",
        ) from exc


def _validate_p2_id(value: str) -> str:
    return _validate_id(value, P2_ID_PATTERN, "p2_id")


def _validate_operation_id(value: str) -> str:
    return _validate_id(value, OPERATION_ID_PATTERN, "operation_id")


def _validate_common(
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
    p1_creator_operation_id: str,
    p1_code_commit: str,
    p1_private_commitment: str,
    p2_id: str,
    operation_id: str,
    code_commit: str,
) -> tuple[str, ...]:
    return (
        _validate_id(source_id, SOURCE_ID_PATTERN, "source_id"),
        _validate_id(intake_id, INTAKE_ID_PATTERN, "intake_id"),
        _validate_hash(intake_manifest_sha256, "intake_manifest_sha256"),
        _validate_id(keyring_id, KEYRING_ID_PATTERN, "keyring_id"),
        _validate_id(schema_id, SCHEMA_ID_PATTERN, "schema_id"),
        _validate_hash(schema_manifest_sha256, "schema_manifest_sha256"),
        _validate_id(d1_id, D1_ID_PATTERN, "d1_id"),
        _validate_hash(d1_manifest_sha256, "d1_manifest_sha256"),
        _validate_id(d2_id, D2_ID_PATTERN, "d2_id"),
        _validate_hash(d2_manifest_sha256, "d2_manifest_sha256"),
        _validate_id(
            d2_creator_operation_id,
            D2_OPERATION_ID_PATTERN,
            "d2_creator_operation_id",
        ),
        _validate_id(
            d2_verifier_operation_id,
            D2_OPERATION_ID_PATTERN,
            "d2_verifier_operation_id",
        ),
        _validate_id(p1_id, P1_ID_PATTERN, "p1_id"),
        _validate_id(
            p1_creator_operation_id,
            P1_OPERATION_ID_PATTERN,
            "p1_creator_operation_id",
        ),
        _validate_code_commit(p1_code_commit),
        _validate_hash(
            p1_private_commitment,
            "p1_private_commitment",
        ),
        _validate_p2_id(p2_id),
        _validate_operation_id(operation_id),
        _validate_code_commit(code_commit),
    )


def _safe_output(
    output_root: Path,
    *,
    protected_paths: Sequence[Path],
    forbidden_output_roots: Sequence[Path],
) -> Path:
    try:
        candidate = ensure_no_reparse_components(
            output_root,
            code="output_root_unsafe",
            public_message="official backup E2-P2 output root 不安全",
        )
        _ensure_output_not_forbidden(
            candidate,
            (*protected_paths, *forbidden_output_roots),
        )
        output = _safe_output_root(output_root, protected_paths[0])
        _ensure_output_not_forbidden(
            output,
            (*protected_paths[1:], *forbidden_output_roots),
        )
        return output
    except (
        OfficialBackupE1Error,
        OfficialBackupError,
        OfficialBackupKeyError,
        RealDiscoveryError,
    ) as exc:
        raise _error(
            getattr(exc, "code", "output_root_unsafe"),
            "output root 不安全",
        ) from exc


def _load_metadata_bound_intake(
    intake_root: Path,
    *,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
) -> dict[str, Any]:
    try:
        root, manifest_sha256, records = _verify_manifest_artifact(
            intake_root,
            verify_content=False,
        )
        verify_canonical_controls(root, manifest_sha256)
        if manifest_sha256 != intake_manifest_sha256:
            raise OSError("intake manifest mismatch")
        report, _ = read_manifest_bound_canonical_json(
            root / "intake-report.json",
            records["intake-report.json"],
            code="intake_report_invalid",
            public_message="official backup E2-P2 intake report 无效",
        )
        return _validate_intake_report(
            report,
            expected_source_id=source_id,
            expected_intake_id=intake_id,
        )
    except (
        ArtifactVerificationError,
        KeyError,
        OSError,
        OfficialBackupError,
        RealDiscoveryError,
    ) as exc:
        raise _error(
            "intake_metadata_binding_invalid",
            "intake metadata 绑定无效",
        ) from exc


def _validate_p1_state(
    state_path: Path,
    *,
    p1_id: str,
    p1_creator_operation_id: str,
    p1_code_commit: str,
    intake_id: str,
) -> None:
    try:
        raw = _read_stable_public_member(
            state_path,
            maximum_size=PUBLIC_REPORT_MAX_BYTES,
        )
        state = parse_canonical_json(
            raw,
            code="p1_state_invalid",
            public_message="official backup E2-P2 P1 state 无效",
        )
    except (OfficialBackupE2P2Error, RealDiscoveryError) as exc:
        raise _error("p1_state_invalid", "P1 state 无效") from exc
    expected = {
        "artifact_id",
        "code_commit",
        "ended_at",
        "error_code",
        "intake_id",
        "operation_id",
        "phase",
        "pid",
        "schema_version",
        "started_at",
        "state",
        "stderr_file",
        "stdout_file",
    }
    if (
        not isinstance(state, dict)
        or set(state) != expected
        or state["schema_version"] != 1
        or state["artifact_id"] != p1_id
        or state["operation_id"] != p1_creator_operation_id
        or state["code_commit"] != p1_code_commit
        or state["intake_id"] != intake_id
        or state["phase"] != "e2_p1_create"
        or state["state"] != "failed"
        or state["error_code"] != "protobuf_required_field_invalid"
        or state["stderr_file"] != "stderr.log"
        or state["stdout_file"] != "stdout.log"
        or type(state["pid"]) is not int
        or state["pid"] < 1
        or type(state["started_at"]) is not int
        or type(state["ended_at"]) is not int
        or state["ended_at"] < state["started_at"]
    ):
        raise _error("p1_state_invalid", "P1 state 绑定无效")


def _bind_public_inputs_and_key(
    *,
    intake_root: Path,
    keyring_path: Path,
    schema_root: Path,
    d1_root: Path,
    d2_root: Path,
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
) -> tuple[dict[str, Any], Any]:
    verify_published_official_backup_secure_artifact(
        schema_root,
        artifact_kind=SCHEMA_ARTIFACT_KIND,
        artifact_id=schema_id,
        expected_source_id=source_id,
        expected_intake_id=intake_id,
        expected_intake_manifest_sha256=intake_manifest_sha256,
        expected_keyring_id=keyring_id,
        expected_manifest_sha256=schema_manifest_sha256,
    )
    verify_published_official_backup_e1_locator_oracle(
        d1_root,
        expected_source_id=source_id,
        expected_intake_id=intake_id,
        expected_intake_manifest_sha256=intake_manifest_sha256,
        expected_keyring_id=keyring_id,
        expected_schema_id=schema_id,
        expected_schema_manifest_sha256=schema_manifest_sha256,
        expected_oracle_id=d1_id,
        expected_manifest_sha256=d1_manifest_sha256,
    )
    verified_d2 = verify_published_official_backup_e2_locator_topology(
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
    if (
        verified_d2["decision_status"] != "resolved_conditional"
        or verified_d2["conclusion"]
        != "selected_extent_candidate_closed"
        or verified_d2["aggregates"]["selected_extent_alias_count"] != 1
        or verified_d2["aggregates"][
            "selected_extent_nonidentical_overlap_count"
        ]
        != 0
    ):
        raise _error("d2_gate_not_satisfied", "D2 topology gate 未满足")
    intake = _load_metadata_bound_intake(
        intake_root,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
    )
    try:
        database_sha256 = intake["database_triplet"]["members"][
            "database"
        ]["sha256"]
        _validate_hash(database_sha256, "database_sha256")
        metadata, key = load_official_keyring(keyring_path)
        _validate_keyring_binding(
            metadata,
            source_id=source_id,
            intake_id=intake_id,
            intake_manifest_sha256=intake_manifest_sha256,
            keyring_id=keyring_id,
            database_sha256=database_sha256,
        )
        return intake, key
    except (
        KeyError,
        OfficialBackupKeyError,
        OfficialBackupSecureError,
    ) as exc:
        raise _error("keyring_binding_invalid", "keyring 绑定无效") from exc


def _recompute(
    *,
    p1_private_root: Path,
    p1_state_path: Path,
    p1_id: str,
    p1_creator_operation_id: str,
    p1_code_commit: str,
    p1_private_commitment: str,
    intake_id: str,
    intake: dict[str, Any],
    key: Any,
) -> tuple[CompatibilityValidation, int]:
    _validate_p1_state(
        p1_state_path,
        p1_id=p1_id,
        p1_creator_operation_id=p1_creator_operation_id,
        p1_code_commit=p1_code_commit,
        intake_id=intake_id,
    )
    plan, plan_raw, receipt, receipt_raw = _read_private_bundle(
        p1_private_root
    )
    extent = _validate_private_plan(plan)
    ciphertext_sha256 = plan["text"]["ciphertext_sha256"]
    _validate_source_receipt(
        receipt,
        extent=extent,
        ciphertext_sha256=ciphertext_sha256,
    )
    if (
        receipt["source_topology_commitment_sha256"]
        != intake["topology"]["topology_commitment_sha256"]
    ):
        raise _error(
            "p1_source_receipt_binding_invalid",
            "P1 source receipt 绑定无效",
        )
    commitment = _private_commitment(
        nonce=plan["commitment_nonce"],
        plan_raw=plan_raw,
        source_receipt_raw=receipt_raw,
        ciphertext_sha256=ciphertext_sha256,
    )
    if commitment != p1_private_commitment:
        raise _error(
            "p1_private_commitment_mismatch",
            "P1 private commitment 不一致",
        )
    ciphertext = _read_private_cipher_stable(
        p1_private_root / PRIVATE_CIPHERTEXT_NAME,
        expected_size=extent.length,
        expected_sha256=ciphertext_sha256,
    )
    plaintext: bytearray | None = None
    try:
        plaintext = decrypt_legacy_segment(ciphertext, key.value)
        return (
            validate_bak_chat_msg_list_compatibility(plaintext),
            extent.length,
        )
    finally:
        clear_mutable(ciphertext)
        if plaintext is not None:
            clear_mutable(plaintext)
        _audit_private_directory(p1_private_root)
        if {
            entry.name for entry in os.scandir(p1_private_root)
        } != PRIVATE_MEMBERS:
            raise _error(
                "private_evidence_membership_changed",
                "P1 private evidence 成员集合发生变化",
            )


def _coverage() -> dict[str, Any]:
    return {
        "backupfiles_source_accessed": False,
        "chat_body_values_read": False,
        "current_schema_claimed": False,
        "database_content_read": False,
        "field_values_decoded": False,
        "full_backup_snapshot_verified": False,
        "log_payload_read": False,
        "media_payload_read": False,
        "plaintext_persisted": False,
        "private_ciphertext_bytes_read": 96,
        "private_ciphertext_files_read": 1,
        "process_memory_read": False,
        "schema_requeried": False,
        "second_text_extent_read": False,
        "semantic_interpretation": "none",
        "source_payload_bytes_read": 0,
        "source_payload_ranges_read": 0,
    }


def _build_report(
    *,
    bindings: dict[str, Any],
    p2_id: str,
    code_commit: str,
    validation: CompatibilityValidation,
    ciphertext_bytes: int,
) -> dict[str, Any]:
    if ciphertext_bytes != 96:
        raise _error(
            "p1_ciphertext_size_out_of_scope",
            "只允许现有 96-byte P1 ciphertext",
        )
    report = {
        "artifact_kind": ARTIFACT_KIND,
        "bindings": bindings,
        "code_commit": code_commit,
        "compatibility_status": "verified_source_free",
        "coverage": _coverage(),
        "p2_artifact_id": p2_id,
        "schema_version": 1,
        "source_type": SOURCE_TYPE,
        "validation": {
            "aes_128_ecb_verified": True,
            "compatibility_profile": PROFILE,
            "current_schema_status": "unknown",
            "field8_absent_count": validation.field8_absent_count,
            "field8_present_count": validation.field8_present_count,
            "historical_wire_profile_status": (
                validation.historical_wire_profile_status
            ),
            "protobuf_count_verified": True,
            "protobuf_full_consume_verified": True,
            "protobuf_message_count": validation.message_count,
            "protobuf_schema_verified": False,
            "recognition_complete_count": (
                validation.recognition_complete_count
            ),
            "strict_pkcs7_verified": True,
            "wire_format_profile": FORMAT_PROFILE,
        },
    }
    return _validate_report(
        report,
        bindings=bindings,
        p2_id=p2_id,
    )


def _validate_report(
    report: Any,
    *,
    bindings: dict[str, Any],
    p2_id: str,
) -> dict[str, Any]:
    if (
        not isinstance(report, dict)
        or set(report)
        != {
            "artifact_kind",
            "bindings",
            "code_commit",
            "compatibility_status",
            "coverage",
            "p2_artifact_id",
            "schema_version",
            "source_type",
            "validation",
        }
        or report["schema_version"] != 1
        or report["artifact_kind"] != ARTIFACT_KIND
        or report["source_type"] != SOURCE_TYPE
        or report["p2_artifact_id"] != p2_id
        or report["compatibility_status"] != "verified_source_free"
        or report["bindings"] != bindings
        or report["coverage"] != _coverage()
    ):
        raise _error("p2_report_invalid", "report 绑定或字段无效")
    _validate_code_commit(report["code_commit"])
    validation = report["validation"]
    if (
        not isinstance(validation, dict)
        or set(validation)
        != {
            "aes_128_ecb_verified",
            "compatibility_profile",
            "current_schema_status",
            "field8_absent_count",
            "field8_present_count",
            "historical_wire_profile_status",
            "protobuf_count_verified",
            "protobuf_full_consume_verified",
            "protobuf_message_count",
            "protobuf_schema_verified",
            "recognition_complete_count",
            "strict_pkcs7_verified",
            "wire_format_profile",
        }
        or validation["aes_128_ecb_verified"] is not True
        or validation["strict_pkcs7_verified"] is not True
        or validation["protobuf_count_verified"] is not True
        or validation["protobuf_full_consume_verified"] is not True
        or validation["protobuf_schema_verified"] is not False
        or validation["compatibility_profile"] != PROFILE
        or validation["wire_format_profile"] != FORMAT_PROFILE
        or validation["current_schema_status"] != "unknown"
        or type(validation["protobuf_message_count"]) is not int
        or not 1
        <= validation["protobuf_message_count"]
        <= MAX_PROTOBUF_MESSAGES
        or validation["recognition_complete_count"]
        != validation["protobuf_message_count"]
        or type(validation["field8_present_count"]) is not int
        or type(validation["field8_absent_count"]) is not int
        or validation["field8_present_count"]
        + validation["field8_absent_count"]
        != validation["protobuf_message_count"]
        or validation["historical_wire_profile_status"]
        not in {HISTORICAL_EXACT, HISTORICAL_PARTIAL}
        or (
            validation["historical_wire_profile_status"]
            == HISTORICAL_EXACT
            and validation["field8_absent_count"] != 0
        )
        or (
            validation["historical_wire_profile_status"]
            == HISTORICAL_PARTIAL
            and validation["field8_absent_count"] < 1
        )
    ):
        raise _error("p2_validation_invalid", "validation 声明无效")
    try:
        _reject_sensitive_output(report)
    except OfficialBackupKeyError as exc:
        raise _error("sensitive_output", "report 包含敏感内容") from exc
    return report


def _bindings(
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
    p1_creator_operation_id: str,
    p1_code_commit: str,
    p1_private_commitment: str,
    creator_operation_id: str,
) -> dict[str, Any]:
    return {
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
        "p1_artifact_id": p1_id,
        "p1_code_commit": p1_code_commit,
        "p1_creator_operation_id": p1_creator_operation_id,
        "p1_private_evidence_commitment": p1_private_commitment,
        "schema_artifact_id": schema_id,
        "schema_manifest_sha256": schema_manifest_sha256,
        "source_id": source_id,
    }


def _create_or_verify_inputs(
    *,
    intake_root: Path,
    keyring_path: Path,
    schema_root: Path,
    d1_root: Path,
    d2_root: Path,
    p1_private_root: Path,
    p1_state_path: Path,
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
    p1_creator_operation_id: str,
    p1_code_commit: str,
    p1_private_commitment: str,
) -> tuple[CompatibilityValidation, int]:
    key = None
    try:
        intake, key = _bind_public_inputs_and_key(
            intake_root=intake_root,
            keyring_path=keyring_path,
            schema_root=schema_root,
            d1_root=d1_root,
            d2_root=d2_root,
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
        return _recompute(
            p1_private_root=p1_private_root,
            p1_state_path=p1_state_path,
            p1_id=p1_id,
            p1_creator_operation_id=p1_creator_operation_id,
            p1_code_commit=p1_code_commit,
            p1_private_commitment=p1_private_commitment,
            intake_id=intake_id,
            intake=intake,
            key=key,
        )
    finally:
        if key is not None:
            key.clear()


def create_official_backup_e2_protobuf_compatibility(
    *,
    intake_root: Path,
    keyring_path: Path,
    schema_root: Path,
    d1_root: Path,
    d2_root: Path,
    p1_private_root: Path,
    p1_state_path: Path,
    output_root: Path,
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
    p1_creator_operation_id: str,
    p1_code_commit: str,
    p1_private_commitment: str,
    p2_id: str,
    operation_id: str,
    code_commit: str,
    heavy_operation_counter: Callable[[], int] = (
        _count_conflicting_heavy_operations
    ),
    forbidden_output_roots: Sequence[Path] = (),
) -> dict[str, Any]:
    validated = _validate_common(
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
        p1_creator_operation_id=p1_creator_operation_id,
        p1_code_commit=p1_code_commit,
        p1_private_commitment=p1_private_commitment,
        p2_id=p2_id,
        operation_id=operation_id,
        code_commit=code_commit,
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
        p1_creator_operation_id,
        p1_code_commit,
        p1_private_commitment,
        p2_id,
        operation_id,
        code_commit,
    ) = validated
    protected = (
        intake_root,
        keyring_path,
        schema_root,
        d1_root,
        d2_root,
        p1_private_root,
        p1_state_path,
    )
    output = _safe_output(
        output_root,
        protected_paths=protected,
        forbidden_output_roots=forbidden_output_roots,
    )
    staging = output / "staging" / p2_id
    destination = output / "derived" / p2_id
    if os.path.lexists(staging) or os.path.lexists(destination):
        raise _error("p2_id_conflict", "artifact ID 已存在")
    operation = _operation_directory(
        output,
        operation_id=operation_id,
        artifact_id=p2_id,
        intake_id=intake_id,
        code_commit=code_commit,
        phase="e2_p2_create",
    )
    try:
        with _GlobalObservationLock():
            _require_no_heavy_operation(heavy_operation_counter)
            validation, ciphertext_bytes = _create_or_verify_inputs(
                intake_root=intake_root,
                keyring_path=keyring_path,
                schema_root=schema_root,
                d1_root=d1_root,
                d2_root=d2_root,
                p1_private_root=p1_private_root,
                p1_state_path=p1_state_path,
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
                p1_creator_operation_id=p1_creator_operation_id,
                p1_code_commit=p1_code_commit,
                p1_private_commitment=p1_private_commitment,
            )
            staging.parent.mkdir(parents=True, exist_ok=True)
            staging.mkdir()
            bindings = _bindings(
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
                p1_creator_operation_id=p1_creator_operation_id,
                p1_code_commit=p1_code_commit,
                p1_private_commitment=p1_private_commitment,
                creator_operation_id=operation_id,
            )
            report = _build_report(
                bindings=bindings,
                p2_id=p2_id,
                code_commit=code_commit,
                validation=validation,
                ciphertext_bytes=ciphertext_bytes,
            )
            write_json(staging / PUBLIC_REPORT_NAME, report)
        _finish_operation(
            operation,
            state="created_staging",
            error_code=None,
            stdout_line=(
                f"p2_artifact_id={p2_id} "
                "source_payload_ranges_read=0 staging_ready=true\n"
            ),
        )
        return {
            "historical_wire_profile_status": (
                validation.historical_wire_profile_status
            ),
            "p2_artifact_id": p2_id,
            "protobuf_message_count": validation.message_count,
            "published": False,
            "source_payload_ranges_read": 0,
        }
    except Exception as exc:
        _remove_publication_controls(staging)
        code = getattr(exc, "code", "p2_create_failed")
        _finish_operation(
            operation,
            state="failed",
            error_code=code,
            stdout_line="",
        )
        if isinstance(exc, OfficialBackupE2P2Error):
            raise
        raise _error(code, "创建失败") from exc


def verify_and_publish_official_backup_e2_protobuf_compatibility(
    *,
    intake_root: Path,
    keyring_path: Path,
    schema_root: Path,
    d1_root: Path,
    d2_root: Path,
    p1_private_root: Path,
    p1_state_path: Path,
    output_root: Path,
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
    p1_creator_operation_id: str,
    p1_code_commit: str,
    p1_private_commitment: str,
    p2_id: str,
    creator_operation_id: str,
    operation_id: str,
    code_commit: str,
    heavy_operation_counter: Callable[[], int] = (
        _count_conflicting_heavy_operations
    ),
    forbidden_output_roots: Sequence[Path] = (),
) -> dict[str, Any]:
    _validate_operation_id(creator_operation_id)
    common = dict(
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
        p1_creator_operation_id=p1_creator_operation_id,
        p1_code_commit=p1_code_commit,
        p1_private_commitment=p1_private_commitment,
        p2_id=p2_id,
        operation_id=operation_id,
        code_commit=code_commit,
    )
    validated = _validate_common(**common)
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
        p1_creator_operation_id,
        p1_code_commit,
        p1_private_commitment,
        p2_id,
        operation_id,
        code_commit,
    ) = validated
    protected = (
        intake_root,
        keyring_path,
        schema_root,
        d1_root,
        d2_root,
        p1_private_root,
        p1_state_path,
    )
    output = _safe_output(
        output_root,
        protected_paths=protected,
        forbidden_output_roots=forbidden_output_roots,
    )
    staging = output / "staging" / p2_id
    destination = output / "derived" / p2_id
    operation = _operation_directory(
        output,
        operation_id=operation_id,
        artifact_id=p2_id,
        intake_id=intake_id,
        code_commit=code_commit,
        phase="e2_p2_verify",
    )
    try:
        with _GlobalObservationLock():
            _require_no_heavy_operation(heavy_operation_counter)
            if (
                is_reparse_point(staging)
                or not stat.S_ISDIR(staging.lstat().st_mode)
                or {entry.name for entry in os.scandir(staging)}
                != {PUBLIC_REPORT_NAME}
            ):
                raise _error("p2_staging_invalid", "staging 无效")
            report_raw = _read_stable_public_member(
                staging / PUBLIC_REPORT_NAME,
                maximum_size=PUBLIC_REPORT_MAX_BYTES,
            )
            report = parse_canonical_json(
                report_raw,
                code="p2_report_invalid",
                public_message="official backup E2-P2 report 无效",
            )
            bindings = _bindings(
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
                p1_creator_operation_id=p1_creator_operation_id,
                p1_code_commit=p1_code_commit,
                p1_private_commitment=p1_private_commitment,
                creator_operation_id=creator_operation_id,
            )
            _validate_report(report, bindings=bindings, p2_id=p2_id)
            validation, ciphertext_bytes = _create_or_verify_inputs(
                intake_root=intake_root,
                keyring_path=keyring_path,
                schema_root=schema_root,
                d1_root=d1_root,
                d2_root=d2_root,
                p1_private_root=p1_private_root,
                p1_state_path=p1_state_path,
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
                p1_creator_operation_id=p1_creator_operation_id,
                p1_code_commit=p1_code_commit,
                p1_private_commitment=p1_private_commitment,
            )
            recomputed = _build_report(
                bindings=bindings,
                p2_id=p2_id,
                code_commit=code_commit,
                validation=validation,
                ciphertext_bytes=ciphertext_bytes,
            )
            if canonical_json(recomputed) != report_raw:
                raise _error(
                    "independent_p2_report_mismatch",
                    "独立重算与 staging 不一致",
                )
            receipt = {
                "backupfiles_source_accessed": False,
                "creator_operation_id": creator_operation_id,
                "independent_private_recalculation": True,
                "intake_artifact_id": intake_id,
                "intake_database_content_read": False,
                "intake_manifest_sha256": intake_manifest_sha256,
                "p1_artifact_id": p1_id,
                "p1_private_evidence_commitment": (
                    p1_private_commitment
                ),
                "p2_artifact_id": p2_id,
                "p2_report_sha256": hashlib.sha256(
                    report_raw
                ).hexdigest(),
                "result": "success",
                "schema_version": 1,
                "source_payload_ranges_read": 0,
                "verifier_code_commit": code_commit,
                "verifier_operation_id": operation_id,
            }
            _reject_sensitive_output(receipt)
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
                    f"p2_artifact_id={p2_id} "
                    f"manifest_sha256={manifest_sha256} "
                    "publish_pending=true\n"
                ),
            )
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
                f"p2_artifact_id={p2_id} "
                f"manifest_sha256={manifest_sha256} "
                "verifier_result=success published=true\n"
            ),
        )
        return {
            "historical_wire_profile_status": (
                validation.historical_wire_profile_status
            ),
            "manifest_sha256": manifest_sha256,
            "p2_artifact_id": p2_id,
            "protobuf_message_count": validation.message_count,
            "published": True,
            "verifier_result": "success",
        }
    except Exception as exc:
        _remove_publication_controls(staging)
        code = getattr(exc, "code", "p2_verification_failed")
        _finish_operation(
            operation,
            state="failed",
            error_code=code,
            stdout_line="",
        )
        if isinstance(exc, OfficialBackupE2P2Error):
            raise
        raise _error(code, "独立验证失败") from exc


def verify_published_official_backup_e2_protobuf_compatibility(
    artifact: Path,
    *,
    expected_bindings: dict[str, Any],
    expected_p2_id: str,
    expected_verifier_operation_id: str,
    expected_manifest_sha256: str,
) -> dict[str, Any]:
    _validate_p2_id(expected_p2_id)
    _validate_operation_id(expected_verifier_operation_id)
    _validate_hash(expected_manifest_sha256, "expected_manifest_sha256")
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
            code="p2_report_invalid",
            public_message="official backup E2-P2 report 无效",
        )
        receipt, _ = read_manifest_bound_canonical_json(
            root / "verification-receipt.json",
            records["verification-receipt.json"],
            code="p2_receipt_invalid",
            public_message="official backup E2-P2 receipt 无效",
        )
    except (KeyError, OSError, RealDiscoveryError) as exc:
        raise _error("p2_artifact_invalid", "artifact 无效") from exc
    report = _validate_report(
        report,
        bindings=expected_bindings,
        p2_id=expected_p2_id,
    )
    expected_receipt = {
        "backupfiles_source_accessed": False,
        "creator_operation_id": expected_bindings[
            "creator_operation_id"
        ],
        "independent_private_recalculation": True,
        "intake_artifact_id": expected_bindings[
            "intake_artifact_id"
        ],
        "intake_database_content_read": False,
        "intake_manifest_sha256": expected_bindings[
            "intake_manifest_sha256"
        ],
        "p1_artifact_id": expected_bindings["p1_artifact_id"],
        "p1_private_evidence_commitment": expected_bindings[
            "p1_private_evidence_commitment"
        ],
        "p2_artifact_id": expected_p2_id,
        "p2_report_sha256": hashlib.sha256(report_raw).hexdigest(),
        "result": "success",
        "schema_version": 1,
        "source_payload_ranges_read": 0,
        "verifier_code_commit": report["code_commit"],
        "verifier_operation_id": expected_verifier_operation_id,
    }
    if receipt != expected_receipt:
        raise _error("p2_receipt_invalid", "receipt 绑定无效")
    _validate_code_commit(receipt["verifier_code_commit"])
    try:
        _reject_sensitive_output(receipt)
    except OfficialBackupKeyError as exc:
        raise _error("sensitive_output", "receipt 包含敏感内容") from exc
    return {
        "historical_wire_profile_status": report["validation"][
            "historical_wire_profile_status"
        ],
        "manifest_sha256": manifest_sha256,
        "p2_artifact_id": expected_p2_id,
        "protobuf_message_count": report["validation"][
            "protobuf_message_count"
        ],
        "verifier_result": "success",
    }
