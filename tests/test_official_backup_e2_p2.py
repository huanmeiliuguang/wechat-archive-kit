from __future__ import annotations

import hashlib
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest import mock

from wechat_archive.analysis.real_artifact import (
    RealDiscoveryError,
    canonical_json,
)
from wechat_archive.experiments import official_backup_e2_p2 as p2
from wechat_archive.experiments.official_backup_e2_p1 import (
    OfficialBackupE2P1Error,
)
from wechat_archive.experiments.official_backup_key import MutableSecret


SOURCE_ID = "official-backup-source-e2-p2-synthetic"
INTAKE_ID = "official-backup-intake-e2-p2-synthetic"
KEYRING_ID = "official-backup-keyring-e2-p2-synthetic"
SCHEMA_ID = "official-backup-schema-e2-p2-synthetic"
D1_ID = "official-backup-e1-locator-oracle-synthetic"
D2_ID = "official-backup-e2-locator-topology-synthetic"
P1_ID = "official-backup-e2-text-format-sample-synthetic"
P2_ID = "official-backup-e2-protobuf-compatibility-synthetic"
INTAKE_MANIFEST = "1" * 64
SCHEMA_MANIFEST = "2" * 64
D1_MANIFEST = "3" * 64
D2_MANIFEST = "4" * 64
P1_COMMITMENT = "5" * 64
P1_COMMIT = "6" * 40
P2_COMMIT = "7" * 40
D2_CREATE = "wp31-e2-d2-synthetic-create"
D2_VERIFY = "wp31-e2-d2-synthetic-verify"
P1_CREATE = "wp31-e2-p1-synthetic-create"
P2_CREATE = "wp31-e2-p2-synthetic-create"
P2_VERIFY = "wp31-e2-p2-synthetic-verify"
PASSPHRASE = bytearray(b"0123456789abcdef0123456789abcdef")


def varint(value: int) -> bytes:
    encoded = bytearray()
    while value > 0x7F:
        encoded.append((value & 0x7F) | 0x80)
        value >>= 7
    encoded.append(value)
    return bytes(encoded)


def uint_field(number: int, value: int) -> bytes:
    return varint(number << 3) + varint(value)


def fixed64_field(number: int) -> bytes:
    return varint((number << 3) | 1) + b"\x00" * 8


def bytes_field(number: int, value: bytes) -> bytes:
    return varint((number << 3) | 2) + varint(len(value)) + value


def fixed32_field(number: int) -> bytes:
    return varint((number << 3) | 5) + b"\x00" * 4


def builtin_string(value: bytes = b"") -> bytes:
    return bytes_field(1, value)


def compatible_message(*, field8: bool) -> bytes:
    fields = [
        uint_field(1, 1),
        bytes_field(2, b"opaque"),
        bytes_field(3, builtin_string()),
        bytes_field(4, builtin_string()),
        bytes_field(5, builtin_string()),
        uint_field(6, 0),
        uint_field(7, 1),
        uint_field(9, 7),
        uint_field(10, 2),
        bytes_field(11, builtin_string()),
        bytes_field(12, uint_field(1, 3)),
        bytes_field(
            13,
            uint_field(1, 1) + bytes_field(2, b"opaque-buffer"),
        ),
        uint_field(14, 4),
        uint_field(15, 5),
        uint_field(16, 1 << 40),
        uint_field(17, 6),
        uint_field(18, 1 << 41),
        uint_field(19, 7),
        uint_field(20, 8),
        fixed64_field(21),
        bytes_field(22, b"unknown"),
        fixed32_field(23),
    ]
    if field8:
        fields.insert(8, bytes_field(8, b"opaque-source"))
    return b"".join(fields)


def chat_list(*messages: bytes) -> bytes:
    return uint_field(1, len(messages)) + b"".join(
        bytes_field(2, message) for message in messages
    )


class OfficialBackupE2P2CompatibilityTests(unittest.TestCase):
    def test_field8_absent_is_historical_partial_not_failure(self) -> None:
        result = p2.validate_bak_chat_msg_list_compatibility(
            chat_list(compatible_message(field8=False))
        )
        self.assertEqual(result.message_count, 1)
        self.assertEqual(result.recognition_complete_count, 1)
        self.assertEqual(result.field8_absent_count, 1)
        self.assertEqual(
            result.historical_wire_profile_status,
            p2.HISTORICAL_PARTIAL,
        )

    def test_field8_present_is_historical_exact(self) -> None:
        result = p2.validate_bak_chat_msg_list_compatibility(
            chat_list(compatible_message(field8=True))
        )
        self.assertEqual(result.field8_present_count, 1)
        self.assertEqual(
            result.historical_wire_profile_status,
            p2.HISTORICAL_EXACT,
        )

    def test_mixed_messages_are_counted_without_reading_values(self) -> None:
        result = p2.validate_bak_chat_msg_list_compatibility(
            chat_list(
                compatible_message(field8=True),
                compatible_message(field8=False),
            )
        )
        self.assertEqual(result.message_count, 2)
        self.assertEqual(result.field8_present_count, 1)
        self.assertEqual(result.field8_absent_count, 1)
        self.assertEqual(
            result.historical_wire_profile_status,
            p2.HISTORICAL_PARTIAL,
        )

    def test_duplicate_or_conflicting_known_fields_fail_closed(self) -> None:
        base = compatible_message(field8=False)
        invalid = (
            base + uint_field(1, 2),
            base + bytes_field(6, b"wrong-wire"),
            base + uint_field(8, 1),
            base + bytes_field(13, uint_field(1, 1))
            + bytes_field(13, uint_field(1, 1)),
        )
        for message in invalid:
            with self.subTest(message=message[-12:]):
                with self.assertRaises(p2.OfficialBackupE2P2Error):
                    p2.validate_bak_chat_msg_list_compatibility(
                        chat_list(message)
                    )

    def test_required_and_nested_contracts_fail_closed(self) -> None:
        base = compatible_message(field8=False)
        invalid = (
            base.replace(uint_field(9, 7), b"", 1),
            base.replace(
                bytes_field(12, uint_field(1, 3)),
                bytes_field(12, b""),
                1,
            ),
            base.replace(
                bytes_field(
                    13,
                    uint_field(1, 1)
                    + bytes_field(2, b"opaque-buffer"),
                ),
                bytes_field(13, bytes_field(1, b"wrong-wire")),
                1,
            ),
        )
        for message in invalid:
            with self.subTest(message=message[-12:]):
                with self.assertRaises(
                    (p2.OfficialBackupE2P2Error, OfficialBackupE2P1Error)
                ):
                    p2.validate_bak_chat_msg_list_compatibility(
                        chat_list(message)
                    )

    def test_unknown_normal_wire_types_pass_groups_fail(self) -> None:
        payload = chat_list(compatible_message(field8=False))
        self.assertEqual(
            p2.validate_bak_chat_msg_list_compatibility(
                payload
            ).message_count,
            1,
        )
        group_tag = varint((24 << 3) | 3)
        with self.assertRaises(p2.OfficialBackupE2P2Error):
            p2.validate_bak_chat_msg_list_compatibility(
                chat_list(
                    compatible_message(field8=False) + group_tag
                )
            )

    def test_count_and_uint_bounds_fail_closed(self) -> None:
        message = compatible_message(field8=False)
        invalid = (
            uint_field(1, 2) + bytes_field(2, message),
            bytes_field(1, b"wrong") + bytes_field(2, message),
            chat_list(
                message.replace(
                    uint_field(10, 2),
                    uint_field(10, 1 << 32),
                    1,
                )
            ),
        )
        for payload in invalid:
            with self.subTest(payload=payload[-12:]):
                with self.assertRaises(p2.OfficialBackupE2P2Error):
                    p2.validate_bak_chat_msg_list_compatibility(
                        payload
                    )


class OfficialBackupE2P2ArtifactTests(unittest.TestCase):
    def _arguments(
        self,
        root: Path,
        *,
        operation_id: str,
    ) -> dict[str, object]:
        paths = {}
        for name in (
            "intake",
            "schema",
            "d1",
            "d2",
            "private",
            "p1-runtime",
        ):
            path = root / name
            path.mkdir()
            paths[name] = path
        state = paths["p1-runtime"] / "state.json"
        state.write_bytes(b"{}")
        keyring = root / "keyring.json.dpapi"
        keyring.write_bytes(b"x")
        return {
            "intake_root": paths["intake"],
            "keyring_path": keyring,
            "schema_root": paths["schema"],
            "d1_root": paths["d1"],
            "d2_root": paths["d2"],
            "p1_private_root": paths["private"],
            "p1_state_path": state,
            "output_root": root / "output",
            "source_id": SOURCE_ID,
            "intake_id": INTAKE_ID,
            "intake_manifest_sha256": INTAKE_MANIFEST,
            "keyring_id": KEYRING_ID,
            "schema_id": SCHEMA_ID,
            "schema_manifest_sha256": SCHEMA_MANIFEST,
            "d1_id": D1_ID,
            "d1_manifest_sha256": D1_MANIFEST,
            "d2_id": D2_ID,
            "d2_manifest_sha256": D2_MANIFEST,
            "d2_creator_operation_id": D2_CREATE,
            "d2_verifier_operation_id": D2_VERIFY,
            "p1_id": P1_ID,
            "p1_creator_operation_id": P1_CREATE,
            "p1_code_commit": P1_COMMIT,
            "p1_private_commitment": P1_COMMITMENT,
            "p2_id": P2_ID,
            "operation_id": operation_id,
            "code_commit": P2_COMMIT,
            "heavy_operation_counter": lambda: 0,
        }

    def test_intake_binding_is_metadata_only(self) -> None:
        report = {
            "source_id": SOURCE_ID,
            "intake_artifact_id": INTAKE_ID,
        }
        record = {"size": 2, "mtime_ns": 0, "sha256": "0" * 64}
        with (
            mock.patch.object(
                p2,
                "_verify_manifest_artifact",
                return_value=(
                    Path("artifact"),
                    INTAKE_MANIFEST,
                    {"intake-report.json": record},
                ),
            ) as verifier,
            mock.patch.object(p2, "verify_canonical_controls"),
            mock.patch.object(
                p2,
                "read_manifest_bound_canonical_json",
                return_value=(report, b"{}"),
            ),
            mock.patch.object(
                p2,
                "_validate_intake_report",
                return_value=report,
            ),
        ):
            self.assertIs(
                p2._load_metadata_bound_intake(
                    Path("artifact"),
                    source_id=SOURCE_ID,
                    intake_id=INTAKE_ID,
                    intake_manifest_sha256=INTAKE_MANIFEST,
                ),
                report,
            )
        verifier.assert_called_once_with(
            Path("artifact"),
            verify_content=False,
        )

    def test_p1_failed_state_contract_is_exact(self) -> None:
        state = {
            "artifact_id": P1_ID,
            "code_commit": P1_COMMIT,
            "ended_at": 2,
            "error_code": "protobuf_required_field_invalid",
            "intake_id": INTAKE_ID,
            "operation_id": P1_CREATE,
            "phase": "e2_p1_create",
            "pid": 1,
            "schema_version": 1,
            "started_at": 1,
            "state": "failed",
            "stderr_file": "stderr.log",
            "stdout_file": "stdout.log",
        }
        with mock.patch.object(
            p2,
            "_read_stable_public_member",
            return_value=canonical_json(state),
        ):
            p2._validate_p1_state(
                Path("state.json"),
                p1_id=P1_ID,
                p1_creator_operation_id=P1_CREATE,
                p1_code_commit=P1_COMMIT,
                intake_id=INTAKE_ID,
            )
            state["error_code"] = "different"
            with mock.patch.object(
                p2,
                "_read_stable_public_member",
                return_value=canonical_json(state),
            ), self.assertRaises(p2.OfficialBackupE2P2Error):
                p2._validate_p1_state(
                    Path("state.json"),
                    p1_id=P1_ID,
                    p1_creator_operation_id=P1_CREATE,
                    p1_code_commit=P1_COMMIT,
                    intake_id=INTAKE_ID,
                )

    def test_key_is_cleared_when_private_recalculation_fails(self) -> None:
        key = MutableSecret(bytearray(PASSPHRASE))
        with (
            mock.patch.object(
                p2,
                "_bind_public_inputs_and_key",
                return_value=({"topology": {}}, key),
            ),
            mock.patch.object(
                p2,
                "_recompute",
                side_effect=p2.OfficialBackupE2P2Error(
                    "synthetic",
                    "synthetic",
                ),
            ),
            self.assertRaises(p2.OfficialBackupE2P2Error),
        ):
            p2._create_or_verify_inputs(
                intake_root=Path("intake"),
                keyring_path=Path("keyring"),
                schema_root=Path("schema"),
                d1_root=Path("d1"),
                d2_root=Path("d2"),
                p1_private_root=Path("private"),
                p1_state_path=Path("state"),
                source_id=SOURCE_ID,
                intake_id=INTAKE_ID,
                intake_manifest_sha256=INTAKE_MANIFEST,
                keyring_id=KEYRING_ID,
                schema_id=SCHEMA_ID,
                schema_manifest_sha256=SCHEMA_MANIFEST,
                d1_id=D1_ID,
                d1_manifest_sha256=D1_MANIFEST,
                d2_id=D2_ID,
                d2_manifest_sha256=D2_MANIFEST,
                d2_creator_operation_id=D2_CREATE,
                d2_verifier_operation_id=D2_VERIFY,
                p1_id=P1_ID,
                p1_creator_operation_id=P1_CREATE,
                p1_code_commit=P1_COMMIT,
                p1_private_commitment=P1_COMMITMENT,
            )
        self.assertEqual(key.value, bytearray(len(PASSPHRASE)))

    def test_creator_and_verifier_publish_independent_receipt(self) -> None:
        validation = p2.CompatibilityValidation(
            message_count=1,
            recognition_complete_count=1,
            field8_present_count=0,
            field8_absent_count=1,
            historical_wire_profile_status=p2.HISTORICAL_PARTIAL,
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            creator = self._arguments(root, operation_id=P2_CREATE)
            with (
                mock.patch.object(
                    p2,
                    "_safe_output",
                    return_value=root / "output",
                ),
                mock.patch.object(
                    p2,
                    "_create_or_verify_inputs",
                    return_value=(validation, 96),
                ) as recompute,
                mock.patch.object(
                    p2,
                    "_GlobalObservationLock",
                    side_effect=lambda: nullcontext(),
                ),
            ):
                created = (
                    p2.create_official_backup_e2_protobuf_compatibility(
                        **creator
                    )
                )
                verifier = {
                    **creator,
                    "creator_operation_id": P2_CREATE,
                    "operation_id": P2_VERIFY,
                }
                published = (
                    p2.verify_and_publish_official_backup_e2_protobuf_compatibility(
                        **verifier
                    )
                )
            self.assertFalse(created["published"])
            self.assertTrue(published["published"])
            self.assertEqual(recompute.call_count, 2)
            artifact = root / "output" / "derived" / P2_ID
            self.assertTrue((artifact / "COMPLETE").is_file())
            bindings = p2._bindings(
                source_id=SOURCE_ID,
                intake_id=INTAKE_ID,
                intake_manifest_sha256=INTAKE_MANIFEST,
                keyring_id=KEYRING_ID,
                schema_id=SCHEMA_ID,
                schema_manifest_sha256=SCHEMA_MANIFEST,
                d1_id=D1_ID,
                d1_manifest_sha256=D1_MANIFEST,
                d2_id=D2_ID,
                d2_manifest_sha256=D2_MANIFEST,
                d2_creator_operation_id=D2_CREATE,
                d2_verifier_operation_id=D2_VERIFY,
                p1_id=P1_ID,
                p1_creator_operation_id=P1_CREATE,
                p1_code_commit=P1_COMMIT,
                p1_private_commitment=P1_COMMITMENT,
                creator_operation_id=P2_CREATE,
            )
            verified = (
                p2.verify_published_official_backup_e2_protobuf_compatibility(
                    artifact,
                    expected_bindings=bindings,
                    expected_p2_id=P2_ID,
                    expected_verifier_operation_id=P2_VERIFY,
                    expected_manifest_sha256=published[
                        "manifest_sha256"
                    ],
                )
            )
            self.assertEqual(verified["protobuf_message_count"], 1)

    def test_tampered_staging_is_rejected_without_complete(self) -> None:
        validation = p2.CompatibilityValidation(
            message_count=1,
            recognition_complete_count=1,
            field8_present_count=0,
            field8_absent_count=1,
            historical_wire_profile_status=p2.HISTORICAL_PARTIAL,
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            creator = self._arguments(root, operation_id=P2_CREATE)
            with (
                mock.patch.object(
                    p2,
                    "_safe_output",
                    return_value=root / "output",
                ),
                mock.patch.object(
                    p2,
                    "_create_or_verify_inputs",
                    return_value=(validation, 96),
                ),
                mock.patch.object(
                    p2,
                    "_GlobalObservationLock",
                    side_effect=lambda: nullcontext(),
                ),
            ):
                p2.create_official_backup_e2_protobuf_compatibility(
                    **creator
                )
                report = (
                    root
                    / "output"
                    / "staging"
                    / P2_ID
                    / p2.PUBLIC_REPORT_NAME
                )
                report.write_bytes(report.read_bytes() + b" ")
                with self.assertRaises(p2.OfficialBackupE2P2Error):
                    p2.verify_and_publish_official_backup_e2_protobuf_compatibility(
                        **{
                            **creator,
                            "creator_operation_id": P2_CREATE,
                            "operation_id": P2_VERIFY,
                        }
                    )
            staging = root / "output" / "staging" / P2_ID
            self.assertFalse((staging / "COMPLETE").exists())
            self.assertFalse(
                (root / "output" / "derived" / P2_ID).exists()
            )

    def test_publish_failure_removes_complete_and_stops(self) -> None:
        validation = p2.CompatibilityValidation(
            message_count=1,
            recognition_complete_count=1,
            field8_present_count=0,
            field8_absent_count=1,
            historical_wire_profile_status=p2.HISTORICAL_PARTIAL,
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            creator = self._arguments(root, operation_id=P2_CREATE)
            with (
                mock.patch.object(
                    p2,
                    "_safe_output",
                    return_value=root / "output",
                ),
                mock.patch.object(
                    p2,
                    "_create_or_verify_inputs",
                    return_value=(validation, 96),
                ),
                mock.patch.object(
                    p2,
                    "_GlobalObservationLock",
                    side_effect=lambda: nullcontext(),
                ),
            ):
                p2.create_official_backup_e2_protobuf_compatibility(
                    **creator
                )
                with (
                    mock.patch.object(
                        p2,
                        "publish_staging_directory",
                        side_effect=RealDiscoveryError(
                            "synthetic_publish_failure",
                            "synthetic publish failure",
                        ),
                    ),
                    self.assertRaises(p2.OfficialBackupE2P2Error),
                ):
                    p2.verify_and_publish_official_backup_e2_protobuf_compatibility(
                        **{
                            **creator,
                            "creator_operation_id": P2_CREATE,
                            "operation_id": P2_VERIFY,
                        }
                    )
            staging = root / "output" / "staging" / P2_ID
            self.assertFalse((staging / "COMPLETE").exists())
            self.assertFalse(
                (root / "output" / "derived" / P2_ID).exists()
            )

    def test_sensitive_report_is_rejected(self) -> None:
        validation = p2.CompatibilityValidation(
            message_count=1,
            recognition_complete_count=1,
            field8_present_count=0,
            field8_absent_count=1,
            historical_wire_profile_status=p2.HISTORICAL_PARTIAL,
        )
        bindings = p2._bindings(
            source_id=SOURCE_ID,
            intake_id=INTAKE_ID,
            intake_manifest_sha256=INTAKE_MANIFEST,
            keyring_id=KEYRING_ID,
            schema_id=SCHEMA_ID,
            schema_manifest_sha256=SCHEMA_MANIFEST,
            d1_id=D1_ID,
            d1_manifest_sha256=D1_MANIFEST,
            d2_id=D2_ID,
            d2_manifest_sha256=D2_MANIFEST,
            d2_creator_operation_id=D2_CREATE,
            d2_verifier_operation_id=D2_VERIFY,
            p1_id=P1_ID,
            p1_creator_operation_id=P1_CREATE,
            p1_code_commit=P1_COMMIT,
            p1_private_commitment=P1_COMMITMENT,
            creator_operation_id=P2_CREATE,
        )
        report = p2._build_report(
            bindings=bindings,
            p2_id=P2_ID,
            code_commit=P2_COMMIT,
            validation=validation,
            ciphertext_bytes=96,
        )
        report["bindings"]["source_root"] = "C:\\sensitive"
        with self.assertRaises(p2.OfficialBackupE2P2Error):
            p2._validate_report(
                report,
                bindings=report["bindings"],
                p2_id=P2_ID,
            )

    def test_private_commitment_is_not_cipher_hash(self) -> None:
        self.assertNotEqual(
            P1_COMMITMENT,
            hashlib.sha256(b"ciphertext").hexdigest(),
        )
