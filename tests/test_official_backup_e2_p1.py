from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.ciphers import (
    Cipher,
    algorithms,
    modes,
)

from wechat_archive.experiments import official_backup_e2_p1 as p1
from wechat_archive.experiments.official_backup_e2 import TextExtent
from wechat_archive.experiments.official_backup_key import MutableSecret
from wechat_archive.sources.official_backup import (
    _scan_source,
    _topology_summary,
)


PASSPHRASE = b"0123456789abcdef0123456789abcdef"
SOURCE_ID = "official-backup-source-e2-p1-synthetic"
INTAKE_ID = "official-backup-intake-e2-p1-synthetic"
KEYRING_ID = "official-backup-keyring-e2-p1-synthetic"
SCHEMA_ID = "official-backup-schema-e2-p1-synthetic"
D1_ID = "official-backup-e1-locator-oracle-synthetic"
D2_ID = "official-backup-e2-locator-topology-synthetic"
P1_ID = "official-backup-e2-text-format-sample-synthetic"
INTAKE_MANIFEST = "1" * 64
SCHEMA_MANIFEST = "2" * 64
D1_MANIFEST = "3" * 64
D2_MANIFEST = "4" * 64
COMMIT = "5" * 40
D2_CREATE = "wp31-e2-d2-synthetic-create"
D2_VERIFY = "wp31-e2-d2-synthetic-verify"
P1_CREATE = "wp31-e2-p1-synthetic-create"
P1_VERIFY = "wp31-e2-p1-synthetic-verify"


def varint(value: int) -> bytes:
    result = bytearray()
    while value > 0x7F:
        result.append((value & 0x7F) | 0x80)
        value >>= 7
    result.append(value)
    return bytes(result)


def uint_field(number: int, value: int) -> bytes:
    return varint(number << 3) + varint(value)


def bytes_field(number: int, value: bytes) -> bytes:
    return varint((number << 3) | 2) + varint(len(value)) + value


def builtin_string(value: bytes = b"\xff") -> bytes:
    return bytes_field(1, value)


def text_only_message() -> bytes:
    return b"".join(
        [
            uint_field(1, 1),
            bytes_field(3, builtin_string()),
            bytes_field(4, builtin_string()),
            bytes_field(5, builtin_string()),
            uint_field(6, 0),
            uint_field(7, 1),
            bytes_field(8, b"\xff\xfe"),
            uint_field(9, 7),
            bytes_field(15, b"wire-valid-unknown"),
        ]
    )


def chat_list() -> bytes:
    message = text_only_message()
    return uint_field(1, 1) + bytes_field(2, message)


def encrypt(plaintext: bytes) -> bytes:
    pad = 16 - (len(plaintext) % 16)
    encryptor = Cipher(
        algorithms.AES(PASSPHRASE[:16]),
        modes.ECB(),
    ).encryptor()
    return (
        encryptor.update(plaintext + bytes([pad]) * pad)
        + encryptor.finalize()
    )


class OfficialBackupE2P1Tests(unittest.TestCase):
    def _arguments(
        self,
        root: Path,
        *,
        operation_id: str,
    ) -> dict[str, object]:
        for name in ("intake", "schema", "d2"):
            (root / name).mkdir(exist_ok=True)
        return {
            "intake_root": root / "intake",
            "output_root": root / "output",
            "source_id": SOURCE_ID,
            "intake_id": INTAKE_ID,
            "intake_manifest_sha256": INTAKE_MANIFEST,
            "keyring_path": root / "keyring.json.dpapi",
            "keyring_id": KEYRING_ID,
            "schema_root": root / "schema",
            "schema_id": SCHEMA_ID,
            "schema_manifest_sha256": SCHEMA_MANIFEST,
            "d1_id": D1_ID,
            "d1_manifest_sha256": D1_MANIFEST,
            "d2_root": root / "d2",
            "d2_id": D2_ID,
            "d2_manifest_sha256": D2_MANIFEST,
            "d2_creator_operation_id": D2_CREATE,
            "d2_verifier_operation_id": D2_VERIFY,
            "p1_id": P1_ID,
            "operation_id": operation_id,
            "code_commit": COMMIT,
            "heavy_operation_counter": lambda: 0,
        }

    def test_structural_validator_does_not_decode_values_or_require_media(
        self,
    ) -> None:
        result = p1.validate_bak_chat_msg_list_structure(chat_list())
        self.assertEqual(result.message_count, 1)

    def test_structural_validator_rejects_count_wire_and_uint32_errors(
        self,
    ) -> None:
        message = text_only_message()
        invalid_payloads = (
            uint_field(1, 2) + bytes_field(2, message),
            bytes_field(1, b"x") + bytes_field(2, message),
            chat_list() + b"\x80",
            chat_list() + bytes([0x80] * 9 + [0x02, 0x00]),
            uint_field(1, 1)
            + bytes_field(
                2,
                message.replace(
                    uint_field(9, 7),
                    uint_field(9, 1 << 32),
                ),
            ),
        )
        for payload in invalid_payloads:
            with self.subTest(payload=payload[-8:]):
                with self.assertRaises(p1.OfficialBackupE2P1Error):
                    p1.validate_bak_chat_msg_list_structure(payload)

    def test_wire_field_budget_fails_before_unbounded_amplification(
        self,
    ) -> None:
        with self.assertRaisesRegex(
            p1.OfficialBackupE2P1Error,
            "field budget",
        ):
            p1._parse_wire_fields_structure(
                b"\x0a\x00" * 4,
                maximum_fields=3,
            )

    def test_aes_padding_and_protobuf_candidate_close_together(self) -> None:
        plaintext = p1.decrypt_legacy_segment(
            encrypt(chat_list()),
            PASSPHRASE,
        )
        try:
            self.assertEqual(
                p1.validate_bak_chat_msg_list_structure(
                    plaintext
                ).message_count,
                1,
            )
        finally:
            plaintext[:] = b"\x00" * len(plaintext)
        corrupted = bytearray(encrypt(chat_list()))
        corrupted[-1] ^= 1
        with self.assertRaises(p1.OfficialBackupE1Error):
            p1.decrypt_legacy_segment(corrupted, PASSPHRASE)

    def test_private_plan_is_strict_and_commitment_is_domain_separated(
        self,
    ) -> None:
        cipher_hash = hashlib.sha256(b"cipher").hexdigest()
        plan = {
            "commitment_nonce": "a" * 64,
            "schema_version": 1,
            "selector_sql_sha256": p1.TEXT_EXTENT_SELECTOR_SHA256,
            "text": {
                "ciphertext_sha256": cipher_hash,
                "container": "BAK_0_TEXT",
                "length": 16,
                "offset": 0,
            },
        }
        extent = p1._validate_private_plan(plan)
        self.assertEqual(extent, TextExtent("BAK_0_TEXT", 0, 16))
        bad = {**plan, "text": {**plan["text"], "length": True}}
        with self.assertRaises(p1.OfficialBackupE2P1Error):
            p1._validate_private_plan(bad)
        first = p1._private_commitment(
            nonce="a" * 64,
            plan_raw=p1.canonical_json(plan),
            source_receipt_raw=b"{}",
            ciphertext_sha256=cipher_hash,
        )
        second = p1._private_commitment(
            nonce="b" * 64,
            plan_raw=p1.canonical_json(plan),
            source_receipt_raw=b"{}",
            ciphertext_sha256=cipher_hash,
        )
        self.assertNotEqual(first, second)

    def test_source_output_overlap_fails_before_any_source_write(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            (source / "marker").write_bytes(b"unchanged")
            before = {
                item.name: item.read_bytes()
                for item in source.iterdir()
            }
            arguments = self._arguments(
                root,
                operation_id=P1_CREATE,
            )
            arguments["output_root"] = source / "forbidden-output"
            with self.assertRaises(p1.OfficialBackupE2P1Error):
                p1.create_official_backup_e2_text_format_sample(
                    source_root=source,
                    process_counter=lambda: 0,
                    **arguments,
                )
            self.assertFalse((source / "forbidden-output").exists())
            self.assertEqual(
                {
                    item.name: item.read_bytes()
                    for item in source.iterdir()
                },
                before,
            )

    def test_protected_d2_output_fails_before_directory_creation(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            arguments = self._arguments(
                root,
                operation_id=P1_CREATE,
            )
            forbidden = root / "d2" / "must-not-exist"
            arguments["output_root"] = forbidden
            with self.assertRaises(p1.OfficialBackupE2P1Error):
                p1.create_official_backup_e2_text_format_sample(
                    source_root=source,
                    process_counter=lambda: 0,
                    **arguments,
                )
            self.assertFalse(forbidden.exists())

    def test_source_hardlink_and_full_container_are_rejected(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            (source / "Backup.db").write_bytes(b"db")
            outside = root / "outside.bin"
            outside.write_bytes(b"x" * 32)
            os.link(outside, source / "BAK_0_TEXT")
            records = _scan_source(source.resolve())
            with self.assertRaisesRegex(
                p1.OfficialBackupE2P1Error,
                "hardlink",
            ):
                p1._audit_source_single_links(records)
            record = next(
                item for item in records if item.name == "BAK_0_TEXT"
            )
            with self.assertRaisesRegex(
                p1.OfficialBackupE2P1Error,
                "完整 TEXT",
            ):
                p1._reject_full_container_extent(
                    TextExtent("BAK_0_TEXT", 0, record.size),
                    record,
                )

    def test_private_json_reader_is_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "plan.json"
            path.write_bytes(b"x" * (p1.PRIVATE_JSON_MAX_BYTES + 1))
            with (
                mock.patch.object(p1, "_audit_private_file"),
                self.assertRaises(p1.OfficialBackupE2P1Error),
            ):
                p1._read_stable_private_member(
                    path,
                    maximum_size=p1.PRIVATE_JSON_MAX_BYTES,
                )

    def test_public_report_reader_rejects_oversize_and_hardlink(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            oversized = root / "oversized.json"
            oversized.write_bytes(
                b"x" * (p1.PUBLIC_REPORT_MAX_BYTES + 1)
            )
            with self.assertRaises(p1.OfficialBackupE2P1Error):
                p1._read_stable_public_member(
                    oversized,
                    maximum_size=p1.PUBLIC_REPORT_MAX_BYTES,
                )
            original = root / "original.json"
            linked = root / "linked.json"
            original.write_bytes(b"{}")
            os.link(original, linked)
            with self.assertRaises(p1.OfficialBackupE2P1Error):
                p1._read_stable_public_member(
                    linked,
                    maximum_size=p1.PUBLIC_REPORT_MAX_BYTES,
                )

    def test_selector_close_failure_clears_returned_key(self) -> None:
        key = MutableSecret(bytearray(PASSPHRASE))

        class FailingClose:
            def close(self) -> None:
                raise OSError("synthetic close failure")

        with (
            mock.patch.object(p1, "_load_bound_d2_report"),
            mock.patch.object(
                p1,
                "_bind_e1_inputs",
                return_value=({"topology": {}}, key),
            ),
            mock.patch.object(
                p1,
                "_open_selection_database",
                return_value=FailingClose(),
            ),
            mock.patch.object(
                p1,
                "select_text_extent",
                return_value=TextExtent("BAK_0_TEXT", 0, 16),
            ),
        ):
            with self.assertRaisesRegex(
                p1.OfficialBackupE2P1Error,
                "关闭失败",
            ):
                p1._bind_p1_inputs(
                    intake_root=Path("intake"),
                    source_id=SOURCE_ID,
                    intake_id=INTAKE_ID,
                    intake_manifest_sha256=INTAKE_MANIFEST,
                    keyring_path=Path("keyring"),
                    keyring_id=KEYRING_ID,
                    schema_root=Path("schema"),
                    schema_id=SCHEMA_ID,
                    schema_manifest_sha256=SCHEMA_MANIFEST,
                    d1_id=D1_ID,
                    d1_manifest_sha256=D1_MANIFEST,
                    d2_root=Path("d2"),
                    d2_id=D2_ID,
                    d2_manifest_sha256=D2_MANIFEST,
                    d2_creator_operation_id=D2_CREATE,
                    d2_verifier_operation_id=D2_VERIFY,
                    scratch=Path("scratch"),
                )
        self.assertEqual(key.value, bytearray(len(PASSPHRASE)))

    def test_create_and_source_free_verifier_publish_exact_one_range(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            (source / "Backup.db").write_bytes(b"synthetic")
            ciphertext = encrypt(chat_list())
            prefix = b"x" * 32
            (source / "BAK_0_TEXT").write_bytes(prefix + ciphertext)
            records = _scan_source(source.resolve())
            topology = _topology_summary(records, SOURCE_ID)
            extent = TextExtent(
                container="BAK_0_TEXT",
                offset=len(prefix),
                length=len(ciphertext),
            )
            arguments = self._arguments(
                root,
                operation_id=P1_CREATE,
            )

            def bind(**_: object) -> tuple[
                dict[str, object],
                MutableSecret,
                TextExtent,
            ]:
                return (
                    {"topology": topology},
                    MutableSecret(bytearray(PASSPHRASE)),
                    extent,
                )

            def commit(temp: Path, destination: Path) -> None:
                os.replace(temp, destination)

            patches = (
                mock.patch.object(
                    p1, "_GlobalObservationLock", nullcontext
                ),
                mock.patch.object(p1, "_bind_p1_inputs", side_effect=bind),
                mock.patch.object(
                    p1,
                    "_restrict_private_directory",
                    side_effect=lambda path: path.resolve(strict=True),
                ),
                mock.patch.object(
                    p1,
                    "_audit_private_directory",
                    side_effect=lambda path: path.resolve(strict=True),
                ),
                mock.patch.object(p1, "_audit_private_file"),
                mock.patch.object(
                    p1, "_commit_private_temp", side_effect=commit
                ),
            )
            with (
                patches[0],
                patches[1],
                patches[2],
                patches[3],
                patches[4],
                patches[5],
            ):
                created = (
                    p1.create_official_backup_e2_text_format_sample(
                        source_root=source,
                        process_counter=lambda: 0,
                        **arguments,
                    )
                )
                self.assertTrue(created["staging_ready"])
                private = (
                    root / "output" / "private" / P1_ID
                )
                self.assertEqual(
                    (private / p1.PRIVATE_CIPHERTEXT_NAME).read_bytes(),
                    ciphertext,
                )
                public_raw = (
                    root
                    / "output"
                    / "staging"
                    / P1_ID
                    / p1.PUBLIC_REPORT_NAME
                ).read_text(encoding="utf-8")
                self.assertNotIn("BAK_0_TEXT", public_raw)
                self.assertNotIn(
                    hashlib.sha256(ciphertext).hexdigest(),
                    public_raw,
                )
                cipher_path = (
                    private / p1.PRIVATE_CIPHERTEXT_NAME
                )
                tampered = bytearray(ciphertext)
                tampered[0] ^= 1
                cipher_path.write_bytes(tampered)
                with self.assertRaises(
                    p1.OfficialBackupE2P1Error
                ):
                    p1.verify_and_publish_official_backup_e2_text_format_sample(
                        creator_operation_id=P1_CREATE,
                        **{
                            **arguments,
                            "operation_id": (
                                "wp31-e2-p1-synthetic-tamper"
                            ),
                        },
                    )
                self.assertFalse(
                    (
                        root
                        / "output"
                        / "staging"
                        / P1_ID
                        / "COMPLETE"
                    ).exists()
                )
                self.assertFalse(
                    (
                        root / "output" / "derived" / P1_ID
                    ).exists()
                )
                cipher_path.write_bytes(ciphertext)
                with (
                    mock.patch.object(
                        p1,
                        "publish_staging_directory",
                        side_effect=OSError("synthetic publish failure"),
                    ),
                    self.assertRaises(p1.OfficialBackupE2P1Error),
                ):
                    p1.verify_and_publish_official_backup_e2_text_format_sample(
                        creator_operation_id=P1_CREATE,
                        **{
                            **arguments,
                            "operation_id": (
                                "wp31-e2-p1-synthetic-publish-fail"
                            ),
                        },
                    )
                staging = (
                    root / "output" / "staging" / P1_ID
                )
                self.assertFalse((staging / "COMPLETE").exists())
                self.assertFalse((staging / "manifest.json").exists())
                self.assertFalse(
                    (staging / "verification-receipt.json").exists()
                )
                verified = p1.verify_and_publish_official_backup_e2_text_format_sample(
                    creator_operation_id=P1_CREATE,
                    **{
                        **arguments,
                        "operation_id": P1_VERIFY,
                    },
                )
            self.assertTrue(verified["published"])
            self.assertTrue(
                (
                    root
                    / "output"
                    / "derived"
                    / P1_ID
                    / "COMPLETE"
                ).is_file()
            )
            published = (
                p1.verify_published_official_backup_e2_text_format_sample(
                    root / "output" / "derived" / P1_ID,
                    expected_source_id=SOURCE_ID,
                    expected_intake_id=INTAKE_ID,
                    expected_intake_manifest_sha256=INTAKE_MANIFEST,
                    expected_keyring_id=KEYRING_ID,
                    expected_schema_id=SCHEMA_ID,
                    expected_schema_manifest_sha256=SCHEMA_MANIFEST,
                    expected_d1_id=D1_ID,
                    expected_d1_manifest_sha256=D1_MANIFEST,
                    expected_d2_id=D2_ID,
                    expected_d2_manifest_sha256=D2_MANIFEST,
                    expected_d2_creator_operation_id=D2_CREATE,
                    expected_d2_verifier_operation_id=D2_VERIFY,
                    expected_p1_id=P1_ID,
                    expected_creator_operation_id=P1_CREATE,
                    expected_verifier_operation_id=P1_VERIFY,
                    expected_manifest_sha256=verified[
                        "manifest_sha256"
                    ],
                )
            )
            self.assertEqual(published["protobuf_message_count"], 1)

    def test_public_report_omits_locator_and_plaintext_claims(
        self,
    ) -> None:
        report = p1._build_report(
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
            creator_operation_id=P1_CREATE,
            code_commit=COMMIT,
            source_file_count=2,
            ciphertext_bytes=16,
            message_count=1,
            private_evidence_commitment="b" * 64,
        )
        self.assertFalse(report["coverage"]["media_payload_read"])
        self.assertFalse(report["coverage"]["plaintext_persisted"])
        self.assertNotIn("container", report)
        self.assertNotIn("offset", report)


if __name__ == "__main__":
    unittest.main()
