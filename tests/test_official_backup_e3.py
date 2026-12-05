from __future__ import annotations

import io
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from PIL import Image

from wechat_archive.experiments import official_backup_e3 as e3
from wechat_archive.experiments.official_backup_key import MutableSecret
from wechat_archive.experiments.official_backup_secure import (
    OfficialKeyringMetadata,
)


PASSPHRASE = b"0123456789abcdef0123456789abcdef"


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


def builtin_string(value: str) -> bytes:
    return bytes_field(1, value.encode("utf-8"))


def message(*, message_type: int = 3, media_id: str = "media-1") -> bytes:
    return b"".join(
        (
            uint_field(1, message_type),
            bytes_field(3, builtin_string("sender")),
            bytes_field(4, builtin_string("receiver")),
            bytes_field(5, builtin_string("private body")),
            uint_field(6, 0),
            uint_field(7, 10),
            uint_field(9, 7),
            bytes_field(11, builtin_string(media_id)),
            bytes_field(12, uint_field(1, 3)),
            uint_field(16, 99),
            uint_field(18, 10_123),
        )
    )


def chat_list(*items: bytes) -> bytes:
    return uint_field(1, len(items)) + b"".join(
        bytes_field(2, item) for item in items
    )


def encrypt(value: bytes) -> bytes:
    pad = 16 - len(value) % 16
    padded = value + bytes([pad]) * pad
    encryptor = Cipher(
        algorithms.AES(PASSPHRASE[:16]),
        modes.ECB(),
    ).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def png_bytes(width: int = 8, height: int = 5) -> bytes:
    output = io.BytesIO()
    Image.new("RGB", (width, height), (20, 40, 60)).save(
        output, format="PNG"
    )
    return output.getvalue()


class OfficialBackupE3PlannerTests(unittest.TestCase):
    def test_selects_stratified_sentinels_and_hard_caps(self) -> None:
        rows = [
            (index * 32, 32, f"BAK_{index // 20}_TEXT")
            for index in range(300)
        ]
        result = e3.select_bounded_text_extents(rows)
        self.assertEqual(len(result["selected_extents"]), 256)
        self.assertEqual(len(result["sentinel_extents"]), 64)
        self.assertEqual(result["selected_ciphertext_bytes"], 256 * 32)
        self.assertTrue(result["extent_cap_reached"])
        self.assertEqual(
            tuple(
                sorted(
                    result["selected_extents"],
                    key=lambda item: (item.container, item.offset),
                )
            ),
            result["selected_extents"],
        )

    def test_byte_cap_wins_without_partial_extent(self) -> None:
        rows = [
            (index * 64, 64, "BAK_0_TEXT")
            for index in range(10)
        ]
        result = e3.select_bounded_text_extents(
            rows,
            extent_cap=10,
            byte_cap=256,
            sentinel_count=2,
        )
        self.assertEqual(result["selected_ciphertext_bytes"], 256)
        self.assertEqual(len(result["selected_extents"]), 4)

    def test_duplicate_overlap_and_invalid_container_fail_closed(self) -> None:
        invalid = (
            [(0, 16, "BAK_0_TEXT"), (0, 16, "BAK_0_TEXT")],
            [(0, 32, "BAK_0_TEXT"), (16, 32, "BAK_0_TEXT")],
            [(0, 16, "../BAK_0_TEXT")],
            [(0, 17, "BAK_0_TEXT")],
        )
        for rows in invalid:
            with self.subTest(rows=rows):
                with self.assertRaises(e3.OfficialBackupE3Error):
                    e3.select_bounded_text_extents(
                        rows, extent_cap=8, sentinel_count=1
                    )


class OfficialBackupE3FormatTests(unittest.TestCase):
    def test_decrypts_and_decodes_historical_candidate(self) -> None:
        plaintext = chat_list(message())
        ciphertext = encrypt(plaintext)
        decrypted = e3.decrypt_bounded_segment(
            ciphertext,
            PASSPHRASE,
            maximum_bytes=1024 * 1024,
        )
        self.addCleanup(lambda: e3.clear_mutable(decrypted))
        decoded = e3._decode_historical_messages(
            decrypted,
            work_id="official-work-" + "1" * 64,
        )
        self.assertEqual(len(decoded), 1)
        self.assertEqual(decoded[0]["message_type"], 3)
        self.assertEqual(decoded[0]["timestamp_ms"], 10_123)
        self.assertEqual(decoded[0]["media_ids"], ("media-1",))
        self.assertEqual(
            decoded[0]["content_sha256"],
            e3.hashlib.sha256(b"private body").hexdigest(),
        )

    def test_padding_and_protobuf_conflict_fail_closed(self) -> None:
        ciphertext = bytearray(encrypt(chat_list(message())))
        ciphertext[-1] ^= 1
        with self.assertRaises(e3.OfficialBackupE3Error):
            e3.decrypt_bounded_segment(
                ciphertext,
                PASSPHRASE,
                maximum_bytes=1024 * 1024,
            )
        invalid = chat_list(message() + uint_field(1, 3))
        with self.assertRaises(Exception):
            e3._decode_historical_messages(
                invalid,
                work_id="official-work-" + "2" * 64,
            )

    def test_static_image_requires_single_complete_frame(self) -> None:
        result = e3.validate_static_image(png_bytes(20, 10))
        self.assertEqual((result["width"], result["height"]), (20, 10))
        self.assertEqual(result["format_family"], "png")
        with self.assertRaises(e3.OfficialBackupE3Error):
            e3.validate_static_image(b"not-an-image")

    def test_sensitive_public_output_is_rejected(self) -> None:
        with self.assertRaises(Exception):
            e3._reject_sensitive_output(
                {"body": "must not enter public output"}
            )

    def test_source_change_during_copy_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "BAK_0_TEXT"
            output = root / "copy.bin"
            source.write_bytes(b"x" * 32)
            metadata = source.stat()
            record = SimpleNamespace(
                identity=(
                    metadata.st_size,
                    metadata.st_mtime_ns,
                    metadata.st_ino,
                ),
                path=source,
                size=metadata.st_size,
            )

            class MutatingLimiter:
                def account(self, amount: int) -> None:
                    del amount
                    source.write_bytes(b"y" * 48)

            with (
                mock.patch.object(e3, "restrict_file_acl"),
                mock.patch.object(e3, "audit_file_acl"),
            ):
                with self.assertRaises(e3.OfficialBackupE3Error):
                    e3._copy_range(
                        record,
                        offset=0,
                        length=32,
                        destination=output,
                        limiter=MutatingLimiter(),
                        process_counter=lambda: 0,
                    )


class OfficialBackupE3MediaPlanTests(unittest.TestCase):
    def test_multi_fragment_plan_closes(self) -> None:
        plan = e3.validate_media_plan(
            (
                ("7", 16, 16, 32, 64, "BAK_1_MEDIA"),
                ("7", 0, 16, 32, 32, "BAK_0_MEDIA"),
            )
        )
        self.assertEqual(plan.total_length, 32)
        self.assertEqual(
            [item.inner_offset for item in plan.fragments],
            [0, 16],
        )

    def test_gap_overlap_duplicate_and_total_mismatch_fail_closed(self) -> None:
        invalid = (
            (("7", 16, 16, 32, 64, "BAK_0_MEDIA"),),
            (
                ("7", 0, 32, 32, 0, "BAK_0_MEDIA"),
                ("7", 16, 16, 32, 32, "BAK_0_MEDIA"),
            ),
            (
                ("7", 0, 16, 32, 0, "BAK_0_MEDIA"),
                ("7", 0, 16, 32, 0, "BAK_0_MEDIA"),
            ),
            (
                ("7", 0, 16, 32, 0, "BAK_0_MEDIA"),
                ("7", 16, 16, 48, 16, "BAK_0_MEDIA"),
            ),
            (("7", 0, 16, 16, 0, "../BAK_0_MEDIA"),),
        )
        for rows in invalid:
            with self.subTest(rows=rows):
                with self.assertRaises(e3.OfficialBackupE3Error):
                    e3.validate_media_plan(rows)


class OfficialBackupE3SyntheticLifecycleTests(unittest.TestCase):
    def test_creator_and_independent_verifier_publish(self) -> None:
        text_cipher = encrypt(chat_list(message()))
        media_cipher = encrypt(png_bytes(16, 9))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            intake = root / "intake"
            schema = root / "schema"
            p2_root = root / "p2"
            output = root / "output"
            for path in (source, intake, schema, p2_root, output):
                path.mkdir()
            (source / "Backup.db").write_bytes(b"db")
            (source / "BAK_0_TEXT").write_bytes(text_cipher)
            (source / "BAK_0_MEDIA").write_bytes(media_cipher)
            selection = sqlite3.connect(":memory:")
            selection.executescript(
                """
                CREATE TABLE MsgSegments(
                  OffSet INTEGER,Length INTEGER,FilePath TEXT
                );
                CREATE TABLE MsgMedia(
                  MediaId INTEGER,MsgSegmentId INTEGER,MediaIdStr TEXT
                );
                CREATE TABLE MsgFileSegment(
                  MapKey INTEGER,InnerOffSet INTEGER,Length INTEGER,
                  TotalLen INTEGER,OffSet INTEGER,FileName TEXT
                );
                """
            )
            selection.execute(
                "INSERT INTO MsgSegments VALUES(0,?,'BAK_0_TEXT')",
                (len(text_cipher),),
            )
            selection.execute(
                "INSERT INTO MsgMedia VALUES(7,1,'media-1')"
            )
            selection.execute(
                "INSERT INTO MsgFileSegment VALUES(7,0,?,?,0,'BAK_0_MEDIA')",
                (len(media_cipher), len(media_cipher)),
            )
            selection.commit()
            source_id = "official-backup-source-e3-synthetic"
            intake_id = "official-backup-intake-e3-synthetic"
            keyring_id = "official-backup-keyring-e3-synthetic"
            schema_id = "official-backup-schema-e3-synthetic"
            p2_id = (
                "official-backup-e2-protobuf-compatibility-e3-synthetic"
            )
            e3_id = "official-backup-e3-candidate-synthetic"
            code_commit = "7" * 40
            metadata = OfficialKeyringMetadata(
                schema_version=1,
                protection="dpapi_current_user",
                source_id=source_id,
                intake_artifact_id=intake_id,
                intake_manifest_sha256="1" * 64,
                backup_db_sha256="9" * 64,
                client_version="4.1.11.55",
                weixin_exe_sha256="6" * 64,
                weixin_dll_sha256="5" * 64,
                keyring_id=keyring_id,
                key_epoch_id="official-backup-key-epoch-synthetic",
                created_at="2026-08-01T00:00:00+00:00",
            )

            def fresh_key() -> MutableSecret:
                return MutableSecret(bytearray(PASSPHRASE))

            def bind_inputs_with_fresh_scratch(**kwargs):
                scratch = kwargs["scratch"]
                self.assertFalse(scratch.exists())
                scratch.mkdir(parents=True)
                return (
                    {
                        "topology": e3._topology_summary(
                            e3._scan_source(source), source_id
                        )
                    },
                    fresh_key(),
                )

            common = {
                "source_id": source_id,
                "intake_id": intake_id,
                "intake_manifest_sha256": "1" * 64,
                "keyring_id": keyring_id,
                "schema_id": schema_id,
                "schema_manifest_sha256": "2" * 64,
                "p2_id": p2_id,
                "p2_manifest_sha256": "3" * 64,
                "pc_archive_version_id": None,
                "pc_archive_manifest_sha256": None,
                "e3_id": e3_id,
                "code_commit": code_commit,
            }
            with (
                mock.patch.object(e3, "_p2_binding", return_value={}),
                mock.patch.object(
                    e3,
                    "_bind_e1_inputs",
                    side_effect=bind_inputs_with_fresh_scratch,
                ),
                mock.patch.object(
                    e3,
                    "_open_selection_database",
                    return_value=selection,
                ),
                mock.patch.object(e3, "restrict_file_acl"),
                mock.patch.object(e3, "audit_file_acl"),
                mock.patch.object(
                    e3._RateLimiter, "account", return_value=None
                ),
            ):
                created = e3.create_official_backup_e3_candidate(
                    source_root=source,
                    intake_root=intake,
                    keyring_path=root / "keyring",
                    schema_root=schema,
                    p2_root=p2_root,
                    output_root=output,
                    pc_query_db=None,
                    operation_id="wp31-e3-synthetic-create",
                    process_counter=lambda: 0,
                    **common,
                )
            self.assertEqual(created["text_extent_count"], 1)
            self.assertEqual(created["media_group_count"], 1)
            self.assertFalse(
                (output / "staging" / f"{e3_id}.staging" / "COMPLETE").exists()
            )
            with (
                mock.patch.object(e3, "_p2_binding", return_value={}),
                mock.patch.object(e3, "audit_file_acl"),
                mock.patch(
                    "wechat_archive.experiments.official_backup_secure."
                    "load_official_keyring",
                    return_value=(metadata, fresh_key()),
                ),
                mock.patch.object(
                    e3,
                    "publish_staging_directory",
                    side_effect=e3._error(
                        "synthetic_publish_failure", "合成发布失败"
                    ),
                ),
            ):
                with self.assertRaises(e3.OfficialBackupE3Error):
                    e3.verify_and_publish_official_backup_e3_candidate(
                        output_root=output,
                        intake_root=intake,
                        keyring_path=root / "keyring",
                        p2_root=p2_root,
                        creator_operation_id="wp31-e3-synthetic-create",
                        operation_id="wp31-e3-synthetic-verify-failed",
                        **common,
                    )
            self.assertFalse(
                (output / "staging" / f"{e3_id}.staging" / "COMPLETE").exists()
            )
            # Synthetic continuation only: production leaves the failed
            # staging untouched and requires a new authorization.
            (
                output
                / "staging"
                / f"{e3_id}.staging"
                / "manifest.json"
            ).unlink()
            with (
                mock.patch.object(e3, "_p2_binding", return_value={}),
                mock.patch.object(e3, "audit_file_acl"),
                mock.patch(
                    "wechat_archive.experiments.official_backup_secure."
                    "load_official_keyring",
                    return_value=(metadata, fresh_key()),
                ),
            ):
                verified = e3.verify_and_publish_official_backup_e3_candidate(
                    output_root=output,
                    intake_root=intake,
                    keyring_path=root / "keyring",
                    p2_root=p2_root,
                    creator_operation_id="wp31-e3-synthetic-create",
                    operation_id="wp31-e3-synthetic-verify",
                    **common,
                )
            self.assertEqual(verified["verifier_result"], "success")
            artifact = output / "derived" / e3_id
            self.assertTrue((artifact / "COMPLETE").is_file())
            with mock.patch.object(e3, "audit_file_acl"):
                static = e3.verify_published_official_backup_e3_candidate(
                    artifact,
                    expected_e3_id=e3_id,
                    expected_manifest_sha256=verified["manifest_sha256"],
                )
            self.assertEqual(static["media_group_count"], 1)
            database = artifact / e3.CANDIDATE_DB_NAME
            raw = bytearray(database.read_bytes())
            raw[-1] ^= 1
            database.write_bytes(raw)
            with self.assertRaises(e3.OfficialBackupE3Error):
                e3.verify_published_official_backup_e3_candidate(
                    artifact,
                    expected_e3_id=e3_id,
                    expected_manifest_sha256=verified["manifest_sha256"],
                )


if __name__ == "__main__":
    unittest.main()
