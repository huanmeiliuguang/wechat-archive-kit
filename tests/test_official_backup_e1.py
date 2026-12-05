from __future__ import annotations

import io
import sqlite3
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
from PIL import Image

from wechat_archive.experiments.official_backup_e1 import (
    MAX_MEDIA_CIPHERTEXT_BYTES,
    OfficialBackupE1Error,
    _copy_exact_range,
    _scan_source,
    _select_media,
    _select_text_locator,
    _topology_summary,
    _require_no_heavy_operation,
    create_official_backup_e1_sample,
    decrypt_legacy_segment,
    validate_bak_chat_msg_list,
    validate_image_media,
    validate_media_fragments,
    verify_and_publish_official_backup_e1_sample,
    verify_published_official_backup_e1_sample,
)
from wechat_archive.experiments.official_backup_key import MutableSecret


PASSPHRASE = b"0123456789abcdef0123456789abcdef"
SOURCE_ID = "official-backup-source-e1-synthetic"
INTAKE_ID = "official-backup-intake-e1-synthetic"
KEYRING_ID = "official-backup-keyring-e1-synthetic"
SCHEMA_ID = "official-backup-schema-e1-synthetic"
E1_ID = "official-backup-e1-sample-synthetic"
INTAKE_MANIFEST = "1" * 64
SCHEMA_MANIFEST = "2" * 64
COMMIT = "3" * 40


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


def image_message(media_id: str = "media-image-1") -> bytes:
    fields = [
        uint_field(1, 3),
        bytes_field(3, builtin_string("sender")),
        bytes_field(4, builtin_string("receiver")),
        bytes_field(5, builtin_string("private body")),
        uint_field(6, 0),
        uint_field(7, 1),
        bytes_field(8, b""),
        uint_field(9, 7),
        bytes_field(11, builtin_string(media_id)),
        bytes_field(12, uint_field(1, 3)),
    ]
    return b"".join(fields)


def chat_list(media_id: str = "media-image-1") -> bytes:
    message = image_message(media_id)
    return uint_field(1, 1) + bytes_field(2, message)


def png_bytes() -> bytes:
    output = io.BytesIO()
    Image.new("RGB", (8, 5), (20, 40, 60)).save(output, format="PNG")
    return output.getvalue()


def encrypt(plaintext: bytes) -> bytes:
    pad = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad]) * pad
    encryptor = Cipher(
        algorithms.AES(PASSPHRASE[:16]),
        modes.ECB(),
    ).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def selection_database() -> sqlite3.Connection:
    connection = sqlite3.connect(":memory:")
    connection.executescript(
        """
        CREATE TABLE MsgSegments(
            OffSet INTEGER,
            Length INTEGER,
            FilePath TEXT,
            SegmentId TEXT
        );
        CREATE TABLE MsgMedia(
            MediaId INTEGER,
            MsgSegmentId INTEGER,
            MediaIdStr TEXT
        );
        CREATE TABLE MsgFileSegment(
            MapKey TEXT,
            InnerOffSet INTEGER,
            Length INTEGER,
            TotalLen INTEGER,
            OffSet INTEGER,
            FileName TEXT
        );
        """
    )
    return connection


def populate_selection_database(
    connection: sqlite3.Connection,
    *,
    text_offset: int = 32,
    media_offset: int = 64,
) -> None:
    text_cipher = encrypt(chat_list())
    media_cipher = encrypt(png_bytes())
    connection.execute(
        "INSERT INTO MsgSegments VALUES(?,?,?,?)",
        (text_offset, len(text_cipher), "BAK_0_TEXT", "1"),
    )
    connection.execute(
        "INSERT INTO MsgMedia VALUES(?,?,?)",
        (7, 1, "media-image-1"),
    )
    connection.execute(
        "INSERT INTO MsgFileSegment VALUES(?,?,?,?,?,?)",
        (
            "7",
            0,
            len(media_cipher),
            len(media_cipher),
            media_offset,
            "BAK_0_MEDIA",
        ),
    )
    connection.commit()


class FakeRecord:
    def __init__(self, path: Path) -> None:
        metadata = path.stat()
        self.path = path
        self.size = metadata.st_size
        self.mtime_ns = metadata.st_mtime_ns
        self.file_id = metadata.st_ino
        self.identity = (self.size, self.mtime_ns, self.file_id)


class MutatingOutput(io.BytesIO):
    def __init__(self, source: Path) -> None:
        super().__init__()
        self.source = source
        self.mutated = False

    def write(self, value: bytes) -> int:
        if not self.mutated:
            self.source.write_bytes(self.source.read_bytes() + b"x")
            self.mutated = True
        return super().write(value)


class OfficialBackupE1PureTests(unittest.TestCase):
    def test_strict_aes_protobuf_and_image_validation(self) -> None:
        text_plaintext = decrypt_legacy_segment(
            encrypt(chat_list()),
            PASSPHRASE,
        )
        try:
            validation = validate_bak_chat_msg_list(text_plaintext)
            self.assertEqual(validation.message_count, 1)
            self.assertEqual(
                validation.image_media_identifiers,
                ("media-image-1",),
            )
        finally:
            for index in range(len(text_plaintext)):
                text_plaintext[index] = 0
        media_plaintext = decrypt_legacy_segment(
            encrypt(png_bytes()),
            PASSPHRASE,
        )
        try:
            image = validate_image_media(media_plaintext)
            self.assertEqual((image.width, image.height), (8, 5))
            self.assertEqual(image.format_family, "png")
        finally:
            for index in range(len(media_plaintext)):
                media_plaintext[index] = 0

    def test_wrong_key_and_invalid_padding_fail_closed(self) -> None:
        ciphertext = encrypt(chat_list())
        with self.assertRaises(OfficialBackupE1Error):
            decrypt_legacy_segment(
                ciphertext,
                b"fedcba9876543210fedcba9876543210",
            )
        corrupted = bytearray(ciphertext)
        corrupted[-1] ^= 1
        with self.assertRaises(OfficialBackupE1Error):
            decrypt_legacy_segment(corrupted, PASSPHRASE)

    def test_protobuf_rejects_count_required_and_trailing_errors(self) -> None:
        message = image_message()
        with self.assertRaisesRegex(
            OfficialBackupE1Error,
            "count/list",
        ):
            validate_bak_chat_msg_list(
                uint_field(1, 2) + bytes_field(2, message)
            )
        with self.assertRaises(OfficialBackupE1Error):
            validate_bak_chat_msg_list(chat_list() + b"\x80")

    def test_media_fragment_coverage_is_exact(self) -> None:
        valid = [
            ("7", 0, 16, 32, 100, "BAK_0_MEDIA"),
            ("7", 16, 16, 32, 200, "BAK_1_MEDIA"),
        ]
        selection = validate_media_fragments(valid)
        self.assertEqual(selection.total_length, 32)
        for replacement in (
            [
                ("7", 0, 16, 48, 100, "BAK_0_MEDIA"),
                ("7", 32, 16, 48, 200, "BAK_1_MEDIA"),
            ],
            [
                ("7", 0, 32, 48, 100, "BAK_0_MEDIA"),
                ("7", 16, 16, 48, 200, "BAK_1_MEDIA"),
            ],
            [valid[0], valid[0]],
        ):
            with self.assertRaises(OfficialBackupE1Error):
                validate_media_fragments(replacement)

    def test_path_escape_case_and_cipher_size_are_rejected(self) -> None:
        with self.assertRaises(OfficialBackupE1Error):
            validate_media_fragments(
                [("7", 0, 16, 16, 0, "../BAK_0_MEDIA")]
            )
        with self.assertRaises(OfficialBackupE1Error):
            validate_media_fragments(
                [("7", 0, 15, 15, 0, "BAK_0_MEDIA")]
            )
        with self.assertRaises(OfficialBackupE1Error):
            validate_media_fragments(
                [
                    (
                        "7",
                        0,
                        MAX_MEDIA_CIPHERTEXT_BYTES + 16,
                        MAX_MEDIA_CIPHERTEXT_BYTES + 16,
                        0,
                        "BAK_0_MEDIA",
                    )
                ]
            )

    def test_deterministic_database_selection_and_association(self) -> None:
        connection = selection_database()
        text_cipher = encrypt(chat_list())
        media_cipher = encrypt(png_bytes())
        connection.executemany(
            "INSERT INTO MsgSegments VALUES(?,?,?,?)",
            [
                (64, len(text_cipher) + 16, "BAK_1_TEXT", "2"),
                (32, len(text_cipher), "BAK_0_TEXT", "1"),
            ],
        )
        connection.executemany(
            "INSERT INTO MsgMedia VALUES(?,?,?)",
            [
                (8, 2, "other"),
                (7, 1, "media-image-1"),
            ],
        )
        connection.execute(
            "INSERT INTO MsgFileSegment VALUES(?,?,?,?,?,?)",
            (
                "7",
                0,
                len(media_cipher),
                len(media_cipher),
                128,
                "BAK_0_MEDIA",
            ),
        )
        text = _select_text_locator(connection)
        self.assertEqual(text.segment_id, "1")
        media = _select_media(
            connection,
            text=text,
            image_media_identifiers=("media-image-1",),
        )
        self.assertEqual(media.map_key, "7")
        self.assertEqual(media.total_length, len(media_cipher))

    def test_source_change_during_exact_range_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "BAK_0_TEXT"
            source.write_bytes(b"a" * 64)
            record = FakeRecord(source)
            with self.assertRaises(OfficialBackupE1Error):
                _copy_exact_range(
                    record,
                    offset=0,
                    length=16,
                    output=MutatingOutput(source),
                    process_counter=lambda: 0,
                )

    def test_conflicting_heavy_operation_fails_closed(self) -> None:
        with self.assertRaises(OfficialBackupE1Error) as raised:
            _require_no_heavy_operation(lambda: 1)
        self.assertEqual(raised.exception.code, "heavy_operation_running")


class OfficialBackupE1IntegrationTests(unittest.TestCase):
    def _fixture(
        self,
        root: Path,
    ) -> tuple[Path, Path, Path, sqlite3.Connection, dict[str, object]]:
        source = root / "source"
        intake = root / "intake"
        output = root / "output"
        source.mkdir()
        intake.mkdir()
        text_cipher = encrypt(chat_list())
        media_cipher = encrypt(png_bytes())
        (source / "Backup.db").write_bytes(b"synthetic")
        (source / "BAK_0_TEXT").write_bytes(
            b"t" * 32 + text_cipher + b"tail"
        )
        (source / "BAK_0_MEDIA").write_bytes(
            b"m" * 64 + media_cipher + b"tail"
        )
        database = selection_database()
        populate_selection_database(database)
        topology = _topology_summary(_scan_source(source), SOURCE_ID)
        intake_report = {
            "database_triplet": {
                "members": {
                    "database": {"sha256": "a" * 64}
                }
            },
            "topology": topology,
        }
        return source, intake, output, database, intake_report

    def _patches(
        self,
        database: sqlite3.Connection,
        intake_report: dict[str, object],
    ) -> tuple[mock._patch, ...]:
        def bind(**_kwargs: object) -> tuple[dict[str, object], MutableSecret]:
            return intake_report, MutableSecret(bytearray(PASSPHRASE))

        return (
            mock.patch(
                "wechat_archive.experiments.official_backup_e1."
                "_bind_e1_inputs",
                side_effect=bind,
            ),
            mock.patch(
                "wechat_archive.experiments.official_backup_e1."
                "_open_selection_database",
                return_value=database,
            ),
            mock.patch(
                "wechat_archive.experiments.official_backup_e1."
                "restrict_file_acl"
            ),
            mock.patch(
                "wechat_archive.experiments.official_backup_e1."
                "audit_file_acl",
                return_value={"allowed_sid_count": 2},
            ),
            mock.patch(
                "wechat_archive.experiments.official_backup_e1."
                "_GlobalObservationLock",
                side_effect=lambda: nullcontext(),
            ),
        )

    def test_create_verify_publish_is_private_and_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, intake, output, database, intake_report = self._fixture(
                root
            )
            patches = self._patches(database, intake_report)
            with patches[0], patches[1], patches[2], patches[3], patches[4]:
                created = create_official_backup_e1_sample(
                    source_root=source,
                    intake_root=intake,
                    output_root=output,
                    source_id=SOURCE_ID,
                    intake_id=INTAKE_ID,
                    intake_manifest_sha256=INTAKE_MANIFEST,
                    keyring_path=root / "keyring.dpapi",
                    keyring_id=KEYRING_ID,
                    schema_root=root / "schema",
                    schema_id=SCHEMA_ID,
                    schema_manifest_sha256=SCHEMA_MANIFEST,
                    e1_id=E1_ID,
                    operation_id="wp31-e1-create-synthetic",
                    code_commit=COMMIT,
                    process_counter=lambda: 0,
                    heavy_operation_counter=lambda: 0,
                )
            self.assertTrue(created["staging_ready"])
            staging = output / "staging" / E1_ID
            self.assertFalse((staging / "COMPLETE").exists())
            public_text = (staging / "e1-report.json").read_text(
                encoding="utf-8"
            )
            for forbidden in (
                "private body",
                "media-image-1",
                "BAK_0_TEXT",
                "BAK_0_MEDIA",
                str(source),
            ):
                self.assertNotIn(forbidden, public_text)
            private = output / "private" / E1_ID
            self.assertEqual(
                {item.name for item in private.iterdir()},
                {"text.cipher", "media.cipher", "plan.json"},
            )
            all_persisted = b"".join(
                item.read_bytes()
                for item in list(staging.iterdir())
                + list(private.iterdir())
            )
            self.assertNotIn(b"private body", all_persisted)
            database = selection_database()
            populate_selection_database(database)
            patches = self._patches(database, intake_report)
            with patches[0], patches[1], patches[2], patches[3], patches[4]:
                evidence = verify_and_publish_official_backup_e1_sample(
                    intake_root=intake,
                    output_root=output,
                    source_id=SOURCE_ID,
                    intake_id=INTAKE_ID,
                    intake_manifest_sha256=INTAKE_MANIFEST,
                    keyring_path=root / "keyring.dpapi",
                    keyring_id=KEYRING_ID,
                    schema_root=root / "schema",
                    schema_id=SCHEMA_ID,
                    schema_manifest_sha256=SCHEMA_MANIFEST,
                    e1_id=E1_ID,
                    operation_id="wp31-e1-verify-synthetic",
                    code_commit=COMMIT,
                    heavy_operation_counter=lambda: 0,
                )
            artifact = output / "derived" / E1_ID
            verified = verify_published_official_backup_e1_sample(
                artifact,
                expected_source_id=SOURCE_ID,
                expected_intake_id=INTAKE_ID,
                expected_intake_manifest_sha256=INTAKE_MANIFEST,
                expected_keyring_id=KEYRING_ID,
                expected_schema_id=SCHEMA_ID,
                expected_schema_manifest_sha256=SCHEMA_MANIFEST,
                expected_e1_id=E1_ID,
                expected_manifest_sha256=evidence["manifest_sha256"],
            )
            self.assertEqual(verified["verifier_result"], "success")
            self.assertTrue((artifact / "COMPLETE").is_file())

    def test_verifier_rejects_private_cipher_tamper_without_complete(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, intake, output, database, intake_report = self._fixture(
                root
            )
            patches = self._patches(database, intake_report)
            with patches[0], patches[1], patches[2], patches[3], patches[4]:
                create_official_backup_e1_sample(
                    source_root=source,
                    intake_root=intake,
                    output_root=output,
                    source_id=SOURCE_ID,
                    intake_id=INTAKE_ID,
                    intake_manifest_sha256=INTAKE_MANIFEST,
                    keyring_path=root / "keyring.dpapi",
                    keyring_id=KEYRING_ID,
                    schema_root=root / "schema",
                    schema_id=SCHEMA_ID,
                    schema_manifest_sha256=SCHEMA_MANIFEST,
                    e1_id=E1_ID,
                    operation_id="wp31-e1-create-tamper",
                    code_commit=COMMIT,
                    process_counter=lambda: 0,
                    heavy_operation_counter=lambda: 0,
                )
            media_path = (
                output / "private" / E1_ID / "media.cipher"
            )
            tampered = bytearray(media_path.read_bytes())
            tampered[0] ^= 1
            media_path.write_bytes(tampered)
            database = selection_database()
            populate_selection_database(database)
            patches = self._patches(database, intake_report)
            with patches[0], patches[1], patches[2], patches[3], patches[4]:
                with self.assertRaises(OfficialBackupE1Error) as raised:
                    verify_and_publish_official_backup_e1_sample(
                        intake_root=intake,
                        output_root=output,
                        source_id=SOURCE_ID,
                        intake_id=INTAKE_ID,
                        intake_manifest_sha256=INTAKE_MANIFEST,
                        keyring_path=root / "keyring.dpapi",
                        keyring_id=KEYRING_ID,
                        schema_root=root / "schema",
                        schema_id=SCHEMA_ID,
                        schema_manifest_sha256=SCHEMA_MANIFEST,
                        e1_id=E1_ID,
                        operation_id="wp31-e1-verify-tamper",
                        code_commit=COMMIT,
                        heavy_operation_counter=lambda: 0,
                    )
            self.assertEqual(raised.exception.code, "private_cipher_invalid")
            staging = output / "staging" / E1_ID
            self.assertFalse((staging / "COMPLETE").exists())
            self.assertFalse((staging / "manifest.json").exists())

    def test_running_weixin_blocks_before_any_source_payload_read(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, intake, output, database, intake_report = self._fixture(
                root
            )
            patches = self._patches(database, intake_report)
            with patches[0], patches[1], patches[2], patches[3], patches[4]:
                with self.assertRaises(OfficialBackupE1Error) as raised:
                    create_official_backup_e1_sample(
                        source_root=source,
                        intake_root=intake,
                        output_root=output,
                        source_id=SOURCE_ID,
                        intake_id=INTAKE_ID,
                        intake_manifest_sha256=INTAKE_MANIFEST,
                        keyring_path=root / "keyring.dpapi",
                        keyring_id=KEYRING_ID,
                        schema_root=root / "schema",
                        schema_id=SCHEMA_ID,
                        schema_manifest_sha256=SCHEMA_MANIFEST,
                        e1_id=E1_ID,
                        operation_id="wp31-e1-running-client",
                        code_commit=COMMIT,
                        process_counter=lambda: 1,
                        heavy_operation_counter=lambda: 0,
                    )
            self.assertEqual(raised.exception.code, "weixin_still_running")
            self.assertFalse((output / "private" / E1_ID).exists())
            self.assertFalse((output / "staging" / E1_ID).exists())


if __name__ == "__main__":
    unittest.main()
