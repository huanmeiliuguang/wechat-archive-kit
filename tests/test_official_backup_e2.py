from __future__ import annotations

import hashlib
import itertools
import sqlite3
import unittest

from cryptography.hazmat.primitives.ciphers import (
    Cipher,
    algorithms,
    modes,
)

from wechat_archive.experiments.official_backup_e1 import (
    MAX_TEXT_CIPHERTEXT_BYTES,
    decrypt_legacy_segment,
    validate_bak_chat_msg_list,
)
from wechat_archive.experiments.official_backup_e2 import (
    TEXT_EXTENT_SELECTOR_SHA256,
    TEXT_EXTENT_SELECTOR_SQL,
    SQLITE_MAX_INTEGER,
    OfficialBackupE2Error,
    select_text_extent,
)


PASSPHRASE = b"0123456789abcdef0123456789abcdef"


def _varint(value: int) -> bytes:
    result = bytearray()
    while value > 0x7F:
        result.append((value & 0x7F) | 0x80)
        value >>= 7
    result.append(value)
    return bytes(result)


def _uint_field(number: int, value: int) -> bytes:
    return _varint(number << 3) + _varint(value)


def _bytes_field(number: int, value: bytes) -> bytes:
    return _varint((number << 3) | 2) + _varint(len(value)) + value


def _builtin_string(value: str) -> bytes:
    return _bytes_field(1, value.encode("utf-8"))


def _chat_list() -> bytes:
    message = b"".join(
        (
            _uint_field(1, 3),
            _bytes_field(3, _builtin_string("sender")),
            _bytes_field(4, _builtin_string("receiver")),
            _bytes_field(5, _builtin_string("synthetic body")),
            _uint_field(6, 0),
            _uint_field(7, 1),
            _bytes_field(8, b""),
            _uint_field(9, 7),
            _bytes_field(11, _builtin_string("media-synthetic")),
            _bytes_field(12, _uint_field(1, 3)),
        )
    )
    return _uint_field(1, 1) + _bytes_field(2, message)


def _encrypt(plaintext: bytes) -> bytes:
    pad = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad]) * pad
    encryptor = Cipher(
        algorithms.AES(PASSPHRASE[:16]),
        modes.ECB(),
    ).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def _database() -> sqlite3.Connection:
    connection = sqlite3.connect(":memory:")
    connection.execute(
        """
        CREATE TABLE MsgSegments(
            OffSet,
            Length,
            FilePath,
            SegmentId
        )
        """
    )
    return connection


class OfficialBackupE2Tests(unittest.TestCase):
    def test_selector_is_text_first_and_contract_is_pinned(self) -> None:
        self.assertEqual(
            TEXT_EXTENT_SELECTOR_SHA256,
            hashlib.sha256(
                TEXT_EXTENT_SELECTOR_SQL.encode("utf-8")
            ).hexdigest(),
        )
        self.assertNotIn("SegmentId", TEXT_EXTENT_SELECTOR_SQL)
        self.assertNotIn("MsgMedia", TEXT_EXTENT_SELECTOR_SQL)
        self.assertEqual(
            TEXT_EXTENT_SELECTOR_SHA256,
            "217eceff288187b259a836f8f484ad1b"
            "be0f5e87b850ecdf676fde8f9fd6b935",
        )

    def test_opaque_segment_id_and_missing_media_do_not_filter_extent(
        self,
    ) -> None:
        connection = _database()
        ciphertext = _encrypt(_chat_list())
        connection.execute(
            "INSERT INTO MsgSegments VALUES(?,?,?,?)",
            (
                64,
                len(ciphertext),
                "BAK_0_TEXT",
                "opaque/non-decimal",
            ),
        )
        extent = select_text_extent(connection)
        self.assertEqual(
            extent.private_record(),
            {
                "container": "BAK_0_TEXT",
                "length": len(ciphertext),
                "offset": 64,
            },
        )

    def test_selection_is_deterministic_and_deduplicates_aliases(
        self,
    ) -> None:
        rows = (
            (96, 48, "BAK_1_TEXT", "opaque-a"),
            (64, 48, "BAK_0_TEXT", "opaque-b"),
            (32, 48, "BAK_0_TEXT", "opaque-c"),
            (32, 48, "BAK_0_TEXT", "opaque-d"),
        )
        for insertion_order in itertools.permutations(rows):
            with self.subTest(insertion_order=insertion_order):
                connection = _database()
                connection.executemany(
                    "INSERT INTO MsgSegments VALUES(?,?,?,?)",
                    insertion_order,
                )
                extent = select_text_extent(connection)
                self.assertEqual(extent.container, "BAK_0_TEXT")
                self.assertEqual(extent.offset, 32)
                self.assertEqual(extent.length, 48)
                connection.close()

    def test_invalid_paths_types_and_lengths_are_filtered(self) -> None:
        connection = _database()
        connection.executemany(
            "INSERT INTO MsgSegments VALUES(?,?,?,?)",
            (
                (0, 16, "../BAK_0_TEXT", "a"),
                (0, 16, "BAK_x_TEXT", "b"),
                (0, 16, "BAK_0_text", "c"),
                (-1, 16, "BAK_0_TEXT", "d"),
                (0, 15, "BAK_0_TEXT", "e"),
                ("0", 16, "BAK_0_TEXT", "f"),
                (0, 17, "BAK_0_TEXT", "g"),
                (
                    0,
                    MAX_TEXT_CIPHERTEXT_BYTES + 16,
                    "BAK_0_TEXT",
                    "h",
                ),
                (0, 16, b"BAK_0_TEXT", "i"),
                (0, 16, "BAK__TEXT", "j"),
                (0, 16, "BAK_١_TEXT", "k"),
                (
                    0,
                    16,
                    "BAK_" + ("1" * 120) + "_TEXT",
                    "l",
                ),
                (
                    SQLITE_MAX_INTEGER,
                    16,
                    "BAK_0_TEXT",
                    "m",
                ),
                (0, 16, "BAK_0_TEXT\x00x", "n"),
            ),
        )
        with self.assertRaises(OfficialBackupE2Error) as raised:
            select_text_extent(connection)
        self.assertEqual(raised.exception.code, "text_extent_unavailable")

    def test_postcondition_rejects_embedded_nul_container(self) -> None:
        class Result:
            @staticmethod
            def fetchone() -> tuple[int, int, str]:
                return (0, 16, "BAK_0_TEXT\x00")

        class Connection:
            @staticmethod
            def execute(
                _sql: str,
                _parameters: tuple[int, int, int],
            ) -> Result:
                return Result()

        with self.assertRaises(OfficialBackupE2Error) as raised:
            select_text_extent(Connection())
        self.assertEqual(
            raised.exception.code,
            "text_extent_contract_invalid",
        )

    def test_stdlib_sqlite_error_is_converted(self) -> None:
        connection = sqlite3.connect(":memory:")
        with self.assertRaises(OfficialBackupE2Error) as raised:
            select_text_extent(connection)
        self.assertEqual(raised.exception.code, "text_extent_query_failed")

    def test_selected_synthetic_extent_decrypts_and_parses(self) -> None:
        connection = _database()
        ciphertext = _encrypt(_chat_list())
        container = b"x" * 32 + ciphertext + b"tail"
        connection.execute(
            "INSERT INTO MsgSegments VALUES(?,?,?,?)",
            (
                32,
                len(ciphertext),
                "BAK_7_TEXT",
                "opaque",
            ),
        )
        extent = select_text_extent(connection)
        selected = container[
            extent.offset : extent.offset + extent.length
        ]
        plaintext = decrypt_legacy_segment(selected, PASSPHRASE)
        try:
            validation = validate_bak_chat_msg_list(plaintext)
            self.assertEqual(validation.message_count, 1)
            self.assertEqual(
                validation.image_media_identifiers,
                ("media-synthetic",),
            )
        finally:
            for index in range(len(plaintext)):
                plaintext[index] = 0


if __name__ == "__main__":
    unittest.main()
