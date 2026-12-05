from __future__ import annotations

import hashlib
import hmac
import struct
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from sqlcipher3 import dbapi2 as sqlcipher

from wechat_archive.experiments.legacy_backup import (
    HMAC_SIZE,
    IV_SIZE,
    PAGE_SIZE,
    RESERVE_SIZE,
    MediaSegment,
    LegacyFormatError,
    decrypt_legacy_segment,
    derive_legacy_page_keys,
    validate_legacy_media_layout,
    validate_legacy_page1_hmac,
)


PASSPHRASE = "0123456789abcdef0123456789abcdef"


def build_synthetic_page1(passphrase: str = PASSPHRASE) -> bytes:
    salt = bytes(range(16))
    ciphertext_size = PAGE_SIZE - 16 - RESERVE_SIZE
    ciphertext = bytes(index % 251 for index in range(ciphertext_size))
    iv = b"\xa5" * IV_SIZE
    _, hmac_key = derive_legacy_page_keys(passphrase, salt)
    page_hmac = hmac.new(
        hmac_key,
        ciphertext + iv + struct.pack("<I", 1),
        hashlib.sha1,
    ).digest()
    return salt + ciphertext + iv + page_hmac + (b"\x00" * (RESERVE_SIZE - IV_SIZE - HMAC_SIZE))


def encrypt_ecb(plaintext: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(PASSPHRASE.encode("ascii")[:16]), modes.ECB()).encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()


def configure_legacy_sqlcipher(connection: sqlcipher.Connection, passphrase: str) -> None:
    connection.execute(f"PRAGMA key = '{passphrase}'")
    connection.execute("PRAGMA kdf_iter = 64000")
    connection.execute("PRAGMA cipher_page_size = 4096")
    connection.execute("PRAGMA cipher_hmac_algorithm = HMAC_SHA1")
    connection.execute("PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA1")


class PageOracleTests(unittest.TestCase):
    def test_valid_page_hmac(self) -> None:
        self.assertTrue(validate_legacy_page1_hmac(build_synthetic_page1(), PASSPHRASE))

    def test_wrong_passphrase_and_tamper_fail(self) -> None:
        page = build_synthetic_page1()
        self.assertFalse(validate_legacy_page1_hmac(page, "1" * 32))

        tampered = bytearray(page)
        tampered[100] ^= 0x01
        self.assertFalse(validate_legacy_page1_hmac(bytes(tampered), PASSPHRASE))

    def test_rejects_malformed_inputs(self) -> None:
        with self.assertRaises(LegacyFormatError):
            validate_legacy_page1_hmac(b"\x00" * 100, PASSPHRASE)
        with self.assertRaises(LegacyFormatError):
            validate_legacy_page1_hmac(build_synthetic_page1(), "not-a-key")


class SegmentTests(unittest.TestCase):
    def test_final_segment_strictly_unpads(self) -> None:
        plaintext = b"historical text segment"
        padder = padding.PKCS7(128).padder()
        padded = padder.update(plaintext) + padder.finalize()
        ciphertext = encrypt_ecb(padded)

        self.assertEqual(
            decrypt_legacy_segment(ciphertext, PASSPHRASE, final_segment=True),
            plaintext,
        )
        self.assertEqual(
            decrypt_legacy_segment(ciphertext, PASSPHRASE, final_segment=False),
            padded,
        )

    def test_invalid_padding_and_alignment_fail(self) -> None:
        invalid_padding = encrypt_ecb((b"A" * 15) + b"\x00")
        with self.assertRaises(LegacyFormatError):
            decrypt_legacy_segment(invalid_padding, PASSPHRASE, final_segment=True)
        with self.assertRaises(LegacyFormatError):
            decrypt_legacy_segment(b"not-block-aligned", PASSPHRASE, final_segment=False)


class MediaLayoutTests(unittest.TestCase):
    def test_accepts_contiguous_cross_file_layout(self) -> None:
        segments = [
            MediaSegment("BAK_1_MEDIA", 128, 16, 16, 32),
            MediaSegment("BAK_0_MEDIA", 64, 16, 0, 32),
        ]
        ordered = validate_legacy_media_layout(segments, max_total_length=1024)
        self.assertEqual([segment.inner_offset for segment in ordered], [0, 16])

    def test_rejects_holes_overlaps_inconsistent_totals_and_traversal(self) -> None:
        invalid_layouts = [
            [
                MediaSegment("BAK_0_MEDIA", 0, 16, 0, 48),
                MediaSegment("BAK_0_MEDIA", 16, 16, 32, 48),
            ],
            [
                MediaSegment("BAK_0_MEDIA", 0, 16, 0, 24),
                MediaSegment("BAK_0_MEDIA", 16, 16, 8, 24),
            ],
            [
                MediaSegment("BAK_0_MEDIA", 0, 16, 0, 32),
                MediaSegment("BAK_0_MEDIA", 16, 16, 16, 48),
            ],
            [MediaSegment(r"..\outside", 0, 16, 0, 16)],
            [MediaSegment(r"\outside", 0, 16, 0, 16)],
            [MediaSegment("", 0, 16, 0, 16)],
            [MediaSegment(".", 0, 16, 0, 16)],
            [MediaSegment("BAK:stream", 0, 16, 0, 16)],
            [MediaSegment("CON", 0, 16, 0, 16)],
            [MediaSegment("CON.txt", 0, 16, 0, 16)],
            [MediaSegment("trailing. ", 0, 16, 0, 16)],
            [MediaSegment("embedded\x00name", 0, 16, 0, 16)],
            [MediaSegment(r"folder\.\file", 0, 16, 0, 16)],
            [MediaSegment("BAK_0_MEDIA", -1, 16, 0, 16)],
            [MediaSegment("BAK_0_MEDIA", 0, 15, 0, 15)],
            [MediaSegment("BAK_0_MEDIA", 0, 16, 0, 16_000)],
        ]
        for layout in invalid_layouts:
            with self.subTest(layout=layout):
                with self.assertRaises(LegacyFormatError):
                    validate_legacy_media_layout(layout, max_total_length=1024)


class SqlcipherRoundTripTests(unittest.TestCase):
    def test_legacy_profile_round_trip_and_page_oracle(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database_path = Path(temporary) / "synthetic.db"

            connection = sqlcipher.connect(database_path)
            configure_legacy_sqlcipher(connection, PASSPHRASE)
            connection.execute("CREATE TABLE proof (value TEXT NOT NULL)")
            connection.execute("INSERT INTO proof VALUES ('synthetic-only')")
            connection.commit()
            connection.close()

            page = database_path.read_bytes()[:PAGE_SIZE]
            self.assertTrue(validate_legacy_page1_hmac(page, PASSPHRASE))

            reopened = sqlcipher.connect(database_path)
            configure_legacy_sqlcipher(reopened, PASSPHRASE)
            self.assertEqual(
                reopened.execute("SELECT value FROM proof").fetchone()[0],
                "synthetic-only",
            )
            self.assertEqual(reopened.execute("PRAGMA cipher_integrity_check").fetchall(), [])
            self.assertEqual(reopened.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            reopened.close()

            wrong = sqlcipher.connect(database_path)
            configure_legacy_sqlcipher(wrong, "1" * 32)
            with self.assertRaises(sqlcipher.DatabaseError):
                wrong.execute("SELECT count(*) FROM sqlite_master").fetchone()
            wrong.close()


if __name__ == "__main__":
    unittest.main()
