from __future__ import annotations

import hashlib
import io
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from wechat_archive.experiments.official_backup_packed_cas import (
    AesStreamError,
    PackedCas,
    PackedCasError,
    PackedContentAddressedStore,
    decrypt_aes_ecb_pkcs7_stream,
    decrypt_aes128_ecb_pkcs7_fragments,
)


PASSPHRASE = b"0123456789abcdef0123456789abcdef"


def encrypt(value: bytes) -> bytes:
    padding = 16 - (len(value) % 16)
    padded = value + bytes([padding]) * padding
    encryptor = Cipher(
        algorithms.AES(PASSPHRASE[:16]),
        modes.ECB(),
    ).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def encrypt_raw_block(value: bytes) -> bytes:
    if len(value) != 16:
        raise ValueError("raw block must be 16 bytes")
    encryptor = Cipher(
        algorithms.AES(PASSPHRASE[:16]),
        modes.ECB(),
    ).encryptor()
    return encryptor.update(value) + encryptor.finalize()


class PackedCasTests(unittest.TestCase):
    def test_commit_reopen_deduplicate_and_verify(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "cas"
            store = PackedContentAddressedStore(root, pack_size=64)
            first = store.put_stream(
                io.BytesIO(b"alpha"),
                expected_max_size=5,
                expected_size=5,
                chunk_size=2,
            )
            self.assertFalse(first.reused)
            receipt = store.commit()
            self.assertEqual(receipt.committed_object_count, 1)
            store.close()

            reopened = PackedContentAddressedStore(root, pack_size=64)
            second = reopened.put_stream(
                io.BytesIO(b"alpha"),
                expected_max_size=5,
                expected_size=5,
            )
            self.assertTrue(second.reused)
            reopened.commit()
            summary = reopened.verify_all_slices(chunk_size=2)
            self.assertEqual(summary.object_count, 1)
            self.assertEqual(summary.payload_bytes, 5)
            self.assertEqual(summary.pack_bytes, 5)
            reopened.close()

    def test_pack_rollover_never_crosses_pack(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            store = PackedContentAddressedStore(
                Path(temporary) / "cas",
                pack_size=10,
            )
            first = store.put_stream(
                io.BytesIO(b"123456"),
                expected_max_size=6,
                expected_size=6,
            )
            second = store.put_stream(
                io.BytesIO(b"abcdef"),
                expected_max_size=6,
                expected_size=6,
            )
            store.commit()
            self.assertNotEqual(first.pack_name, second.pack_name)
            self.assertEqual(first.offset, 0)
            self.assertEqual(second.offset, 0)
            summary = store.verify_all_slices()
            self.assertEqual(summary.pack_count, 2)
            self.assertEqual(summary.pack_bytes, 12)
            store.close()

    def test_duplicate_pending_object_rolls_back_tail(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "cas"
            store = PackedContentAddressedStore(root, pack_size=64)
            first = store.put_stream(
                io.BytesIO(b"same"),
                expected_max_size=4,
            )
            second = store.put_stream(
                io.BytesIO(b"same"),
                expected_max_size=4,
            )
            self.assertFalse(first.reused)
            self.assertTrue(second.reused)
            pack = root / "packs" / first.pack_name
            self.assertEqual(pack.stat().st_size, 4)
            store.commit()
            self.assertEqual(store.verify_all_slices().object_count, 1)
            store.close()

    def test_producer_failure_rolls_back_current_object(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "cas"
            store = PackedContentAddressedStore(root, pack_size=64)

            def fail(output: io.BufferedIOBase) -> None:
                output.write(b"partial")
                raise RuntimeError("stop")

            with self.assertRaisesRegex(RuntimeError, "stop"):
                store.put_generated(fail, expected_max_size=16)
            pack = next((root / "packs").iterdir())
            self.assertEqual(pack.stat().st_size, 0)
            store.close()

    def test_reopen_repairs_only_uncommitted_tail(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "cas"
            store = PackedContentAddressedStore(root, pack_size=64)
            item = store.put_stream(
                io.BytesIO(b"committed"),
                expected_max_size=9,
            )
            store.commit()
            store.close()
            pack = root / "packs" / item.pack_name
            with pack.open("ab") as output:
                output.write(b"torn-tail")
                output.flush()
                os.fsync(output.fileno())
            reopened = PackedContentAddressedStore(root, pack_size=64)
            self.assertEqual(pack.stat().st_size, 9)
            self.assertEqual(reopened.verify_all_slices().payload_bytes, 9)
            reopened.close()

    def test_reopen_can_fail_closed_on_uncommitted_tail(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "cas"
            store = PackedContentAddressedStore(root, pack_size=64)
            item = store.put_stream(
                io.BytesIO(b"value"),
                expected_max_size=5,
            )
            store.commit()
            store.close()
            with (root / "packs" / item.pack_name).open("ab") as output:
                output.write(b"x")
            with self.assertRaisesRegex(
                PackedCasError,
                "uncommitted tail",
            ):
                PackedContentAddressedStore(
                    root,
                    pack_size=64,
                    repair_uncommitted_tail=False,
                )

    def test_slice_reader_is_seekable_and_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            store = PackedContentAddressedStore(
                Path(temporary) / "cas",
                pack_size=64,
            )
            item = store.put_stream(
                io.BytesIO(b"0123456789"),
                expected_max_size=10,
            )
            store.commit()
            with store.open_slice(item.sha256) as source:
                source.seek(3)
                self.assertEqual(source.read(4), b"3456")
                source.seek(-2, os.SEEK_END)
                self.assertEqual(source.read(100), b"89")
            store.close()

    def test_slice_verifier_rejects_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "cas"
            store = PackedContentAddressedStore(root, pack_size=64)
            item = store.put_stream(
                io.BytesIO(b"protected"),
                expected_max_size=9,
            )
            store.commit()
            pack = root / "packs" / item.pack_name
            with pack.open("r+b") as output:
                output.seek(item.offset)
                output.write(b"X")
            with self.assertRaisesRegex(
                PackedCasError,
                "failed verification",
            ):
                store.verify_slice(item.sha256, chunk_size=2)
            store.close()

    def test_verify_all_rejects_index_gap(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "cas"
            store = PackedContentAddressedStore(root, pack_size=64)
            item = store.put_stream(
                io.BytesIO(b"value"),
                expected_max_size=5,
            )
            store.commit()
            store.close()
            connection = sqlite3.connect(root / "packed-cas.sqlite")
            connection.execute(
                "UPDATE packed_cas_objects SET offset=1 WHERE sha256=?",
                (item.sha256,),
            )
            connection.commit()
            connection.close()
            reopened = PackedContentAddressedStore(root, pack_size=64)
            with self.assertRaisesRegex(
                PackedCasError,
                "gap, overlap or bounds",
            ):
                reopened.verify_all_slices()
            reopened.close()

    def test_close_rejects_uncommitted_objects(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            store = PackedContentAddressedStore(
                Path(temporary) / "cas",
                pack_size=64,
            )
            store.put_stream(
                io.BytesIO(b"pending"),
                expected_max_size=7,
            )
            with self.assertRaisesRegex(
                PackedCasError,
                "uncommitted",
            ):
                store.close()
            store.abort_pending()
            store.close()

    def test_m1_api_uses_caller_connection_and_iterable_chunks(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "cas"
            ledger = sqlite3.connect(Path(temporary) / "ledger.sqlite")
            store = PackedCas(root, ledger, pack_size_bytes=64)
            item = store.put_stream(
                [b"iter", b"able"],
                expected_max_size=8,
                expected_size=8,
            )
            self.assertEqual(item.length, 8)
            self.assertEqual(item.pack_id, 0)
            self.assertFalse(item.deduplicated)
            store.checkpoint()
            self.assertEqual(store.verify_slice(item).sha256, item.sha256)
            store.close()
            self.assertEqual(
                ledger.execute(
                    "SELECT COUNT(*) FROM packed_cas_objects"
                ).fetchone(),
                (1,),
            )
            ledger.close()

    def test_checkpoint_commits_caller_ledger_transaction_atomically(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            ledger = sqlite3.connect(Path(temporary) / "ledger.sqlite")
            store = PackedCas(
                Path(temporary) / "cas",
                ledger,
                pack_size_bytes=64,
            )
            ledger.execute(
                "CREATE TABLE work_outcomes"
                "(work_id TEXT PRIMARY KEY,status TEXT NOT NULL)"
            )
            item = store.put_stream(
                [b"payload"],
                expected_max_size=7,
            )
            ledger.execute(
                "INSERT INTO work_outcomes VALUES('work-1','complete')"
            )
            store.checkpoint()
            self.assertEqual(
                ledger.execute(
                    "SELECT status FROM work_outcomes WHERE work_id='work-1'"
                ).fetchone(),
                ("complete",),
            )
            self.assertEqual(store.verify_slice(item).size, 7)
            store.close()
            ledger.close()


class AesStreamingTests(unittest.TestCase):
    def test_arbitrary_fragment_boundaries_and_receipt(self) -> None:
        plaintext = b"fragment-boundary-" * 20 + b"end"
        ciphertext = encrypt(plaintext)
        fragments = [
            ciphertext[index : index + 1]
            for index in range(len(ciphertext))
        ]
        output = io.BytesIO()
        receipt = decrypt_aes128_ecb_pkcs7_fragments(
            fragments,
            PASSPHRASE,
            output,
            expected_ciphertext_bytes=len(ciphertext),
            maximum_ciphertext_bytes=len(ciphertext),
        )
        self.assertEqual(output.getvalue(), plaintext)
        self.assertEqual(receipt.ciphertext_bytes, len(ciphertext))
        self.assertEqual(receipt.plaintext_bytes, len(plaintext))
        self.assertEqual(
            receipt.ciphertext_sha256,
            hashlib.sha256(ciphertext).hexdigest(),
        )
        self.assertEqual(
            receipt.plaintext_sha256,
            hashlib.sha256(plaintext).hexdigest(),
        )

    def test_all_padding_lengths(self) -> None:
        for padding in range(1, 17):
            with self.subTest(padding=padding):
                plaintext = b"x" * (16 - padding)
                output = io.BytesIO()
                receipt = decrypt_aes128_ecb_pkcs7_fragments(
                    [encrypt(plaintext)],
                    PASSPHRASE,
                    output,
                    require_nonempty_plaintext=False,
                )
                self.assertEqual(output.getvalue(), plaintext)
                self.assertEqual(receipt.padding_bytes, padding)

    def test_invalid_padding_fails_closed(self) -> None:
        ciphertext = encrypt_raw_block(b"A" * 14 + b"\x02\x03")
        with self.assertRaisesRegex(
            AesStreamError,
            "padding",
        ):
            decrypt_aes128_ecb_pkcs7_fragments(
                [ciphertext],
                PASSPHRASE,
                io.BytesIO(),
            )

    def test_truncated_ciphertext_fails_closed(self) -> None:
        ciphertext = encrypt(b"value")
        with self.assertRaisesRegex(
            AesStreamError,
            "length mismatch|block aligned",
        ):
            decrypt_aes128_ecb_pkcs7_fragments(
                [ciphertext[:-1]],
                PASSPHRASE,
                io.BytesIO(),
                expected_ciphertext_bytes=len(ciphertext),
            )

    def test_empty_plaintext_is_rejected_by_default(self) -> None:
        with self.assertRaisesRegex(AesStreamError, "plaintext is empty"):
            decrypt_aes128_ecb_pkcs7_fragments(
                [encrypt(b"")],
                PASSPHRASE,
                io.BytesIO(),
            )

    def test_bad_passphrase_length_is_rejected(self) -> None:
        with self.assertRaisesRegex(AesStreamError, "exactly 32"):
            decrypt_aes128_ecb_pkcs7_fragments(
                [encrypt(b"value")],
                b"short",
                io.BytesIO(),
            )

    def test_decrypts_directly_into_uncommitted_pack_tail(self) -> None:
        plaintext = b"opaque-object" * 31
        ciphertext = encrypt(plaintext)
        fragments = (
            ciphertext[:3],
            ciphertext[3:19],
            ciphertext[19:77],
            ciphertext[77:],
        )
        with tempfile.TemporaryDirectory() as temporary:
            store = PackedContentAddressedStore(
                Path(temporary) / "cas",
                pack_size=1024,
            )
            result = store.put_generated(
                lambda output: decrypt_aes128_ecb_pkcs7_fragments(
                    fragments,
                    PASSPHRASE,
                    output,
                    expected_ciphertext_bytes=len(ciphertext),
                ),
                expected_max_size=len(ciphertext),
            )
            self.assertEqual(result.object.size, len(plaintext))
            self.assertEqual(
                result.object.sha256,
                hashlib.sha256(plaintext).hexdigest(),
            )
            self.assertEqual(
                result.producer_result.plaintext_sha256,
                result.object.sha256,
            )
            store.commit()
            with store.open_slice(result.object.sha256) as source:
                self.assertEqual(source.read(), plaintext)
            store.close()

    def test_invalid_padding_never_becomes_a_pack_object(self) -> None:
        ciphertext = encrypt_raw_block(b"A" * 14 + b"\x02\x03")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "cas"
            store = PackedContentAddressedStore(root, pack_size=64)
            with self.assertRaises(AesStreamError):
                store.put_generated(
                    lambda output: decrypt_aes_ecb_pkcs7_stream(
                        [ciphertext],
                        PASSPHRASE,
                        output,
                        expected_ciphertext_bytes=16,
                    ),
                    expected_max_size=16,
                )
            pack = next((root / "packs").iterdir())
            self.assertEqual(pack.stat().st_size, 0)
            self.assertEqual(store.verify_all_slices().object_count, 0)
            store.close()

    def test_m1_stream_alias_chunks_large_fragment_internally(self) -> None:
        plaintext = b"x" * 1000
        ciphertext = encrypt(plaintext)
        output = io.BytesIO()
        receipt = decrypt_aes_ecb_pkcs7_stream(
            [ciphertext],
            PASSPHRASE,
            output,
            expected_ciphertext_bytes=len(ciphertext),
            chunk_size=7,
        )
        self.assertEqual(output.getvalue(), plaintext)
        self.assertEqual(receipt.plaintext_bytes, len(plaintext))


if __name__ == "__main__":
    unittest.main()
