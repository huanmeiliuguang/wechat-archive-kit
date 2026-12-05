from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from sqlcipher3 import dbapi2 as sqlcipher

from wechat_archive.experiments.pc_local_decrypt import (
    A6Error,
    SQLITE_HEADER,
    SOURCE_VIEW_ISOLATED_FULL_COPY,
    SOURCE_VIEW_ISOLATED_TRIMMED_ZERO_TAIL,
    export_consistent_plain_database,
)


PASSPHRASE = bytearray(b"0123456789abcdef0123456789abcdef")


def create_wal_database(path: Path) -> sqlcipher.Connection:
    connection = sqlcipher.connect(path)
    connection.execute("PRAGMA key='0123456789abcdef0123456789abcdef'")
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA wal_autocheckpoint=0")
    connection.execute("CREATE TABLE proof(value TEXT NOT NULL)")
    connection.execute("INSERT INTO proof VALUES ('synthetic-only')")
    connection.commit()
    return connection


def append_page(path: Path, fill: bytes) -> None:
    if len(fill) != 1:
        raise ValueError("fill must contain exactly one byte")
    with path.open("ab", buffering=0) as output:
        output.write(fill * 4096)
        output.flush()
        os.fsync(output.fileno())


class ConsistentExportTests(unittest.TestCase):
    def test_exports_committed_wal_state_to_plain_sqlite(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            encrypted = root / "encrypted.db"
            output = root / "output" / "plain.tmp"
            writer = create_wal_database(encrypted)
            try:
                wal = Path(f"{encrypted}-wal")
                shm = Path(f"{encrypted}-shm")
                self.assertTrue(wal.is_file())
                self.assertTrue(shm.is_file())
                source_shm_before = shm.read_bytes()
                source_shm_mtime_before = shm.stat().st_mtime_ns
                evidence = export_consistent_plain_database(
                    encrypted,
                    output,
                    PASSPHRASE,
                )
                self.assertEqual(shm.read_bytes(), source_shm_before)
                self.assertEqual(
                    shm.stat().st_mtime_ns,
                    source_shm_mtime_before,
                )
            finally:
                writer.close()

            self.assertTrue(output.read_bytes().startswith(SQLITE_HEADER))
            self.assertTrue(evidence.cipher_integrity_ok)
            self.assertTrue(evidence.quick_check_ok)
            self.assertTrue(evidence.integrity_check_ok)
            self.assertEqual(
                evidence.source_view_strategy,
                SOURCE_VIEW_ISOLATED_FULL_COPY,
            )
            self.assertEqual(evidence.source_preallocated_zero_tail_pages, 0)

            plain = sqlite3.connect(
                output.resolve().as_uri() + "?mode=ro&immutable=1",
                uri=True,
            )
            try:
                self.assertEqual(
                    plain.execute("SELECT value FROM proof").fetchone()[0],
                    "synthetic-only",
                )
            finally:
                plain.close()

    def test_wrong_key_does_not_leave_plain_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            encrypted = root / "encrypted.db"
            output = root / "output" / "plain.tmp"
            writer = create_wal_database(encrypted)
            try:
                with self.assertRaisesRegex(A6Error, "第一页"):
                    export_consistent_plain_database(
                        encrypted,
                        output,
                        bytearray(b"1" * 32),
                    )
            finally:
                writer.close()
            self.assertFalse(output.exists())

    def test_empty_schema_is_rejected_and_output_path_can_be_reused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            empty = root / "empty.db"
            usable = root / "usable.db"
            output = root / "output" / "plain.tmp"

            empty_writer = sqlcipher.connect(empty)
            empty_writer.execute(
                "PRAGMA key='0123456789abcdef0123456789abcdef'"
            )
            empty_writer.execute("CREATE TABLE discarded(value INTEGER)")
            empty_writer.execute("DROP TABLE discarded")
            empty_writer.commit()
            empty_writer.close()

            with self.assertRaisesRegex(A6Error, "Schema"):
                export_consistent_plain_database(empty, output, PASSPHRASE)
            self.assertFalse(output.exists())

            writer = create_wal_database(usable)
            try:
                evidence = export_consistent_plain_database(
                    usable,
                    output,
                    PASSPHRASE,
                )
            finally:
                writer.close()
            self.assertGreater(evidence.output_schema_objects, 0)
            self.assertTrue(output.exists())

    def test_exports_database_with_preallocated_zero_tail(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            encrypted = root / "encrypted.db"
            output = root / "output" / "plain.tmp"
            writer = sqlcipher.connect(encrypted)
            writer.execute(
                "PRAGMA key='0123456789abcdef0123456789abcdef'"
            )
            writer.execute("CREATE TABLE proof(value TEXT NOT NULL)")
            writer.execute("INSERT INTO proof VALUES ('synthetic-only')")
            writer.commit()
            writer.close()
            append_page(encrypted, b"\x00")
            append_page(encrypted, b"\x00")

            evidence = export_consistent_plain_database(
                encrypted,
                output,
                PASSPHRASE,
            )

            self.assertEqual(
                evidence.source_view_strategy,
                SOURCE_VIEW_ISOLATED_TRIMMED_ZERO_TAIL,
            )
            self.assertEqual(evidence.source_preallocated_zero_tail_pages, 2)
            self.assertEqual(
                evidence.source_verified_main_page_count + 2,
                evidence.source_physical_page_count,
            )
            self.assertTrue(evidence.cipher_integrity_ok)
            self.assertTrue(evidence.quick_check_ok)
            self.assertTrue(evidence.integrity_check_ok)
            self.assertEqual(
                list(output.parent.glob(".a7b-source-view-*")),
                [],
            )

    def test_nonzero_invalid_tail_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            encrypted = root / "encrypted.db"
            output = root / "output" / "plain.tmp"
            writer = sqlcipher.connect(encrypted)
            writer.execute(
                "PRAGMA key='0123456789abcdef0123456789abcdef'"
            )
            writer.execute("CREATE TABLE proof(value TEXT NOT NULL)")
            writer.commit()
            writer.close()
            append_page(encrypted, b"\x01")

            with self.assertRaisesRegex(A6Error, "完整性"):
                export_consistent_plain_database(
                    encrypted,
                    output,
                    PASSPHRASE,
                )

            self.assertFalse(output.exists())
            self.assertEqual(
                list(output.parent.glob(".a7b-source-view-*")),
                [],
            )

    def test_zero_tail_view_preserves_wal_extended_state(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            encrypted = root / "encrypted.db"
            output = root / "output" / "plain.tmp"
            writer = create_wal_database(encrypted)
            try:
                append_page(encrypted, b"\x00")
                append_page(encrypted, b"\x00")
                evidence = export_consistent_plain_database(
                    encrypted,
                    output,
                    PASSPHRASE,
                )
            finally:
                writer.close()

            self.assertEqual(
                evidence.source_view_strategy,
                SOURCE_VIEW_ISOLATED_TRIMMED_ZERO_TAIL,
            )
            self.assertGreater(
                evidence.source_logical_page_count,
                evidence.source_verified_main_page_count,
            )
            plain = sqlite3.connect(
                output.resolve().as_uri() + "?mode=ro&immutable=1",
                uri=True,
            )
            try:
                self.assertEqual(
                    plain.execute("SELECT value FROM proof").fetchone()[0],
                    "synthetic-only",
                )
            finally:
                plain.close()


if __name__ == "__main__":
    unittest.main()
