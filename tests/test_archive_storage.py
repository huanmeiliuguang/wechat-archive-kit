from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from wechat_archive.storage.archive import (
    ArchiveError,
    ArchiveStore,
    ImportMessage,
    VerifiedMaterialization,
)
from wechat_archive.storage.cas import CasError, ContentAddressedStore


class CasTests(unittest.TestCase):
    def test_deduplicates_and_detects_corrupt_existing_object(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            cas = ContentAddressedStore(Path(temporary) / "objects")
            first = cas.put_bytes(b"same")
            second = cas.put_bytes(b"same")
            self.assertFalse(first.reused)
            self.assertTrue(second.reused)
            self.assertEqual(first.path, second.path)
            self.assertEqual(cas.read_verified(first.sha256), b"same")
            first.path.write_bytes(b"corrupt")
            with self.assertRaises(CasError):
                cas.put_bytes(b"same")


class ArchiveStoreTests(unittest.TestCase):
    def _store(self, root: Path) -> ArchiveStore:
        return ArchiveStore(root / "archive.db", root / "objects")

    def _import(
        self,
        store: ArchiveStore,
        *,
        run_id: str,
        snapshot_id: str,
        body: str = "first",
        opaque: bytes | None = None,
        fail_after_items: int | None = None,
    ) -> None:
        materialization = VerifiedMaterialization(
            materialization_id=f"materialization-{snapshot_id}",
            snapshot_id=snapshot_id,
            snapshot_manifest_sha256="b" * 64,
            manifest_sha256="c" * 64,
            coverage_report_sha256="d" * 64,
            verification_contract="synthetic-a7b-v1",
            coverage_scope="synthetic_messages",
            materializer_version="synthetic-materializer-v1",
        )
        store.import_messages(
            run_id=run_id,
            source_key="synthetic-source",
            source_kind="synthetic",
            account_locator_hash="a" * 64,
            materialization=materialization,
            parser_version="synthetic-v1",
            messages=[
                ImportMessage(
                    source_conversation_id="conversation-1",
                    conversation_kind="group",
                    source_message_id="message-1",
                    message_type="unknown" if opaque is not None else "text",
                    body_text=None if opaque is not None else body,
                    source_locator="database-1:row-1",
                    opaque_payload=opaque,
                    opaque_type_fingerprint=(
                        "synthetic/unknown" if opaque is not None else None
                    ),
                )
            ],
            expected_item_count=1,
            checkpoint_stream="messages",
            checkpoint_cursor={"row": 1},
            fail_after_items=fail_after_items,
        )

    def test_idempotent_revision_and_observation_semantics(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            store = self._store(root)
            self._import(store, run_id="run-1", snapshot_id="snapshot-1")
            self._import(store, run_id="run-2", snapshot_id="snapshot-1")
            self._import(
                store,
                run_id="run-3",
                snapshot_id="snapshot-2",
                body="second",
            )
            connection = sqlite3.connect(store.database)
            try:
                self.assertEqual(
                    connection.execute("SELECT count(*) FROM messages").fetchone()[0],
                    1,
                )
                revisions = connection.execute(
                    """
                    SELECT revision_index, body_text
                    FROM message_revisions
                    ORDER BY revision_index
                    """
                ).fetchall()
                self.assertEqual(revisions, [(1, "first"), (2, "second")])
                self.assertEqual(
                    connection.execute(
                        "SELECT count(*) FROM message_observations"
                    ).fetchone()[0],
                    2,
                )
                self.assertEqual(
                    connection.execute(
                        "SELECT count(*) FROM message_observation_runs"
                    ).fetchone()[0],
                    3,
                )
                checkpoint = connection.execute(
                    "SELECT committed_run_id FROM checkpoints"
                ).fetchone()
                self.assertEqual(checkpoint, ("run-3",))
            finally:
                connection.close()
            self.assertEqual(store.integrity()["quick_check"], [("ok",)])
            self.assertEqual(store.integrity()["foreign_key_check"], [])

    def test_unknown_payload_is_lossless_in_cas(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            store = self._store(root)
            payload = b"\x00synthetic-unknown\xff"
            self._import(
                store,
                run_id="run-opaque",
                snapshot_id="snapshot-opaque",
                opaque=payload,
            )
            connection = sqlite3.connect(store.database)
            try:
                record = connection.execute(
                    """
                    SELECT object_sha256, object_size, type_fingerprint
                    FROM opaque_objects
                    """
                ).fetchone()
            finally:
                connection.close()
            self.assertEqual(record[1:], (len(payload), "synthetic/unknown"))
            self.assertEqual(store.cas.read_verified(record[0]), payload)

    def test_failure_rolls_back_records_and_checkpoint(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            store = self._store(root)
            with self.assertRaisesRegex(ArchiveError, "synthetic"):
                self._import(
                    store,
                    run_id="run-failed",
                    snapshot_id="snapshot-failed",
                    fail_after_items=1,
                )
            connection = sqlite3.connect(store.database)
            try:
                for table in (
                    "sources",
                    "snapshots",
                    "import_runs",
                    "messages",
                    "message_revisions",
                    "message_observations",
                    "checkpoints",
                ):
                    self.assertEqual(
                        connection.execute(
                            f"SELECT count(*) FROM {table}"
                        ).fetchone()[0],
                        0,
                    )
            finally:
                connection.close()

    def test_snapshot_manifest_identity_cannot_be_rewritten(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            store = self._store(root)
            self._import(store, run_id="run-1", snapshot_id="snapshot-1")
            with self.assertRaisesRegex(ArchiveError, "snapshot identity"):
                store.import_messages(
                    run_id="run-2",
                    source_key="synthetic-source",
                    source_kind="synthetic",
                    account_locator_hash="a" * 64,
                    materialization=VerifiedMaterialization(
                        materialization_id="materialization-snapshot-1-new",
                        snapshot_id="snapshot-1",
                        snapshot_manifest_sha256="e" * 64,
                        manifest_sha256="f" * 64,
                        coverage_report_sha256="1" * 64,
                        verification_contract="synthetic-a7b-v1",
                        coverage_scope="synthetic_messages",
                        materializer_version="synthetic-materializer-v1",
                    ),
                    parser_version="synthetic-v1",
                    messages=[],
                    expected_item_count=0,
                    checkpoint_stream="messages",
                    checkpoint_cursor={"row": 2},
                )
            connection = sqlite3.connect(store.database)
            try:
                self.assertEqual(
                    connection.execute(
                        """
                        SELECT manifest_sha256 FROM snapshots
                        WHERE snapshot_id = 'snapshot-1'
                        """
                    ).fetchone()[0],
                    "b" * 64,
                )
                self.assertEqual(
                    connection.execute(
                        "SELECT count(*) FROM import_runs"
                    ).fetchone()[0],
                    1,
                )
            finally:
                connection.close()

    def test_materialization_identity_cannot_be_rewritten(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            store = self._store(root)
            self._import(store, run_id="run-1", snapshot_id="snapshot-1")
            with self.assertRaisesRegex(
                ArchiveError,
                "materialization identity",
            ):
                store.import_messages(
                    run_id="run-2",
                    source_key="synthetic-source",
                    source_kind="synthetic",
                    account_locator_hash="a" * 64,
                    materialization=VerifiedMaterialization(
                        materialization_id="materialization-snapshot-1",
                        snapshot_id="snapshot-1",
                        snapshot_manifest_sha256="b" * 64,
                        manifest_sha256="e" * 64,
                        coverage_report_sha256="d" * 64,
                        verification_contract="synthetic-a7b-v1",
                        coverage_scope="synthetic_messages",
                        materializer_version="synthetic-materializer-v1",
                    ),
                    parser_version="synthetic-v1",
                    messages=[],
                    expected_item_count=0,
                    checkpoint_stream="messages",
                    checkpoint_cursor={"row": 2},
                )
            connection = sqlite3.connect(store.database)
            try:
                self.assertEqual(
                    connection.execute(
                        "SELECT count(*) FROM materializations"
                    ).fetchone()[0],
                    1,
                )
                self.assertEqual(
                    connection.execute(
                        "SELECT count(*) FROM import_runs"
                    ).fetchone()[0],
                    1,
                )
            finally:
                connection.close()

    def test_import_requires_closed_coverage_count(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            store = self._store(root)
            with self.assertRaisesRegex(ArchiveError, "coverage count"):
                store.import_messages(
                    run_id="run-open-coverage",
                    source_key="synthetic-source",
                    source_kind="synthetic",
                    account_locator_hash="a" * 64,
                    materialization=VerifiedMaterialization(
                        materialization_id="materialization-1",
                        snapshot_id="snapshot-1",
                        snapshot_manifest_sha256="b" * 64,
                        manifest_sha256="c" * 64,
                        coverage_report_sha256="d" * 64,
                        verification_contract="synthetic-a7b-v1",
                        coverage_scope="synthetic_messages",
                        materializer_version="synthetic-materializer-v1",
                    ),
                    parser_version="synthetic-v1",
                    messages=[],
                    expected_item_count=1,
                    checkpoint_stream="messages",
                    checkpoint_cursor={"row": 1},
                )
            connection = sqlite3.connect(store.database)
            try:
                self.assertEqual(
                    connection.execute(
                        "SELECT count(*) FROM import_runs"
                    ).fetchone()[0],
                    0,
                )
                self.assertEqual(
                    connection.execute(
                        "SELECT count(*) FROM checkpoints"
                    ).fetchone()[0],
                    0,
                )
            finally:
                connection.close()

    def test_v1_database_upgrades_without_rewriting_initial_migration(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            database = root / "archive.db"
            migration = (
                Path(__file__).parents[1]
                / "src"
                / "wechat_archive"
                / "storage"
                / "migrations"
                / "0001_initial.sql"
            ).read_bytes()
            connection = sqlite3.connect(database)
            try:
                connection.executescript(migration.decode("utf-8"))
                connection.execute(
                    """
                    CREATE TABLE schema_migrations (
                        version INTEGER PRIMARY KEY,
                        checksum TEXT NOT NULL,
                        applied_at TEXT NOT NULL
                    )
                    """
                )
                connection.execute(
                    """
                    INSERT INTO schema_migrations(version, checksum, applied_at)
                    VALUES (1, ?, 'synthetic')
                    """,
                    (hashlib.sha256(migration).hexdigest(),),
                )
                connection.commit()
            finally:
                connection.close()

            store = ArchiveStore(database, root / "objects")

            connection = sqlite3.connect(store.database)
            try:
                self.assertEqual(
                    connection.execute(
                        "SELECT version FROM schema_migrations ORDER BY version"
                    ).fetchall(),
                    [(1,), (2,), (3,)],
                )
                self.assertIsNotNone(
                    connection.execute(
                        """
                        SELECT name FROM sqlite_schema
                        WHERE type = 'table' AND name = 'materializations'
                        """
                    ).fetchone()
                )
                self.assertIsNotNone(
                    connection.execute(
                        """
                        SELECT name FROM sqlite_schema
                        WHERE type = 'table'
                          AND name = 'source_occurrences'
                        """
                    ).fetchone()
                )
                self.assertEqual(
                    connection.execute("PRAGMA journal_mode").fetchone()[0],
                    "delete",
                )
            finally:
                connection.close()


if __name__ == "__main__":
    unittest.main()
