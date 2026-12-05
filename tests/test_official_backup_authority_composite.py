from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wechat_archive.analysis.real_artifact import (
    build_and_verify_staging_manifest,
    publish_staging_directory,
    write_json,
)
from wechat_archive.experiments import (
    official_backup_authority_composite as a1,
)


HASH_A = "a" * 64
HASH_B = "b" * 64
HASH_C = "c" * 64
COMMIT = "1" * 40
SOURCE_ID = "official-backup-source-test"
MATERIALIZATION_ID = "official-backup-full-materialization-test"
PC_ID = "archive-version-semantic-test"
A1_ID = "official-backup-authority-composite-test"


def _publish(root: Path, artifact_id: str) -> tuple[Path, str]:
    staging = root / f"{artifact_id}.staging"
    destination = root / artifact_id
    manifest_sha256 = build_and_verify_staging_manifest(staging)
    publish_staging_directory(
        staging, destination, manifest_sha256=manifest_sha256
    )
    return destination, manifest_sha256


def _materialization_database(path: Path) -> None:
    connection = sqlite3.connect(path)
    connection.executescript(
        """
        PRAGMA foreign_keys=ON;
        CREATE TABLE text_extent_ledger(
            extent_occurrence_id TEXT PRIMARY KEY
        );
        CREATE TABLE message_ledger(
            message_occurrence_id TEXT PRIMARY KEY,
            extent_occurrence_id TEXT NOT NULL,
            message_ordinal INTEGER NOT NULL,
            raw_message_sha256 TEXT NOT NULL,
            terminal_status TEXT NOT NULL,
            FOREIGN KEY(extent_occurrence_id)
                REFERENCES text_extent_ledger(extent_occurrence_id)
        );
        CREATE TABLE messages(
            message_occurrence_id TEXT PRIMARY KEY,
            message_type INTEGER,
            timestamp_ms INTEGER,
            from_user TEXT,
            to_user TEXT,
            body TEXT,
            body_sha256 TEXT,
            semantic_status TEXT NOT NULL,
            FOREIGN KEY(message_occurrence_id)
                REFERENCES message_ledger(message_occurrence_id)
        );
        CREATE TABLE media_objects(
            media_occurrence_id TEXT PRIMARY KEY,
            canonical_plan_sha256 TEXT NOT NULL,
            fragment_count INTEGER NOT NULL,
            ciphertext_bytes INTEGER NOT NULL,
            ciphertext_sha256 TEXT,
            plaintext_sha256 TEXT,
            plaintext_bytes INTEGER,
            cas_pack_id INTEGER,
            cas_offset INTEGER,
            decode_state TEXT,
            format_family TEXT,
            width INTEGER,
            height INTEGER,
            terminal_status TEXT NOT NULL,
            error_code TEXT
        );
        CREATE TABLE cas_objects(
            plaintext_sha256 TEXT PRIMARY KEY,
            plaintext_bytes INTEGER NOT NULL,
            pack_id INTEGER NOT NULL,
            pack_offset INTEGER NOT NULL,
            pack_length INTEGER NOT NULL
        );
        CREATE TABLE message_media_resolution(
            message_occurrence_id TEXT NOT NULL,
            media_ordinal INTEGER NOT NULL,
            media_occurrence_id TEXT,
            resolution_status TEXT NOT NULL
        );
        CREATE TABLE message_media_preferences(
            message_occurrence_id TEXT PRIMARY KEY,
            preferred_media_occurrence_id TEXT NOT NULL,
            preference_algorithm_version TEXT NOT NULL,
            preferred_display_role TEXT NOT NULL,
            original_role_verified INTEGER NOT NULL
        );
        """
    )
    connection.execute(
        "INSERT INTO text_extent_ledger VALUES('extent-1')"
    )
    messages = (
        ("m1", 1, 1_700_000_000_000, "alice", "bob", "hello"),
        ("m2", 1, 1_700_000_001_000, "alice", "bob", "official"),
        ("m3", 1, 1_700_000_002_000, "alice", "bob", "repeat"),
        ("m4", 1, 1_600_000_000_000, "alice", "bob", "old"),
    )
    for ordinal, (mid, kind, stamp, sender, receiver, body) in enumerate(
        messages
    ):
        connection.execute(
            "INSERT INTO message_ledger VALUES(?,?,?,?,?)",
            (mid, "extent-1", ordinal, hashlib.sha256(mid.encode()).hexdigest(), "recognized"),
        )
        connection.execute(
            "INSERT INTO messages VALUES(?,?,?,?,?,?,?,?)",
            (
                mid,
                kind,
                stamp,
                sender,
                receiver,
                body,
                hashlib.sha256(body.encode()).hexdigest(),
                "historical_semantic_candidate_v1",
            ),
        )
    connection.execute(
        "INSERT INTO cas_objects VALUES(?,?,?,?,?)",
        (HASH_C, 10, 0, 0, 10),
    )
    connection.execute(
        "INSERT INTO media_objects VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            "media-1",
            HASH_B,
            1,
            16,
            HASH_A,
            HASH_C,
            10,
            0,
            0,
            "decoded",
            "png",
            10,
            20,
            "static",
            None,
        ),
    )
    connection.execute(
        "INSERT INTO message_media_resolution VALUES(?,?,?,?)",
        ("m1", 0, "media-1", "resolved"),
    )
    connection.execute(
        "INSERT INTO message_media_preferences VALUES(?,?,?,?,?)",
        (
            "m1",
            "media-1",
            a1.IMAGE_PREFERENCE_VERSION,
            "preferred_display",
            0,
        ),
    )
    connection.commit()
    connection.execute("PRAGMA journal_mode=DELETE")
    connection.close()


def _make_materialization(root: Path) -> tuple[Path, str]:
    staging = root / f"{MATERIALIZATION_ID}.staging"
    staging.mkdir(parents=True)
    (staging / "cas" / "packs").mkdir(parents=True)
    _materialization_database(staging / a1.MATERIALIZATION_DATABASE)
    for number in range(18):
        (staging / "cas" / "packs" / f"pack-{number:06d}.bin").write_bytes(
            b"x"
        )
    write_json(
        staging / a1.MATERIALIZATION_REPORT,
        {
            "artifact_kind": "official_backup_full_materialization",
            "bindings": {"snapshot_manifest_sha256": HASH_A},
            "contracts": {"cas_physical_copy_count": 1},
            "coverage": {
                "backupfiles_live_source_accessed": False,
                "semantic_coverage_complete": False,
            },
            "format": {"protobuf_schema_verified": False},
            "materialization_artifact_id": MATERIALIZATION_ID,
            "media": {
                "cas_unique_bytes": 10,
                "cas_unique_object_count": 1,
                "failed_object_count": 0,
                "opaque_object_count": 0,
                "planned_object_count": 1,
                "static_object_count": 1,
            },
            "message_media_resolution": {
                "ambiguous": 0,
                "missing": 0,
                "resolved": 1,
            },
            "text": {"message_count": 4},
        },
    )
    write_json(
        staging / a1.MATERIALIZATION_RECEIPT,
        {
            "independent_media_payload_replay": True,
            "independent_packed_cas_verification": True,
            "independent_text_payload_replay": True,
            "materialization_artifact_id": MATERIALIZATION_ID,
            "result": "success",
        },
    )
    return _publish(root, MATERIALIZATION_ID)


def _make_pc_archive(root: Path) -> tuple[Path, str]:
    staging = root / f"{PC_ID}.staging"
    staging.mkdir(parents=True)
    connection = sqlite3.connect(staging / "query.sqlite")
    connection.execute(
        """
        CREATE TABLE messages(
            message_seq INTEGER PRIMARY KEY,
            sent_at_unix INTEGER,
            local_type INTEGER,
            sender_username TEXT,
            body TEXT
        )
        """
    )
    connection.executemany(
        "INSERT INTO messages VALUES(?,?,?,?,?)",
        (
            (1, 1_700_000_000, 1, "alice", "hello"),
            (2, 1_700_000_001, 1, "alice", "pc conflict"),
            (3, 1_700_000_002, 1, "alice", "repeat"),
            (4, 1_700_000_002, 1, "alice", "repeat"),
        ),
    )
    connection.commit()
    connection.close()
    write_json(
        staging / "archive-summary.json",
        {
            "artifact_id": PC_ID,
            "artifact_kind": "semantic_archive_version",
            "message_count": 4,
            "semantic_contract": "snapshot-local-message-query-v1",
        },
    )
    write_json(staging / "query-contract.json", {"schema_version": 1})
    write_json(staging / "semantic-evidence.json", {"schema_version": 1})
    return _publish(root, PC_ID)


def _pointers(root: Path) -> tuple[Path, ...]:
    root.mkdir(parents=True, exist_ok=True)
    result = []
    for number in range(5):
        path = root / f"active-{number}.json"
        write_json(path, {"schema_version": 1, "value": number})
        result.append(path)
    return tuple(result)


class OfficialBackupAuthorityCompositeTests(unittest.TestCase):
    def test_creator_and_independent_verifier_publish_shadow(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            materialization, materialization_hash = _make_materialization(
                root / "materializations"
            )
            pc_archive, pc_hash = _make_pc_archive(root / "pc")
            output = root / "output"
            pointers = _pointers(root / "pointers")
            created = a1.create_official_backup_authority_composite(
                materialization_root=materialization,
                pc_archive_root=pc_archive,
                output_root=output,
                source_id=SOURCE_ID,
                materialization_id=MATERIALIZATION_ID,
                materialization_manifest_sha256=materialization_hash,
                pc_archive_version_id=PC_ID,
                pc_archive_manifest_sha256=pc_hash,
                a1_id=A1_ID,
                operation_id="wp32-a1-create-test",
                code_commit=COMMIT,
                protected_active_pointer_paths=pointers,
            )
            self.assertEqual(created["state"], "created_staging")
            self.assertEqual(
                created["reconciliation"],
                {
                    "ambiguous": 1,
                    "conflict": 1,
                    "matched": 1,
                    "reconciliation_count": 4,
                    "reconciliation_sha256": (
                        created["reconciliation"][
                            "reconciliation_sha256"
                        ]
                    ),
                    "source_only": 1,
                },
            )
            verified = (
                a1.verify_and_publish_official_backup_authority_composite(
                    materialization_root=materialization,
                    pc_archive_root=pc_archive,
                    output_root=output,
                    source_id=SOURCE_ID,
                    materialization_id=MATERIALIZATION_ID,
                    materialization_manifest_sha256=(
                        materialization_hash
                    ),
                    pc_archive_version_id=PC_ID,
                    pc_archive_manifest_sha256=pc_hash,
                    a1_id=A1_ID,
                    creator_operation_id="wp32-a1-create-test",
                    operation_id="wp32-a1-verify-test",
                    code_commit=COMMIT,
                    protected_active_pointer_paths=pointers,
                )
            )
            self.assertEqual(verified["state"], "verified_published")
            published = output / "derived" / A1_ID
            self.assertTrue((published / "COMPLETE").is_file())
            self.assertFalse(
                (published / "cas").exists(),
                "A1 must not copy the 76 GB child CAS",
            )
            checked = (
                a1.verify_published_official_backup_authority_composite(
                    published,
                    expected_a1_id=A1_ID,
                    expected_manifest_sha256=verified[
                        "manifest_sha256"
                    ],
                )
            )
            self.assertTrue(checked["historical_backfill_complete"])

    def test_wrong_materialization_binding_fails_before_staging(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            materialization, _ = _make_materialization(
                root / "materializations"
            )
            pc_archive, pc_hash = _make_pc_archive(root / "pc")
            output = root / "output"
            with self.assertRaises(
                a1.OfficialBackupAuthorityCompositeError
            ) as raised:
                a1.create_official_backup_authority_composite(
                    materialization_root=materialization,
                    pc_archive_root=pc_archive,
                    output_root=output,
                    source_id=SOURCE_ID,
                    materialization_id=MATERIALIZATION_ID,
                    materialization_manifest_sha256=HASH_A,
                    pc_archive_version_id=PC_ID,
                    pc_archive_manifest_sha256=pc_hash,
                    a1_id=A1_ID,
                    operation_id="wp32-a1-create-wrong-binding",
                    code_commit=COMMIT,
                    protected_active_pointer_paths=_pointers(
                        root / "pointers"
                    ),
                )
            self.assertEqual(
                raised.exception.code, "materialization_binding_invalid"
            )
            self.assertFalse(
                (output / "staging" / f"{A1_ID}.staging").exists()
            )

    def test_verifier_rejects_reconciliation_tamper_without_complete(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            materialization, materialization_hash = _make_materialization(
                root / "materializations"
            )
            pc_archive, pc_hash = _make_pc_archive(root / "pc")
            output = root / "output"
            pointers = _pointers(root / "pointers")
            a1.create_official_backup_authority_composite(
                materialization_root=materialization,
                pc_archive_root=pc_archive,
                output_root=output,
                source_id=SOURCE_ID,
                materialization_id=MATERIALIZATION_ID,
                materialization_manifest_sha256=materialization_hash,
                pc_archive_version_id=PC_ID,
                pc_archive_manifest_sha256=pc_hash,
                a1_id=A1_ID,
                operation_id="wp32-a1-create-tamper",
                code_commit=COMMIT,
                protected_active_pointer_paths=pointers,
            )
            staging = output / "staging" / f"{A1_ID}.staging"
            connection = sqlite3.connect(
                staging / a1.DATABASE_NAME
            )
            connection.execute(
                "UPDATE official_reconciliation SET outcome='source_only' "
                "WHERE official_message_seq=1"
            )
            connection.commit()
            connection.close()
            with self.assertRaises(
                a1.OfficialBackupAuthorityCompositeError
            ) as raised:
                a1.verify_and_publish_official_backup_authority_composite(
                    materialization_root=materialization,
                    pc_archive_root=pc_archive,
                    output_root=output,
                    source_id=SOURCE_ID,
                    materialization_id=MATERIALIZATION_ID,
                    materialization_manifest_sha256=(
                        materialization_hash
                    ),
                    pc_archive_version_id=PC_ID,
                    pc_archive_manifest_sha256=pc_hash,
                    a1_id=A1_ID,
                    creator_operation_id="wp32-a1-create-tamper",
                    operation_id="wp32-a1-verify-tamper",
                    code_commit=COMMIT,
                    protected_active_pointer_paths=pointers,
                )
            self.assertEqual(
                raised.exception.code,
                "reconciliation_recalculation_mismatch",
            )
            self.assertFalse((staging / "COMPLETE").exists())

    def test_pointer_change_stops_creator(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            materialization, materialization_hash = _make_materialization(
                root / "materializations"
            )
            pc_archive, pc_hash = _make_pc_archive(root / "pc")
            pointers = _pointers(root / "pointers")
            original = a1._pointer_commitments
            calls = 0

            def changed(paths: tuple[Path, ...]) -> tuple[str, ...]:
                nonlocal calls
                calls += 1
                value = original(paths)
                if calls > 1:
                    return (*value[:-1], HASH_A)
                return value

            with mock.patch.object(
                a1, "_pointer_commitments", side_effect=changed
            ):
                with self.assertRaises(
                    a1.OfficialBackupAuthorityCompositeError
                ) as raised:
                    a1.create_official_backup_authority_composite(
                        materialization_root=materialization,
                        pc_archive_root=pc_archive,
                        output_root=root / "output",
                        source_id=SOURCE_ID,
                        materialization_id=MATERIALIZATION_ID,
                        materialization_manifest_sha256=(
                            materialization_hash
                        ),
                        pc_archive_version_id=PC_ID,
                        pc_archive_manifest_sha256=pc_hash,
                        a1_id=A1_ID,
                        operation_id="wp32-a1-create-pointer-change",
                        code_commit=COMMIT,
                        protected_active_pointer_paths=pointers,
                    )
            self.assertEqual(
                raised.exception.code, "active_pointer_changed"
            )

    def test_report_contains_no_body_or_paths(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            materialization, materialization_hash = _make_materialization(
                root / "materializations"
            )
            pc_archive, pc_hash = _make_pc_archive(root / "pc")
            output = root / "output"
            a1.create_official_backup_authority_composite(
                materialization_root=materialization,
                pc_archive_root=pc_archive,
                output_root=output,
                source_id=SOURCE_ID,
                materialization_id=MATERIALIZATION_ID,
                materialization_manifest_sha256=materialization_hash,
                pc_archive_version_id=PC_ID,
                pc_archive_manifest_sha256=pc_hash,
                a1_id=A1_ID,
                operation_id="wp32-a1-create-sensitive",
                code_commit=COMMIT,
                protected_active_pointer_paths=_pointers(
                    root / "pointers"
                ),
            )
            raw = (
                output
                / "staging"
                / f"{A1_ID}.staging"
                / a1.REPORT_NAME
            ).read_text("utf-8")
            self.assertNotIn("hello", raw)
            self.assertNotIn(str(root), raw)
            self.assertNotIn("alice", raw)
            self.assertEqual(
                json.loads(raw)["format"][
                    "current_protobuf_schema_status"
                ],
                "unknown",
            )


if __name__ == "__main__":
    unittest.main()
