from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wechat_archive.experiments import official_backup_full_plan as full_plan


def _database() -> sqlite3.Connection:
    connection = sqlite3.connect(":memory:")
    connection.executescript(
        """
        CREATE TABLE MsgSegments(
          OffSet INTEGER,
          Length INTEGER,
          FilePath TEXT
        );
        CREATE TABLE MsgMedia(
          MediaId INTEGER,
          MediaIdStr TEXT,
          MsgSegmentId INTEGER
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


def _records(
    *,
    text_bytes: int = 64,
    media_bytes: int = 1024,
) -> dict[str, dict[str, object]]:
    return {
        "BAK_0_TEXT": {
            "mtime_ns": 1,
            "sha256": "a" * 64,
            "size": text_bytes,
        },
        "BAK_0_MEDIA": {
            "mtime_ns": 1,
            "sha256": "b" * 64,
            "size": media_bytes,
        },
    }


class FullPlanAggregateTests(unittest.TestCase):
    def test_text_denominator_keeps_duplicates_and_union(self) -> None:
        connection = _database()
        connection.executemany(
            "INSERT INTO MsgSegments VALUES(?,?,?)",
            (
                (0, 16, "BAK_0_TEXT"),
                (0, 16, "BAK_0_TEXT"),
                (32, 16, "BAK_0_TEXT"),
            ),
        )
        result = full_plan._text_plan(connection, _records())
        self.assertEqual(result["all_extent_count"], 3)
        self.assertEqual(result["valid_extent_count"], 3)
        self.assertEqual(result["distinct_extent_count"], 2)
        self.assertEqual(result["duplicate_group_count"], 1)
        self.assertEqual(result["duplicate_extra_count"], 1)
        self.assertEqual(result["referenced_union_bytes"], 32)
        self.assertEqual(result["unreferenced_bytes"], 32)

    def test_text_commitment_is_insertion_order_independent(self) -> None:
        rows = (
            (32, 16, "BAK_0_TEXT"),
            (0, 16, "BAK_0_TEXT"),
            (0, 16, "BAK_0_TEXT"),
        )
        first = _database()
        second = _database()
        first.executemany("INSERT INTO MsgSegments VALUES(?,?,?)", rows)
        second.executemany(
            "INSERT INTO MsgSegments VALUES(?,?,?)", reversed(rows)
        )
        self.assertEqual(
            full_plan._text_plan(first, _records()),
            full_plan._text_plan(second, _records()),
        )

    def test_text_overlap_is_reported_not_filtered(self) -> None:
        connection = _database()
        connection.executemany(
            "INSERT INTO MsgSegments VALUES(?,?,?)",
            (
                (0, 32, "BAK_0_TEXT"),
                (16, 32, "BAK_0_TEXT"),
            ),
        )
        result = full_plan._text_plan(connection, _records())
        self.assertEqual(result["all_extent_count"], 2)
        self.assertEqual(result["overlap_extent_count"], 1)

    def test_media_accepts_unaligned_fragments_when_total_is_aligned(
        self,
    ) -> None:
        connection = _database()
        connection.executemany(
            "INSERT INTO MsgFileSegment VALUES(?,?,?,?,?,?)",
            (
                ("1", 0, 7, 16, 0, "BAK_0_MEDIA"),
                ("1", 7, 9, 16, 7, "BAK_0_MEDIA"),
            ),
        )
        connection.execute(
            "INSERT INTO MsgMedia VALUES(?,?,?)", (1, "media-1", 1)
        )
        result = full_plan._media_plan(connection, _records())
        self.assertEqual(result["object_count"], 1)
        self.assertEqual(result["closed_object_count"], 1)
        self.assertEqual(result["ciphertext_upper_bound_bytes"], 16)

    def test_media_exact_duplicate_and_identical_plan_are_deduped(
        self,
    ) -> None:
        connection = _database()
        rows = (
            ("1", 0, 7, 16, 0, "BAK_0_MEDIA"),
            ("1", 0, 7, 16, 0, "BAK_0_MEDIA"),
            ("1", 7, 9, 16, 7, "BAK_0_MEDIA"),
            ("2", 0, 7, 16, 0, "BAK_0_MEDIA"),
            ("2", 7, 9, 16, 7, "BAK_0_MEDIA"),
        )
        connection.executemany(
            "INSERT INTO MsgFileSegment VALUES(?,?,?,?,?,?)", rows
        )
        connection.executemany(
            "INSERT INTO MsgMedia VALUES(?,?,?)",
            ((1, "media-1", 1), (2, "media-2", 1)),
        )
        result = full_plan._media_plan(connection, _records())
        self.assertEqual(result["object_count"], 2)
        self.assertEqual(result["canonical_plan_count"], 1)
        self.assertEqual(result["duplicate_fragment_extra_count"], 1)
        self.assertEqual(result["ciphertext_upper_bound_bytes"], 16)

    def test_media_different_locator_for_same_logical_range_is_deferred(
        self,
    ) -> None:
        connection = _database()
        connection.executemany(
            "INSERT INTO MsgFileSegment VALUES(?,?,?,?,?,?)",
            (
                ("1", 0, 16, 16, 0, "BAK_0_MEDIA"),
                ("1", 0, 16, 16, 32, "BAK_0_MEDIA"),
            ),
        )
        connection.execute(
            "INSERT INTO MsgMedia VALUES(?,?,?)", (1, "media-1", 1)
        )
        result = full_plan._media_plan(connection, _records())
        self.assertEqual(result["closed_object_count"], 0)
        self.assertEqual(
            result["object_flag_counts"]["payload_compare_required"], 1
        )

    def test_media_object_over_512_mib_is_not_format_rejected(self) -> None:
        size = 512 * 1024 * 1024 + 16
        connection = _database()
        connection.execute(
            "INSERT INTO MsgFileSegment VALUES(?,?,?,?,?,?)",
            ("1", 0, size, size, 0, "BAK_0_MEDIA"),
        )
        connection.execute(
            "INSERT INTO MsgMedia VALUES(?,?,?)", (1, "media-1", 1)
        )
        result = full_plan._media_plan(
            connection, _records(media_bytes=size)
        )
        self.assertEqual(result["closed_object_count"], 1)
        self.assertEqual(result["object_over_512_mib_count"], 1)

    def test_budget_exact_equality_passes_and_plus_one_fails(self) -> None:
        connection = _database()
        connection.execute(
            "INSERT INTO MsgSegments VALUES(?,?,?)",
            (0, 16, "BAK_0_TEXT"),
        )
        connection.execute(
            "INSERT INTO MsgFileSegment VALUES(?,?,?,?,?,?)",
            ("1", 0, 16, 16, 0, "BAK_0_MEDIA"),
        )
        connection.execute(
            "INSERT INTO MsgMedia VALUES(?,?,?)", (1, "media-1", 1)
        )
        fixed = (
            full_plan.MESSAGE_AUTHORITY_RESERVE_BYTES
            + full_plan.COMPOSITE_AND_INDEX_RESERVE_BYTES
            + full_plan.FIXED_RUNTIME_RESERVE_BYTES
            + 16
        )
        exact = full_plan.compute_full_plan(
            connection,
            records=_records(),
            snapshot_total_bytes=0,
            triplet_bytes=0,
            budget_bytes=fixed,
        )
        self.assertTrue(exact["budget"]["within_budget"])
        over = full_plan.compute_full_plan(
            connection,
            records=_records(),
            snapshot_total_bytes=1,
            triplet_bytes=0,
            budget_bytes=fixed,
        )
        self.assertFalse(over["budget"]["within_budget"])
        self.assertIn(
            "space_budget_exceeded", over["decision"]["blockers"]
        )

    def test_ambiguous_media_identifier_blocks_materialization(self) -> None:
        connection = _database()
        connection.execute(
            "INSERT INTO MsgSegments VALUES(?,?,?)",
            (0, 16, "BAK_0_TEXT"),
        )
        connection.executemany(
            "INSERT INTO MsgFileSegment VALUES(?,?,?,?,?,?)",
            (
                ("1", 0, 16, 16, 0, "BAK_0_MEDIA"),
                ("2", 0, 16, 16, 16, "BAK_0_MEDIA"),
            ),
        )
        connection.executemany(
            "INSERT INTO MsgMedia VALUES(?,?,?)",
            ((1, "same", 1), (2, "same", 1)),
        )
        plan = full_plan.compute_full_plan(
            connection,
            records=_records(),
            snapshot_total_bytes=1,
            triplet_bytes=0,
        )
        self.assertFalse(plan["decision"]["materialization_ready"])
        self.assertIn(
            "media_identifier_ambiguous", plan["decision"]["blockers"]
        )

    def test_media_structural_gap_blocks_materialization(self) -> None:
        connection = _database()
        connection.execute(
            "INSERT INTO MsgSegments VALUES(?,?,?)",
            (0, 16, "BAK_0_TEXT"),
        )
        connection.execute(
            "INSERT INTO MsgFileSegment VALUES(?,?,?,?,?,?)",
            ("1", 4, 12, 16, 0, "BAK_0_MEDIA"),
        )
        connection.execute(
            "INSERT INTO MsgMedia VALUES(?,?,?)", (1, "media-1", 1)
        )
        plan = full_plan.compute_full_plan(
            connection,
            records=_records(),
            snapshot_total_bytes=1,
            triplet_bytes=0,
        )
        self.assertFalse(plan["decision"]["materialization_ready"])
        self.assertIn(
            "media_structure_not_closed", plan["decision"]["blockers"]
        )

    def test_text_duplicate_blocks_materialization(self) -> None:
        connection = _database()
        connection.executemany(
            "INSERT INTO MsgSegments VALUES(?,?,?)",
            (
                (0, 16, "BAK_0_TEXT"),
                (0, 16, "BAK_0_TEXT"),
            ),
        )
        connection.execute(
            "INSERT INTO MsgFileSegment VALUES(?,?,?,?,?,?)",
            ("1", 0, 16, 16, 0, "BAK_0_MEDIA"),
        )
        connection.execute(
            "INSERT INTO MsgMedia VALUES(?,?,?)", (1, "media-1", 1)
        )
        plan = full_plan.compute_full_plan(
            connection,
            records=_records(),
            snapshot_total_bytes=1,
            triplet_bytes=0,
        )
        self.assertIn(
            "text_extent_duplicate", plan["decision"]["blockers"]
        )


class FullPlanPublicationTests(unittest.TestCase):
    SOURCE_ID = "official-backup-source-synthetic"
    INTAKE_ID = "official-backup-intake-synthetic"
    KEYRING_ID = "official-backup-keyring-synthetic"
    SCHEMA_ID = "official-backup-schema-synthetic"
    SNAPSHOT_ID = "official-backup-full-synthetic"
    PLAN_ID = "official-backup-full-plan-synthetic"
    INTAKE_HASH = "a" * 64
    SCHEMA_HASH = "b" * 64
    SNAPSHOT_HASH = "c" * 64
    COMMIT = "d" * 40

    def _plan(self) -> dict[str, object]:
        return {
            "budget": {
                "projected_peak_bytes": 123,
                "within_budget": True,
            },
            "decision": {
                "blockers": [],
                "materialization_ready": True,
                "object_level_fail_closed_allowed": True,
                "status": "go",
            },
            "media": {"fragment_row_count": 2, "object_count": 1},
            "text": {"all_extent_count": 1, "ciphertext_bytes": 16},
        }

    def _create(self, root: Path) -> None:
        with (
            mock.patch.object(
                full_plan, "_safe_output_root", return_value=root
            ),
            mock.patch.object(full_plan, "_protect_write_roots"),
            mock.patch.object(
                full_plan,
                "_run_recalculation",
                return_value=(self._plan(), 32),
            ),
        ):
            result = full_plan.create_official_backup_full_plan(
                snapshot_root=root / "snapshot",
                intake_root=root / "intake",
                keyring_path=root / "keyring",
                schema_root=root / "schema",
                output_root=root,
                source_id=self.SOURCE_ID,
                intake_id=self.INTAKE_ID,
                intake_manifest_sha256=self.INTAKE_HASH,
                keyring_id=self.KEYRING_ID,
                schema_id=self.SCHEMA_ID,
                schema_manifest_sha256=self.SCHEMA_HASH,
                snapshot_id=self.SNAPSHOT_ID,
                snapshot_manifest_sha256=self.SNAPSHOT_HASH,
                plan_id=self.PLAN_ID,
                operation_id="wp32-p1-synthetic-create",
                code_commit=self.COMMIT,
            )
        self.assertEqual(result["state"], "created_staging")

    def test_creator_never_writes_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._create(root)
            staging = root / "staging" / f"{self.PLAN_ID}.staging"
            self.assertTrue((staging / full_plan.REPORT_NAME).is_file())
            self.assertFalse((staging / "COMPLETE").exists())
            self.assertFalse((staging / "manifest.json").exists())

    def test_verifier_recalculates_and_publishes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._create(root)
            with (
                mock.patch.object(
                    full_plan, "_safe_output_root", return_value=root
                ),
                mock.patch.object(full_plan, "_protect_write_roots"),
                mock.patch.object(
                    full_plan,
                    "_run_recalculation",
                    return_value=(self._plan(), 32),
                ),
            ):
                result = (
                    full_plan.verify_and_publish_official_backup_full_plan(
                        snapshot_root=root / "snapshot",
                        intake_root=root / "intake",
                        keyring_path=root / "keyring",
                        schema_root=root / "schema",
                        output_root=root,
                        source_id=self.SOURCE_ID,
                        intake_id=self.INTAKE_ID,
                        intake_manifest_sha256=self.INTAKE_HASH,
                        keyring_id=self.KEYRING_ID,
                        schema_id=self.SCHEMA_ID,
                        schema_manifest_sha256=self.SCHEMA_HASH,
                        snapshot_id=self.SNAPSHOT_ID,
                        snapshot_manifest_sha256=self.SNAPSHOT_HASH,
                        plan_id=self.PLAN_ID,
                        creator_operation_id="wp32-p1-synthetic-create",
                        operation_id="wp32-p1-synthetic-verify",
                        code_commit=self.COMMIT,
                    )
                )
            self.assertEqual(result["state"], "verified_published")
            artifact = root / "derived" / self.PLAN_ID
            verified = full_plan.verify_published_official_backup_full_plan(
                artifact,
                expected_plan_id=self.PLAN_ID,
                expected_manifest_sha256=result["manifest_sha256"],
            )
            self.assertEqual(verified["verifier_result"], "success")

    def test_verifier_rejects_tampered_creator_report(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._create(root)
            report_path = (
                root
                / "staging"
                / f"{self.PLAN_ID}.staging"
                / full_plan.REPORT_NAME
            )
            report = full_plan.parse_canonical_json(
                report_path.read_bytes(),
                code="test",
                public_message="test",
            )
            report["full_plan"]["text"]["all_extent_count"] = 999
            full_plan.write_json(report_path, report)
            with (
                mock.patch.object(
                    full_plan, "_safe_output_root", return_value=root
                ),
                mock.patch.object(full_plan, "_protect_write_roots"),
                mock.patch.object(
                    full_plan,
                    "_run_recalculation",
                    return_value=(self._plan(), 32),
                ),
                self.assertRaisesRegex(
                    full_plan.OfficialBackupFullPlanError,
                    "独立重算不一致",
                ),
            ):
                full_plan.verify_and_publish_official_backup_full_plan(
                    snapshot_root=root / "snapshot",
                    intake_root=root / "intake",
                    keyring_path=root / "keyring",
                    schema_root=root / "schema",
                    output_root=root,
                    source_id=self.SOURCE_ID,
                    intake_id=self.INTAKE_ID,
                    intake_manifest_sha256=self.INTAKE_HASH,
                    keyring_id=self.KEYRING_ID,
                    schema_id=self.SCHEMA_ID,
                    schema_manifest_sha256=self.SCHEMA_HASH,
                    snapshot_id=self.SNAPSHOT_ID,
                    snapshot_manifest_sha256=self.SNAPSHOT_HASH,
                    plan_id=self.PLAN_ID,
                    creator_operation_id="wp32-p1-synthetic-create",
                    operation_id="wp32-p1-synthetic-tamper",
                    code_commit=self.COMMIT,
                )
            self.assertFalse(
                (root / "derived" / self.PLAN_ID).exists()
            )
            self.assertFalse((report_path.parent / "COMPLETE").exists())

    def test_verifier_rejects_tampered_coverage_before_publish(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._create(root)
            report_path = (
                root
                / "staging"
                / f"{self.PLAN_ID}.staging"
                / full_plan.REPORT_NAME
            )
            report = full_plan.parse_canonical_json(
                report_path.read_bytes(),
                code="test",
                public_message="test",
            )
            report["coverage"]["media_payload_read"] = True
            full_plan.write_json(report_path, report)
            with (
                mock.patch.object(
                    full_plan, "_safe_output_root", return_value=root
                ),
                mock.patch.object(full_plan, "_protect_write_roots"),
                mock.patch.object(
                    full_plan,
                    "_run_recalculation",
                    return_value=(self._plan(), 32),
                ),
                self.assertRaises(
                    full_plan.OfficialBackupFullPlanError
                ),
            ):
                full_plan.verify_and_publish_official_backup_full_plan(
                    snapshot_root=root / "snapshot",
                    intake_root=root / "intake",
                    keyring_path=root / "keyring",
                    schema_root=root / "schema",
                    output_root=root,
                    source_id=self.SOURCE_ID,
                    intake_id=self.INTAKE_ID,
                    intake_manifest_sha256=self.INTAKE_HASH,
                    keyring_id=self.KEYRING_ID,
                    schema_id=self.SCHEMA_ID,
                    schema_manifest_sha256=self.SCHEMA_HASH,
                    snapshot_id=self.SNAPSHOT_ID,
                    snapshot_manifest_sha256=self.SNAPSHOT_HASH,
                    plan_id=self.PLAN_ID,
                    creator_operation_id="wp32-p1-synthetic-create",
                    operation_id="wp32-p1-synthetic-coverage",
                    code_commit=self.COMMIT,
                )
            self.assertFalse(
                (root / "derived" / self.PLAN_ID).exists()
            )
            self.assertFalse((report_path.parent / "COMPLETE").exists())

    def test_write_roots_cannot_overlap_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            snapshot = root / "snapshot"
            snapshot.mkdir()
            with self.assertRaises(
                full_plan.OfficialBackupFullPlanError
            ):
                full_plan._protect_write_roots(
                    snapshot,
                    protected_inputs=(snapshot,),
                    write_targets=(Path("staging") / "candidate",),
                )

    def test_verifier_rejects_wrong_creator_state(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._create(root)
            state_path = (
                root
                / "runtime"
                / "wp32-p1-synthetic-create"
                / "state.json"
            )
            state = full_plan.parse_canonical_json(
                state_path.read_bytes(),
                code="test",
                public_message="test",
            )
            state["state"] = "failed"
            full_plan.write_json(state_path, state)
            with (
                mock.patch.object(
                    full_plan, "_safe_output_root", return_value=root
                ),
                mock.patch.object(full_plan, "_protect_write_roots"),
                self.assertRaisesRegex(
                    full_plan.OfficialBackupFullPlanError,
                    "creator state 绑定无效",
                ),
            ):
                full_plan.verify_and_publish_official_backup_full_plan(
                    snapshot_root=root / "snapshot",
                    intake_root=root / "intake",
                    keyring_path=root / "keyring",
                    schema_root=root / "schema",
                    output_root=root,
                    source_id=self.SOURCE_ID,
                    intake_id=self.INTAKE_ID,
                    intake_manifest_sha256=self.INTAKE_HASH,
                    keyring_id=self.KEYRING_ID,
                    schema_id=self.SCHEMA_ID,
                    schema_manifest_sha256=self.SCHEMA_HASH,
                    snapshot_id=self.SNAPSHOT_ID,
                    snapshot_manifest_sha256=self.SNAPSHOT_HASH,
                    plan_id=self.PLAN_ID,
                    creator_operation_id="wp32-p1-synthetic-create",
                    operation_id="wp32-p1-synthetic-state",
                    code_commit=self.COMMIT,
                )


if __name__ == "__main__":
    unittest.main()
