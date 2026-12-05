from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest import mock

from wechat_archive.experiments import official_backup_e2_d2 as d2


SOURCE_ID = "official-backup-source-e2-d2-synthetic"
INTAKE_ID = "official-backup-intake-e2-d2-synthetic"
KEYRING_ID = "official-backup-keyring-e2-d2-synthetic"
SCHEMA_ID = "official-backup-schema-e2-d2-synthetic"
D1_ID = "official-backup-e1-locator-oracle-synthetic"
TOPOLOGY_ID = "official-backup-e2-locator-topology-synthetic"
INTAKE_MANIFEST = "1" * 64
SCHEMA_MANIFEST = "2" * 64
D1_MANIFEST = "3" * 64
D1_QUERY_HASH = "4" * 64
COMMIT = "5" * 40


def topology_database(
    rows: list[tuple[object, object, object]],
) -> sqlite3.Connection:
    connection = sqlite3.connect(":memory:")
    connection.execute(
        "CREATE TABLE MsgSegments("
        "OffSet, Length, FilePath, SegmentId TEXT)"
    )
    connection.executemany(
        "INSERT INTO MsgSegments(OffSet,Length,FilePath) "
        "VALUES(?,?,?)",
        rows,
    )
    connection.commit()
    return connection


def closed_aggregates(
    *,
    all_rows: int = 4,
    metadata: int = 4,
    strict: int = 4,
    distinct: int = 3,
    duplicate_groups: int = 1,
    duplicate_extra: int = 1,
    selected_aliases: int = 2,
    overlaps: int = 0,
) -> dict[str, int]:
    return {
        "all_row_count": all_rows,
        "metadata_valid_row_count": metadata,
        "strict_container_row_count": strict,
        "distinct_extent_count": distinct,
        "duplicate_extent_group_count": duplicate_groups,
        "duplicate_extent_extra_row_count": duplicate_extra,
        "selected_extent_alias_count": selected_aliases,
        "selected_extent_nonidentical_overlap_count": overlaps,
    }


def analysis_for(aggregates: dict[str, int]) -> dict[str, object]:
    return {
        "aggregates": aggregates,
        **d2._diagnose(aggregates),
    }


def d1_report(*, all_rows: int = 4) -> dict[str, object]:
    return {
        "aggregates": {
            "primary_text": {"p00_all": all_rows},
        },
        "query_contract": {"sql_sha256": D1_QUERY_HASH},
    }


class OfficialBackupE2D2Tests(unittest.TestCase):
    def _arguments(
        self,
        root: Path,
        *,
        operation_id: str,
    ) -> dict[str, object]:
        intake = root / "intake"
        schema = root / "schema"
        d1_root = root / "d1"
        intake.mkdir(exist_ok=True)
        schema.mkdir(exist_ok=True)
        d1_root.mkdir(exist_ok=True)
        return {
            "intake_root": intake,
            "output_root": root / "output",
            "source_id": SOURCE_ID,
            "intake_id": INTAKE_ID,
            "intake_manifest_sha256": INTAKE_MANIFEST,
            "keyring_path": root / "keyring.dpapi",
            "keyring_id": KEYRING_ID,
            "schema_root": schema,
            "schema_id": SCHEMA_ID,
            "schema_manifest_sha256": SCHEMA_MANIFEST,
            "d1_root": d1_root,
            "d1_id": D1_ID,
            "d1_manifest_sha256": D1_MANIFEST,
            "topology_id": TOPOLOGY_ID,
            "operation_id": operation_id,
            "code_commit": COMMIT,
            "heavy_operation_counter": lambda: 0,
        }

    def test_query_contract_is_count_only_and_pinned(self) -> None:
        self.assertEqual(
            d2.QUERY_CONTRACT_SHA256,
            hashlib.sha256(
                d2.LOCATOR_TOPOLOGY_AGGREGATE_SQL.encode("utf-8")
            ).hexdigest(),
        )
        self.assertEqual(
            d2.QUERY_CONTRACT_SHA256,
            "4187ff89fb5fe5a95efaaba0528f7ce29"
            "ab34c67b67b6ab1ef2ac13d8ce97837",
        )
        self.assertNotIn("SegmentId", d2.LOCATOR_TOPOLOGY_AGGREGATE_SQL)
        self.assertNotIn("MsgMedia", d2.LOCATOR_TOPOLOGY_AGGREGATE_SQL)
        self.assertNotIn("TXTMsgSegments", d2.LOCATOR_TOPOLOGY_AGGREGATE_SQL)
        self.assertNotIn(
            "SELECT FilePath, OffSet, Length\nFROM selected",
            d2.LOCATOR_TOPOLOGY_AGGREGATE_SQL,
        )

    def test_aggregate_closes_duplicates_and_overlap(self) -> None:
        connection = topology_database(
            [
                (0, 16, "BAK_0_TEXT"),
                (0, 16, "BAK_0_TEXT"),
                (8, 16, "BAK_0_TEXT"),
                (32, 32, "BAK_0_TEXT"),
            ]
        )
        try:
            aggregates = d2._read_single_aggregate_row(connection)
        finally:
            connection.close()
        self.assertEqual(aggregates, closed_aggregates(overlaps=1))
        diagnosis = d2._diagnose(aggregates)
        self.assertEqual(
            diagnosis,
            {
                "decision_status": "unresolved_no_go",
                "conclusion": "selected_extent_overlap_detected",
            },
        )

    def test_aggregate_is_insertion_order_independent(self) -> None:
        rows = [
            (64, 32, "BAK_2_TEXT"),
            (0, 16, "BAK_1_TEXT"),
            (0, 16, "BAK_1_TEXT"),
            (32, 16, "BAK_1_TEXT"),
        ]
        results: list[dict[str, int]] = []
        for fixture in (rows, list(reversed(rows))):
            connection = topology_database(fixture)
            try:
                results.append(d2._read_single_aggregate_row(connection))
            finally:
                connection.close()
        self.assertEqual(results[0], results[1])
        self.assertEqual(
            d2._diagnose(results[0])["conclusion"],
            "selected_extent_candidate_closed",
        )

    def test_invalid_storage_name_and_overflow_are_excluded(self) -> None:
        connection = topology_database(
            [
                (0, 16, "BAK_0_TEXT"),
                ("0", 16, "BAK_0_TEXT"),
                (0, 15, "BAK_0_TEXT"),
                (0, 16, "../BAK_0_TEXT"),
                (0, 16, "BAK_0_TEXT\x00x"),
                (
                    d2.SQLITE_MAX_INTEGER,
                    16,
                    "BAK_1_TEXT",
                ),
            ]
        )
        try:
            aggregates = d2._read_single_aggregate_row(connection)
        finally:
            connection.close()
        self.assertEqual(aggregates["all_row_count"], 6)
        self.assertEqual(aggregates["metadata_valid_row_count"], 3)
        self.assertEqual(aggregates["strict_container_row_count"], 1)
        self.assertEqual(aggregates["distinct_extent_count"], 1)

    def test_no_candidate_is_fail_closed_diagnosis(self) -> None:
        connection = topology_database(
            [(0, 16, "../BAK_0_TEXT")]
        )
        try:
            aggregates = d2._read_single_aggregate_row(connection)
        finally:
            connection.close()
        self.assertEqual(
            d2._diagnose(aggregates),
            {
                "decision_status": "unresolved_no_go",
                "conclusion": "no_strict_extent_candidate",
            },
        )

    def test_invariant_failure_is_rejected(self) -> None:
        aggregates = closed_aggregates()
        aggregates["duplicate_extent_extra_row_count"] = 0
        with self.assertRaises(d2.OfficialBackupE2D2Error) as raised:
            d2._validate_aggregate_invariants(aggregates)
        self.assertEqual(
            raised.exception.code,
            "aggregate_invariants_invalid",
        )

    def test_impossible_duplicate_group_count_is_rejected(self) -> None:
        aggregates = closed_aggregates(duplicate_groups=0)
        with self.assertRaises(d2.OfficialBackupE2D2Error) as raised:
            d2._validate_aggregate_invariants(aggregates)
        self.assertEqual(
            raised.exception.code,
            "aggregate_invariants_invalid",
        )

    def test_query_budget_exceeded_fails_closed_and_cleans_handler(
        self,
    ) -> None:
        connection = topology_database(
            [
                (index * 16, 16, "BAK_0_TEXT")
                for index in range(5_000)
            ]
        )
        try:
            with mock.patch.object(d2, "QUERY_VM_STEP_BUDGET", 0):
                with self.assertRaises(
                    d2.OfficialBackupE2D2Error
                ) as raised:
                    d2._read_single_aggregate_row(connection)
            self.assertEqual(
                raised.exception.code,
                "query_budget_exceeded",
            )
            self.assertEqual(
                connection.execute("SELECT 1").fetchone(),
                (1,),
            )
        finally:
            connection.close()

    def test_d1_row_universe_mismatch_is_rejected(self) -> None:
        with self.assertRaises(d2.OfficialBackupE2D2Error) as raised:
            d2._build_report(
                source_id=SOURCE_ID,
                intake_id=INTAKE_ID,
                intake_manifest_sha256=INTAKE_MANIFEST,
                keyring_id=KEYRING_ID,
                schema_id=SCHEMA_ID,
                schema_manifest_sha256=SCHEMA_MANIFEST,
                d1_id=D1_ID,
                d1_manifest_sha256=D1_MANIFEST,
                d1_query_contract_sha256=D1_QUERY_HASH,
                topology_id=TOPOLOGY_ID,
                creator_operation_id=(
                    "wp31-e2-d2-synthetic-create"
                ),
                code_commit=COMMIT,
                aggregates=closed_aggregates(),
                d1_all_row_count=5,
            )
        self.assertEqual(
            raised.exception.code,
            "d1_row_universe_mismatch",
        )

    def test_report_rejects_creator_operation_mismatch(self) -> None:
        report = d2._build_report(
            source_id=SOURCE_ID,
            intake_id=INTAKE_ID,
            intake_manifest_sha256=INTAKE_MANIFEST,
            keyring_id=KEYRING_ID,
            schema_id=SCHEMA_ID,
            schema_manifest_sha256=SCHEMA_MANIFEST,
            d1_id=D1_ID,
            d1_manifest_sha256=D1_MANIFEST,
            d1_query_contract_sha256=D1_QUERY_HASH,
            topology_id=TOPOLOGY_ID,
            creator_operation_id="wp31-e2-d2-synthetic-create",
            code_commit=COMMIT,
            aggregates=closed_aggregates(),
            d1_all_row_count=4,
        )
        with self.assertRaises(d2.OfficialBackupE2D2Error) as raised:
            d2._validate_report(
                report,
                source_id=SOURCE_ID,
                intake_id=INTAKE_ID,
                intake_manifest_sha256=INTAKE_MANIFEST,
                keyring_id=KEYRING_ID,
                schema_id=SCHEMA_ID,
                schema_manifest_sha256=SCHEMA_MANIFEST,
                d1_id=D1_ID,
                d1_manifest_sha256=D1_MANIFEST,
                d1_query_contract_sha256=D1_QUERY_HASH,
                topology_id=TOPOLOGY_ID,
                creator_operation_id=(
                    "wp31-e2-d2-different-create"
                ),
            )
        self.assertEqual(
            raised.exception.code,
            "topology_report_binding_invalid",
        )

    def test_bound_analysis_clears_key_and_closes_connection(
        self,
    ) -> None:
        key = mock.Mock()
        connection = mock.Mock()
        with (
            mock.patch.object(
                d2,
                "_load_bound_d1_report",
                return_value=d1_report(),
            ),
            mock.patch.object(
                d2,
                "_bind_e1_inputs",
                return_value=({}, key),
            ),
            mock.patch.object(
                d2,
                "_open_aggregate_database",
                return_value=connection,
            ),
            mock.patch.object(
                d2,
                "run_e2_locator_topology_aggregate",
                side_effect=d2.OfficialBackupE2D2Error(
                    "synthetic_failure",
                    "synthetic failure",
                ),
            ),
        ):
            with self.assertRaises(d2.OfficialBackupE2D2Error):
                d2._run_bound_analysis(
                    intake_root=Path("intake"),
                    source_id=SOURCE_ID,
                    intake_id=INTAKE_ID,
                    intake_manifest_sha256=INTAKE_MANIFEST,
                    keyring_path=Path("keyring"),
                    keyring_id=KEYRING_ID,
                    schema_root=Path("schema"),
                    schema_id=SCHEMA_ID,
                    schema_manifest_sha256=SCHEMA_MANIFEST,
                    d1_root=Path("d1"),
                    d1_id=D1_ID,
                    d1_manifest_sha256=D1_MANIFEST,
                    scratch=Path("scratch"),
                )
        connection.close.assert_called_once_with()
        key.clear.assert_called_once_with()

    def test_creator_and_independent_verifier_publish(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            create_args = self._arguments(
                root,
                operation_id="wp31-e2-d2-synthetic-create",
            )
            verify_args = self._arguments(
                root,
                operation_id="wp31-e2-d2-synthetic-verify",
            )
            verify_args["creator_operation_id"] = (
                "wp31-e2-d2-synthetic-create"
            )
            bound_result = (
                analysis_for(closed_aggregates()),
                d1_report(),
            )
            with (
                mock.patch.object(
                    d2,
                    "_run_bound_analysis",
                    return_value=bound_result,
                ) as run_bound,
                mock.patch.object(
                    d2,
                    "_GlobalObservationLock",
                    side_effect=lambda: nullcontext(),
                ),
            ):
                created = (
                    d2.create_official_backup_e2_locator_topology(
                        **create_args
                    )
                )
                verified = (
                    d2.verify_and_publish_official_backup_e2_locator_topology(
                        **verify_args
                    )
                )
            self.assertEqual(run_bound.call_count, 2)
            self.assertTrue(created["staging_ready"])
            self.assertTrue(verified["published"])
            destination = (
                root
                / "output"
                / "derived"
                / TOPOLOGY_ID
            )
            self.assertTrue((destination / "COMPLETE").is_file())
            published = (
                d2.verify_published_official_backup_e2_locator_topology(
                    destination,
                    expected_source_id=SOURCE_ID,
                    expected_intake_id=INTAKE_ID,
                    expected_intake_manifest_sha256=INTAKE_MANIFEST,
                    expected_keyring_id=KEYRING_ID,
                    expected_schema_id=SCHEMA_ID,
                    expected_schema_manifest_sha256=SCHEMA_MANIFEST,
                    expected_d1_id=D1_ID,
                    expected_d1_manifest_sha256=D1_MANIFEST,
                    expected_topology_id=TOPOLOGY_ID,
                    expected_creator_operation_id=(
                        "wp31-e2-d2-synthetic-create"
                    ),
                    expected_verifier_operation_id=(
                        "wp31-e2-d2-synthetic-verify"
                    ),
                    expected_manifest_sha256=verified[
                        "manifest_sha256"
                    ],
                )
            )
            self.assertEqual(
                published["verifier_result"],
                "success",
            )
            self.assertEqual(
                published["aggregates"],
                closed_aggregates(),
            )

    def test_verifier_mismatch_preserves_unpublished_staging(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            create_args = self._arguments(
                root,
                operation_id="wp31-e2-d2-mismatch-create",
            )
            verify_args = self._arguments(
                root,
                operation_id="wp31-e2-d2-mismatch-verify",
            )
            verify_args["creator_operation_id"] = (
                "wp31-e2-d2-mismatch-create"
            )
            first = (
                analysis_for(closed_aggregates()),
                d1_report(),
            )
            changed = closed_aggregates(
                strict=3,
                distinct=3,
                duplicate_groups=0,
                duplicate_extra=0,
                selected_aliases=1,
            )
            second = (analysis_for(changed), d1_report())
            with (
                mock.patch.object(
                    d2,
                    "_run_bound_analysis",
                    side_effect=[first, second],
                ),
                mock.patch.object(
                    d2,
                    "_GlobalObservationLock",
                    side_effect=lambda: nullcontext(),
                ),
            ):
                d2.create_official_backup_e2_locator_topology(
                    **create_args
                )
                with self.assertRaises(
                    d2.OfficialBackupE2D2Error
                ) as raised:
                    (
                        d2.verify_and_publish_official_backup_e2_locator_topology(
                            **verify_args
                        )
                    )
            self.assertEqual(
                raised.exception.code,
                "independent_topology_mismatch",
            )
            staging = root / "output" / "staging" / TOPOLOGY_ID
            self.assertTrue(
                (staging / d2.PUBLIC_REPORT_NAME).is_file()
            )
            self.assertFalse((staging / "COMPLETE").exists())
            self.assertFalse(
                (root / "output" / "derived" / TOPOLOGY_ID).exists()
            )

    def test_publish_failure_removes_publication_controls(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            create_args = self._arguments(
                root,
                operation_id="wp31-e2-d2-publish-create",
            )
            verify_args = self._arguments(
                root,
                operation_id="wp31-e2-d2-publish-verify",
            )
            verify_args["creator_operation_id"] = (
                "wp31-e2-d2-publish-create"
            )
            bound_result = (
                analysis_for(closed_aggregates()),
                d1_report(),
            )
            with (
                mock.patch.object(
                    d2,
                    "_run_bound_analysis",
                    return_value=bound_result,
                ),
                mock.patch.object(
                    d2,
                    "_GlobalObservationLock",
                    side_effect=lambda: nullcontext(),
                ),
            ):
                d2.create_official_backup_e2_locator_topology(
                    **create_args
                )
                with (
                    mock.patch.object(
                        d2,
                        "publish_staging_directory",
                        side_effect=OSError("synthetic publish failure"),
                    ),
                    self.assertRaises(d2.OfficialBackupE2D2Error),
                ):
                    (
                        d2.verify_and_publish_official_backup_e2_locator_topology(
                            **verify_args
                        )
                    )
            staging = root / "output" / "staging" / TOPOLOGY_ID
            self.assertTrue(
                (staging / d2.PUBLIC_REPORT_NAME).is_file()
            )
            for control in (
                "COMPLETE",
                "manifest.json",
                "verification-receipt.json",
            ):
                self.assertFalse((staging / control).exists())
            self.assertFalse(
                (root / "output" / "derived" / TOPOLOGY_ID).exists()
            )

    def test_output_cannot_overlap_bound_d1_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            arguments = self._arguments(
                root,
                operation_id="wp31-e2-d2-output-overlap",
            )
            arguments["output_root"] = arguments["d1_root"]
            with self.assertRaises(d2.OfficialBackupE2D2Error):
                d2.create_official_backup_e2_locator_topology(
                    **arguments
                )


if __name__ == "__main__":
    unittest.main()
