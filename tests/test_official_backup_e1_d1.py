from __future__ import annotations

import ast
import hashlib
import json
import inspect
import sqlite3
import tempfile
import textwrap
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest import mock

from wechat_archive.experiments import official_backup_e1_d1 as d1
from wechat_archive.experiments.official_backup_e1 import (
    _select_text_locator,
)
from wechat_archive.experiments.official_backup_key import MutableSecret


PASSPHRASE = b"0123456789abcdef0123456789abcdef"
SOURCE_ID = "official-backup-source-e1-d1-synthetic"
INTAKE_ID = "official-backup-intake-e1-d1-synthetic"
KEYRING_ID = "official-backup-keyring-e1-d1-synthetic"
SCHEMA_ID = "official-backup-schema-e1-d1-synthetic"
ORACLE_ID = "official-backup-e1-locator-oracle-synthetic"
INTAKE_MANIFEST = "1" * 64
SCHEMA_MANIFEST = "2" * 64
COMMIT = "3" * 40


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
        CREATE TABLE TXTMsgSegments(
            OffSet INTEGER,
            Length INTEGER,
            FilePath TEXT,
            SegmentId TEXT
        );
        CREATE TABLE MsgMedia(
            MediaId INTEGER,
            MsgSegmentId,
            MediaIdStr TEXT
        );
        """
    )
    return connection


def populate_association_prefilter_fixture(
    connection: sqlite3.Connection,
) -> None:
    connection.executemany(
        "INSERT INTO MsgSegments VALUES(?,?,?,?)",
        [
            (0, 16, "BAK_0_TEXT", "1"),
            (16, 16, "BAK_0_TEXT", "2"),
            (-1, 16, "BAK_0_TEXT", "3"),
            (32, 15, "BAK_0_TEXT", "4"),
            (48, 16, "../BAK_0_TEXT", "5"),
        ],
    )
    connection.execute(
        "INSERT INTO TXTMsgSegments VALUES(?,?,?,?)",
        (0, 16, "BAK_0_TEXT", "9"),
    )
    connection.executemany(
        "INSERT INTO MsgMedia VALUES(?,?,?)",
        [
            (7, 99, "media-a"),
            (8, 99, "media-b"),
        ],
    )
    connection.commit()


class OfficialBackupE1D1Tests(unittest.TestCase):
    def _primary_counts(
        self,
        analysis: dict[str, object],
    ) -> dict[str, int]:
        aggregates = analysis["aggregates"]
        self.assertIsInstance(aggregates, dict)
        primary = aggregates["primary_text"]
        self.assertIsInstance(primary, dict)
        return primary

    def _database(
        self,
        *,
        duplicate_association: bool = False,
    ) -> sqlite3.Connection:
        connection = selection_database()
        if duplicate_association:
            connection.execute(
                "INSERT INTO MsgSegments VALUES(?,?,?,?)",
                (0, 16, "BAK_0_TEXT", "1"),
            )
            connection.executemany(
                "INSERT INTO MsgMedia VALUES(?,?,?)",
                [
                    (7, 1, "media-a"),
                    (8, 1, "media-b"),
                ],
            )
            connection.commit()
        else:
            populate_association_prefilter_fixture(connection)
        return connection

    def _arguments(
        self,
        root: Path,
        *,
        operation_id: str,
    ) -> dict[str, object]:
        intake = root / "intake"
        intake.mkdir(exist_ok=True)
        return {
            "intake_root": intake,
            "output_root": root / "output",
            "source_id": SOURCE_ID,
            "intake_id": INTAKE_ID,
            "intake_manifest_sha256": INTAKE_MANIFEST,
            "keyring_path": root / "keyring.dpapi",
            "keyring_id": KEYRING_ID,
            "schema_root": root / "schema",
            "schema_id": SCHEMA_ID,
            "schema_manifest_sha256": SCHEMA_MANIFEST,
            "oracle_id": ORACLE_ID,
            "operation_id": operation_id,
            "code_commit": COMMIT,
            "heavy_operation_counter": lambda: 0,
        }

    def _bound_patches(
        self,
        *,
        duplicate_association: bool = False,
    ) -> tuple[mock._patch, ...]:
        def bind(**_kwargs: object) -> tuple[dict[str, object], MutableSecret]:
            return {}, MutableSecret(bytearray(PASSPHRASE))

        return (
            mock.patch.object(d1, "_bind_e1_inputs", side_effect=bind),
            mock.patch.object(
                d1,
                "_open_aggregate_database",
                side_effect=lambda *_args, **_kwargs: self._database(
                    duplicate_association=duplicate_association
                ),
            ),
            mock.patch.object(
                d1,
                "_GlobalObservationLock",
                side_effect=lambda: nullcontext(),
            ),
        )

    def test_aggregate_ladder_diagnoses_association_prefilter(
        self,
    ) -> None:
        connection = self._database()
        try:
            result = d1.run_e1_locator_aggregate_oracle(connection)
        finally:
            connection.close()
        self.assertEqual(
            set(result["aggregates"]),
            {"alternate_text", "association", "primary_text"},
        )
        self.assertEqual(
            result["diagnosis_status"],
            "resolved_conditional",
        )
        self.assertEqual(
            result["root_cause_classification"],
            "e1_association_prefilter_excludes_all",
        )
        primary = self._primary_counts(result)
        self.assertEqual(primary["p00_all"], 5)
        self.assertEqual(primary["p01_storage"], 5)
        self.assertEqual(primary["p02_bounds"], 3)
        self.assertEqual(primary["p03_e1_size"], 3)
        self.assertEqual(primary["p04_block"], 3)
        self.assertEqual(primary["p05_text_name"], 2)
        self.assertEqual(primary["p06_decimal_id"], 2)
        self.assertEqual(primary["p07_e1_association"], 0)
        self.assertEqual(primary["d01_without_association"], 2)
        self.assertEqual(primary["d02_without_size_limit"], 0)
        self.assertEqual(
            primary["d03_canonical_numeric_association"],
            0,
        )

    def test_duplicate_msgmedia_rows_do_not_amplify_segment_count(
        self,
    ) -> None:
        connection = self._database(duplicate_association=True)
        try:
            result = d1.run_e1_locator_aggregate_oracle(connection)
        finally:
            connection.close()
        primary = self._primary_counts(result)
        association = result["aggregates"]["association"]
        self.assertEqual(primary["p06_decimal_id"], 1)
        self.assertEqual(primary["p07_e1_association"], 1)
        self.assertEqual(association["m00_all"], 2)
        self.assertEqual(association["m05_nonempty"], 2)
        self.assertEqual(
            result["root_cause_classification"],
            "e1_candidate_present_in_primary",
        )

    def test_diagnosis_distinguishes_alternate_size_and_empty(
        self,
    ) -> None:
        cases = (
            (
                "alternate",
                (),
                ((0, 16, "BAK_0_TEXT", "2"),),
                ((7, 2, "media-a"),),
                "resolved_conditional",
                "candidate_only_in_alternate_text_table",
            ),
            (
                "size",
                (
                    (
                        0,
                        d1.MAX_TEXT_CIPHERTEXT_BYTES + 16,
                        "BAK_0_TEXT",
                        "3",
                    ),
                ),
                (),
                ((7, 3, "media-a"),),
                "resolved_conditional",
                "e1_size_limit_excludes_all",
            ),
            (
                "empty",
                (),
                (),
                (),
                "unresolved_no_go",
                "both_text_tables_without_candidate",
            ),
        )
        for (
            label,
            primary_rows,
            alternate_rows,
            media_rows,
            expected_status,
            expected_cause,
        ) in cases:
            with self.subTest(label=label):
                connection = selection_database()
                try:
                    connection.executemany(
                        "INSERT INTO MsgSegments VALUES(?,?,?,?)",
                        primary_rows,
                    )
                    connection.executemany(
                        "INSERT INTO TXTMsgSegments VALUES(?,?,?,?)",
                        alternate_rows,
                    )
                    connection.executemany(
                        "INSERT INTO MsgMedia VALUES(?,?,?)",
                        media_rows,
                    )
                    result = d1.run_e1_locator_aggregate_oracle(
                        connection
                    )
                finally:
                    connection.close()
                self.assertEqual(
                    result["diagnosis_status"],
                    expected_status,
                )
                self.assertEqual(
                    result["root_cause_classification"],
                    expected_cause,
                )

    def test_query_contract_materializes_association_and_tracks_e1(
        self,
    ) -> None:
        e1_source = "".join(inspect.getsource(_select_text_locator).split())
        e1_tree = ast.parse(
            textwrap.dedent(inspect.getsource(_select_text_locator))
        )
        e1_execute_calls = [
            node
            for node in ast.walk(e1_tree)
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "execute"
            )
        ]
        self.assertEqual(len(e1_execute_calls), 1)
        e1_sql = ast.literal_eval(e1_execute_calls[0].args[0])
        self.assertEqual(
            hashlib.sha256(e1_sql.encode("utf-8")).hexdigest(),
            "5830935cc5d081aca95b62b03d621dbb"
            "966880bc0f6830b7ea11d37f1b236320",
        )
        primary = "".join(d1.PRIMARY_TEXT_AGGREGATE_SQL.split())
        e1_to_d1_fragments = (
            (
                "typeof(ms.OffSet)='integer'",
                "typeof(ms.OffSet)='integer'",
            ),
            (
                "typeof(ms.Length)='integer'",
                "typeof(ms.Length)='integer'",
            ),
            (
                "typeof(ms.FilePath)='text'",
                "typeof(ms.FilePath)='text'",
            ),
            (
                "typeof(ms.SegmentId)='text'",
                "typeof(ms.SegmentId)='text'",
            ),
            ("ms.OffSet>=0", "ms.OffSet>=0"),
            ("ms.Length>=16", "ms.LengthBETWEEN16AND?"),
            ("ms.Length<=?", "ms.LengthBETWEEN16AND?"),
            ("(ms.Length%16)=0", "(ms.Length%16)=0"),
            (
                "ms.FilePathGLOB'BAK_[0-9]*_TEXT'",
                "ms.FilePathGLOB'BAK_[0-9]*_TEXT'",
            ),
            ("ms.SegmentId<>''", "ms.SegmentId<>''"),
            (
                "ms.SegmentIdNOTGLOB'*[^0-9]*'",
                "ms.SegmentIdNOTGLOB'*[^0-9]*'",
            ),
            (
                "CAST(mm.MsgSegmentIdASTEXT)=ms.SegmentId",
                (
                    "ms.SegmentIdIN("
                    "SELECTexact_textFROMmedia_keys)"
                ),
            ),
        )
        for e1_fragment, d1_fragment in e1_to_d1_fragments:
            self.assertIn(e1_fragment, e1_source)
            self.assertIn(d1_fragment, primary)
        self.assertEqual(
            d1.QUERY_CONTRACT_SHA256,
            "553de71ffda4c7de64d5ee0f6263d673"
            "b3f17c6019f8c3e64a4c01df497e01d6",
        )
        for statement in (
            d1.PRIMARY_TEXT_AGGREGATE_SQL,
            d1.ALTERNATE_TEXT_AGGREGATE_SQL,
        ):
            compact = "".join(statement.split())
            self.assertEqual(statement.count("FROM MsgMedia AS mm"), 1)
            self.assertNotIn("EXISTS (", statement)
            self.assertIn("AS MATERIALIZED", statement)
            self.assertIn(
                "CAST(mm.MsgSegmentIdASTEXT)",
                compact,
            )
            self.assertIn(
                "ms.SegmentIdIN(SELECTexact_textFROMmedia_keys)",
                compact,
            )

    def test_single_aggregate_row_rejects_negative_and_multiple_rows(
        self,
    ) -> None:
        connection = sqlite3.connect(":memory:")
        try:
            with self.assertRaises(d1.OfficialBackupE1D1Error) as negative:
                d1._read_single_aggregate_row(
                    connection,
                    sql="SELECT -1 AS aggregate_count",
                    parameters=(),
                    fields=("aggregate_count",),
                )
            self.assertEqual(
                negative.exception.code,
                "aggregate_result_value_invalid",
            )
            with self.assertRaises(d1.OfficialBackupE1D1Error) as multiple:
                d1._read_single_aggregate_row(
                    connection,
                    sql=(
                        "SELECT 1 AS aggregate_count "
                        "UNION ALL SELECT 2 AS aggregate_count"
                    ),
                    parameters=(),
                    fields=("aggregate_count",),
                )
            self.assertEqual(
                multiple.exception.code,
                "aggregate_result_shape_invalid",
            )
        finally:
            connection.close()

    def test_single_aggregate_row_rejects_non_integer_value(self) -> None:
        connection = sqlite3.connect(":memory:")
        try:
            with self.assertRaises(d1.OfficialBackupE1D1Error) as raised:
                d1._read_single_aggregate_row(
                    connection,
                    sql="SELECT 1.0 AS aggregate_count",
                    parameters=(),
                    fields=("aggregate_count",),
                )
            self.assertEqual(
                raised.exception.code,
                "aggregate_result_value_invalid",
            )
        finally:
            connection.close()

    def test_aggregate_database_enforces_memory_resource_contract(
        self,
    ) -> None:
        class FakeConnection:
            def __init__(self) -> None:
                self.closed = False
                self.heap_limit = 0
                self.rows: list[tuple[int]] = []
                self.temp_store = 0

            def execute(self, statement: str) -> FakeConnection:
                if statement.startswith("PRAGMA hard_heap_limit = "):
                    self.heap_limit = d1.SQLITE_HARD_HEAP_LIMIT_BYTES
                    self.rows = [(self.heap_limit,)]
                elif statement == "PRAGMA temp_store = MEMORY":
                    self.temp_store = 2
                    self.rows = []
                elif statement == "PRAGMA temp_store":
                    self.rows = [(self.temp_store,)]
                else:
                    raise AssertionError(statement)
                return self

            def fetchall(self) -> list[tuple[int]]:
                return self.rows

            def close(self) -> None:
                self.closed = True

        database = Path("synthetic") / "Backup.db"
        connection = FakeConnection()
        with (
            mock.patch.object(
                d1.sqlcipher,
                "connect",
                return_value=connection,
            ),
            mock.patch.object(d1, "_configure_legacy_sqlcipher"),
        ):
            opened = d1._open_aggregate_database(
                database,
                MutableSecret(bytearray(PASSPHRASE)),
            )
        self.assertIs(opened, connection)
        self.assertEqual(
            connection.heap_limit,
            d1.SQLITE_HARD_HEAP_LIMIT_BYTES,
        )
        self.assertEqual(connection.temp_store, 2)
        self.assertFalse(connection.closed)

    def test_sensitive_output_is_rejected(self) -> None:
        connection = self._database()
        try:
            analysis = d1.run_e1_locator_aggregate_oracle(connection)
        finally:
            connection.close()
        with self.assertRaises(d1.OfficialBackupE1D1Error) as raised:
            d1._build_report(
                source_id="official-backup-source-wxid_private",
                intake_id=INTAKE_ID,
                intake_manifest_sha256=INTAKE_MANIFEST,
                keyring_id=KEYRING_ID,
                schema_id=SCHEMA_ID,
                schema_manifest_sha256=SCHEMA_MANIFEST,
                oracle_id=ORACLE_ID,
                code_commit=COMMIT,
                aggregates=analysis["aggregates"],
            )
        self.assertEqual(raised.exception.code, "sensitive_output")

    def test_create_independent_verify_publish_and_public_verify(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            create_args = self._arguments(
                root,
                operation_id="wp31-e1-d1-create-synthetic",
            )
            patches = self._bound_patches()
            with patches[0], patches[1], patches[2]:
                created = (
                    d1.create_official_backup_e1_locator_oracle(
                        **create_args
                    )
                )
            self.assertTrue(created["staging_ready"])
            staging = root / "output" / "staging" / ORACLE_ID
            self.assertFalse((staging / "COMPLETE").exists())
            report_text = (
                staging / d1.PUBLIC_REPORT_NAME
            ).read_text(encoding="utf-8")
            for forbidden in (
                "SELECT",
                "private-row",
                "media-a",
                "BAK_0_TEXT",
                str(root),
            ):
                self.assertNotIn(forbidden, report_text)

            verify_args = self._arguments(
                root,
                operation_id="wp31-e1-d1-verify-synthetic",
            )
            patches = self._bound_patches()
            with patches[0], patches[1], patches[2]:
                published = (
                    d1.verify_and_publish_official_backup_e1_locator_oracle(
                        **verify_args
                    )
                )
            artifact = root / "output" / "derived" / ORACLE_ID
            verified = (
                d1.verify_published_official_backup_e1_locator_oracle(
                    artifact,
                    expected_source_id=SOURCE_ID,
                    expected_intake_id=INTAKE_ID,
                    expected_intake_manifest_sha256=INTAKE_MANIFEST,
                    expected_keyring_id=KEYRING_ID,
                    expected_schema_id=SCHEMA_ID,
                    expected_schema_manifest_sha256=SCHEMA_MANIFEST,
                    expected_oracle_id=ORACLE_ID,
                    expected_manifest_sha256=published["manifest_sha256"],
                )
            )
            self.assertEqual(verified["verifier_result"], "success")
            self.assertTrue(published["operation_state_recorded"])
            self.assertFalse(published["post_commit_recovered"])
            self.assertTrue((artifact / "COMPLETE").is_file())

    def test_post_publish_operation_log_failure_preserves_success(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            create_args = self._arguments(
                root,
                operation_id="wp31-e1-d1-create-post-publish",
            )
            patches = self._bound_patches()
            with patches[0], patches[1], patches[2]:
                d1.create_official_backup_e1_locator_oracle(
                    **create_args
                )
            verify_args = self._arguments(
                root,
                operation_id="wp31-e1-d1-verify-post-publish",
            )
            original_finish = d1._finish_operation

            def fail_after_publish(
                operation: Path,
                *,
                state: str,
                error_code: str | None,
                stdout_line: str,
            ) -> None:
                if state == "verified_published":
                    raise d1.OfficialBackupSecureError(
                        "operation_state_failed",
                        "synthetic post-publish failure",
                    )
                original_finish(
                    operation,
                    state=state,
                    error_code=error_code,
                    stdout_line=stdout_line,
                )

            patches = self._bound_patches()
            with (
                patches[0],
                patches[1],
                patches[2],
                mock.patch.object(
                    d1,
                    "_finish_operation",
                    side_effect=fail_after_publish,
                ),
            ):
                published = (
                    d1.verify_and_publish_official_backup_e1_locator_oracle(
                        **verify_args
                    )
                )
            artifact = root / "output" / "derived" / ORACLE_ID
            state = json.loads(
                (
                    root
                    / "output"
                    / "runtime"
                    / "wp31-e1-d1-verify-post-publish"
                    / "state.json"
                ).read_text(encoding="utf-8")
            )
            self.assertTrue(published["published"])
            self.assertFalse(published["operation_state_recorded"])
            self.assertFalse(published["post_commit_recovered"])
            self.assertEqual(state["state"], "verified_publish_ready")
            self.assertTrue((artifact / "COMPLETE").is_file())
            verified = (
                d1.verify_published_official_backup_e1_locator_oracle(
                    artifact,
                    expected_source_id=SOURCE_ID,
                    expected_intake_id=INTAKE_ID,
                    expected_intake_manifest_sha256=INTAKE_MANIFEST,
                    expected_keyring_id=KEYRING_ID,
                    expected_schema_id=SCHEMA_ID,
                    expected_schema_manifest_sha256=SCHEMA_MANIFEST,
                    expected_oracle_id=ORACLE_ID,
                    expected_manifest_sha256=published[
                        "manifest_sha256"
                    ],
                )
            )
            self.assertEqual(verified["verifier_result"], "success")

    def test_lock_exit_failure_after_publish_recovers_committed_artifact(
        self,
    ) -> None:
        class ExitFailureLock:
            def __enter__(self) -> ExitFailureLock:
                return self

            def __exit__(
                self,
                _exc_type: object,
                _exc_value: object,
                _traceback: object,
            ) -> None:
                raise OSError("synthetic lock release failure")

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            create_args = self._arguments(
                root,
                operation_id="wp31-e1-d1-create-lock-exit",
            )
            patches = self._bound_patches()
            with patches[0], patches[1], patches[2]:
                d1.create_official_backup_e1_locator_oracle(
                    **create_args
                )
            verify_args = self._arguments(
                root,
                operation_id="wp31-e1-d1-verify-lock-exit",
            )
            patches = self._bound_patches()
            with (
                patches[0],
                patches[1],
                mock.patch.object(
                    d1,
                    "_GlobalObservationLock",
                    return_value=ExitFailureLock(),
                ),
            ):
                published = (
                    d1.verify_and_publish_official_backup_e1_locator_oracle(
                        **verify_args
                    )
                )
            artifact = root / "output" / "derived" / ORACLE_ID
            state = json.loads(
                (
                    root
                    / "output"
                    / "runtime"
                    / "wp31-e1-d1-verify-lock-exit"
                    / "state.json"
                ).read_text(encoding="utf-8")
            )
            self.assertTrue(published["published"])
            self.assertTrue(published["operation_state_recorded"])
            self.assertTrue(published["post_commit_recovered"])
            self.assertEqual(
                state["state"],
                "verified_published_recovered",
            )
            self.assertTrue((artifact / "COMPLETE").is_file())
            verified = (
                d1.verify_published_official_backup_e1_locator_oracle(
                    artifact,
                    expected_source_id=SOURCE_ID,
                    expected_intake_id=INTAKE_ID,
                    expected_intake_manifest_sha256=INTAKE_MANIFEST,
                    expected_keyring_id=KEYRING_ID,
                    expected_schema_id=SCHEMA_ID,
                    expected_schema_manifest_sha256=SCHEMA_MANIFEST,
                    expected_oracle_id=ORACLE_ID,
                    expected_manifest_sha256=published[
                        "manifest_sha256"
                    ],
                )
            )
            self.assertEqual(verified["verifier_result"], "success")

    def test_staging_tamper_is_rejected_without_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            create_args = self._arguments(
                root,
                operation_id="wp31-e1-d1-create-tamper",
            )
            patches = self._bound_patches()
            with patches[0], patches[1], patches[2]:
                d1.create_official_backup_e1_locator_oracle(**create_args)
            staging = root / "output" / "staging" / ORACLE_ID
            report_path = staging / d1.PUBLIC_REPORT_NAME
            report = json.loads(report_path.read_text(encoding="utf-8"))
            aggregates = report["aggregates"]
            primary = aggregates["primary_text"]
            self.assertIsInstance(primary, dict)
            primary["p00_all"] += 1
            report_path.write_bytes(d1.canonical_json(report))
            verify_args = self._arguments(
                root,
                operation_id="wp31-e1-d1-verify-tamper",
            )
            patches = self._bound_patches()
            with (
                patches[0],
                patches[1],
                patches[2],
                self.assertRaises(
                    d1.OfficialBackupE1D1Error
                ) as raised,
            ):
                d1.verify_and_publish_official_backup_e1_locator_oracle(
                    **verify_args
                )
            self.assertEqual(
                raised.exception.code,
                "independent_oracle_mismatch",
            )
            self.assertFalse((staging / "COMPLETE").exists())
            self.assertFalse((staging / "manifest.json").exists())

    def test_publish_failure_removes_publication_controls(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            create_args = self._arguments(
                root,
                operation_id="wp31-e1-d1-create-publish-failure",
            )
            patches = self._bound_patches()
            with patches[0], patches[1], patches[2]:
                d1.create_official_backup_e1_locator_oracle(
                    **create_args
                )
            verify_args = self._arguments(
                root,
                operation_id="wp31-e1-d1-verify-publish-failure",
            )
            patches = self._bound_patches()
            with (
                patches[0],
                patches[1],
                patches[2],
                mock.patch.object(
                    d1,
                    "publish_staging_directory",
                    side_effect=OSError("synthetic publish failure"),
                ),
                self.assertRaises(
                    d1.OfficialBackupE1D1Error
                ) as raised,
            ):
                d1.verify_and_publish_official_backup_e1_locator_oracle(
                    **verify_args
                )
            self.assertEqual(
                raised.exception.code,
                "oracle_verification_failed",
            )
            staging = root / "output" / "staging" / ORACLE_ID
            self.assertTrue(
                (staging / d1.PUBLIC_REPORT_NAME).is_file()
            )
            self.assertFalse((staging / "COMPLETE").exists())
            self.assertFalse((staging / "manifest.json").exists())
            self.assertFalse(
                (staging / "verification-receipt.json").exists()
            )
            self.assertFalse(
                (root / "output" / "derived" / ORACLE_ID).exists()
            )

    def test_output_overlap_is_rejected_before_operation_write(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            arguments = self._arguments(
                root,
                operation_id="wp31-e1-d1-overlap",
            )
            schema_root = Path(arguments["schema_root"])
            schema_root.mkdir()
            arguments["output_root"] = schema_root / "forbidden-child"
            with (
                mock.patch.object(d1, "_operation_directory") as operation,
                mock.patch.object(d1, "_bind_e1_inputs") as bind,
                self.assertRaises(
                    d1.OfficialBackupE1D1Error
                ) as raised,
            ):
                d1.create_official_backup_e1_locator_oracle(
                    **arguments
                )
            self.assertEqual(
                raised.exception.code,
                "output_root_forbidden",
            )
            operation.assert_not_called()
            bind.assert_not_called()
            self.assertFalse(Path(arguments["output_root"]).exists())

    def test_existing_k4_k5_siblings_under_output_are_allowed(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            arguments = self._arguments(
                root,
                operation_id="wp31-e1-d1-standard-topology",
            )
            output = Path(arguments["output_root"])
            keyring = output / "secrets" / "existing-keyring.dpapi"
            schema = output / "derived" / SCHEMA_ID
            keyring.parent.mkdir(parents=True)
            keyring.write_bytes(b"synthetic")
            schema.mkdir(parents=True)
            arguments["keyring_path"] = keyring
            arguments["schema_root"] = schema
            patches = self._bound_patches()
            with patches[0], patches[1], patches[2]:
                created = d1.create_official_backup_e1_locator_oracle(
                    **arguments
                )
            self.assertTrue(created["staging_ready"])

    def test_heavy_operation_rejected_before_binding_secret(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            arguments = self._arguments(
                root,
                operation_id="wp31-e1-d1-heavy-operation",
            )
            arguments["heavy_operation_counter"] = lambda: 1
            with (
                mock.patch.object(d1, "_bind_e1_inputs") as bind,
                mock.patch.object(
                    d1,
                    "_GlobalObservationLock",
                    side_effect=lambda: nullcontext(),
                ),
                self.assertRaises(
                    d1.OfficialBackupE1D1Error
                ) as raised,
            ):
                d1.create_official_backup_e1_locator_oracle(**arguments)
            self.assertEqual(
                getattr(raised.exception, "code", None),
                "heavy_operation_running",
            )
            bind.assert_not_called()

    def test_missing_staging_rejected_before_binding_secret(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            arguments = self._arguments(
                root,
                operation_id="wp31-e1-d1-missing-staging",
            )
            with (
                mock.patch.object(d1, "_bind_e1_inputs") as bind,
                mock.patch.object(
                    d1,
                    "_GlobalObservationLock",
                    side_effect=lambda: nullcontext(),
                ),
                self.assertRaises(
                    d1.OfficialBackupE1D1Error
                ) as raised,
            ):
                d1.verify_and_publish_official_backup_e1_locator_oracle(
                    **arguments
                )
            self.assertEqual(
                raised.exception.code,
                "oracle_staging_invalid",
            )
            bind.assert_not_called()

    def test_query_budget_timeout_fails_closed(self) -> None:
        connection = self._database()
        try:
            with (
                mock.patch.object(
                    d1,
                    "QUERY_PROGRESS_GRANULARITY",
                    1,
                ),
                mock.patch.object(d1, "QUERY_VM_STEP_BUDGET", 0),
                self.assertRaises(
                    d1.OfficialBackupE1D1Error
                ) as raised,
            ):
                d1.run_e1_locator_aggregate_oracle(connection)
            self.assertEqual(
                raised.exception.code,
                "query_budget_exceeded",
            )
        finally:
            connection.close()

    def test_integrity_and_aggregate_budgets_are_separate(self) -> None:
        connection = self._database()
        try:
            with (
                mock.patch.object(
                    d1,
                    "QUERY_PROGRESS_GRANULARITY",
                    1,
                ),
                mock.patch.object(
                    d1,
                    "INTEGRITY_VM_STEP_BUDGET",
                    0,
                ),
                self.assertRaises(
                    d1.OfficialBackupE1D1Error
                ) as raised,
            ):
                d1.run_e1_locator_aggregate_oracle(connection)
            self.assertEqual(
                raised.exception.code,
                "integrity_budget_exceeded",
            )
        finally:
            connection.close()

    def test_budget_cleanup_failure_is_not_silently_ignored(self) -> None:
        connection = mock.Mock()
        connection.set_progress_handler.side_effect = sqlite3.DatabaseError(
            "synthetic cleanup failure"
        )
        with self.assertRaises(
            d1.OfficialBackupE1D1Error
        ) as raised:
            d1._clear_budget(connection)
        self.assertEqual(
            raised.exception.code,
            "query_budget_cleanup_failed",
        )

    def test_key_is_cleared_even_when_connection_close_fails(
        self,
    ) -> None:
        secret = MutableSecret(bytearray(PASSPHRASE))
        connection = mock.Mock()
        connection.close.side_effect = OSError("synthetic close failure")
        with (
            mock.patch.object(
                d1,
                "_bind_e1_inputs",
                return_value=({}, secret),
            ),
            mock.patch.object(
                d1,
                "_open_aggregate_database",
                return_value=connection,
            ),
            mock.patch.object(
                d1,
                "run_e1_locator_aggregate_oracle",
                return_value={
                    "aggregates": {},
                    "diagnosis_status": "unresolved_no_go",
                    "root_cause_classification": (
                        "ambiguous_aggregate_result"
                    ),
                },
            ),
            self.assertRaises(OSError),
        ):
            d1._run_bound_oracle(
                intake_root=Path("intake"),
                source_id=SOURCE_ID,
                intake_id=INTAKE_ID,
                intake_manifest_sha256=INTAKE_MANIFEST,
                keyring_path=Path("keyring.dpapi"),
                keyring_id=KEYRING_ID,
                schema_root=Path("schema"),
                schema_id=SCHEMA_ID,
                schema_manifest_sha256=SCHEMA_MANIFEST,
                scratch=Path("scratch"),
            )
        self.assertEqual(secret.value, bytearray(len(PASSPHRASE)))


if __name__ == "__main__":
    unittest.main()
