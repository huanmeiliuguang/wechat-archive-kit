from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from wechat_archive.analysis.real_artifact import (
    RealDiscoveryError,
    build_and_verify_staging_manifest,
    canonical_json,
    write_json,
)
from wechat_archive.query.archive_version import (
    _copy_manifest_payload,
    _create_query_database,
    _finalize_query_database,
    build_archive_version,
    mark_archive_version_verified,
    run_private_query,
    verify_archive_version,
)


COMMIT = "4" * 40


def _seal_artifact(path: Path) -> str:
    manifest_sha256 = build_and_verify_staging_manifest(path)
    write_json(
        path / "COMPLETE",
        {
            "schema_version": 1,
            "manifest_sha256": manifest_sha256,
        },
    )
    return manifest_sha256


class ArchiveVersionTests(unittest.TestCase):
    def _fixture(
        self,
        root: Path,
        *,
        verified_receipt: bool = True,
        mapping_mismatch: bool = False,
    ) -> dict[str, Path | str]:
        contract = root / "production-static-contract-synthetic"
        contract.mkdir()
        mapping = {
            "table_selector": "scope-a",
            "field_selector": "field-body",
            "ordinal": 0,
            "neutral_concept": "text_payload_candidate",
        }
        (contract / "field-mappings.jsonl").write_bytes(
            canonical_json(mapping) + b"\n"
        )
        contract_manifest = _seal_artifact(contract)

        authority = root / "authority-store-synthetic"
        authority.mkdir()
        database = sqlite3.connect(authority / "archive.db")
        try:
            database.executescript(
                """
                CREATE TABLE source_occurrences(
                    occurrence_id TEXT PRIMARY KEY,
                    outcome TEXT NOT NULL,
                    object_class TEXT NOT NULL,
                    scope_unit_id TEXT NOT NULL,
                    source_locator_sha256 TEXT NOT NULL,
                    payload_sha256 TEXT,
                    payload_json TEXT
                );
                CREATE TABLE cas_objects(
                    object_sha256 TEXT PRIMARY KEY,
                    object_size INTEGER NOT NULL
                );
                CREATE TABLE source_occurrence_cas_refs(
                    occurrence_id TEXT NOT NULL,
                    object_sha256 TEXT NOT NULL,
                    ref_kind TEXT NOT NULL,
                    field_selector TEXT
                );
                """
            )
            first_values = (
                [["text_utf8_v1", "private alpha hello"], ["int64_v1", 1]]
                if mapping_mismatch
                else [["text_utf8_v1", "private alpha hello"]]
            )
            rows = (
                (
                    "occurrence-a",
                    "normalized",
                    "sqlite_table_occurrence",
                    "scope-a",
                    "a" * 64,
                    "1" * 64,
                    canonical_json(
                        {"schema_version": 1, "values": first_values}
                    ).decode("utf-8"),
                ),
                (
                    "occurrence-x",
                    "excluded",
                    "physical_media_candidate",
                    "scope-b",
                    "b" * 64,
                    None,
                    None,
                ),
                (
                    "occurrence-b",
                    "normalized",
                    "sqlite_table_occurrence",
                    "scope-a",
                    "c" * 64,
                    "2" * 64,
                    canonical_json(
                        {
                            "schema_version": 1,
                            "values": [
                                ["text_utf8_v1", "private beta hello"]
                            ],
                        }
                    ).decode("utf-8"),
                ),
            )
            database.executemany(
                """
                INSERT INTO source_occurrences(
                    occurrence_id,outcome,object_class,scope_unit_id,
                    source_locator_sha256,payload_sha256,payload_json
                ) VALUES(?,?,?,?,?,?,?)
                """,
                rows,
            )
            database.execute(
                "INSERT INTO cas_objects VALUES(?,?)",
                ("d" * 64, 17),
            )
            database.execute(
                "INSERT INTO source_occurrence_cas_refs VALUES(?,?,?,?)",
                ("occurrence-a", "d" * 64, "image_blob", "field-body"),
            )
            database.commit()
        finally:
            database.close()
        write_json(
            authority / "authority-report.json",
            {
                "schema_version": 1,
                "artifact_id": authority.name,
                "expected_count": 3,
                "production_contract_id": contract.name,
                "production_contract_manifest_sha256": contract_manifest,
                "source_object_coverage_complete": True,
                "media_cas_coverage_complete": True,
                "semantic_interpretation": "neutral_candidates_only",
            },
        )
        authority_manifest = _seal_artifact(authority)
        authority_runtime = root / "runtime" / "authority-import"
        receipt = authority_runtime / "wp20"
        receipt.mkdir(parents=True)
        write_json(
            receipt / "status.json",
            {
                "artifact_id": authority.name,
                "manifest_sha256": authority_manifest,
                "state": "verified" if verified_receipt else "published",
                "verifier_conclusion": (
                    "success" if verified_receipt else None
                ),
            },
        )
        return {
            "authority": authority,
            "authority_manifest": authority_manifest,
            "authority_runtime": authority_runtime,
            "contract": contract,
            "versions": root / "versions",
            "staging": root / "staging",
            "scratch": root / "scratch",
            "runtime": root / "runtime" / "archive-version",
        }

    def _build(
        self,
        fixture: dict[str, Path | str],
        *,
        operation_id: str = "wp21-test",
        fail_after_members: int | None = None,
    ) -> Path:
        return build_archive_version(
            fixture["authority"],
            fixture["contract"],
            expected_authority_manifest_sha256=fixture[
                "authority_manifest"
            ],
            authority_runtime_root=fixture["authority_runtime"],
            archive_versions_root=fixture["versions"],
            staging_root=fixture["staging"],
            local_scratch_root=fixture["scratch"],
            runtime_root=fixture["runtime"],
            code_commit=COMMIT,
            operation_id=operation_id,
            io_rate_limit_bps=None,
            require_separate_volume=False,
            fail_after_members=fail_after_members,
        )

    def test_build_verify_and_query_neutral_archive_version(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            published = self._build(fixture)
            evidence = verify_archive_version(
                published,
                fixture["authority"],
                fixture["contract"],
                local_scratch_root=fixture["scratch"],
                io_rate_limit_bps=None,
            )
            self.assertEqual(evidence["member_count"], 3)
            self.assertEqual(evidence["indexed_text_value_count"], 2)
            self.assertFalse(evidence["active_version"])
            mark_archive_version_verified(
                fixture["runtime"],
                artifact_id=published.name,
                manifest_sha256=evidence["manifest_sha256"],
            )

            search = run_private_query(
                published,
                fixture["authority"],
                archive_version_runtime_root=fixture["runtime"],
                request={"mode": "search", "query_text": "hello"},
            )
            self.assertEqual(search["result_count"], 2)
            context = run_private_query(
                published,
                fixture["authority"],
                archive_version_runtime_root=fixture["runtime"],
                request={
                    "mode": "context",
                    "occurrence_id": "occurrence-b",
                    "before": 1,
                    "after": 0,
                },
            )
            self.assertEqual(
                [row["occurrence_id"] for row in context["results"]],
                ["occurrence-a", "occurrence-b"],
            )
            refs = run_private_query(
                published,
                fixture["authority"],
                archive_version_runtime_root=fixture["runtime"],
                request={
                    "mode": "cas_refs",
                    "occurrence_id": "occurrence-a",
                },
            )
            self.assertEqual(refs["result_count"], 1)
            for name in (
                "archive-summary.json",
                "query-contract.json",
                "manifest.json",
                "COMPLETE",
            ):
                self.assertNotIn(
                    b"private alpha hello",
                    (published / name).read_bytes(),
                )
            summary = json.loads(
                (published / "archive-summary.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(
                summary["resource_isolation"],
                "rate_limited_sequential_io_local_bulk_build",
            )
            self.assertTrue(summary["indexes_built_after_membership"])
            self.assertTrue(summary["fts_built_after_membership"])

    def test_indexes_and_fts_are_deferred_until_bulk_load_finishes(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database_path = Path(temporary) / "query.sqlite"
            connection = _create_query_database(database_path)
            try:
                names_before = {
                    row[0]
                    for row in connection.execute(
                        "SELECT name FROM sqlite_master "
                        "WHERE type IN ('index','table')"
                    )
                }
                self.assertNotIn("members_scope_sequence", names_before)
                self.assertNotIn("text_values_occurrence", names_before)
                self.assertNotIn("text_fts", names_before)
                _finalize_query_database(connection)
                names_after = {
                    row[0]
                    for row in connection.execute(
                        "SELECT name FROM sqlite_master "
                        "WHERE type IN ('index','table')"
                    )
                }
                self.assertIn("members_scope_sequence", names_after)
                self.assertIn("text_values_occurrence", names_after)
                self.assertIn("text_fts", names_after)
            finally:
                connection.close()

    def test_sequential_copy_enforces_manifest_and_rate_limit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            payload = source / "payload.bin"
            payload.write_bytes(b"x" * (2 * 1024 * 1024))
            metadata = payload.stat()
            record = {
                "path": "payload.bin",
                "size": metadata.st_size,
                "mtime_ns": metadata.st_mtime_ns,
                "sha256": hashlib.sha256(payload.read_bytes()).hexdigest(),
            }
            elapsed = [0.0]
            sleeps: list[float] = []

            def monotonic() -> float:
                return elapsed[0]

            def sleeper(delay: float) -> None:
                sleeps.append(delay)
                elapsed[0] += delay

            copied = _copy_manifest_payload(
                source,
                "payload.bin",
                record,
                root / "copy.bin",
                rate_limit_bps=1024 * 1024,
                sleeper=sleeper,
                monotonic=monotonic,
            )
            self.assertEqual(copied["sha256"], record["sha256"])
            self.assertGreaterEqual(sum(sleeps), 2.0)
            payload.write_bytes(b"tampered")
            with self.assertRaises(RealDiscoveryError) as raised:
                _copy_manifest_payload(
                    source,
                    "payload.bin",
                    record,
                    root / "copy-2.bin",
                    rate_limit_bps=None,
                )
            self.assertEqual(
                raised.exception.code,
                "archive_version_payload_copy_mismatch",
            )

    def test_wrong_authority_manifest_and_unverified_receipt_fail(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            fixture["authority_manifest"] = "f" * 64
            with self.assertRaises(RealDiscoveryError) as raised:
                self._build(fixture)
            self.assertEqual(
                raised.exception.code,
                "archive_version_authority_binding_invalid",
            )
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(
                Path(temporary), verified_receipt=False
            )
            with self.assertRaises(RealDiscoveryError) as raised:
                self._build(fixture)
            self.assertEqual(
                raised.exception.code,
                "archive_version_authority_not_verified",
            )

    def test_payload_mapping_mismatch_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(
                Path(temporary), mapping_mismatch=True
            )
            with self.assertRaises(RealDiscoveryError) as raised:
                self._build(fixture)
            self.assertEqual(
                raised.exception.code,
                "archive_version_payload_mapping_mismatch",
            )

    def test_failed_unusable_staging_and_scratch_are_removed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            with self.assertRaises(RealDiscoveryError):
                self._build(
                    fixture,
                    operation_id="wp21-injected",
                    fail_after_members=1,
                )
            staging = fixture["staging"] / "wp21-injected"
            self.assertFalse(staging.exists())
            self.assertFalse(
                (fixture["scratch"] / "wp21-injected").exists()
            )
            status = json.loads(
                (
                    fixture["runtime"]
                    / "wp21-injected"
                    / "status.json"
                ).read_text(encoding="utf-8")
            )
            self.assertEqual(status["state"], "failed")
            self.assertTrue(status["scratch_removed"])

    def test_preexisting_staging_is_never_deleted(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            existing = fixture["staging"] / "wp21-existing"
            existing.mkdir(parents=True)
            marker = existing / "owner-marker"
            marker.write_text("preserve", encoding="utf-8")
            with self.assertRaises(RealDiscoveryError) as raised:
                self._build(fixture, operation_id="wp21-existing")
            self.assertEqual(
                raised.exception.code,
                "archive_version_staging_exists",
            )
            self.assertEqual(
                marker.read_text(encoding="utf-8"),
                "preserve",
            )

    def test_authority_database_tampering_fails_before_local_build(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            with (fixture["authority"] / "archive.db").open("ab") as stream:
                stream.write(b"tampered")
            with self.assertRaises(RealDiscoveryError) as raised:
                self._build(fixture, operation_id="wp21-source-tamper")
            self.assertEqual(
                raised.exception.code,
                "archive_version_payload_copy_mismatch",
            )
            self.assertFalse(
                (fixture["scratch"] / "wp21-source-tamper").exists()
            )
            self.assertFalse(
                (fixture["staging"] / "wp21-source-tamper").exists()
            )

    def test_independent_verifier_rejects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            published = self._build(fixture)
            with (published / "query.sqlite").open("ab") as stream:
                stream.write(b"tampered")
            with self.assertRaises(RealDiscoveryError):
                verify_archive_version(
                    published,
                    fixture["authority"],
                    fixture["contract"],
                    local_scratch_root=fixture["scratch"],
                    io_rate_limit_bps=None,
                )

    def test_short_unscoped_search_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            published = self._build(fixture)
            evidence = verify_archive_version(
                published,
                fixture["authority"],
                fixture["contract"],
                local_scratch_root=fixture["scratch"],
                io_rate_limit_bps=None,
            )
            mark_archive_version_verified(
                fixture["runtime"],
                artifact_id=published.name,
                manifest_sha256=evidence["manifest_sha256"],
            )
            with self.assertRaises(RealDiscoveryError) as raised:
                run_private_query(
                    published,
                    fixture["authority"],
                    archive_version_runtime_root=fixture["runtime"],
                    request={"mode": "search", "query_text": "he"},
                )
            self.assertEqual(raised.exception.code, "query_request_invalid")

    def test_query_rejects_version_before_independent_verification(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            published = self._build(fixture)
            with self.assertRaises(RealDiscoveryError) as raised:
                run_private_query(
                    published,
                    fixture["authority"],
                    archive_version_runtime_root=fixture["runtime"],
                    request={
                        "mode": "detail",
                        "occurrence_id": "occurrence-a",
                    },
                )
            self.assertEqual(
                raised.exception.code,
                "query_archive_version_not_verified",
            )


if __name__ == "__main__":
    unittest.main()
