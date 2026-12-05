from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wechat_archive.analysis.real_artifact import RealDiscoveryError
from wechat_archive.storage.authority_import import (
    _media_blob_id,
    publish_authority_store,
    verify_authority_store,
)


def _sha(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


class AuthorityImportTests(unittest.TestCase):
    def _context(self, root: Path) -> dict[str, object]:
        contract = root / "production-static-contract-synthetic"
        snapshot = root / "snapshot"
        payload = snapshot / "source" / "account-1"
        materialization = root / "materialization"
        databases = materialization / "databases"
        for directory in (contract, payload / "Media", databases):
            directory.mkdir(parents=True, exist_ok=True)
        database = databases / "main.db"
        connection = sqlite3.connect(database)
        try:
            connection.executescript(
                """
                CREATE TABLE items(
                    id INTEGER PRIMARY KEY,
                    body TEXT,
                    binary BLOB,
                    mystery NUMERIC
                );
                """
            )
            connection.executemany(
                "INSERT INTO items(body,binary,mystery) VALUES(?,?,?)",
                (
                    ("very secret text", b"image-bytes", 7),
                    ("second", b"small-opaque", None),
                ),
            )
            connection.commit()
            schema_sql = connection.execute(
                "SELECT sql FROM sqlite_schema WHERE name='items'"
            ).fetchone()[0]
        finally:
            connection.close()
        media = b"non-video-media"
        media_path = payload / "Media" / "keep.png"
        media_path.write_bytes(media)
        media_stat = media_path.stat()
        database_selector = "main.db"
        table_selector = _sha(
            (database_selector + "\x1fitems").encode("utf-8")
        )
        fields = []
        definitions = (
            (
                "id",
                "INTEGER",
                "source_identifier_candidate",
                "normalized",
                {"integer": 2},
                0,
                2,
                1,
                1,
            ),
            (
                "body",
                "TEXT",
                "text_payload_candidate",
                "normalized",
                {"text": 2},
                0,
                2,
                6,
                16,
            ),
            (
                "binary",
                "BLOB",
                "blob_payload_candidate",
                "normalized",
                {"blob": 2},
                0,
                2,
                11,
                12,
            ),
            (
                "mystery",
                "NUMERIC",
                "opaque_field",
                "opaque",
                {"integer": 1, "null": 1},
                1,
                1,
                1,
                1,
            ),
        )
        for ordinal, (
            name,
            declared,
            concept,
            outcome,
            storage_counts,
            null_count,
            non_null_count,
            minimum,
            maximum,
        ) in enumerate(definitions):
            fields.append(
                {
                    "schema_version": 1,
                    "database_selector": database_selector,
                    "table_selector": table_selector,
                    "field_name": name,
                    "field_selector": _sha(
                        (table_selector + "\x1f" + name).encode("utf-8")
                    ),
                    "ordinal": ordinal,
                    "declared_type": declared,
                    "neutral_concept": concept,
                    "evidence_level": "structural_and_value_shape",
                    "null_count": null_count,
                    "non_null_count": non_null_count,
                    "storage_class_counts": {
                        "blob": storage_counts.get("blob", 0),
                        "integer": storage_counts.get("integer", 0),
                        "null": storage_counts.get("null", 0),
                        "real": 0,
                        "text": storage_counts.get("text", 0),
                    },
                    "minimum_byte_length": minimum,
                    "maximum_byte_length": maximum,
                    "outcome": outcome,
                    "reason_code": (
                        "no_neutral_mapping_evidence"
                        if outcome == "opaque"
                        else None
                    ),
                }
            )
        physical = [
            {
                "occurrence_id": "physical-keep",
                "source_sha256": _sha(media),
                "source_size": len(media),
                "signature_format": "png",
                "extension_token": "png",
            },
            {
                "occurrence_id": "physical-video",
                "source_sha256": "f" * 64,
                "source_size": 100,
                "signature_format": "iso-bmff",
                "extension_token": "mp4",
            },
        ]
        dispositions = [
            {
                "source_relative_path": "Media/keep.png",
                "sha256": _sha(media),
                "size": len(media),
                "source_mtime_ns": media_stat.st_mtime_ns,
            },
            {
                # Deliberately absent. The video policy must not open it.
                "source_relative_path": "Video/missing.mp4",
                "sha256": "f" * 64,
                "size": 100,
                "source_mtime_ns": 1,
            },
        ]
        table = {
            "schema_version": 1,
            "database_selector": database_selector,
            "table_name": "items",
            "table_selector": table_selector,
            "schema_fingerprint": _sha(schema_sql.encode("utf-8")),
            "object_class": "sqlite_table_occurrence",
            "locator_kind": "sqlite_rowid",
            "locator_fields": [],
            "row_count": 2,
            "field_count": 4,
            "outcome": "normalized",
            "reason_code": None,
        }
        image_blob_id = _media_blob_id(
            database_selector=database_selector,
            table_name="items",
            field_name="binary",
            media_locator=(1,),
        )
        return {
            "source_contract_root": contract,
            "source_contract_manifest_sha256": "b" * 64,
            "source_contract": {
                "contract_version": "pc-static-v1",
                "source_snapshot_id": "pc-local-full-synthetic",
                "source_snapshot_manifest_sha256": "c" * 64,
                "source_materialization_id": "pc-local-full-synthetic",
                "source_materialization_manifest_sha256": "d" * 64,
            },
            "source_contract_report": {},
            "materialization_coverage_report_sha256": "e" * 64,
            "database_rows": [
                {
                    "schema_version": 1,
                    "database_selector": database_selector,
                    "source_status": "materialized",
                    "outcome": "normalized",
                    "reason_code": None,
                    "table_count": 1,
                }
            ],
            "table_rows": [table],
            "field_rows": fields,
            "retention_rows": [
                {
                    "schema_version": 1,
                    "physical_occurrence_id": "physical-keep",
                    "signature_format": "png",
                    "extension_token": "png",
                    "source_size": len(media),
                    "disposition": "deferred_to_future_media_contract",
                    "reason_code": "not_a_video_exclusion_candidate",
                    "policy_version": "media-retention-v1",
                },
                {
                    "schema_version": 1,
                    "physical_occurrence_id": "physical-video",
                    "signature_format": "iso-bmff",
                    "extension_token": "mp4",
                    "source_size": 100,
                    "disposition": "excluded_by_user_policy",
                    "reason_code": "video_content_not_retained",
                    "policy_version": "media-retention-v1",
                },
            ],
            "snapshot": snapshot,
            "materialization": materialization,
            "coverage": {
                "databases": [
                    {
                        "relative_path": database_selector,
                        "status": "materialized",
                    }
                ]
            },
            "dispositions": dispositions,
            "physical_records": physical,
            "image_blob_ids": {image_blob_id},
        }

    def _publish(
        self,
        root: Path,
        context: dict[str, object],
        *,
        operation_id: str,
        fail_after_occurrences: int | None = None,
    ) -> Path:
        with mock.patch(
            "wechat_archive.storage.authority_import."
            "_load_source_context",
            return_value=context,
        ):
            return publish_authority_store(
                context["source_contract_root"],
                expected_contract_manifest_sha256="b" * 64,
                native_maps_root=root / "native",
                media_characterizations_root=root / "media-r1",
                media_censuses_root=root / "media",
                file_topology_root=root / "topology",
                input_locks_root=root / "locks",
                snapshots_root=root / "snapshots",
                materializations_root=root / "materializations",
                schema_inventories_root=root / "schemas",
                authority_root=root / "authorities",
                staging_root=root / "staging",
                runtime_root=root / "runtime",
                code_commit="a" * 40,
                operation_id=operation_id,
                clock=lambda: "2026-07-29T00:00:00+00:00",
                fail_after_occurrences=fail_after_occurrences,
            )

    def test_real_shape_import_closes_coverage_and_keeps_video_absent(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            context = self._context(root)
            artifact = self._publish(
                root, context, operation_id="authority-synthetic"
            )
            evidence = verify_authority_store(artifact)
            self.assertEqual(evidence["expected_count"], 4)
            self.assertEqual(evidence["database_occurrence_count"], 2)
            self.assertEqual(evidence["media_occurrence_count"], 2)
            self.assertEqual(
                evidence["outcome_counts"],
                {
                    "normalized": 1,
                    "opaque": 2,
                    "excluded": 1,
                    "missing": 0,
                    "failed": 0,
                },
            )
            self.assertEqual(
                evidence["cas_ref_kind_counts"],
                {"image_blob": 1, "source_media": 1},
            )
            self.assertTrue(evidence["source_object_coverage_complete"])
            self.assertTrue(evidence["media_cas_coverage_complete"])

            connection = sqlite3.connect(artifact / "archive.db")
            try:
                payloads = [
                    row[0]
                    for row in connection.execute(
                        "SELECT payload_json FROM source_occurrences "
                        "WHERE payload_json IS NOT NULL"
                    )
                ]
                self.assertTrue(
                    any("very secret text" in value for value in payloads)
                )
                self.assertTrue(any("cas_v1" in value for value in payloads))
                self.assertTrue(
                    any("binary_inline_v1" in value for value in payloads)
                )
                checkpoint = connection.execute(
                    "SELECT checkpoint_kind,cursor_json FROM static_checkpoints"
                ).fetchone()
                self.assertEqual(
                    checkpoint, ("sealed_snapshot_inventory", None)
                )
            finally:
                connection.close()

            controls = (
                (artifact / "authority-report.json").read_bytes()
                + (
                    root
                    / "runtime"
                    / "authority-synthetic"
                    / "status.json"
                ).read_bytes()
            )
            self.assertNotIn(b"very secret text", controls)
            self.assertFalse((root / "snapshot/source/account-1/Video").exists())

    def test_failure_rolls_back_and_does_not_publish_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            context = self._context(root)
            with self.assertRaises(RealDiscoveryError) as raised:
                self._publish(
                    root,
                    context,
                    operation_id="authority-failed",
                    fail_after_occurrences=1,
                )
            self.assertEqual(
                raised.exception.code, "authority_synthetic_failure"
            )
            staging = root / "staging" / "authority-failed"
            self.assertTrue(staging.is_dir())
            self.assertFalse((staging / "COMPLETE").exists())
            self.assertEqual(list((root / "authorities").glob("*")), [])

            connection = sqlite3.connect(staging / "archive.db")
            try:
                self.assertEqual(
                    connection.execute(
                        "SELECT count(*) FROM source_occurrences"
                    ).fetchone()[0],
                    0,
                )
                self.assertEqual(
                    connection.execute(
                        "SELECT count(*) FROM static_checkpoints"
                    ).fetchone()[0],
                    0,
                )
            finally:
                connection.close()

    def test_manifest_tamper_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            context = self._context(root)
            artifact = self._publish(
                root, context, operation_id="authority-tamper"
            )
            with (artifact / "authority-report.json").open("ab") as output:
                output.write(b"\n")
            with self.assertRaises(RealDiscoveryError):
                verify_authority_store(artifact)


if __name__ == "__main__":
    unittest.main()
