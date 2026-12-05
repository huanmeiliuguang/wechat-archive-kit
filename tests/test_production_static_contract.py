from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wechat_archive.analysis.production_static_contract import (
    RETENTION_POLICY_VERSION,
    _contract,
    _neutral_concept,
    _retention_results,
    publish_production_static_source_contract,
    verify_production_static_source_contract,
)
from wechat_archive.analysis.real_artifact import RealDiscoveryError


class ProductionStaticSourceContractTests(unittest.TestCase):
    def _context(self, root: Path) -> dict[str, object]:
        snapshot = root / "snapshot"
        materialization = root / "materialization"
        databases = materialization / "databases"
        native = root / "native-architecture-synthetic"
        media = root / "media-census-synthetic"
        media_characterization = root / "media-characterization-synthetic"
        schema = root / "schema-synthetic"
        for directory in (
            snapshot,
            databases,
            native,
            media,
            media_characterization,
            schema,
        ):
            directory.mkdir(parents=True, exist_ok=True)
        database = databases / "main.db"
        connection = sqlite3.connect(database)
        try:
            connection.executescript(
                """
                CREATE TABLE items(
                    id INTEGER PRIMARY KEY,
                    created_time INTEGER,
                    message_content TEXT,
                    image_path TEXT,
                    mystery NUMERIC
                );
                CREATE TABLE keyed(
                    namespace TEXT,
                    source_key TEXT,
                    opaque BLOB,
                    PRIMARY KEY(namespace, source_key)
                ) WITHOUT ROWID;
                """
            )
            connection.executemany(
                "INSERT INTO items(created_time,message_content,image_path,mystery)"
                " VALUES(?,?,?,?)",
                (
                    (1, "very secret text", "sensitive-name.jpg", 5),
                    (2, None, None, None),
                ),
            )
            connection.execute(
                "INSERT INTO keyed VALUES(?,?,?)",
                ("scope", "one", b"private-bytes"),
            )
            connection.commit()
        finally:
            connection.close()
        physical = [
            {
                "occurrence_id": "physical-mp4",
                "signature_format": "iso-bmff",
                "extension_token": "mp4",
                "source_size": 100,
            },
            {
                "occurrence_id": "physical-m4a",
                "signature_format": "iso-bmff",
                "extension_token": "m4a",
                "source_size": 20,
            },
            {
                "occurrence_id": "physical-mkv",
                "signature_format": "ebml",
                "extension_token": "mkv",
                "source_size": 30,
            },
            {
                "occurrence_id": "physical-webm",
                "signature_format": "ebml",
                "extension_token": "webm",
                "source_size": 40,
            },
            {
                "occurrence_id": "physical-png",
                "signature_format": "png",
                "extension_token": "png",
                "source_size": 10,
            },
        ]
        return {
            "snapshot": snapshot,
            "materialization": materialization,
            "native_root": native,
            "native_manifest_sha256": "1" * 64,
            "media_root": media,
            "media_manifest_sha256": "2" * 64,
            "media_characterization_root": media_characterization,
            "media_characterization_manifest_sha256": "3" * 64,
            "schema_inventory": schema,
            "materialization_manifest_sha256": "4" * 64,
            "receipt": {
                "snapshot": {
                    "artifact_id": "pc-local-full-synthetic",
                    "manifest_sha256": "5" * 64,
                },
                "materialization": {
                    "artifact_id": "pc-local-full-synthetic",
                },
                "schema_inventory": {
                    "artifact_id": "pc-local-full-synthetic",
                    "manifest_sha256": "6" * 64,
                },
            },
            "coverage": {
                "databases": [
                    {
                        "relative_path": "main.db",
                        "status": "materialized",
                    },
                    {
                        "relative_path": "empty.db",
                        "status": "empty",
                    },
                ]
            },
            "physical_records": physical,
        }

    def test_neutral_mapping_does_not_claim_business_semantics(self) -> None:
        self.assertEqual(
            _neutral_concept("created_time", "INTEGER"),
            "source_time_candidate",
        )
        self.assertEqual(
            _neutral_concept("message_content", "TEXT"),
            "text_payload_candidate",
        )
        self.assertEqual(
            _neutral_concept("image_path", "TEXT"),
            "media_reference_candidate",
        )
        self.assertEqual(
            _neutral_concept("unexplained", "NUMERIC"),
            "opaque_field",
        )

    def test_video_policy_excludes_video_but_not_m4a(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            context = self._context(Path(temporary))
            rows = _retention_results(context)
        excluded = [
            row
            for row in rows
            if row["disposition"] == "excluded_by_user_policy"
        ]
        self.assertEqual(len(excluded), 3)
        self.assertEqual(sum(row["source_size"] for row in excluded), 170)
        self.assertEqual(
            {
                row["extension_token"]
                for row in rows
                if row["disposition"]
                == "deferred_to_future_media_contract"
            },
            {"m4a", "png"},
        )
        self.assertTrue(
            all(
                row["policy_version"] == RETENTION_POLICY_VERSION
                for row in rows
            )
        )

    def test_partial_materialization_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            context = self._context(Path(temporary))
            context["coverage"]["databases"].append(
                {"relative_path": "failed.db", "status": "failed"}
            )
            with self.assertRaises(RealDiscoveryError) as raised:
                _contract(
                    context,
                    code_commit="a" * 40,
                    created_at="2026-07-29T00:00:00+00:00",
                )
        self.assertEqual(
            raised.exception.code,
            "static_contract_materialization_partial",
        )

    def test_duplicate_media_occurrence_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            context = self._context(Path(temporary))
            context["physical_records"].append(
                dict(context["physical_records"][0])
            )
            with self.assertRaises(RealDiscoveryError):
                _retention_results(context)

    def test_publish_verify_no_raw_values_and_tamper_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            context = self._context(root)
            derived = root / "derived"
            runtime = root / "runtime"
            native = context["native_root"]
            media = context["media_characterization_root"]
            with mock.patch(
                "wechat_archive.analysis.production_static_contract."
                "_load_context",
                return_value=context,
            ):
                artifact = publish_production_static_source_contract(
                    native,
                    media,
                    root / "media-censuses",
                    root / "topology",
                    root / "input-locks",
                    root / "snapshots",
                    root / "materializations",
                    root / "schemas",
                    derived,
                    code_commit="a" * 40,
                    runtime_root=runtime,
                    operation_id="static-contract-synthetic",
                    clock=lambda: "2026-07-29T00:00:00+00:00",
                )
                evidence = verify_production_static_source_contract(
                    artifact,
                    root / "native",
                    root / "media-characterizations",
                    root / "media-censuses",
                    root / "topology",
                    root / "input-locks",
                    root / "snapshots",
                    root / "materializations",
                    root / "schemas",
                )
            self.assertEqual(evidence["verifier_conclusion"], "success")
            self.assertEqual(evidence["database_count"], 2)
            self.assertEqual(evidence["table_count"], 2)
            self.assertEqual(evidence["row_count"], 3)
            self.assertEqual(evidence["video_excluded_count"], 3)
            self.assertEqual(evidence["video_excluded_bytes"], 170)
            self.assertEqual(evidence["checkpoint_kind"], "sealed_snapshot_inventory")
            self.assertIsNone(evidence["cursor"])
            payload = b"".join(
                path.read_bytes()
                for path in artifact.iterdir()
                if path.is_file()
            )
            self.assertNotIn(b"very secret text", payload)
            self.assertNotIn(b"sensitive-name.jpg", payload)
            self.assertNotIn(b"private-bytes", payload)

            with (artifact / "field-mappings.jsonl").open("ab") as output:
                output.write(b"\n")
            with self.assertRaises(RealDiscoveryError):
                verify_production_static_source_contract(
                    artifact,
                    root / "native",
                    root / "media-characterizations",
                    root / "media-censuses",
                    root / "topology",
                    root / "input-locks",
                    root / "snapshots",
                    root / "materializations",
                    root / "schemas",
                )

    def test_same_input_produces_same_payload_records(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            context = self._context(root)
            with mock.patch(
                "wechat_archive.analysis.production_static_contract."
                "_load_context",
                return_value=context,
            ):
                first = publish_production_static_source_contract(
                    context["native_root"],
                    context["media_characterization_root"],
                    root / "media-censuses",
                    root / "topology",
                    root / "locks",
                    root / "snapshots",
                    root / "materializations",
                    root / "schemas",
                    root / "derived-one",
                    code_commit="b" * 40,
                    runtime_root=root / "runtime-one",
                    operation_id="deterministic-one",
                    clock=lambda: "2026-07-29T00:00:00+00:00",
                )
                second = publish_production_static_source_contract(
                    context["native_root"],
                    context["media_characterization_root"],
                    root / "media-censuses",
                    root / "topology",
                    root / "locks",
                    root / "snapshots",
                    root / "materializations",
                    root / "schemas",
                    root / "derived-two",
                    code_commit="b" * 40,
                    runtime_root=root / "runtime-two",
                    operation_id="deterministic-two",
                    clock=lambda: "2026-07-29T00:00:00+00:00",
                )
            for filename in (
                "production-static-source-contract.json",
                "database-scope-results.jsonl",
                "table-scope-results.jsonl",
                "field-mappings.jsonl",
                "media-retention-results.jsonl",
                "production-static-source-contract-report.json",
            ):
                self.assertEqual(
                    hashlib.sha256((first / filename).read_bytes()).digest(),
                    hashlib.sha256((second / filename).read_bytes()).digest(),
                )


if __name__ == "__main__":
    unittest.main()
