from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
from unittest import mock
from pathlib import Path

from test_real_file_topology import (
    CODE_COMMIT,
    FIXED_TIME,
    create_real_chain,
    reseal,
)

from wechat_archive.analysis.media_census import (
    _association,
    _emit_reference_sources,
    _physical_context,
    _reject_sensitive_fields,
    publish_media_recoverability_census,
    verify_media_recoverability_census,
)
from wechat_archive.analysis.native_architecture import (
    publish_native_architecture_map,
)
from wechat_archive.analysis.real_artifact import RealDiscoveryError
from wechat_archive.analysis.real_file_topology import (
    publish_real_file_topology_inventory,
)


class MediaCensusTests(unittest.TestCase):
    def _publish(
        self,
        root: Path,
    ) -> tuple[Path, Path, Path, Path, Path, Path, Path, Path]:
        input_lock, snapshot, materialization, schema_inventory = (
            create_real_chain(root)
        )
        topology_root = root / "file-topology-inventories"
        topology = publish_real_file_topology_inventory(
            input_lock,
            snapshot.parent,
            materialization.parent,
            schema_inventory.parent,
            topology_root,
            code_commit=CODE_COMMIT,
            runtime_root=root / "runtime-topology",
            operation_id="wp11-synthetic",
            clock=lambda: FIXED_TIME,
        )
        native_root = root / "native-architecture-maps"
        native = publish_native_architecture_map(
            topology,
            input_lock.parent,
            snapshot.parent,
            materialization.parent,
            schema_inventory.parent,
            native_root,
            code_commit=CODE_COMMIT,
            clock=lambda: FIXED_TIME,
        )
        census_root = root / "media-censuses"
        census = publish_media_recoverability_census(
            native,
            topology_root,
            input_lock.parent,
            snapshot.parent,
            materialization.parent,
            schema_inventory.parent,
            census_root,
            code_commit=CODE_COMMIT,
            runtime_root=root / "runtime-census",
            operation_id="wp13-synthetic",
            clock=lambda: FIXED_TIME,
        )
        return (
            census,
            native_root,
            topology_root,
            input_lock.parent,
            snapshot.parent,
            materialization.parent,
            schema_inventory.parent,
            snapshot,
        )

    def _verify(
        self,
        values: tuple[
            Path,
            Path,
            Path,
            Path,
            Path,
            Path,
            Path,
            Path,
        ],
    ) -> dict[str, object]:
        return verify_media_recoverability_census(*values[:7])

    def test_publishes_closed_physical_denominator(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            values = self._publish(Path(temporary))
            evidence = self._verify(values)
            report = json.loads(
                (
                    values[0] / "media-census-report.json"
                ).read_text(encoding="utf-8")
            )
            self.assertEqual(evidence["physical_candidate_count"], 1)
            self.assertTrue(report["physical_denominator_closed"])
            self.assertTrue(report["membership_denominator_closed"])
            self.assertFalse(report["full_decoder_run"])
            self.assertFalse(report["reference_semantics_verified"])
            self.assertFalse(report["source_object_coverage_complete"])
            self.assertFalse(report["ddl_readiness"])

    def test_verifier_rejects_resealed_physical_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            values = self._publish(Path(temporary))
            census = values[0]
            physical = census / "physical-candidates.jsonl"
            record = json.loads(physical.read_text(encoding="utf-8"))
            record["signature_format"] = "jpeg"
            record["signature_state"] = "recognized"
            physical.write_bytes(
                json.dumps(
                    record,
                    ensure_ascii=True,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
                + b"\n"
            )
            reseal(census)
            with self.assertRaises(RealDiscoveryError):
                self._verify(values)

    def test_candidate_reference_values_are_hashed_and_associated(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            materialization = root / "materialization"
            database = materialization / "databases" / "refs.db"
            database.parent.mkdir(parents=True)
            connection = sqlite3.connect(database)
            connection.execute(
                "CREATE TABLE refs("
                "file_path TEXT, media_blob BLOB)"
            )
            connection.execute(
                "INSERT INTO refs VALUES(?, ?)",
                ("media/candidate.jpg", b"opaque-bytes"),
            )
            connection.commit()
            connection.close()
            dispositions = [
                {
                    "source_relative_path": "media/candidate.jpg",
                    "sha256": "a" * 64,
                    "size": 10,
                }
            ]
            emitted: dict[str, list[dict[str, object]]] = {
                "reference_scope_units": [],
                "reference_candidates": [],
                "association_edges": [],
            }

            def emit(kind: str, record: dict[str, object]) -> None:
                emitted[kind].append(record)

            result = _emit_reference_sources(
                materialization,
                {
                    "databases": [
                        {
                            "relative_path": "refs.db",
                            "status": "materialized",
                        }
                    ]
                },
                _physical_context(dispositions),
                emit,
            )
            self.assertEqual(result["reference_candidate_count"], 2)
            self.assertEqual(result["association_edge_count"], 1)
            text = json.dumps(emitted, ensure_ascii=True)
            self.assertNotIn("media/candidate.jpg", text)
            self.assertNotIn("opaque-bytes", text)

    def test_sensitive_output_field_fails_closed(self) -> None:
        with self.assertRaises(RealDiscoveryError):
            _reject_sensitive_fields({"filename": "private.jpg"})

    def test_ambiguous_filename_stem_is_not_verified(self) -> None:
        token = "a" * 32
        dispositions = [
            {
                "source_relative_path": f"one/{token}.jpg",
                "sha256": "1" * 64,
                "size": 10,
            },
            {
                "source_relative_path": f"two/{token}.png",
                "sha256": "2" * 64,
                "size": 20,
            },
        ]
        kind, evidence, matches, error = _association(
            token,
            _physical_context(dispositions),
        )
        self.assertEqual(kind, "md5_token")
        self.assertEqual(evidence, "filename_stem_candidate")
        self.assertEqual(len(matches), 2)
        self.assertIsNone(error)

    def test_publish_failure_leaves_staging_without_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            input_lock, snapshot, materialization, schema_inventory = (
                create_real_chain(root)
            )
            topology_root = root / "file-topology-inventories"
            topology = publish_real_file_topology_inventory(
                input_lock,
                snapshot.parent,
                materialization.parent,
                schema_inventory.parent,
                topology_root,
                code_commit=CODE_COMMIT,
                runtime_root=root / "runtime-topology",
                operation_id="wp11-synthetic",
                clock=lambda: FIXED_TIME,
            )
            native_root = root / "native-architecture-maps"
            native = publish_native_architecture_map(
                topology,
                input_lock.parent,
                snapshot.parent,
                materialization.parent,
                schema_inventory.parent,
                native_root,
                code_commit=CODE_COMMIT,
                clock=lambda: FIXED_TIME,
            )
            census_root = root / "media-censuses"
            real_replace = os.replace

            def fail_publish(source: object, destination: object) -> None:
                source_path = Path(source)
                if (
                    source_path.is_dir()
                    and source_path.name.startswith(
                        ".staging-media-census-"
                    )
                ):
                    raise OSError("synthetic publish failure")
                real_replace(source, destination)

            with (
                mock.patch(
                    "wechat_archive.analysis.real_artifact.os.replace",
                    side_effect=fail_publish,
                ),
                self.assertRaises(RealDiscoveryError),
            ):
                publish_media_recoverability_census(
                    native,
                    topology_root,
                    input_lock.parent,
                    snapshot.parent,
                    materialization.parent,
                    schema_inventory.parent,
                    census_root,
                    code_commit=CODE_COMMIT,
                    runtime_root=root / "runtime-census",
                    operation_id="wp13-synthetic",
                    clock=lambda: FIXED_TIME,
                )
            staging = list(census_root.glob(".staging-*"))
            self.assertEqual(len(staging), 1)
            self.assertFalse((staging[0] / "COMPLETE").exists())


if __name__ == "__main__":
    unittest.main()
