from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from test_real_file_topology import (
    CODE_COMMIT,
    FIXED_TIME,
    create_real_chain,
    reseal,
)

from wechat_archive.analysis.native_architecture import (
    SECTION_NAMES,
    _reject_sensitive_fields,
    publish_native_architecture_map,
    verify_native_architecture_map,
)
from wechat_archive.analysis.real_artifact import RealDiscoveryError
from wechat_archive.analysis.real_file_topology import (
    publish_real_file_topology_inventory,
)


class NativeArchitectureTests(unittest.TestCase):
    def _publish(
        self,
        root: Path,
    ) -> tuple[Path, Path, Path, Path, Path, Path]:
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
            runtime_root=root / "runtime",
            operation_id="wp11-synthetic",
            clock=lambda: FIXED_TIME,
        )
        native_root = root / "native-architecture-maps"
        published = publish_native_architecture_map(
            topology,
            input_lock.parent,
            snapshot.parent,
            materialization.parent,
            schema_inventory.parent,
            native_root,
            code_commit=CODE_COMMIT,
            clock=lambda: FIXED_TIME,
        )
        return (
            published,
            topology,
            input_lock,
            snapshot,
            materialization,
            schema_inventory,
        )

    def _verify(
        self,
        published: Path,
        topology: Path,
        input_lock: Path,
        snapshot: Path,
        materialization: Path,
        schema_inventory: Path,
    ) -> dict[str, object]:
        return verify_native_architecture_map(
            published,
            topology.parent,
            input_lock.parent,
            snapshot.parent,
            materialization.parent,
            schema_inventory.parent,
        )

    def test_publishes_nine_sections_and_independent_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            values = self._publish(Path(temporary))
            evidence = self._verify(*values)
            published = values[0]
            architecture_map = json.loads(
                (published / "native-architecture-map.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(
                set(architecture_map["sections"]),
                set(SECTION_NAMES),
            )
            self.assertFalse(architecture_map["business_row_read"])
            self.assertFalse(
                architecture_map["source_object_coverage_complete"]
            )
            self.assertEqual(evidence["section_count"], 9)
            self.assertGreater(evidence["claim_count"], 0)
            self.assertEqual(
                sum(evidence["classification_counts"].values()),
                evidence["claim_count"],
            )
            artifact_text = (
                published / "native-architecture-map.json"
            ).read_text(encoding="utf-8")
            self.assertNotIn("CREATE TABLE", artifact_text)
            self.assertNotIn('"raw_sql"', artifact_text)

    def test_rejects_resealed_map_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            values = self._publish(Path(temporary))
            published = values[0]
            path = published / "native-architecture-map.json"
            value = json.loads(path.read_text(encoding="utf-8"))
            value["sections"]["shard_map"]["candidate_count"] += 1
            path.write_text(
                json.dumps(
                    value,
                    ensure_ascii=True,
                    sort_keys=True,
                    separators=(",", ":"),
                ),
                encoding="utf-8",
            )
            reseal(published)
            with self.assertRaises(RealDiscoveryError):
                self._verify(*values)

    def test_rejects_duplicate_ledger_claim_after_reseal(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            values = self._publish(Path(temporary))
            published = values[0]
            path = published / "evidence-ledger.jsonl"
            lines = path.read_bytes().splitlines()
            path.write_bytes(
                b"\n".join((lines[0], *lines)) + b"\n"
            )
            reseal(published)
            with self.assertRaises(RealDiscoveryError):
                self._verify(*values)

    def test_sensitive_output_field_fails_closed(self) -> None:
        with self.assertRaises(RealDiscoveryError):
            _reject_sensitive_fields(
                {"sections": {"sample_value": "private"}}
            )
