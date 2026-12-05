from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_schema_inventory import create_materialization

from wechat_archive.analysis.schema_inventory import (
    publish_schema_inventory,
    verify_schema_inventory,
)
from wechat_archive.analysis.verified_input import (
    RealDiscoveryError,
    publish_verified_input_lock,
    verify_verified_input_lock,
)
from wechat_archive.capture.manifest import build_manifest
from wechat_archive.verification import (
    verify_a7a_snapshot,
    verify_a7b_materialization,
)


FIXED_TIME = "2026-07-27T00:00:00+00:00"
COMMITS = {
    "recovery_runtime_commit": "1" * 40,
    "materialization_verifier_fix_commit": "2" * 40,
    "synthetic_discovery_scaffold_commit": "3" * 40,
    "verifier_code_commit": "4" * 40,
}


def encoded_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def reseal(artifact: Path) -> None:
    manifest = build_manifest(artifact)
    manifest["files"] = [
        record
        for record in manifest["files"]
        if record["path"].casefold()
        not in {"manifest.json", "complete", "complete.tmp"}
    ]
    manifest["file_count"] = len(manifest["files"])
    manifest["total_size"] = sum(
        int(record["size"]) for record in manifest["files"]
    )
    manifest_bytes = encoded_json(manifest)
    (artifact / "manifest.json").write_bytes(manifest_bytes)
    (artifact / "COMPLETE").write_bytes(
        encoded_json(
            {
                "schema_version": 1,
                "manifest_sha256": hashlib.sha256(
                    manifest_bytes
                ).hexdigest(),
            }
        )
    )


class VerifiedInputLockTests(unittest.TestCase):
    def _inputs(
        self,
        root: Path,
        *,
        materialization_complete: bool = True,
    ) -> tuple[Path, Path, Path, dict[str, str]]:
        materialization, snapshot = create_materialization(
            root,
            complete=materialization_complete,
        )
        schema_root = root / "schema-inventories"
        schema_root.mkdir()
        if materialization_complete:
            schema_inventory = publish_schema_inventory(
                materialization,
                snapshot,
                schema_root,
            )
            schema_hash = verify_schema_inventory(
                schema_inventory,
                materialization,
                snapshot,
            )["manifest_sha256"]
        else:
            schema_inventory = schema_root / snapshot.name
            schema_inventory.mkdir()
            schema_hash = "0" * 64
        hashes = {
            "expected_snapshot_manifest_sha256": verify_a7a_snapshot(
                snapshot
            )["manifest_sha256"],
            "expected_materialization_manifest_sha256": (
                verify_a7b_materialization(materialization, snapshot)[
                    "manifest_sha256"
                ]
                if materialization_complete
                else "0" * 64
            ),
            "expected_schema_inventory_manifest_sha256": schema_hash,
        }
        return snapshot, materialization, schema_inventory, hashes

    def _publish(
        self,
        root: Path,
    ) -> tuple[Path, Path, Path, Path]:
        snapshot, materialization, schema_inventory, hashes = self._inputs(
            root
        )
        derived = root / "input-locks"
        published = publish_verified_input_lock(
            snapshot,
            materialization,
            schema_inventory,
            derived,
            **hashes,
            **COMMITS,
            clock=lambda: FIXED_TIME,
        )
        return published, snapshot, materialization, schema_inventory

    def test_publishes_and_independently_verifies_exact_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            published, snapshot, materialization, schema_inventory = (
                self._publish(root)
            )

            evidence = verify_verified_input_lock(
                published,
                snapshot.parent,
                materialization.parent,
                schema_inventory.parent,
                expected_input_lock_id=published.name,
            )

            self.assertEqual(evidence["source_file_count"], 1)
            self.assertEqual(evidence["database_count"], 1)
            self.assertFalse(evidence["source_object_coverage_complete"])
            self.assertEqual(evidence["semantic_interpretation"], "none")
            wrapper = json.loads(
                (published / "input-lock-receipt.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(
                wrapper["receipt_content_sha256"],
                hashlib.sha256(
                    encoded_json(wrapper["receipt"])
                ).hexdigest(),
            )
            self.assertTrue((published / "COMPLETE").is_file())

    def test_rejects_tampered_self_hash_even_after_reseal(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            published, snapshot, materialization, schema_inventory = (
                self._publish(root)
            )
            receipt_path = published / "input-lock-receipt.json"
            wrapper = json.loads(receipt_path.read_text(encoding="utf-8"))
            wrapper["receipt"]["assertions"][
                "source_object_coverage_complete"
            ] = True
            receipt_path.write_bytes(encoded_json(wrapper))
            reseal(published)

            with self.assertRaises(RealDiscoveryError):
                verify_verified_input_lock(
                    published,
                    snapshot.parent,
                    materialization.parent,
                    schema_inventory.parent,
                )

    def test_rejects_source_id_binding_error_after_reseal(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            published, snapshot, materialization, schema_inventory = (
                self._publish(root)
            )
            receipt_path = published / "input-lock-receipt.json"
            wrapper = json.loads(receipt_path.read_text(encoding="utf-8"))
            for section in (
                "snapshot",
                "materialization",
                "schema_inventory",
            ):
                wrapper["receipt"][section][
                    "artifact_id"
                ] = "pc-local-full-other"
            wrapper["receipt_content_sha256"] = hashlib.sha256(
                encoded_json(wrapper["receipt"])
            ).hexdigest()
            receipt_path.write_bytes(encoded_json(wrapper))
            reseal(published)

            with self.assertRaises(RealDiscoveryError):
                verify_verified_input_lock(
                    published,
                    snapshot.parent,
                    materialization.parent,
                    schema_inventory.parent,
                )

    def test_rejects_expected_manifest_binding_error(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            snapshot, materialization, schema_inventory, hashes = (
                self._inputs(root)
            )
            hashes["expected_snapshot_manifest_sha256"] = "f" * 64

            with self.assertRaises(RealDiscoveryError) as raised:
                publish_verified_input_lock(
                    snapshot,
                    materialization,
                    schema_inventory,
                    root / "input-locks",
                    **hashes,
                    **COMMITS,
                    clock=lambda: FIXED_TIME,
                )

            self.assertEqual(
                raised.exception.code,
                "input_lock_expected_binding_mismatch",
            )

    def test_rejects_partial_materialization(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            snapshot, materialization, schema_inventory, hashes = (
                self._inputs(root, materialization_complete=False)
            )

            with self.assertRaises(RealDiscoveryError) as raised:
                publish_verified_input_lock(
                    snapshot,
                    materialization,
                    schema_inventory,
                    root / "input-locks",
                    **hashes,
                    **COMMITS,
                    clock=lambda: FIXED_TIME,
                )

            self.assertEqual(
                raised.exception.code,
                "input_artifact_verification_failed",
            )

    def test_rejects_schema_inventory_source_binding_error(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            snapshot, materialization, schema_inventory, hashes = (
                self._inputs(root)
            )
            report_path = schema_inventory / "schema-inventory.json"
            report = json.loads(report_path.read_text(encoding="utf-8"))
            report["source_materialization_manifest_sha256"] = "f" * 64
            report_path.write_bytes(encoded_json(report))
            reseal(schema_inventory)

            with self.assertRaises(RealDiscoveryError) as raised:
                publish_verified_input_lock(
                    snapshot,
                    materialization,
                    schema_inventory,
                    root / "input-locks",
                    **hashes,
                    **COMMITS,
                    clock=lambda: FIXED_TIME,
                )

            self.assertEqual(
                raised.exception.code,
                "input_artifact_verification_failed",
            )

    def test_rejects_reparse_boundary_before_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            snapshot, materialization, schema_inventory, hashes = (
                self._inputs(root)
            )
            derived = root / "input-locks"
            with mock.patch(
                "wechat_archive.analysis.real_artifact.is_reparse_point",
                side_effect=lambda path: Path(path) == derived,
            ):
                with self.assertRaises(RealDiscoveryError) as raised:
                    publish_verified_input_lock(
                        snapshot,
                        materialization,
                        schema_inventory,
                        derived,
                        **hashes,
                        **COMMITS,
                        clock=lambda: FIXED_TIME,
                    )

            self.assertEqual(raised.exception.code, "derived_root_unsafe")
            self.assertTrue(derived.is_dir())
            self.assertEqual(list(derived.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
