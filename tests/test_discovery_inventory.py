from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import wechat_archive.analysis.discovery_inventory as discovery_module
import wechat_archive.capture.manifest as manifest_module
from wechat_archive.analysis.discovery_inventory import (
    DiscoveryInventoryError,
    build_synthetic_file_topology_contract,
    build_synthetic_file_topology_inventory,
    discovery_contract_sha256,
    publish_synthetic_file_topology_inventory,
    verify_synthetic_file_topology_inventory,
)
from wechat_archive.capture.manifest import build_manifest


_PRIVATE_SENTINEL = b"synthetic-private-body-must-not-appear"


def _encoded_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _seal_artifact(artifact: Path) -> None:
    (artifact / "manifest.json").unlink(missing_ok=True)
    (artifact / "COMPLETE").unlink(missing_ok=True)
    manifest = build_manifest(artifact)
    manifest_bytes = _encoded_json(manifest)
    (artifact / "manifest.json").write_bytes(manifest_bytes)
    (artifact / "COMPLETE").write_bytes(
        _encoded_json(
            {
                "schema_version": 1,
                "manifest_sha256": hashlib.sha256(
                    manifest_bytes
                ).hexdigest(),
            }
        )
    )


def _create_source(root: Path) -> Path:
    source = root / "synthetic-materialization-v1"
    (source / "databases" / "core").mkdir(parents=True)
    (source / "media" / "cache").mkdir(parents=True)
    (source / "outside").mkdir()
    (source / "databases" / "core" / "main.db").write_bytes(
        b"synthetic sqlite bytes"
    )
    (source / "media" / "asset.mystery").write_bytes(_PRIVATE_SENTINEL)
    (source / "media" / "cache" / "temporary.bin").write_bytes(
        b"synthetic cache"
    )
    (source / "outside" / "not-in-scope.txt").write_bytes(
        b"synthetic outside"
    )
    _seal_artifact(source)
    return source


def _contract(
    *,
    max_objects: int = 100,
) -> dict[str, object]:
    return build_synthetic_file_topology_contract(
        contract_version="v1",
        source_schema_fingerprint_sha256=hashlib.sha256(
            b"synthetic-schema-v1"
        ).hexdigest(),
        enumeration_roots=[
            {
                "root_id": "databases",
                "relative_path": "databases",
                "candidate_family": "database_file_candidate",
            },
            {
                "root_id": "media",
                "relative_path": "media",
                "candidate_family": "opaque_media_candidate",
            },
        ],
        exclusions=[
            {
                "root_id": "media",
                "relative_path": "cache",
                "reason_code": "cache_excluded_v1",
            },
            {
                "root_id": "media",
                "relative_path": "optional",
                "reason_code": "optional_absent_v1",
            },
        ],
        max_objects=max_objects,
    )


def _verify_inventory(
    artifact: Path,
    source: Path,
    contract: dict[str, object] | None = None,
) -> dict[str, object]:
    expected_contract = contract or _contract()
    return verify_synthetic_file_topology_inventory(
        artifact,
        source,
        expected_contract_sha256=discovery_contract_sha256(
            expected_contract
        ),
        expected_source_manifest_sha256=hashlib.sha256(
            (source / "manifest.json").read_bytes()
        ).hexdigest(),
    )


def _mutate_inventory(artifact: Path, mutate: object) -> None:
    inventory_path = artifact / "file-topology-inventory.json"
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    mutate(inventory)
    inventory_path.write_bytes(_encoded_json(inventory))
    _seal_artifact(artifact)


class DiscoveryInventoryTests(unittest.TestCase):
    def test_builds_closed_deterministic_manifest_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            contract = _contract()

            first = build_synthetic_file_topology_inventory(
                source,
                contract,
            )
            second = build_synthetic_file_topology_inventory(
                source,
                contract,
            )

            self.assertEqual(first, second)
            self.assertEqual(first["source_payload_file_count"], 4)
            self.assertEqual(first["scope_manifest_file_count"], 3)
            self.assertEqual(first["outside_scope_file_count"], 1)
            self.assertEqual(first["candidate_file_count"], 2)
            self.assertEqual(first["excluded_manifest_file_count"], 1)
            self.assertEqual(
                first["directory_coverage"],
                "file_path_prefixes_only",
            )
            self.assertEqual(
                first["classification_counts"]["unknown"],
                2,
            )
            self.assertEqual(
                first["disposition_counts"]["candidate_in_scope"],
                2,
            )
            self.assertEqual(
                first["disposition_counts"]["excluded_by_contract"],
                1,
            )
            self.assertEqual(
                first["disposition_counts"]["excluded_path_absent"],
                1,
            )
            occurrence_ids = {
                entry["discovery_occurrence_id"]
                for entry in first["entries"]
            }
            self.assertEqual(len(occurrence_ids), first["entry_count"])
            encoded = _encoded_json(first)
            self.assertNotIn(_PRIVATE_SENTINEL, encoded)
            self.assertNotIn(b"synthetic sqlite bytes", encoded)

    def test_unknown_extension_remains_in_scope_without_semantic_guess(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)

            inventory = build_synthetic_file_topology_inventory(
                source,
                _contract(),
            )

            candidate = next(
                entry
                for entry in inventory["entries"]
                if entry["discovery_locator"]
                == "media:asset.mystery"
            )
            self.assertEqual(candidate["disposition"], "candidate_in_scope")
            self.assertEqual(candidate["classification"], "unknown")
            self.assertEqual(
                candidate["candidate_family"],
                "opaque_media_candidate",
            )
            self.assertIsNone(candidate["rule_ref"])
            self.assertRegex(candidate["sha256"], r"^[0-9a-f]{64}$")

    def test_excluded_subtree_closes_each_manifest_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            (source / "media" / "cache" / "second.bin").write_bytes(
                b"second synthetic cache"
            )
            _seal_artifact(source)

            inventory = build_synthetic_file_topology_inventory(
                source,
                _contract(),
            )

            excluded = [
                entry
                for entry in inventory["entries"]
                if entry["disposition"] == "excluded_by_contract"
            ]
            self.assertEqual(len(excluded), 2)
            self.assertTrue(
                all(entry["entry_kind"] == "file" for entry in excluded)
            )
            self.assertTrue(
                all(entry["covered_file_count"] == 1 for entry in excluded)
            )
            self.assertTrue(
                all(
                    entry["rule_ref"] == "cache_excluded_v1"
                    for entry in excluded
                )
            )
            self.assertEqual(
                inventory["excluded_manifest_file_count"],
                2,
            )
            self.assertEqual(
                inventory["disposition_counts"]["excluded_by_contract"],
                2,
            )
            self.assertEqual(
                inventory["scope_manifest_file_count"],
                inventory["candidate_file_count"]
                + inventory["excluded_manifest_file_count"],
            )

    def test_contract_and_inventory_content_are_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            contract = _contract()

            contract_hash = discovery_contract_sha256(contract)
            inventory = build_synthetic_file_topology_inventory(
                source,
                contract,
            )

            self.assertEqual(
                contract_hash,
                hashlib.sha256(_encoded_json(contract)).hexdigest(),
            )
            self.assertEqual(
                inventory["discovery_contract_sha256"],
                contract_hash,
            )
            changed = dict(contract)
            changed["contract_version"] = "v2"
            self.assertNotEqual(
                discovery_contract_sha256(changed),
                contract_hash,
            )

    def test_publishes_and_independently_verifies(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            derived = root / "derived"

            published = publish_synthetic_file_topology_inventory(
                source,
                derived,
                _contract(),
            )
            evidence = _verify_inventory(
                published,
                source,
            )

            self.assertTrue((published / "COMPLETE").is_file())
            self.assertEqual(
                evidence["artifact_kind"],
                "synthetic-file-topology-inventory",
            )
            self.assertEqual(evidence["candidate_file_count"], 2)
            self.assertEqual(evidence["excluded_manifest_file_count"], 1)
            self.assertEqual(
                evidence["semantic_interpretation"],
                "none",
            )
            self.assertEqual(
                evidence["evidence_scope"],
                "synthetic_fixture_only",
            )

    def test_partial_source_is_rejected_before_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            (source / "COMPLETE").unlink()
            derived = root / "derived"

            with self.assertRaises(DiscoveryInventoryError) as raised:
                publish_synthetic_file_topology_inventory(
                    source,
                    derived,
                    _contract(),
                )

            self.assertEqual(
                raised.exception.code,
                "synthetic_source_artifact_invalid",
            )
            self.assertFalse(derived.exists())

    def test_non_synthetic_source_id_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            renamed = root / "real-materialization"
            source.rename(renamed)

            with self.assertRaises(DiscoveryInventoryError) as raised:
                build_synthetic_file_topology_inventory(
                    renamed,
                    _contract(),
                )

            self.assertEqual(
                raised.exception.code,
                "synthetic_source_id_invalid",
            )

    def test_contract_rejects_unsafe_paths(self) -> None:
        unsafe_paths = (
            "../escape",
            "C:/escape",
            r"folder\escape",
            "//server/share",
            "NUL",
            "tail.",
            "stream:ads",
            "folder/control\nname",
        )
        for path_text in unsafe_paths:
            with self.subTest(path=path_text):
                with self.assertRaises(DiscoveryInventoryError):
                    build_synthetic_file_topology_contract(
                        contract_version="v1",
                        source_schema_fingerprint_sha256="a" * 64,
                        enumeration_roots=[
                            {
                                "root_id": "root",
                                "relative_path": path_text,
                                "candidate_family": "opaque_candidate",
                            }
                        ],
                    )

    def test_contract_rejects_root_and_exclusion_ambiguity(self) -> None:
        invalid_contracts = (
            {
                "roots": [
                    {
                        "root_id": "Root",
                        "relative_path": "one",
                        "candidate_family": "opaque_candidate",
                    },
                    {
                        "root_id": "root",
                        "relative_path": "two",
                        "candidate_family": "opaque_candidate",
                    },
                ],
                "exclusions": [],
            },
            {
                "roots": [
                    {
                        "root_id": "one",
                        "relative_path": "data",
                        "candidate_family": "opaque_candidate",
                    },
                    {
                        "root_id": "two",
                        "relative_path": "data/nested",
                        "candidate_family": "opaque_candidate",
                    },
                ],
                "exclusions": [],
            },
            {
                "roots": [
                    {
                        "root_id": "root",
                        "relative_path": "data",
                        "candidate_family": "opaque_candidate",
                    }
                ],
                "exclusions": [
                    {
                        "root_id": "root",
                        "relative_path": "cache",
                        "reason_code": "exclude_cache",
                    },
                    {
                        "root_id": "root",
                        "relative_path": "cache/nested",
                        "reason_code": "exclude_nested",
                    },
                ],
            },
        )
        for case in invalid_contracts:
            with self.subTest(case=case):
                with self.assertRaises(DiscoveryInventoryError):
                    build_synthetic_file_topology_contract(
                        contract_version="v1",
                        source_schema_fingerprint_sha256="a" * 64,
                        enumeration_roots=case["roots"],
                        exclusions=case["exclusions"],
                    )

    def test_boolean_object_limit_is_rejected(self) -> None:
        with self.assertRaises(DiscoveryInventoryError):
            build_synthetic_file_topology_contract(
                contract_version="v1",
                source_schema_fingerprint_sha256="a" * 64,
                enumeration_roots=[
                    {
                        "root_id": "root",
                        "relative_path": "data",
                        "candidate_family": "opaque_candidate",
                    }
                ],
                max_objects=True,
            )

    def test_object_limit_fails_before_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            derived = root / "derived"

            with self.assertRaises(DiscoveryInventoryError) as raised:
                publish_synthetic_file_topology_inventory(
                    source,
                    derived,
                    _contract(max_objects=1),
                )

            self.assertEqual(
                raised.exception.code,
                "discovery_object_limit_exceeded",
            )
            self.assertFalse(derived.exists())

    def test_contract_path_case_must_match_source_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            contract = build_synthetic_file_topology_contract(
                contract_version="v1",
                source_schema_fingerprint_sha256="a" * 64,
                enumeration_roots=[
                    {
                        "root_id": "databases",
                        "relative_path": "Databases",
                        "candidate_family": "database_file_candidate",
                    }
                ],
            )

            with self.assertRaises(DiscoveryInventoryError) as raised:
                build_synthetic_file_topology_inventory(
                    source,
                    contract,
                )

            self.assertEqual(
                raised.exception.code,
                "discovery_path_case_mismatch",
            )

    def test_derived_reparse_preflight_fails_before_write(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            unsafe_parent = root / "unsafe"
            unsafe_parent.mkdir()
            derived = unsafe_parent / "derived"
            original_check = discovery_module.is_reparse_point

            def mark_parent_as_reparse(path: Path) -> bool:
                if Path(path) == unsafe_parent:
                    return True
                return original_check(path)

            with (
                mock.patch.object(
                    discovery_module,
                    "is_reparse_point",
                    side_effect=mark_parent_as_reparse,
                ),
                self.assertRaises(DiscoveryInventoryError),
            ):
                publish_synthetic_file_topology_inventory(
                    source,
                    derived,
                    _contract(),
                )

            self.assertFalse(derived.exists())

    def test_derived_inside_source_is_rejected_before_write(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            manifest_before = (source / "manifest.json").read_bytes()
            complete_before = (source / "COMPLETE").read_bytes()
            derived = source / "derived"

            with self.assertRaises(DiscoveryInventoryError) as raised:
                publish_synthetic_file_topology_inventory(
                    source,
                    derived,
                    _contract(),
                )

            self.assertEqual(
                raised.exception.code,
                "derived_root_overlaps_source",
            )
            self.assertFalse(derived.exists())
            self.assertEqual(
                (source / "manifest.json").read_bytes(),
                manifest_before,
            )
            self.assertEqual(
                (source / "COMPLETE").read_bytes(),
                complete_before,
            )

    def test_staging_reparse_after_create_fails_before_payload_write(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            derived = root / "derived"
            original_check = discovery_module.is_reparse_point

            def mark_created_staging_as_reparse(path: Path) -> bool:
                candidate = Path(path)
                if (
                    candidate.name.startswith(".staging-")
                    and candidate.exists()
                ):
                    return True
                return original_check(candidate)

            with (
                mock.patch.object(
                    discovery_module,
                    "is_reparse_point",
                    side_effect=mark_created_staging_as_reparse,
                ),
                self.assertRaises(DiscoveryInventoryError) as raised,
            ):
                publish_synthetic_file_topology_inventory(
                    source,
                    derived,
                    _contract(),
                )

            self.assertEqual(
                raised.exception.code,
                "discovery_staging_unsafe",
            )
            staging = next(derived.glob(".staging-*"))
            self.assertEqual(list(staging.iterdir()), [])

    def test_source_reparse_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            target = root / "target.bin"
            target.write_bytes(b"target")
            candidate = source / "media" / "asset.mystery"
            candidate.unlink()
            try:
                candidate.symlink_to(target)
            except OSError as exc:
                self.skipTest(f"file symlink unavailable: {exc}")

            with self.assertRaises(DiscoveryInventoryError):
                build_synthetic_file_topology_inventory(
                    source,
                    _contract(),
                )

    def test_source_reparse_mock_is_rejected_without_symlink_privilege(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            marked = source / "media" / "asset.mystery"
            original_check = manifest_module.is_reparse_point

            def mark_candidate_as_reparse(path: Path) -> bool:
                if Path(path) == marked:
                    return True
                return original_check(path)

            with (
                mock.patch.object(
                    manifest_module,
                    "is_reparse_point",
                    side_effect=mark_candidate_as_reparse,
                ),
                self.assertRaises(DiscoveryInventoryError),
            ):
                build_synthetic_file_topology_inventory(
                    source,
                    _contract(),
                )

    def test_verifier_rejects_resealed_count_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            published = publish_synthetic_file_topology_inventory(
                source,
                root / "derived",
                _contract(),
            )
            _mutate_inventory(
                published,
                lambda inventory: inventory.__setitem__(
                    "candidate_file_count",
                    inventory["candidate_file_count"] + 1,
                ),
            )

            with self.assertRaises(DiscoveryInventoryError):
                _verify_inventory(
                    published,
                    source,
                )

    def test_verifier_rejects_resealed_source_binding(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            published = publish_synthetic_file_topology_inventory(
                source,
                root / "derived",
                _contract(),
            )
            _mutate_inventory(
                published,
                lambda inventory: inventory.__setitem__(
                    "source_manifest_sha256",
                    "0" * 64,
                ),
            )

            with self.assertRaises(DiscoveryInventoryError) as raised:
                _verify_inventory(
                    published,
                    source,
                )

            self.assertEqual(
                raised.exception.code,
                "discovery_source_binding_invalid",
            )

    def test_verifier_rejects_resealed_occurrence_id(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            published = publish_synthetic_file_topology_inventory(
                source,
                root / "derived",
                _contract(),
            )
            _mutate_inventory(
                published,
                lambda inventory: inventory["entries"][0].__setitem__(
                    "discovery_occurrence_id",
                    "0" * 64,
                ),
            )

            with self.assertRaises(DiscoveryInventoryError):
                _verify_inventory(
                    published,
                    source,
                )

    def test_verifier_rejects_self_signed_contract_replacement(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            original_contract = _contract()
            published = publish_synthetic_file_topology_inventory(
                source,
                root / "derived",
                original_contract,
            )
            replacement_contract = dict(original_contract)
            replacement_contract["contract_version"] = "v2"
            replacement_inventory = (
                build_synthetic_file_topology_inventory(
                    source,
                    replacement_contract,
                )
            )
            (published / "discovery-contract.json").write_bytes(
                _encoded_json(replacement_contract)
            )
            (published / "file-topology-inventory.json").write_bytes(
                _encoded_json(replacement_inventory)
            )
            _seal_artifact(published)

            with self.assertRaises(DiscoveryInventoryError) as raised:
                _verify_inventory(
                    published,
                    source,
                    original_contract,
                )

            self.assertEqual(
                raised.exception.code,
                "discovery_contract_binding_invalid",
            )

    def test_verifier_rejects_renamed_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            derived = root / "derived"
            published = publish_synthetic_file_topology_inventory(
                source,
                derived,
                _contract(),
            )
            renamed = derived / "file-topology-renamed"
            published.rename(renamed)

            with self.assertRaises(DiscoveryInventoryError) as raised:
                _verify_inventory(
                    renamed,
                    source,
                )

            self.assertEqual(
                raised.exception.code,
                "discovery_artifact_identity_invalid",
            )

    def test_verifier_rejects_extra_private_field(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            published = publish_synthetic_file_topology_inventory(
                source,
                root / "derived",
                _contract(),
            )
            _mutate_inventory(
                published,
                lambda inventory: inventory["entries"][0].__setitem__(
                    "body",
                    "synthetic private sample",
                ),
            )

            with self.assertRaises(DiscoveryInventoryError):
                _verify_inventory(
                    published,
                    source,
                )

    def test_verifier_rejects_resealed_extra_artifact_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            published = publish_synthetic_file_topology_inventory(
                source,
                root / "derived",
                _contract(),
            )
            (published / "debug.log").write_text(
                "synthetic debug",
                encoding="utf-8",
            )
            _seal_artifact(published)

            with self.assertRaises(DiscoveryInventoryError) as raised:
                _verify_inventory(
                    published,
                    source,
                )

            self.assertEqual(
                raised.exception.code,
                "discovery_artifact_scope_invalid",
            )

    def test_verifier_rejects_noncanonical_payload_json(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            published = publish_synthetic_file_topology_inventory(
                source,
                root / "derived",
                _contract(),
            )
            contract_path = published / "discovery-contract.json"
            contract_path.write_bytes(contract_path.read_bytes() + b"\n")
            _seal_artifact(published)

            with self.assertRaises(DiscoveryInventoryError) as raised:
                _verify_inventory(
                    published,
                    source,
                )

            self.assertEqual(
                raised.exception.code,
                "discovery_contract_artifact_invalid",
            )

    def test_verifier_rejects_duplicate_json_key(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            published = publish_synthetic_file_topology_inventory(
                source,
                root / "derived",
                _contract(),
            )
            contract_path = published / "discovery-contract.json"
            raw = contract_path.read_text(encoding="utf-8")
            raw = raw.replace(
                '"schema_version":1',
                '"schema_version":1,"schema_version":1',
                1,
            )
            contract_path.write_text(raw, encoding="utf-8")
            _seal_artifact(published)

            with self.assertRaises(DiscoveryInventoryError):
                _verify_inventory(
                    published,
                    source,
                )

    def test_verifier_rejects_nan(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            published = publish_synthetic_file_topology_inventory(
                source,
                root / "derived",
                _contract(),
            )
            inventory_path = published / "file-topology-inventory.json"
            raw = inventory_path.read_text(encoding="utf-8")
            entry_count = json.loads(raw)["entry_count"]
            raw = raw.replace(
                f'"entry_count":{entry_count}',
                '"entry_count":NaN',
                1,
            )
            self.assertIn('"entry_count":NaN', raw)
            inventory_path.write_text(raw, encoding="utf-8")
            _seal_artifact(published)

            with self.assertRaises(DiscoveryInventoryError):
                _verify_inventory(
                    published,
                    source,
                )

    def test_source_mutation_after_publish_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            published = publish_synthetic_file_topology_inventory(
                source,
                root / "derived",
                _contract(),
            )
            (source / "media" / "asset.mystery").write_bytes(
                b"mutated synthetic bytes"
            )

            with self.assertRaises(DiscoveryInventoryError):
                _verify_inventory(
                    published,
                    source,
                )

    def test_source_change_during_build_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            real_verify = discovery_module._verify_manifest_artifact
            calls = 0

            def verify_then_mutate(
                artifact: Path,
                **kwargs: object,
            ) -> tuple[Path, str, dict[str, dict[str, object]]]:
                nonlocal calls
                result = real_verify(artifact, **kwargs)
                calls += 1
                if calls == 1:
                    (source / "media" / "asset.mystery").write_bytes(
                        b"changed during synthetic build"
                    )
                return result

            with (
                mock.patch.object(
                    discovery_module,
                    "_verify_manifest_artifact",
                    side_effect=verify_then_mutate,
                ),
                self.assertRaises(DiscoveryInventoryError),
            ):
                build_synthetic_file_topology_inventory(
                    source,
                    _contract(),
                )

    def test_publish_failure_revokes_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _create_source(root)
            derived = root / "derived"
            real_replace = os.replace

            def fail_directory_publication(
                source_path: object,
                destination_path: object,
            ) -> None:
                if Path(source_path).is_dir():
                    raise OSError("synthetic publish failure")
                real_replace(source_path, destination_path)

            with (
                mock.patch.object(
                    discovery_module.os,
                    "replace",
                    side_effect=fail_directory_publication,
                ),
                self.assertRaises(DiscoveryInventoryError) as raised,
            ):
                publish_synthetic_file_topology_inventory(
                    source,
                    derived,
                    _contract(),
                )

            self.assertEqual(
                raised.exception.code,
                "discovery_publish_failed",
            )
            staging = next(derived.glob(".staging-*"))
            self.assertFalse((staging / "COMPLETE").exists())


if __name__ == "__main__":
    unittest.main()
