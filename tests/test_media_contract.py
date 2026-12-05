from __future__ import annotations

import copy
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import wechat_archive.analysis.media_contract as media_module
from wechat_archive.analysis.discovery_inventory import (
    build_synthetic_file_topology_contract,
    discovery_contract_sha256,
    publish_synthetic_file_topology_inventory,
)
from wechat_archive.analysis.media_contract import (
    MediaContractError,
    build_synthetic_media_contract,
    build_synthetic_media_contract_validation,
    build_synthetic_media_evidence,
    media_contract_sha256,
    publish_synthetic_media_contract_validation,
    publish_synthetic_media_evidence,
    verify_synthetic_media_contract_validation,
)
from wechat_archive.capture.manifest import build_manifest


_PRIVATE_SENTINEL = b"synthetic-private-media-body-must-not-appear"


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
    manifest_raw = _encoded_json(manifest)
    (artifact / "manifest.json").write_bytes(manifest_raw)
    (artifact / "COMPLETE").write_bytes(
        _encoded_json(
            {
                "schema_version": 1,
                "manifest_sha256": hashlib.sha256(manifest_raw).hexdigest(),
            }
        )
    )


def _manifest_sha256(artifact: Path) -> str:
    return hashlib.sha256((artifact / "manifest.json").read_bytes()).hexdigest()


def _create_source(root: Path) -> Path:
    source = root / "synthetic-materialization-media"
    (source / "media").mkdir(parents=True)
    (source / "databases").mkdir()
    (source / "media" / "candidate.bin").write_bytes(_PRIVATE_SENTINEL)
    (source / "databases" / "resource.db").write_bytes(b"synthetic-db")
    _seal_artifact(source)
    return source


def _topology_contract() -> dict[str, object]:
    return build_synthetic_file_topology_contract(
        contract_version="media-v1",
        source_schema_fingerprint_sha256=hashlib.sha256(
            b"synthetic-media-schema"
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
        exclusions=[],
        max_objects=100,
    )


def _candidate_entry(topology: Path, candidate_family: str) -> dict[str, object]:
    inventory = json.loads(
        (topology / "file-topology-inventory.json").read_text(
            encoding="utf-8"
        )
    )
    matches = [
        row
        for row in inventory["entries"]
        if row["entry_kind"] == "file"
        and row["candidate_family"] == candidate_family
    ]
    assert len(matches) == 1
    return matches[0]


def _candidate_occurrence(topology: Path) -> str:
    return str(
        _candidate_entry(
            topology,
            "opaque_media_candidate",
        )["discovery_occurrence_id"]
    )


def _sorted_records(
    records: dict[str, list[dict[str, object]]],
) -> dict[str, list[dict[str, object]]]:
    primary = {
        "references": "reference_id",
        "reference_resolutions": "resolution_id",
        "observations": "observation_id",
        "role_claims": "claim_id",
        "locators": "locator_id",
        "source_bytes": "source_byte_id",
        "association_edges": "association_id",
        "association_resolutions": "resolution_id",
        "variants": "variant_id",
        "memberships": "membership_id",
        "membership_resolutions": "resolution_id",
        "materialization_attempts": "attempt_id",
        "characterizations": "characterization_id",
        "hash_observations": "hash_id",
        "cas_observations": "cas_observation_id",
        "extents": "extent_id",
    }
    return {
        kind: sorted(rows, key=lambda row: str(row[primary[kind]]))
        for kind, rows in records.items()
    }


def _records(topology_occurrence_id: str) -> dict[str, list[dict[str, object]]]:
    digest_a = hashlib.sha256(_PRIVATE_SENTINEL).hexdigest()
    digest_b = hashlib.sha256(b"synthetic-source-b").hexdigest()
    digest_c = hashlib.sha256(b"synthetic-source-c").hexdigest()
    records: dict[str, list[dict[str, object]]] = {
        "references": [
            {
                "reference_id": "ref-a",
                "source_scope": "synthetic_pc",
                "media_type": "image",
                "evidence_ref": "evidence-ref-a",
            },
            {
                "reference_id": "ref-b",
                "source_scope": "synthetic_pc",
                "media_type": "image",
                "evidence_ref": "evidence-ref-b",
            },
        ],
        "reference_resolutions": [
            {
                "resolution_id": "reference-resolution-a",
                "reference_id": "ref-a",
                "resolution_state": "candidates_found",
                "evidence_ref": "evidence-reference-resolution-a",
            },
            {
                "resolution_id": "reference-resolution-b",
                "reference_id": "ref-b",
                "resolution_state": "candidates_found",
                "evidence_ref": "evidence-reference-resolution-b",
            },
        ],
        "observations": [
            {
                "observation_id": "observation-a",
                "reference_id": "ref-a",
                "preview_result": "available",
                "open_result": "client_reported_expired",
                "evidence_ref": "evidence-observation-a",
            }
        ],
        "role_claims": [
            {
                "claim_id": "role-claim-b",
                "claimant_kind": "reference",
                "claimant_id": "ref-b",
                "claimed_role": "original",
                "assessment_state": "consistent",
                "evidence_ref": "evidence-role-claim-b",
            }
        ],
        "locators": [
            {
                "locator_id": "locator-a",
                "source_scope": "synthetic_pc",
                "locator_kind": "opaque_path_token",
                "locator_presence_state": "found",
                "evidence_ref": "evidence-locator-a",
            }
        ],
        "source_bytes": [
            {
                "source_byte_id": "source-byte-a",
                "source_scope": "synthetic_pc",
                "implementation_kind": "ordinary_file",
                "disposition": "candidate_preserved",
                "completeness_state": "complete",
                "read_state": "readable",
                "topology_occurrence_id": topology_occurrence_id,
                "synthetic_evidence_ref": None,
                "total_length": len(_PRIVATE_SENTINEL),
            },
            {
                "source_byte_id": "source-byte-b",
                "source_scope": "synthetic_pc",
                "implementation_kind": "database_blob",
                "disposition": "candidate_preserved",
                "completeness_state": "complete",
                "read_state": "readable",
                "topology_occurrence_id": None,
                "synthetic_evidence_ref": "evidence-blob-b",
                "total_length": 24,
            },
            {
                "source_byte_id": "source-byte-c",
                "source_scope": "synthetic_official",
                "implementation_kind": "ordered_container_extents",
                "disposition": "candidate_preserved",
                "completeness_state": "complete",
                "read_state": "readable",
                "topology_occurrence_id": None,
                "synthetic_evidence_ref": "evidence-container-c",
                "total_length": 10,
            },
        ],
        "association_edges": [
            {
                "association_id": "association-a1",
                "from_kind": "reference",
                "from_id": "ref-a",
                "to_kind": "locator",
                "to_id": "locator-a",
                "evidence_kind": "exact_locator",
                "evidence_ref": "evidence-association-a1",
                "status": "verified",
            },
            {
                "association_id": "association-a2",
                "from_kind": "locator",
                "from_id": "locator-a",
                "to_kind": "source_byte",
                "to_id": "source-byte-a",
                "evidence_kind": "exact_locator",
                "evidence_ref": "evidence-association-a2",
                "status": "verified",
            },
            {
                "association_id": "association-b1",
                "from_kind": "reference",
                "from_id": "ref-b",
                "to_kind": "source_byte",
                "to_id": "source-byte-b",
                "evidence_kind": "exact_native_id",
                "evidence_ref": "evidence-association-b1",
                "status": "verified",
            },
        ],
        "association_resolutions": [
            {
                "resolution_id": "association-resolution-a",
                "reference_id": "ref-a",
                "association_state": "unambiguous",
                "candidate_count": 1,
                "evidence_ref": "evidence-association-resolution-a",
            },
            {
                "resolution_id": "association-resolution-b",
                "reference_id": "ref-b",
                "association_state": "unambiguous",
                "candidate_count": 1,
                "evidence_ref": "evidence-association-resolution-b",
            },
        ],
        "variants": [
            {
                "variant_id": "variant-a",
                "source_scope": "synthetic_pc",
                "media_type": "image",
                "evidence_ref": "evidence-variant-a",
            },
            {
                "variant_id": "variant-b",
                "source_scope": "synthetic_pc",
                "media_type": "image",
                "evidence_ref": "evidence-variant-b",
            },
        ],
        "memberships": [
            {
                "membership_id": "membership-a",
                "source_byte_id": "source-byte-a",
                "variant_id": "variant-a",
                "evidence_kind": "validated_content",
                "evidence_ref": "evidence-membership-a",
                "status": "verified",
            },
            {
                "membership_id": "membership-b",
                "source_byte_id": "source-byte-b",
                "variant_id": "variant-b",
                "evidence_kind": "transform_evidence",
                "evidence_ref": "evidence-membership-b",
                "status": "verified",
            },
        ],
        "membership_resolutions": [
            {
                "resolution_id": "membership-resolution-a",
                "source_byte_id": "source-byte-a",
                "membership_state": "grouped",
                "evidence_ref": "evidence-membership-resolution-a",
            },
            {
                "resolution_id": "membership-resolution-b",
                "source_byte_id": "source-byte-b",
                "membership_state": "grouped",
                "evidence_ref": "evidence-membership-resolution-b",
            },
            {
                "resolution_id": "membership-resolution-c",
                "source_byte_id": "source-byte-c",
                "membership_state": "not_applicable",
                "evidence_ref": "evidence-membership-resolution-c",
            },
        ],
        "materialization_attempts": [
            {
                "attempt_id": "attempt-a",
                "source_byte_id": "source-byte-a",
                "materialization_state": "unsupported",
                "processor_id": "processor-a",
                "processor_version": "v1",
                "input_hash_id": "hash-source-a",
                "output_hash_id": None,
                "output_size": None,
                "error_code": "unsupported-format",
            },
            {
                "attempt_id": "attempt-b",
                "source_byte_id": "source-byte-b",
                "materialization_state": "not_needed",
                "processor_id": None,
                "processor_version": None,
                "input_hash_id": None,
                "output_hash_id": None,
                "output_size": None,
                "error_code": None,
            },
            {
                "attempt_id": "attempt-c",
                "source_byte_id": "source-byte-c",
                "materialization_state": "not_attempted",
                "processor_id": None,
                "processor_version": None,
                "input_hash_id": None,
                "output_hash_id": None,
                "output_size": None,
                "error_code": None,
            },
        ],
        "characterizations": [
            {
                "characterization_id": "characterization-a",
                "source_byte_id": "source-byte-a",
                "validation_state": "indeterminate",
                "functional_role": "unknown",
                "quality_class": "unknown",
                "relative_rank": "indeterminate",
                "comparison_group_id": "comparison-group-a",
                "transform_evidence": "unknown",
                "format_token": None,
                "width": None,
                "height": None,
                "duration_ms": None,
            },
            {
                "characterization_id": "characterization-b",
                "source_byte_id": "source-byte-b",
                "validation_state": "valid",
                "functional_role": "main",
                "quality_class": "high",
                "relative_rank": "highest_available",
                "comparison_group_id": "comparison-group-b",
                "transform_evidence": "transcoded",
                "format_token": "synthetic-image-format",
                "width": 1200,
                "height": 800,
                "duration_ms": None,
            },
            {
                "characterization_id": "characterization-c",
                "source_byte_id": "source-byte-c",
                "validation_state": "not_attempted",
                "functional_role": "unknown",
                "quality_class": "unknown",
                "relative_rank": "indeterminate",
                "comparison_group_id": "comparison-group-c",
                "transform_evidence": "unknown",
                "format_token": None,
                "width": None,
                "height": None,
                "duration_ms": None,
            },
        ],
        "hash_observations": [
            {
                "hash_id": "hash-source-a",
                "owner_kind": "source_byte",
                "owner_id": "source-byte-a",
                "hash_kind": "source_bytes",
                "digest_sha256": digest_a,
                "evidence_ref": "evidence-hash-a",
            },
            {
                "hash_id": "hash-source-b",
                "owner_kind": "source_byte",
                "owner_id": "source-byte-b",
                "hash_kind": "source_bytes",
                "digest_sha256": digest_b,
                "evidence_ref": "evidence-hash-b",
            },
            {
                "hash_id": "hash-source-c",
                "owner_kind": "source_byte",
                "owner_id": "source-byte-c",
                "hash_kind": "source_bytes",
                "digest_sha256": digest_c,
                "evidence_ref": "evidence-hash-c",
            },
        ],
        "cas_observations": [],
        "extents": [
            {
                "extent_id": "extent-c0",
                "source_byte_id": "source-byte-c",
                "ordinal": 0,
                "offset": 0,
                "length": 4,
                "total_length": 10,
                "read_state": "readable",
                "coverage_state": "covered",
                "evidence_ref": "evidence-extent-c0",
            },
            {
                "extent_id": "extent-c1",
                "source_byte_id": "source-byte-c",
                "ordinal": 1,
                "offset": 4,
                "length": 6,
                "total_length": 10,
                "read_state": "readable",
                "coverage_state": "covered",
                "evidence_ref": "evidence-extent-c1",
            },
        ],
    }
    return _sorted_records(records)


def _empty_records() -> dict[str, list[dict[str, object]]]:
    return {
        key: []
        for key in (
            "references",
            "reference_resolutions",
            "observations",
            "role_claims",
            "locators",
            "source_bytes",
            "association_edges",
            "association_resolutions",
            "variants",
            "memberships",
            "membership_resolutions",
            "materialization_attempts",
            "characterizations",
            "hash_observations",
            "cas_observations",
            "extents",
        )
    }


class _Fixture:
    def __init__(self, root: Path):
        self.root = root
        self.source = _create_source(root)
        self.topology_contract = _topology_contract()
        self.topology_contract_hash = discovery_contract_sha256(
            self.topology_contract
        )
        self.source_manifest_hash = _manifest_sha256(self.source)
        self.topology = publish_synthetic_file_topology_inventory(
            self.source,
            root / "topology-derived",
            self.topology_contract,
        )
        self.topology_manifest_hash = _manifest_sha256(self.topology)
        self.occurrence_id = _candidate_occurrence(self.topology)
        self.contract = build_synthetic_media_contract(
            source_topology_contract_sha256=self.topology_contract_hash
        )
        self.records = _records(self.occurrence_id)
        self.evidence = publish_synthetic_media_evidence(
            root / "evidence-derived",
            build_synthetic_media_evidence(self.records),
        )
        self.evidence_manifest_hash = _manifest_sha256(self.evidence)

    def build(
        self,
        *,
        contract: dict[str, object] | None = None,
        evidence: Path | None = None,
    ) -> dict[str, object]:
        return build_synthetic_media_contract_validation(
            self.topology,
            self.source,
            evidence or self.evidence,
            contract or self.contract,
            expected_topology_contract_sha256=self.topology_contract_hash,
            expected_source_manifest_sha256=self.source_manifest_hash,
            expected_topology_manifest_sha256=self.topology_manifest_hash,
            expected_evidence_manifest_sha256=(
                self.evidence_manifest_hash
                if evidence is None
                else _manifest_sha256(evidence)
            ),
        )

    def publish(self, derived: Path | None = None) -> Path:
        return publish_synthetic_media_contract_validation(
            self.topology,
            self.source,
            self.evidence,
            derived or (self.root / "media-derived"),
            self.contract,
            expected_topology_contract_sha256=self.topology_contract_hash,
            expected_source_manifest_sha256=self.source_manifest_hash,
            expected_topology_manifest_sha256=self.topology_manifest_hash,
            expected_evidence_manifest_sha256=self.evidence_manifest_hash,
        )

    def verify(
        self,
        artifact: Path,
        *,
        expected_contract_hash: str | None = None,
    ) -> dict[str, object]:
        return verify_synthetic_media_contract_validation(
            artifact,
            self.topology,
            self.source,
            self.evidence,
            expected_media_contract_sha256=(
                expected_contract_hash or media_contract_sha256(self.contract)
            ),
            expected_topology_contract_sha256=self.topology_contract_hash,
            expected_source_manifest_sha256=self.source_manifest_hash,
            expected_topology_manifest_sha256=self.topology_manifest_hash,
            expected_evidence_manifest_sha256=self.evidence_manifest_hash,
        )


def _publish_records(root: Path, records: dict[str, list[dict[str, object]]]) -> Path:
    return publish_synthetic_media_evidence(
        root,
        build_synthetic_media_evidence(_sorted_records(records)),
    )


class MediaContractTests(unittest.TestCase):
    def test_publishes_and_independently_verifies(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            artifact = fixture.publish()
            receipt = fixture.verify(artifact)
            validation = json.loads(
                (artifact / "media-validation.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(receipt["reference_count"], 2)
            self.assertEqual(receipt["source_bytes_count"], 3)
            self.assertFalse(receipt["real_census_qualified"])
            self.assertEqual(
                receipt["stable_identity_scope"],
                "artifact_local_only",
            )
            self.assertEqual(
                validation["state_counts"]["materialization"]["unsupported"],
                1,
            )
            self.assertEqual(
                validation["state_counts"]["source_completeness"]["complete"],
                3,
            )
            all_bytes = b"".join(
                path.read_bytes()
                for path in artifact.iterdir()
                if path.is_file()
            )
            self.assertNotIn(_PRIVATE_SENTINEL, all_bytes)

    def test_contract_and_validation_are_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            first = fixture.build()
            second = fixture.build()
            self.assertEqual(first, second)
            self.assertEqual(
                media_contract_sha256(fixture.contract),
                media_contract_sha256(copy.deepcopy(fixture.contract)),
            )

    def test_contract_state_domains_do_not_share_mutable_global_state(self) -> None:
        topology_hash = hashlib.sha256(b"topology-contract").hexdigest()
        first = build_synthetic_media_contract(
            source_topology_contract_sha256=topology_hash
        )
        first["state_domains"]["preview_result"].append("forged-state")
        second = build_synthetic_media_contract(
            source_topology_contract_sha256=topology_hash
        )
        self.assertNotIn(
            "forged-state",
            second["state_domains"]["preview_result"],
        )

    def test_state_counts_cover_contract_domains_and_record_totals(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            validation = fixture.build()
            state_counts = validation["state_counts"]
            self.assertLessEqual(
                set(fixture.contract["state_domains"]),
                set(state_counts),
            )
            state_owners = {
                "preview_result": "observations",
                "open_result": "observations",
                "reference_resolution": "reference_resolutions",
                "locator_presence": "locators",
                "source_disposition": "source_bytes",
                "source_completeness": "source_bytes",
                "source_read": "source_bytes",
                "implementation_kind": "source_bytes",
                "association_edge": "association_edges",
                "association_resolution": "association_resolutions",
                "membership_edge": "memberships",
                "membership_resolution": "membership_resolutions",
                "materialization": "materialization_attempts",
                "validation": "characterizations",
                "functional_role": "characterizations",
                "quality_class": "characterizations",
                "relative_rank": "characterizations",
                "transform_evidence": "characterizations",
                "role_claim_assessment": "role_claims",
                "hash_kind": "hash_observations",
                "extent_coverage": "extents",
            }
            for axis, owner in state_owners.items():
                self.assertEqual(
                    sum(state_counts[axis].values()),
                    len(validation["records"][owner]),
                    axis,
                )
            for kind, rows in validation["records"].items():
                count_key = f"{kind[:-1]}_count"
                if kind == "source_bytes":
                    count_key = "source_bytes_count"
                self.assertEqual(validation["counts"][count_key], len(rows))

    def test_complete_bytes_can_have_unsupported_materialization(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            validation = fixture.build()
            source = {
                row["source_byte_id"]: row
                for row in validation["records"]["source_bytes"]
            }
            attempts = {
                row["source_byte_id"]: row
                for row in validation["records"]["materialization_attempts"]
            }
            self.assertEqual(
                source["source-byte-a"]["completeness_state"],
                "complete",
            )
            self.assertEqual(
                attempts["source-byte-a"]["materialization_state"],
                "unsupported",
            )

    def test_original_claim_can_coexist_with_transcoding_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            validation = fixture.build()
            claim = validation["records"]["role_claims"][0]
            characterization = [
                row
                for row in validation["records"]["characterizations"]
                if row["source_byte_id"] == "source-byte-b"
            ][0]
            self.assertEqual(claim["claimed_role"], "original")
            self.assertEqual(
                characterization["transform_evidence"],
                "transcoded",
            )

    def test_no_candidate_closes_without_fake_source_byte(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = _empty_records()
            records["references"] = [
                {
                    "reference_id": "ref-empty",
                    "source_scope": "synthetic_pc",
                    "media_type": "image",
                    "evidence_ref": "evidence-ref-empty",
                }
            ]
            records["reference_resolutions"] = [
                {
                    "resolution_id": "reference-resolution-empty",
                    "reference_id": "ref-empty",
                    "resolution_state": "no_candidate_in_scope",
                    "evidence_ref": "evidence-reference-empty",
                }
            ]
            records["association_resolutions"] = [
                {
                    "resolution_id": "association-resolution-empty",
                    "reference_id": "ref-empty",
                    "association_state": "no_candidate",
                    "candidate_count": 0,
                    "evidence_ref": "evidence-association-empty",
                }
            ]
            evidence = _publish_records(
                fixture.root / "empty-evidence",
                records,
            )
            validation = fixture.build(evidence=evidence)
            self.assertEqual(validation["counts"]["source_bytes_count"], 0)
            self.assertEqual(
                validation["state_counts"]["reference_resolution"][
                    "no_candidate_in_scope"
                ],
                1,
            )

    def test_declared_reference_hash_does_not_require_source_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = _empty_records()
            records["references"] = [
                {
                    "reference_id": "ref-empty",
                    "source_scope": "synthetic_pc",
                    "media_type": "image",
                    "evidence_ref": "evidence-ref-empty",
                }
            ]
            records["reference_resolutions"] = [
                {
                    "resolution_id": "reference-resolution-empty",
                    "reference_id": "ref-empty",
                    "resolution_state": "no_candidate_in_scope",
                    "evidence_ref": "evidence-reference-empty",
                }
            ]
            records["association_resolutions"] = [
                {
                    "resolution_id": "association-resolution-empty",
                    "reference_id": "ref-empty",
                    "association_state": "no_candidate",
                    "candidate_count": 0,
                    "evidence_ref": "evidence-association-empty",
                }
            ]
            records["hash_observations"] = [
                {
                    "hash_id": "hash-declared-empty",
                    "owner_kind": "reference",
                    "owner_id": "ref-empty",
                    "hash_kind": "declared",
                    "digest_sha256": hashlib.sha256(
                        b"synthetic-declared-hash"
                    ).hexdigest(),
                    "evidence_ref": "evidence-declared-empty",
                }
            ]
            evidence = _publish_records(
                fixture.root / "declared-evidence",
                records,
            )
            validation = fixture.build(evidence=evidence)
            self.assertEqual(validation["counts"]["source_bytes_count"], 0)
            self.assertEqual(
                validation["state_counts"]["hash_kind"]["declared"],
                1,
            )

    def test_not_found_locator_cannot_point_to_source_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["locators"][0]["locator_presence_state"] = (
                "not_found_in_scope"
            )
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                records,
            )
            with self.assertRaisesRegex(
                MediaContractError,
                "not_found locator",
            ):
                fixture.build(evidence=evidence)

    def test_ambiguous_association_cannot_contain_verified_path(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["association_edges"].append(
                {
                    "association_id": "association-a3",
                    "from_kind": "reference",
                    "from_id": "ref-a",
                    "to_kind": "source_byte",
                    "to_id": "source-byte-b",
                    "evidence_kind": "synthetic_fixture",
                    "evidence_ref": "evidence-association-a3",
                    "status": "candidate",
                }
            )
            records["association_resolutions"][0][
                "association_state"
            ] = "ambiguous"
            records["association_resolutions"][0]["candidate_count"] = 2
            records = _sorted_records(records)
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                records,
            )
            with self.assertRaisesRegex(
                MediaContractError,
                "不能升级 verified",
            ):
                fixture.build(evidence=evidence)

    def test_conflicted_association_requires_two_verified_candidates(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["association_edges"].append(
                {
                    "association_id": "association-a3",
                    "from_kind": "reference",
                    "from_id": "ref-a",
                    "to_kind": "source_byte",
                    "to_id": "source-byte-b",
                    "evidence_kind": "synthetic_fixture",
                    "evidence_ref": "evidence-association-a3",
                    "status": "candidate",
                }
            )
            records["association_resolutions"][0][
                "association_state"
            ] = "conflicted"
            records["association_resolutions"][0]["candidate_count"] = 2
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                _sorted_records(records),
            )
            with self.assertRaisesRegex(MediaContractError, "两个 verified"):
                fixture.build(evidence=evidence)

    def test_fuzzy_edge_cannot_be_verified(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["association_edges"][0]["evidence_kind"] = "fuzzy_name"
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                records,
            )
            with self.assertRaisesRegex(MediaContractError, "模糊证据"):
                fixture.build(evidence=evidence)

    def test_association_endpoint_type_is_strict(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["association_edges"][0]["from_kind"] = "source_byte"
            records["association_edges"][0]["from_id"] = "source-byte-a"
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                records,
            )
            with self.assertRaisesRegex(MediaContractError, "endpoint"):
                fixture.build(evidence=evidence)

    def test_cross_scope_association_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["association_edges"].append(
                {
                    "association_id": "association-cross",
                    "from_kind": "reference",
                    "from_id": "ref-a",
                    "to_kind": "source_byte",
                    "to_id": "source-byte-c",
                    "evidence_kind": "synthetic_fixture",
                    "evidence_ref": "evidence-association-cross",
                    "status": "candidate",
                }
            )
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                _sorted_records(records),
            )
            with self.assertRaisesRegex(MediaContractError, "跨来源"):
                fixture.build(evidence=evidence)

    def test_ordinary_file_requires_topology_occurrence(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["source_bytes"][0]["topology_occurrence_id"] = (
                "unknown-occurrence"
            )
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                records,
            )
            with self.assertRaisesRegex(MediaContractError, "WP-02A"):
                fixture.build(evidence=evidence)

    def test_ordinary_file_length_must_match_topology(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["source_bytes"][0]["total_length"] += 1
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                records,
            )
            with self.assertRaisesRegex(MediaContractError, "长度"):
                fixture.build(evidence=evidence)

    def test_ordinary_file_hash_must_match_topology(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["hash_observations"][0]["digest_sha256"] = hashlib.sha256(
                b"forged-source-bytes"
            ).hexdigest()
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                records,
            )
            with self.assertRaisesRegex(MediaContractError, "hash"):
                fixture.build(evidence=evidence)

    def test_unreadable_ordinary_file_rejects_conflicting_source_hash(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["source_bytes"][0]["read_state"] = "unreadable"
            records["hash_observations"].append(
                {
                    "hash_id": "hash-source-a-conflict",
                    "owner_kind": "source_byte",
                    "owner_id": "source-byte-a",
                    "hash_kind": "source_bytes",
                    "digest_sha256": hashlib.sha256(
                        b"synthetic-conflicting-source"
                    ).hexdigest(),
                    "evidence_ref": "evidence-hash-a-conflict",
                }
            )
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                _sorted_records(records),
            )
            with self.assertRaisesRegex(MediaContractError, "唯一绑定"):
                fixture.build(evidence=evidence)

    def test_ordinary_file_rejects_non_media_candidate_family(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            database = _candidate_entry(
                fixture.topology,
                "database_file_candidate",
            )
            records = copy.deepcopy(fixture.records)
            source = records["source_bytes"][0]
            source["topology_occurrence_id"] = str(
                database["discovery_occurrence_id"]
            )
            source["total_length"] = int(database["size"])
            records["hash_observations"][0]["digest_sha256"] = str(
                database["sha256"]
            )
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                records,
            )
            with self.assertRaisesRegex(MediaContractError, "candidate family"):
                fixture.build(evidence=evidence)

    def test_topology_occurrence_cannot_be_reused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            media = _candidate_entry(
                fixture.topology,
                "opaque_media_candidate",
            )
            records = copy.deepcopy(fixture.records)
            source = records["source_bytes"][1]
            source["implementation_kind"] = "ordinary_file"
            source["topology_occurrence_id"] = fixture.occurrence_id
            source["synthetic_evidence_ref"] = None
            source["total_length"] = int(media["size"])
            records["hash_observations"][1]["digest_sha256"] = str(
                media["sha256"]
            )
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                records,
            )
            with self.assertRaisesRegex(MediaContractError, "重复建模"):
                fixture.build(evidence=evidence)

    def test_blob_does_not_require_fake_topology_occurrence(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            validation = fixture.build()
            blob = [
                row
                for row in validation["records"]["source_bytes"]
                if row["implementation_kind"] == "database_blob"
            ][0]
            self.assertIsNone(blob["topology_occurrence_id"])
            self.assertIsNotNone(blob["synthetic_evidence_ref"])

    def test_complete_container_rejects_hole(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["extents"][1]["offset"] = 5
            records["extents"][1]["length"] = 5
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                records,
            )
            with self.assertRaisesRegex(MediaContractError, "空洞"):
                fixture.build(evidence=evidence)

    def test_complete_container_requires_readable_parent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["source_bytes"][2]["read_state"] = "unreadable"
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                records,
            )
            with self.assertRaisesRegex(MediaContractError, "父级"):
                fixture.build(evidence=evidence)

    def test_container_rejects_overlap(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["extents"][1]["offset"] = 3
            records["extents"][1]["length"] = 7
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                records,
            )
            with self.assertRaisesRegex(MediaContractError, "重叠"):
                fixture.build(evidence=evidence)

    def test_container_rejects_boolean_integer(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["extents"][0]["offset"] = False
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                records,
            )
            with self.assertRaisesRegex(MediaContractError, "受限整数"):
                fixture.build(evidence=evidence)

    def test_partial_extent_cannot_exceed_total_length(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["source_bytes"][2]["completeness_state"] = "partial"
            records["extents"][1]["offset"] = 9
            records["extents"][1]["length"] = 2
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                records,
            )
            with self.assertRaisesRegex(MediaContractError, "超过 TotalLen"):
                fixture.build(evidence=evidence)

    def test_grouped_requires_one_verified_membership(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["memberships"][0]["status"] = "candidate"
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                records,
            )
            with self.assertRaisesRegex(MediaContractError, "grouped"):
                fixture.build(evidence=evidence)

    def test_conflicted_membership_requires_two_verified_edges(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["memberships"].append(
                {
                    "membership_id": "membership-a2",
                    "source_byte_id": "source-byte-a",
                    "variant_id": "variant-b",
                    "evidence_kind": "synthetic_fixture",
                    "evidence_ref": "evidence-membership-a2",
                    "status": "candidate",
                }
            )
            records["membership_resolutions"][0][
                "membership_state"
            ] = "conflicted"
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                _sorted_records(records),
            )
            with self.assertRaisesRegex(MediaContractError, "两个 verified"):
                fixture.build(evidence=evidence)

    def test_duplicate_variant_cannot_fake_conflicted_membership(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            duplicate = copy.deepcopy(records["memberships"][0])
            duplicate["membership_id"] = "membership-a2"
            duplicate["evidence_ref"] = "evidence-membership-a2"
            records["memberships"].append(duplicate)
            records["membership_resolutions"][0][
                "membership_state"
            ] = "conflicted"
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                _sorted_records(records),
            )
            with self.assertRaisesRegex(MediaContractError, "两个 verified"):
                fixture.build(evidence=evidence)

    def test_duplicate_variant_cannot_fake_ambiguous_membership(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["memberships"][0]["status"] = "candidate"
            duplicate = copy.deepcopy(records["memberships"][0])
            duplicate["membership_id"] = "membership-a2"
            duplicate["evidence_ref"] = "evidence-membership-a2"
            records["memberships"].append(duplicate)
            records["membership_resolutions"][0][
                "membership_state"
            ] = "ambiguous"
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                _sorted_records(records),
            )
            with self.assertRaisesRegex(MediaContractError, "未闭合"):
                fixture.build(evidence=evidence)

    def test_highest_rank_requires_comparison_group(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["characterizations"][1]["comparison_group_id"] = None
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                records,
            )
            with self.assertRaisesRegex(MediaContractError, "受限 token"):
                fixture.build(evidence=evidence)

    def test_not_highest_rank_requires_comparison_group(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            characterization = records["characterizations"][1]
            characterization["relative_rank"] = "not_highest"
            characterization["comparison_group_id"] = None
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                records,
            )
            with self.assertRaisesRegex(MediaContractError, "受限 token"):
                fixture.build(evidence=evidence)

    def test_indeterminate_rank_requires_comparison_group(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["characterizations"][0]["comparison_group_id"] = None
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                records,
            )
            with self.assertRaisesRegex(MediaContractError, "受限 token"):
                fixture.build(evidence=evidence)

    def test_failed_attempt_cannot_have_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            attempt = records["materialization_attempts"][0]
            attempt["materialization_state"] = "failed"
            attempt["output_hash_id"] = "hash-source-b"
            attempt["output_size"] = 10
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                records,
            )
            with self.assertRaisesRegex(MediaContractError, "携带输出"):
                fixture.build(evidence=evidence)

    def test_unsupported_attempt_requires_bound_input_hash(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["materialization_attempts"][0]["input_hash_id"] = (
                "hash-source-b"
            )
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                records,
            )
            with self.assertRaisesRegex(MediaContractError, "input hash"):
                fixture.build(evidence=evidence)

    def test_source_byte_cannot_own_cas_hash(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["hash_observations"][2]["hash_kind"] = "cas"
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                records,
            )
            with self.assertRaisesRegex(MediaContractError, "hash kind"):
                fixture.build(evidence=evidence)

    def test_cas_hash_observation_is_explicitly_bound(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            parent_digest = records["hash_observations"][1][
                "digest_sha256"
            ]
            records["hash_observations"].append(
                {
                    "hash_id": "hash-cas-b",
                    "owner_kind": "cas_observation",
                    "owner_id": "cas-observation-b",
                    "hash_kind": "cas",
                    "digest_sha256": parent_digest,
                    "evidence_ref": "evidence-hash-cas-b",
                }
            )
            records["cas_observations"].append(
                {
                    "cas_observation_id": "cas-observation-b",
                    "source_scope": "synthetic_pc",
                    "cas_hash_id": "hash-cas-b",
                    "parent_hash_id": "hash-source-b",
                    "evidence_ref": "evidence-cas-b",
                }
            )
            evidence = _publish_records(
                fixture.root / "cas-evidence",
                _sorted_records(records),
            )
            validation = fixture.build(evidence=evidence)
            self.assertEqual(validation["counts"]["cas_observation_count"], 1)
            self.assertEqual(validation["state_counts"]["hash_kind"]["cas"], 1)

    def test_cas_rejects_not_attempted_source_parent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["source_bytes"][1]["read_state"] = "not_attempted"
            characterization = records["characterizations"][1]
            characterization.update(
                {
                    "validation_state": "not_attempted",
                    "functional_role": "unknown",
                    "quality_class": "unknown",
                    "relative_rank": "indeterminate",
                    "transform_evidence": "unknown",
                    "format_token": None,
                    "width": None,
                    "height": None,
                    "duration_ms": None,
                }
            )
            parent_digest = records["hash_observations"][1][
                "digest_sha256"
            ]
            records["hash_observations"].append(
                {
                    "hash_id": "hash-cas-b",
                    "owner_kind": "cas_observation",
                    "owner_id": "cas-observation-b",
                    "hash_kind": "cas",
                    "digest_sha256": parent_digest,
                    "evidence_ref": "evidence-hash-cas-b",
                }
            )
            records["cas_observations"].append(
                {
                    "cas_observation_id": "cas-observation-b",
                    "source_scope": "synthetic_pc",
                    "cas_hash_id": "hash-cas-b",
                    "parent_hash_id": "hash-source-b",
                    "evidence_ref": "evidence-cas-b",
                }
            )
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                _sorted_records(records),
            )
            with self.assertRaisesRegex(MediaContractError, "readable"):
                fixture.build(evidence=evidence)

    def test_cas_rejects_unreadable_source_parent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["source_bytes"][1]["read_state"] = "unreadable"
            characterization = records["characterizations"][1]
            characterization.update(
                {
                    "validation_state": "not_attempted",
                    "functional_role": "unknown",
                    "quality_class": "unknown",
                    "relative_rank": "indeterminate",
                    "transform_evidence": "unknown",
                    "format_token": None,
                    "width": None,
                    "height": None,
                    "duration_ms": None,
                }
            )
            parent_digest = records["hash_observations"][1][
                "digest_sha256"
            ]
            records["hash_observations"].append(
                {
                    "hash_id": "hash-cas-b",
                    "owner_kind": "cas_observation",
                    "owner_id": "cas-observation-b",
                    "hash_kind": "cas",
                    "digest_sha256": parent_digest,
                    "evidence_ref": "evidence-hash-cas-b",
                }
            )
            records["cas_observations"].append(
                {
                    "cas_observation_id": "cas-observation-b",
                    "source_scope": "synthetic_pc",
                    "cas_hash_id": "hash-cas-b",
                    "parent_hash_id": "hash-source-b",
                    "evidence_ref": "evidence-cas-b",
                }
            )
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                _sorted_records(records),
            )
            with self.assertRaisesRegex(MediaContractError, "readable"):
                fixture.build(evidence=evidence)

    def test_cas_hash_must_equal_parent_bytes_hash(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["hash_observations"].append(
                {
                    "hash_id": "hash-cas-b",
                    "owner_kind": "cas_observation",
                    "owner_id": "cas-observation-b",
                    "hash_kind": "cas",
                    "digest_sha256": hashlib.sha256(
                        b"wrong-synthetic-cas"
                    ).hexdigest(),
                    "evidence_ref": "evidence-hash-cas-b",
                }
            )
            records["cas_observations"].append(
                {
                    "cas_observation_id": "cas-observation-b",
                    "source_scope": "synthetic_pc",
                    "cas_hash_id": "hash-cas-b",
                    "parent_hash_id": "hash-source-b",
                    "evidence_ref": "evidence-cas-b",
                }
            )
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                _sorted_records(records),
            )
            with self.assertRaisesRegex(MediaContractError, "parent bytes"):
                fixture.build(evidence=evidence)

    def test_cas_observation_rejects_orphan_owned_hash(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            parent_digest = records["hash_observations"][1][
                "digest_sha256"
            ]
            records["hash_observations"].extend(
                [
                    {
                        "hash_id": "hash-cas-b",
                        "owner_kind": "cas_observation",
                        "owner_id": "cas-observation-b",
                        "hash_kind": "cas",
                        "digest_sha256": parent_digest,
                        "evidence_ref": "evidence-hash-cas-b",
                    },
                    {
                        "hash_id": "hash-cas-b-orphan",
                        "owner_kind": "cas_observation",
                        "owner_id": "cas-observation-b",
                        "hash_kind": "cas",
                        "digest_sha256": parent_digest,
                        "evidence_ref": "evidence-hash-cas-b-orphan",
                    },
                ]
            )
            records["cas_observations"].append(
                {
                    "cas_observation_id": "cas-observation-b",
                    "source_scope": "synthetic_pc",
                    "cas_hash_id": "hash-cas-b",
                    "parent_hash_id": "hash-source-b",
                    "evidence_ref": "evidence-cas-b",
                }
            )
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                _sorted_records(records),
            )
            with self.assertRaisesRegex(MediaContractError, "CAS observation"):
                fixture.build(evidence=evidence)

    def test_non_success_attempt_rejects_orphan_output_hash(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["hash_observations"].append(
                {
                    "hash_id": "hash-output-a",
                    "owner_kind": "materialization_attempt",
                    "owner_id": "attempt-a",
                    "hash_kind": "derived",
                    "digest_sha256": hashlib.sha256(
                        b"synthetic-orphan-output"
                    ).hexdigest(),
                    "evidence_ref": "evidence-hash-output-a",
                }
            )
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                _sorted_records(records),
            )
            with self.assertRaisesRegex(MediaContractError, "succeeded"):
                fixture.build(evidence=evidence)

    def test_unreadable_source_cannot_have_successful_attempt(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["source_bytes"][0]["read_state"] = "unreadable"
            attempt = records["materialization_attempts"][0]
            attempt["materialization_state"] = "succeeded"
            attempt["output_hash_id"] = "hash-output-a"
            attempt["output_size"] = 8
            attempt["error_code"] = None
            records["hash_observations"].append(
                {
                    "hash_id": "hash-output-a",
                    "owner_kind": "materialization_attempt",
                    "owner_id": "attempt-a",
                    "hash_kind": "materialized_plaintext",
                    "digest_sha256": hashlib.sha256(
                        b"synthetic-output"
                    ).hexdigest(),
                    "evidence_ref": "evidence-hash-output-a",
                }
            )
            records = _sorted_records(records)
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                records,
            )
            with self.assertRaisesRegex(MediaContractError, "readable"):
                fixture.build(evidence=evidence)

    def test_unreadable_source_cannot_have_valid_not_needed_result(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["source_bytes"][1]["read_state"] = "unreadable"
            evidence = _publish_records(
                fixture.root / "bad-evidence",
                records,
            )
            with self.assertRaisesRegex(MediaContractError, "readable"):
                fixture.build(evidence=evidence)

    def test_extra_private_field_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["references"][0]["filename"] = "private-name"
            with self.assertRaisesRegex(MediaContractError, "字段无效"):
                _publish_records(
                    fixture.root / "bad-evidence",
                    records,
                )

    def test_private_path_in_allowed_field_is_rejected_before_publish(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["references"][0]["evidence_ref"] = (
                "C:\\private\\attachment.jpg"
            )
            derived = fixture.root / "bad-evidence"
            with self.assertRaisesRegex(MediaContractError, "受限 token"):
                _publish_records(derived, records)
            self.assertFalse(derived.exists())

    def test_duplicate_id_is_rejected_across_record_kinds(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            records = copy.deepcopy(fixture.records)
            records["locators"][0]["locator_id"] = "ref-a"
            with self.assertRaisesRegex(MediaContractError, "ID 重复"):
                _publish_records(
                    fixture.root / "bad-evidence",
                    records,
                )

    def test_record_limit_rejects_max_plus_one(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            contract = build_synthetic_media_contract(
                source_topology_contract_sha256=(
                    fixture.topology_contract_hash
                ),
                max_records_per_kind=2,
                max_total_records=100,
            )
            with self.assertRaisesRegex(MediaContractError, "记录上限"):
                fixture.build(contract=contract)

    def test_boolean_contract_limit_is_rejected(self) -> None:
        with self.assertRaisesRegex(MediaContractError, "受限整数"):
            build_synthetic_media_contract(
                source_topology_contract_sha256=hashlib.sha256(
                    b"topology"
                ).hexdigest(),
                max_records_per_kind=True,
            )

    def test_wrong_topology_manifest_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            with self.assertRaisesRegex(MediaContractError, "Manifest"):
                build_synthetic_media_contract_validation(
                    fixture.topology,
                    fixture.source,
                    fixture.evidence,
                    fixture.contract,
                    expected_topology_contract_sha256=(
                        fixture.topology_contract_hash
                    ),
                    expected_source_manifest_sha256=(
                        fixture.source_manifest_hash
                    ),
                    expected_topology_manifest_sha256="0" * 64,
                    expected_evidence_manifest_sha256=(
                        fixture.evidence_manifest_hash
                    ),
                )

    def test_wrong_evidence_manifest_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            with self.assertRaisesRegex(MediaContractError, "Manifest"):
                build_synthetic_media_contract_validation(
                    fixture.topology,
                    fixture.source,
                    fixture.evidence,
                    fixture.contract,
                    expected_topology_contract_sha256=(
                        fixture.topology_contract_hash
                    ),
                    expected_source_manifest_sha256=(
                        fixture.source_manifest_hash
                    ),
                    expected_topology_manifest_sha256=(
                        fixture.topology_manifest_hash
                    ),
                    expected_evidence_manifest_sha256="0" * 64,
                )

    def test_verifier_rejects_self_signed_contract_replacement(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            artifact = fixture.publish()
            contract_path = artifact / "media-contract.json"
            contract = json.loads(contract_path.read_text(encoding="utf-8"))
            contract["max_total_records"] += 1
            contract_path.write_bytes(_encoded_json(contract))
            validation_path = artifact / "media-validation.json"
            validation = json.loads(
                validation_path.read_text(encoding="utf-8")
            )
            validation["media_contract_sha256"] = hashlib.sha256(
                _encoded_json(contract)
            ).hexdigest()
            validation_path.write_bytes(_encoded_json(validation))
            _seal_artifact(artifact)
            with self.assertRaisesRegex(MediaContractError, "binding"):
                fixture.verify(artifact)

    def test_verifier_rejects_renamed_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            artifact = fixture.publish()
            renamed = artifact.with_name("media-validation-renamed")
            artifact.rename(renamed)
            with self.assertRaisesRegex(MediaContractError, "ID 不匹配"):
                fixture.verify(renamed)

    def test_verifier_rejects_resealed_count_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            artifact = fixture.publish()
            validation_path = artifact / "media-validation.json"
            validation = json.loads(
                validation_path.read_text(encoding="utf-8")
            )
            validation["counts"]["reference_count"] += 1
            validation_path.write_bytes(_encoded_json(validation))
            _seal_artifact(artifact)
            with self.assertRaisesRegex(MediaContractError, "不一致"):
                fixture.verify(artifact)

    def test_verifier_rejects_resealed_extra_artifact_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            artifact = fixture.publish()
            (artifact / "extra.json").write_bytes(b"{}")
            _seal_artifact(artifact)
            with self.assertRaisesRegex(MediaContractError, "文件范围"):
                fixture.verify(artifact)

    def test_evidence_verifier_rejects_duplicate_json_key(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            path = fixture.evidence / "media-evidence.json"
            raw = path.read_bytes()
            self.assertTrue(raw.startswith(b"{"))
            path.write_bytes(
                b'{"artifact_kind":"synthetic_media_evidence_fixture",'
                b'"artifact_kind":"synthetic_media_evidence_fixture",'
                + raw[1:]
            )
            _seal_artifact(fixture.evidence)
            with self.assertRaisesRegex(MediaContractError, "JSON"):
                build_synthetic_media_contract_validation(
                    fixture.topology,
                    fixture.source,
                    fixture.evidence,
                    fixture.contract,
                    expected_topology_contract_sha256=(
                        fixture.topology_contract_hash
                    ),
                    expected_source_manifest_sha256=(
                        fixture.source_manifest_hash
                    ),
                    expected_topology_manifest_sha256=(
                        fixture.topology_manifest_hash
                    ),
                    expected_evidence_manifest_sha256=(
                        _manifest_sha256(fixture.evidence)
                    ),
                )

    def test_evidence_verifier_rechecks_control_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            original = media_module._read_bound_json
            mutated = False

            def read_then_mutate(
                path: Path,
                manifest_record: dict[str, object],
                *,
                code: str,
                max_bytes: int,
            ) -> tuple[object, bytes]:
                nonlocal mutated
                result = original(
                    path,
                    manifest_record,
                    code=code,
                    max_bytes=max_bytes,
                )
                if path.name == "media-evidence.json" and not mutated:
                    (fixture.evidence / "COMPLETE").write_bytes(b"{}")
                    mutated = True
                return result

            with mock.patch.object(
                media_module,
                "_read_bound_json",
                side_effect=read_then_mutate,
            ):
                with self.assertRaisesRegex(
                    MediaContractError,
                    "完整性复核失败|发生变化",
                ):
                    media_module.verify_synthetic_media_evidence(
                        fixture.evidence,
                        expected_manifest_sha256=(
                            fixture.evidence_manifest_hash
                        ),
                        max_json_bytes=fixture.contract["max_json_bytes"],
                    )

    def test_publish_freezes_mutable_evidence_before_identity(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            evidence = build_synthetic_media_evidence(
                copy.deepcopy(fixture.records)
            )
            original = media_module._artifact_id

            def mutate_after_identity(
                prefix: str,
                parts: object,
            ) -> str:
                artifact_id = original(prefix, parts)
                if prefix == "media-evidence":
                    evidence["records"]["references"][0][
                        "evidence_ref"
                    ] = "mutated-after-freeze"
                return artifact_id

            with mock.patch.object(
                media_module,
                "_artifact_id",
                side_effect=mutate_after_identity,
            ):
                artifact = publish_synthetic_media_evidence(
                    fixture.root / "frozen-evidence",
                    evidence,
                )
            payload = json.loads(
                (artifact / "media-evidence.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                payload["records"]["references"][0]["evidence_ref"],
                "evidence-ref-a",
            )
            media_module.verify_synthetic_media_evidence(
                artifact,
                expected_manifest_sha256=_manifest_sha256(artifact),
                max_json_bytes=fixture.contract["max_json_bytes"],
            )

    def test_derived_inside_source_is_rejected_before_write(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            derived = fixture.source / "media-derived"
            with self.assertRaisesRegex(MediaContractError, "不能位于"):
                publish_synthetic_media_contract_validation(
                    fixture.topology,
                    fixture.source,
                    fixture.evidence,
                    derived,
                    fixture.contract,
                    expected_topology_contract_sha256=(
                        fixture.topology_contract_hash
                    ),
                    expected_source_manifest_sha256=(
                        fixture.source_manifest_hash
                    ),
                    expected_topology_manifest_sha256=(
                        fixture.topology_manifest_hash
                    ),
                    expected_evidence_manifest_sha256=(
                        fixture.evidence_manifest_hash
                    ),
                )
            self.assertFalse(derived.exists())

    def test_staging_reparse_after_create_fails_before_payload_write(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            original = media_module._resolve_safe_path

            def reject_staging(path: Path, *, code: str) -> Path:
                if path.name.startswith(".staging-media-validation"):
                    raise MediaContractError(
                        "media_staging_unsafe",
                        "synthetic staging reparse",
                    )
                return original(path, code=code)

            with mock.patch.object(
                media_module,
                "_resolve_safe_path",
                side_effect=reject_staging,
            ):
                with self.assertRaisesRegex(
                    MediaContractError,
                    "staging reparse",
                ):
                    fixture.publish(fixture.root / "unsafe-derived")
            staging = list(
                (fixture.root / "unsafe-derived").glob(".staging-*")
            )
            self.assertEqual(len(staging), 1)
            self.assertEqual(list(staging[0].iterdir()), [])

    def test_publish_failure_revokes_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = _Fixture(Path(temporary))
            derived = fixture.root / "rename-failure"
            real_replace = media_module.os.replace

            def fail_replace(source: object, destination: object) -> None:
                if ".staging-media-validation" in os.fspath(source):
                    raise OSError("synthetic rename failure")
                real_replace(source, destination)

            with mock.patch.object(
                media_module.os,
                "replace",
                side_effect=fail_replace,
            ):
                with self.assertRaisesRegex(
                    MediaContractError,
                    "原子发布失败",
                ):
                    fixture.publish(derived)
            staging = list(derived.glob(".staging-*"))
            self.assertEqual(len(staging), 1)
            self.assertFalse((staging[0] / "COMPLETE").exists())


if __name__ == "__main__":
    unittest.main()
