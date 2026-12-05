from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import wechat_archive.verification as verification_module
from wechat_archive.capture.manifest import build_manifest
from wechat_archive.capture.pc_local_snapshot import capture_pc_account
from wechat_archive.experiments.pc_local_batch import _publish_materialization
from wechat_archive.verification import (
    ArtifactVerificationError,
    verify_a7a_snapshot,
    verify_a7b_materialization,
)


def _encoded_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _reseal(published: Path) -> None:
    manifest = build_manifest(published)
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
    manifest_bytes = _encoded_json(manifest)
    (published / "manifest.json").write_bytes(manifest_bytes)
    (published / "COMPLETE").write_bytes(
        _encoded_json(
            {
                "schema_version": 1,
                "manifest_sha256": hashlib.sha256(
                    manifest_bytes
                ).hexdigest(),
            }
        )
    )


def _synthetic_a7a(
    root: Path,
    *,
    database_bytes: bytes = b"encrypted",
    extra_database_bytes: bytes | None = None,
    opaque_sidecar_owner: bool = False,
    orphan_sidecar: bool = False,
) -> Path:
    source = root / "account"
    workspace = root / "workspace"
    (source / "db_storage").mkdir(parents=True)
    (source / "db_storage" / "main.db").write_bytes(database_bytes)
    if extra_database_bytes is not None:
        (source / "db_storage" / "extra.db").write_bytes(
            extra_database_bytes
        )
    if opaque_sidecar_owner:
        (source / "db_storage" / "opaque.kvdb").write_bytes(b"opaque")
        (source / "db_storage" / "opaque.kvdb-wal").write_bytes(b"wal")
        (source / "db_storage" / "opaque.kvdb-shm").write_bytes(b"shm")
    if orphan_sidecar:
        (source / "db_storage" / "orphan.kvdb-wal").write_bytes(b"wal")
    (source / "attachment.bin").write_bytes(b"attachment")
    (source / "manifest.json").write_bytes(b"ordinary-source-file")
    (workspace / "staging").mkdir(parents=True)
    (workspace / "snapshots").mkdir()
    with (
        mock.patch(
            "wechat_archive.capture.pc_local_snapshot.EXPECTED_WORKSPACE_ROOT",
            workspace,
        ),
        mock.patch(
            "wechat_archive.capture.pc_local_snapshot._selected_account_root",
            return_value=source,
        ),
        mock.patch(
            "wechat_archive.capture.pc_local_snapshot.count_processes_by_name",
            return_value=0,
        ),
    ):
        return capture_pc_account(
            workspace,
            snapshot_id="pc-local-full-synthetic",
        )


def _synthetic_materialization(
    root: Path,
    *,
    source_has_extra_database: bool = False,
    source_has_opaque_sidecars: bool = False,
    source_has_orphan_sidecar: bool = False,
) -> tuple[Path, Path]:
    materializations = root / "materializations"
    staging = materializations / ".staging-synthetic"
    database = staging / "databases" / "db_storage" / "main.db"
    database.parent.mkdir(parents=True)
    connection = sqlite3.connect(database)
    connection.execute("CREATE TABLE synthetic(id INTEGER PRIMARY KEY)")
    connection.commit()
    page_count = int(connection.execute("PRAGMA page_count").fetchone()[0])
    schema_objects = int(
        connection.execute("SELECT COUNT(*) FROM sqlite_schema").fetchone()[0]
    )
    connection.close()
    output_size = database.stat().st_size
    output_hash = hashlib.sha256(database.read_bytes()).hexdigest()
    source_snapshot = _synthetic_a7a(
        root,
        database_bytes=b"x" * output_size,
        extra_database_bytes=(
            b"y" * output_size if source_has_extra_database else None
        ),
        opaque_sidecar_owner=source_has_opaque_sidecars,
        orphan_sidecar=source_has_orphan_sidecar,
    )
    source_evidence = verify_a7a_snapshot(source_snapshot)
    coverage = {
        "schema_version": 1,
        "status": "complete",
        "complete": True,
        "database_count": 1,
        "materialized_count": 1,
        "empty_count": 0,
        "failed_count": 0,
        "output_bytes": output_size,
        "experiment": "A7B_pc_local_batch_materialization",
        "source_snapshot_id": "pc-local-full-synthetic",
        "source_snapshot_manifest_sha256": source_evidence[
            "manifest_sha256"
        ],
        "key_source": "windows-dpapi-current-user",
        "key_epoch_id": "epoch-synthetic",
        "keyring_origin_snapshot_id": "pc-local-full-origin",
        "keyring_binding_policy": (
            "preserve_origin_and_revalidate_current_snapshot"
        ),
        "keyring_account_locator_match": True,
        "keyring_preflight": {
            "binary_hashes_verified": True,
            "acl_verified": True,
            "keyring_file_unchanged": True,
        },
        "key_snapshot_verification": {
            "probe_page_count": 2,
            "probe_salts_distinct": True,
            "probe_locator_sha256": ["2" * 64, "3" * 64],
        },
        "memory_zeroization": (
            "best_effort_mutable_buffers; "
            "interpreter_sqlcipher_and_crypto_library_temporaries_not_guaranteed"
        ),
        "elapsed_ms": 1,
        "source_snapshot_immutability": {
            "schema_version": 1,
            "verification_strategy": (
                "snapshot_manifest_bound_pre_and_post_"
                "sha256_size_mtime_membership"
            ),
            "database_count": 1,
            "member_count": 1,
            "source_bytes": output_size,
            "preflight_manifest_match": True,
            "postflight_manifest_match": True,
            "pre_post_match": True,
        },
        "databases": [
            {
                "relative_path": "db_storage/main.db",
                "source_size": output_size,
                "source_locator_sha256": hashlib.sha256(
                    b"db_storage/main.db"
                ).hexdigest(),
                "status": "materialized",
                "source_wal_present": False,
                "source_shm_present": False,
                "output_size": output_size,
                "output_sha256": output_hash,
                "output_schema_objects": schema_objects,
                "output_page_count": page_count,
                "source_physical_page_count": page_count,
                "source_verified_main_page_count": page_count,
                "source_logical_page_count": page_count,
                "source_preallocated_zero_tail_pages": 0,
                "source_view_strategy": "isolated_full_copy",
                "cipher_integrity_ok": True,
                "quick_check_ok": True,
                "integrity_check_ok": True,
                "error_code": "",
            }
        ],
    }
    (staging / "coverage-report.json").write_bytes(_encoded_json(coverage))
    manifest_bytes = _encoded_json(build_manifest(staging))
    (staging / "manifest.json").write_bytes(manifest_bytes)
    return (
        _publish_materialization(
            staging,
            materializations,
            materialization_id=source_snapshot.name,
            manifest_hash=hashlib.sha256(manifest_bytes).hexdigest(),
        ),
        source_snapshot,
    )


class ArtifactVerificationTests(unittest.TestCase):
    def test_artifact_verifier_rejects_reparse_ancestor(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            published = _synthetic_a7a(root)

            with (
                mock.patch.object(
                    verification_module,
                    "is_reparse_point",
                    side_effect=lambda path: Path(path) == root,
                ),
                self.assertRaises(ArtifactVerificationError) as raised,
            ):
                verify_a7a_snapshot(published)

            self.assertEqual(raised.exception.code, "artifact_root_unsafe")

    def test_a7a_verifier_checks_capture_contract(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            published = _synthetic_a7a(Path(temporary))

            evidence = verify_a7a_snapshot(published)

            self.assertEqual(evidence["source_file_count"], 3)
            self.assertRegex(
                evidence["source_locator_sha256"],
                r"^[0-9a-f]{64}$",
            )
            self.assertTrue(evidence["source_metadata_stable"])
            self.assertEqual(
                evidence["verification_basis"],
                "capture_full_hash_plus_current_metadata",
            )

    def test_a7a_verifier_reuses_publish_hash_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            published = _synthetic_a7a(Path(temporary))

            with mock.patch(
                "wechat_archive.verification._verify_staging",
                side_effect=AssertionError("payload must not be rehashed"),
            ) as full_verify:
                evidence = verify_a7a_snapshot(published)

            full_verify.assert_not_called()
            self.assertTrue(evidence["destination_full_sha256_verified"])

    def test_a7a_verifier_hashes_control_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            published = _synthetic_a7a(Path(temporary))
            report_path = published / "capture-report.json"
            original = report_path.read_bytes()
            metadata = report_path.stat()
            match = re.search(rb'"elapsed_ms":(\d+)', original)
            self.assertIsNotNone(match)
            assert match is not None
            replacement_digit = b"8" if match.group(1) != b"8" * len(
                match.group(1)
            ) else b"7"
            tampered = (
                original[: match.start(1)]
                + replacement_digit * len(match.group(1))
                + original[match.end(1) :]
            )
            self.assertEqual(len(tampered), len(original))
            report_path.write_bytes(tampered)
            os.utime(
                report_path,
                ns=(metadata.st_atime_ns, metadata.st_mtime_ns),
            )

            with self.assertRaises(ArtifactVerificationError) as raised:
                verify_a7a_snapshot(published)

            self.assertEqual(
                raised.exception.code,
                "snapshot_control_content_mismatch",
            )

    def test_a7a_verifier_rejects_resealed_false_stability(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            published = _synthetic_a7a(Path(temporary))
            report_path = published / "capture-report.json"
            report = json.loads(report_path.read_text(encoding="utf-8"))
            report["source_metadata_stable"] = False
            report_path.write_bytes(_encoded_json(report))
            _reseal(published)

            with self.assertRaises(ArtifactVerificationError):
                verify_a7a_snapshot(published)

    def test_a7b_verifier_rechecks_coverage_and_sqlite(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            published, source_snapshot = _synthetic_materialization(
                Path(temporary)
            )

            evidence = verify_a7b_materialization(
                published,
                source_snapshot,
            )

            self.assertEqual(evidence["database_count"], 1)
            self.assertTrue(evidence["integrity_check_ok"])

    def test_a7b_verifier_rejects_resealed_false_integrity(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            published, source_snapshot = _synthetic_materialization(
                Path(temporary)
            )
            report_path = published / "coverage-report.json"
            report = json.loads(report_path.read_text(encoding="utf-8"))
            report["databases"][0]["integrity_check_ok"] = False
            report_path.write_bytes(_encoded_json(report))
            _reseal(published)

            with self.assertRaises(ArtifactVerificationError):
                verify_a7b_materialization(published, source_snapshot)

    def test_a7b_verifier_rejects_resealed_keyring_binding_claim(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            published, source_snapshot = _synthetic_materialization(
                Path(temporary)
            )
            report_path = published / "coverage-report.json"
            report = json.loads(report_path.read_text(encoding="utf-8"))
            report["keyring_account_locator_match"] = False
            report_path.write_bytes(_encoded_json(report))
            _reseal(published)

            with self.assertRaises(ArtifactVerificationError):
                verify_a7b_materialization(published, source_snapshot)

    def test_a7b_verifier_rejects_resealed_false_zero_tail_evidence(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            published, source_snapshot = _synthetic_materialization(
                Path(temporary)
            )
            report_path = published / "coverage-report.json"
            report = json.loads(report_path.read_text(encoding="utf-8"))
            record = report["databases"][0]
            record["source_view_strategy"] = (
                "isolated_trimmed_preallocated_zero_tail"
            )
            record["source_preallocated_zero_tail_pages"] = 1
            report_path.write_bytes(_encoded_json(report))
            _reseal(published)

            with self.assertRaises(ArtifactVerificationError):
                verify_a7b_materialization(published, source_snapshot)

    def test_a7b_verifier_rejects_resealed_source_snapshot_hash(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            published, source_snapshot = _synthetic_materialization(
                Path(temporary)
            )
            report_path = published / "coverage-report.json"
            report = json.loads(report_path.read_text(encoding="utf-8"))
            report["source_snapshot_manifest_sha256"] = "f" * 64
            report_path.write_bytes(_encoded_json(report))
            _reseal(published)

            with self.assertRaises(ArtifactVerificationError) as raised:
                verify_a7b_materialization(published, source_snapshot)
            self.assertEqual(
                raised.exception.code,
                "coverage_provenance_invalid",
            )

    def test_a7b_verifier_rehashes_source_triplet(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            published, source_snapshot = _synthetic_materialization(
                Path(temporary)
            )
            source_database = (
                source_snapshot
                / "source"
                / "account-1"
                / "db_storage"
                / "main.db"
            )
            metadata = source_database.stat()
            changed = bytearray(source_database.read_bytes())
            changed[-1] ^= 0x01
            source_database.write_bytes(changed)
            os.utime(
                source_database,
                ns=(metadata.st_atime_ns, metadata.st_mtime_ns),
            )

            with self.assertRaises(ArtifactVerificationError) as raised:
                verify_a7b_materialization(published, source_snapshot)
            self.assertEqual(
                raised.exception.code,
                "coverage_source_triplet_mismatch",
            )

    def test_a7b_verifier_requires_all_source_databases(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            published, source_snapshot = _synthetic_materialization(
                Path(temporary),
                source_has_extra_database=True,
            )

            with self.assertRaises(ArtifactVerificationError) as raised:
                verify_a7b_materialization(published, source_snapshot)
            self.assertEqual(
                raised.exception.code,
                "coverage_source_database_set_mismatch",
            )

    def test_a7b_verifier_accepts_manifest_covered_opaque_sidecar_owner(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            published, source_snapshot = _synthetic_materialization(
                Path(temporary),
                source_has_opaque_sidecars=True,
            )

            evidence = verify_a7b_materialization(
                published,
                source_snapshot,
            )

            self.assertEqual(evidence["database_count"], 1)

    def test_a7b_verifier_rejects_true_orphan_opaque_sidecar(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            published, source_snapshot = _synthetic_materialization(
                Path(temporary),
                source_has_orphan_sidecar=True,
            )

            with self.assertRaises(ArtifactVerificationError) as raised:
                verify_a7b_materialization(published, source_snapshot)

            self.assertEqual(
                raised.exception.code,
                "coverage_source_orphan_sidecar",
            )

    def test_a7b_verifier_rejects_coverage_changed_after_initial_verify(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            published, source_snapshot = _synthetic_materialization(
                Path(temporary)
            )
            report_path = published / "coverage-report.json"
            original_verify = verification_module._verify_manifest_artifact
            call_count = 0

            def verify_then_mutate(
                artifact: Path,
                **kwargs: object,
            ) -> tuple[Path, str, dict[str, dict[str, object]]]:
                nonlocal call_count
                result = original_verify(artifact, **kwargs)
                call_count += 1
                if call_count == 1:
                    report_path.write_bytes(
                        report_path.read_bytes() + b" "
                    )
                return result

            with mock.patch.object(
                verification_module,
                "_verify_manifest_artifact",
                side_effect=verify_then_mutate,
            ):
                with self.assertRaises(ArtifactVerificationError) as raised:
                    verify_a7b_materialization(published, source_snapshot)
            self.assertEqual(
                raised.exception.code,
                "coverage_report_invalid",
            )

    def test_a7b_verifier_rejects_duplicate_coverage_keys(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            published, source_snapshot = _synthetic_materialization(
                Path(temporary)
            )
            report_path = published / "coverage-report.json"
            report = report_path.read_text(encoding="utf-8").replace(
                '"schema_version":1',
                '"schema_version":1,"schema_version":1',
                1,
            )
            report_path.write_text(report, encoding="utf-8")
            _reseal(published)

            with self.assertRaises(ArtifactVerificationError) as raised:
                verify_a7b_materialization(published, source_snapshot)
            self.assertEqual(
                raised.exception.code,
                "coverage_report_invalid",
            )

    def test_a7b_verifier_rejects_extra_artifact_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            published, source_snapshot = _synthetic_materialization(
                Path(temporary)
            )
            (published / "debug.log").write_text(
                "synthetic",
                encoding="utf-8",
            )
            _reseal(published)

            with self.assertRaises(ArtifactVerificationError) as raised:
                verify_a7b_materialization(published, source_snapshot)
            self.assertEqual(
                raised.exception.code,
                "materialization_artifact_scope_invalid",
            )

    def test_a7b_verifier_rejects_extra_coverage_fields(self) -> None:
        for target in ("coverage", "database"):
            with (
                self.subTest(target=target),
                tempfile.TemporaryDirectory() as temporary,
            ):
                published, source_snapshot = _synthetic_materialization(
                    Path(temporary)
                )
                report_path = published / "coverage-report.json"
                report = json.loads(
                    report_path.read_text(encoding="utf-8")
                )
                if target == "coverage":
                    report["debug_detail"] = "synthetic"
                else:
                    report["databases"][0]["debug_detail"] = "synthetic"
                report_path.write_bytes(_encoded_json(report))
                _reseal(published)

                with self.assertRaises(ArtifactVerificationError):
                    verify_a7b_materialization(
                        published,
                        source_snapshot,
                    )

    def test_a7b_verifier_rejects_boolean_integer_fields(self) -> None:
        for field in ("schema_version", "database_count", "elapsed_ms"):
            with (
                self.subTest(field=field),
                tempfile.TemporaryDirectory() as temporary,
            ):
                published, source_snapshot = _synthetic_materialization(
                    Path(temporary)
                )
                report_path = published / "coverage-report.json"
                report = json.loads(
                    report_path.read_text(encoding="utf-8")
                )
                report[field] = True
                report_path.write_bytes(_encoded_json(report))
                _reseal(published)

                with self.assertRaises(ArtifactVerificationError):
                    verify_a7b_materialization(
                        published,
                        source_snapshot,
                    )

    def test_a7b_verifier_rechecks_database_after_sqlite_read(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            published, source_snapshot = _synthetic_materialization(
                Path(temporary)
            )
            database = (
                published
                / "databases"
                / "db_storage"
                / "main.db"
            )
            original_verify = verification_module._verify_plain_database

            def verify_then_mutate(path: Path) -> tuple[int, int]:
                result = original_verify(path)
                metadata = database.stat()
                changed = bytearray(database.read_bytes())
                changed[-1] ^= 0x01
                database.write_bytes(changed)
                os.utime(
                    database,
                    ns=(metadata.st_atime_ns, metadata.st_mtime_ns),
                )
                return result

            with mock.patch.object(
                verification_module,
                "_verify_plain_database",
                side_effect=verify_then_mutate,
            ):
                with self.assertRaises(ArtifactVerificationError) as raised:
                    verify_a7b_materialization(published, source_snapshot)
            self.assertEqual(
                raised.exception.code,
                "materialization_changed_during_verification",
            )

    def test_a7b_verifier_requires_runtime_immutability_evidence(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            published, source_snapshot = _synthetic_materialization(
                Path(temporary)
            )
            report_path = published / "coverage-report.json"
            report = json.loads(report_path.read_text(encoding="utf-8"))
            report["source_snapshot_immutability"]["pre_post_match"] = False
            report_path.write_bytes(_encoded_json(report))
            _reseal(published)

            with self.assertRaises(ArtifactVerificationError) as raised:
                verify_a7b_materialization(published, source_snapshot)
            self.assertEqual(
                raised.exception.code,
                "source_snapshot_immutability_evidence_invalid",
            )


if __name__ == "__main__":
    unittest.main()
