from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import wechat_archive.analysis.real_artifact as real_artifact_module
import wechat_archive.analysis.real_file_topology as topology_module
from wechat_archive.analysis.real_artifact import RealDiscoveryError
from wechat_archive.analysis.real_file_topology import (
    _build_inventory_content,
    _validated_disposition,
    mark_file_topology_operation_verified,
    publish_real_file_topology_inventory,
    verify_real_file_topology_inventory,
)
from wechat_archive.analysis.schema_inventory import (
    publish_schema_inventory,
    verify_schema_inventory,
)
from wechat_archive.analysis.verified_input import (
    publish_verified_input_lock,
    verify_verified_input_lock,
)
from wechat_archive.capture.manifest import build_manifest
from wechat_archive.capture.pc_local_snapshot import capture_pc_account
from wechat_archive.experiments.pc_local_batch import _publish_materialization
from wechat_archive.verification import (
    verify_a7a_snapshot,
    verify_a7b_materialization,
)


FIXED_TIME = "2026-07-27T00:00:00+00:00"
CODE_COMMIT = "4" * 40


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


def create_database(
    path: Path,
    *,
    with_schema: bool,
) -> tuple[int, int, int, str]:
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    if with_schema:
        connection.execute("CREATE TABLE synthetic(id INTEGER PRIMARY KEY)")
        connection.commit()
    else:
        # A7B "empty" still requires a non-zero, valid SQLite file.
        connection.execute("CREATE TABLE transient(id INTEGER PRIMARY KEY)")
        connection.commit()
        connection.execute("DROP TABLE transient")
        connection.commit()
    page_count = int(connection.execute("PRAGMA page_count").fetchone()[0])
    schema_objects = int(
        connection.execute("SELECT COUNT(*) FROM sqlite_schema").fetchone()[0]
    )
    connection.close()
    size = path.stat().st_size
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return size, page_count, schema_objects, digest


def create_real_chain(
    root: Path,
) -> tuple[Path, Path, Path, Path]:
    source = root / "account"
    workspace = root / "workspace"
    materializations = workspace / "archive" / "materializations"
    schema_root = workspace / "derived" / "schema-inventories"
    input_locks = workspace / "derived" / "input-locks"
    staging = materializations / ".staging-synthetic"
    output_main = staging / "databases" / "db_storage" / "main.db"
    output_empty = staging / "databases" / "db_storage" / "empty.db"
    main_size, main_pages, main_schema, main_hash = create_database(
        output_main,
        with_schema=True,
    )
    empty_size, empty_pages, empty_schema, empty_hash = create_database(
        output_empty,
        with_schema=False,
    )
    (source / "db_storage").mkdir(parents=True)
    (source / "db_storage" / "main.db").write_bytes(b"x" * main_size)
    (source / "db_storage" / "main.db-wal").write_bytes(b"wal")
    (source / "db_storage" / "main.db-shm").write_bytes(b"shm")
    (source / "db_storage" / "empty.db").write_bytes(b"y" * empty_size)
    (source / "db_storage" / "opaque.kvdb").write_bytes(b"opaque")
    (source / "db_storage" / "opaque.kvdb-wal").write_bytes(b"wal")
    (source / "db_storage" / "opaque.kvdb-shm").write_bytes(b"shm")
    (source / "media").mkdir()
    (source / "media" / "candidate.jpg").write_bytes(b"image-candidate")
    (source / "cache").mkdir()
    (source / "cache" / "item.bin").write_bytes(b"cache")
    (source / "settings.json").write_bytes(b"{}")
    (source / "unknown.bin").write_bytes(b"unknown")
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
        snapshot = capture_pc_account(
            workspace,
            snapshot_id="pc-local-full-synthetic",
        )
    snapshot_evidence = verify_a7a_snapshot(snapshot)
    coverage_records = [
        {
            "relative_path": "db_storage/empty.db",
            "source_size": empty_size,
            "source_locator_sha256": hashlib.sha256(
                b"db_storage/empty.db"
            ).hexdigest(),
            "status": "empty",
            "source_wal_present": False,
            "source_shm_present": False,
            "output_size": empty_size,
            "output_sha256": empty_hash,
            "output_schema_objects": empty_schema,
            "output_page_count": empty_pages,
            "source_physical_page_count": empty_pages,
            "source_verified_main_page_count": empty_pages,
            "source_logical_page_count": empty_pages,
            "source_preallocated_zero_tail_pages": 0,
            "source_view_strategy": "isolated_full_copy",
            "cipher_integrity_ok": True,
            "quick_check_ok": True,
            "integrity_check_ok": True,
            "error_code": "",
        },
        {
            "relative_path": "db_storage/main.db",
            "source_size": main_size,
            "source_locator_sha256": hashlib.sha256(
                b"db_storage/main.db"
            ).hexdigest(),
            "status": "materialized",
            "source_wal_present": True,
            "source_shm_present": True,
            "output_size": main_size,
            "output_sha256": main_hash,
            "output_schema_objects": main_schema,
            "output_page_count": main_pages,
            "source_physical_page_count": main_pages,
            "source_verified_main_page_count": main_pages,
            "source_logical_page_count": main_pages,
            "source_preallocated_zero_tail_pages": 0,
            "source_view_strategy": "isolated_full_copy",
            "cipher_integrity_ok": True,
            "quick_check_ok": True,
            "integrity_check_ok": True,
            "error_code": "",
        },
    ]
    source_triplet_bytes = main_size + empty_size + len(b"wal") + len(b"shm")
    coverage = {
        "schema_version": 1,
        "status": "complete",
        "complete": True,
        "database_count": 2,
        "materialized_count": 1,
        "empty_count": 1,
        "failed_count": 0,
        "output_bytes": main_size + empty_size,
        "experiment": "A7B_pc_local_batch_materialization",
        "source_snapshot_id": snapshot.name,
        "source_snapshot_manifest_sha256": snapshot_evidence[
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
            "database_count": 2,
            "member_count": 4,
            "source_bytes": source_triplet_bytes,
            "preflight_manifest_match": True,
            "postflight_manifest_match": True,
            "pre_post_match": True,
        },
        "databases": coverage_records,
    }
    (staging / "coverage-report.json").write_bytes(encoded_json(coverage))
    manifest_bytes = encoded_json(build_manifest(staging))
    (staging / "manifest.json").write_bytes(manifest_bytes)
    materialization = _publish_materialization(
        staging,
        materializations,
        materialization_id=snapshot.name,
        manifest_hash=hashlib.sha256(manifest_bytes).hexdigest(),
    )
    verify_a7b_materialization(materialization, snapshot)
    schema_root.mkdir(parents=True)
    schema_inventory = publish_schema_inventory(
        materialization,
        snapshot,
        schema_root,
    )
    snapshot_hash = snapshot_evidence["manifest_sha256"]
    materialization_hash = verify_a7b_materialization(
        materialization,
        snapshot,
    )["manifest_sha256"]
    schema_hash = verify_schema_inventory(
        schema_inventory,
        materialization,
        snapshot,
    )["manifest_sha256"]
    input_lock = publish_verified_input_lock(
        snapshot,
        materialization,
        schema_inventory,
        input_locks,
        expected_snapshot_manifest_sha256=snapshot_hash,
        expected_materialization_manifest_sha256=materialization_hash,
        expected_schema_inventory_manifest_sha256=schema_hash,
        recovery_runtime_commit="1" * 40,
        materialization_verifier_fix_commit="2" * 40,
        synthetic_discovery_scaffold_commit="3" * 40,
        verifier_code_commit=CODE_COMMIT,
        clock=lambda: FIXED_TIME,
    )
    verify_verified_input_lock(
        input_lock,
        snapshot.parent,
        materialization.parent,
        schema_inventory.parent,
    )
    return input_lock, snapshot, materialization, schema_inventory


class RealFileTopologyTests(unittest.TestCase):
    def _publish(
        self,
        root: Path,
    ) -> tuple[Path, Path, Path, Path, Path, Path]:
        input_lock, snapshot, materialization, schema_inventory = (
            create_real_chain(root)
        )
        derived = root / "file-topology-inventories"
        runtime = root / "runtime"
        published = publish_real_file_topology_inventory(
            input_lock,
            snapshot.parent,
            materialization.parent,
            schema_inventory.parent,
            derived,
            code_commit=CODE_COMMIT,
            runtime_root=runtime,
            operation_id="wp11-synthetic",
            clock=lambda: FIXED_TIME,
        )
        return (
            published,
            input_lock,
            snapshot,
            materialization,
            schema_inventory,
            runtime,
        )

    def test_publishes_and_verifies_closed_real_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (
                published,
                input_lock,
                snapshot,
                materialization,
                schema_inventory,
                runtime,
            ) = self._publish(root)

            evidence = verify_real_file_topology_inventory(
                published,
                input_lock.parent,
                snapshot.parent,
                materialization.parent,
                schema_inventory.parent,
            )
            mark_file_topology_operation_verified(
                runtime,
                artifact_id=published.name,
                manifest_sha256=evidence["manifest_sha256"],
            )

            self.assertTrue(evidence["file_denominator_closed"])
            self.assertEqual(
                evidence["materialization_mapping"][
                    "mapped_database_count"
                ],
                2,
            )
            counts = evidence["disposition_counts"]
            self.assertEqual(counts["materialized_database"]["file_count"], 1)
            self.assertEqual(counts["empty_database"]["file_count"], 1)
            self.assertEqual(counts["database_sidecar"]["file_count"], 2)
            self.assertEqual(
                counts["kvdb_or_opaque_database_family"]["file_count"],
                3,
            )
            self.assertEqual(counts["media_candidate"]["file_count"], 1)
            self.assertEqual(
                counts["cache_or_derived_candidate"]["file_count"],
                1,
            )
            self.assertEqual(
                counts["configuration_or_metadata"]["file_count"],
                1,
            )
            self.assertEqual(counts["unknown_or_opaque"]["file_count"], 1)
            dispositions = [
                json.loads(line)
                for line in (
                    published / "file-dispositions.jsonl"
                ).read_text(encoding="utf-8").splitlines()
            ]
            kvdb = next(
                item
                for item in dispositions
                if item["source_relative_path"].endswith("opaque.kvdb")
            )
            target_db = next(
                item
                for item in dispositions
                if item["source_relative_path"].endswith("main.db")
            )
            self.assertIsNone(kvdb["materialization_relative_path"])
            self.assertEqual(
                target_db["materialization_relative_path"],
                "db_storage/main.db",
            )
            status = json.loads(
                (
                    runtime
                    / "wp11-synthetic"
                    / "status.json"
                ).read_text(encoding="utf-8")
            )
            self.assertEqual(status["state"], "verified")
            self.assertEqual(status["manifest_sha256"], evidence["manifest_sha256"])

    def test_rejects_missing_or_duplicate_disposition_after_reseal(
        self,
    ) -> None:
        for mutation in ("missing", "duplicate"):
            with self.subTest(mutation=mutation):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    (
                        published,
                        input_lock,
                        snapshot,
                        materialization,
                        schema_inventory,
                        _runtime,
                    ) = self._publish(root)
                    path = published / "file-dispositions.jsonl"
                    lines = path.read_bytes().splitlines(keepends=True)
                    if mutation == "missing":
                        path.write_bytes(b"".join(lines[1:]))
                    else:
                        path.write_bytes(b"".join([lines[0], *lines]))
                    reseal(published)

                    with self.assertRaises(RealDiscoveryError):
                        verify_real_file_topology_inventory(
                            published,
                            input_lock.parent,
                            snapshot.parent,
                            materialization.parent,
                            schema_inventory.parent,
                        )

    def test_rejects_path_escape_and_case_collision(self) -> None:
        base_record = {
            "size": 1,
            "mtime_ns": 1,
            "sha256": "0" * 64,
        }
        for records in (
            {"../escape.bin": dict(base_record)},
            {
                "A.bin": dict(base_record),
                "a.bin": dict(base_record),
            },
        ):
            with self.subTest(records=tuple(records)):
                with self.assertRaises(RealDiscoveryError) as raised:
                    _build_inventory_content(records, {})
                self.assertEqual(
                    raised.exception.code,
                    "file_topology_source_record_invalid",
                )

    def test_sensitive_body_field_is_not_in_disposition_allowlist(self) -> None:
        record = {
            "schema_version": 1,
            "source_relative_path": "unknown.bin",
            "source_mtime_ns": 1,
            "size": 1,
            "sha256": "0" * 64,
            "disposition": "unknown_or_opaque",
            "reason_code": "unclassified_by_topology_contract",
            "database_owner_relative_path": None,
            "materialization_relative_path": None,
            "materialization_status": None,
            "sidecar_kind": None,
            "message_text": "sensitive",
        }
        with self.assertRaises(RealDiscoveryError) as raised:
            _validated_disposition(record)
        self.assertEqual(
            raised.exception.code,
            "file_topology_disposition_invalid",
        )

    def test_publish_failure_preserves_staging_without_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            input_lock, snapshot, materialization, schema_inventory = (
                create_real_chain(root)
            )
            derived = root / "file-topology-inventories"
            original_replace = os.replace

            def fail_directory_replace(source: object, target: object) -> None:
                if Path(source).is_dir():
                    raise OSError("synthetic publish failure")
                original_replace(source, target)

            with mock.patch(
                "wechat_archive.analysis.real_artifact.os.replace",
                side_effect=fail_directory_replace,
            ):
                with self.assertRaises(RealDiscoveryError) as raised:
                    publish_real_file_topology_inventory(
                        input_lock,
                        snapshot.parent,
                        materialization.parent,
                        schema_inventory.parent,
                        derived,
                        code_commit=CODE_COMMIT,
                        runtime_root=root / "runtime",
                        operation_id="wp11-publish-failure",
                        clock=lambda: FIXED_TIME,
                    )
            self.assertEqual(raised.exception.code, "artifact_publish_failed")
            staging = list(derived.glob(".staging-*"))
            self.assertEqual(len(staging), 1)
            self.assertFalse((staging[0] / "COMPLETE").exists())
            status = json.loads(
                (
                    root
                    / "runtime"
                    / "wp11-publish-failure"
                    / "status.json"
                ).read_text(encoding="utf-8")
            )
            self.assertEqual(status["state"], "failed")

    def test_rejects_resealed_report_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (
                published,
                input_lock,
                snapshot,
                materialization,
                schema_inventory,
                _runtime,
            ) = self._publish(root)
            report_path = published / "file-topology-report.json"
            report = json.loads(report_path.read_text(encoding="utf-8"))
            report["observed_total_bytes"] += 1
            report_path.write_bytes(encoded_json(report))
            reseal(published)

            with self.assertRaises(RealDiscoveryError):
                verify_real_file_topology_inventory(
                    published,
                    input_lock.parent,
                    snapshot.parent,
                    materialization.parent,
                    schema_inventory.parent,
                )

    def test_rejects_reparse_derived_root(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            input_lock, snapshot, materialization, schema_inventory = (
                create_real_chain(root)
            )
            derived = root / "file-topology-inventories"
            with mock.patch(
                "wechat_archive.analysis.real_artifact.is_reparse_point",
                side_effect=lambda path: Path(path) == derived,
            ):
                with self.assertRaises(RealDiscoveryError) as raised:
                    publish_real_file_topology_inventory(
                        input_lock,
                        snapshot.parent,
                        materialization.parent,
                        schema_inventory.parent,
                        derived,
                        code_commit=CODE_COMMIT,
                        runtime_root=root / "runtime",
                        operation_id="wp11-reparse",
                        clock=lambda: FIXED_TIME,
                    )
            self.assertEqual(raised.exception.code, "derived_root_unsafe")


if __name__ == "__main__":
    unittest.main()
