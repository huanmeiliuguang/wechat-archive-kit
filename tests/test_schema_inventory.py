from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import wechat_archive.analysis.schema_inventory as schema_inventory_module
from wechat_archive.analysis.schema_inventory import (
    SchemaInventoryError,
    publish_schema_inventory,
    verify_schema_inventory,
)
from wechat_archive.capture.manifest import build_manifest
from wechat_archive.capture.pc_local_snapshot import capture_pc_account
from wechat_archive.experiments.pc_local_batch import _publish_materialization
from wechat_archive.verification import verify_a7a_snapshot


def create_source_snapshot(root: Path, database_size: int) -> Path:
    source = root / "source-account"
    workspace = root / "snapshot-workspace"
    (source / "db_storage" / "message").mkdir(parents=True)
    (
        source
        / "db_storage"
        / "message"
        / "main.db"
    ).write_bytes(b"x" * database_size)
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


def create_materialization(
    root: Path,
    *,
    complete: bool = True,
) -> tuple[Path, Path]:
    materializations = root / "materializations"
    staging = materializations / ".staging-synthetic"
    database = staging / "databases" / "db_storage" / "message" / "main.db"
    database.parent.mkdir(parents=True)
    connection = sqlite3.connect(database)
    connection.execute(
        "CREATE TABLE synthetic_messages(id INTEGER PRIMARY KEY, body TEXT)"
    )
    connection.execute(
        "CREATE INDEX synthetic_messages_body ON synthetic_messages(body)"
    )
    connection.commit()
    page_count = int(connection.execute("PRAGMA page_count").fetchone()[0])
    schema_objects = int(
        connection.execute("SELECT COUNT(*) FROM sqlite_schema").fetchone()[0]
    )
    connection.close()
    database_size = database.stat().st_size
    database_hash = hashlib.sha256(database.read_bytes()).hexdigest()
    source_snapshot = create_source_snapshot(root, database_size)
    source_evidence = verify_a7a_snapshot(source_snapshot)
    coverage = {
        "schema_version": 1,
        "status": "complete" if complete else "partial",
        "complete": complete,
        "database_count": 1,
        "materialized_count": 1,
        "empty_count": 0,
        "failed_count": 0 if complete else 1,
        "output_bytes": database_size,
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
            "source_bytes": database_size,
            "preflight_manifest_match": True,
            "postflight_manifest_match": True,
            "pre_post_match": True,
        },
        "databases": [
            {
                "relative_path": "db_storage/message/main.db",
                "source_size": database_size,
                "source_locator_sha256": hashlib.sha256(
                    b"db_storage/message/main.db"
                ).hexdigest(),
                "status": "materialized",
                "source_wal_present": False,
                "source_shm_present": False,
                "output_size": database_size,
                "output_sha256": database_hash,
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
    (staging / "coverage-report.json").write_text(
        json.dumps(coverage),
        encoding="utf-8",
    )
    manifest = build_manifest(staging)
    manifest_bytes = json.dumps(
        manifest,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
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


def reseal_schema_inventory(artifact: Path) -> None:
    report_path = artifact / "schema-inventory.json"
    report_bytes = report_path.read_bytes()
    report_metadata = report_path.stat()
    manifest = {
        "schema_version": 1,
        "file_count": 1,
        "total_size": len(report_bytes),
        "files": [
            {
                "path": "schema-inventory.json",
                "size": len(report_bytes),
                "mtime_ns": report_metadata.st_mtime_ns,
                "sha256": hashlib.sha256(report_bytes).hexdigest(),
            }
        ],
    }
    manifest_bytes = json.dumps(
        manifest,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    (artifact / "manifest.json").write_bytes(manifest_bytes)
    (artifact / "COMPLETE").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "manifest_sha256": hashlib.sha256(
                    manifest_bytes
                ).hexdigest(),
            },
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
        ),
        encoding="utf-8",
    )


class SchemaInventoryTests(unittest.TestCase):
    def test_publishes_fact_only_schema_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            materialization, source_snapshot = create_materialization(root)
            derived = root / "derived"
            derived.mkdir()

            published = publish_schema_inventory(
                materialization,
                source_snapshot,
                derived,
            )

            report = json.loads(
                (published / "schema-inventory.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(
                report["evidence_kind"],
                "sqlite_schema_direct_read",
            )
            self.assertEqual(report["semantic_interpretation"], "none")
            self.assertEqual(report["database_count"], 1)
            self.assertEqual(report["schema_object_count"], 2)
            names = {
                record["name"]
                for record in report["databases"][0]["schema_objects"]
            }
            self.assertEqual(
                names,
                {"synthetic_messages", "synthetic_messages_body"},
            )
            self.assertTrue((published / "COMPLETE").is_file())

    def test_publish_rename_failure_removes_staging_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            derived = root / "derived"
            materialization_id = "pc-local-full-synthetic"
            inventory = {
                "source_materialization_id": materialization_id,
            }
            real_replace = os.replace
            replace_calls = 0

            def fail_publication(source: object, destination: object) -> None:
                nonlocal replace_calls
                replace_calls += 1
                if replace_calls == 4:
                    raise OSError("synthetic publish failure")
                real_replace(source, destination)

            with (
                mock.patch.object(
                    schema_inventory_module,
                    "build_schema_inventory",
                    return_value=inventory,
                ),
                mock.patch.object(
                    schema_inventory_module.os,
                    "replace",
                    side_effect=fail_publication,
                ),
                self.assertRaises(SchemaInventoryError) as raised,
            ):
                publish_schema_inventory(
                    root / "materialization",
                    root / "snapshot",
                    derived,
                )

            self.assertEqual(
                raised.exception.code,
                "schema_inventory_publish_failed",
            )
            staging = next(derived.glob(".staging-*"))
            self.assertFalse((staging / "COMPLETE").exists())
            self.assertFalse((derived / materialization_id).exists())

    def test_verifies_published_schema_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            materialization, source_snapshot = create_materialization(root)
            derived = root / "derived"
            derived.mkdir()
            published = publish_schema_inventory(
                materialization,
                source_snapshot,
                derived,
            )

            evidence = verify_schema_inventory(
                published,
                materialization,
                source_snapshot,
            )

            self.assertEqual(evidence["artifact_kind"], "schema-inventory")
            self.assertEqual(evidence["database_count"], 1)
            self.assertEqual(evidence["schema_object_count"], 2)
            self.assertEqual(
                evidence["semantic_interpretation"],
                "none",
            )

    def test_verifier_rejects_resealed_extra_artifact_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            materialization, source_snapshot = create_materialization(root)
            derived = root / "derived"
            derived.mkdir()
            published = publish_schema_inventory(
                materialization,
                source_snapshot,
                derived,
            )
            (published / "extra.json").write_text("{}", encoding="utf-8")
            (published / "manifest.json").unlink()
            (published / "COMPLETE").unlink()
            manifest = build_manifest(published)
            manifest_bytes = json.dumps(
                manifest,
                ensure_ascii=True,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            (published / "manifest.json").write_bytes(manifest_bytes)
            (published / "COMPLETE").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "manifest_sha256": hashlib.sha256(
                            manifest_bytes
                        ).hexdigest(),
                    },
                    ensure_ascii=True,
                    sort_keys=True,
                    separators=(",", ":"),
                ),
                encoding="utf-8",
            )

            with self.assertRaises(SchemaInventoryError) as raised:
                verify_schema_inventory(
                    published,
                    materialization,
                    source_snapshot,
                )

            self.assertEqual(
                raised.exception.code,
                "schema_inventory_scope_invalid",
            )

    def test_verifier_rejects_resealed_semantic_interpretation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            materialization, source_snapshot = create_materialization(root)
            derived = root / "derived"
            derived.mkdir()
            published = publish_schema_inventory(
                materialization,
                source_snapshot,
                derived,
            )
            report_path = published / "schema-inventory.json"
            report = json.loads(report_path.read_text(encoding="utf-8"))
            report["semantic_interpretation"] = "guessed"
            report_path.write_text(
                json.dumps(
                    report,
                    ensure_ascii=True,
                    sort_keys=True,
                    separators=(",", ":"),
                ),
                encoding="utf-8",
            )
            reseal_schema_inventory(published)

            with self.assertRaises(SchemaInventoryError):
                verify_schema_inventory(
                    published,
                    materialization,
                    source_snapshot,
                )

    def test_verifier_rejects_extra_fact_contract_fields(self) -> None:
        mutations = {
            "report": lambda report: report.__setitem__(
                "semantic_summary",
                "synthetic guess",
            ),
            "database": lambda report: report["databases"][0].__setitem__(
                "inferred_role",
                "synthetic guess",
            ),
            "schema_object": lambda report: report["databases"][0][
                "schema_objects"
            ][0].__setitem__(
                "business_meaning",
                "synthetic guess",
            ),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                materialization, source_snapshot = create_materialization(
                    root
                )
                derived = root / "derived"
                derived.mkdir()
                published = publish_schema_inventory(
                    materialization,
                    source_snapshot,
                    derived,
                )
                report_path = published / "schema-inventory.json"
                report = json.loads(report_path.read_text(encoding="utf-8"))
                mutate(report)
                report_path.write_text(
                    json.dumps(
                        report,
                        ensure_ascii=True,
                        sort_keys=True,
                        separators=(",", ":"),
                    ),
                    encoding="utf-8",
                )
                reseal_schema_inventory(published)

                with self.assertRaises(SchemaInventoryError):
                    verify_schema_inventory(
                        published,
                        materialization,
                        source_snapshot,
                    )

    def test_verifier_rejects_boolean_schema_version(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            materialization, source_snapshot = create_materialization(root)
            derived = root / "derived"
            derived.mkdir()
            published = publish_schema_inventory(
                materialization,
                source_snapshot,
                derived,
            )
            report_path = published / "schema-inventory.json"
            report = json.loads(report_path.read_text(encoding="utf-8"))
            report["schema_version"] = True
            report_path.write_text(
                json.dumps(
                    report,
                    ensure_ascii=True,
                    sort_keys=True,
                    separators=(",", ":"),
                ),
                encoding="utf-8",
            )
            reseal_schema_inventory(published)

            with self.assertRaises(SchemaInventoryError):
                verify_schema_inventory(
                    published,
                    materialization,
                    source_snapshot,
                )

    def test_verifier_rejects_duplicate_json_keys(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            materialization, source_snapshot = create_materialization(root)
            derived = root / "derived"
            derived.mkdir()
            published = publish_schema_inventory(
                materialization,
                source_snapshot,
                derived,
            )
            report_path = published / "schema-inventory.json"
            report = report_path.read_text(encoding="utf-8")
            report = report.replace(
                '"schema_version":1',
                '"schema_version":1,"schema_version":1',
                1,
            )
            report_path.write_text(report, encoding="utf-8")
            reseal_schema_inventory(published)

            with self.assertRaises(SchemaInventoryError):
                verify_schema_inventory(
                    published,
                    materialization,
                    source_snapshot,
                )

    def test_verifier_rechecks_artifact_after_initial_verification(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            materialization, source_snapshot = create_materialization(root)
            derived = root / "derived"
            derived.mkdir()
            published = publish_schema_inventory(
                materialization,
                source_snapshot,
                derived,
            )
            report_path = published / "schema-inventory.json"
            original_verify = schema_inventory_module._verify_manifest_artifact
            call_count = 0

            def verify_then_mutate(
                artifact: Path,
                **kwargs: object,
            ) -> tuple[Path, str, dict[str, dict[str, object]]]:
                nonlocal call_count
                evidence = original_verify(artifact, **kwargs)
                call_count += 1
                if call_count == 1:
                    report_path.write_bytes(report_path.read_bytes() + b" ")
                return evidence

            with mock.patch.object(
                schema_inventory_module,
                "_verify_manifest_artifact",
                side_effect=verify_then_mutate,
            ):
                with self.assertRaises(SchemaInventoryError):
                    verify_schema_inventory(
                        published,
                        materialization,
                        source_snapshot,
                    )

    def test_verifier_checks_raw_artifact_for_reparse(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            materialization, source_snapshot = create_materialization(root)
            derived = root / "derived"
            derived.mkdir()
            published = publish_schema_inventory(
                materialization,
                source_snapshot,
                derived,
            )
            original_check = schema_inventory_module.is_reparse_point

            def mark_artifact_as_reparse(path: Path) -> bool:
                if Path(path) == published:
                    return True
                return original_check(path)

            with mock.patch.object(
                schema_inventory_module,
                "is_reparse_point",
                side_effect=mark_artifact_as_reparse,
            ):
                with self.assertRaises(SchemaInventoryError):
                    verify_schema_inventory(
                        published,
                        materialization,
                        source_snapshot,
                    )

    def test_verifier_rejects_reparse_artifact_root(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            materialization, source_snapshot = create_materialization(root)
            derived = root / "derived"
            derived.mkdir()
            published = publish_schema_inventory(
                materialization,
                source_snapshot,
                derived,
            )
            linked_root = root / "linked"
            linked_root.mkdir()
            linked = linked_root / published.name
            try:
                linked.symlink_to(published, target_is_directory=True)
            except OSError as exc:
                self.skipTest(f"directory symlink unavailable: {exc}")

            with self.assertRaises(SchemaInventoryError):
                verify_schema_inventory(
                    linked,
                    materialization,
                    source_snapshot,
                )

    def test_verifier_detects_source_change_after_initial_verify(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            materialization, source_snapshot = create_materialization(root)
            derived = root / "derived"
            derived.mkdir()
            published = publish_schema_inventory(
                materialization,
                source_snapshot,
                derived,
            )
            database = (
                materialization
                / "databases"
                / "db_storage"
                / "message"
                / "main.db"
            )
            original_verify = (
                schema_inventory_module.verify_a7b_materialization
            )
            call_count = 0

            def verify_then_mutate(
                path: Path,
                snapshot: Path,
            ) -> dict[str, object]:
                nonlocal call_count
                evidence = original_verify(path, snapshot)
                call_count += 1
                if call_count == 1:
                    connection = sqlite3.connect(database)
                    connection.execute(
                        "INSERT INTO synthetic_messages(body) VALUES (?)",
                        ("synthetic mutation",),
                    )
                    connection.commit()
                    connection.close()
                return evidence

            with mock.patch.object(
                schema_inventory_module,
                "verify_a7b_materialization",
                side_effect=verify_then_mutate,
            ):
                with self.assertRaises(SchemaInventoryError):
                    verify_schema_inventory(
                        published,
                        materialization,
                        source_snapshot,
                    )

    def test_partial_coverage_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            materialization, source_snapshot = create_materialization(
                root,
                complete=False,
            )
            derived = root / "derived"
            derived.mkdir()

            with self.assertRaises(SchemaInventoryError):
                publish_schema_inventory(
                    materialization,
                    source_snapshot,
                    derived,
                )

            self.assertEqual(list(derived.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
