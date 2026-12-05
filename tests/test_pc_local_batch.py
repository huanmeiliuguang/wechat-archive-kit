from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from sqlcipher3 import dbapi2 as sqlcipher

import wechat_archive.experiments.pc_local_batch as pc_local_batch_module
from wechat_archive.experiments.pc_local_batch import (
    _publish_materialization,
    _verify_source_triplets,
    _validate_keyring_metadata_for_snapshot,
    materialize_database_tree,
    revalidate_preserved_keyring_for_snapshot,
    run_a7b,
    run_keyring_check,
    select_full_snapshot,
    verify_snapshot_key,
)
from wechat_archive.experiments.pc_local_batch import (
    BatchMaterializationError,
    SnapshotImmutabilityError,
)
from wechat_archive.capture.manifest import build_manifest
from wechat_archive.security.keyring import KeyringError, KeyringMetadata
from wechat_archive.verification import ArtifactVerificationError
from wechat_archive.experiments.pc_local_key import (
    EXPECTED_DLL_SHA256,
    EXPECTED_EXE_SHA256,
)


PASSPHRASE = bytearray(b"0123456789abcdef0123456789abcdef")


def keyring_metadata(
    *,
    account_locator_hash: str = "a" * 64,
    validated_snapshot_id: str = "pc-local-full-origin",
) -> KeyringMetadata:
    return KeyringMetadata(
        schema_version=1,
        protection="windows-dpapi-current-user",
        client_version="4.1.11.54",
        exe_sha256="b" * 64,
        dll_sha256="c" * 64,
        account_locator_hash=account_locator_hash,
        key_epoch_id="epoch-synthetic",
        key_fingerprint=f"sha256:{'d' * 64}",
        created_at="2026-07-26T00:00:00+00:00",
        last_validated_at="2026-07-26T00:00:00+00:00",
        validated_snapshot_id=validated_snapshot_id,
    )


def create_database(path: Path, *, with_schema: bool, wal: bool) -> sqlcipher.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlcipher.connect(path)
    connection.execute("PRAGMA key='0123456789abcdef0123456789abcdef'")
    if wal:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA wal_autocheckpoint=0")
    connection.execute("CREATE TABLE temporary_seed(value TEXT)")
    if with_schema:
        connection.execute("INSERT INTO temporary_seed VALUES ('synthetic')")
    else:
        connection.execute("DROP TABLE temporary_seed")
    connection.commit()
    return connection


def snapshot_manifest_records(account: Path) -> dict[str, dict[str, object]]:
    manifest = build_manifest(account)
    return {
        f"source/account-1/{record['path']}": record
        for record in manifest["files"]
    }


class BatchMaterializationTests(unittest.TestCase):
    def test_preserved_keyring_revalidation_is_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            snapshot = root / "pc-local-full-synthetic"
            (snapshot / "source" / "account-1").mkdir(parents=True)
            keyring_path = root / "keyring.json.dpapi"
            keyring_path.write_bytes(b"synthetic protected keyring")
            (root / "Weixin.exe").write_bytes(b"synthetic exe")
            (root / "Weixin.dll").write_bytes(b"synthetic dll")
            metadata = KeyringMetadata(
                **{
                    **keyring_metadata().__dict__,
                    "exe_sha256": EXPECTED_EXE_SHA256,
                    "dll_sha256": EXPECTED_DLL_SHA256,
                }
            )
            loaded_key = bytearray(PASSPHRASE)
            stable = {
                "size": keyring_path.stat().st_size,
                "mtime_ns": keyring_path.stat().st_mtime_ns,
                "sha256": "f" * 64,
            }
            with (
                patch(
                    "wechat_archive.experiments.pc_local_batch."
                    "_verify_snapshot",
                    return_value={
                        "manifest_sha256": "1" * 64,
                        "source_locator_sha256": "a" * 64,
                    },
                ),
                patch(
                    "wechat_archive.experiments.pc_local_batch.sha256_file",
                    side_effect=[
                        EXPECTED_EXE_SHA256,
                        EXPECTED_DLL_SHA256,
                    ],
                ),
                patch(
                    "wechat_archive.experiments.pc_local_batch."
                    "hash_stable_file",
                    side_effect=[stable, stable],
                ),
                patch(
                    "wechat_archive.experiments.pc_local_batch.load_keyring",
                    return_value=(metadata, loaded_key),
                ),
                patch(
                    "wechat_archive.experiments.pc_local_batch."
                    "verify_snapshot_key",
                    return_value={
                        "probe_page_count": 2,
                        "probe_salts_distinct": True,
                        "probe_locator_sha256": ["2" * 64, "3" * 64],
                    },
                ),
                patch(
                    "wechat_archive.experiments.pc_local_batch."
                    "audit_file_acl",
                    return_value={
                        "inheritance_protected": True,
                        "allowed_sid_count": 2,
                        "inherited_rule_count": 0,
                        "full_control_only": True,
                    },
                ),
            ):
                returned_metadata, returned_key, evidence = (
                    revalidate_preserved_keyring_for_snapshot(
                        root / "Weixin.exe",
                        root / "Weixin.dll",
                        snapshot,
                        keyring_path,
                    )
                )
            self.assertEqual(returned_metadata, metadata)
            self.assertIs(returned_key, loaded_key)
            self.assertTrue(evidence["keyring_acl_verified"])
            self.assertTrue(evidence["keyring_file_unchanged"])
            self.assertEqual(
                keyring_path.read_bytes(),
                b"synthetic protected keyring",
            )

    def test_preserved_keyring_revalidation_clears_key_on_file_change(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            snapshot = root / "pc-local-full-synthetic"
            (snapshot / "source" / "account-1").mkdir(parents=True)
            keyring_path = root / "keyring.json.dpapi"
            keyring_path.write_bytes(b"synthetic protected keyring")
            (root / "Weixin.exe").write_bytes(b"synthetic exe")
            (root / "Weixin.dll").write_bytes(b"synthetic dll")
            metadata = KeyringMetadata(
                **{
                    **keyring_metadata().__dict__,
                    "exe_sha256": EXPECTED_EXE_SHA256,
                    "dll_sha256": EXPECTED_DLL_SHA256,
                }
            )
            loaded_key = bytearray(PASSPHRASE)
            stable = {
                "size": keyring_path.stat().st_size,
                "mtime_ns": keyring_path.stat().st_mtime_ns,
                "sha256": "f" * 64,
            }
            changed = {**stable, "sha256": "e" * 64}
            with (
                patch(
                    "wechat_archive.experiments.pc_local_batch."
                    "_verify_snapshot",
                    return_value={
                        "manifest_sha256": "1" * 64,
                        "source_locator_sha256": "a" * 64,
                    },
                ),
                patch(
                    "wechat_archive.experiments.pc_local_batch.sha256_file",
                    side_effect=[
                        EXPECTED_EXE_SHA256,
                        EXPECTED_DLL_SHA256,
                    ],
                ),
                patch(
                    "wechat_archive.experiments.pc_local_batch."
                    "hash_stable_file",
                    side_effect=[stable, changed],
                ),
                patch(
                    "wechat_archive.experiments.pc_local_batch.load_keyring",
                    return_value=(metadata, loaded_key),
                ),
                patch(
                    "wechat_archive.experiments.pc_local_batch."
                    "verify_snapshot_key",
                    return_value={
                        "probe_page_count": 2,
                        "probe_salts_distinct": True,
                        "probe_locator_sha256": ["2" * 64, "3" * 64],
                    },
                ),
                patch(
                    "wechat_archive.experiments.pc_local_batch."
                    "audit_file_acl",
                    return_value={
                        "inheritance_protected": True,
                        "allowed_sid_count": 2,
                        "inherited_rule_count": 0,
                        "full_control_only": True,
                    },
                ),
            ):
                with self.assertRaises(BatchMaterializationError):
                    revalidate_preserved_keyring_for_snapshot(
                        root / "Weixin.exe",
                        root / "Weixin.dll",
                        snapshot,
                        keyring_path,
                    )
            self.assertEqual(loaded_key, bytearray(32))

    def test_preserved_keyring_revalidation_clears_key_on_acl_drift(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            snapshot = root / "pc-local-full-synthetic"
            (snapshot / "source" / "account-1").mkdir(parents=True)
            keyring_path = root / "keyring.json.dpapi"
            keyring_path.write_bytes(b"synthetic protected keyring")
            (root / "Weixin.exe").write_bytes(b"synthetic exe")
            (root / "Weixin.dll").write_bytes(b"synthetic dll")
            metadata = KeyringMetadata(
                **{
                    **keyring_metadata().__dict__,
                    "exe_sha256": EXPECTED_EXE_SHA256,
                    "dll_sha256": EXPECTED_DLL_SHA256,
                }
            )
            loaded_key = bytearray(PASSPHRASE)
            stable = {
                "size": keyring_path.stat().st_size,
                "mtime_ns": keyring_path.stat().st_mtime_ns,
                "sha256": "f" * 64,
            }
            with (
                patch(
                    "wechat_archive.experiments.pc_local_batch."
                    "_verify_snapshot",
                    return_value={
                        "manifest_sha256": "1" * 64,
                        "source_locator_sha256": "a" * 64,
                    },
                ),
                patch(
                    "wechat_archive.experiments.pc_local_batch.sha256_file",
                    side_effect=[
                        EXPECTED_EXE_SHA256,
                        EXPECTED_DLL_SHA256,
                    ],
                ),
                patch(
                    "wechat_archive.experiments.pc_local_batch."
                    "hash_stable_file",
                    side_effect=[stable, stable],
                ),
                patch(
                    "wechat_archive.experiments.pc_local_batch.load_keyring",
                    return_value=(metadata, loaded_key),
                ),
                patch(
                    "wechat_archive.experiments.pc_local_batch."
                    "verify_snapshot_key",
                    return_value={
                        "probe_page_count": 2,
                        "probe_salts_distinct": True,
                        "probe_locator_sha256": ["2" * 64, "3" * 64],
                    },
                ),
                patch(
                    "wechat_archive.experiments.pc_local_batch."
                    "audit_file_acl",
                    side_effect=KeyringError(
                        "keyring_acl_invalid",
                        "keyring 文件 ACL 不满足受限合同",
                    ),
                ),
            ):
                with self.assertRaises(BatchMaterializationError) as raised:
                    revalidate_preserved_keyring_for_snapshot(
                        root / "Weixin.exe",
                        root / "Weixin.dll",
                        snapshot,
                        keyring_path,
                    )
            self.assertEqual(
                raised.exception.code,
                "keyring_acl_changed_during_revalidation",
            )
            self.assertEqual(loaded_key, bytearray(32))

    def test_keyring_origin_is_preserved_for_current_snapshot_revalidation(
        self,
    ) -> None:
        evidence = _validate_keyring_metadata_for_snapshot(
            keyring_metadata(),
            exe_hash="b" * 64,
            dll_hash="c" * 64,
            account_locator_hash="a" * 64,
        )

        self.assertEqual(
            evidence["keyring_origin_snapshot_id"],
            "pc-local-full-origin",
        )
        self.assertEqual(
            evidence["keyring_binding_policy"],
            "preserve_origin_and_revalidate_current_snapshot",
        )
        self.assertTrue(evidence["keyring_account_locator_match"])

    def test_keyring_revalidation_rejects_account_locator_mismatch(
        self,
    ) -> None:
        with self.assertRaises(BatchMaterializationError) as raised:
            _validate_keyring_metadata_for_snapshot(
                keyring_metadata(),
                exe_hash="b" * 64,
                dll_hash="c" * 64,
                account_locator_hash="e" * 64,
            )

        self.assertEqual(
            raised.exception.code,
            "keyring_account_locator_mismatch",
        )

    def test_keyring_revalidation_rejects_fixed_binary_mismatch(
        self,
    ) -> None:
        with self.assertRaises(BatchMaterializationError) as raised:
            _validate_keyring_metadata_for_snapshot(
                keyring_metadata(),
                exe_hash="e" * 64,
                dll_hash="c" * 64,
                account_locator_hash="a" * 64,
            )

        self.assertEqual(
            raised.exception.code,
            "keyring_metadata_mismatch",
        )

    def test_keyring_revalidation_rejects_invalid_origin_snapshot(
        self,
    ) -> None:
        with self.assertRaises(BatchMaterializationError) as raised:
            _validate_keyring_metadata_for_snapshot(
                keyring_metadata(validated_snapshot_id="../escape"),
                exe_hash="b" * 64,
                dll_hash="c" * 64,
                account_locator_hash="a" * 64,
            )

        self.assertEqual(
            raised.exception.code,
            "keyring_origin_snapshot_invalid",
        )

    def test_database_enumeration_failure_returns_partial_report(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            account = root / "account"
            output = root / "output"
            account.mkdir()
            output.mkdir()

            report = materialize_database_tree(
                account,
                output,
                PASSPHRASE,
                snapshot_manifest_records(account),
            )

            self.assertFalse(report["complete"])
            self.assertEqual(report["status"], "partial")
            self.assertEqual(report["database_count"], 0)
            self.assertEqual(report["failed_count"], 0)
            self.assertEqual(
                report["global_error_code"],
                "snapshot_db_storage_missing",
            )
            self.assertEqual(report["databases"], [])
            self.assertFalse((output / "COMPLETE").exists())

    def test_database_enumeration_io_error_is_sanitized(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            account = root / "account"
            output = root / "output"
            account.mkdir()
            output.mkdir()

            with patch(
                "wechat_archive.experiments.pc_local_batch."
                "_safe_relative_database_paths",
                side_effect=OSError("synthetic sensitive path"),
            ):
                report = materialize_database_tree(
                    account,
                    output,
                    PASSPHRASE,
                    snapshot_manifest_records(account),
                )

            self.assertFalse(report["complete"])
            self.assertEqual(report["status"], "partial")
            self.assertEqual(
                report["global_error_code"],
                "snapshot_database_enumeration_failed",
            )
            self.assertNotIn("synthetic", json.dumps(report))

    def test_explicit_snapshot_selection_does_not_use_latest_mtime(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            snapshots = Path(temporary) / "snapshots"
            first = snapshots / "pc-local-full-first"
            second = snapshots / "pc-local-full-second"
            first.mkdir(parents=True)
            second.mkdir()

            selected = select_full_snapshot(
                snapshots,
                "pc-local-full-first",
            )

            self.assertEqual(selected, first.resolve())

    def test_snapshot_selection_requires_explicit_safe_id(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            snapshots = Path(temporary) / "snapshots"
            snapshots.mkdir()

            for snapshot_id in (None, "", "pc-local-full-", "pc-local-full-x."):
                with (
                    self.subTest(snapshot_id=snapshot_id),
                    self.assertRaises(BatchMaterializationError) as raised,
                ):
                    select_full_snapshot(snapshots, snapshot_id)  # type: ignore[arg-type]

                self.assertEqual(raised.exception.code, "snapshot_id_invalid")

    def test_snapshot_selection_rejects_reparse_ancestor(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            snapshots = root / "snapshots"
            selected = snapshots / "pc-local-full-synthetic"
            selected.mkdir(parents=True)

            with (
                patch.object(
                    pc_local_batch_module,
                    "is_reparse_point",
                    side_effect=lambda path: Path(path) == root,
                ),
                self.assertRaises(BatchMaterializationError) as raised,
            ):
                select_full_snapshot(
                    snapshots,
                    "pc-local-full-synthetic",
                )

            self.assertEqual(raised.exception.code, "snapshot_boundary_invalid")

    def test_direct_a7b_cli_requires_snapshot_id_before_dispatch(self) -> None:
        with (
            patch.object(pc_local_batch_module, "run_a7b") as run,
            self.assertRaises(SystemExit),
        ):
            pc_local_batch_module.main([])

        run.assert_not_called()

    def test_keyring_check_rejects_reparse_before_report_directory_write(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            snapshot_id = "pc-local-full-synthetic"
            (root / "snapshots" / snapshot_id).mkdir(parents=True)
            runtime = root / "runtime"
            runtime.mkdir()
            report_root = runtime / "keyring-checks"

            with (
                patch.object(
                    pc_local_batch_module,
                    "EXPECTED_WORKSPACE_ROOT",
                    root,
                ),
                patch.object(
                    pc_local_batch_module,
                    "is_reparse_point",
                    side_effect=lambda path: Path(path) == runtime,
                ),
                self.assertRaises(BatchMaterializationError) as raised,
            ):
                run_keyring_check(
                    root / "client.exe",
                    root / "client.dll",
                    root,
                    root / "keyring.dpapi",
                    snapshot_id=snapshot_id,
                )

            self.assertEqual(
                raised.exception.code,
                "keyring_check_report_boundary_failed",
            )
            self.assertFalse(report_root.exists())

    def test_a7b_rejects_reparse_before_materialization_directory_write(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "archive"
            archive.mkdir()
            materializations = archive / "materializations"

            with (
                patch.object(
                    pc_local_batch_module,
                    "EXPECTED_WORKSPACE_ROOT",
                    root,
                ),
                patch.object(
                    pc_local_batch_module,
                    "is_reparse_point",
                    side_effect=lambda path: Path(path) == archive,
                ),
                self.assertRaises(BatchMaterializationError) as raised,
            ):
                run_a7b(
                    root / "client.exe",
                    root / "client.dll",
                    root,
                    root / "keyring.dpapi",
                    snapshot_id="pc-local-full-synthetic",
                )

            self.assertEqual(
                raised.exception.code,
                "materializations_reparse_point",
            )
            self.assertFalse(materializations.exists())

    def test_materializes_wal_and_empty_schema_databases(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            account = root / "account"
            output = root / "output"
            output.mkdir()
            wal_db = account / "db_storage" / "message" / "message.db"
            empty_db = account / "db_storage" / "misc" / "empty.db"
            first = create_database(wal_db, with_schema=True, wal=True)
            second = create_database(empty_db, with_schema=False, wal=False)
            try:
                report = materialize_database_tree(
                    account,
                    output,
                    PASSPHRASE,
                    snapshot_manifest_records(account),
                )
            finally:
                first.close()
                second.close()

            self.assertTrue(report["complete"])
            self.assertEqual(report["status"], "complete")
            self.assertEqual(report["database_count"], 2)
            self.assertEqual(report["materialized_count"], 1)
            self.assertEqual(report["empty_count"], 1)
            statuses = {
                record["relative_path"]: record["status"]
                for record in report["databases"]
            }
            self.assertEqual(
                {
                    record["source_view_strategy"]
                    for record in report["databases"]
                },
                {"isolated_full_copy"},
            )
            self.assertEqual(
                statuses["db_storage/message/message.db"],
                "materialized",
            )
            self.assertEqual(
                statuses["db_storage/misc/empty.db"],
                "empty",
            )
            for relative in (
                "db_storage/message/message.db",
                "db_storage/misc/empty.db",
            ):
                plain_path = output / "databases" / Path(relative)
                connection = sqlite3.connect(
                    plain_path.resolve().as_uri() + "?mode=ro&immutable=1",
                    uri=True,
                )
                try:
                    self.assertEqual(
                        connection.execute("PRAGMA quick_check").fetchall(),
                        [("ok",)],
                    )
                finally:
                    connection.close()

    def test_wrong_key_returns_partial_without_plain_database(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            account = root / "account"
            output = root / "output"
            output.mkdir()
            database = account / "db_storage" / "message" / "message.db"
            writer = create_database(database, with_schema=True, wal=False)
            writer.close()

            report = materialize_database_tree(
                account,
                output,
                bytearray(b"1" * 32),
                snapshot_manifest_records(account),
            )

            self.assertFalse(report["complete"])
            self.assertEqual(report["status"], "partial")
            self.assertEqual(report["failed_count"], 1)
            self.assertFalse(
                (output / "databases" / "db_storage" / "message" / "message.db").exists()
            )

    def test_triplet_verifier_rejects_bytes_changed_with_restored_mtime(
        self,
    ) -> None:
        for suffix in ("", "-wal", "-shm"):
            with self.subTest(suffix=suffix), tempfile.TemporaryDirectory() as temporary:
                account = Path(temporary) / "account"
                database = account / "db_storage" / "message" / "message.db"
                database.parent.mkdir(parents=True)
                database.write_bytes(b"main-bytes")
                Path(f"{database}-wal").write_bytes(b"wal-bytes")
                Path(f"{database}-shm").write_bytes(b"shm-bytes")
                records = snapshot_manifest_records(account)
                target = database if not suffix else Path(f"{database}{suffix}")
                metadata = target.stat()
                changed = bytearray(target.read_bytes())
                changed[-1] ^= 0x01
                target.write_bytes(changed)
                os.utime(
                    target,
                    ns=(metadata.st_atime_ns, metadata.st_mtime_ns),
                )

                with self.assertRaises(SnapshotImmutabilityError):
                    _verify_source_triplets(
                        account,
                        (database,),
                        records,
                    )

    def test_triplet_verifier_rejects_sidecar_membership_change(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            account = Path(temporary) / "account"
            database = account / "db_storage" / "message" / "message.db"
            database.parent.mkdir(parents=True)
            database.write_bytes(b"main-bytes")
            records = snapshot_manifest_records(account)
            Path(f"{database}-wal").write_bytes(b"late-wal")

            with self.assertRaises(SnapshotImmutabilityError):
                _verify_source_triplets(
                    account,
                    (database,),
                    records,
                )

    def test_triplet_verifier_accepts_sidecars_owned_by_opaque_main(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            account = Path(temporary) / "account"
            database = account / "db_storage" / "message" / "message.db"
            database.parent.mkdir(parents=True)
            database.write_bytes(b"main-bytes")
            opaque = database.parent / "settings.kvdb"
            opaque.write_bytes(b"opaque-main")
            Path(f"{opaque}-wal").write_bytes(b"opaque-wal")
            Path(f"{opaque}-shm").write_bytes(b"opaque-shm")
            records = snapshot_manifest_records(account)

            evidence = _verify_source_triplets(
                account,
                (database,),
                records,
            )

            self.assertEqual(tuple(evidence), ("db_storage/message/message.db",))
            self.assertEqual(
                evidence["db_storage/message/message.db"].member_count,
                1,
            )

    def test_triplet_verifier_rejects_orphan_manifest_sidecar_before_export(
        self,
    ) -> None:
        for suffix in ("-wal", "-shm"):
            with (
                self.subTest(suffix=suffix),
                tempfile.TemporaryDirectory() as temporary,
            ):
                account = Path(temporary) / "account"
                database = (
                    account
                    / "db_storage"
                    / "message"
                    / "message.db"
                )
                database.parent.mkdir(parents=True)
                database.write_bytes(b"main-bytes")
                orphan = database.parent / f"orphan.db{suffix}"
                orphan.write_bytes(b"orphan-sidecar")
                records = snapshot_manifest_records(account)
                output = Path(temporary) / "output"
                output.mkdir()

                with (
                    patch.object(
                        pc_local_batch_module,
                        "export_consistent_plain_database",
                    ) as export,
                    self.assertRaises(SnapshotImmutabilityError),
                ):
                    materialize_database_tree(
                        account,
                        output,
                        PASSPHRASE,
                        records,
                    )
                export.assert_not_called()

    def test_materialization_rejects_late_source_main_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            account = root / "account"
            output = root / "output"
            output.mkdir()
            database = account / "db_storage" / "message" / "message.db"
            writer = create_database(database, with_schema=True, wal=False)
            writer.close()
            records = snapshot_manifest_records(account)
            original_export = (
                pc_local_batch_module.export_consistent_plain_database
            )

            def export_then_mutate(
                source: Path,
                destination: Path,
                key_material: bytes | bytearray,
                *,
                require_schema: bool,
            ) -> object:
                evidence = original_export(
                    source,
                    destination,
                    key_material,
                    require_schema=require_schema,
                )
                metadata = source.stat()
                changed = bytearray(source.read_bytes())
                changed[-1] ^= 0x01
                source.write_bytes(changed)
                os.utime(
                    source,
                    ns=(metadata.st_atime_ns, metadata.st_mtime_ns),
                )
                return evidence

            with (
                patch.object(
                    pc_local_batch_module,
                    "export_consistent_plain_database",
                    side_effect=export_then_mutate,
                ),
                self.assertRaises(SnapshotImmutabilityError),
            ):
                materialize_database_tree(
                    account,
                    output,
                    PASSPHRASE,
                    records,
                )

    def test_run_a7b_clears_key_when_manifest_recheck_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            snapshot = root / "snapshots" / "pc-local-full-synthetic"
            snapshot.mkdir(parents=True)
            loaded_key = bytearray(PASSPHRASE)
            evidence = {
                "source_snapshot_manifest_sha256": "1" * 64,
            }
            with (
                patch.object(
                    pc_local_batch_module,
                    "EXPECTED_WORKSPACE_ROOT",
                    root,
                ),
                patch.object(
                    pc_local_batch_module,
                    "select_full_snapshot",
                    return_value=snapshot,
                ),
                patch.object(
                    pc_local_batch_module,
                    "revalidate_preserved_keyring_for_snapshot",
                    return_value=(
                        keyring_metadata(),
                        loaded_key,
                        evidence,
                    ),
                ),
                patch.object(
                    pc_local_batch_module,
                    "_verify_manifest_artifact",
                    side_effect=ArtifactVerificationError(
                        "artifact_content_mismatch",
                        "synthetic",
                    ),
                ),
                self.assertRaises(BatchMaterializationError),
            ):
                run_a7b(
                    root / "Weixin.exe",
                    root / "Weixin.dll",
                    root,
                    root / "keyring.json.dpapi",
                    snapshot_id=snapshot.name,
                )
            self.assertEqual(loaded_key, bytearray(32))

    def test_run_a7b_clears_key_when_staging_creation_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            snapshot = root / "snapshots" / "pc-local-full-synthetic"
            snapshot.mkdir(parents=True)
            staging = (
                root
                / "archive"
                / "materializations"
                / ".staging-pc-local-full-synthetic-deadbeef"
            )
            staging.mkdir(parents=True)
            loaded_key = bytearray(PASSPHRASE)
            evidence = {
                "source_snapshot_manifest_sha256": "1" * 64,
            }
            with (
                patch.object(
                    pc_local_batch_module,
                    "EXPECTED_WORKSPACE_ROOT",
                    root,
                ),
                patch.object(
                    pc_local_batch_module,
                    "select_full_snapshot",
                    return_value=snapshot,
                ),
                patch.object(
                    pc_local_batch_module,
                    "revalidate_preserved_keyring_for_snapshot",
                    return_value=(
                        keyring_metadata(),
                        loaded_key,
                        evidence,
                    ),
                ),
                patch.object(
                    pc_local_batch_module,
                    "_verify_manifest_artifact",
                    return_value=(snapshot, "1" * 64, {}),
                ),
                patch.object(
                    pc_local_batch_module.uuid,
                    "uuid4",
                    return_value=SimpleNamespace(
                        hex="deadbeef000000000000000000000000"
                    ),
                ),
                self.assertRaises(FileExistsError),
            ):
                run_a7b(
                    root / "Weixin.exe",
                    root / "Weixin.dll",
                    root,
                    root / "keyring.json.dpapi",
                    snapshot_id=snapshot.name,
                )
            self.assertEqual(loaded_key, bytearray(32))

    def test_run_a7b_immutability_failure_is_sanitized_and_unpublished(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            snapshot = root / "snapshots" / "pc-local-full-synthetic"
            snapshot.mkdir(parents=True)
            loaded_key = bytearray(PASSPHRASE)
            evidence = {
                "source_snapshot_manifest_sha256": "1" * 64,
            }
            with (
                patch.object(
                    pc_local_batch_module,
                    "EXPECTED_WORKSPACE_ROOT",
                    root,
                ),
                patch.object(
                    pc_local_batch_module,
                    "select_full_snapshot",
                    return_value=snapshot,
                ),
                patch.object(
                    pc_local_batch_module,
                    "revalidate_preserved_keyring_for_snapshot",
                    return_value=(
                        keyring_metadata(),
                        loaded_key,
                        evidence,
                    ),
                ),
                patch.object(
                    pc_local_batch_module,
                    "_verify_manifest_artifact",
                    return_value=(snapshot, "1" * 64, {}),
                ),
                patch.object(
                    pc_local_batch_module,
                    "materialize_database_tree",
                    side_effect=SnapshotImmutabilityError(
                        "snapshot_immutability_violation",
                        "synthetic sensitive detail",
                    ),
                ),
                patch.object(
                    pc_local_batch_module.uuid,
                    "uuid4",
                    return_value=SimpleNamespace(
                        hex="deadbeef000000000000000000000000"
                    ),
                ),
                self.assertRaises(SnapshotImmutabilityError),
            ):
                run_a7b(
                    root / "Weixin.exe",
                    root / "Weixin.dll",
                    root,
                    root / "keyring.json.dpapi",
                    snapshot_id=snapshot.name,
                )

            staging = (
                root
                / "archive"
                / "materializations"
                / ".staging-pc-local-full-synthetic-deadbeef"
            )
            report = json.loads(
                (
                    staging / "snapshot-immutability-report.json"
                ).read_text(encoding="utf-8")
            )
            self.assertEqual(
                report["classification"],
                "snapshot_immutability_violation",
            )
            self.assertFalse(report["sensitive_payload_in_report"])
            self.assertNotIn("synthetic sensitive detail", json.dumps(report))
            self.assertFalse((staging / "manifest.json").exists())
            self.assertFalse((staging / "COMPLETE").exists())
            self.assertEqual(loaded_key, bytearray(32))

    def test_keyring_check_clears_key_on_success_and_report_failure(
        self,
    ) -> None:
        for report_failure in (False, True):
            with (
                self.subTest(report_failure=report_failure),
                tempfile.TemporaryDirectory() as temporary,
            ):
                root = Path(temporary).resolve()
                snapshot = root / "snapshots" / "pc-local-full-synthetic"
                snapshot.mkdir(parents=True)
                loaded_key = bytearray(PASSPHRASE)
                evidence = {
                    "source_snapshot_manifest_sha256": "1" * 64,
                    "keyring_origin_snapshot_id": "pc-local-full-origin",
                    "keyring_binding_policy": (
                        "preserve_origin_and_revalidate_current_snapshot"
                    ),
                    "key_snapshot_verification": {
                        "probe_page_count": 2,
                        "probe_salts_distinct": True,
                    },
                }
                patches = [
                    patch.object(
                        pc_local_batch_module,
                        "EXPECTED_WORKSPACE_ROOT",
                        root,
                    ),
                    patch.object(
                        pc_local_batch_module,
                        "select_full_snapshot",
                        return_value=snapshot,
                    ),
                    patch.object(
                        pc_local_batch_module,
                        "revalidate_preserved_keyring_for_snapshot",
                        return_value=(
                            keyring_metadata(),
                            loaded_key,
                            evidence,
                        ),
                    ),
                ]
                if report_failure:
                    patches.append(
                        patch.object(
                            pc_local_batch_module,
                            "_write_json",
                            side_effect=OSError("synthetic report failure"),
                        )
                    )
                for active_patch in patches:
                    active_patch.start()
                try:
                    if report_failure:
                        with self.assertRaises(OSError):
                            run_keyring_check(
                                root / "Weixin.exe",
                                root / "Weixin.dll",
                                root,
                                root / "keyring.json.dpapi",
                                snapshot_id=snapshot.name,
                            )
                    else:
                        run_keyring_check(
                            root / "Weixin.exe",
                            root / "Weixin.dll",
                            root,
                            root / "keyring.json.dpapi",
                            snapshot_id=snapshot.name,
                        )
                finally:
                    for active_patch in reversed(patches):
                        active_patch.stop()
                self.assertEqual(loaded_key, bytearray(32))

    def test_snapshot_key_requires_two_distinct_salt_databases(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            account = Path(temporary) / "account"
            first_path = account / "db_storage" / "one" / "first.db"
            second_path = account / "db_storage" / "two" / "second.db"
            first = create_database(first_path, with_schema=True, wal=False)
            second = create_database(second_path, with_schema=True, wal=False)
            first.close()
            second.close()

            report = verify_snapshot_key(account, PASSPHRASE)

            self.assertEqual(report["probe_page_count"], 2)
            self.assertTrue(report["probe_salts_distinct"])
            self.assertEqual(len(report["probe_locator_sha256"]), 2)
            with self.assertRaises(BatchMaterializationError):
                verify_snapshot_key(account, bytearray(b"x" * 32))

    def test_materialization_publish_writes_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            materializations = root / "materializations"
            staging = materializations / ".staging-synthetic"
            staging.mkdir(parents=True)
            (staging / "databases").mkdir()
            (staging / "databases" / "one.db").write_bytes(b"plain")
            manifest = build_manifest(staging)
            manifest_bytes = json.dumps(
                manifest,
                ensure_ascii=True,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            (staging / "manifest.json").write_bytes(manifest_bytes)
            manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()

            published = _publish_materialization(
                staging,
                materializations,
                materialization_id="pc-local-full-synthetic",
                manifest_hash=manifest_hash,
            )

            self.assertFalse(staging.exists())
            self.assertTrue((published / "COMPLETE").is_file())

    def test_materialization_publish_rejects_tampered_payload(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            materializations = root / "materializations"
            staging = materializations / ".staging-synthetic"
            staging.mkdir(parents=True)
            payload = staging / "one.db"
            payload.write_bytes(b"before")
            manifest = build_manifest(staging)
            manifest_bytes = json.dumps(
                manifest,
                ensure_ascii=True,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            (staging / "manifest.json").write_bytes(manifest_bytes)
            payload.write_bytes(b"after")

            with self.assertRaises(BatchMaterializationError):
                _publish_materialization(
                    staging,
                    materializations,
                    materialization_id="pc-local-full-synthetic",
                    manifest_hash=hashlib.sha256(manifest_bytes).hexdigest(),
                )

            self.assertTrue(staging.exists())
            self.assertFalse((staging / "COMPLETE").exists())

    def test_materialization_publish_removes_complete_after_rename_failure(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            materializations = root / "materializations"
            staging = materializations / ".staging-synthetic"
            staging.mkdir(parents=True)
            payload = staging / "one.db"
            payload.write_bytes(b"plain")
            manifest_bytes = json.dumps(
                build_manifest(staging),
                ensure_ascii=True,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            (staging / "manifest.json").write_bytes(manifest_bytes)
            manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
            real_replace = os.replace
            replace_calls = 0

            def fail_publication(source: object, destination: object) -> None:
                nonlocal replace_calls
                replace_calls += 1
                if replace_calls == 3:
                    raise OSError("synthetic publish failure")
                real_replace(source, destination)

            with (
                patch(
                    "wechat_archive.experiments.pc_local_batch.os.replace",
                    side_effect=fail_publication,
                ),
                self.assertRaises(BatchMaterializationError) as raised,
            ):
                _publish_materialization(
                    staging,
                    materializations,
                    materialization_id="pc-local-full-synthetic",
                    manifest_hash=manifest_hash,
                )

            self.assertEqual(
                raised.exception.code,
                "materialization_publish_failed",
            )
            self.assertTrue(staging.exists())
            self.assertFalse((staging / "COMPLETE").exists())
            self.assertFalse(
                (materializations / "pc-local-full-synthetic").exists()
            )


if __name__ == "__main__":
    unittest.main()
