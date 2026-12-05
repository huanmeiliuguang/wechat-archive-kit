from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wechat_archive.analysis.real_artifact import write_json
from wechat_archive.sources import official_backup
from wechat_archive.sources.official_backup import (
    OfficialBackupError,
    create_official_backup_intake,
    verify_and_publish_official_backup_intake,
    verify_published_official_backup_intake,
)


SOURCE_ID = "official-backup-source-synthetic"
INTAKE_ID = "official-backup-intake-synthetic"
COMMIT = "a" * 40


def _make_source(
    root: Path,
    *,
    wal: bool = True,
    shm: bool = True,
    database_size: int = 4096,
) -> Path:
    source = root / "source"
    source.mkdir()
    (source / "Backup.db").write_bytes(b"\x81" * database_size)
    if wal:
        (source / "Backup.db-wal").write_bytes(b"wal")
    if shm:
        (source / "Backup.db-shm").write_bytes(b"shm")
    (source / "BAK_0_TEXT").write_bytes(b"text-metadata-only")
    (source / "BAK_0_MEDIA").write_bytes(b"media-metadata-only")
    (source / "backup-log.zip").write_bytes(b"log-metadata-only")
    return source


def _create(
    source: Path,
    output: Path,
    *,
    operation_id: str = "wp31-synthetic-intake",
) -> dict[str, object]:
    return create_official_backup_intake(
        source_root=source,
        output_root=output,
        source_id=SOURCE_ID,
        intake_id=INTAKE_ID,
        operation_id=operation_id,
        code_commit=COMMIT,
        rate_limit_mib_per_second=64,
        process_counter=lambda: 0,
    )


def _publish(
    source: Path,
    output: Path,
    *,
    source_id: str = SOURCE_ID,
    operation_id: str = "wp31-synthetic-verify",
) -> dict[str, object]:
    return verify_and_publish_official_backup_intake(
        source_root=source,
        output_root=output,
        source_id=source_id,
        intake_id=INTAKE_ID,
        operation_id=operation_id,
        code_commit="b" * 40,
        process_counter=lambda: 0,
    )


def _report(output: Path) -> dict[str, object]:
    return json.loads(
        (
            output
            / "staging"
            / INTAKE_ID
            / "intake-report.json"
        ).read_text(encoding="utf-8")
    )


class OfficialBackupIntakeTests(unittest.TestCase):
    def test_global_lock_serializes_different_output_roots(self) -> None:
        with official_backup._GlobalOperationLock():
            with self.assertRaisesRegex(
                OfficialBackupError,
                "另一个 official backup operation",
            ):
                with official_backup._GlobalOperationLock():
                    self.fail("nested global lock unexpectedly acquired")

    def test_conflicting_lock_probe_never_recreates_deleted_lock(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            lock = Path(temporary) / "a7a.lock"
            lock.write_bytes(b"\0")
            original_open = Path.open

            def deleting_open(path: Path, *args: object, **kwargs: object):
                if path == lock:
                    lock.unlink()
                    raise FileNotFoundError("synthetic deletion race")
                return original_open(path, *args, **kwargs)

            with patch.object(Path, "open", deleting_open):
                with self.assertRaises(OfficialBackupError):
                    official_backup._probe_conflicting_lock(lock)
            self.assertFalse(lock.exists())

    def test_triplet_with_sidecars_publishes_and_reverifies(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root)
            output = root / "output"

            created = _create(source, output)
            self.assertTrue(created["staging_ready"])
            self.assertFalse(created["published"])
            staging = output / "staging" / INTAKE_ID
            self.assertFalse((staging / "COMPLETE").exists())

            report = _report(output)
            self.assertEqual(report["database_triplet"]["member_count"], 3)
            self.assertFalse(
                report["coverage"]["full_backup_snapshot_verified"]
            )
            self.assertEqual(report["coverage"]["semantic_interpretation"], "none")
            self.assertFalse(report["coverage"]["schema_read"])
            self.assertEqual(report["key_status"], "unavailable")

            published = _publish(source, output)
            artifact = output / "derived" / INTAKE_ID
            self.assertTrue(published["published"])
            self.assertTrue((artifact / "COMPLETE").is_file())
            self.assertTrue((artifact / "verification-receipt.json").is_file())
            verified = verify_published_official_backup_intake(
                artifact,
                expected_source_id=SOURCE_ID,
                expected_intake_id=INTAKE_ID,
                expected_manifest_sha256=published["manifest_sha256"],
            )
            self.assertEqual(verified["verifier_result"], "success")
            self.assertEqual(verified["database_triplet_count"], 3)

    def test_wal_and_shm_may_be_legitimately_absent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root, wal=False, shm=False)
            output = root / "output"

            _create(source, output)
            report = _report(output)
            self.assertEqual(report["database_triplet"]["member_count"], 1)
            self.assertFalse(
                report["database_triplet"]["members"]["wal"]["present"]
            )
            self.assertFalse(
                report["database_triplet"]["members"]["shm"]["present"]
            )
            _publish(source, output)

    def test_no_key_never_opens_database_or_changes_active_pointers(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root)
            output = root / "output"
            pointers = [
                root / "active-archive-version.json",
                root / "active-identity-projection.json",
                root / "active-media-link-projection.json",
            ]
            for index, pointer in enumerate(pointers):
                pointer.write_bytes(f"sentinel-{index}".encode("ascii"))
            before = {pointer: pointer.read_bytes() for pointer in pointers}

            with patch.object(
                sqlite3,
                "connect",
                side_effect=AssertionError("database connection forbidden"),
            ):
                _create(source, output)
                _publish(source, output)

            self.assertEqual(
                {pointer: pointer.read_bytes() for pointer in pointers},
                before,
            )
            artifact = output / "derived" / INTAKE_ID
            report = json.loads(
                (artifact / "intake-report.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(report["key_status"], "unavailable")
            self.assertFalse(report["coverage"]["schema_read"])

    def test_source_and_manifest_ids_are_bound(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root)
            output = root / "output"
            _create(source, output)

            with self.assertRaisesRegex(
                OfficialBackupError,
                "source/intake ID",
            ):
                _publish(
                    source,
                    output,
                    source_id="official-backup-source-other",
                )
            self.assertFalse(
                (
                    output
                    / "staging"
                    / INTAKE_ID
                    / "COMPLETE"
                ).exists()
            )
            with self.assertRaises(OfficialBackupError):
                create_official_backup_intake(
                    source_root=source,
                    output_root=root / "second-output",
                    source_id=SOURCE_ID,
                    intake_id="official-backup-intake-wxid_sensitive",
                    operation_id="wp31-sensitive-intake",
                    code_commit=COMMIT,
                    process_counter=lambda: 0,
                )
            self.assertFalse((root / "second-output").exists())

    def test_source_change_during_copy_fails_without_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root)
            output = root / "output"
            original = official_backup._copy_stable_file
            changed = False

            def changing_copy(*args: object, **kwargs: object) -> dict[str, object]:
                nonlocal changed
                result = original(*args, **kwargs)
                if not changed:
                    changed = True
                    with (source / "BAK_0_TEXT").open("ab") as stream:
                        stream.write(b"x")
                return result

            with patch.object(
                official_backup,
                "_copy_stable_file",
                side_effect=changing_copy,
            ):
                with self.assertRaisesRegex(
                    OfficialBackupError,
                    "复制窗口内发生变化",
                ):
                    _create(source, output)
            self.assertFalse(
                (
                    output
                    / "staging"
                    / INTAKE_ID
                    / "COMPLETE"
                ).exists()
            )

    def test_source_payload_reads_are_limited_to_triplet(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root)
            output = root / "output"
            original_open = Path.open
            read_names: list[str] = []

            def tracking_open(path: Path, *args: object, **kwargs: object):
                mode = str(args[0] if args else kwargs.get("mode", "r"))
                if "r" in mode and path.parent == source:
                    read_names.append(path.name)
                return original_open(path, *args, **kwargs)

            with patch.object(Path, "open", tracking_open):
                _create(source, output)
            self.assertEqual(
                set(read_names),
                {"Backup.db", "Backup.db-wal", "Backup.db-shm"},
            )

    def test_reparse_point_and_output_overlap_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root)
            output = root / "output"
            original = official_backup.is_reparse_point

            def fake_reparse(path: Path) -> bool:
                return Path(path).name == "Backup.db" or original(path)

            with patch.object(
                official_backup,
                "is_reparse_point",
                side_effect=fake_reparse,
            ):
                with self.assertRaises(OfficialBackupError):
                    _create(source, output)
            with self.assertRaisesRegex(
                OfficialBackupError,
                "不能重叠",
            ):
                _create(
                    source,
                    source / "derived-output",
                    operation_id="wp31-overlap",
                )
            self.assertFalse((source / "derived-output").exists())
            outside = root / "outside.db"
            outside.write_bytes(b"outside")
            with patch.object(
                official_backup.os,
                "scandir",
                return_value=[
                    _FakeDirEntry(outside, "Backup.db"),
                ],
            ):
                with self.assertRaisesRegex(
                    OfficialBackupError,
                    "路径逃逸",
                ):
                    _create(
                        source,
                        root / "second-output",
                        operation_id="wp31-path-escape",
                    )
            forbidden = root / "pc-workspace"
            forbidden.mkdir()
            with self.assertRaisesRegex(
                OfficialBackupError,
                "既有归档 workspace",
            ):
                create_official_backup_intake(
                    source_root=source,
                    output_root=forbidden / "official",
                    source_id=SOURCE_ID,
                    intake_id=INTAKE_ID,
                    operation_id="wp31-forbidden-output",
                    code_commit=COMMIT,
                    rate_limit_mib_per_second=64,
                    process_counter=lambda: 0,
                    forbidden_output_roots=(forbidden,),
                )
            self.assertFalse((forbidden / "official").exists())

    def test_case_collision_and_wrong_sidecar_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root)
            output = root / "output"
            with patch.object(
                official_backup.os,
                "scandir",
                return_value=[
                    _FakeDirEntry(source / "Backup.db", "Backup.db"),
                    _FakeDirEntry(source / "Backup.db", "BACKUP.DB"),
                ],
            ):
                with self.assertRaisesRegex(
                    OfficialBackupError,
                    "大小写冲突",
                ):
                    _create(source, output)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root)
            (source / "Other.db-wal").write_bytes(b"wrong")
            with self.assertRaisesRegex(
                OfficialBackupError,
                "未识别成员",
            ):
                _create(source, root / "output")

    def test_non_closed_counts_and_duplicate_claims_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root)
            output = root / "output"
            _create(source, output)
            report = _report(output)
            report["topology"]["total_file_count"] += 1
            write_json(
                output / "staging" / INTAKE_ID / "intake-report.json",
                report,
            )
            with self.assertRaises(OfficialBackupError):
                _publish(source, output)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root)
            output = root / "output"
            _create(source, output)
            report = _report(output)
            report["topology"]["duplicate_count"] = 1
            write_json(
                output / "staging" / INTAKE_ID / "intake-report.json",
                report,
            )
            with self.assertRaises(OfficialBackupError):
                _publish(source, output)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root)
            output = root / "output"
            _create(source, output)
            (
                output
                / "staging"
                / INTAKE_ID
                / "unexpected.bin"
            ).write_bytes(b"unexpected")
            staging = output / "staging" / INTAKE_ID
            before = {
                path.relative_to(staging).as_posix(): path.read_bytes()
                for path in staging.rglob("*")
                if path.is_file()
            }
            with self.assertRaisesRegex(
                OfficialBackupError,
                "额外成员|额外",
            ):
                _publish(source, output)
            after = {
                path.relative_to(staging).as_posix(): path.read_bytes()
                for path in staging.rglob("*")
                if path.is_file()
            }
            self.assertEqual(after, before)
            self.assertFalse((staging / "COMPLETE").exists())

    def test_copy_hash_mismatch_and_format_mismatch_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root)
            output = root / "output"
            _create(source, output)
            (
                output
                / "staging"
                / INTAKE_ID
                / "copies"
                / "Backup.db"
            ).write_bytes(b"tampered")
            with self.assertRaises(OfficialBackupError):
                _publish(source, output)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root, database_size=100)
            output = root / "output"
            _create(source, output)
            header = _report(output)["database_header_analysis"]
            self.assertEqual(
                header["page_layout_candidate"],
                "unsupported_or_unknown",
            )
            self.assertEqual(
                header["historical_profile_status"],
                "unknown_not_tested",
            )
            self.assertFalse(header["format_verified"])
            self.assertIsNone(header["historical_page_size_candidate"])

    def test_sensitive_output_is_rejected(self) -> None:
        for sensitive in (
            r"C:\Users\person\BackupFiles",
            "/home/person/BackupFiles",
            "wxid_sensitive",
            "conversation:private",
        ):
            with self.subTest(sensitive=sensitive):
                with self.assertRaisesRegex(
                    OfficialBackupError,
                    "敏感",
                ):
                    official_backup._reject_sensitive_output(
                        {"value": sensitive}
                    )

    def test_publication_failure_leaves_staging_without_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root)
            output = root / "output"
            _create(source, output)
            original_replace = os.replace

            def failing_replace(source_path: object, destination: object) -> None:
                if Path(source_path).name == INTAKE_ID:
                    raise OSError("synthetic publish failure")
                original_replace(source_path, destination)

            with patch.object(
                official_backup.os,
                "replace",
                side_effect=failing_replace,
            ):
                with self.assertRaises(OfficialBackupError):
                    _publish(source, output)
            staging = output / "staging" / INTAKE_ID
            self.assertTrue(staging.is_dir())
            self.assertFalse((staging / "COMPLETE").exists())
            self.assertFalse(
                (staging / "verification-receipt.json").exists()
            )
            self.assertFalse((staging / "manifest.json").exists())

    def test_manifest_build_failure_rolls_back_and_records_failed_state(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root)
            output = root / "output"
            _create(source, output)
            with patch.object(
                official_backup,
                "build_and_verify_staging_manifest",
                side_effect=official_backup.CaptureError(
                    "synthetic manifest failure"
                ),
            ):
                with self.assertRaises(OfficialBackupError):
                    _publish(source, output)
            staging = output / "staging" / INTAKE_ID
            self.assertFalse((staging / "COMPLETE").exists())
            self.assertFalse(
                (staging / "verification-receipt.json").exists()
            )
            state = json.loads(
                (
                    output
                    / "runtime"
                    / "wp31-synthetic-verify"
                    / "state.json"
                ).read_text(encoding="utf-8")
            )
            self.assertEqual(state["state"], "failed")
            self.assertEqual(state["error_code"], "publication_failed")

    def test_published_verifier_rejects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root)
            output = root / "output"
            _create(source, output)
            published = _publish(source, output)
            artifact = output / "derived" / INTAKE_ID
            with self.assertRaisesRegex(
                OfficialBackupError,
                "预期 hash",
            ):
                verify_published_official_backup_intake(
                    artifact,
                    expected_source_id=SOURCE_ID,
                    expected_intake_id=INTAKE_ID,
                    expected_manifest_sha256="f" * 64,
                )
            with (artifact / "verification-receipt.json").open("ab") as stream:
                stream.write(b"x")
            with self.assertRaises(OfficialBackupError):
                verify_published_official_backup_intake(
                    artifact,
                    expected_source_id=SOURCE_ID,
                    expected_intake_id=INTAKE_ID,
                    expected_manifest_sha256=published[
                        "manifest_sha256"
                    ],
                )


class _FakeDirEntry:
    def __init__(self, path: Path, name: str) -> None:
        self.path = str(path)
        self.name = name

    def is_symlink(self) -> bool:
        return False

    def is_file(self, *, follow_symlinks: bool) -> bool:
        return True


if __name__ == "__main__":
    unittest.main()
