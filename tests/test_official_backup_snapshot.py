from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from wechat_archive.capture import official_backup_snapshot as snapshot
from wechat_archive.capture.manifest import CaptureError
from wechat_archive.sources.official_backup import (
    create_official_backup_intake,
    verify_and_publish_official_backup_intake,
)


SOURCE_ID = "official-backup-source-snapshot-synthetic"
INTAKE_ID = "official-backup-intake-snapshot-synthetic"
SNAPSHOT_ID = "official-backup-full-synthetic"
OPERATION_ID = "wp32-s1-synthetic"
COMMIT = "a" * 40


def _make_source(root: Path) -> Path:
    source = root / "BackupFiles"
    source.mkdir()
    (source / "Backup.db").write_bytes(b"d" * 4096)
    (source / "Backup.db-wal").write_bytes(b"wal")
    (source / "Backup.db-shm").write_bytes(b"shm")
    (source / "BAK_0_TEXT").write_bytes(b"text-ciphertext")
    (source / "BAK_0_MEDIA").write_bytes(b"media-ciphertext")
    (source / "backup-log.zip").write_bytes(b"log-container")
    return source


def _intake(source: Path, root: Path) -> tuple[Path, str]:
    output = root / "intake"
    create_official_backup_intake(
        source_root=source,
        output_root=output,
        source_id=SOURCE_ID,
        intake_id=INTAKE_ID,
        operation_id="wp31-snapshot-intake-create",
        code_commit=COMMIT,
        rate_limit_mib_per_second=64,
        process_counter=lambda: 0,
    )
    evidence = verify_and_publish_official_backup_intake(
        source_root=source,
        output_root=output,
        source_id=SOURCE_ID,
        intake_id=INTAKE_ID,
        operation_id="wp31-snapshot-intake-verify",
        code_commit="b" * 40,
        process_counter=lambda: 0,
    )
    return output / "derived" / INTAKE_ID, str(evidence["manifest_sha256"])


def _capture(
    source: Path,
    intake: Path,
    intake_manifest_sha256: str,
    output: Path,
    **overrides: object,
) -> dict[str, object]:
    arguments: dict[str, object] = {
        "source_root": source,
        "intake_root": intake,
        "output_root": output,
        "source_id": SOURCE_ID,
        "intake_id": INTAKE_ID,
        "intake_manifest_sha256": intake_manifest_sha256,
        "snapshot_id": SNAPSHOT_ID,
        "operation_id": OPERATION_ID,
        "code_commit": COMMIT,
        "budget_bytes": snapshot.SPACE_BUDGET_BYTES,
    }
    arguments.update(overrides)
    with (
        patch.object(snapshot, "count_processes_by_name", return_value=0),
        patch.object(
            snapshot.shutil,
            "disk_usage",
            return_value=SimpleNamespace(
                free=snapshot.SPACE_BUDGET_BYTES
                + snapshot.MIN_FREE_MARGIN_BYTES
            ),
        ),
    ):
        created = snapshot.capture_and_publish_official_snapshot(
            **arguments,
            defer_verification=True,
        )
    if not created["staging_ready"]:
        raise AssertionError("synthetic creator did not seal staging")
    return snapshot.verify_and_publish_official_snapshot_staging(
        output_root=output,
        source_id=SOURCE_ID,
        snapshot_id=SNAPSHOT_ID,
        creator_operation_id=OPERATION_ID,
        verifier_operation_id="wp32-s1-synthetic-verify",
        code_commit="c" * 40,
    )


class OfficialBackupSnapshotTests(unittest.TestCase):
    def test_full_generation_publishes_after_independent_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root)
            intake, intake_hash = _intake(source, root)
            output = root / "official"

            evidence = _capture(source, intake, intake_hash, output)

            artifact = output / "snapshots" / SNAPSHOT_ID
            self.assertTrue(evidence["full_backup_snapshot_verified"])
            self.assertTrue((artifact / "COMPLETE").is_file())
            report = json.loads(
                (artifact / "capture-report.json").read_text(encoding="utf-8")
            )
            self.assertEqual(report["payload_file_count"], 6)
            self.assertEqual(report["text_file_count"], 1)
            self.assertEqual(report["media_file_count"], 1)
            self.assertFalse(report["key_verified"])
            self.assertFalse(report["schema_read"])
            verified = snapshot.verify_published_official_snapshot(
                artifact,
                expected_snapshot_id=SNAPSHOT_ID,
                expected_source_id=SOURCE_ID,
                expected_manifest_sha256=str(evidence["manifest_sha256"]),
            )
            self.assertEqual(verified["verifier_result"], "success")

    def test_budget_fails_before_payload_copy(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root)
            intake, intake_hash = _intake(source, root)
            output = root / "official"
            with self.assertRaisesRegex(
                snapshot.OfficialSnapshotError,
                "授权预算",
            ):
                _capture(
                    source,
                    intake,
                    intake_hash,
                    output,
                    budget_bytes=1,
                )
            self.assertFalse(
                (output / "staging" / SNAPSHOT_ID / "payload").exists()
            )

    def test_source_change_fails_without_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root)
            intake, intake_hash = _intake(source, root)
            output = root / "official"
            original = snapshot.capture_inventory_payload

            def changing_copy(*args: object, **kwargs: object):
                result = original(*args, **kwargs)
                (source / "BAK_0_TEXT").write_bytes(b"changed")
                return result

            with patch.object(
                snapshot,
                "capture_inventory_payload",
                side_effect=changing_copy,
            ):
                with self.assertRaises(snapshot.OfficialSnapshotError):
                    _capture(source, intake, intake_hash, output)
            staging = output / "staging" / SNAPSHOT_ID
            self.assertFalse((staging / "COMPLETE").exists())

    def test_weixin_running_fails_before_source_scan(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root)
            intake, intake_hash = _intake(source, root)
            output = root / "official"
            with patch.object(
                snapshot,
                "count_processes_by_name",
                return_value=1,
            ), patch.object(
                snapshot,
                "_scan_source",
                side_effect=AssertionError("source scan forbidden"),
            ):
                with self.assertRaisesRegex(
                    snapshot.OfficialSnapshotError,
                    "微信尚未完全退出",
                ):
                    snapshot.capture_and_publish_official_snapshot(
                        source_root=source,
                        intake_root=intake,
                        output_root=output,
                        source_id=SOURCE_ID,
                        intake_id=INTAKE_ID,
                        intake_manifest_sha256=intake_hash,
                        snapshot_id=SNAPSHOT_ID,
                        operation_id=OPERATION_ID,
                        code_commit=COMMIT,
                    )

    def test_publish_failure_removes_complete_and_preserves_staging(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root)
            intake, intake_hash = _intake(source, root)
            output = root / "official"

            def failing_publish(staging: Path, *args: object, **kwargs: object):
                (staging / "COMPLETE").write_text("{}", encoding="utf-8")
                raise CaptureError("synthetic publication failure")

            with patch.object(
                snapshot,
                "publish_staging",
                side_effect=failing_publish,
            ):
                with self.assertRaises(CaptureError):
                    _capture(source, intake, intake_hash, output)
            staging = output / "staging" / SNAPSHOT_ID
            self.assertTrue(staging.is_dir())
            self.assertFalse((staging / "COMPLETE").exists())

    def test_static_verifier_rejects_tampered_payload(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root)
            intake, intake_hash = _intake(source, root)
            output = root / "official"
            evidence = _capture(source, intake, intake_hash, output)
            artifact = output / "snapshots" / SNAPSHOT_ID
            (artifact / "payload" / "BAK_0_MEDIA").write_bytes(b"tampered")
            with self.assertRaises(Exception):
                snapshot.verify_published_official_snapshot(
                    artifact,
                    expected_snapshot_id=SNAPSHOT_ID,
                    expected_source_id=SOURCE_ID,
                    expected_manifest_sha256=str(evidence["manifest_sha256"]),
                )

    def test_intake_binding_mismatch_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _make_source(root)
            intake, intake_hash = _intake(source, root)
            with self.assertRaises(Exception):
                _capture(
                    source,
                    intake,
                    "f" * 64,
                    root / "official",
                )


if __name__ == "__main__":
    unittest.main()
