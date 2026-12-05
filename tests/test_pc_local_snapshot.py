from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wechat_archive.capture.pc_local_snapshot import capture_pc_account
from wechat_archive.capture.publish import _verify_staging


class PcLocalSnapshotTests(unittest.TestCase):
    def test_synthetic_account_is_published_with_complete_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "account"
            workspace = root / "workspace"
            source.mkdir()
            (source / "db_storage").mkdir()
            (source / "db_storage" / "main.db").write_bytes(b"encrypted")
            (source / "attachment.bin").write_bytes(b"attachment")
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
                published = capture_pc_account(
                    workspace,
                    snapshot_id="pc-local-full-synthetic",
                )

            self.assertEqual(published.name, "pc-local-full-synthetic")
            manifest_bytes = (published / "manifest.json").read_bytes()
            marker = json.loads(
                (published / "COMPLETE").read_text(encoding="utf-8")
            )
            self.assertEqual(
                marker["manifest_sha256"],
                hashlib.sha256(manifest_bytes).hexdigest(),
            )
            _verify_staging(published, manifest_bytes)
            report = json.loads(
                (published / "capture-report.json").read_text(encoding="utf-8")
            )
            self.assertTrue(report["source_metadata_stable"])
            self.assertTrue(report["destination_full_sha256_verified"])
            self.assertEqual(report["source_file_count"], 2)


if __name__ == "__main__":
    unittest.main()
