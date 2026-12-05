from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from wechat_archive.capture.background import (
    BackgroundSnapshotError,
    _direct_child_process_ids,
    _pid_io_counters,
    launch_snapshot_background,
    snapshot_status,
)


SNAPSHOT_ID = "pc-local-full-20260726T010000-synthetic"


def _workspace(root: Path) -> Path:
    workspace = root / "workspace"
    for name in ("runtime", "staging", "snapshots"):
        (workspace / name).mkdir(parents=True, exist_ok=True)
    return workspace


class BackgroundSnapshotTests(unittest.TestCase):
    def test_direct_child_process_ids_rejects_invalid_pid(self) -> None:
        self.assertEqual(_direct_child_process_ids(0), ())

    def test_pid_io_counters_rejects_invalid_pid(self) -> None:
        self.assertIsNone(_pid_io_counters(0))

    def test_launch_records_durable_process_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            workspace = _workspace(root)
            project = root / "project"
            (project / "src").mkdir(parents=True)
            popen = mock.Mock(
                return_value=SimpleNamespace(pid=12345)
            )
            with (
                mock.patch(
                    "wechat_archive.capture.background.count_processes_by_name",
                    return_value=0,
                ),
                mock.patch(
                    "wechat_archive.capture.background._capture_lock_available",
                    return_value=True,
                ),
                mock.patch(
                    "wechat_archive.capture.background.new_snapshot_id",
                    return_value=SNAPSHOT_ID,
                ),
            ):
                evidence = launch_snapshot_background(
                    workspace,
                    project_root=project,
                    environ={},
                    popen=popen,
                )

            self.assertEqual(evidence["snapshot_id"], SNAPSHOT_ID)
            self.assertEqual(evidence["launcher_pid"], 12345)
            launch_path = (
                workspace / "runtime" / evidence["launch_record"]
            )
            launch = json.loads(
                launch_path.read_text(encoding="utf-8")
            )
            self.assertEqual(launch["state"], "launched")
            self.assertEqual(launch["launcher_pid"], 12345)
            self.assertEqual(launch["snapshot_id"], SNAPSHOT_ID)
            self.assertTrue(Path(launch["stdout_log"]).is_file())
            self.assertTrue(Path(launch["stderr_log"]).is_file())
            arguments = popen.call_args.args[0]
            self.assertIn("--snapshot-id", arguments)
            self.assertIn(SNAPSHOT_ID, arguments)

    def test_launch_rejects_existing_capture_lock(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = _workspace(Path(temporary))
            with (
                mock.patch(
                    "wechat_archive.capture.background.count_processes_by_name",
                    return_value=0,
                ),
                mock.patch(
                    "wechat_archive.capture.background._capture_lock_available",
                    return_value=False,
                ),
            ):
                with self.assertRaises(BackgroundSnapshotError):
                    launch_snapshot_background(workspace)

    def test_status_reads_only_control_and_runtime_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = _workspace(Path(temporary))
            staging = workspace / "staging" / SNAPSHOT_ID
            staging.mkdir()
            progress = {
                "completed_files": 10000,
                "total_files": 270901,
                "completed_bytes": 7308952627,
                "total_bytes": 52753067090,
                "copied_files": 10000,
                "skipped_files": 0,
            }
            (staging / "progress.json").write_text(
                json.dumps(progress),
                encoding="utf-8",
            )
            (staging / "capture-journal.jsonl").write_bytes(b"{}\n")
            runtime = workspace / "runtime"
            stdout = runtime / "a7a-synthetic.stdout.log"
            stderr = runtime / "a7a-synthetic.stderr.log"
            stdout.write_bytes(b"progress\n")
            stderr.write_bytes(b"")
            (runtime / "a7a-synthetic.launch.json").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "snapshot_id": SNAPSHOT_ID,
                        "launcher_pid": 111,
                        "worker_pid": 222,
                        "stdout_log": str(stdout),
                        "stderr_log": str(stderr),
                    }
                ),
                encoding="utf-8",
            )
            (runtime / "a7a.lock").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "snapshot_id": SNAPSHOT_ID,
                        "pid": 222,
                        "state": "copying",
                    }
                ),
                encoding="utf-8",
            )
            with (
                mock.patch(
                    "wechat_archive.capture.background.count_processes_by_name",
                    return_value=0,
                ),
                mock.patch(
                    "wechat_archive.capture.background._pid_is_active",
                    side_effect=lambda pid: pid in {111, 222},
                ),
                mock.patch(
                    "wechat_archive.capture.background._pid_io_counters",
                    side_effect=lambda pid: {
                        111: (1_000, 2_000),
                        222: (3_000, 4_000),
                    }[pid],
                ),
            ):
                evidence = snapshot_status(workspace, SNAPSHOT_ID)

            self.assertEqual(evidence["state"], "copying")
            self.assertEqual(evidence["active_process_count"], 2)
            self.assertEqual(evidence["process_io_count"], 2)
            self.assertEqual(evidence["process_read_bytes"], 4_000)
            self.assertEqual(evidence["process_write_bytes"], 6_000)
            self.assertEqual(evidence["completed_files"], 10000)
            self.assertEqual(evidence["journal_bytes"], 3)
            self.assertEqual(evidence["stderr_bytes"], 0)
            self.assertFalse(evidence["published"])

    def test_status_infers_worker_when_locked_state_is_unreadable(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = _workspace(Path(temporary))
            staging = workspace / "staging" / SNAPSHOT_ID
            staging.mkdir()
            runtime = workspace / "runtime"
            (runtime / "a7a-synthetic.launch.json").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "snapshot_id": SNAPSHOT_ID,
                        "launcher_pid": 111,
                    }
                ),
                encoding="utf-8",
            )
            with (
                mock.patch(
                    "wechat_archive.capture.background.count_processes_by_name",
                    return_value=0,
                ),
                mock.patch(
                    "wechat_archive.capture.background._safe_json",
                    side_effect=lambda path: (
                        None
                        if path.name == "a7a.lock" or not path.is_file()
                        else json.loads(path.read_text(encoding="utf-8"))
                    ),
                ),
                mock.patch(
                    "wechat_archive.capture.background._pid_is_active",
                    side_effect=lambda pid: pid in {111, 222},
                ),
                mock.patch(
                    "wechat_archive.capture.background."
                    "_direct_child_process_ids",
                    return_value=(222,),
                ),
                mock.patch(
                    "wechat_archive.capture.background._pid_io_counters",
                    side_effect=lambda pid: {
                        111: (1_000, 2_000),
                        222: (3_000, 4_000),
                    }[pid],
                ),
            ):
                evidence = snapshot_status(workspace, SNAPSHOT_ID)

            self.assertEqual(evidence["state"], "copying")
            self.assertEqual(evidence["launcher_pid"], 111)
            self.assertEqual(evidence["worker_pid"], 222)
            self.assertEqual(evidence["active_process_count"], 2)
            self.assertEqual(evidence["process_read_bytes"], 4_000)
            self.assertEqual(evidence["process_write_bytes"], 6_000)


if __name__ == "__main__":
    unittest.main()
