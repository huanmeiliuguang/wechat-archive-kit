from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import wechat_archive.experiments.pc_local_keyring as pc_local_keyring_module
from wechat_archive.experiments.pc_local_keyring import (
    PcLocalKeyringError,
    _snapshot_controls,
    _verified_snapshot_controls,
)


class PcLocalKeyringControlTests(unittest.TestCase):
    def test_direct_keyring_cli_requires_snapshot_id_before_dispatch(self) -> None:
        with (
            mock.patch.object(
                pc_local_keyring_module,
                "acquire_and_save_snapshot_key",
            ) as acquire,
            self.assertRaises(SystemExit),
        ):
            pc_local_keyring_module.main([])

        acquire.assert_not_called()

    def test_snapshot_controls_bind_complete_and_account_locator(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            snapshot = Path(temporary) / "pc-local-full-synthetic"
            snapshot.mkdir()
            manifest_bytes = b'{"files":[],"schema_version":1}'
            manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
            (snapshot / "manifest.json").write_bytes(manifest_bytes)
            (snapshot / "COMPLETE").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "manifest_sha256": manifest_hash,
                    }
                ),
                encoding="utf-8",
            )
            (snapshot / "capture-plan.json").write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "snapshot_id": snapshot.name,
                        "source_locator_sha256": "a" * 64,
                    }
                ),
                encoding="utf-8",
            )

            actual_hash, locator = _snapshot_controls(snapshot)

            self.assertEqual(actual_hash, manifest_hash)
            self.assertEqual(locator, "a" * 64)

    def test_snapshot_complete_mismatch_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            snapshot = Path(temporary) / "pc-local-full-synthetic"
            snapshot.mkdir()
            (snapshot / "manifest.json").write_bytes(b"{}")
            (snapshot / "COMPLETE").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "manifest_sha256": "0" * 64,
                    }
                ),
                encoding="utf-8",
            )
            (snapshot / "capture-plan.json").write_text(
                "{}",
                encoding="utf-8",
            )

            with self.assertRaises(PcLocalKeyringError):
                _snapshot_controls(snapshot)

    def test_full_verification_precedes_live_key_acquisition(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            snapshot = Path(temporary) / "pc-local-full-synthetic"
            snapshot.mkdir()
            with (
                mock.patch(
                    "wechat_archive.experiments.pc_local_keyring."
                    "verify_a7a_snapshot",
                    return_value={"manifest_sha256": "a" * 64},
                ) as verify,
                mock.patch(
                    "wechat_archive.experiments.pc_local_keyring."
                    "_snapshot_controls",
                    return_value=("b" * 64, "c" * 64),
                ),
            ):
                with self.assertRaises(PcLocalKeyringError):
                    _verified_snapshot_controls(snapshot)
            verify.assert_called_once_with(snapshot)


if __name__ == "__main__":
    unittest.main()
