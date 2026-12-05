from __future__ import annotations

import base64
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import wechat_archive.security.keyring as keyring_module
from wechat_archive.security.keyring import (
    KeyringError,
    _current_user_sid,
    clear_mutable,
    load_keyring,
    protect_current_user,
    save_keyring,
    unprotect_current_user,
)


SYNTHETIC_KEY = bytearray(b"0123456789abcdef0123456789abcdef")
EXE_SHA256 = "1" * 64
DLL_SHA256 = "2" * 64
ACCOUNT_HASH = "3" * 64


@unittest.skipUnless(os.name == "nt", "Windows DPAPI test")
class DpapiKeyringTests(unittest.TestCase):
    def test_dpapi_round_trip_and_tamper_rejection(self) -> None:
        ciphertext = protect_current_user(SYNTHETIC_KEY)
        try:
            plaintext = unprotect_current_user(ciphertext)
            try:
                self.assertEqual(plaintext, SYNTHETIC_KEY)
            finally:
                clear_mutable(plaintext)
            ciphertext[len(ciphertext) // 2] ^= 0x01
            with self.assertRaisesRegex(KeyringError, "DPAPI"):
                unprotect_current_user(ciphertext)
        finally:
            clear_mutable(ciphertext)

    def test_atomic_keyring_write_replace_and_acl(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "keyring.json.dpapi"
            metadata = save_keyring(
                path,
                SYNTHETIC_KEY,
                client_version="synthetic",
                exe_sha256=EXE_SHA256,
                dll_sha256=DLL_SHA256,
                account_locator_hash=ACCOUNT_HASH,
                key_epoch_id="epoch-synthetic-1",
                validated_snapshot_id="snapshot-synthetic",
            )
            self.assertEqual(metadata.protection, "windows-dpapi-current-user")
            serialized = path.read_bytes()
            self.assertNotIn(bytes(SYNTHETIC_KEY), serialized)
            self.assertNotIn(SYNTHETIC_KEY.hex().encode("ascii"), serialized)
            loaded_metadata, loaded = load_keyring(path)
            try:
                self.assertEqual(loaded, SYNTHETIC_KEY)
                self.assertEqual(loaded_metadata.key_epoch_id, "epoch-synthetic-1")
            finally:
                clear_mutable(loaded)
            with self.assertRaisesRegex(KeyringError, "已存在"):
                save_keyring(
                    path,
                    SYNTHETIC_KEY,
                    client_version="synthetic",
                    exe_sha256=EXE_SHA256,
                    dll_sha256=DLL_SHA256,
                    account_locator_hash=ACCOUNT_HASH,
                    key_epoch_id="epoch-synthetic-1",
                    validated_snapshot_id="snapshot-synthetic",
                )

            replacement = bytearray(b"abcdef0123456789abcdef0123456789")
            try:
                save_keyring(
                    path,
                    replacement,
                    client_version="synthetic",
                    exe_sha256=EXE_SHA256,
                    dll_sha256=DLL_SHA256,
                    account_locator_hash=ACCOUNT_HASH,
                    key_epoch_id="epoch-synthetic-2",
                    validated_snapshot_id="snapshot-synthetic",
                    replace_existing=True,
                )
                replaced_metadata, replaced = load_keyring(path)
                try:
                    self.assertEqual(replaced, replacement)
                    self.assertEqual(
                        replaced_metadata.key_epoch_id,
                        "epoch-synthetic-2",
                    )
                finally:
                    clear_mutable(replaced)
            finally:
                clear_mutable(replacement)

            command = [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                (
                    "$acl=[System.IO.File]::GetAccessControl("
                    "$env:KEYRING_ACL_TEST_PATH);"
                    "$acl.Access | Select-Object "
                    "@{Name='sid';Expression={"
                    "$_.IdentityReference.Translate("
                    "[System.Security.Principal.SecurityIdentifier]).Value"
                    "}},IsInherited | ConvertTo-Json -Compress"
                ),
            ]
            environment = os.environ.copy()
            environment["KEYRING_ACL_TEST_PATH"] = str(path)
            result = subprocess.run(
                command,
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
                env=environment,
            )
            acl_records = json.loads(result.stdout)
            if isinstance(acl_records, dict):
                acl_records = [acl_records]
            self.assertEqual(
                {
                    f"{record['sid']}|{record['IsInherited']}"
                    for record in acl_records
                },
                {
                    f"{_current_user_sid()}|False",
                    "S-1-5-18|False",
                },
            )

    def test_keyring_ciphertext_tamper_fails_without_secret_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "keyring.json.dpapi"
            save_keyring(
                path,
                SYNTHETIC_KEY,
                client_version="synthetic",
                exe_sha256=EXE_SHA256,
                dll_sha256=DLL_SHA256,
                account_locator_hash=ACCOUNT_HASH,
                key_epoch_id="epoch-synthetic",
                validated_snapshot_id="snapshot-synthetic",
            )
            outer = json.loads(path.read_text(encoding="utf-8"))
            ciphertext = bytearray(base64.b64decode(outer["ciphertext"]))
            ciphertext[-1] ^= 0x01
            outer["ciphertext"] = base64.b64encode(ciphertext).decode("ascii")
            path.write_text(
                json.dumps(outer, sort_keys=True),
                encoding="utf-8",
            )

            with self.assertRaises(KeyringError) as raised:
                load_keyring(path)
            self.assertNotIn(SYNTHETIC_KEY.hex(), str(raised.exception))

    def test_load_rejects_acl_drift_before_dpapi_unprotect(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "keyring.json.dpapi"
            save_keyring(
                path,
                SYNTHETIC_KEY,
                client_version="synthetic",
                exe_sha256=EXE_SHA256,
                dll_sha256=DLL_SHA256,
                account_locator_hash=ACCOUNT_HASH,
                key_epoch_id="epoch-synthetic",
                validated_snapshot_id="snapshot-synthetic",
            )
            result = subprocess.run(
                [
                    "icacls.exe",
                    str(path),
                    "/grant",
                    "*S-1-5-32-545:(R)",
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0)

            with mock.patch.object(
                keyring_module,
                "unprotect_current_user",
            ) as unprotect:
                with self.assertRaisesRegex(
                    KeyringError,
                    "ACL",
                ):
                    load_keyring(path)
            unprotect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
