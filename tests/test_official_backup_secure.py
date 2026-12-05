from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sqlcipher3 import dbapi2 as sqlcipher

from wechat_archive.experiments.official_backup_key import (
    MutableSecret,
    ProcessTarget,
    REVIEWED_DLL_SHA256,
    REVIEWED_EXE_SHA256,
    ScanCounters,
)
from wechat_archive.experiments.official_backup_secure import (
    KEYRING_ARTIFACT_KIND,
    SCHEMA_ARTIFACT_KIND,
    OfficialBackupSecureError,
    _read_schema_only,
    acquire_official_backup_keyring,
    create_official_backup_schema,
    verify_and_publish_official_backup_keyring,
    verify_and_publish_official_backup_schema,
    verify_published_official_backup_secure_artifact,
)
from wechat_archive.sources.official_backup import (
    create_official_backup_intake,
    verify_and_publish_official_backup_intake,
)


PASSPHRASE = b"0123456789abcdef0123456789abcdef"
SOURCE_ID = "official-backup-source-secure-synthetic"
INTAKE_ID = "official-backup-intake-secure-synthetic"
KEYRING_ID = "official-backup-keyring-secure-synthetic"
SCHEMA_ID = "official-backup-schema-secure-synthetic"
COMMIT = "b" * 40


def configure_legacy(connection: object, passphrase: bytes) -> None:
    text = passphrase.decode("ascii")
    connection.execute(f"PRAGMA key = '{text}'")
    connection.execute("PRAGMA kdf_iter = 64000")
    connection.execute("PRAGMA cipher_page_size = 4096")
    connection.execute("PRAGMA cipher_hmac_algorithm = HMAC_SHA1")
    connection.execute("PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA1")


def publish_encrypted_intake(root: Path) -> tuple[Path, str]:
    source = root / "source"
    output = root / "intake"
    source.mkdir()
    database = source / "Backup.db"
    connection = sqlcipher.connect(database)
    configure_legacy(connection, PASSPHRASE)
    connection.execute(
        "CREATE TABLE proof ("
        "id INTEGER PRIMARY KEY,"
        "public_label TEXT NOT NULL DEFAULT 'not-exported'"
        ")"
    )
    connection.execute(
        "INSERT INTO proof(public_label) VALUES ('private-row-value')"
    )
    connection.commit()
    connection.close()
    create_official_backup_intake(
        source_root=source,
        output_root=output,
        source_id=SOURCE_ID,
        intake_id=INTAKE_ID,
        operation_id="wp31-secure-intake-create",
        code_commit=COMMIT,
        rate_limit_mib_per_second=64,
        process_counter=lambda: 0,
    )
    evidence = verify_and_publish_official_backup_intake(
        source_root=source,
        output_root=output,
        source_id=SOURCE_ID,
        intake_id=INTAKE_ID,
        operation_id="wp31-secure-intake-verify",
        code_commit=COMMIT,
        process_counter=lambda: 0,
    )
    return output / "derived" / INTAKE_ID, evidence["manifest_sha256"]


def fake_acquirer(
    targets: tuple[ProcessTarget, ...],
    _page: bytes | bytearray,
    counters: ScanCounters,
) -> MutableSecret:
    counters.processes = len(targets)
    counters.regions = 1
    counters.enumerated_private_bytes = 4096
    counters.bytes_read = 4096
    counters.hex_records = 1
    counters.oracle_candidates = 1
    counters.verified_matches = 1
    return MutableSecret(bytearray(PASSPHRASE))


class OfficialBackupSecureTests(unittest.TestCase):
    def _acquire(
        self,
        root: Path,
    ) -> tuple[Path, str, Path, Path, Path]:
        intake, manifest = publish_encrypted_intake(root)
        output = root / "key-output"
        exe = root / "Weixin.exe"
        dll = root / "Weixin.dll"
        exe.write_bytes(b"synthetic exe")
        dll.write_bytes(b"synthetic dll")
        with (
            mock.patch(
                "wechat_archive.experiments.official_backup_secure."
                "_validate_fixed_binaries",
                return_value=(exe, dll),
            ),
            mock.patch(
                "wechat_archive.experiments.official_backup_secure."
                "protect_current_user",
                return_value=bytearray(b"sealed"),
            ),
            mock.patch(
                "wechat_archive.experiments.official_backup_secure."
                "unprotect_current_user",
                side_effect=lambda _ciphertext: bytearray(PASSPHRASE),
            ),
            mock.patch(
                "wechat_archive.experiments.official_backup_secure."
                "restrict_file_acl"
            ),
            mock.patch(
                "wechat_archive.experiments.official_backup_secure."
                "audit_file_acl",
                return_value={"allowed_sid_count": 2},
            ),
        ):
            acquire_official_backup_keyring(
                intake_root=intake,
                output_root=output,
                source_id=SOURCE_ID,
                intake_id=INTAKE_ID,
                intake_manifest_sha256=manifest,
                keyring_id=KEYRING_ID,
                operation_id="wp31-k4-secure-acquire",
                code_commit=COMMIT,
                client_version="4.1.11.55",
                exe_path=exe,
                dll_path=dll,
                expected_exe_sha256=REVIEWED_EXE_SHA256,
                expected_dll_sha256=REVIEWED_DLL_SHA256,
                target_provider=lambda _exe: (ProcessTarget(123, 4096),),
                key_acquirer=fake_acquirer,
            )
        keyring_path = output / "secrets" / f"{KEYRING_ID}.json.dpapi"
        return intake, manifest, output, keyring_path, exe

    def _dpapi_mocks(self) -> tuple[mock._patch, ...]:
        return (
            mock.patch(
                "wechat_archive.experiments.official_backup_secure."
                "unprotect_current_user",
                side_effect=lambda _ciphertext: bytearray(PASSPHRASE),
            ),
            mock.patch(
                "wechat_archive.experiments.official_backup_secure."
                "audit_file_acl",
                return_value={"allowed_sid_count": 2},
            ),
        )

    def test_keyring_is_dpapi_only_and_independently_published(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            intake, manifest, output, keyring_path, exe = self._acquire(root)
            report_path = (
                output / "staging" / KEYRING_ID / "keyring-report.json"
            )
            public_text = report_path.read_text(encoding="utf-8")
            self.assertNotIn(PASSPHRASE.decode("ascii"), public_text)
            self.assertNotIn("ciphertext", public_text)
            self.assertFalse(
                (output / "staging" / KEYRING_ID / "COMPLETE").exists()
            )
            dpapi, acl = self._dpapi_mocks()
            with (
                dpapi,
                acl,
                mock.patch(
                    "wechat_archive.experiments.official_backup_secure."
                    "_validate_fixed_binaries",
                    return_value=(exe, root / "Weixin.dll"),
                ),
            ):
                evidence = verify_and_publish_official_backup_keyring(
                    intake_root=intake,
                    output_root=output,
                    source_id=SOURCE_ID,
                    intake_id=INTAKE_ID,
                    intake_manifest_sha256=manifest,
                    keyring_id=KEYRING_ID,
                    operation_id="wp31-k4-secure-verify",
                    code_commit=COMMIT,
                    exe_path=exe,
                    dll_path=root / "Weixin.dll",
                )
            artifact = output / "derived" / KEYRING_ID
            self.assertTrue((artifact / "COMPLETE").is_file())
            verified = verify_published_official_backup_secure_artifact(
                artifact,
                artifact_kind=KEYRING_ARTIFACT_KIND,
                artifact_id=KEYRING_ID,
                expected_source_id=SOURCE_ID,
                expected_intake_id=INTAKE_ID,
                expected_intake_manifest_sha256=manifest,
                expected_keyring_id=KEYRING_ID,
                expected_manifest_sha256=evidence["manifest_sha256"],
            )
            self.assertEqual(verified["verifier_result"], "success")
            self.assertTrue(keyring_path.is_file())

    def test_schema_only_does_not_export_rows_and_verifier_recomputes(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            intake, manifest, _, keyring_path, _ = self._acquire(root)
            output = root / "schema-output"
            with self._dpapi_mocks()[0], self._dpapi_mocks()[1]:
                create_official_backup_schema(
                    intake_root=intake,
                    output_root=output,
                    source_id=SOURCE_ID,
                    intake_id=INTAKE_ID,
                    intake_manifest_sha256=manifest,
                    keyring_path=keyring_path,
                    keyring_id=KEYRING_ID,
                    schema_id=SCHEMA_ID,
                    operation_id="wp31-k5-secure-create",
                    code_commit=COMMIT,
                )
                report_path = (
                    output / "staging" / SCHEMA_ID / "schema-report.json"
                )
                public_text = report_path.read_text(encoding="utf-8")
                self.assertNotIn("private-row-value", public_text)
                self.assertNotIn("not-exported", public_text)
                report = json.loads(public_text)
                self.assertTrue(report["coverage"]["schema_read"])
                self.assertFalse(report["coverage"]["business_rows_read"])
                evidence = verify_and_publish_official_backup_schema(
                    intake_root=intake,
                    output_root=output,
                    source_id=SOURCE_ID,
                    intake_id=INTAKE_ID,
                    intake_manifest_sha256=manifest,
                    keyring_path=keyring_path,
                    keyring_id=KEYRING_ID,
                    schema_id=SCHEMA_ID,
                    operation_id="wp31-k5-secure-verify",
                    code_commit=COMMIT,
                )
            verified = verify_published_official_backup_secure_artifact(
                output / "derived" / SCHEMA_ID,
                artifact_kind=SCHEMA_ARTIFACT_KIND,
                artifact_id=SCHEMA_ID,
                expected_source_id=SOURCE_ID,
                expected_intake_id=INTAKE_ID,
                expected_intake_manifest_sha256=manifest,
                expected_keyring_id=KEYRING_ID,
                expected_manifest_sha256=evidence["manifest_sha256"],
            )
            self.assertEqual(verified["verifier_result"], "success")

    def test_schema_wrong_key_or_profile_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "wrong-profile.db"
            connection = sqlcipher.connect(database)
            connection.execute(
                "PRAGMA key = '0123456789abcdef0123456789abcdef'"
            )
            connection.execute("CREATE TABLE proof (id INTEGER)")
            connection.commit()
            connection.close()
            wrong = MutableSecret(bytearray(PASSPHRASE))
            try:
                with self.assertRaises(OfficialBackupSecureError):
                    _read_schema_only(database, wrong)
            finally:
                wrong.clear()

    def test_schema_verifier_rejects_tampering_without_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            intake, manifest, _, keyring_path, _ = self._acquire(root)
            output = root / "schema-output"
            with self._dpapi_mocks()[0], self._dpapi_mocks()[1]:
                create_official_backup_schema(
                    intake_root=intake,
                    output_root=output,
                    source_id=SOURCE_ID,
                    intake_id=INTAKE_ID,
                    intake_manifest_sha256=manifest,
                    keyring_path=keyring_path,
                    keyring_id=KEYRING_ID,
                    schema_id=SCHEMA_ID,
                    operation_id="wp31-k5-tamper-create",
                    code_commit=COMMIT,
                )
                report_path = (
                    output / "staging" / SCHEMA_ID / "schema-report.json"
                )
                report = json.loads(report_path.read_text(encoding="utf-8"))
                report["schema"]["objects"][0]["name"] = "tampered"
                report_path.write_text(
                    json.dumps(
                        report,
                        sort_keys=True,
                        separators=(",", ":"),
                    ),
                    encoding="utf-8",
                )
                with self.assertRaises(OfficialBackupSecureError):
                    verify_and_publish_official_backup_schema(
                        intake_root=intake,
                        output_root=output,
                        source_id=SOURCE_ID,
                        intake_id=INTAKE_ID,
                        intake_manifest_sha256=manifest,
                        keyring_path=keyring_path,
                        keyring_id=KEYRING_ID,
                        schema_id=SCHEMA_ID,
                        operation_id="wp31-k5-tamper-verify",
                        code_commit=COMMIT,
                    )
            self.assertFalse(
                (output / "staging" / SCHEMA_ID / "COMPLETE").exists()
            )


if __name__ == "__main__":
    unittest.main()
