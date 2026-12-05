from __future__ import annotations

import argparse
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wechat_archive.cli import (
    _activatable_archive_version_id,
    _run_verify,
    main,
)
from wechat_archive.config import ArchiveConfig, ConfigError, load_config


class ConfigTests(unittest.TestCase):
    def test_activation_accepts_semantic_and_official_query_versions(
        self,
    ) -> None:
        for artifact_id in (
            "archive-version-semantic-synthetic",
            "official-backup-query-projection-synthetic",
        ):
            self.assertEqual(
                _activatable_archive_version_id(artifact_id),
                artifact_id,
            )
        for artifact_id in (
            "archive-version-synthetic",
            "official-backup-query-projection-",
        ):
            with self.assertRaises(argparse.ArgumentTypeError):
                _activatable_archive_version_id(artifact_id)

    def test_loads_only_non_secret_configuration(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            workspace = root / "workspace"
            env_file = root / ".env.local"
            env_file.write_text(
                "\n".join(
                    (
                        f"WECHAT_ARCHIVE_WORKSPACE={workspace}",
                        "WECHAT_CLIENT_VERSION=synthetic",
                        f"WECHAT_EXE_PATH={root / 'Weixin.exe'}",
                        f"WECHAT_DLL_PATH={root / 'Weixin.dll'}",
                        (
                            "WECHAT_KEYRING_PATH="
                            f"{workspace / 'secrets' / 'keyring.json.dpapi'}"
                        ),
                    )
                ),
                encoding="utf-8",
            )

            config = load_config(env_file=env_file, environ={})

            self.assertEqual(config.workspace, workspace)
            self.assertEqual(
                config.keyring_path,
                workspace / "secrets" / "keyring.json.dpapi",
            )

    def test_rejects_unknown_or_secret_configuration_keys(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            env_file = Path(temporary) / ".env.local"
            env_file.write_text(
                "WECHAT_ARCHIVE_KEY=must-not-be-configured\n",
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError):
                load_config(env_file=env_file, environ={})


class CliTests(unittest.TestCase):
    def _config(self, root: Path) -> ArchiveConfig:
        workspace = root / "workspace"
        return ArchiveConfig(
            workspace=workspace,
            client_version="synthetic",
            exe_path=root / "Weixin.exe",
            dll_path=root / "Weixin.dll",
            keyring_path=workspace / "secrets" / "keyring.json.dpapi",
        )

    def test_snapshot_dispatches_without_key_argument(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = self._config(root)
            published = config.snapshots_root / "pc-local-full-synthetic"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._run_snapshot",
                    return_value=f"snapshot_id={published.name}",
                ) as run,
            ):
                result = main(["snapshot"])
            self.assertEqual(result, 0)
            run.assert_called_once_with(config, None, None)

    def test_official_backup_intake_dispatches_explicit_bindings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = self._config(root)
            source = root / "explicit-source"
            output = root / "explicit-output"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._run_official_backup_intake",
                    return_value=(
                        "source_id=official-backup-source-synthetic "
                        "intake_id=official-backup-intake-synthetic"
                    ),
                ) as run,
            ):
                result = main(
                    [
                        "official-backup-intake",
                        "official-backup-source-synthetic",
                        "official-backup-intake-synthetic",
                        "--source-root",
                        str(source),
                        "--output-root",
                        str(output),
                        "--operation-id",
                        "wp31-synthetic-intake",
                        "--io-rate-limit-mib-per-second",
                        "8",
                    ]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                config,
                "official-backup-source-synthetic",
                "official-backup-intake-synthetic",
                source_root=source,
                output_root=output,
                operation_id="wp31-synthetic-intake",
                io_rate_limit_mib_per_second=8,
            )

    def test_official_backup_verify_dispatches_explicit_bindings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = self._config(root)
            source = root / "explicit-source"
            output = root / "explicit-output"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._run_verify",
                    return_value=(
                        "artifact_kind=official-backup-intake "
                        "artifact_id=official-backup-intake-synthetic"
                    ),
                ) as run,
            ):
                result = main(
                    [
                        "verify",
                        "official-backup-intake",
                        "official-backup-intake-synthetic",
                        "--source-id",
                        "official-backup-source-synthetic",
                        "--source-root",
                        str(source),
                        "--output-root",
                        str(output),
                        "--operation-id",
                        "wp31-synthetic-verify",
                    ]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                config,
                "official-backup-intake",
                "official-backup-intake-synthetic",
                source_id="official-backup-source-synthetic",
                source_root=source,
                output_root=output,
                operation_id="wp31-synthetic-verify",
                intake_root=None,
                intake_id=None,
                intake_manifest_sha256=None,
                exe_path=None,
                dll_path=None,
                keyring_id=None,
                keyring_path=None,
                schema_id=None,
                schema_root=None,
                schema_manifest_sha256=None,
                d1_root=None,
                d1_id=None,
                d1_manifest_sha256=None,
                d2_root=None,
                d2_id=None,
                d2_manifest_sha256=None,
                d2_creator_operation_id=None,
                d2_verifier_operation_id=None,
                creator_operation_id=None,
            )

    def test_official_backup_key_observe_dispatches_exact_bindings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = self._config(root)
            intake = root / "intake"
            output = root / "output"
            exe = root / "Weixin.exe"
            dll = root / "Weixin.dll"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._run_official_backup_key_observe",
                    return_value=(
                        "observation_id="
                        "official-backup-key-observation-synthetic"
                    ),
                ) as run,
            ):
                result = main(
                    [
                        "official-backup-key-observe",
                        "official-backup-source-synthetic",
                        "official-backup-intake-synthetic",
                        "official-backup-key-observation-synthetic",
                        "--intake-root",
                        str(intake),
                        "--output-root",
                        str(output),
                        "--intake-manifest-sha256",
                        "a" * 64,
                        "--operation-id",
                        "wp31-k3-synthetic-observe",
                        "--client-version",
                        "4.1.11.55",
                        "--exe-path",
                        str(exe),
                        "--dll-path",
                        str(dll),
                        "--expected-exe-sha256",
                        "b" * 64,
                        "--expected-dll-sha256",
                        "c" * 64,
                    ]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                "official-backup-source-synthetic",
                "official-backup-intake-synthetic",
                "official-backup-key-observation-synthetic",
                intake_root=intake,
                output_root=output,
                intake_manifest_sha256="a" * 64,
                operation_id="wp31-k3-synthetic-observe",
                client_version="4.1.11.55",
                exe_path=exe,
                dll_path=dll,
                expected_exe_sha256="b" * 64,
                expected_dll_sha256="c" * 64,
            )

    def test_official_backup_key_verify_dispatches_exact_bindings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = self._config(root)
            intake = root / "intake"
            output = root / "output"
            exe = root / "Weixin.exe"
            dll = root / "Weixin.dll"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._run_verify",
                    return_value=(
                        "artifact_kind="
                        "official-backup-key-observation"
                    ),
                ) as run,
            ):
                result = main(
                    [
                        "verify",
                        "official-backup-key-observation",
                        "official-backup-key-observation-synthetic",
                        "--source-id",
                        "official-backup-source-synthetic",
                        "--intake-id",
                        "official-backup-intake-synthetic",
                        "--intake-root",
                        str(intake),
                        "--output-root",
                        str(output),
                        "--intake-manifest-sha256",
                        "a" * 64,
                        "--operation-id",
                        "wp31-k3-synthetic-verify",
                        "--exe-path",
                        str(exe),
                        "--dll-path",
                        str(dll),
                    ]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                config,
                "official-backup-key-observation",
                "official-backup-key-observation-synthetic",
                source_id="official-backup-source-synthetic",
                source_root=None,
                output_root=output,
                operation_id="wp31-k3-synthetic-verify",
                intake_root=intake,
                intake_id="official-backup-intake-synthetic",
                intake_manifest_sha256="a" * 64,
                exe_path=exe,
                dll_path=dll,
                keyring_id=None,
                keyring_path=None,
                schema_id=None,
                schema_root=None,
                schema_manifest_sha256=None,
                d1_root=None,
                d1_id=None,
                d1_manifest_sha256=None,
                d2_root=None,
                d2_id=None,
                d2_manifest_sha256=None,
                d2_creator_operation_id=None,
                d2_verifier_operation_id=None,
                creator_operation_id=None,
            )

    def test_official_backup_keyring_dispatches_exact_bindings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = self._config(root)
            intake = root / "intake"
            output = root / "output"
            exe = root / "Weixin.exe"
            dll = root / "Weixin.dll"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._run_official_backup_keyring",
                    return_value=(
                        "keyring_id="
                        "official-backup-keyring-synthetic"
                    ),
                ) as run,
            ):
                result = main(
                    [
                        "official-backup-keyring",
                        "official-backup-source-synthetic",
                        "official-backup-intake-synthetic",
                        "official-backup-keyring-synthetic",
                        "--intake-root",
                        str(intake),
                        "--output-root",
                        str(output),
                        "--intake-manifest-sha256",
                        "a" * 64,
                        "--operation-id",
                        "wp31-k4-synthetic-acquire",
                        "--client-version",
                        "4.1.11.55",
                        "--exe-path",
                        str(exe),
                        "--dll-path",
                        str(dll),
                        "--expected-exe-sha256",
                        "b" * 64,
                        "--expected-dll-sha256",
                        "c" * 64,
                    ]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                "official-backup-source-synthetic",
                "official-backup-intake-synthetic",
                "official-backup-keyring-synthetic",
                intake_root=intake,
                output_root=output,
                intake_manifest_sha256="a" * 64,
                operation_id="wp31-k4-synthetic-acquire",
                client_version="4.1.11.55",
                exe_path=exe,
                dll_path=dll,
                expected_exe_sha256="b" * 64,
                expected_dll_sha256="c" * 64,
            )

    def test_official_backup_schema_dispatches_exact_bindings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = self._config(root)
            intake = root / "intake"
            output = root / "output"
            keyring = root / "keyring.json.dpapi"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._run_official_backup_schema",
                    return_value=(
                        "schema_artifact_id="
                        "official-backup-schema-synthetic"
                    ),
                ) as run,
            ):
                result = main(
                    [
                        "official-backup-schema",
                        "official-backup-source-synthetic",
                        "official-backup-intake-synthetic",
                        "official-backup-schema-synthetic",
                        "--intake-root",
                        str(intake),
                        "--output-root",
                        str(output),
                        "--intake-manifest-sha256",
                        "a" * 64,
                        "--keyring-id",
                        "official-backup-keyring-synthetic",
                        "--keyring-path",
                        str(keyring),
                        "--operation-id",
                        "wp31-k5-synthetic-create",
                    ]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                "official-backup-source-synthetic",
                "official-backup-intake-synthetic",
                "official-backup-schema-synthetic",
                intake_root=intake,
                output_root=output,
                intake_manifest_sha256="a" * 64,
                keyring_id="official-backup-keyring-synthetic",
                keyring_path=keyring,
                operation_id="wp31-k5-synthetic-create",
            )

    def test_official_backup_e1_dispatches_all_exact_bindings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = self._config(root)
            source = root / "source"
            intake = root / "intake"
            output = root / "output"
            keyring = root / "keyring.json.dpapi"
            schema = root / "schema"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli."
                    "_run_official_backup_e1_sample",
                    return_value=(
                        "e1_artifact_id="
                        "official-backup-e1-sample-synthetic"
                    ),
                ) as run,
            ):
                result = main(
                    [
                        "official-backup-e1-sample",
                        "official-backup-source-synthetic",
                        "official-backup-intake-synthetic",
                        "official-backup-e1-sample-synthetic",
                        "--source-root",
                        str(source),
                        "--intake-root",
                        str(intake),
                        "--output-root",
                        str(output),
                        "--intake-manifest-sha256",
                        "a" * 64,
                        "--keyring-id",
                        "official-backup-keyring-synthetic",
                        "--keyring-path",
                        str(keyring),
                        "--schema-id",
                        "official-backup-schema-synthetic",
                        "--schema-root",
                        str(schema),
                        "--schema-manifest-sha256",
                        "b" * 64,
                        "--operation-id",
                        "wp31-e1-synthetic-create",
                    ]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                config,
                "official-backup-source-synthetic",
                "official-backup-intake-synthetic",
                "official-backup-e1-sample-synthetic",
                source_root=source,
                intake_root=intake,
                output_root=output,
                intake_manifest_sha256="a" * 64,
                keyring_id="official-backup-keyring-synthetic",
                keyring_path=keyring,
                schema_id="official-backup-schema-synthetic",
                schema_root=schema,
                schema_manifest_sha256="b" * 64,
                operation_id="wp31-e1-synthetic-create",
            )

    def test_official_backup_e1_verify_dispatches_exact_bindings(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = self._config(root)
            intake = root / "intake"
            output = root / "output"
            keyring = root / "keyring.json.dpapi"
            schema = root / "schema"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._run_verify",
                    return_value=(
                        "artifact_kind=official-backup-e1-sample"
                    ),
                ) as run,
            ):
                result = main(
                    [
                        "verify",
                        "official-backup-e1-sample",
                        "official-backup-e1-sample-synthetic",
                        "--source-id",
                        "official-backup-source-synthetic",
                        "--intake-id",
                        "official-backup-intake-synthetic",
                        "--intake-root",
                        str(intake),
                        "--output-root",
                        str(output),
                        "--intake-manifest-sha256",
                        "a" * 64,
                        "--keyring-id",
                        "official-backup-keyring-synthetic",
                        "--keyring-path",
                        str(keyring),
                        "--schema-id",
                        "official-backup-schema-synthetic",
                        "--schema-root",
                        str(schema),
                        "--schema-manifest-sha256",
                        "b" * 64,
                        "--operation-id",
                        "wp31-e1-synthetic-verify",
                    ]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                config,
                "official-backup-e1-sample",
                "official-backup-e1-sample-synthetic",
                source_id="official-backup-source-synthetic",
                source_root=None,
                output_root=output,
                operation_id="wp31-e1-synthetic-verify",
                intake_root=intake,
                intake_id="official-backup-intake-synthetic",
                intake_manifest_sha256="a" * 64,
                exe_path=None,
                dll_path=None,
                keyring_id="official-backup-keyring-synthetic",
                keyring_path=keyring,
                schema_id="official-backup-schema-synthetic",
                schema_root=schema,
                schema_manifest_sha256="b" * 64,
                d1_root=None,
                d1_id=None,
                d1_manifest_sha256=None,
                d2_root=None,
                d2_id=None,
                d2_manifest_sha256=None,
                d2_creator_operation_id=None,
                d2_verifier_operation_id=None,
                creator_operation_id=None,
            )

    def test_official_backup_e1_d1_dispatches_without_source_root(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = self._config(root)
            intake = root / "intake"
            output = root / "output"
            keyring = root / "keyring.json.dpapi"
            schema = root / "schema"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli."
                    "_run_official_backup_e1_locator_oracle",
                    return_value=(
                        "oracle_artifact_id="
                        "official-backup-e1-locator-oracle-synthetic"
                    ),
                ) as run,
            ):
                result = main(
                    [
                        "official-backup-e1-locator-oracle",
                        "official-backup-source-synthetic",
                        "official-backup-intake-synthetic",
                        (
                            "official-backup-e1-locator-oracle-"
                            "synthetic"
                        ),
                        "--intake-root",
                        str(intake),
                        "--output-root",
                        str(output),
                        "--intake-manifest-sha256",
                        "a" * 64,
                        "--keyring-id",
                        "official-backup-keyring-synthetic",
                        "--keyring-path",
                        str(keyring),
                        "--schema-id",
                        "official-backup-schema-synthetic",
                        "--schema-root",
                        str(schema),
                        "--schema-manifest-sha256",
                        "b" * 64,
                        "--operation-id",
                        "wp31-e1-d1-synthetic-create",
                    ]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                config,
                "official-backup-source-synthetic",
                "official-backup-intake-synthetic",
                "official-backup-e1-locator-oracle-synthetic",
                intake_root=intake,
                output_root=output,
                intake_manifest_sha256="a" * 64,
                keyring_id="official-backup-keyring-synthetic",
                keyring_path=keyring,
                schema_id="official-backup-schema-synthetic",
                schema_root=schema,
                schema_manifest_sha256="b" * 64,
                operation_id="wp31-e1-d1-synthetic-create",
            )

    def test_official_backup_e1_d1_verify_dispatches_exact_bindings(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = self._config(root)
            intake = root / "intake"
            output = root / "output"
            keyring = root / "keyring.json.dpapi"
            schema = root / "schema"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._run_verify",
                    return_value=(
                        "artifact_kind="
                        "official-backup-e1-locator-oracle"
                    ),
                ) as run,
            ):
                result = main(
                    [
                        "verify",
                        "official-backup-e1-locator-oracle",
                        (
                            "official-backup-e1-locator-oracle-"
                            "synthetic"
                        ),
                        "--source-id",
                        "official-backup-source-synthetic",
                        "--intake-id",
                        "official-backup-intake-synthetic",
                        "--intake-root",
                        str(intake),
                        "--output-root",
                        str(output),
                        "--intake-manifest-sha256",
                        "a" * 64,
                        "--keyring-id",
                        "official-backup-keyring-synthetic",
                        "--keyring-path",
                        str(keyring),
                        "--schema-id",
                        "official-backup-schema-synthetic",
                        "--schema-root",
                        str(schema),
                        "--schema-manifest-sha256",
                        "b" * 64,
                        "--operation-id",
                        "wp31-e1-d1-synthetic-verify",
                    ]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                config,
                "official-backup-e1-locator-oracle",
                "official-backup-e1-locator-oracle-synthetic",
                source_id="official-backup-source-synthetic",
                source_root=None,
                output_root=output,
                operation_id="wp31-e1-d1-synthetic-verify",
                intake_root=intake,
                intake_id="official-backup-intake-synthetic",
                intake_manifest_sha256="a" * 64,
                exe_path=None,
                dll_path=None,
                keyring_id="official-backup-keyring-synthetic",
                keyring_path=keyring,
                schema_id="official-backup-schema-synthetic",
                schema_root=schema,
                schema_manifest_sha256="b" * 64,
                d1_root=None,
                d1_id=None,
                d1_manifest_sha256=None,
                d2_root=None,
                d2_id=None,
                d2_manifest_sha256=None,
                d2_creator_operation_id=None,
                d2_verifier_operation_id=None,
                creator_operation_id=None,
            )

    def test_official_backup_e2_d2_dispatches_exact_bindings(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = self._config(root)
            intake = root / "intake"
            output = root / "output"
            keyring = root / "keyring.json.dpapi"
            schema = root / "schema"
            d1_root = root / "d1"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli."
                    "_run_official_backup_e2_locator_topology",
                    return_value=(
                        "topology_artifact_id="
                        "official-backup-e2-locator-topology-synthetic"
                    ),
                ) as run,
            ):
                result = main(
                    [
                        "official-backup-e2-locator-topology",
                        "official-backup-source-synthetic",
                        "official-backup-intake-synthetic",
                        (
                            "official-backup-e2-locator-topology-"
                            "synthetic"
                        ),
                        "--intake-root",
                        str(intake),
                        "--output-root",
                        str(output),
                        "--intake-manifest-sha256",
                        "a" * 64,
                        "--keyring-id",
                        "official-backup-keyring-synthetic",
                        "--keyring-path",
                        str(keyring),
                        "--schema-id",
                        "official-backup-schema-synthetic",
                        "--schema-root",
                        str(schema),
                        "--schema-manifest-sha256",
                        "b" * 64,
                        "--d1-root",
                        str(d1_root),
                        "--d1-id",
                        "official-backup-e1-locator-oracle-synthetic",
                        "--d1-manifest-sha256",
                        "c" * 64,
                        "--operation-id",
                        "wp31-e2-d2-synthetic-create",
                    ]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                config,
                "official-backup-source-synthetic",
                "official-backup-intake-synthetic",
                "official-backup-e2-locator-topology-synthetic",
                intake_root=intake,
                output_root=output,
                intake_manifest_sha256="a" * 64,
                keyring_id="official-backup-keyring-synthetic",
                keyring_path=keyring,
                schema_id="official-backup-schema-synthetic",
                schema_root=schema,
                schema_manifest_sha256="b" * 64,
                d1_root=d1_root,
                d1_id="official-backup-e1-locator-oracle-synthetic",
                d1_manifest_sha256="c" * 64,
                operation_id="wp31-e2-d2-synthetic-create",
            )

    def test_official_backup_e2_d2_verify_dispatches_bindings(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = self._config(root)
            intake = root / "intake"
            output = root / "output"
            keyring = root / "keyring.json.dpapi"
            schema = root / "schema"
            d1_root = root / "d1"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._run_verify",
                    return_value=(
                        "artifact_kind="
                        "official-backup-e2-locator-topology"
                    ),
                ) as run,
            ):
                result = main(
                    [
                        "verify",
                        "official-backup-e2-locator-topology",
                        (
                            "official-backup-e2-locator-topology-"
                            "synthetic"
                        ),
                        "--source-id",
                        "official-backup-source-synthetic",
                        "--intake-id",
                        "official-backup-intake-synthetic",
                        "--intake-root",
                        str(intake),
                        "--output-root",
                        str(output),
                        "--intake-manifest-sha256",
                        "a" * 64,
                        "--keyring-id",
                        "official-backup-keyring-synthetic",
                        "--keyring-path",
                        str(keyring),
                        "--schema-id",
                        "official-backup-schema-synthetic",
                        "--schema-root",
                        str(schema),
                        "--schema-manifest-sha256",
                        "b" * 64,
                        "--d1-root",
                        str(d1_root),
                        "--d1-id",
                        "official-backup-e1-locator-oracle-synthetic",
                        "--d1-manifest-sha256",
                        "c" * 64,
                        "--creator-operation-id",
                        "wp31-e2-d2-synthetic-create",
                        "--operation-id",
                        "wp31-e2-d2-synthetic-verify",
                    ]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                config,
                "official-backup-e2-locator-topology",
                "official-backup-e2-locator-topology-synthetic",
                source_id="official-backup-source-synthetic",
                source_root=None,
                output_root=output,
                operation_id="wp31-e2-d2-synthetic-verify",
                intake_root=intake,
                intake_id="official-backup-intake-synthetic",
                intake_manifest_sha256="a" * 64,
                exe_path=None,
                dll_path=None,
                keyring_id="official-backup-keyring-synthetic",
                keyring_path=keyring,
                schema_id="official-backup-schema-synthetic",
                schema_root=schema,
                schema_manifest_sha256="b" * 64,
                d1_root=d1_root,
                d1_id="official-backup-e1-locator-oracle-synthetic",
                d1_manifest_sha256="c" * 64,
                d2_root=None,
                d2_id=None,
                d2_manifest_sha256=None,
                d2_creator_operation_id=None,
                d2_verifier_operation_id=None,
                creator_operation_id="wp31-e2-d2-synthetic-create",
            )

    def test_official_backup_e2_d2_verifier_rejects_source_root(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaisesRegex(
                ConfigError,
                "does not accept source-root",
            ):
                _run_verify(
                    self._config(root),
                    "official-backup-e2-locator-topology",
                    "official-backup-e2-locator-topology-synthetic",
                    source_id="official-backup-source-synthetic",
                    source_root=root / "source",
                )

    def test_official_backup_e2_p1_dispatches_exact_bindings(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = self._config(root)
            paths = {
                name: root / name
                for name in (
                    "source",
                    "intake",
                    "output",
                    "keyring",
                    "schema",
                    "d2",
                )
            }
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli."
                    "_run_official_backup_e2_text_format_sample",
                    return_value=(
                        "p1_artifact_id="
                        "official-backup-e2-text-format-sample-synthetic"
                    ),
                ) as run,
            ):
                result = main(
                    [
                        "official-backup-e2-text-format-sample",
                        "official-backup-source-synthetic",
                        "official-backup-intake-synthetic",
                        (
                            "official-backup-e2-text-format-sample-"
                            "synthetic"
                        ),
                        "--source-root",
                        str(paths["source"]),
                        "--intake-root",
                        str(paths["intake"]),
                        "--output-root",
                        str(paths["output"]),
                        "--intake-manifest-sha256",
                        "a" * 64,
                        "--keyring-id",
                        "official-backup-keyring-synthetic",
                        "--keyring-path",
                        str(paths["keyring"]),
                        "--schema-id",
                        "official-backup-schema-synthetic",
                        "--schema-root",
                        str(paths["schema"]),
                        "--schema-manifest-sha256",
                        "b" * 64,
                        "--d1-id",
                        "official-backup-e1-locator-oracle-synthetic",
                        "--d1-manifest-sha256",
                        "c" * 64,
                        "--d2-root",
                        str(paths["d2"]),
                        "--d2-id",
                        "official-backup-e2-locator-topology-synthetic",
                        "--d2-manifest-sha256",
                        "d" * 64,
                        "--d2-creator-operation-id",
                        "wp31-e2-d2-synthetic-create",
                        "--d2-verifier-operation-id",
                        "wp31-e2-d2-synthetic-verify",
                        "--operation-id",
                        "wp31-e2-p1-synthetic-create",
                    ]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                config,
                "official-backup-source-synthetic",
                "official-backup-intake-synthetic",
                "official-backup-e2-text-format-sample-synthetic",
                source_root=paths["source"],
                intake_root=paths["intake"],
                output_root=paths["output"],
                intake_manifest_sha256="a" * 64,
                keyring_id="official-backup-keyring-synthetic",
                keyring_path=paths["keyring"],
                schema_id="official-backup-schema-synthetic",
                schema_root=paths["schema"],
                schema_manifest_sha256="b" * 64,
                d1_id="official-backup-e1-locator-oracle-synthetic",
                d1_manifest_sha256="c" * 64,
                d2_root=paths["d2"],
                d2_id="official-backup-e2-locator-topology-synthetic",
                d2_manifest_sha256="d" * 64,
                d2_creator_operation_id=(
                    "wp31-e2-d2-synthetic-create"
                ),
                d2_verifier_operation_id=(
                    "wp31-e2-d2-synthetic-verify"
                ),
                operation_id="wp31-e2-p1-synthetic-create",
            )

    def test_official_backup_e2_p1_verify_is_source_free(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaisesRegex(
                ConfigError,
                "does not accept source-root",
            ):
                _run_verify(
                    self._config(root),
                    "official-backup-e2-text-format-sample",
                    "official-backup-e2-text-format-sample-synthetic",
                    source_id="official-backup-source-synthetic",
                    source_root=root / "source",
                )

    def test_official_backup_e2_p2_dispatches_exact_bindings(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = self._config(root)
            paths = {
                name: root / name
                for name in (
                    "intake",
                    "keyring",
                    "schema",
                    "d1",
                    "d2",
                    "private",
                    "state",
                    "output",
                )
            }
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli."
                    "_run_official_backup_e2_protobuf_compatibility",
                    return_value=(
                        "p2_artifact_id="
                        "official-backup-e2-protobuf-compatibility-"
                        "synthetic"
                    ),
                ) as run,
            ):
                result = main(
                    [
                        "official-backup-e2-protobuf-compatibility",
                        "official-backup-source-synthetic",
                        "official-backup-intake-synthetic",
                        (
                            "official-backup-e2-protobuf-compatibility-"
                            "synthetic"
                        ),
                        "--intake-root",
                        str(paths["intake"]),
                        "--keyring-path",
                        str(paths["keyring"]),
                        "--schema-root",
                        str(paths["schema"]),
                        "--d1-root",
                        str(paths["d1"]),
                        "--d2-root",
                        str(paths["d2"]),
                        "--p1-private-root",
                        str(paths["private"]),
                        "--p1-state-path",
                        str(paths["state"]),
                        "--output-root",
                        str(paths["output"]),
                        "--intake-manifest-sha256",
                        "a" * 64,
                        "--keyring-id",
                        "official-backup-keyring-synthetic",
                        "--schema-id",
                        "official-backup-schema-synthetic",
                        "--schema-manifest-sha256",
                        "b" * 64,
                        "--d1-id",
                        "official-backup-e1-locator-oracle-synthetic",
                        "--d1-manifest-sha256",
                        "c" * 64,
                        "--d2-id",
                        "official-backup-e2-locator-topology-synthetic",
                        "--d2-manifest-sha256",
                        "d" * 64,
                        "--d2-creator-operation-id",
                        "wp31-e2-d2-synthetic-create",
                        "--d2-verifier-operation-id",
                        "wp31-e2-d2-synthetic-verify",
                        "--p1-id",
                        "official-backup-e2-text-format-sample-synthetic",
                        "--p1-creator-operation-id",
                        "wp31-e2-p1-synthetic-create",
                        "--p1-code-commit",
                        "e" * 40,
                        "--p1-private-commitment",
                        "f" * 64,
                        "--operation-id",
                        "wp31-e2-p2-synthetic-create",
                    ]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                config,
                "official-backup-source-synthetic",
                "official-backup-intake-synthetic",
                (
                    "official-backup-e2-protobuf-compatibility-"
                    "synthetic"
                ),
                intake_root=paths["intake"],
                keyring_path=paths["keyring"],
                schema_root=paths["schema"],
                d1_root=paths["d1"],
                d2_root=paths["d2"],
                p1_private_root=paths["private"],
                p1_state_path=paths["state"],
                output_root=paths["output"],
                intake_manifest_sha256="a" * 64,
                keyring_id="official-backup-keyring-synthetic",
                schema_id="official-backup-schema-synthetic",
                schema_manifest_sha256="b" * 64,
                d1_id="official-backup-e1-locator-oracle-synthetic",
                d1_manifest_sha256="c" * 64,
                d2_id="official-backup-e2-locator-topology-synthetic",
                d2_manifest_sha256="d" * 64,
                d2_creator_operation_id=(
                    "wp31-e2-d2-synthetic-create"
                ),
                d2_verifier_operation_id=(
                    "wp31-e2-d2-synthetic-verify"
                ),
                p1_id=(
                    "official-backup-e2-text-format-sample-synthetic"
                ),
                p1_creator_operation_id=(
                    "wp31-e2-p1-synthetic-create"
                ),
                p1_code_commit="e" * 40,
                p1_private_commitment="f" * 64,
                operation_id="wp31-e2-p2-synthetic-create",
            )

    def test_official_backup_e2_p2_verifier_rejects_source_root(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaisesRegex(
                ConfigError,
                "does not accept source-root",
            ):
                _run_verify(
                    self._config(root),
                    "official-backup-e2-protobuf-compatibility",
                    (
                        "official-backup-e2-protobuf-compatibility-"
                        "synthetic"
                    ),
                    source_id="official-backup-source-synthetic",
                    source_root=root / "source",
                )

    def test_official_backup_e3_dispatches_explicit_bindings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = self._config(root)
            paths = {
                name: root / name
                for name in (
                    "source",
                    "intake",
                    "keyring",
                    "schema",
                    "p2",
                    "output",
                    "pc-query.sqlite",
                )
            }
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._run_official_backup_e3_candidate",
                    return_value=(
                        "e3_artifact_id="
                        "official-backup-e3-candidate-synthetic"
                    ),
                ) as run,
            ):
                result = main(
                    [
                        "official-backup-e3-candidate",
                        "official-backup-source-synthetic",
                        "official-backup-intake-synthetic",
                        "official-backup-e3-candidate-synthetic",
                        "--source-root",
                        str(paths["source"]),
                        "--intake-root",
                        str(paths["intake"]),
                        "--keyring-path",
                        str(paths["keyring"]),
                        "--schema-root",
                        str(paths["schema"]),
                        "--p2-root",
                        str(paths["p2"]),
                        "--output-root",
                        str(paths["output"]),
                        "--pc-query-db",
                        str(paths["pc-query.sqlite"]),
                        "--intake-manifest-sha256",
                        "a" * 64,
                        "--keyring-id",
                        "official-backup-keyring-synthetic",
                        "--schema-id",
                        "official-backup-schema-synthetic",
                        "--schema-manifest-sha256",
                        "b" * 64,
                        "--p2-id",
                        (
                            "official-backup-e2-protobuf-compatibility-"
                            "synthetic"
                        ),
                        "--p2-manifest-sha256",
                        "c" * 64,
                        "--pc-archive-version-id",
                        "archive-version-semantic-" + "d" * 32,
                        "--pc-archive-manifest-sha256",
                        "e" * 64,
                        "--operation-id",
                        "wp31-e3-synthetic-create",
                    ]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                config,
                "official-backup-source-synthetic",
                "official-backup-intake-synthetic",
                "official-backup-e3-candidate-synthetic",
                source_root=paths["source"],
                intake_root=paths["intake"],
                keyring_path=paths["keyring"],
                schema_root=paths["schema"],
                p2_root=paths["p2"],
                output_root=paths["output"],
                pc_query_db=paths["pc-query.sqlite"],
                intake_manifest_sha256="a" * 64,
                keyring_id="official-backup-keyring-synthetic",
                schema_id="official-backup-schema-synthetic",
                schema_manifest_sha256="b" * 64,
                p2_id=(
                    "official-backup-e2-protobuf-compatibility-synthetic"
                ),
                p2_manifest_sha256="c" * 64,
                pc_archive_version_id=(
                    "archive-version-semantic-" + "d" * 32
                ),
                pc_archive_manifest_sha256="e" * 64,
                operation_id="wp31-e3-synthetic-create",
            )

    def test_official_backup_e3_verifier_rejects_source_root(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaisesRegex(
                ConfigError,
                "does not accept source-root",
            ):
                _run_verify(
                    self._config(root),
                    "official-backup-e3-candidate",
                    "official-backup-e3-candidate-synthetic",
                    source_root=root / "source",
                )

    def test_official_backup_e1_d1_verifier_rejects_source_root(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaisesRegex(
                ConfigError,
                "does not accept source-root",
            ):
                _run_verify(
                    self._config(root),
                    "official-backup-e1-locator-oracle",
                    "official-backup-e1-locator-oracle-synthetic",
                    source_id="official-backup-source-synthetic",
                    source_root=root / "source",
                )

    def test_media_link_projection_dispatches_exact_bindings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._run_media_link_projection",
                    return_value=(
                        "media_link_projection_id="
                        "media-link-projection-synthetic"
                    ),
                ) as run,
            ):
                result = main(
                    [
                        "media-link-projection",
                        "verified-input-lock-synthetic",
                        "--archive-version-id",
                        "archive-version-semantic-synthetic",
                        "--archive-version-manifest-sha256",
                        "a" * 64,
                        "--operation-id",
                        "wp21-r3-synthetic",
                        "--io-rate-limit-mib-per-second",
                        "4",
                        "--variant-sample-limit",
                        "128",
                    ]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                config,
                "verified-input-lock-synthetic",
                "archive-version-semantic-synthetic",
                "a" * 64,
                "wp21-r3-synthetic",
                4,
                128,
            )

    def test_media_association_oracle_dispatches_exact_bindings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._run_media_association_oracle",
                    return_value=(
                        "artifact_id=media-association-oracle-synthetic"
                    ),
                ) as run,
            ):
                result = main(
                    [
                        "media-association-oracle",
                        "verified-input-lock-synthetic",
                        "--archive-version-id",
                        "archive-version-semantic-synthetic",
                        "--archive-version-manifest-sha256",
                        "a" * 64,
                        "--baseline-projection-id",
                        "media-link-projection-synthetic",
                        "--baseline-projection-manifest-sha256",
                        "b" * 64,
                        "--operation-id",
                        "wp21-r4-synthetic",
                        "--io-rate-limit-mib-per-second",
                        "8",
                    ]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                config,
                "verified-input-lock-synthetic",
                "archive-version-semantic-synthetic",
                "a" * 64,
                "media-link-projection-synthetic",
                "b" * 64,
                "wp21-r4-synthetic",
                8,
            )

    def test_media_association_oracle_verifier_dispatches(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._run_verify_media_association_oracle",
                    return_value=(
                        "artifact_id=media-association-oracle-synthetic"
                    ),
                ) as run,
            ):
                result = main(
                    [
                        "verify-media-association-oracle",
                        "media-association-oracle-synthetic",
                        "--io-rate-limit-mib-per-second",
                        "8",
                    ]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                config,
                "media-association-oracle-synthetic",
                8,
            )

    def test_status_dispatches_lightweight_snapshot_status(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.capture.background.snapshot_status",
                    return_value={
                        "state": "copying",
                        "weixin_process_count": 0,
                        "active_process_count": 2,
                        "launcher_pid": 111,
                        "worker_pid": 222,
                        "process_io_count": 2,
                        "process_read_bytes": 300,
                        "process_write_bytes": 400,
                        "completed_files": 10,
                        "total_files": 20,
                        "completed_bytes": 100,
                        "total_bytes": 200,
                        "journal_bytes": 50,
                        "journal_mtime_ns": 123,
                        "stdout_bytes": 1,
                        "stderr_bytes": 0,
                        "workspace_free_bytes": 1000,
                        "published": False,
                    },
                ) as status,
            ):
                result = main(
                    ["status", "pc-local-full-synthetic"]
                )
            self.assertEqual(result, 0)
            status.assert_called_once_with(
                config.workspace,
                "pc-local-full-synthetic",
            )

    def test_schema_inventory_requires_safe_materialization_id(self) -> None:
        for artifact_id in (
            "../escape",
            "pc-local-full-",
            "pc-local-full-synthetic.",
        ):
            with self.subTest(artifact_id=artifact_id):
                with self.assertRaises(SystemExit):
                    main(["schema-inventory", artifact_id])

    def test_keyring_rejects_unreviewed_client_version(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            config = ArchiveConfig(
                workspace=config.workspace,
                client_version="4.1.11.55",
                exe_path=config.exe_path,
                dll_path=config.dll_path,
                keyring_path=config.keyring_path,
            )
            with mock.patch(
                "wechat_archive.cli.load_config",
                return_value=config,
            ):
                result = main(
                    ["keyring", "pc-local-full-synthetic"]
                )
            self.assertEqual(result, 2)

    def test_keyring_binds_explicit_snapshot_id(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = self._config(root)
            config = ArchiveConfig(
                workspace=base.workspace,
                client_version="4.1.11.54",
                exe_path=base.exe_path,
                dll_path=base.dll_path,
                keyring_path=base.keyring_path,
            )
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.experiments.pc_local_keyring."
                    "acquire_and_save_snapshot_key",
                    return_value=(
                        "pc-local-full-synthetic",
                        "epoch-synthetic",
                    ),
                ) as acquire,
            ):
                result = main(
                    ["keyring", "pc-local-full-synthetic"]
                )
            self.assertEqual(result, 0)
            acquire.assert_called_once_with(
                config.exe_path,
                config.dll_path,
                config.workspace,
                config.keyring_path,
                snapshot_id="pc-local-full-synthetic",
            )

    def test_materialize_binds_explicit_snapshot_id(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = self._config(root)
            config = ArchiveConfig(
                workspace=base.workspace,
                client_version="4.1.11.54",
                exe_path=base.exe_path,
                dll_path=base.dll_path,
                keyring_path=base.keyring_path,
            )
            published = (
                config.materializations_root
                / "pc-local-full-synthetic"
            )
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.experiments.pc_local_batch.run_a7b",
                    return_value=(True, "synthetic", published),
                ) as materialize,
            ):
                result = main(
                    ["materialize", "pc-local-full-synthetic"]
                )
            self.assertEqual(result, 0)
            materialize.assert_called_once_with(
                config.exe_path,
                config.dll_path,
                config.workspace,
                config.keyring_path,
                snapshot_id="pc-local-full-synthetic",
            )

    def test_keyring_check_binds_explicit_snapshot_id(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = self._config(root)
            config = ArchiveConfig(
                workspace=base.workspace,
                client_version="4.1.11.54",
                exe_path=base.exe_path,
                dll_path=base.dll_path,
                keyring_path=base.keyring_path,
            )
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.experiments.pc_local_batch."
                    "run_keyring_check",
                    return_value=(
                        "pc-local-full-synthetic",
                        "epoch-synthetic",
                        "keyring-check-synthetic",
                        "1" * 64,
                    ),
                ) as check,
            ):
                result = main(
                    ["keyring-check", "pc-local-full-synthetic"]
                )
            self.assertEqual(result, 0)
            check.assert_called_once_with(
                config.exe_path,
                config.dll_path,
                config.workspace,
                config.keyring_path,
                snapshot_id="pc-local-full-synthetic",
            )

    def test_verify_dispatches_snapshot_contract_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.verification.verify_a7a_snapshot",
                    return_value={
                        "manifest_sha256": "1" * 64,
                        "source_file_count": 3,
                        "source_total_size": 39,
                        "verification_basis": (
                            "capture_full_hash_plus_current_metadata"
                        ),
                    },
                ) as verify,
            ):
                result = main(
                    ["verify", "snapshot", "pc-local-full-synthetic"]
                )
            self.assertEqual(result, 0)
            verify.assert_called_once_with(
                config.snapshots_root / "pc-local-full-synthetic"
            )

    def test_verify_dispatches_materialization_contract_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.verification.verify_a7b_materialization",
                    return_value={
                        "manifest_sha256": "1" * 64,
                        "source_snapshot_id": (
                            "pc-local-full-synthetic"
                        ),
                        "source_snapshot_manifest_sha256": "2" * 64,
                        "database_count": 1,
                        "materialized_count": 1,
                        "empty_count": 0,
                        "failed_count": 0,
                        "output_bytes": 8192,
                    },
                ) as verify,
            ):
                result = main(
                    [
                        "verify",
                        "materialization",
                        "pc-local-full-synthetic",
                    ]
                )
            self.assertEqual(result, 0)
            verify.assert_called_once_with(
                config.materializations_root / "pc-local-full-synthetic",
                config.snapshots_root / "pc-local-full-synthetic",
            )

    def test_verify_dispatches_schema_inventory_contract_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.analysis.schema_inventory."
                    "verify_schema_inventory",
                    return_value={
                        "manifest_sha256": "1" * 64,
                        "source_snapshot_id": (
                            "pc-local-full-synthetic"
                        ),
                        "source_snapshot_manifest_sha256": "2" * 64,
                        "source_materialization_id": (
                            "pc-local-full-synthetic"
                        ),
                        "database_count": 1,
                        "schema_object_count": 2,
                        "semantic_interpretation": "none",
                    },
                ) as verify,
            ):
                result = main(
                    [
                        "verify",
                        "schema-inventory",
                        "pc-local-full-synthetic",
                    ]
                )
            self.assertEqual(result, 0)
            verify.assert_called_once_with(
                config.schema_inventories_root
                / "pc-local-full-synthetic",
                config.materializations_root
                / "pc-local-full-synthetic",
                config.snapshots_root
                / "pc-local-full-synthetic",
            )

    def test_schema_inventory_dispatches_explicit_source_bindings(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            published = (
                config.schema_inventories_root
                / "pc-local-full-synthetic"
            )
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.analysis.schema_inventory."
                    "publish_schema_inventory",
                    return_value=published,
                ) as publish,
            ):
                result = main(
                    ["schema-inventory", "pc-local-full-synthetic"]
                )
            self.assertEqual(result, 0)
            publish.assert_called_once_with(
                config.materializations_root
                / "pc-local-full-synthetic",
                config.snapshots_root
                / "pc-local-full-synthetic",
                config.schema_inventories_root,
            )

    def test_input_lock_dispatches_all_exact_bindings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            published = (
                config.input_locks_root
                / "verified-input-lock-synthetic"
            )
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._git_head_clean",
                    return_value="4" * 40,
                ),
                mock.patch(
                    "wechat_archive.analysis.verified_input."
                    "publish_verified_input_lock",
                    return_value=published,
                ) as publish,
            ):
                result = main(
                    [
                        "input-lock",
                        "pc-local-full-synthetic",
                        "--snapshot-manifest-sha256",
                        "a" * 64,
                        "--materialization-manifest-sha256",
                        "b" * 64,
                        "--schema-inventory-manifest-sha256",
                        "c" * 64,
                        "--recovery-runtime-commit",
                        "1" * 40,
                        "--materialization-verifier-fix-commit",
                        "2" * 40,
                        "--synthetic-discovery-scaffold-commit",
                        "3" * 40,
                    ]
                )
            self.assertEqual(result, 0)
            publish.assert_called_once_with(
                config.snapshots_root / "pc-local-full-synthetic",
                config.materializations_root / "pc-local-full-synthetic",
                config.schema_inventories_root
                / "pc-local-full-synthetic",
                config.input_locks_root,
                expected_snapshot_manifest_sha256="a" * 64,
                expected_materialization_manifest_sha256="b" * 64,
                expected_schema_inventory_manifest_sha256="c" * 64,
                recovery_runtime_commit="1" * 40,
                materialization_verifier_fix_commit="2" * 40,
                synthetic_discovery_scaffold_commit="3" * 40,
                verifier_code_commit="4" * 40,
            )

    def test_file_topology_dispatches_exact_input_lock(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            published = (
                config.file_topology_inventories_root
                / "file-topology-synthetic"
            )
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._git_head_clean",
                    return_value="4" * 40,
                ),
                mock.patch(
                    "wechat_archive.analysis.real_file_topology."
                    "publish_real_file_topology_inventory",
                    return_value=published,
                ) as publish,
            ):
                result = main(
                    [
                        "file-topology-inventory",
                        "verified-input-lock-synthetic",
                        "--operation-id",
                        "wp11-synthetic",
                    ]
                )
            self.assertEqual(result, 0)
            publish.assert_called_once_with(
                config.input_locks_root
                / "verified-input-lock-synthetic",
                config.snapshots_root,
                config.materializations_root,
                config.schema_inventories_root,
                config.file_topology_inventories_root,
                code_commit="4" * 40,
                runtime_root=(
                    Path(__file__).resolve().parents[1]
                    / "runtime"
                    / "discovery"
                ),
                operation_id="wp11-synthetic",
            )

    def test_native_architecture_dispatches_exact_topology(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            published = (
                config.native_architecture_maps_root
                / "native-architecture-synthetic"
            )
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._git_head_clean",
                    return_value="4" * 40,
                ),
                mock.patch(
                    "wechat_archive.analysis.native_architecture."
                    "publish_native_architecture_map",
                    return_value=published,
                ) as publish,
            ):
                result = main(
                    [
                        "native-architecture-map",
                        "file-topology-synthetic",
                    ]
                )
            self.assertEqual(result, 0)
            publish.assert_called_once_with(
                config.file_topology_inventories_root
                / "file-topology-synthetic",
                config.input_locks_root,
                config.snapshots_root,
                config.materializations_root,
                config.schema_inventories_root,
                config.native_architecture_maps_root,
                code_commit="4" * 40,
            )

    def test_verify_dispatches_input_lock_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            artifact_id = "verified-input-lock-synthetic"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.analysis.verified_input."
                    "verify_verified_input_lock",
                    return_value={
                        "manifest_sha256": "a" * 64,
                        "source_artifact_id": "pc-local-full-synthetic",
                        "snapshot_manifest_sha256": "b" * 64,
                        "materialization_manifest_sha256": "c" * 64,
                        "schema_inventory_manifest_sha256": "d" * 64,
                        "source_file_count": 11,
                        "source_total_bytes": 100,
                    },
                ) as verify,
            ):
                result = main(["verify", "input-lock", artifact_id])
            self.assertEqual(result, 0)
            verify.assert_called_once_with(
                config.input_locks_root / artifact_id,
                config.snapshots_root,
                config.materializations_root,
                config.schema_inventories_root,
                expected_input_lock_id=artifact_id,
            )

    def test_verify_dispatches_file_topology_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            artifact_id = "file-topology-synthetic"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.analysis.real_file_topology."
                    "verify_real_file_topology_inventory",
                    return_value={
                        "manifest_sha256": "a" * 64,
                        "input_lock_id": "verified-input-lock-synthetic",
                        "input_lock_manifest_sha256": "b" * 64,
                        "expected_file_count": 11,
                        "expected_total_bytes": 100,
                        "observed_file_count": 11,
                        "observed_total_bytes": 100,
                        "materialization_mapping": {
                            "mapped_database_count": 2,
                        },
                    },
                ) as verify,
                mock.patch(
                    "wechat_archive.analysis.real_file_topology."
                    "mark_file_topology_operation_verified",
                ) as mark,
            ):
                result = main(
                    ["verify", "file-topology-inventory", artifact_id]
                )
            self.assertEqual(result, 0)
            verify.assert_called_once_with(
                config.file_topology_inventories_root / artifact_id,
                config.input_locks_root,
                config.snapshots_root,
                config.materializations_root,
                config.schema_inventories_root,
            )
            mark.assert_called_once()

    def test_verify_dispatches_native_architecture_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            artifact_id = "native-architecture-synthetic"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.analysis.native_architecture."
                    "verify_native_architecture_map",
                    return_value={
                        "manifest_sha256": "a" * 64,
                        "source_file_topology_id": (
                            "file-topology-synthetic"
                        ),
                        "source_file_topology_manifest_sha256": "b" * 64,
                        "section_count": 9,
                        "claim_count": 10,
                        "classification_counts": {
                            "observed_static": 6,
                            "semantic_candidate": 2,
                            "deferred_to_01B": 2,
                        },
                    },
                ) as verify,
            ):
                result = main(
                    ["verify", "native-architecture-map", artifact_id]
                )
            self.assertEqual(result, 0)
            verify.assert_called_once_with(
                config.native_architecture_maps_root / artifact_id,
                config.file_topology_inventories_root,
                config.input_locks_root,
                config.snapshots_root,
                config.materializations_root,
                config.schema_inventories_root,
            )

    def test_media_census_dispatches_exact_native_map(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            published = (
                config.media_censuses_root / "media-census-synthetic"
            )
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._git_head_clean",
                    return_value="4" * 40,
                ),
                mock.patch(
                    "wechat_archive.analysis.media_census."
                    "publish_media_recoverability_census",
                    return_value=published,
                ) as publish,
            ):
                result = main(
                    [
                        "media-recoverability-census",
                        "native-architecture-synthetic",
                        "--operation-id",
                        "wp13-synthetic",
                    ]
                )
            self.assertEqual(result, 0)
            publish.assert_called_once_with(
                config.native_architecture_maps_root
                / "native-architecture-synthetic",
                config.file_topology_inventories_root,
                config.input_locks_root,
                config.snapshots_root,
                config.materializations_root,
                config.schema_inventories_root,
                config.media_censuses_root,
                code_commit="4" * 40,
                runtime_root=(
                    Path(__file__).resolve().parents[1]
                    / "runtime"
                    / "media-census"
                ),
                operation_id="wp13-synthetic",
            )

    def test_verify_dispatches_media_census_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            artifact_id = "media-census-synthetic"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.analysis.media_census."
                    "verify_media_recoverability_census",
                    return_value={
                        "manifest_sha256": "a" * 64,
                        "source_native_architecture_id": (
                            "native-architecture-synthetic"
                        ),
                        "source_native_architecture_manifest_sha256": (
                            "b" * 64
                        ),
                        "physical_candidate_count": 10,
                        "physical_total_bytes": 100,
                        "recognized_signature_count": 8,
                        "unknown_signature_count": 2,
                        "reference_candidate_count": 5,
                        "association_edge_count": 3,
                        "byte_equivalence_group_count": 9,
                        "duplicate_byte_group_count": 1,
                    },
                ) as verify,
            ):
                result = main(
                    [
                        "verify",
                        "media-recoverability-census",
                        artifact_id,
                    ]
                )
            self.assertEqual(result, 0)
            verify.assert_called_once_with(
                config.media_censuses_root / artifact_id,
                config.native_architecture_maps_root,
                config.file_topology_inventories_root,
                config.input_locks_root,
                config.snapshots_root,
                config.materializations_root,
                config.schema_inventories_root,
            )

    def test_static_storage_profile_dispatches_exact_media_census(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            published = (
                config.static_storage_profiles_root
                / "static-storage-profile-synthetic"
            )
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._git_head_clean",
                    return_value="4" * 40,
                ),
                mock.patch(
                    "wechat_archive.analysis.static_storage_profile."
                    "publish_real_static_storage_profile",
                    return_value=published,
                ) as publish,
            ):
                result = main(
                    [
                        "static-storage-profile",
                        "media-census-synthetic",
                        "--operation-id",
                        "wp14-synthetic",
                    ]
                )
            self.assertEqual(result, 0)
            publish.assert_called_once_with(
                config.media_censuses_root / "media-census-synthetic",
                config.native_architecture_maps_root,
                config.file_topology_inventories_root,
                config.input_locks_root,
                config.snapshots_root,
                config.materializations_root,
                config.schema_inventories_root,
                config.static_storage_profiles_root,
                config.static_storage_profile_scratch_root,
                code_commit="4" * 40,
                runtime_root=(
                    Path(__file__).resolve().parents[1]
                    / "runtime"
                    / "static-storage-profile"
                ),
                operation_id="wp14-synthetic",
            )

    def test_verify_dispatches_static_storage_profile_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            artifact_id = "static-storage-profile-synthetic"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.analysis.static_storage_profile."
                    "verify_real_static_storage_profile",
                    return_value={
                        "manifest_sha256": "a" * 64,
                        "source_media_census_id": "media-census-synthetic",
                        "source_media_census_manifest_sha256": "b" * 64,
                        "materialized_database_count": 20,
                        "table_count": 30,
                        "row_count": 40,
                        "candidate_non_null_value_count": 50,
                        "benchmark_record_count": 50,
                        "query_case_count": 20,
                        "cas_file_count": 2,
                        "cas_total_bytes": 100,
                        "markdown_file_count": 1,
                        "markdown_total_bytes": 200,
                        "semantic_interpretation": (
                            "candidates_only_not_verified"
                        ),
                        "performance_decision": (
                            "baseline_only_not_decided"
                        ),
                    },
                ) as verify,
                mock.patch(
                    "wechat_archive.analysis.static_storage_profile."
                    "mark_static_storage_profile_operation_verified",
                ) as mark,
            ):
                result = main(
                    ["verify", "static-storage-profile", artifact_id]
                )
            self.assertEqual(result, 0)
            verify.assert_called_once_with(
                config.static_storage_profiles_root / artifact_id,
                config.media_censuses_root,
                config.native_architecture_maps_root,
                config.file_topology_inventories_root,
                config.input_locks_root,
                config.snapshots_root,
                config.materializations_root,
                config.schema_inventories_root,
                config.static_storage_profile_scratch_root,
            )
            mark.assert_called_once()

    def test_media_characterization_dispatches_exact_media_census(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._git_head_clean",
                    return_value="5" * 40,
                ),
                mock.patch(
                    "wechat_archive.analysis.media_characterization."
                    "publish_media_characterization",
                    return_value=(
                        config.media_characterizations_root
                        / "media-characterization-synthetic"
                    ),
                ) as publish,
            ):
                result = main(
                    [
                        "media-characterization",
                        "media-census-synthetic",
                        "--operation-id",
                        "media-r1-synthetic",
                    ]
                )
            self.assertEqual(result, 0)
            publish.assert_called_once_with(
                config.media_censuses_root / "media-census-synthetic",
                config.native_architecture_maps_root,
                config.file_topology_inventories_root,
                config.input_locks_root,
                config.snapshots_root,
                config.materializations_root,
                config.schema_inventories_root,
                config.media_characterizations_root,
                code_commit="5" * 40,
                runtime_root=(
                    Path(__file__).resolve().parents[1]
                    / "runtime"
                    / "media-characterization"
                ),
                operation_id="media-r1-synthetic",
            )

    def test_verify_dispatches_media_characterization_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            artifact_id = "media-characterization-synthetic"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.analysis.media_characterization."
                    "verify_media_characterization",
                    return_value={
                        "manifest_sha256": "a" * 64,
                        "source_media_census_id": "media-census-synthetic",
                        "source_media_census_manifest_sha256": "b" * 64,
                        "physical_image_count": 10,
                        "physical_image_bytes": 20,
                        "decoded_physical_image_count": 9,
                        "database_blob_count": 2,
                        "decoded_database_blob_image_count": 1,
                        "database_blob_scope_complete": False,
                        (
                            "database_blob_schema_unavailable_table_count"
                        ): 1,
                    },
                ) as verify,
                mock.patch(
                    "wechat_archive.analysis.media_characterization."
                    "mark_media_characterization_operation_verified",
                ) as mark,
            ):
                result = main(
                    ["verify", "media-characterization", artifact_id]
                )
            self.assertEqual(result, 0)
            verify.assert_called_once_with(
                config.media_characterizations_root / artifact_id,
                config.media_censuses_root,
                config.native_architecture_maps_root,
                config.file_topology_inventories_root,
                config.input_locks_root,
                config.snapshots_root,
                config.materializations_root,
                config.schema_inventories_root,
            )
            mark.assert_called_once()

    def test_production_static_contract_dispatches_exact_sources(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._git_head_clean",
                    return_value="6" * 40,
                ),
                mock.patch(
                    "wechat_archive.analysis.production_static_contract."
                    "publish_production_static_source_contract",
                    return_value=(
                        config.production_static_source_contracts_root
                        / "production-static-contract-synthetic"
                    ),
                ) as publish,
            ):
                result = main(
                    [
                        "production-static-source-contract",
                        "native-architecture-synthetic",
                        "media-characterization-synthetic",
                        "--operation-id",
                        "static-contract-synthetic",
                    ]
                )
            self.assertEqual(result, 0)
            publish.assert_called_once_with(
                config.native_architecture_maps_root
                / "native-architecture-synthetic",
                config.media_characterizations_root
                / "media-characterization-synthetic",
                config.media_censuses_root,
                config.file_topology_inventories_root,
                config.input_locks_root,
                config.snapshots_root,
                config.materializations_root,
                config.schema_inventories_root,
                config.production_static_source_contracts_root,
                code_commit="6" * 40,
                runtime_root=(
                    Path(__file__).resolve().parents[1]
                    / "runtime"
                    / "production-static-source-contract"
                ),
                operation_id="static-contract-synthetic",
            )

    def test_verify_dispatches_production_static_contract(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            artifact_id = "production-static-contract-synthetic"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.analysis.production_static_contract."
                    "verify_production_static_source_contract",
                    return_value={
                        "manifest_sha256": "a" * 64,
                        "source_native_architecture_id": (
                            "native-architecture-synthetic"
                        ),
                        "source_media_characterization_id": (
                            "media-characterization-synthetic"
                        ),
                        "source_materialization_id": (
                            "pc-local-full-synthetic"
                        ),
                        "database_count": 2,
                        "table_count": 3,
                        "row_count": 4,
                        "field_count": 5,
                        "opaque_field_count": 1,
                        "excluded_table_count": 1,
                        "video_excluded_count": 3,
                        "video_excluded_bytes": 170,
                        "checkpoint_kind": "sealed_snapshot_inventory",
                        "static_contract_decision_candidate": (
                            "STATIC_GO_WITH_OCCURRENCE_FALLBACK"
                        ),
                    },
                ) as verify,
                mock.patch(
                    "wechat_archive.analysis.production_static_contract."
                    "mark_production_static_source_contract_verified",
                ) as mark,
            ):
                result = main(
                    [
                        "verify",
                        "production-static-source-contract",
                        artifact_id,
                    ]
                )
            self.assertEqual(result, 0)
            verify.assert_called_once_with(
                config.production_static_source_contracts_root / artifact_id,
                config.native_architecture_maps_root,
                config.media_characterizations_root,
                config.media_censuses_root,
                config.file_topology_inventories_root,
                config.input_locks_root,
                config.snapshots_root,
                config.materializations_root,
                config.schema_inventories_root,
            )
            mark.assert_called_once()

    def test_authority_import_dispatches_exact_contract(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            contract_id = "production-static-contract-synthetic"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._git_head_clean",
                    return_value="7" * 40,
                ),
                mock.patch(
                    "wechat_archive.storage.authority_import."
                    "publish_authority_store",
                    return_value=(
                        config.authority_stores_root
                        / "authority-store-synthetic"
                    ),
                ) as publish,
            ):
                result = main(
                    [
                        "authority-import",
                        contract_id,
                        "--production-contract-manifest-sha256",
                        "a" * 64,
                        "--operation-id",
                        "wp20-synthetic",
                    ]
                )
            self.assertEqual(result, 0)
            publish.assert_called_once_with(
                config.production_static_source_contracts_root / contract_id,
                expected_contract_manifest_sha256="a" * 64,
                native_maps_root=config.native_architecture_maps_root,
                media_characterizations_root=(
                    config.media_characterizations_root
                ),
                media_censuses_root=config.media_censuses_root,
                file_topology_root=config.file_topology_inventories_root,
                input_locks_root=config.input_locks_root,
                snapshots_root=config.snapshots_root,
                materializations_root=config.materializations_root,
                schema_inventories_root=config.schema_inventories_root,
                authority_root=config.authority_stores_root,
                staging_root=config.authority_import_staging_root,
                runtime_root=(
                    Path(__file__).resolve().parents[1]
                    / "runtime"
                    / "authority-import"
                ),
                code_commit="7" * 40,
                operation_id="wp20-synthetic",
            )

    def test_verify_dispatches_authority_store(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            artifact_id = "authority-store-synthetic"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.storage.authority_import."
                    "verify_authority_store",
                    return_value={
                        "manifest_sha256": "b" * 64,
                        "production_contract_id": (
                            "production-static-contract-synthetic"
                        ),
                        "production_contract_manifest_sha256": "a" * 64,
                        "expected_count": 4,
                        "database_occurrence_count": 2,
                        "media_occurrence_count": 2,
                        "outcome_counts": {
                            "normalized": 1,
                            "opaque": 2,
                            "excluded": 1,
                            "missing": 0,
                            "failed": 0,
                        },
                        "media_outcome_counts": {
                            "normalized": 1,
                            "opaque": 0,
                            "excluded": 1,
                        },
                        "cas_unique_object_count": 2,
                        "cas_unique_bytes": 30,
                        "cas_reference_count": 2,
                        "checkpoint_kind": "sealed_snapshot_inventory",
                    },
                ) as verify,
                mock.patch(
                    "wechat_archive.storage.authority_import."
                    "mark_authority_store_verified",
                ) as mark,
            ):
                result = main(
                    ["verify", "authority-store", artifact_id]
                )
            self.assertEqual(result, 0)
            verify.assert_called_once_with(
                config.authority_stores_root / artifact_id
            )
            mark.assert_called_once()

    def test_archive_version_dispatches_exact_authority_and_contract(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            authority_id = "authority-store-synthetic"
            contract_id = "production-static-contract-synthetic"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._git_head_clean",
                    return_value="8" * 40,
                ),
                mock.patch(
                    "wechat_archive.query.archive_version."
                    "build_archive_version",
                    return_value=(
                        config.archive_versions_root
                        / "archive-version-synthetic"
                    ),
                ) as build,
            ):
                result = main(
                    [
                        "archive-version",
                        authority_id,
                        "--authority-manifest-sha256",
                        "a" * 64,
                        "--production-contract-id",
                        contract_id,
                        "--operation-id",
                        "wp21-synthetic",
                    ]
                )
            self.assertEqual(result, 0)
            build.assert_called_once_with(
                config.authority_stores_root / authority_id,
                config.production_static_source_contracts_root
                / contract_id,
                expected_authority_manifest_sha256="a" * 64,
                authority_runtime_root=(
                    Path(__file__).resolve().parents[1]
                    / "runtime"
                    / "authority-import"
                ),
                archive_versions_root=config.archive_versions_root,
                staging_root=config.archive_version_staging_root,
                local_scratch_root=(
                    Path(__file__).resolve().parents[1]
                    / "runtime"
                    / "archive-version-scratch"
                ),
                runtime_root=(
                    Path(__file__).resolve().parents[1]
                    / "runtime"
                    / "archive-version"
                ),
                code_commit="8" * 40,
                operation_id="wp21-synthetic",
                io_rate_limit_bps=4 * 1024 * 1024,
                require_separate_volume=True,
            )

    def test_verify_dispatches_archive_version(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            artifact_id = "archive-version-synthetic"
            authority_id = "authority-store-synthetic"
            contract_id = "production-static-contract-synthetic"
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.query.archive_version."
                    "archive_version_bindings",
                    return_value={
                        "authority_id": authority_id,
                        "production_contract_id": contract_id,
                    },
                ),
                mock.patch(
                    "wechat_archive.query.archive_version."
                    "verify_archive_version",
                    return_value={
                        "manifest_sha256": "b" * 64,
                        "authority_id": authority_id,
                        "authority_manifest_sha256": "a" * 64,
                        "member_count": 3,
                        "indexed_text_value_count": 2,
                        "query_database_bytes": 4096,
                        "operation_id": "wp21-synthetic",
                    },
                ) as verify,
                mock.patch(
                    "wechat_archive.query.archive_version."
                    "mark_archive_version_verified",
                ) as mark,
                mock.patch(
                    "wechat_archive.query.archive_version."
                    "cleanup_archive_version_scratch",
                ) as cleanup,
            ):
                result = main(
                    ["verify", "archive-version", artifact_id]
                )
            self.assertEqual(result, 0)
            verify.assert_called_once_with(
                config.archive_versions_root / artifact_id,
                config.authority_stores_root / authority_id,
                config.production_static_source_contracts_root
                / contract_id,
                local_scratch_root=(
                    Path(__file__).resolve().parents[1]
                    / "runtime"
                    / "archive-version-scratch"
                ),
            )
            mark.assert_called_once()
            cleanup.assert_called_once_with(
                Path(__file__).resolve().parents[1]
                / "runtime"
                / "archive-version-scratch",
                operation_id="wp21-synthetic",
            )

    def test_query_dispatches_without_text_on_command_line(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = self._config(Path(temporary))
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._run_private_query",
                    return_value=(
                        "archive_version_id=archive-version-synthetic "
                        "request_id=request-1 mode=search "
                        "result_count=1 response_written=true"
                    ),
                ) as run,
            ):
                result = main(
                    [
                        "query",
                        "archive-version-synthetic",
                        "--request-id",
                        "request-1",
                    ]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                config,
                "archive-version-synthetic",
                "request-1",
            )

    def test_official_backup_full_plan_dispatches_exact_bindings(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = self._config(root)
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli._run_official_backup_full_plan",
                    return_value=(
                        "plan_artifact_id="
                        "official-backup-full-plan-synthetic"
                    ),
                ) as run,
            ):
                result = main(
                    [
                        "official-backup-full-plan",
                        "official-backup-source-synthetic",
                        "official-backup-intake-synthetic",
                        "official-backup-full-synthetic",
                        "official-backup-full-plan-synthetic",
                        "--snapshot-root",
                        str(root / "snapshot"),
                        "--intake-root",
                        str(root / "intake"),
                        "--keyring-path",
                        str(root / "keyring"),
                        "--schema-root",
                        str(root / "schema"),
                        "--output-root",
                        str(root / "output"),
                        "--intake-manifest-sha256",
                        "a" * 64,
                        "--keyring-id",
                        "official-backup-keyring-synthetic",
                        "--schema-id",
                        "official-backup-schema-synthetic",
                        "--schema-manifest-sha256",
                        "b" * 64,
                        "--snapshot-manifest-sha256",
                        "c" * 64,
                        "--operation-id",
                        "wp32-p1-synthetic-create",
                    ]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                config,
                "official-backup-source-synthetic",
                "official-backup-intake-synthetic",
                "official-backup-full-synthetic",
                "official-backup-full-plan-synthetic",
                snapshot_root=root / "snapshot",
                intake_root=root / "intake",
                keyring_path=root / "keyring",
                schema_root=root / "schema",
                output_root=root / "output",
                intake_manifest_sha256="a" * 64,
                keyring_id="official-backup-keyring-synthetic",
                schema_id="official-backup-schema-synthetic",
                schema_manifest_sha256="b" * 64,
                snapshot_manifest_sha256="c" * 64,
                operation_id="wp32-p1-synthetic-create",
                space_budget_bytes=200_000_000_000,
            )

    def test_official_backup_full_plan_verifier_is_source_free(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaisesRegex(
                ConfigError, "does not accept source-root"
            ):
                _run_verify(
                    self._config(root),
                    "official-backup-full-plan",
                    "official-backup-full-plan-synthetic",
                    source_id="official-backup-source-synthetic",
                    source_root=root / "live-source",
                )

    def test_official_backup_full_materialization_dispatches_exact_bindings(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = self._config(root)
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli."
                    "_run_official_backup_full_materialization",
                    return_value=(
                        "materialization_artifact_id="
                        "official-backup-full-materialization-synthetic"
                    ),
                ) as run,
            ):
                result = main(
                    [
                        "official-backup-full-materialization",
                        "official-backup-source-synthetic",
                        "official-backup-intake-synthetic",
                        "official-backup-full-synthetic",
                        "official-backup-full-plan-synthetic",
                        (
                            "official-backup-full-materialization-"
                            "synthetic"
                        ),
                        "--snapshot-root",
                        str(root / "snapshot"),
                        "--intake-root",
                        str(root / "intake"),
                        "--keyring-path",
                        str(root / "keyring"),
                        "--schema-root",
                        str(root / "schema"),
                        "--p2-root",
                        str(root / "p2"),
                        "--plan-root",
                        str(root / "plan"),
                        "--output-root",
                        str(root / "output"),
                        "--intake-manifest-sha256",
                        "a" * 64,
                        "--keyring-id",
                        "official-backup-keyring-synthetic",
                        "--schema-id",
                        "official-backup-schema-synthetic",
                        "--schema-manifest-sha256",
                        "b" * 64,
                        "--p2-id",
                        (
                            "official-backup-e2-protobuf-compatibility-"
                            "synthetic"
                        ),
                        "--p2-manifest-sha256",
                        "c" * 64,
                        "--snapshot-manifest-sha256",
                        "d" * 64,
                        "--plan-manifest-sha256",
                        "e" * 64,
                        "--operation-id",
                        "wp32-m1-synthetic-create",
                    ]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                config,
                "official-backup-source-synthetic",
                "official-backup-intake-synthetic",
                "official-backup-full-synthetic",
                "official-backup-full-plan-synthetic",
                "official-backup-full-materialization-synthetic",
                snapshot_root=root / "snapshot",
                intake_root=root / "intake",
                keyring_path=root / "keyring",
                schema_root=root / "schema",
                p2_root=root / "p2",
                plan_root=root / "plan",
                output_root=root / "output",
                intake_manifest_sha256="a" * 64,
                keyring_id="official-backup-keyring-synthetic",
                schema_id="official-backup-schema-synthetic",
                schema_manifest_sha256="b" * 64,
                p2_id=(
                    "official-backup-e2-protobuf-compatibility-synthetic"
                ),
                p2_manifest_sha256="c" * 64,
                snapshot_manifest_sha256="d" * 64,
                plan_manifest_sha256="e" * 64,
                operation_id="wp32-m1-synthetic-create",
                space_budget_bytes=200_000_000_000,
                resume=False,
            )

    def test_official_backup_full_materialization_verifier_is_source_free(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaisesRegex(
                ConfigError, "does not accept source-root"
            ):
                _run_verify(
                    self._config(root),
                    "official-backup-full-materialization",
                    "official-backup-full-materialization-synthetic",
                    source_id="official-backup-source-synthetic",
                    source_root=root / "live-source",
                )

    def test_official_backup_authority_composite_dispatches_exact_bindings(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = self._config(root)
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli."
                    "_run_official_backup_authority_composite",
                    return_value=(
                        "a1_artifact_id="
                        "official-backup-authority-composite-synthetic"
                    ),
                ) as run,
            ):
                result = main(
                    [
                        "official-backup-authority-composite",
                        "official-backup-source-synthetic",
                        (
                            "official-backup-full-materialization-"
                            "synthetic"
                        ),
                        "archive-version-semantic-synthetic",
                        (
                            "official-backup-authority-composite-"
                            "synthetic"
                        ),
                        "--materialization-root",
                        str(root / "materialization"),
                        "--pc-archive-root",
                        str(root / "pc"),
                        "--output-root",
                        str(root / "output"),
                        "--materialization-manifest-sha256",
                        "a" * 64,
                        "--pc-archive-manifest-sha256",
                        "b" * 64,
                        "--operation-id",
                        "wp32-a1-synthetic-create",
                    ]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                config,
                "official-backup-source-synthetic",
                "official-backup-full-materialization-synthetic",
                "archive-version-semantic-synthetic",
                "official-backup-authority-composite-synthetic",
                materialization_root=root / "materialization",
                pc_archive_root=root / "pc",
                output_root=root / "output",
                materialization_manifest_sha256="a" * 64,
                pc_archive_manifest_sha256="b" * 64,
                operation_id="wp32-a1-synthetic-create",
                space_budget_bytes=200_000_000_000,
            )

    def test_official_backup_authority_composite_verifier_is_source_free(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaisesRegex(
                ConfigError, "does not accept source-root"
            ):
                _run_verify(
                    self._config(root),
                    "official-backup-authority-composite",
                    "official-backup-authority-composite-synthetic",
                    source_id="official-backup-source-synthetic",
                    source_root=root / "live-source",
                )

    def test_official_backup_query_projection_dispatches_exact_bindings(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = self._config(root)
            with (
                mock.patch(
                    "wechat_archive.cli.load_config",
                    return_value=config,
                ),
                mock.patch(
                    "wechat_archive.cli."
                    "_run_official_backup_query_projection",
                    return_value=(
                        "a2_artifact_id="
                        "official-backup-query-projection-synthetic"
                    ),
                ) as run,
            ):
                result = main(
                    [
                        "official-backup-query-projection",
                        "official-backup-source-synthetic",
                        (
                            "official-backup-full-materialization-"
                            "synthetic"
                        ),
                        (
                            "official-backup-authority-composite-"
                            "synthetic"
                        ),
                        "archive-version-semantic-synthetic",
                        (
                            "official-backup-query-projection-"
                            "synthetic"
                        ),
                        "--materialization-root",
                        str(root / "materialization"),
                        "--a1-root",
                        str(root / "a1"),
                        "--pc-archive-root",
                        str(root / "pc"),
                        "--output-root",
                        str(root / "output"),
                        "--staging-root",
                        str(root / "staging"),
                        "--materialization-manifest-sha256",
                        "a" * 64,
                        "--a1-manifest-sha256",
                        "b" * 64,
                        "--pc-archive-manifest-sha256",
                        "c" * 64,
                        "--operation-id",
                        "wp32-a2-synthetic-create",
                    ]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                config,
                "official-backup-source-synthetic",
                "official-backup-full-materialization-synthetic",
                "official-backup-authority-composite-synthetic",
                "archive-version-semantic-synthetic",
                "official-backup-query-projection-synthetic",
                materialization_root=root / "materialization",
                a1_root=root / "a1",
                pc_archive_root=root / "pc",
                output_root=root / "output",
                staging_root=root / "staging",
                materialization_manifest_sha256="a" * 64,
                a1_manifest_sha256="b" * 64,
                pc_archive_manifest_sha256="c" * 64,
                operation_id="wp32-a2-synthetic-create",
                space_budget_bytes=200_000_000_000,
                io_rate_limit_mib=32,
            )

    def test_official_backup_query_projection_verifier_is_source_free(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaisesRegex(
                ConfigError, "does not accept source-root"
            ):
                _run_verify(
                    self._config(root),
                    "official-backup-query-projection",
                    "official-backup-query-projection-synthetic",
                    source_id="official-backup-source-synthetic",
                    source_root=root / "live-source",
                )


if __name__ == "__main__":
    unittest.main()
