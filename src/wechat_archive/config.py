from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping


_CONFIG_KEYS = {
    "WECHAT_ARCHIVE_WORKSPACE",
    "WECHAT_CLIENT_VERSION",
    "WECHAT_EXE_PATH",
    "WECHAT_DLL_PATH",
    "WECHAT_KEYRING_PATH",
}


class ConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class ArchiveConfig:
    workspace: Path
    client_version: str
    exe_path: Path
    dll_path: Path
    keyring_path: Path

    @property
    def snapshots_root(self) -> Path:
        return self.workspace / "snapshots"

    @property
    def materializations_root(self) -> Path:
        return self.workspace / "archive" / "materializations"

    @property
    def schema_inventories_root(self) -> Path:
        return self.workspace / "derived" / "schema-inventories"

    @property
    def input_locks_root(self) -> Path:
        return self.workspace / "derived" / "input-locks"

    @property
    def file_topology_inventories_root(self) -> Path:
        return self.workspace / "derived" / "file-topology-inventories"

    @property
    def native_architecture_maps_root(self) -> Path:
        return self.workspace / "derived" / "native-architecture-maps"

    @property
    def media_censuses_root(self) -> Path:
        return self.workspace / "derived" / "media-censuses"

    @property
    def static_storage_profiles_root(self) -> Path:
        return self.workspace / "derived" / "static-storage-profiles"

    @property
    def static_storage_profile_scratch_root(self) -> Path:
        return self.workspace / "staging" / "static-storage-profiles"

    @property
    def media_characterizations_root(self) -> Path:
        return self.workspace / "derived" / "media-characterizations"

    @property
    def production_static_source_contracts_root(self) -> Path:
        return self.workspace / "derived" / "production-static-source-contracts"

    @property
    def authority_stores_root(self) -> Path:
        return self.workspace / "archive" / "authorities"

    @property
    def authority_import_staging_root(self) -> Path:
        return self.workspace / "staging" / "authority-imports"

    @property
    def archive_versions_root(self) -> Path:
        return self.workspace / "archive" / "versions"

    @property
    def archive_version_staging_root(self) -> Path:
        return self.workspace / "staging" / "archive-versions"

    @property
    def official_query_projection_staging_root(self) -> Path:
        return self.workspace / "staging" / "official-query-projections"

    @property
    def semantic_query_cache_root(self) -> Path:
        return self.workspace / "runtime" / "semantic-query-cache"

    @property
    def official_derived_root(self) -> Path:
        return self.workspace / "official" / "derived"

    @property
    def active_archive_version_pointer(self) -> Path:
        return self.workspace / "archive" / "active-version.json"

    @property
    def identity_projections_root(self) -> Path:
        return self.workspace / "archive" / "identity-projections"

    @property
    def identity_projection_staging_root(self) -> Path:
        return self.workspace / "staging" / "identity-projections"

    @property
    def active_identity_projection_pointer(self) -> Path:
        return self.workspace / "archive" / "active-identity-projection.json"

    @property
    def media_link_projections_root(self) -> Path:
        return self.workspace / "archive" / "media-link-projections"

    @property
    def media_link_projection_staging_root(self) -> Path:
        return self.workspace / "staging" / "media-link-projections"

    @property
    def media_association_oracles_root(self) -> Path:
        return self.workspace / "derived" / "media-association-oracles"

    @property
    def media_association_oracle_staging_root(self) -> Path:
        return self.workspace / "staging" / "media-association-oracles"

    @property
    def active_media_link_projection_pointer(self) -> Path:
        return self.workspace / "archive" / "active-media-link-projection.json"

    @property
    def active_media_retention_extension_pointer(self) -> Path:
        return (
            self.workspace
            / "archive"
            / "active-media-retention-extension.json"
        )

    @property
    def active_video_association_projection_pointer(self) -> Path:
        return (
            self.workspace
            / "archive"
            / "active-video-association-projection.json"
        )


def _parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ConfigError("local configuration file is unavailable") from exc
    for line_number, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ConfigError(
                f"invalid local configuration line: {line_number}"
            )
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if key not in _CONFIG_KEYS:
            raise ConfigError(
                f"unsupported local configuration key: {key}"
            )
        if key in values:
            raise ConfigError(f"duplicate local configuration key: {key}")
        if not value:
            raise ConfigError(f"empty local configuration value: {key}")
        values[key] = value
    return values


def load_config(
    *,
    env_file: Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> ArchiveConfig:
    project_root = Path(__file__).resolve().parents[2]
    source = env_file or (project_root / ".env.local")
    values = _parse_env_file(source)
    environment = os.environ if environ is None else environ
    for key in _CONFIG_KEYS:
        if key in environment and environment[key]:
            values[key] = environment[key]
    missing = sorted(_CONFIG_KEYS - values.keys())
    if missing:
        raise ConfigError(
            "missing local configuration keys: " + ", ".join(missing)
        )
    workspace = Path(values["WECHAT_ARCHIVE_WORKSPACE"])
    keyring = Path(values["WECHAT_KEYRING_PATH"])
    if keyring.parent != workspace / "secrets":
        raise ConfigError("keyring path must be inside workspace/secrets")
    return ArchiveConfig(
        workspace=workspace,
        client_version=values["WECHAT_CLIENT_VERSION"],
        exe_path=Path(values["WECHAT_EXE_PATH"]),
        dll_path=Path(values["WECHAT_DLL_PATH"]),
        keyring_path=keyring,
    )
