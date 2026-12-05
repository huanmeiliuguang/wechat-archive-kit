"""Shared artifact primitives for real, Manifest-bound Discovery stages."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path, PureWindowsPath
from typing import Any

from wechat_archive.capture.manifest import (
    CaptureError,
    build_manifest,
    is_reparse_point,
)
from wechat_archive.capture.publish import _verify_staging
from wechat_archive.verification import (
    ArtifactVerificationError,
    _verify_manifest_artifact,
)


SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")
TOKEN_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,179}$")


class RealDiscoveryError(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


def canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def parse_canonical_json(
    raw: bytes,
    *,
    code: str,
    public_message: str,
) -> Any:
    def reject_duplicate_keys(
        pairs: list[tuple[str, Any]],
    ) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def reject_constant(value: str) -> None:
        raise ValueError(f"unsupported JSON constant: {value}")

    try:
        parsed = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_constant,
        )
        if raw != canonical_json(parsed):
            raise ValueError("JSON is not canonical")
        return parsed
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        TypeError,
        ValueError,
    ) as exc:
        raise RealDiscoveryError(code, public_message) from exc


def validate_token(value: Any, *, field: str) -> str:
    if (
        not isinstance(value, str)
        or TOKEN_PATTERN.fullmatch(value) is None
        or value.rstrip(" .") != value
        or PureWindowsPath(value).is_reserved()
    ):
        raise ValueError(f"{field} is invalid")
    return value


def validate_sha256(value: Any, *, field: str) -> str:
    if not isinstance(value, str) or SHA256_PATTERN.fullmatch(value) is None:
        raise ValueError(f"{field} is invalid")
    return value


def validate_commit(value: Any, *, field: str) -> str:
    if not isinstance(value, str) or COMMIT_PATTERN.fullmatch(value) is None:
        raise ValueError(f"{field} is invalid")
    return value


def absolute_path(path: Path) -> Path:
    return Path(os.path.abspath(os.fspath(path)))


def ensure_no_reparse_components(
    path: Path,
    *,
    code: str,
    public_message: str,
) -> Path:
    absolute = absolute_path(path)
    for component in (absolute, *absolute.parents):
        try:
            component.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise RealDiscoveryError(code, public_message) from exc
        if is_reparse_point(component):
            raise RealDiscoveryError(code, public_message)
    return absolute


def resolve_safe_path(
    path: Path,
    *,
    code: str,
    public_message: str,
) -> Path:
    absolute = ensure_no_reparse_components(
        path,
        code=code,
        public_message=public_message,
    )
    try:
        resolved = absolute.resolve(strict=True)
    except OSError as exc:
        raise RealDiscoveryError(code, public_message) from exc
    ensure_no_reparse_components(
        resolved,
        code=code,
        public_message=public_message,
    )
    return resolved


def prepare_derived_root(
    root: Path,
    *,
    forbidden_roots: tuple[Path, ...],
) -> Path:
    raw = ensure_no_reparse_components(
        root,
        code="derived_root_unsafe",
        public_message="real Discovery derived 根目录不安全",
    )
    resolved_forbidden = tuple(
        resolve_safe_path(
            item,
            code="source_artifact_unsafe",
            public_message="real Discovery 来源 artifact 路径不安全",
        )
        for item in forbidden_roots
    )
    for forbidden in resolved_forbidden:
        if raw == forbidden or raw.is_relative_to(forbidden):
            raise RealDiscoveryError(
                "derived_root_overlaps_source",
                "real Discovery 输出不能位于来源 artifact 内",
            )
    try:
        raw.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise RealDiscoveryError(
            "derived_root_unsafe",
            "real Discovery derived 根目录无法创建",
        ) from exc
    resolved = resolve_safe_path(
        raw,
        code="derived_root_unsafe",
        public_message="real Discovery derived 根目录不安全",
    )
    if not resolved.is_dir():
        raise RealDiscoveryError(
            "derived_root_unsafe",
            "real Discovery derived 根目录不是目录",
        )
    for forbidden in resolved_forbidden:
        if resolved == forbidden or resolved.is_relative_to(forbidden):
            raise RealDiscoveryError(
                "derived_root_overlaps_source",
                "real Discovery 输出不能位于来源 artifact 内",
            )
    return resolved


def write_json(path: Path, value: object) -> bytes:
    encoded = canonical_json(value)
    temporary = path.with_name(path.name + ".tmp")
    try:
        with temporary.open("xb") as output:
            output.write(encoded)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    except OSError as exc:
        raise RealDiscoveryError(
            "artifact_write_failed",
            "real Discovery artifact 写入失败",
        ) from exc
    return encoded


def write_bytes(path: Path, content: bytes) -> None:
    temporary = path.with_name(path.name + ".tmp")
    try:
        with temporary.open("xb") as output:
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    except OSError as exc:
        raise RealDiscoveryError(
            "artifact_write_failed",
            "real Discovery artifact 写入失败",
        ) from exc


def verify_canonical_controls(
    artifact: Path,
    expected_manifest_sha256: str,
) -> None:
    manifest_path = artifact / "manifest.json"
    complete_path = artifact / "COMPLETE"
    try:
        if (
            is_reparse_point(manifest_path)
            or is_reparse_point(complete_path)
            or not stat.S_ISREG(manifest_path.lstat().st_mode)
            or not stat.S_ISREG(complete_path.lstat().st_mode)
        ):
            raise OSError("control file is not regular")
        manifest_bytes = manifest_path.read_bytes()
        complete_bytes = complete_path.read_bytes()
    except OSError as exc:
        raise RealDiscoveryError(
            "artifact_control_invalid",
            "real Discovery artifact 控制文件无效",
        ) from exc
    manifest = parse_canonical_json(
        manifest_bytes,
        code="artifact_manifest_not_canonical",
        public_message="real Discovery Manifest 不是确定性 JSON",
    )
    complete = parse_canonical_json(
        complete_bytes,
        code="artifact_complete_not_canonical",
        public_message="real Discovery COMPLETE 不是确定性 JSON",
    )
    actual_hash = hashlib.sha256(manifest_bytes).hexdigest()
    if (
        not isinstance(manifest, dict)
        or actual_hash != expected_manifest_sha256
        or complete
        != {
            "schema_version": 1,
            "manifest_sha256": expected_manifest_sha256,
        }
    ):
        raise RealDiscoveryError(
            "artifact_control_binding_invalid",
            "real Discovery COMPLETE 与 Manifest 绑定无效",
        )


def read_manifest_bound_canonical_json(
    path: Path,
    manifest_record: dict[str, Any],
    *,
    code: str,
    public_message: str,
) -> tuple[Any, bytes]:
    target = resolve_safe_path(
        path,
        code=code,
        public_message=public_message,
    )
    try:
        if not stat.S_ISREG(target.lstat().st_mode):
            raise OSError("artifact report is not regular")
        with target.open("rb") as source:
            before = os.fstat(source.fileno())
            raw = source.read()
            after_handle = os.fstat(source.fileno())
        after_path = target.lstat()
    except OSError as exc:
        raise RealDiscoveryError(code, public_message) from exc
    identity = (before.st_size, before.st_mtime_ns, before.st_ino)
    if (
        identity
        != (
            after_handle.st_size,
            after_handle.st_mtime_ns,
            after_handle.st_ino,
        )
        or identity
        != (
            after_path.st_size,
            after_path.st_mtime_ns,
            after_path.st_ino,
        )
        or before.st_size != manifest_record.get("size")
        or before.st_mtime_ns != manifest_record.get("mtime_ns")
        or hashlib.sha256(raw).hexdigest() != manifest_record.get("sha256")
    ):
        raise RealDiscoveryError(code, public_message)
    return (
        parse_canonical_json(
            raw,
            code=code,
            public_message=public_message,
        ),
        raw,
    )


def verified_artifact(
    artifact: Path,
) -> tuple[Path, str, dict[str, dict[str, Any]]]:
    try:
        root, manifest_hash, records = _verify_manifest_artifact(artifact)
    except ArtifactVerificationError as exc:
        raise RealDiscoveryError(
            "artifact_verification_failed",
            "real Discovery artifact Manifest/COMPLETE 复核失败",
        ) from exc
    verify_canonical_controls(root, manifest_hash)
    return root, manifest_hash, records


def build_and_verify_staging_manifest(staging: Path) -> str:
    manifest = build_manifest(staging)
    manifest_bytes = write_json(staging / "manifest.json", manifest)
    try:
        _verify_staging(staging, manifest_bytes)
    except CaptureError as exc:
        raise RealDiscoveryError(
            "artifact_staging_verification_failed",
            "real Discovery staging Manifest 复核失败",
        ) from exc
    return hashlib.sha256(manifest_bytes).hexdigest()


def verify_staging_manifest(
    staging: Path,
    *,
    expected_manifest_sha256: str,
) -> None:
    try:
        if os.path.lexists(staging / "COMPLETE"):
            raise OSError("staging already contains COMPLETE")
        manifest_bytes = (staging / "manifest.json").read_bytes()
        if (
            hashlib.sha256(manifest_bytes).hexdigest()
            != expected_manifest_sha256
        ):
            raise CaptureError("staging manifest hash changed")
        parse_canonical_json(
            manifest_bytes,
            code="artifact_staging_verification_failed",
            public_message="real Discovery staging Manifest 复核失败",
        )
        _verify_staging(staging, manifest_bytes)
    except (OSError, CaptureError) as exc:
        raise RealDiscoveryError(
            "artifact_staging_verification_failed",
            "real Discovery staging Manifest 复核失败",
        ) from exc


def publish_staging_directory(
    staging: Path,
    destination: Path,
    *,
    manifest_sha256: str,
) -> Path:
    write_json(
        staging / "COMPLETE",
        {
            "schema_version": 1,
            "manifest_sha256": manifest_sha256,
        },
    )
    if os.path.lexists(destination):
        try:
            (staging / "COMPLETE").unlink()
        except OSError as cleanup_exc:
            raise RealDiscoveryError(
                "artifact_publish_cleanup_failed",
                "real Discovery 发布冲突且无法撤销 staging COMPLETE",
            ) from cleanup_exc
        raise RealDiscoveryError(
            "artifact_already_exists",
            "相同 exact binding 的 real Discovery artifact 已存在",
        )
    try:
        os.replace(staging, destination)
    except OSError as exc:
        try:
            (staging / "COMPLETE").unlink(missing_ok=True)
        except OSError as cleanup_exc:
            raise RealDiscoveryError(
                "artifact_publish_cleanup_failed",
                "real Discovery 发布失败且无法撤销 staging COMPLETE",
            ) from cleanup_exc
        raise RealDiscoveryError(
            "artifact_publish_failed",
            "real Discovery artifact 目录原子发布失败",
        ) from exc
    return destination
