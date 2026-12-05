from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from .manifest import (
    CaptureError,
    _scan_regular_files,
    build_manifest,
    is_reparse_point,
)


_SNAPSHOT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_CONTROL_FILES = {"manifest.json", "complete", "complete.tmp"}


def _validated_manifest_records(manifest: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise CaptureError("unsupported manifest schema")
    if type(manifest.get("file_count")) is not int:
        raise CaptureError("manifest file_count must be an integer")
    if type(manifest.get("total_size")) is not int:
        raise CaptureError("manifest total_size must be an integer")
    files = manifest.get("files")
    if not isinstance(files, list):
        raise CaptureError("manifest files must be a list")

    records: dict[str, dict[str, Any]] = {}
    casefolded_paths: set[str] = set()
    for record in files:
        if not isinstance(record, dict):
            raise CaptureError("manifest file record must be an object")
        path_text = record.get("path")
        size = record.get("size")
        mtime_ns = record.get("mtime_ns")
        sha256 = record.get("sha256")
        if not isinstance(path_text, str) or not path_text:
            raise CaptureError("manifest path must be a non-empty string")
        path = PurePosixPath(path_text)
        if (
            path.is_absolute()
            or path_text != path.as_posix()
            or "\\" in path_text
            or ".." in path.parts
            or path_text.casefold() in _CONTROL_FILES
        ):
            raise CaptureError(f"manifest path is not a safe payload path: {path_text}")
        folded = path_text.casefold()
        if folded in casefolded_paths:
            raise CaptureError(f"manifest path collision: {path_text}")
        casefolded_paths.add(folded)
        if type(size) is not int or size < 0:
            raise CaptureError(f"manifest size is invalid: {path_text}")
        if type(mtime_ns) is not int or mtime_ns < 0:
            raise CaptureError(f"manifest mtime_ns is invalid: {path_text}")
        if not isinstance(sha256, str) or not _SHA256.fullmatch(sha256):
            raise CaptureError(f"manifest SHA-256 is invalid: {path_text}")
        records[path_text] = record

    if manifest["file_count"] != len(records):
        raise CaptureError("manifest file_count does not match files")
    if manifest["total_size"] != sum(record["size"] for record in records.values()):
        raise CaptureError("manifest total_size does not match files")
    return records


def _verify_staging(staging: Path, manifest_bytes: bytes) -> None:
    try:
        manifest = json.loads(manifest_bytes)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CaptureError("manifest.json is not valid UTF-8 JSON") from exc
    expected = _validated_manifest_records(manifest)
    actual_manifest = build_manifest(staging)
    actual = {
        record["path"]: record
        for record in actual_manifest["files"]
        if record["path"].casefold() not in _CONTROL_FILES
    }
    if set(actual) != set(expected):
        raise CaptureError("staging file set does not match manifest")
    for path_text, expected_record in expected.items():
        actual_record = actual[path_text]
        for field in ("size", "mtime_ns", "sha256"):
            if actual_record[field] != expected_record[field]:
                raise CaptureError(
                    f"staging {field} does not match manifest: {path_text}"
                )


def _verify_staging_metadata(staging: Path, manifest_bytes: bytes) -> None:
    try:
        manifest = json.loads(manifest_bytes)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CaptureError("manifest.json is not valid UTF-8 JSON") from exc
    expected = _validated_manifest_records(manifest)
    actual = {
        path_text: identity
        for path_text, (_, identity) in _scan_regular_files(staging).items()
        if path_text.casefold() not in _CONTROL_FILES
    }
    if set(actual) != set(expected):
        raise CaptureError("staging file set does not match manifest")
    for path_text, expected_record in expected.items():
        size, mtime_ns, _file_id = actual[path_text]
        if size != expected_record["size"] or mtime_ns != expected_record["mtime_ns"]:
            raise CaptureError(
                f"staging metadata does not match manifest: {path_text}"
            )


def publish_staging(
    staging_directory: Path,
    snapshots_root: Path,
    *,
    snapshot_id: str,
    manifest_sha256: str,
    verify_content: bool = True,
) -> Path:
    snapshot_name = PureWindowsPath(snapshot_id)
    if (
        not _SNAPSHOT_ID.fullmatch(snapshot_id)
        or snapshot_id.rstrip(" .") != snapshot_id
        or snapshot_name.is_reserved()
    ):
        raise CaptureError("snapshot_id contains unsupported characters")
    if not _SHA256.fullmatch(manifest_sha256):
        raise CaptureError("manifest_sha256 must be lowercase SHA-256")

    staging_source = Path(staging_directory)
    snapshots_source = Path(snapshots_root)
    if is_reparse_point(staging_source) or is_reparse_point(snapshots_source):
        raise CaptureError("publication roots must not be reparse points")

    staging = staging_source.resolve(strict=True)
    snapshots = snapshots_source.resolve(strict=True)
    if not staging.is_dir() or not snapshots.is_dir():
        raise CaptureError("staging and snapshots roots must be directories")
    workspace = snapshots.parent
    staging_root_source = workspace / "staging"
    if (
        snapshots.name.casefold() != "snapshots"
        or not staging_root_source.is_dir()
        or is_reparse_point(workspace)
        or is_reparse_point(staging_root_source)
    ):
        raise CaptureError("publication requires a fixed workspace staging/snapshots layout")
    staging_root = staging_root_source.resolve(strict=True)
    if staging.parent != staging_root:
        raise CaptureError("staging must be a direct child of the workspace staging root")
    if staging.stat().st_dev != snapshots.stat().st_dev:
        raise CaptureError("publication requires staging and snapshots on the same volume")

    manifest_path = staging / "manifest.json"
    if not manifest_path.is_file() or is_reparse_point(manifest_path):
        raise CaptureError("staging manifest.json is missing")
    manifest_bytes = manifest_path.read_bytes()
    calculated_manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
    if calculated_manifest_hash != manifest_sha256:
        raise CaptureError("manifest hash does not match manifest.json")

    destination = snapshots / snapshot_id
    if os.path.lexists(destination):
        raise CaptureError(f"snapshot already exists: {destination}")

    complete_path = staging / "COMPLETE"
    complete_temp = staging / "COMPLETE.tmp"
    marker = {
        "schema_version": 1,
        "manifest_sha256": manifest_sha256,
    }
    if os.path.lexists(complete_temp):
        raise CaptureError("staging contains an incomplete publication marker")
    if os.path.lexists(complete_path):
        if is_reparse_point(complete_path) or not complete_path.is_file():
            raise CaptureError("staging COMPLETE marker is not a regular file")
        try:
            existing_marker = json.loads(complete_path.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CaptureError("staging COMPLETE marker is invalid") from exc
        if existing_marker != marker:
            raise CaptureError("staging COMPLETE marker does not match manifest")

    if verify_content:
        _verify_staging(staging, manifest_bytes)
    else:
        # A7A has already performed its one mandatory full destination hash
        # immediately before publication. Rechecking metadata here closes the
        # file-set/size/mtime race without a second 52+ GB content read.
        _verify_staging_metadata(staging, manifest_bytes)

    if not complete_path.exists():
        with complete_temp.open("x", encoding="utf-8", newline="\n") as output:
            json.dump(marker, output, ensure_ascii=True, sort_keys=True)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(complete_temp, complete_path)

    if os.path.lexists(destination):
        raise CaptureError(f"snapshot appeared during publication: {destination}")
    os.replace(staging, destination)
    return destination
