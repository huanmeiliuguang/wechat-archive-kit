from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path
from typing import Any


class CaptureError(RuntimeError):
    """Raised when a source cannot be captured without ambiguity."""


def is_reparse_point(path: Path) -> bool:
    metadata = path.lstat()
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    file_attributes = getattr(metadata, "st_file_attributes", 0)
    return path.is_symlink() or bool(file_attributes & reparse_flag)


def _file_identity(metadata: os.stat_result) -> tuple[int, int, int]:
    return metadata.st_size, metadata.st_mtime_ns, metadata.st_ino


def _scan_regular_files(root: Path) -> dict[str, tuple[Path, tuple[int, int, int]]]:
    records: dict[str, tuple[Path, tuple[int, int, int]]] = {}
    casefolded_paths: set[str] = set()
    pending = [root]

    while pending:
        directory = pending.pop()
        try:
            entries = sorted(
                os.scandir(directory),
                key=lambda entry: entry.name.casefold(),
            )
        except OSError as exc:
            relative = directory.relative_to(root).as_posix() or "."
            raise CaptureError(f"cannot enumerate source directory: {relative}") from exc

        for entry in entries:
            path = Path(entry.path)
            relative_path = path.relative_to(root).as_posix()
            folded = relative_path.casefold()
            if folded in casefolded_paths:
                raise CaptureError(
                    f"case-insensitive path collision: {relative_path}"
                )
            casefolded_paths.add(folded)

            try:
                # Windows DirEntry.stat() may report st_ino=0 while Path.lstat()
                # returns the stable file ID, so identity checks use lstat().
                metadata = path.lstat()
            except OSError as exc:
                raise CaptureError(
                    f"cannot inspect source entry: {relative_path}"
                ) from exc

            reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
            file_attributes = getattr(metadata, "st_file_attributes", 0)
            if entry.is_symlink() or bool(file_attributes & reparse_flag):
                raise CaptureError(f"reparse points are not allowed: {relative_path}")
            if entry.is_dir(follow_symlinks=False):
                pending.append(path)
                continue
            if not entry.is_file(follow_symlinks=False):
                raise CaptureError(f"unsupported source entry: {relative_path}")

            records[relative_path] = (path, _file_identity(metadata))

    return records


def hash_stable_file(
    path: Path,
    *,
    display_name: str | None = None,
    chunk_size: int = 1024 * 1024,
) -> dict[str, Any]:
    label = display_name or path.name
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    if is_reparse_point(path):
        raise CaptureError(f"reparse points are not allowed: {label}")

    digest = hashlib.sha256()

    try:
        with path.open("rb") as source:
            before = os.fstat(source.fileno())
            while chunk := source.read(chunk_size):
                digest.update(chunk)
            after_handle = os.fstat(source.fileno())
        after_path = path.lstat()
    except OSError as exc:
        raise CaptureError(f"cannot hash source file: {label}") from exc

    if is_reparse_point(path):
        raise CaptureError(f"reparse points are not allowed: {label}")
    if not stat.S_ISREG(after_path.st_mode):
        raise CaptureError(f"source is no longer a regular file: {label}")
    before_identity = _file_identity(before)
    if before_identity != _file_identity(after_handle):
        raise CaptureError(f"source changed while hashing: {label}")
    if before_identity != _file_identity(after_path):
        raise CaptureError(f"source path changed while hashing: {label}")

    return {
        "size": after_path.st_size,
        "mtime_ns": after_path.st_mtime_ns,
        "sha256": digest.hexdigest(),
    }


def build_manifest(source_root: Path) -> dict[str, Any]:
    source = Path(source_root)
    if is_reparse_point(source):
        raise CaptureError("source root must not be a reparse point")
    root = source.resolve(strict=True)
    if not root.is_dir():
        raise CaptureError(f"source root is not a directory: {root}")

    initial_files = _scan_regular_files(root)
    records: list[dict[str, Any]] = []
    for relative_path in sorted(initial_files, key=str.casefold):
        path, initial_identity = initial_files[relative_path]
        if _file_identity(path.lstat()) != initial_identity:
            raise CaptureError(f"source changed before hashing: {relative_path}")
        record = {"path": relative_path}
        record.update(hash_stable_file(path, display_name=relative_path))
        if _file_identity(path.lstat()) != initial_identity:
            raise CaptureError(f"source changed while building manifest: {relative_path}")
        records.append(record)

    final_files = _scan_regular_files(root)
    initial_identities = {
        relative_path: identity
        for relative_path, (_, identity) in initial_files.items()
    }
    final_identities = {
        relative_path: identity
        for relative_path, (_, identity) in final_files.items()
    }
    if final_identities != initial_identities:
        raise CaptureError("source directory changed while building manifest")

    return {
        "schema_version": 1,
        "file_count": len(records),
        "total_size": sum(record["size"] for record in records),
        "files": records,
    }
