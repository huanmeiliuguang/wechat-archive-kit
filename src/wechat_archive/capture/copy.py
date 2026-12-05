from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import time
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Callable

from .manifest import (
    CaptureError,
    build_manifest,
    hash_stable_file,
    is_reparse_point,
    _scan_regular_files,
)
from .publish import _validated_manifest_records


COPY_CHUNK_BYTES = 4 * 1024 * 1024


@dataclass
class CopyStats:
    total_files: int
    total_bytes: int
    copied_files: int = 0
    copied_bytes: int = 0
    skipped_files: int = 0
    skipped_bytes: int = 0


ProgressCallback = Callable[[CopyStats], None]
HealthCheck = Callable[[], None]
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _regular_file_metadata(path: Path, label: str) -> os.stat_result:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise CaptureError(f"cannot inspect source file: {label}") from exc
    if is_reparse_point(path) or not stat.S_ISREG(metadata.st_mode):
        raise CaptureError(f"source is not a regular file: {label}")
    return metadata


def _ensure_directory_chain(root: Path, relative_parent: PurePosixPath) -> Path:
    current = root
    for part in relative_parent.parts:
        current = current / part
        if current.exists():
            if is_reparse_point(current) or not current.is_dir():
                raise CaptureError("destination directory chain is unsafe")
        else:
            current.mkdir()
    return current


def _destination_matches(path: Path, expected: dict[str, Any]) -> bool:
    if not path.exists():
        return False
    if is_reparse_point(path) or not path.is_file():
        raise CaptureError("existing destination is not a regular file")
    actual = hash_stable_file(path, display_name="resume-candidate")
    if (
        actual["size"] != expected["size"]
        or actual["sha256"] != expected["sha256"]
    ):
        return False
    if actual["mtime_ns"] != expected["mtime_ns"]:
        metadata = path.stat()
        os.utime(
            path,
            ns=(metadata.st_atime_ns, int(expected["mtime_ns"])),
        )
    return True


def _copy_one(
    source: Path,
    destination: Path,
    temporary: Path,
    expected: dict[str, Any],
    *,
    chunk_size: int,
) -> None:
    before_path = _regular_file_metadata(source, str(expected["path"]))
    if (
        before_path.st_size != expected["size"]
        or before_path.st_mtime_ns != expected["mtime_ns"]
    ):
        raise CaptureError("source changed after manifest creation")

    digest = hashlib.sha256()
    copied = 0
    temporary.parent.mkdir(parents=True, exist_ok=True)
    try:
        with source.open("rb") as source_stream:
            before_handle = os.fstat(source_stream.fileno())
            with temporary.open("wb") as output:
                while chunk := source_stream.read(chunk_size):
                    output.write(chunk)
                    digest.update(chunk)
                    copied += len(chunk)
                output.flush()
                os.fsync(output.fileno())
            after_handle = os.fstat(source_stream.fileno())
        after_path = _regular_file_metadata(source, str(expected["path"]))
    except OSError as exc:
        raise CaptureError("file copy failed") from exc

    identity_before = (
        before_handle.st_size,
        before_handle.st_mtime_ns,
        before_handle.st_ino,
    )
    identity_after_handle = (
        after_handle.st_size,
        after_handle.st_mtime_ns,
        after_handle.st_ino,
    )
    identity_after_path = (
        after_path.st_size,
        after_path.st_mtime_ns,
        after_path.st_ino,
    )
    if (
        identity_before != identity_after_handle
        or identity_before != identity_after_path
        or copied != expected["size"]
        or digest.hexdigest() != expected["sha256"]
    ):
        raise CaptureError("source changed while copying")

    temporary_metadata = temporary.stat()
    os.utime(
        temporary,
        ns=(temporary_metadata.st_atime_ns, int(expected["mtime_ns"])),
    )
    os.replace(temporary, destination)
    if not _destination_matches(destination, expected):
        raise CaptureError("destination verification failed after copy")


def copy_manifest_payload(
    source_root: Path,
    destination_root: Path,
    parts_root: Path,
    manifest: dict[str, Any],
    *,
    chunk_size: int = COPY_CHUNK_BYTES,
    progress: ProgressCallback | None = None,
) -> CopyStats:
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    source = Path(source_root).resolve(strict=True)
    destination = Path(destination_root).resolve(strict=True)
    parts = Path(parts_root).resolve(strict=True)
    if (
        is_reparse_point(source)
        or is_reparse_point(destination)
        or is_reparse_point(parts)
    ):
        raise CaptureError("copy roots must not be reparse points")
    if destination == source or source in destination.parents:
        raise CaptureError("destination must not be inside source")
    if parts == source or source in parts.parents:
        raise CaptureError("parts directory must not be inside source")

    records = _validated_manifest_records(manifest)
    stats = CopyStats(
        total_files=len(records),
        total_bytes=sum(int(record["size"]) for record in records.values()),
    )
    for relative_text in sorted(records, key=str.casefold):
        expected = records[relative_text]
        relative = PurePosixPath(relative_text)
        source_path = source.joinpath(*relative.parts)
        destination_parent = _ensure_directory_chain(destination, relative.parent)
        destination_path = destination_parent / relative.name
        part_name = hashlib.sha256(relative_text.encode("utf-8")).hexdigest() + ".part"
        temporary_path = parts / part_name

        if _destination_matches(destination_path, expected):
            if temporary_path.exists():
                if is_reparse_point(temporary_path) or not temporary_path.is_file():
                    raise CaptureError("resume part is not a regular file")
                temporary_path.unlink()
            stats.skipped_files += 1
            stats.skipped_bytes += int(expected["size"])
        else:
            _copy_one(
                source_path,
                destination_path,
                temporary_path,
                expected,
                chunk_size=chunk_size,
            )
            stats.copied_files += 1
            stats.copied_bytes += int(expected["size"])
        if progress is not None:
            progress(stats)

    destination_manifest = build_manifest(destination)
    if destination_manifest != manifest:
        raise CaptureError("destination tree does not match source manifest")
    return stats


def build_source_inventory(
    source_root: Path,
    *,
    health_check: HealthCheck | None = None,
) -> dict[str, Any]:
    if health_check is not None:
        health_check()
    source = Path(source_root).resolve(strict=True)
    if is_reparse_point(source):
        raise CaptureError("source root must not be a reparse point")
    scanned = _scan_regular_files(source)
    if health_check is not None:
        health_check()
    records = [
        {
            "path": relative,
            "size": identity[0],
            "mtime_ns": identity[1],
            "file_id": identity[2],
        }
        for relative, (_, identity) in sorted(
            scanned.items(),
            key=lambda item: item[0].casefold(),
        )
    ]
    return {
        "schema_version": 1,
        "file_count": len(records),
        "total_size": sum(record["size"] for record in records),
        "files": records,
    }


def _validated_inventory(
    inventory: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    if not isinstance(inventory, dict) or inventory.get("schema_version") != 1:
        raise CaptureError("unsupported source inventory schema")
    files = inventory.get("files")
    if not isinstance(files, list):
        raise CaptureError("source inventory files must be a list")
    records: dict[str, dict[str, Any]] = {}
    folded: set[str] = set()
    for record in files:
        if not isinstance(record, dict):
            raise CaptureError("source inventory record must be an object")
        path_text = record.get("path")
        path = PurePosixPath(path_text) if isinstance(path_text, str) else None
        if (
            path is None
            or not path_text
            or path.is_absolute()
            or path_text != path.as_posix()
            or "\\" in path_text
            or ".." in path.parts
        ):
            raise CaptureError("source inventory path is invalid")
        if path_text.casefold() in folded:
            raise CaptureError("source inventory path collision")
        folded.add(path_text.casefold())
        for field in ("size", "mtime_ns", "file_id"):
            if type(record.get(field)) is not int or record[field] < 0:
                raise CaptureError(f"source inventory {field} is invalid")
        records[path_text] = record
    if (
        inventory.get("file_count") != len(records)
        or inventory.get("total_size")
        != sum(record["size"] for record in records.values())
    ):
        raise CaptureError("source inventory totals do not match records")
    return records


def _identity(metadata: os.stat_result) -> tuple[int, int, int]:
    return metadata.st_size, metadata.st_mtime_ns, metadata.st_ino


def _inventory_identity(record: dict[str, Any]) -> tuple[int, int, int]:
    return int(record["size"]), int(record["mtime_ns"]), int(record["file_id"])


def _load_capture_journal(
    journal_path: Path,
    inventory: dict[str, dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    if not journal_path.exists():
        return {}
    if is_reparse_point(journal_path) or not journal_path.is_file():
        raise CaptureError("capture journal is not a regular file")
    try:
        with journal_path.open("r+b") as journal:
            raw = journal.read()
            if raw and not raw.endswith(b"\n"):
                final_newline = raw.rfind(b"\n")
                tail_start = final_newline + 1
                tail = raw[tail_start:]
                try:
                    json.loads(tail.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    journal.seek(tail_start)
                    journal.truncate()
                    journal.flush()
                    os.fsync(journal.fileno())
                    raw = raw[:tail_start]
                else:
                    journal.seek(0, os.SEEK_END)
                    journal.write(b"\n")
                    journal.flush()
                    os.fsync(journal.fileno())
                    raw += b"\n"
        raw_lines = raw.decode("utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise CaptureError("capture journal cannot be read safely") from exc
    records: dict[str, dict[str, Any]] = {}
    for index, line in enumerate(raw_lines):
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise CaptureError("capture journal contains invalid JSON") from exc
        path_text = record.get("path") if isinstance(record, dict) else None
        expected = inventory.get(path_text) if isinstance(path_text, str) else None
        if (
            expected is None
            or record.get("size") != expected["size"]
            or record.get("mtime_ns") != expected["mtime_ns"]
            or not isinstance(record.get("sha256"), str)
            or not _SHA256.fullmatch(record["sha256"])
        ):
            raise CaptureError("capture journal record does not match inventory")
        records[path_text] = record
    return records


def _copy_inventory_file(
    source: Path,
    destination: Path,
    inventory_record: dict[str, Any],
    *,
    chunk_size: int,
    health_check: HealthCheck | None,
    rate_limit_bytes_per_second: int | None,
) -> dict[str, Any]:
    expected_identity = _inventory_identity(inventory_record)
    before_path = _regular_file_metadata(source, str(inventory_record["path"]))
    if _identity(before_path) != expected_identity:
        raise CaptureError("source changed after inventory creation")

    digest = hashlib.sha256()
    copied = 0
    copy_started = time.monotonic()
    temporary = destination.with_name(
        f".capture-{hashlib.sha256(str(inventory_record['path']).encode('utf-8')).hexdigest()}.tmp"
    )
    if temporary.exists() and (
        is_reparse_point(temporary) or not temporary.is_file()
    ):
        raise CaptureError("capture temporary path is unsafe")
    if health_check is not None:
        health_check()
    try:
        with source.open("rb") as source_stream:
            before_handle = os.fstat(source_stream.fileno())
            with temporary.open("wb") as output:
                while chunk := source_stream.read(chunk_size):
                    output.write(chunk)
                    digest.update(chunk)
                    copied += len(chunk)
                    if rate_limit_bytes_per_second is not None:
                        expected_elapsed = copied / rate_limit_bytes_per_second
                        delay = expected_elapsed - (time.monotonic() - copy_started)
                        if delay > 0:
                            time.sleep(delay)
                    if health_check is not None and copied % (256 * 1024 * 1024) < len(
                        chunk
                    ):
                        health_check()
                output.flush()
                os.fsync(output.fileno())
            after_handle = os.fstat(source_stream.fileno())
        after_path = _regular_file_metadata(source, str(inventory_record["path"]))
    except OSError as exc:
        raise CaptureError("streaming capture failed") from exc
    if (
        _identity(before_handle) != expected_identity
        or _identity(after_handle) != expected_identity
        or _identity(after_path) != expected_identity
        or copied != inventory_record["size"]
    ):
        raise CaptureError("source changed while streaming capture")

    temporary_metadata = temporary.stat()
    os.utime(
        temporary,
        ns=(temporary_metadata.st_atime_ns, int(inventory_record["mtime_ns"])),
    )
    os.replace(temporary, destination)
    destination_metadata = _regular_file_metadata(
        destination,
        str(inventory_record["path"]),
    )
    if (
        destination_metadata.st_size != inventory_record["size"]
        or destination_metadata.st_mtime_ns != inventory_record["mtime_ns"]
    ):
        raise CaptureError("destination metadata mismatch after capture")
    if health_check is not None:
        health_check()
    return {
        "path": inventory_record["path"],
        "size": inventory_record["size"],
        "mtime_ns": inventory_record["mtime_ns"],
        "sha256": digest.hexdigest(),
    }


def capture_inventory_payload(
    source_root: Path,
    destination_root: Path,
    journal_path: Path,
    inventory: dict[str, Any],
    *,
    chunk_size: int = COPY_CHUNK_BYTES,
    progress: ProgressCallback | None = None,
    health_check: HealthCheck | None = None,
    rate_limit_bytes_per_second: int | None = None,
) -> tuple[dict[str, Any], CopyStats]:
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    if (
        rate_limit_bytes_per_second is not None
        and rate_limit_bytes_per_second <= 0
    ):
        raise ValueError("rate_limit_bytes_per_second must be positive")
    source = Path(source_root).resolve(strict=True)
    destination = Path(destination_root).resolve(strict=True)
    journal = Path(journal_path)
    if (
        is_reparse_point(source)
        or is_reparse_point(destination)
        or (journal.exists() and is_reparse_point(journal))
    ):
        raise CaptureError("capture roots must not be reparse points")
    if (
        destination == source
        or source in destination.parents
        or journal == source
        or source in journal.parents
    ):
        raise CaptureError("capture outputs must not be inside source")

    if health_check is not None:
        health_check()
    inventory_records = _validated_inventory(inventory)
    journal_records = _load_capture_journal(journal, inventory_records)
    stats = CopyStats(
        total_files=len(inventory_records),
        total_bytes=sum(
            int(record["size"]) for record in inventory_records.values()
        ),
    )
    journal.parent.mkdir(parents=True, exist_ok=True)
    with journal.open("a", encoding="utf-8", newline="\n") as journal_stream:
        for relative_text in sorted(inventory_records, key=str.casefold):
            if health_check is not None:
                health_check()
            inventory_record = inventory_records[relative_text]
            relative = PurePosixPath(relative_text)
            source_path = source.joinpath(*relative.parts)
            destination_parent = _ensure_directory_chain(
                destination,
                relative.parent,
            )
            destination_path = destination_parent / relative.name
            existing_record = journal_records.get(relative_text)
            if (
                existing_record is not None
                and _destination_matches(destination_path, existing_record)
            ):
                stats.skipped_files += 1
                stats.skipped_bytes += int(inventory_record["size"])
            else:
                manifest_record = _copy_inventory_file(
                    source_path,
                    destination_path,
                    inventory_record,
                    chunk_size=chunk_size,
                    health_check=health_check,
                    rate_limit_bytes_per_second=rate_limit_bytes_per_second,
                )
                journal_stream.write(
                    json.dumps(
                        manifest_record,
                        ensure_ascii=True,
                        sort_keys=True,
                        separators=(",", ":"),
                    )
                    + "\n"
                )
                journal_stream.flush()
                os.fsync(journal_stream.fileno())
                journal_records[relative_text] = manifest_record
                stats.copied_files += 1
                stats.copied_bytes += int(inventory_record["size"])
            if progress is not None:
                progress(stats)

    final_inventory = build_source_inventory(source, health_check=health_check)
    if final_inventory != inventory:
        raise CaptureError("source tree changed during streaming capture")
    if set(journal_records) != set(inventory_records):
        raise CaptureError("capture journal is incomplete")

    manifest_records = [
        journal_records[path_text]
        for path_text in sorted(journal_records, key=str.casefold)
    ]
    manifest = {
        "schema_version": 1,
        "file_count": len(manifest_records),
        "total_size": sum(record["size"] for record in manifest_records),
        "files": manifest_records,
    }
    # This is the single mandatory full read of the destination payload. During
    # resume, journaled candidates were additionally read because skipping them
    # without validating their bytes would make recovery unsafe.
    destination_manifest = build_manifest(destination)
    if destination_manifest != manifest:
        raise CaptureError("captured destination does not match capture journal")
    if health_check is not None:
        health_check()
    return manifest, stats
