from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import stat
import sys
import uuid
from pathlib import Path, PurePosixPath
from typing import Any, Sequence

from wechat_archive.capture.manifest import (
    CaptureError,
    build_manifest,
    hash_stable_file,
    is_reparse_point,
)
from wechat_archive.capture.publish import (
    _validated_manifest_records,
    _verify_staging,
)
from wechat_archive.verification import (
    ArtifactVerificationError,
    _verify_manifest_artifact,
    verify_a7b_materialization,
)


_MATERIALIZATION_ID = re.compile(r"^pc-local-full-[A-Za-z0-9._-]{1,100}$")
_REPORT_KEYS = {
    "schema_version",
    "evidence_kind",
    "semantic_interpretation",
    "source_snapshot_id",
    "source_snapshot_manifest_sha256",
    "source_materialization_id",
    "source_materialization_manifest_sha256",
    "database_count",
    "schema_object_count",
    "databases",
}
_DATABASE_KEYS = {
    "relative_path",
    "status",
    "output_sha256",
    "page_count",
    "schema_object_count",
    "schema_objects",
}
_SCHEMA_OBJECT_KEYS = {
    "object_type",
    "name",
    "table_name",
    "root_page",
    "sql",
}


class SchemaInventoryError(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


def _absolute_path(path: Path) -> Path:
    return Path(os.path.abspath(os.fspath(path)))


def _ensure_no_reparse_components(
    path: Path,
    *,
    code: str,
    public_message: str,
) -> Path:
    absolute = _absolute_path(path)
    for component in (absolute, *absolute.parents):
        try:
            component.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise SchemaInventoryError(code, public_message) from exc
        if is_reparse_point(component):
            raise SchemaInventoryError(code, public_message)
    return absolute


def _resolve_safe_path(
    path: Path,
    *,
    code: str,
    public_message: str,
) -> Path:
    absolute = _ensure_no_reparse_components(
        path,
        code=code,
        public_message=public_message,
    )
    try:
        resolved = absolute.resolve(strict=True)
    except OSError as exc:
        raise SchemaInventoryError(code, public_message) from exc
    _ensure_no_reparse_components(
        resolved,
        code=code,
        public_message=public_message,
    )
    return resolved


def _read_manifest_bound_json(
    path: Path,
    manifest_record: dict[str, Any],
    *,
    code: str,
    public_message: str,
) -> Any:
    target = _resolve_safe_path(
        path,
        code=code,
        public_message=public_message,
    )
    try:
        if not stat.S_ISREG(target.lstat().st_mode):
            raise OSError("report is not a regular file")
        with target.open("rb") as source:
            before = os.fstat(source.fileno())
            raw = source.read()
            after_handle = os.fstat(source.fileno())
        after_path = target.lstat()
    except OSError as exc:
        raise SchemaInventoryError(code, public_message) from exc
    before_identity = (before.st_size, before.st_mtime_ns, before.st_ino)
    if (
        before_identity
        != (after_handle.st_size, after_handle.st_mtime_ns, after_handle.st_ino)
        or before_identity
        != (after_path.st_size, after_path.st_mtime_ns, after_path.st_ino)
        or before.st_size != manifest_record.get("size")
        or before.st_mtime_ns != manifest_record.get("mtime_ns")
        or hashlib.sha256(raw).hexdigest() != manifest_record.get("sha256")
    ):
        raise SchemaInventoryError(code, public_message)
    try:
        def reject_duplicate_keys(
            pairs: list[tuple[str, Any]],
        ) -> dict[str, Any]:
            value: dict[str, Any] = {}
            for key, item in pairs:
                if key in value:
                    raise ValueError("duplicate JSON key")
                value[key] = item
            return value

        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=reject_duplicate_keys,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise SchemaInventoryError(code, public_message) from exc


def _write_json(path: Path, value: object) -> bytes:
    encoded = json.dumps(
        value,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("wb") as output:
        output.write(encoded)
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, path)
    return encoded


def _coverage_records(materialization: Path) -> tuple[dict[str, Any], ...]:
    try:
        coverage = json.loads(
            (materialization / "coverage-report.json").read_text(
                encoding="utf-8"
            )
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SchemaInventoryError(
            "coverage_report_invalid",
            "A7B coverage report 无法读取",
        ) from exc
    records = coverage.get("databases")
    if (
        coverage.get("complete") is not True
        or coverage.get("status") != "complete"
        or not isinstance(records, list)
        or coverage.get("database_count") != len(records)
        or coverage.get("failed_count") != 0
    ):
        raise SchemaInventoryError(
            "coverage_report_partial",
            "A7B coverage report 不是完整状态",
        )
    validated: list[dict[str, Any]] = []
    seen: set[str] = set()
    for record in records:
        if not isinstance(record, dict):
            raise SchemaInventoryError(
                "coverage_record_invalid",
                "A7B coverage record 无效",
            )
        relative_text = record.get("relative_path")
        status = record.get("status")
        relative = (
            PurePosixPath(relative_text)
            if isinstance(relative_text, str)
            else None
        )
        if (
            relative is None
            or not relative_text
            or relative.is_absolute()
            or relative.as_posix() != relative_text
            or "\\" in relative_text
            or ".." in relative.parts
            or relative_text.casefold() in seen
            or status not in {"materialized", "empty"}
        ):
            raise SchemaInventoryError(
                "coverage_record_invalid",
                "A7B coverage record 路径或状态无效",
            )
        seen.add(relative_text.casefold())
        validated.append(record)
    return tuple(validated)


def _database_schema(path: Path) -> dict[str, Any]:
    with path.open("rb") as source:
        if source.read(16) != b"SQLite format 3\x00":
            raise SchemaInventoryError(
                "sqlite_header_invalid",
                "materialization 数据库缺少标准 SQLite header",
            )
    uri = path.resolve(strict=True).as_uri() + "?mode=ro&immutable=1"
    try:
        connection = sqlite3.connect(uri, uri=True)
        connection.execute("PRAGMA query_only = ON")
        try:
            quick_check = connection.execute("PRAGMA quick_check").fetchall()
            if quick_check != [("ok",)]:
                raise SchemaInventoryError(
                    "sqlite_quick_check_failed",
                    "materialization 数据库 quick_check 未通过",
                )
            objects = [
                {
                    "object_type": row[0],
                    "name": row[1],
                    "table_name": row[2],
                    "root_page": row[3],
                    "sql": row[4],
                }
                for row in connection.execute(
                    """
                    SELECT type, name, tbl_name, rootpage, sql
                    FROM sqlite_schema
                    ORDER BY type, name
                    """
                ).fetchall()
            ]
            page_count = int(
                connection.execute("PRAGMA page_count").fetchone()[0]
            )
        finally:
            connection.close()
    except sqlite3.Error as exc:
        raise SchemaInventoryError(
            "sqlite_schema_read_failed",
            "materialization 数据库只读 Schema 读取失败",
        ) from exc
    return {
        "page_count": page_count,
        "schema_object_count": len(objects),
        "schema_objects": objects,
    }


def build_schema_inventory(
    materialization: Path,
    source_snapshot: Path,
) -> dict[str, Any]:
    source = _resolve_safe_path(
        materialization,
        code="materialization_reparse_point",
        public_message="materialization 根目录或父路径不安全",
    )
    if not source.is_dir():
        raise SchemaInventoryError(
            "materialization_reparse_point",
            "materialization 根目录或父路径不安全",
        )
    try:
        verification = verify_a7b_materialization(source, source_snapshot)
        manifest_sha256 = str(verification["manifest_sha256"])
    except (
        ArtifactVerificationError,
        CaptureError,
    ) as exc:
        raise SchemaInventoryError(
            "materialization_verification_failed",
            "A7B materialization 完整性复核失败",
        ) from exc
    records = _coverage_records(source)
    try:
        materialization_manifest = json.loads(
            (source / "manifest.json").read_text(encoding="utf-8")
        )
        manifest_records = _validated_manifest_records(
            materialization_manifest
        )
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        CaptureError,
    ) as exc:
        raise SchemaInventoryError(
            "materialization_manifest_invalid",
            "A7B materialization Manifest 无效",
        ) from exc
    database_root = _resolve_safe_path(
        source / "databases",
        code="materialization_database_root_invalid",
        public_message="materialization 数据库根目录无效",
    )
    if not database_root.is_dir():
        raise SchemaInventoryError(
            "materialization_database_root_invalid",
            "materialization 数据库根目录无效",
        )
    facts: list[dict[str, Any]] = []
    total_schema_objects = 0
    for index, record in enumerate(records, start=1):
        relative = PurePosixPath(record["relative_path"])
        database = database_root.joinpath(*relative.parts)
        resolved = _resolve_safe_path(
            database,
            code="database_path_unsafe",
            public_message="materialization 数据库路径不安全",
        )
        if database_root not in resolved.parents:
            raise SchemaInventoryError(
                "database_path_escape",
                "materialization 数据库路径越界",
            )
        if not resolved.is_file():
            raise SchemaInventoryError(
                "database_path_unsafe",
                "materialization 数据库不是普通文件",
            )
        manifest_record = manifest_records.get(
            f"databases/{record['relative_path']}"
        )
        if (
            manifest_record is None
            or record.get("output_sha256") != manifest_record["sha256"]
        ):
            raise SchemaInventoryError(
                "coverage_manifest_mismatch",
                "A7B coverage 与 Manifest 数据库哈希不一致",
            )
        schema = _database_schema(resolved)
        try:
            observed = hash_stable_file(
                resolved,
                display_name=f"database-{index}",
            )
        except CaptureError as exc:
            raise SchemaInventoryError(
                "materialization_changed_during_inventory",
                "A7B materialization 在 Schema 盘点期间发生变化",
            ) from exc
        if any(
            observed[field] != manifest_record[field]
            for field in ("size", "mtime_ns", "sha256")
        ):
            raise SchemaInventoryError(
                "materialization_changed_during_inventory",
                "A7B materialization 在 Schema 盘点期间发生变化",
            )
        total_schema_objects += int(schema["schema_object_count"])
        facts.append(
            {
                "relative_path": record["relative_path"],
                "status": record["status"],
                "output_sha256": record["output_sha256"],
                **schema,
            }
        )
        if index % 10 == 0 or index == len(records):
            print(f"Schema inventory progress: databases={index}/{len(records)}")
    try:
        final_verification = verify_a7b_materialization(
            source,
            source_snapshot,
        )
    except ArtifactVerificationError as exc:
        raise SchemaInventoryError(
            "materialization_changed_during_inventory",
            "A7B materialization 在 Schema 盘点期间发生变化",
        ) from exc
    if final_verification["manifest_sha256"] != manifest_sha256:
        raise SchemaInventoryError(
            "materialization_changed_during_inventory",
            "A7B materialization 在 Schema 盘点期间发生变化",
        )
    return {
        "schema_version": 1,
        "evidence_kind": "sqlite_schema_direct_read",
        "semantic_interpretation": "none",
        "source_snapshot_id": verification["source_snapshot_id"],
        "source_snapshot_manifest_sha256": verification[
            "source_snapshot_manifest_sha256"
        ],
        "source_materialization_id": source.name,
        "source_materialization_manifest_sha256": manifest_sha256,
        "database_count": len(facts),
        "schema_object_count": total_schema_objects,
        "databases": facts,
    }


def publish_schema_inventory(
    materialization: Path,
    source_snapshot: Path,
    derived_root: Path,
) -> Path:
    inventory = build_schema_inventory(materialization, source_snapshot)
    materialization_id = str(inventory["source_materialization_id"])
    if not _MATERIALIZATION_ID.fullmatch(materialization_id):
        raise SchemaInventoryError(
            "materialization_id_invalid",
            "materialization id 无效",
        )
    root_source = _ensure_no_reparse_components(
        Path(derived_root),
        code="derived_root_unsafe",
        public_message="derived Schema inventory 根目录不安全",
    )
    root_source.mkdir(parents=True, exist_ok=True)
    root = _resolve_safe_path(
        root_source,
        code="derived_root_unsafe",
        public_message="derived Schema inventory 根目录不安全",
    )
    if not root.is_dir():
        raise SchemaInventoryError(
            "derived_root_unsafe",
            "derived Schema inventory 根目录不安全",
        )
    destination = root / materialization_id
    if destination.exists():
        raise SchemaInventoryError(
            "schema_inventory_exists",
            "该 materialization 的 Schema inventory 已存在",
        )
    staging = root / f".staging-{materialization_id}-{uuid.uuid4().hex[:8]}"
    staging.mkdir()
    _write_json(staging / "schema-inventory.json", inventory)
    manifest = build_manifest(staging)
    manifest_bytes = _write_json(staging / "manifest.json", manifest)
    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    try:
        _verify_staging(staging, manifest_bytes)
    except CaptureError as exc:
        raise SchemaInventoryError(
            "schema_inventory_verification_failed",
            "Schema inventory staging 完整性校验失败",
        ) from exc
    _write_json(
        staging / "COMPLETE",
        {
            "schema_version": 1,
            "manifest_sha256": manifest_sha256,
        },
    )
    try:
        os.replace(staging, destination)
    except OSError as exc:
        complete = staging / "COMPLETE"
        try:
            complete.unlink(missing_ok=True)
        except OSError as cleanup_exc:
            raise SchemaInventoryError(
                "schema_inventory_publish_cleanup_failed",
                "Schema inventory 发布失败且无法撤销 staging COMPLETE",
            ) from cleanup_exc
        raise SchemaInventoryError(
            "schema_inventory_publish_failed",
            "Schema inventory 目录原子发布失败",
        ) from exc
    return destination


def verify_schema_inventory(
    artifact: Path,
    materialization: Path,
    source_snapshot: Path,
) -> dict[str, Any]:
    safe_artifact = _resolve_safe_path(
        artifact,
        code="schema_inventory_artifact_invalid",
        public_message="Schema inventory 发布物目录边界无效",
    )
    safe_materialization = _resolve_safe_path(
        materialization,
        code="materialization_verification_failed",
        public_message="Schema inventory 来源 materialization 边界无效",
    )
    try:
        root, manifest_sha256, manifest_records = (
            _verify_manifest_artifact(safe_artifact)
        )
    except ArtifactVerificationError as exc:
        raise SchemaInventoryError(
            "schema_inventory_artifact_invalid",
            "Schema inventory 发布物完整性复核失败",
        ) from exc
    if set(manifest_records) != {"schema-inventory.json"}:
        raise SchemaInventoryError(
            "schema_inventory_scope_invalid",
            "Schema inventory Manifest 覆盖范围无效",
        )
    report = _read_manifest_bound_json(
        root / "schema-inventory.json",
        manifest_records["schema-inventory.json"],
        code="schema_inventory_report_invalid",
        public_message="Schema inventory 报告无法稳定读取",
    )
    source = safe_materialization
    if (
        not isinstance(report, dict)
        or set(report) != _REPORT_KEYS
        or root.name != source.name
        or _MATERIALIZATION_ID.fullmatch(root.name) is None
    ):
        raise SchemaInventoryError(
            "schema_inventory_identity_invalid",
            "Schema inventory 与 materialization 身份不一致",
        )
    try:
        materialization_evidence = verify_a7b_materialization(
            source,
            source_snapshot,
        )
        coverage_records = _coverage_records(source)
    except (
        ArtifactVerificationError,
        CaptureError,
        SchemaInventoryError,
    ) as exc:
        raise SchemaInventoryError(
            "materialization_verification_failed",
            "Schema inventory 来源 materialization 复核失败",
        ) from exc
    databases = report.get("databases")
    if (
        report.get("schema_version") != 1
        or type(report.get("schema_version")) is not int
        or report.get("evidence_kind") != "sqlite_schema_direct_read"
        or report.get("semantic_interpretation") != "none"
        or report.get("source_snapshot_id")
        != materialization_evidence["source_snapshot_id"]
        or report.get("source_snapshot_manifest_sha256")
        != materialization_evidence["source_snapshot_manifest_sha256"]
        or report.get("source_materialization_id") != source.name
        or report.get("source_materialization_manifest_sha256")
        != materialization_evidence["manifest_sha256"]
        or not isinstance(databases, list)
        or type(report.get("database_count")) is not int
        or report.get("database_count") != len(databases)
        or type(report.get("schema_object_count")) is not int
        or report["schema_object_count"] < 0
        or len(databases) != len(coverage_records)
    ):
        raise SchemaInventoryError(
            "schema_inventory_contract_invalid",
            "Schema inventory 报告不满足事实盘点合同",
        )
    database_root = source / "databases"
    database_root_resolved = _resolve_safe_path(
        database_root,
        code="materialization_database_root_invalid",
        public_message="materialization 数据库根目录无效",
    )
    if not database_root_resolved.is_dir():
        raise SchemaInventoryError(
            "materialization_database_root_invalid",
            "materialization 数据库根目录无效",
        )
    total_schema_objects = 0
    for report_record, coverage_record in zip(
        databases,
        coverage_records,
        strict=True,
    ):
        if not isinstance(report_record, dict):
            raise SchemaInventoryError(
                "schema_inventory_database_invalid",
                "Schema inventory 数据库记录无效",
            )
        if set(report_record) != _DATABASE_KEYS:
            raise SchemaInventoryError(
                "schema_inventory_database_invalid",
                "Schema inventory 数据库记录字段无效",
            )
        schema_objects = report_record.get("schema_objects")
        if (
            not isinstance(schema_objects, list)
            or type(report_record.get("page_count")) is not int
            or report_record["page_count"] < 0
            or type(report_record.get("schema_object_count")) is not int
            or report_record["schema_object_count"] < 0
            or report_record["schema_object_count"] != len(schema_objects)
            or any(
                not isinstance(schema_object, dict)
                or set(schema_object) != _SCHEMA_OBJECT_KEYS
                or not isinstance(schema_object.get("object_type"), str)
                or not isinstance(schema_object.get("name"), str)
                or not isinstance(schema_object.get("table_name"), str)
                or type(schema_object.get("root_page")) is not int
                or schema_object["root_page"] < 0
                or (
                    schema_object.get("sql") is not None
                    and not isinstance(schema_object.get("sql"), str)
                )
                for schema_object in schema_objects
            )
        ):
            raise SchemaInventoryError(
                "schema_inventory_database_invalid",
                "Schema inventory Schema 对象字段无效",
            )
        relative_text = report_record.get("relative_path")
        relative = (
            PurePosixPath(relative_text)
            if isinstance(relative_text, str)
            else None
        )
        if (
            relative is None
            or not relative_text
            or relative.is_absolute()
            or relative.as_posix() != relative_text
            or "\\" in relative_text
            or ".." in relative.parts
            or relative_text != coverage_record.get("relative_path")
            or report_record.get("status") != coverage_record.get("status")
            or report_record.get("output_sha256")
            != coverage_record.get("output_sha256")
        ):
            raise SchemaInventoryError(
                "schema_inventory_database_invalid",
                "Schema inventory 数据库来源记录不一致",
            )
        database = database_root.joinpath(*relative.parts)
        resolved = _resolve_safe_path(
            database,
            code="schema_inventory_database_missing",
            public_message="Schema inventory 来源数据库不存在或路径不安全",
        )
        if (
            database_root_resolved not in resolved.parents
            or not resolved.is_file()
        ):
            raise SchemaInventoryError(
                "schema_inventory_database_unsafe",
                "Schema inventory 来源数据库边界无效",
            )
        direct_schema = _database_schema(resolved)
        if any(
            report_record.get(field) != direct_schema[field]
            for field in (
                "page_count",
                "schema_object_count",
                "schema_objects",
            )
        ):
            raise SchemaInventoryError(
                "schema_inventory_database_mismatch",
                "Schema inventory 与数据库直接读取结果不一致",
            )
        try:
            observed = hash_stable_file(
                resolved,
                display_name="schema-inventory-source-database",
            )
        except CaptureError as exc:
            raise SchemaInventoryError(
                "schema_inventory_source_changed",
                "Schema inventory 来源 materialization 在验证期间发生变化",
            ) from exc
        if (
            observed["sha256"] != report_record["output_sha256"]
            or observed["size"] != coverage_record.get("output_size")
        ):
            raise SchemaInventoryError(
                "schema_inventory_source_changed",
                "Schema inventory 来源 materialization 在验证期间发生变化",
            )
        total_schema_objects += int(direct_schema["schema_object_count"])
    if report.get("schema_object_count") != total_schema_objects:
        raise SchemaInventoryError(
            "schema_inventory_totals_mismatch",
            "Schema inventory Schema 对象汇总不一致",
        )
    try:
        final_materialization_evidence = verify_a7b_materialization(
            source,
            source_snapshot,
        )
        (
            final_root,
            final_manifest_sha256,
            final_manifest_records,
        ) = _verify_manifest_artifact(safe_artifact)
    except ArtifactVerificationError as exc:
        raise SchemaInventoryError(
            "schema_inventory_changed_during_verification",
            "Schema inventory 或来源在验证期间发生变化",
        ) from exc
    if (
        final_materialization_evidence["manifest_sha256"]
        != materialization_evidence["manifest_sha256"]
        or final_root != root
        or final_manifest_sha256 != manifest_sha256
        or final_manifest_records != manifest_records
    ):
        raise SchemaInventoryError(
            "schema_inventory_changed_during_verification",
            "Schema inventory 或来源在验证期间发生变化",
        )
    return {
        "artifact_kind": "schema-inventory",
        "artifact_id": root.name,
        "manifest_sha256": manifest_sha256,
        "source_materialization_id": source.name,
        "source_snapshot_id": materialization_evidence[
            "source_snapshot_id"
        ],
        "source_snapshot_manifest_sha256": materialization_evidence[
            "source_snapshot_manifest_sha256"
        ],
        "source_materialization_manifest_sha256": materialization_evidence[
            "manifest_sha256"
        ],
        "database_count": len(databases),
        "schema_object_count": total_schema_objects,
        "semantic_interpretation": "none",
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build a fact-only read-only SQLite Schema inventory",
    )
    parser.add_argument("--materialization", type=Path, required=True)
    parser.add_argument("--source-snapshot", type=Path, required=True)
    parser.add_argument(
        "--derived-root",
        type=Path,
        default=Path(
            r"X:\path\to\wechat-archive-kit-data\derived\schema-inventories"
        ),
    )
    args = parser.parse_args(argv)
    try:
        published = publish_schema_inventory(
            args.materialization,
            args.source_snapshot,
            args.derived_root,
        )
    except SchemaInventoryError as exc:
        print(f"SCHEMA INVENTORY FAILED: {exc.public_message}")
        return 2
    except Exception:
        print("SCHEMA INVENTORY FAILED: 未分类错误已去敏")
        return 3
    print(
        "SCHEMA INVENTORY SUCCESS: "
        f"materialization_id={published.name}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
