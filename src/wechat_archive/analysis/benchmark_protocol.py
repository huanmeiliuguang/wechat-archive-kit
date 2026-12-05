"""Synthetic-only benchmark protocol and injected scratch harness."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import uuid
from pathlib import Path, PureWindowsPath
from typing import Any, Callable, Iterable, Mapping, Protocol, Sequence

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


_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
_EVIDENCE_SCOPE = "synthetic_fixture_only"
_CONTRACT_KIND = "synthetic_static_benchmark_protocol"
_CONTRACT_VERSION = "wp02c-static-benchmark-v1"
_ENVIRONMENT_KIND = "synthetic_benchmark_environment"
_REPORT_KIND = "synthetic_static_benchmark_smoke"
_PERCENTILE_METHOD = "nearest_rank_no_interpolation"
_CLOCK_KIND = "injected_monotonic_ns"
_CLOCK_UNIT = "ns"
_WORKLOAD_MODE = "synthetic_read_only"
_PERFORMANCE_DECISION = "not_evaluated"
_ARTIFACT_PREFIX = "synthetic-benchmark-smoke"
_MAX_ARTIFACT_ID = 180
_PROTOCOL_FILE = "benchmark-protocol.json"
_ENVIRONMENT_FILE = "benchmark-environment.json"
_REPORT_FILE = "benchmark-report.json"
_PAYLOAD_FILES = {
    _PROTOCOL_FILE,
    _ENVIRONMENT_FILE,
    _REPORT_FILE,
}
_MAX_PROTOCOL_JSON_BYTES = 64 * 1024 * 1024
_MAX_ENVIRONMENT_JSON_BYTES = 1024 * 1024

_SHAPES = (
    "conversation_time_type_filter",
    "person_time_type_filter",
    "keyword_scoped_search",
    "context_window",
    "message_detail_relations",
)
_CACHE_CONDITIONS = (
    "synthetic_runner_reset",
    "synthetic_runner_warm",
)
_CONCURRENCY_MODES = ("single_runner",)

_CASE_KEYS = {
    "case_id",
    "shape_id",
    "parameter_profile_sha256",
    "expected_result_count",
    "expected_ordered_result_sha256",
}
_CONTRACT_KEYS = {
    "schema_version",
    "contract_kind",
    "contract_version",
    "evidence_scope",
    "semantic_interpretation",
    "real_workload_representative",
    "real_profile_qualified",
    "storage_decision_qualified",
    "performance_thresholds_defined",
    "performance_decision",
    "workload_mode",
    "clock_kind",
    "clock_unit",
    "percentile_method",
    "fixture_manifest_sha256",
    "warmup_iterations",
    "measured_iterations",
    "max_cases",
    "max_total_invocations",
    "max_duration_ns",
    "max_result_count",
    "max_output_bytes",
    "max_report_json_bytes",
    "cases",
}
_ENVIRONMENT_KEYS = {
    "schema_version",
    "environment_kind",
    "evidence_scope",
    "real_machine_profile_qualified",
    "runner_id",
    "runner_version",
    "runtime_profile",
    "machine_profile_sha256",
    "configuration_sha256",
    "cache_condition",
    "concurrency_mode",
}
_RUNNER_RESULT_KEYS = {
    "result_count",
    "ordered_result_sha256",
    "output_bytes",
}
_CASE_RESULT_KEYS = {
    "case_id",
    "shape_id",
    "parameter_profile_sha256",
    "attempted_count",
    "success_count",
    "execution_failed_count",
    "correctness_failed_count",
    "percentile_population_count",
    "warmup_durations_ns",
    "measured_durations_ns",
    "measured_output_bytes",
    "result_count",
    "ordered_result_sha256",
    "p50_ns",
    "p95_ns",
}
_REPORT_KEYS = {
    "schema_version",
    "artifact_kind",
    "evidence_scope",
    "semantic_interpretation",
    "real_workload_representative",
    "real_profile_qualified",
    "storage_decision_qualified",
    "performance_thresholds_defined",
    "performance_decision",
    "mechanics_verified",
    "smoke_closed",
    "workload_mode",
    "protocol_version",
    "protocol_sha256",
    "fixture_manifest_sha256",
    "environment_sha256",
    "runner_id",
    "runner_version",
    "clock_kind",
    "clock_unit",
    "percentile_method",
    "cache_condition",
    "concurrency_mode",
    "warmup_iterations",
    "measured_iterations",
    "case_count",
    "total_invocation_count",
    "cases",
}


class BenchmarkProtocolError(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


class SyntheticBenchmarkRunner(Protocol):
    runner_id: str
    runner_version: str
    fixture_manifest_sha256: str

    def prepare(self, scratch_root: Path) -> None: ...

    def reset(self, cache_condition: str) -> None: ...

    def execute(self, case_id: str) -> Mapping[str, object]: ...

    def close(self) -> None: ...


def _fail(code: str, message: str) -> None:
    raise BenchmarkProtocolError(code, message)


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _parse_canonical_json(raw: bytes, *, code: str) -> Any:
    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate JSON key")
            value[key] = item
        return value

    def reject_constant(value: str) -> None:
        raise ValueError(f"unsupported constant: {value}")

    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
        if _canonical_json(value) != raw:
            raise ValueError("noncanonical JSON")
        return value
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        TypeError,
        ValueError,
    ) as exc:
        raise BenchmarkProtocolError(
            code,
            "synthetic benchmark JSON 无效",
        ) from exc


def _freeze_json(value: object, *, code: str) -> Any:
    try:
        raw = _canonical_json(value)
    except (TypeError, ValueError, RuntimeError) as exc:
        raise BenchmarkProtocolError(
            code,
            "synthetic benchmark 输入无法稳定冻结",
        ) from exc
    return _parse_canonical_json(raw, code=code)


def _require_token(value: Any, *, field: str) -> None:
    if (
        not isinstance(value, str)
        or not _TOKEN.fullmatch(value)
        or ".." in value
        or value.rstrip(" .") != value
        or PureWindowsPath(value).is_reserved()
    ):
        _fail("benchmark_token_invalid", f"{field} 必须是受限 token")


def _require_sha256(value: Any, *, field: str) -> None:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        _fail("benchmark_hash_invalid", f"{field} 必须是 SHA-256")


def _require_exact_int(
    value: Any,
    *,
    field: str,
    minimum: int = 0,
    maximum: int | None = None,
) -> None:
    if type(value) is not int or value < minimum:
        _fail("benchmark_integer_invalid", f"{field} 必须是受限整数")
    if maximum is not None and value > maximum:
        _fail("benchmark_integer_invalid", f"{field} 超过上限")


def _require_enum(value: Any, allowed: Iterable[str], *, field: str) -> None:
    if not isinstance(value, str) or value not in allowed:
        _fail("benchmark_enum_invalid", f"{field} 枚举值无效")


def _exact_value_equal(actual: object, expected: object) -> bool:
    return type(actual) is type(expected) and actual == expected


def _validated_cases(
    cases: Any,
    *,
    max_cases: int,
    max_result_count: int,
) -> list[dict[str, Any]]:
    if not isinstance(cases, list) or not cases or len(cases) > max_cases:
        _fail("benchmark_cases_invalid", "Benchmark cases 范围无效")
    checked: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_shapes: set[str] = set()
    for row in cases:
        if not isinstance(row, dict) or set(row) != _CASE_KEYS:
            _fail("benchmark_case_invalid", "Benchmark case 字段无效")
        _require_token(row["case_id"], field="case_id")
        _require_enum(row["shape_id"], _SHAPES, field="shape_id")
        _require_sha256(
            row["parameter_profile_sha256"],
            field="parameter_profile_sha256",
        )
        _require_exact_int(
            row["expected_result_count"],
            field="expected_result_count",
            maximum=max_result_count,
        )
        _require_sha256(
            row["expected_ordered_result_sha256"],
            field="expected_ordered_result_sha256",
        )
        if row["case_id"] in seen_ids:
            _fail("benchmark_case_duplicate", "Benchmark case ID 重复")
        seen_ids.add(row["case_id"])
        seen_shapes.add(row["shape_id"])
        checked.append(dict(row))
    checked.sort(key=lambda row: row["case_id"])
    if checked != cases:
        _fail("benchmark_cases_not_sorted", "Benchmark cases 排序不确定")
    if seen_shapes != set(_SHAPES):
        _fail("benchmark_shape_coverage_invalid", "查询 shape 覆盖不闭合")
    return checked


def build_synthetic_benchmark_protocol(
    *,
    fixture_manifest_sha256: str,
    cases: Sequence[Mapping[str, object]],
    warmup_iterations: int = 1,
    measured_iterations: int = 5,
    max_cases: int = 100,
    max_total_invocations: int = 10_000,
    max_duration_ns: int = 60_000_000_000,
    max_result_count: int = 1_000_000,
    max_output_bytes: int = 1 << 40,
    max_report_json_bytes: int = 16 * 1024 * 1024,
) -> dict[str, Any]:
    _require_sha256(
        fixture_manifest_sha256,
        field="fixture_manifest_sha256",
    )
    for field, value, minimum, maximum in (
        ("warmup_iterations", warmup_iterations, 0, 20),
        ("measured_iterations", measured_iterations, 1, 1_000),
        ("max_cases", max_cases, len(_SHAPES), 10_000),
        ("max_total_invocations", max_total_invocations, 1, 1_000_000),
        ("max_duration_ns", max_duration_ns, 1, 1 << 63),
        ("max_result_count", max_result_count, 0, 100_000_000),
        ("max_output_bytes", max_output_bytes, 0, 1 << 50),
        (
            "max_report_json_bytes",
            max_report_json_bytes,
            1_024,
            64 * 1024 * 1024,
        ),
    ):
        _require_exact_int(
            value,
            field=field,
            minimum=minimum,
            maximum=maximum,
        )
    frozen_cases = _freeze_json(list(cases), code="benchmark_cases_invalid")
    checked_cases = _validated_cases(
        frozen_cases,
        max_cases=max_cases,
        max_result_count=max_result_count,
    )
    invocation_count = len(checked_cases) * (
        warmup_iterations + measured_iterations
    )
    if invocation_count > max_total_invocations:
        _fail(
            "benchmark_invocation_limit_exceeded",
            "Benchmark invocation 总量超过上限",
        )
    return {
        "schema_version": 1,
        "contract_kind": _CONTRACT_KIND,
        "contract_version": _CONTRACT_VERSION,
        "evidence_scope": _EVIDENCE_SCOPE,
        "semantic_interpretation": "none",
        "real_workload_representative": False,
        "real_profile_qualified": False,
        "storage_decision_qualified": False,
        "performance_thresholds_defined": False,
        "performance_decision": _PERFORMANCE_DECISION,
        "workload_mode": _WORKLOAD_MODE,
        "clock_kind": _CLOCK_KIND,
        "clock_unit": _CLOCK_UNIT,
        "percentile_method": _PERCENTILE_METHOD,
        "fixture_manifest_sha256": fixture_manifest_sha256,
        "warmup_iterations": warmup_iterations,
        "measured_iterations": measured_iterations,
        "max_cases": max_cases,
        "max_total_invocations": max_total_invocations,
        "max_duration_ns": max_duration_ns,
        "max_result_count": max_result_count,
        "max_output_bytes": max_output_bytes,
        "max_report_json_bytes": max_report_json_bytes,
        "cases": checked_cases,
    }


def _validated_protocol(protocol: Any) -> dict[str, Any]:
    if not isinstance(protocol, dict) or set(protocol) != _CONTRACT_KEYS:
        _fail("benchmark_protocol_invalid", "Benchmark protocol 字段无效")
    expected = build_synthetic_benchmark_protocol(
        fixture_manifest_sha256=protocol.get("fixture_manifest_sha256"),
        cases=protocol.get("cases"),
        warmup_iterations=protocol.get("warmup_iterations"),
        measured_iterations=protocol.get("measured_iterations"),
        max_cases=protocol.get("max_cases"),
        max_total_invocations=protocol.get("max_total_invocations"),
        max_duration_ns=protocol.get("max_duration_ns"),
        max_result_count=protocol.get("max_result_count"),
        max_output_bytes=protocol.get("max_output_bytes"),
        max_report_json_bytes=protocol.get("max_report_json_bytes"),
    )
    if _canonical_json(protocol) != _canonical_json(expected):
        _fail("benchmark_protocol_invalid", "Benchmark protocol 内容无效")
    return expected


def benchmark_protocol_sha256(protocol: Mapping[str, object]) -> str:
    validated = _validated_protocol(dict(protocol))
    return hashlib.sha256(_canonical_json(validated)).hexdigest()


def build_synthetic_benchmark_environment(
    *,
    runner_id: str,
    runner_version: str,
    runtime_profile: str,
    machine_profile_sha256: str,
    configuration_sha256: str,
    cache_condition: str = "synthetic_runner_warm",
) -> dict[str, Any]:
    for field, value in (
        ("runner_id", runner_id),
        ("runner_version", runner_version),
        ("runtime_profile", runtime_profile),
    ):
        _require_token(value, field=field)
    _require_sha256(
        machine_profile_sha256,
        field="machine_profile_sha256",
    )
    _require_sha256(
        configuration_sha256,
        field="configuration_sha256",
    )
    _require_enum(
        cache_condition,
        _CACHE_CONDITIONS,
        field="cache_condition",
    )
    return {
        "schema_version": 1,
        "environment_kind": _ENVIRONMENT_KIND,
        "evidence_scope": _EVIDENCE_SCOPE,
        "real_machine_profile_qualified": False,
        "runner_id": runner_id,
        "runner_version": runner_version,
        "runtime_profile": runtime_profile,
        "machine_profile_sha256": machine_profile_sha256,
        "configuration_sha256": configuration_sha256,
        "cache_condition": cache_condition,
        "concurrency_mode": "single_runner",
    }


def _validated_environment(environment: Any) -> dict[str, Any]:
    if not isinstance(environment, dict) or set(environment) != _ENVIRONMENT_KEYS:
        _fail(
            "benchmark_environment_invalid",
            "Benchmark environment 字段无效",
        )
    expected = build_synthetic_benchmark_environment(
        runner_id=environment.get("runner_id"),
        runner_version=environment.get("runner_version"),
        runtime_profile=environment.get("runtime_profile"),
        machine_profile_sha256=environment.get("machine_profile_sha256"),
        configuration_sha256=environment.get("configuration_sha256"),
        cache_condition=environment.get("cache_condition"),
    )
    if _canonical_json(environment) != _canonical_json(expected):
        _fail(
            "benchmark_environment_invalid",
            "Benchmark environment 内容无效",
        )
    return expected


def benchmark_environment_sha256(environment: Mapping[str, object]) -> str:
    validated = _validated_environment(dict(environment))
    return hashlib.sha256(_canonical_json(validated)).hexdigest()


def _validate_cache_schedule(
    protocol: dict[str, Any],
    environment: dict[str, Any],
) -> None:
    if (
        environment["cache_condition"] == "synthetic_runner_warm"
        and protocol["warmup_iterations"] < 1
    ):
        _fail(
            "benchmark_cache_schedule_invalid",
            "synthetic_runner_warm 至少需要一次 warmup",
        )


def nearest_rank_percentile(
    values: Sequence[int],
    percentile: int,
) -> int | None:
    _require_exact_int(
        percentile,
        field="percentile",
        minimum=1,
        maximum=100,
    )
    checked: list[int] = []
    for value in values:
        _require_exact_int(value, field="duration_ns")
        checked.append(value)
    if not checked:
        return None
    checked.sort()
    rank = (percentile * len(checked) + 99) // 100
    return checked[rank - 1]


def _absolute_path(path: Path) -> Path:
    return Path(os.path.abspath(os.fspath(path)))


def _ensure_no_reparse_components(path: Path, *, code: str) -> Path:
    absolute = _absolute_path(path)
    for component in (absolute, *absolute.parents):
        try:
            component.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise BenchmarkProtocolError(
                code,
                "benchmark 路径边界无效",
            ) from exc
        if is_reparse_point(component):
            _fail(code, "benchmark 路径包含 reparse point")
    return absolute


def _resolve_safe_path(path: Path, *, code: str) -> Path:
    raw = _ensure_no_reparse_components(path, code=code)
    try:
        resolved = raw.resolve(strict=True)
    except OSError as exc:
        raise BenchmarkProtocolError(
            code,
            "benchmark 路径边界无效",
        ) from exc
    _ensure_no_reparse_components(resolved, code=code)
    return resolved


def _create_scratch_root(path: Path) -> Path:
    raw = _ensure_no_reparse_components(
        path,
        code="benchmark_scratch_unsafe",
    )
    if os.path.lexists(raw):
        _fail(
            "benchmark_scratch_exists",
            "benchmark scratch root 必须不存在",
        )
    parent = _resolve_safe_path(
        raw.parent,
        code="benchmark_scratch_unsafe",
    )
    try:
        raw.mkdir()
    except OSError as exc:
        raise BenchmarkProtocolError(
            "benchmark_scratch_create_failed",
            "benchmark scratch root 创建失败",
        ) from exc
    scratch = _resolve_safe_path(raw, code="benchmark_scratch_unsafe")
    if scratch.parent != parent:
        _fail("benchmark_scratch_unsafe", "benchmark scratch root 越界")
    return scratch


def _write_json(path: Path, value: object) -> bytes:
    raw = _canonical_json(value)
    try:
        with path.open("xb") as output:
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
    except OSError as exc:
        raise BenchmarkProtocolError(
            "benchmark_artifact_write_failed",
            "synthetic benchmark artifact 写入失败",
        ) from exc
    return raw


def _read_bound_json(
    path: Path,
    manifest_record: dict[str, Any],
    *,
    code: str,
    max_bytes: int,
) -> tuple[Any, bytes]:
    target = _resolve_safe_path(path, code=code)
    try:
        if not stat.S_ISREG(target.lstat().st_mode):
            raise OSError("not regular")
        with target.open("rb") as source:
            before = os.fstat(source.fileno())
            if before.st_size > max_bytes:
                _fail(
                    "benchmark_json_limit_exceeded",
                    "synthetic benchmark JSON 超过上限",
                )
            raw = source.read(max_bytes + 1)
            after_handle = os.fstat(source.fileno())
        after_path = target.lstat()
    except BenchmarkProtocolError:
        raise
    except OSError as exc:
        raise BenchmarkProtocolError(
            code,
            "synthetic benchmark artifact 无法稳定读取",
        ) from exc
    identity = (before.st_size, before.st_mtime_ns, before.st_ino)
    if (
        len(raw) > max_bytes
        or identity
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
        or hashlib.sha256(raw).hexdigest()
        != manifest_record.get("sha256")
    ):
        _fail(code, "synthetic benchmark artifact binding 无效")
    return _parse_canonical_json(raw, code=code), raw


def _verify_control_files(
    root: Path,
    expected_manifest_sha256: str,
) -> None:
    try:
        manifest_raw = (root / "manifest.json").read_bytes()
        complete_raw = (root / "COMPLETE").read_bytes()
    except OSError as exc:
        raise BenchmarkProtocolError(
            "benchmark_control_invalid",
            "synthetic benchmark 控制文件无效",
        ) from exc
    manifest = _parse_canonical_json(
        manifest_raw,
        code="benchmark_manifest_not_canonical",
    )
    complete = _parse_canonical_json(
        complete_raw,
        code="benchmark_complete_not_canonical",
    )
    expected_complete = {
        "schema_version": 1,
        "manifest_sha256": expected_manifest_sha256,
    }
    if (
        not isinstance(manifest, dict)
        or hashlib.sha256(manifest_raw).hexdigest()
        != expected_manifest_sha256
        or _canonical_json(complete)
        != _canonical_json(expected_complete)
    ):
        _fail(
            "benchmark_control_binding_invalid",
            "synthetic benchmark 控制文件 binding 无效",
        )


def _verify_artifact(
    artifact: Path,
) -> tuple[Path, str, dict[str, dict[str, Any]]]:
    try:
        root, manifest_sha256, records = _verify_manifest_artifact(
            artifact
        )
    except ArtifactVerificationError as exc:
        raise BenchmarkProtocolError(
            "benchmark_artifact_invalid",
            "synthetic benchmark artifact 完整性复核失败",
        ) from exc
    _verify_control_files(root, manifest_sha256)
    if set(records) != _PAYLOAD_FILES:
        _fail(
            "benchmark_artifact_scope_invalid",
            "synthetic benchmark artifact 文件范围无效",
        )
    return root, manifest_sha256, records


def _artifact_id(parts: Iterable[str]) -> str:
    material = "\x1f".join(parts).encode("utf-8")
    identifier = (
        f"{_ARTIFACT_PREFIX}-"
        f"{hashlib.sha256(material).hexdigest()[:32]}"
    )
    if (
        len(identifier) > _MAX_ARTIFACT_ID
        or identifier.rstrip(" .") != identifier
        or PureWindowsPath(identifier).is_reserved()
    ):
        _fail(
            "benchmark_artifact_id_invalid",
            "synthetic benchmark artifact ID 无效",
        )
    return identifier


def _prepare_output(
    derived_root: Path,
    *,
    artifact_id: str,
) -> tuple[Path, Path]:
    raw_derived = _ensure_no_reparse_components(
        derived_root,
        code="benchmark_derived_root_unsafe",
    )
    try:
        raw_derived.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise BenchmarkProtocolError(
            "benchmark_derived_root_unsafe",
            "synthetic benchmark 输出根目录创建失败",
        ) from exc
    derived = _resolve_safe_path(
        raw_derived,
        code="benchmark_derived_root_unsafe",
    )
    destination = derived / artifact_id
    if os.path.lexists(destination):
        _fail(
            "benchmark_artifact_exists",
            "synthetic benchmark artifact 已存在",
        )
    staging = derived / (
        f".staging-{artifact_id}-{uuid.uuid4().hex[:8]}"
    )
    try:
        staging.mkdir()
    except OSError as exc:
        raise BenchmarkProtocolError(
            "benchmark_staging_create_failed",
            "synthetic benchmark staging 创建失败",
        ) from exc
    staging = _resolve_safe_path(
        staging,
        code="benchmark_staging_unsafe",
    )
    if staging.parent != derived:
        _fail(
            "benchmark_staging_unsafe",
            "synthetic benchmark staging 越界",
        )
    return staging, destination


def _publish_staging(staging: Path, destination: Path) -> Path:
    manifest = build_manifest(staging)
    manifest_raw = _write_json(staging / "manifest.json", manifest)
    manifest_sha256 = hashlib.sha256(manifest_raw).hexdigest()
    try:
        _verify_staging(staging, manifest_raw)
    except CaptureError as exc:
        raise BenchmarkProtocolError(
            "benchmark_staging_verification_failed",
            "synthetic benchmark staging 校验失败",
        ) from exc
    _write_json(
        staging / "COMPLETE",
        {
            "schema_version": 1,
            "manifest_sha256": manifest_sha256,
        },
    )
    if os.path.lexists(destination):
        try:
            (staging / "COMPLETE").unlink()
        except OSError as exc:
            raise BenchmarkProtocolError(
                "benchmark_publish_cleanup_failed",
                "发布冲突且无法撤销 COMPLETE",
            ) from exc
        _fail(
            "benchmark_artifact_exists",
            "synthetic benchmark artifact 已存在",
        )
    try:
        os.replace(staging, destination)
    except OSError as exc:
        try:
            (staging / "COMPLETE").unlink(missing_ok=True)
        except OSError as cleanup_exc:
            raise BenchmarkProtocolError(
                "benchmark_publish_cleanup_failed",
                "发布失败且无法撤销 COMPLETE",
            ) from cleanup_exc
        raise BenchmarkProtocolError(
            "benchmark_publish_failed",
            "synthetic benchmark artifact 原子发布失败",
        ) from exc
    return destination


def _validated_runner_metadata(
    runner: SyntheticBenchmarkRunner,
    *,
    environment: dict[str, Any],
    fixture_manifest_sha256: str,
) -> tuple[str, str, str]:
    try:
        runner_id = runner.runner_id
        runner_version = runner.runner_version
        runner_fixture = runner.fixture_manifest_sha256
        methods = (
            runner.prepare,
            runner.reset,
            runner.execute,
            runner.close,
        )
    except Exception:
        raise BenchmarkProtocolError(
            "benchmark_runner_invalid",
            "Benchmark runner metadata 无效",
        ) from None
    _require_token(runner_id, field="runner_id")
    _require_token(runner_version, field="runner_version")
    _require_sha256(
        runner_fixture,
        field="runner.fixture_manifest_sha256",
    )
    if (
        runner_id != environment["runner_id"]
        or runner_version != environment["runner_version"]
        or runner_fixture != fixture_manifest_sha256
        or not all(callable(method) for method in methods)
    ):
        _fail(
            "benchmark_runner_binding_invalid",
            "Benchmark runner binding 无效",
        )
    return runner_id, runner_version, runner_fixture


def _assert_runner_metadata_unchanged(
    runner: SyntheticBenchmarkRunner,
    *,
    environment: dict[str, Any],
    fixture_manifest_sha256: str,
    expected_metadata: tuple[str, str, str],
) -> None:
    current = _validated_runner_metadata(
        runner,
        environment=environment,
        fixture_manifest_sha256=fixture_manifest_sha256,
    )
    if current != expected_metadata:
        _fail(
            "benchmark_runner_binding_invalid",
            "Benchmark runner metadata 在运行期间发生变化",
        )


def _validated_runner_result(
    value: Any,
    *,
    case: dict[str, Any],
    protocol: dict[str, Any],
) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        _fail(
            "benchmark_runner_result_invalid",
            "Benchmark runner result 无效",
        )
    frozen = _freeze_json(
        dict(value),
        code="benchmark_runner_result_invalid",
    )
    if not isinstance(frozen, dict) or set(frozen) != _RUNNER_RESULT_KEYS:
        _fail(
            "benchmark_runner_result_invalid",
            "Benchmark runner result 字段无效",
        )
    _require_exact_int(
        frozen["result_count"],
        field="result_count",
        maximum=protocol["max_result_count"],
    )
    _require_sha256(
        frozen["ordered_result_sha256"],
        field="ordered_result_sha256",
    )
    _require_exact_int(
        frozen["output_bytes"],
        field="output_bytes",
        maximum=protocol["max_output_bytes"],
    )
    if (
        frozen["result_count"] != case["expected_result_count"]
        or frozen["ordered_result_sha256"]
        != case["expected_ordered_result_sha256"]
    ):
        _fail(
            "benchmark_correctness_failed",
            "Benchmark runner result 与 synthetic oracle 不一致",
        )
    return frozen


def _read_clock(
    clock_ns: Callable[[], int],
    *,
    previous: int | None,
) -> int:
    try:
        value = clock_ns()
    except Exception:
        raise BenchmarkProtocolError(
            "benchmark_clock_failed",
            "Benchmark clock 调用失败",
        ) from None
    _require_exact_int(value, field="clock_ns")
    if previous is not None and value < previous:
        _fail("benchmark_clock_invalid", "Benchmark clock 非单调")
    return value


def _execute_sample(
    runner: SyntheticBenchmarkRunner,
    *,
    case: dict[str, Any],
    protocol: dict[str, Any],
    clock_ns: Callable[[], int],
    previous_clock: int | None,
) -> tuple[int, dict[str, Any], int]:
    start = _read_clock(clock_ns, previous=previous_clock)
    try:
        raw_result = runner.execute(case["case_id"])
    except Exception:
        raise BenchmarkProtocolError(
            "benchmark_callback_failed",
            "Benchmark runner 执行失败",
        ) from None
    end = _read_clock(clock_ns, previous=start)
    duration = end - start
    # This only bounds a callback runaway; it is never a performance target.
    if duration > protocol["max_duration_ns"]:
        _fail(
            "benchmark_duration_limit_exceeded",
            "Benchmark sample duration 超过上限",
        )
    result = _validated_runner_result(
        raw_result,
        case=case,
        protocol=protocol,
    )
    return duration, result, end


def _reset_runner(
    runner: SyntheticBenchmarkRunner,
    *,
    cache_condition: str,
) -> None:
    try:
        runner.reset(cache_condition)
    except Exception:
        raise BenchmarkProtocolError(
            "benchmark_callback_failed",
            "Benchmark runner reset 失败",
        ) from None


def run_synthetic_scratch_benchmark(
    protocol: Mapping[str, object],
    environment: Mapping[str, object],
    *,
    runner: SyntheticBenchmarkRunner,
    scratch_root: Path,
    clock_ns: Callable[[], int],
) -> dict[str, Any]:
    frozen_protocol = _validated_protocol(
        _freeze_json(dict(protocol), code="benchmark_protocol_invalid")
    )
    frozen_environment = _validated_environment(
        _freeze_json(
            dict(environment),
            code="benchmark_environment_invalid",
        )
    )
    if not callable(clock_ns):
        _fail("benchmark_clock_invalid", "Benchmark clock 必须可调用")
    expected_runner_metadata = _validated_runner_metadata(
        runner,
        environment=frozen_environment,
        fixture_manifest_sha256=frozen_protocol[
            "fixture_manifest_sha256"
        ],
    )

    def assert_runner_binding() -> None:
        _assert_runner_metadata_unchanged(
            runner,
            environment=frozen_environment,
            fixture_manifest_sha256=frozen_protocol[
                "fixture_manifest_sha256"
            ],
            expected_metadata=expected_runner_metadata,
        )

    _validate_cache_schedule(frozen_protocol, frozen_environment)
    scratch = _create_scratch_root(Path(scratch_root))
    protocol_hash = benchmark_protocol_sha256(frozen_protocol)
    environment_hash = benchmark_environment_sha256(frozen_environment)
    case_results: list[dict[str, Any]] = []
    previous_clock: int | None = None
    failure: BenchmarkProtocolError | None = None
    report: dict[str, Any] | None = None
    close_required = False
    try:
        close_required = True
        try:
            runner.prepare(scratch)
        except Exception:
            raise BenchmarkProtocolError(
                "benchmark_callback_failed",
                "Benchmark runner prepare 失败",
            ) from None
        assert_runner_binding()
        for case in frozen_protocol["cases"]:
            cache_condition = frozen_environment["cache_condition"]
            if cache_condition == "synthetic_runner_warm":
                _reset_runner(
                    runner,
                    cache_condition=cache_condition,
                )
                assert_runner_binding()
            warmup_durations: list[int] = []
            measured_durations: list[int] = []
            measured_output_bytes: list[int] = []
            for _ in range(frozen_protocol["warmup_iterations"]):
                if cache_condition == "synthetic_runner_reset":
                    _reset_runner(
                        runner,
                        cache_condition=cache_condition,
                    )
                    assert_runner_binding()
                duration, _, previous_clock = _execute_sample(
                    runner,
                    case=case,
                    protocol=frozen_protocol,
                    clock_ns=clock_ns,
                    previous_clock=previous_clock,
                )
                assert_runner_binding()
                warmup_durations.append(duration)
            for _ in range(frozen_protocol["measured_iterations"]):
                if cache_condition == "synthetic_runner_reset":
                    _reset_runner(
                        runner,
                        cache_condition=cache_condition,
                    )
                    assert_runner_binding()
                duration, result, previous_clock = _execute_sample(
                    runner,
                    case=case,
                    protocol=frozen_protocol,
                    clock_ns=clock_ns,
                    previous_clock=previous_clock,
                )
                assert_runner_binding()
                measured_durations.append(duration)
                measured_output_bytes.append(result["output_bytes"])
            attempted = len(warmup_durations) + len(measured_durations)
            case_results.append(
                {
                    "case_id": case["case_id"],
                    "shape_id": case["shape_id"],
                    "parameter_profile_sha256": case[
                        "parameter_profile_sha256"
                    ],
                    "attempted_count": attempted,
                    "success_count": attempted,
                    "execution_failed_count": 0,
                    "correctness_failed_count": 0,
                    "percentile_population_count": len(
                        measured_durations
                    ),
                    "warmup_durations_ns": warmup_durations,
                    "measured_durations_ns": measured_durations,
                    "measured_output_bytes": measured_output_bytes,
                    "result_count": case["expected_result_count"],
                    "ordered_result_sha256": case[
                        "expected_ordered_result_sha256"
                    ],
                    "p50_ns": nearest_rank_percentile(
                        measured_durations,
                        50,
                    ),
                    "p95_ns": nearest_rank_percentile(
                        measured_durations,
                        95,
                    ),
                }
            )
        total_invocations = len(case_results) * (
            frozen_protocol["warmup_iterations"]
            + frozen_protocol["measured_iterations"]
        )
        report = {
            "schema_version": 1,
            "artifact_kind": _REPORT_KIND,
            "evidence_scope": _EVIDENCE_SCOPE,
            "semantic_interpretation": "none",
            "real_workload_representative": False,
            "real_profile_qualified": False,
            "storage_decision_qualified": False,
            "performance_thresholds_defined": False,
            "performance_decision": _PERFORMANCE_DECISION,
            "mechanics_verified": False,
            "smoke_closed": True,
            "workload_mode": _WORKLOAD_MODE,
            "protocol_version": frozen_protocol["contract_version"],
            "protocol_sha256": protocol_hash,
            "fixture_manifest_sha256": frozen_protocol[
                "fixture_manifest_sha256"
            ],
            "environment_sha256": environment_hash,
            "runner_id": frozen_environment["runner_id"],
            "runner_version": frozen_environment["runner_version"],
            "clock_kind": frozen_protocol["clock_kind"],
            "clock_unit": frozen_protocol["clock_unit"],
            "percentile_method": frozen_protocol["percentile_method"],
            "cache_condition": frozen_environment["cache_condition"],
            "concurrency_mode": frozen_environment["concurrency_mode"],
            "warmup_iterations": frozen_protocol["warmup_iterations"],
            "measured_iterations": frozen_protocol[
                "measured_iterations"
            ],
            "case_count": len(case_results),
            "total_invocation_count": total_invocations,
            "cases": case_results,
        }
    except BenchmarkProtocolError as exc:
        failure = exc
    except Exception:
        failure = BenchmarkProtocolError(
            "benchmark_callback_failed",
            "Benchmark runner 执行失败",
        )
    finally:
        if close_required:
            try:
                runner.close()
            except Exception:
                if failure is None:
                    failure = BenchmarkProtocolError(
                        "benchmark_callback_failed",
                        "Benchmark runner close 失败",
                    )
            if failure is None:
                try:
                    assert_runner_binding()
                except BenchmarkProtocolError as exc:
                    failure = exc
    if failure is not None:
        raise failure
    assert report is not None
    return _validated_report(
        report,
        frozen_protocol,
        frozen_environment,
    )


def _validated_duration_list(
    value: Any,
    *,
    field: str,
    expected_length: int,
    maximum: int,
) -> list[int]:
    if not isinstance(value, list) or len(value) != expected_length:
        _fail("benchmark_report_invalid", f"{field} 长度不闭合")
    checked: list[int] = []
    for item in value:
        _require_exact_int(item, field=field, maximum=maximum)
        checked.append(item)
    return checked


def _validated_report(
    report: Any,
    protocol: dict[str, Any],
    environment: dict[str, Any],
) -> dict[str, Any]:
    _validate_cache_schedule(protocol, environment)
    frozen = _freeze_json(report, code="benchmark_report_invalid")
    if not isinstance(frozen, dict) or set(frozen) != _REPORT_KEYS:
        _fail("benchmark_report_invalid", "Benchmark report 字段无效")
    fixed = {
        "schema_version": 1,
        "artifact_kind": _REPORT_KIND,
        "evidence_scope": _EVIDENCE_SCOPE,
        "semantic_interpretation": "none",
        "real_workload_representative": False,
        "real_profile_qualified": False,
        "storage_decision_qualified": False,
        "performance_thresholds_defined": False,
        "performance_decision": _PERFORMANCE_DECISION,
        "mechanics_verified": False,
        "smoke_closed": True,
        "workload_mode": _WORKLOAD_MODE,
        "protocol_version": protocol["contract_version"],
        "protocol_sha256": benchmark_protocol_sha256(protocol),
        "fixture_manifest_sha256": protocol["fixture_manifest_sha256"],
        "environment_sha256": benchmark_environment_sha256(environment),
        "runner_id": environment["runner_id"],
        "runner_version": environment["runner_version"],
        "clock_kind": protocol["clock_kind"],
        "clock_unit": protocol["clock_unit"],
        "percentile_method": protocol["percentile_method"],
        "cache_condition": environment["cache_condition"],
        "concurrency_mode": environment["concurrency_mode"],
        "warmup_iterations": protocol["warmup_iterations"],
        "measured_iterations": protocol["measured_iterations"],
        "case_count": len(protocol["cases"]),
        "total_invocation_count": len(protocol["cases"])
        * (protocol["warmup_iterations"] + protocol["measured_iterations"]),
    }
    for field, expected in fixed.items():
        if not _exact_value_equal(frozen.get(field), expected):
            _fail(
                "benchmark_report_binding_invalid",
                f"Benchmark report {field} binding 无效",
            )
    rows = frozen.get("cases")
    if not isinstance(rows, list) or len(rows) != len(protocol["cases"]):
        _fail("benchmark_report_invalid", "Benchmark report cases 不闭合")
    checked_rows: list[dict[str, Any]] = []
    for case, row in zip(protocol["cases"], rows):
        if not isinstance(row, dict) or set(row) != _CASE_RESULT_KEYS:
            _fail("benchmark_report_invalid", "Benchmark case result 无效")
        for field in ("case_id", "shape_id", "parameter_profile_sha256"):
            if row[field] != case[field]:
                _fail(
                    "benchmark_report_binding_invalid",
                    "Benchmark case result binding 无效",
                )
        warmup = _validated_duration_list(
            row["warmup_durations_ns"],
            field="warmup_durations_ns",
            expected_length=protocol["warmup_iterations"],
            maximum=protocol["max_duration_ns"],
        )
        measured = _validated_duration_list(
            row["measured_durations_ns"],
            field="measured_durations_ns",
            expected_length=protocol["measured_iterations"],
            maximum=protocol["max_duration_ns"],
        )
        output_bytes = _validated_duration_list(
            row["measured_output_bytes"],
            field="measured_output_bytes",
            expected_length=protocol["measured_iterations"],
            maximum=protocol["max_output_bytes"],
        )
        attempted = len(warmup) + len(measured)
        expected_values = {
            "attempted_count": attempted,
            "success_count": attempted,
            "execution_failed_count": 0,
            "correctness_failed_count": 0,
            "percentile_population_count": len(measured),
            "result_count": case["expected_result_count"],
            "ordered_result_sha256": case[
                "expected_ordered_result_sha256"
            ],
            "p50_ns": nearest_rank_percentile(measured, 50),
            "p95_ns": nearest_rank_percentile(measured, 95),
        }
        for field, expected in expected_values.items():
            if not _exact_value_equal(row[field], expected):
                _fail(
                    "benchmark_report_summary_invalid",
                    f"Benchmark case {field} 不闭合",
                )
        checked_row = dict(row)
        checked_row["warmup_durations_ns"] = warmup
        checked_row["measured_durations_ns"] = measured
        checked_row["measured_output_bytes"] = output_bytes
        checked_rows.append(checked_row)
    frozen["cases"] = checked_rows
    if len(_canonical_json(frozen)) > protocol["max_report_json_bytes"]:
        _fail("benchmark_report_limit_exceeded", "Benchmark report 超过上限")
    return frozen


def benchmark_report_sha256(
    report: Mapping[str, object],
    protocol: Mapping[str, object],
    environment: Mapping[str, object],
) -> str:
    validated_protocol = _validated_protocol(dict(protocol))
    validated_environment = _validated_environment(dict(environment))
    validated_report = _validated_report(
        dict(report),
        validated_protocol,
        validated_environment,
    )
    return hashlib.sha256(_canonical_json(validated_report)).hexdigest()


def verify_synthetic_benchmark_report(
    report: Mapping[str, object],
    protocol: Mapping[str, object],
    environment: Mapping[str, object],
    *,
    expected_protocol_sha256: str,
    expected_fixture_manifest_sha256: str,
    expected_environment_sha256: str,
) -> dict[str, Any]:
    for field, value in (
        ("expected_protocol_sha256", expected_protocol_sha256),
        (
            "expected_fixture_manifest_sha256",
            expected_fixture_manifest_sha256,
        ),
        ("expected_environment_sha256", expected_environment_sha256),
    ):
        _require_sha256(value, field=field)
    validated_protocol = _validated_protocol(dict(protocol))
    validated_environment = _validated_environment(dict(environment))
    protocol_hash = benchmark_protocol_sha256(validated_protocol)
    environment_hash = benchmark_environment_sha256(validated_environment)
    if (
        protocol_hash != expected_protocol_sha256
        or validated_protocol["fixture_manifest_sha256"]
        != expected_fixture_manifest_sha256
        or environment_hash != expected_environment_sha256
    ):
        _fail(
            "benchmark_expected_binding_invalid",
            "Benchmark expected binding 无效",
        )
    validated_report = _validated_report(
        dict(report),
        validated_protocol,
        validated_environment,
    )
    return {
        "artifact_kind": _REPORT_KIND,
        "report_sha256": hashlib.sha256(
            _canonical_json(validated_report)
        ).hexdigest(),
        "protocol_sha256": protocol_hash,
        "fixture_manifest_sha256": expected_fixture_manifest_sha256,
        "environment_sha256": environment_hash,
        "case_count": validated_report["case_count"],
        "total_invocation_count": validated_report[
            "total_invocation_count"
        ],
        "mechanics_verified": True,
        "real_workload_representative": False,
        "real_profile_qualified": False,
        "storage_decision_qualified": False,
        "performance_thresholds_defined": False,
        "performance_decision": _PERFORMANCE_DECISION,
    }


def publish_synthetic_benchmark_smoke(
    derived_root: Path,
    protocol: Mapping[str, object],
    environment: Mapping[str, object],
    report: Mapping[str, object],
) -> Path:
    frozen_protocol = _validated_protocol(
        _freeze_json(
            dict(protocol),
            code="benchmark_protocol_invalid",
        )
    )
    frozen_environment = _validated_environment(
        _freeze_json(
            dict(environment),
            code="benchmark_environment_invalid",
        )
    )
    frozen_report = _validated_report(
        _freeze_json(
            dict(report),
            code="benchmark_report_invalid",
        ),
        frozen_protocol,
        frozen_environment,
    )
    protocol_hash = benchmark_protocol_sha256(frozen_protocol)
    environment_hash = benchmark_environment_sha256(
        frozen_environment
    )
    report_hash = benchmark_report_sha256(
        frozen_report,
        frozen_protocol,
        frozen_environment,
    )
    artifact_id = _artifact_id(
        (
            protocol_hash,
            frozen_protocol["fixture_manifest_sha256"],
            environment_hash,
            report_hash,
        )
    )
    staging, destination = _prepare_output(
        Path(derived_root),
        artifact_id=artifact_id,
    )
    _write_json(staging / _PROTOCOL_FILE, frozen_protocol)
    _write_json(staging / _ENVIRONMENT_FILE, frozen_environment)
    _write_json(staging / _REPORT_FILE, frozen_report)
    return _publish_staging(staging, destination)


def verify_synthetic_benchmark_smoke(
    artifact: Path,
    *,
    expected_protocol_sha256: str,
    expected_fixture_manifest_sha256: str,
    expected_environment_sha256: str,
) -> dict[str, Any]:
    for field, value in (
        ("expected_protocol_sha256", expected_protocol_sha256),
        (
            "expected_fixture_manifest_sha256",
            expected_fixture_manifest_sha256,
        ),
        ("expected_environment_sha256", expected_environment_sha256),
    ):
        _require_sha256(value, field=field)
    root, manifest_sha256, records = _verify_artifact(Path(artifact))
    protocol, protocol_raw = _read_bound_json(
        root / _PROTOCOL_FILE,
        records[_PROTOCOL_FILE],
        code="benchmark_protocol_artifact_invalid",
        max_bytes=_MAX_PROTOCOL_JSON_BYTES,
    )
    validated_protocol = _validated_protocol(protocol)
    protocol_hash = hashlib.sha256(protocol_raw).hexdigest()
    if (
        protocol_hash != expected_protocol_sha256
        or validated_protocol["fixture_manifest_sha256"]
        != expected_fixture_manifest_sha256
    ):
        _fail(
            "benchmark_expected_binding_invalid",
            "Benchmark expected protocol binding 无效",
        )
    environment, environment_raw = _read_bound_json(
        root / _ENVIRONMENT_FILE,
        records[_ENVIRONMENT_FILE],
        code="benchmark_environment_artifact_invalid",
        max_bytes=_MAX_ENVIRONMENT_JSON_BYTES,
    )
    validated_environment = _validated_environment(environment)
    environment_hash = hashlib.sha256(environment_raw).hexdigest()
    if environment_hash != expected_environment_sha256:
        _fail(
            "benchmark_expected_binding_invalid",
            "Benchmark expected environment binding 无效",
        )
    report, report_raw = _read_bound_json(
        root / _REPORT_FILE,
        records[_REPORT_FILE],
        code="benchmark_report_artifact_invalid",
        max_bytes=validated_protocol["max_report_json_bytes"],
    )
    validated_report = _validated_report(
        report,
        validated_protocol,
        validated_environment,
    )
    report_hash = hashlib.sha256(report_raw).hexdigest()
    mechanics_receipt = verify_synthetic_benchmark_report(
        validated_report,
        validated_protocol,
        validated_environment,
        expected_protocol_sha256=expected_protocol_sha256,
        expected_fixture_manifest_sha256=(
            expected_fixture_manifest_sha256
        ),
        expected_environment_sha256=expected_environment_sha256,
    )
    expected_id = _artifact_id(
        (
            protocol_hash,
            expected_fixture_manifest_sha256,
            environment_hash,
            report_hash,
        )
    )
    if root.name != expected_id:
        _fail(
            "benchmark_artifact_identity_invalid",
            "synthetic benchmark artifact ID 不匹配",
        )
    final_root, final_manifest_sha256, final_records = _verify_artifact(
        root
    )
    if (
        final_root != root
        or final_manifest_sha256 != manifest_sha256
        or final_records != records
    ):
        _fail(
            "benchmark_artifact_changed",
            "synthetic benchmark artifact 验证期间发生变化",
        )
    return {
        "artifact_kind": _REPORT_KIND,
        "artifact_id": root.name,
        "manifest_sha256": manifest_sha256,
        "report_sha256": mechanics_receipt["report_sha256"],
        "protocol_sha256": protocol_hash,
        "fixture_manifest_sha256": expected_fixture_manifest_sha256,
        "environment_sha256": environment_hash,
        "case_count": mechanics_receipt["case_count"],
        "total_invocation_count": mechanics_receipt[
            "total_invocation_count"
        ],
        "mechanics_verified": True,
        "real_workload_representative": False,
        "real_profile_qualified": False,
        "storage_decision_qualified": False,
        "performance_thresholds_defined": False,
        "performance_decision": _PERFORMANCE_DECISION,
    }
