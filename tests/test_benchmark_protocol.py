from __future__ import annotations

import copy
import hashlib
import json
import os
import tempfile
import traceback
import unittest
from pathlib import Path
from unittest import mock

import wechat_archive.analysis.benchmark_protocol as benchmark_module
from wechat_archive.analysis.benchmark_protocol import (
    BenchmarkProtocolError,
    benchmark_environment_sha256,
    benchmark_protocol_sha256,
    build_synthetic_benchmark_environment,
    build_synthetic_benchmark_protocol,
    nearest_rank_percentile,
    publish_synthetic_benchmark_smoke,
    run_synthetic_scratch_benchmark,
    verify_synthetic_benchmark_report,
    verify_synthetic_benchmark_smoke,
)
from wechat_archive.capture.manifest import build_manifest


_PRIVATE_SENTINEL = "synthetic-private-query-must-not-appear"
_SHAPES = (
    "conversation_time_type_filter",
    "person_time_type_filter",
    "keyword_scoped_search",
    "context_window",
    "message_detail_relations",
)


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _encoded_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _seal_artifact(artifact: Path) -> None:
    (artifact / "manifest.json").unlink(missing_ok=True)
    (artifact / "COMPLETE").unlink(missing_ok=True)
    manifest = build_manifest(artifact)
    manifest_raw = _encoded_json(manifest)
    (artifact / "manifest.json").write_bytes(manifest_raw)
    (artifact / "COMPLETE").write_bytes(
        _encoded_json(
            {
                "schema_version": 1,
                "manifest_sha256": hashlib.sha256(
                    manifest_raw
                ).hexdigest(),
            }
        )
    )


def _cases() -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for index, shape in enumerate(_SHAPES, start=1):
        rows.append(
            {
                "case_id": f"case-{index:02d}",
                "shape_id": shape,
                "parameter_profile_sha256": _sha256(
                    f"parameter-{index}"
                ),
                "expected_result_count": index,
                "expected_ordered_result_sha256": _sha256(
                    f"result-{index}"
                ),
            }
        )
    return rows


def _protocol(**overrides: object) -> dict[str, object]:
    values: dict[str, object] = {
        "fixture_manifest_sha256": _sha256("fixture-manifest"),
        "cases": _cases(),
        "warmup_iterations": 1,
        "measured_iterations": 5,
    }
    values.update(overrides)
    return build_synthetic_benchmark_protocol(**values)


def _environment(**overrides: object) -> dict[str, object]:
    values: dict[str, object] = {
        "runner_id": "synthetic-runner",
        "runner_version": "1.0",
        "runtime_profile": "injected-scripted",
        "machine_profile_sha256": _sha256("synthetic-machine"),
        "configuration_sha256": _sha256("synthetic-config"),
        "cache_condition": "synthetic_runner_warm",
    }
    values.update(overrides)
    return build_synthetic_benchmark_environment(**values)


def _clock_values(
    *,
    case_count: int = 5,
    warmup_iterations: int = 1,
    measured_iterations: int = 5,
) -> list[int]:
    values: list[int] = []
    current = 1_000
    durations = [999] * warmup_iterations + [
        10 * (index + 1)
        for index in range(measured_iterations)
    ]
    for _ in range(case_count):
        for duration in durations:
            values.append(current)
            current += duration
            values.append(current)
            current += 1
    return values


class ScriptedClock:
    def __init__(self, values: list[int]):
        self.values = iter(values)

    def __call__(self) -> int:
        return next(self.values)


class SyntheticRunner:
    runner_id = "synthetic-runner"
    runner_version = "1.0"

    def __init__(
        self,
        protocol: dict[str, object],
        *,
        fail_case: str | None = None,
        result_override: dict[str, object] | None = None,
    ):
        self.fixture_manifest_sha256 = str(
            protocol["fixture_manifest_sha256"]
        )
        self.results = {
            str(case["case_id"]): {
                "result_count": case["expected_result_count"],
                "ordered_result_sha256": case[
                    "expected_ordered_result_sha256"
                ],
                "output_bytes": 100 + index,
            }
            for index, case in enumerate(protocol["cases"])
        }
        self.fail_case = fail_case
        self.result_override = result_override
        self.events: list[tuple[str, object]] = []

    def prepare(self, scratch_root: Path) -> None:
        self.events.append(("prepare", scratch_root.name))

    def reset(self, cache_condition: str) -> None:
        self.events.append(("reset", cache_condition))

    def execute(self, case_id: str) -> dict[str, object]:
        self.events.append(("execute", case_id))
        if case_id == self.fail_case:
            raise RuntimeError(_PRIVATE_SENTINEL)
        result = dict(self.results[case_id])
        if self.result_override is not None:
            result.update(self.result_override)
        return result

    def close(self) -> None:
        self.events.append(("close", None))


def _run(
    root: Path,
    *,
    protocol: dict[str, object] | None = None,
    environment: dict[str, object] | None = None,
    runner: SyntheticRunner | None = None,
    clock_values: list[int] | None = None,
) -> tuple[
    dict[str, object],
    dict[str, object],
    SyntheticRunner,
    dict[str, object],
]:
    selected_protocol = protocol or _protocol()
    selected_environment = environment or _environment()
    selected_runner = runner or SyntheticRunner(selected_protocol)
    report = run_synthetic_scratch_benchmark(
        selected_protocol,
        selected_environment,
        runner=selected_runner,
        scratch_root=root / "scratch",
        clock_ns=ScriptedClock(
            clock_values
            or _clock_values(
                case_count=len(selected_protocol["cases"]),
                warmup_iterations=int(
                    selected_protocol["warmup_iterations"]
                ),
                measured_iterations=int(
                    selected_protocol["measured_iterations"]
                ),
            )
        ),
    )
    return (
        selected_protocol,
        selected_environment,
        selected_runner,
        report,
    )


class BenchmarkProtocolTests(unittest.TestCase):
    def test_protocol_and_environment_are_deterministic(self) -> None:
        protocol = _protocol()
        environment = _environment()

        self.assertEqual(protocol, _protocol())
        self.assertEqual(environment, _environment())
        self.assertEqual(
            benchmark_protocol_sha256(protocol),
            benchmark_protocol_sha256(copy.deepcopy(protocol)),
        )
        self.assertEqual(
            benchmark_environment_sha256(environment),
            benchmark_environment_sha256(copy.deepcopy(environment)),
        )
        self.assertEqual(
            {case["shape_id"] for case in protocol["cases"]},
            set(_SHAPES),
        )
        self.assertFalse(protocol["real_workload_representative"])
        self.assertFalse(protocol["storage_decision_qualified"])
        self.assertFalse(environment["real_machine_profile_qualified"])

    def test_protocol_rejects_incomplete_or_nondeterministic_cases(
        self,
    ) -> None:
        incomplete = _cases()[:-1]
        unsorted = list(reversed(_cases()))
        duplicate = _cases()
        duplicate[-1]["case_id"] = duplicate[0]["case_id"]
        for cases in (incomplete, unsorted, duplicate):
            with self.subTest(cases=cases):
                with self.assertRaises(BenchmarkProtocolError):
                    _protocol(cases=cases)

    def test_protocol_rejects_boolean_and_invocation_overflow(self) -> None:
        with self.assertRaises(BenchmarkProtocolError):
            _protocol(warmup_iterations=True)
        with self.assertRaises(BenchmarkProtocolError):
            _protocol(max_total_invocations=29)

    def test_nearest_rank_percentile_is_exact(self) -> None:
        self.assertIsNone(nearest_rank_percentile([], 50))
        self.assertEqual(nearest_rank_percentile([7], 95), 7)
        self.assertEqual(
            nearest_rank_percentile([40, 10, 30, 20], 50),
            20,
        )
        self.assertEqual(
            nearest_rank_percentile([50, 10, 40, 20, 30], 95),
            50,
        )
        with self.assertRaises(BenchmarkProtocolError):
            nearest_rank_percentile([True], 50)

    def test_runner_smoke_excludes_warmup_and_closes_counts(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            protocol, environment, runner, report = _run(root)

        self.assertTrue(report["smoke_closed"])
        self.assertFalse(report["mechanics_verified"])
        self.assertEqual(report["case_count"], 5)
        self.assertEqual(report["total_invocation_count"], 30)
        for row in report["cases"]:
            self.assertEqual(row["warmup_durations_ns"], [999])
            self.assertEqual(
                row["measured_durations_ns"],
                [10, 20, 30, 40, 50],
            )
            self.assertEqual(row["p50_ns"], 30)
            self.assertEqual(row["p95_ns"], 50)
            self.assertEqual(row["attempted_count"], 6)
            self.assertEqual(row["percentile_population_count"], 5)
        self.assertEqual(
            [event[0] for event in runner.events].count("reset"),
            5,
        )
        self.assertEqual(runner.events[-1], ("close", None))
        receipt = verify_synthetic_benchmark_report(
            report,
            protocol,
            environment,
            expected_protocol_sha256=benchmark_protocol_sha256(
                protocol
            ),
            expected_fixture_manifest_sha256=str(
                protocol["fixture_manifest_sha256"]
            ),
            expected_environment_sha256=(
                benchmark_environment_sha256(environment)
            ),
        )
        self.assertTrue(receipt["mechanics_verified"])
        self.assertFalse(receipt["real_profile_qualified"])
        self.assertFalse(receipt["storage_decision_qualified"])

    def test_cache_schedule_matches_declared_condition(self) -> None:
        reset_protocol = _protocol(
            warmup_iterations=0,
            measured_iterations=2,
        )
        reset_environment = _environment(
            cache_condition="synthetic_runner_reset"
        )
        with tempfile.TemporaryDirectory() as temporary:
            _, _, reset_runner, reset_report = _run(
                Path(temporary),
                protocol=reset_protocol,
                environment=reset_environment,
                runner=SyntheticRunner(reset_protocol),
            )

        self.assertEqual(
            [event[0] for event in reset_runner.events].count("reset"),
            10,
        )
        for row in reset_report["cases"]:
            self.assertEqual(row["warmup_durations_ns"], [])
            self.assertEqual(row["measured_durations_ns"], [10, 20])

        warm_without_warmup = _protocol(
            warmup_iterations=0,
            measured_iterations=2,
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaises(BenchmarkProtocolError) as raised:
                _run(
                    root,
                    protocol=warm_without_warmup,
                    runner=SyntheticRunner(warm_without_warmup),
                )
            self.assertFalse((root / "scratch").exists())
        self.assertEqual(
            raised.exception.code,
            "benchmark_cache_schedule_invalid",
        )
        with self.assertRaises(BenchmarkProtocolError):
            _environment(cache_condition="uncontrolled")

    def test_smoke_is_byte_deterministic_with_scripted_clock(self) -> None:
        with tempfile.TemporaryDirectory() as first:
            _, _, _, first_report = _run(Path(first))
        with tempfile.TemporaryDirectory() as second:
            _, _, _, second_report = _run(Path(second))

        self.assertEqual(
            _encoded_json(first_report),
            _encoded_json(second_report),
        )
        self.assertNotIn(
            Path(first).name,
            _encoded_json(first_report).decode("utf-8"),
        )

    def test_scratch_must_not_exist(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "scratch").mkdir()
            with self.assertRaises(BenchmarkProtocolError):
                _run(root)

    def test_clock_must_be_exact_monotonic_integer(self) -> None:
        scenarios = (
            [True, 2],
            [2, 1],
            [-1, 1],
        )
        for index, values in enumerate(scenarios):
            with self.subTest(index=index):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    with self.assertRaises(BenchmarkProtocolError):
                        _run(root, clock_values=values)

    def test_clock_exception_traceback_is_sanitized(self) -> None:
        def secret_clock() -> int:
            raise RuntimeError(_PRIVATE_SENTINEL)

        protocol = _protocol()
        environment = _environment()
        runner = SyntheticRunner(protocol)
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(BenchmarkProtocolError) as raised:
                run_synthetic_scratch_benchmark(
                    protocol,
                    environment,
                    runner=runner,
                    scratch_root=Path(temporary) / "scratch",
                    clock_ns=secret_clock,
                )

        rendered = "".join(
            traceback.format_exception(
                type(raised.exception),
                raised.exception,
                raised.exception.__traceback__,
            )
        )
        self.assertNotIn(_PRIVATE_SENTINEL, rendered)
        self.assertEqual(
            raised.exception.code,
            "benchmark_clock_failed",
        )

    def test_duration_and_output_limits_fail_closed(self) -> None:
        duration_protocol = _protocol(max_duration_ns=9)
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(BenchmarkProtocolError):
                _run(
                    Path(temporary),
                    protocol=duration_protocol,
                    runner=SyntheticRunner(duration_protocol),
                )
        output_protocol = _protocol(max_output_bytes=10)
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(BenchmarkProtocolError):
                _run(
                    Path(temporary),
                    protocol=output_protocol,
                    runner=SyntheticRunner(output_protocol),
                )

    def test_runner_exception_is_sanitized_and_not_published(self) -> None:
        protocol = _protocol()
        runner = SyntheticRunner(protocol, fail_case="case-01")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaises(BenchmarkProtocolError) as raised:
                _run(root, protocol=protocol, runner=runner)
            files = [path.name for path in (root / "scratch").rglob("*")]

        self.assertNotIn(_PRIVATE_SENTINEL, str(raised.exception))
        rendered = "".join(
            traceback.format_exception(
                type(raised.exception),
                raised.exception,
                raised.exception.__traceback__,
            )
        )
        self.assertNotIn(_PRIVATE_SENTINEL, rendered)
        self.assertNotIn("COMPLETE", files)
        self.assertNotIn("benchmark-report.json", files)
        self.assertEqual(runner.events[-1], ("close", None))

    def test_runner_result_oracle_and_schema_are_strict(self) -> None:
        scenarios = (
            {"result_count": 999},
            {"ordered_result_sha256": _sha256("wrong")},
            {"output_bytes": True},
        )
        for index, override in enumerate(scenarios):
            protocol = _protocol()
            runner = SyntheticRunner(
                protocol,
                result_override=override,
            )
            with self.subTest(index=index):
                with tempfile.TemporaryDirectory() as temporary:
                    with self.assertRaises(BenchmarkProtocolError):
                        _run(
                            Path(temporary),
                            protocol=protocol,
                            runner=runner,
                        )

        class ExtraFieldRunner(SyntheticRunner):
            def execute(self, case_id: str) -> dict[str, object]:
                result = super().execute(case_id)
                result["private_parameter"] = _PRIVATE_SENTINEL
                return result

        protocol = _protocol()
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(BenchmarkProtocolError):
                _run(
                    Path(temporary),
                    protocol=protocol,
                    runner=ExtraFieldRunner(protocol),
                )

    def test_late_oracle_failure_is_not_silently_dropped(self) -> None:
        class LateWrongRunner(SyntheticRunner):
            def __init__(self, protocol: dict[str, object]):
                super().__init__(protocol)
                self.execute_count = 0

            def execute(self, case_id: str) -> dict[str, object]:
                result = super().execute(case_id)
                self.execute_count += 1
                if self.execute_count == 3:
                    result["result_count"] = 999
                return result

        protocol = _protocol()
        runner = LateWrongRunner(protocol)
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(BenchmarkProtocolError) as raised:
                _run(
                    Path(temporary),
                    protocol=protocol,
                    runner=runner,
                )

        self.assertEqual(
            raised.exception.code,
            "benchmark_correctness_failed",
        )
        self.assertEqual(runner.execute_count, 3)
        self.assertEqual(runner.events[-1], ("close", None))

    def test_runner_binding_is_exact(self) -> None:
        protocol = _protocol()
        runner = SyntheticRunner(protocol)
        runner.fixture_manifest_sha256 = _sha256("other-fixture")
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(BenchmarkProtocolError):
                _run(
                    Path(temporary),
                    protocol=protocol,
                    runner=runner,
                )

    def test_runner_binding_is_rechecked_after_every_lifecycle_stage(
        self,
    ) -> None:
        class MetadataDriftRunner(SyntheticRunner):
            def __init__(
                self,
                protocol: dict[str, object],
                stage: str,
            ):
                super().__init__(protocol)
                self.stage = stage

            def prepare(self, scratch_root: Path) -> None:
                super().prepare(scratch_root)
                if self.stage == "prepare":
                    self.runner_version = "drifted"

            def execute(self, case_id: str) -> dict[str, object]:
                result = super().execute(case_id)
                if self.stage == "execute":
                    self.runner_version = "drifted"
                return result

            def close(self) -> None:
                super().close()
                if self.stage == "close":
                    self.runner_version = "drifted"

        for stage in ("prepare", "execute", "close"):
            protocol = _protocol()
            runner = MetadataDriftRunner(protocol, stage)
            with self.subTest(stage=stage):
                with tempfile.TemporaryDirectory() as temporary:
                    with self.assertRaises(
                        BenchmarkProtocolError
                    ) as raised:
                        _run(
                            Path(temporary),
                            protocol=protocol,
                            runner=runner,
                        )
                self.assertEqual(
                    raised.exception.code,
                    "benchmark_runner_binding_invalid",
                )
                self.assertEqual(runner.events[-1], ("close", None))

    def test_report_verifier_recomputes_summaries_and_bindings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            protocol, environment, _, report = _run(Path(temporary))
        protocol_hash = benchmark_protocol_sha256(protocol)
        environment_hash = benchmark_environment_sha256(environment)
        scenarios: list[dict[str, object]] = []
        summary = copy.deepcopy(report)
        summary["cases"][0]["p50_ns"] += 1
        scenarios.append(summary)
        duration = copy.deepcopy(report)
        duration["cases"][0]["measured_durations_ns"][0] = True
        scenarios.append(duration)
        binding = copy.deepcopy(report)
        binding["protocol_sha256"] = _sha256("other-protocol")
        scenarios.append(binding)
        for index, candidate in enumerate(scenarios):
            with self.subTest(index=index):
                with self.assertRaises(BenchmarkProtocolError):
                    verify_synthetic_benchmark_report(
                        candidate,
                        protocol,
                        environment,
                        expected_protocol_sha256=protocol_hash,
                        expected_fixture_manifest_sha256=str(
                            protocol["fixture_manifest_sha256"]
                        ),
                        expected_environment_sha256=environment_hash,
                    )

    def test_publisher_rejects_bool_integer_type_confusion(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            protocol, environment, _, report = _run(Path(temporary))

        invalid_protocol = copy.deepcopy(protocol)
        invalid_protocol["schema_version"] = True
        invalid_environment = copy.deepcopy(environment)
        invalid_environment["real_machine_profile_qualified"] = 0
        invalid_report_flag = copy.deepcopy(report)
        invalid_report_flag["storage_decision_qualified"] = 0
        invalid_report_count = copy.deepcopy(report)
        invalid_report_count["case_count"] = False
        scenarios = (
            (invalid_protocol, environment, report),
            (protocol, invalid_environment, report),
            (protocol, environment, invalid_report_flag),
            (protocol, environment, invalid_report_count),
        )
        for index, values in enumerate(scenarios):
            with self.subTest(index=index):
                with tempfile.TemporaryDirectory() as temporary:
                    with self.assertRaises(BenchmarkProtocolError):
                        publish_synthetic_benchmark_smoke(
                            Path(temporary) / "derived",
                            *values,
                        )

    def test_artifact_verifier_rejects_bool_integer_type_confusion(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            protocol, environment, _, report = _run(root)
            artifact = publish_synthetic_benchmark_smoke(
                root / "derived",
                protocol,
                environment,
                report,
            )
            report_path = artifact / "benchmark-report.json"
            report_value = json.loads(
                report_path.read_text(encoding="utf-8")
            )
            report_value["schema_version"] = True
            report_path.write_bytes(_encoded_json(report_value))
            _seal_artifact(artifact)
            with self.assertRaises(BenchmarkProtocolError):
                verify_synthetic_benchmark_smoke(
                    artifact,
                    expected_protocol_sha256=(
                        benchmark_protocol_sha256(protocol)
                    ),
                    expected_fixture_manifest_sha256=str(
                        protocol["fixture_manifest_sha256"]
                    ),
                    expected_environment_sha256=(
                        benchmark_environment_sha256(environment)
                    ),
                )

    def test_complete_rejects_bool_integer_type_confusion(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            protocol, environment, _, report = _run(root)
            artifact = publish_synthetic_benchmark_smoke(
                root / "derived",
                protocol,
                environment,
                report,
            )
            complete_path = artifact / "COMPLETE"
            complete = json.loads(
                complete_path.read_text(encoding="utf-8")
            )
            complete["schema_version"] = True
            complete_path.write_bytes(_encoded_json(complete))
            with self.assertRaises(BenchmarkProtocolError):
                verify_synthetic_benchmark_smoke(
                    artifact,
                    expected_protocol_sha256=(
                        benchmark_protocol_sha256(protocol)
                    ),
                    expected_fixture_manifest_sha256=str(
                        protocol["fixture_manifest_sha256"]
                    ),
                    expected_environment_sha256=(
                        benchmark_environment_sha256(environment)
                    ),
                )

    def test_publish_and_independent_verify(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            protocol, environment, _, report = _run(root)
            artifact = publish_synthetic_benchmark_smoke(
                root / "derived",
                protocol,
                environment,
                report,
            )
            receipt = verify_synthetic_benchmark_smoke(
                artifact,
                expected_protocol_sha256=(
                    benchmark_protocol_sha256(protocol)
                ),
                expected_fixture_manifest_sha256=str(
                    protocol["fixture_manifest_sha256"]
                ),
                expected_environment_sha256=(
                    benchmark_environment_sha256(environment)
                ),
            )
            artifact_raw = b"".join(
                path.read_bytes()
                for path in artifact.iterdir()
                if path.is_file()
            )

        self.assertTrue(receipt["mechanics_verified"])
        self.assertFalse(receipt["real_workload_representative"])
        self.assertFalse(receipt["real_profile_qualified"])
        self.assertFalse(receipt["storage_decision_qualified"])
        self.assertFalse(receipt["performance_thresholds_defined"])
        self.assertEqual(
            receipt["performance_decision"],
            "not_evaluated",
        )
        self.assertNotIn(_PRIVATE_SENTINEL.encode("utf-8"), artifact_raw)

    def test_verifier_requires_external_bindings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            protocol, environment, _, report = _run(root)
            artifact = publish_synthetic_benchmark_smoke(
                root / "derived",
                protocol,
                environment,
                report,
            )
            valid = {
                "expected_protocol_sha256": (
                    benchmark_protocol_sha256(protocol)
                ),
                "expected_fixture_manifest_sha256": str(
                    protocol["fixture_manifest_sha256"]
                ),
                "expected_environment_sha256": (
                    benchmark_environment_sha256(environment)
                ),
            }
            for field in valid:
                candidate = dict(valid)
                candidate[field] = _sha256(field)
                with self.subTest(field=field):
                    with self.assertRaises(BenchmarkProtocolError):
                        verify_synthetic_benchmark_smoke(
                            artifact,
                            **candidate,
                        )

    def test_verifier_rejects_noncanonical_duplicate_and_extra_files(
        self,
    ) -> None:
        mutations = ("noncanonical", "duplicate", "extra")
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    protocol, environment, _, report = _run(root)
                    artifact = publish_synthetic_benchmark_smoke(
                        root / "derived",
                        protocol,
                        environment,
                        report,
                    )
                    if mutation == "noncanonical":
                        path = artifact / "benchmark-protocol.json"
                        path.write_bytes(b" " + path.read_bytes())
                    elif mutation == "duplicate":
                        path = artifact / "benchmark-environment.json"
                        raw = path.read_bytes()
                        path.write_bytes(
                            raw.replace(
                                b'{"cache_condition":',
                                (
                                    b'{"cache_condition":'
                                    b'"synthetic_runner_warm",'
                                    b'"cache_condition":'
                                ),
                                1,
                            )
                        )
                    else:
                        (artifact / "unexpected.json").write_bytes(b"{}")
                    _seal_artifact(artifact)
                    with self.assertRaises(BenchmarkProtocolError):
                        verify_synthetic_benchmark_smoke(
                            artifact,
                            expected_protocol_sha256=(
                                benchmark_protocol_sha256(protocol)
                            ),
                            expected_fixture_manifest_sha256=str(
                                protocol["fixture_manifest_sha256"]
                            ),
                            expected_environment_sha256=(
                                benchmark_environment_sha256(environment)
                            ),
                        )

    def test_verifier_rejects_manifest_tamper_and_renamed_artifact(
        self,
    ) -> None:
        for mutation in ("manifest", "rename"):
            with self.subTest(mutation=mutation):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    protocol, environment, _, report = _run(root)
                    artifact = publish_synthetic_benchmark_smoke(
                        root / "derived",
                        protocol,
                        environment,
                        report,
                    )
                    if mutation == "manifest":
                        report_path = artifact / "benchmark-report.json"
                        report_path.write_bytes(
                            report_path.read_bytes() + b" "
                        )
                    else:
                        renamed = artifact.with_name("renamed-artifact")
                        artifact.rename(renamed)
                        artifact = renamed
                    with self.assertRaises(BenchmarkProtocolError):
                        verify_synthetic_benchmark_smoke(
                            artifact,
                            expected_protocol_sha256=(
                                benchmark_protocol_sha256(protocol)
                            ),
                            expected_fixture_manifest_sha256=str(
                                protocol["fixture_manifest_sha256"]
                            ),
                            expected_environment_sha256=(
                                benchmark_environment_sha256(environment)
                            ),
                        )

    def test_verifier_detects_change_before_final_recheck(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            protocol, environment, _, report = _run(root)
            artifact = publish_synthetic_benchmark_smoke(
                root / "derived",
                protocol,
                environment,
                report,
            )
            real_verify = (
                benchmark_module.verify_synthetic_benchmark_report
            )

            def mutate_after_semantic_verify(*args: object, **kwargs: object):
                receipt = real_verify(*args, **kwargs)
                report_path = artifact / "benchmark-report.json"
                current = report_path.stat()
                os.utime(
                    report_path,
                    ns=(
                        current.st_atime_ns,
                        current.st_mtime_ns + 1_000_000_000,
                    ),
                )
                _seal_artifact(artifact)
                return receipt

            with mock.patch.object(
                benchmark_module,
                "verify_synthetic_benchmark_report",
                side_effect=mutate_after_semantic_verify,
            ):
                with self.assertRaises(BenchmarkProtocolError) as raised:
                    verify_synthetic_benchmark_smoke(
                        artifact,
                        expected_protocol_sha256=(
                            benchmark_protocol_sha256(protocol)
                        ),
                        expected_fixture_manifest_sha256=str(
                            protocol["fixture_manifest_sha256"]
                        ),
                        expected_environment_sha256=(
                            benchmark_environment_sha256(environment)
                        ),
                    )

        self.assertEqual(
            raised.exception.code,
            "benchmark_artifact_changed",
        )

    def test_publisher_freezes_mutable_inputs_before_writes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            protocol, environment, _, report = _run(root)
            expected_protocol_hash = benchmark_protocol_sha256(protocol)
            expected_environment_hash = benchmark_environment_sha256(
                environment
            )
            original_write = benchmark_module._write_json
            write_count = 0

            def mutate_source(path: Path, value: object) -> bytes:
                nonlocal write_count
                write_count += 1
                if write_count == 1:
                    report["cases"][0]["p50_ns"] += 123
                return original_write(path, value)

            with mock.patch.object(
                benchmark_module,
                "_write_json",
                side_effect=mutate_source,
            ):
                artifact = publish_synthetic_benchmark_smoke(
                    root / "derived",
                    protocol,
                    environment,
                    report,
                )
            receipt = verify_synthetic_benchmark_smoke(
                artifact,
                expected_protocol_sha256=expected_protocol_hash,
                expected_fixture_manifest_sha256=str(
                    protocol["fixture_manifest_sha256"]
                ),
                expected_environment_sha256=expected_environment_hash,
            )

        self.assertTrue(receipt["mechanics_verified"])

    def test_publish_failure_revokes_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            protocol, environment, _, report = _run(root)
            derived = root / "derived"
            with mock.patch.object(
                benchmark_module.os,
                "replace",
                side_effect=OSError("synthetic rename failure"),
            ):
                with self.assertRaises(BenchmarkProtocolError):
                    publish_synthetic_benchmark_smoke(
                        derived,
                        protocol,
                        environment,
                        report,
                    )
            staging = list(derived.glob(".staging-*"))
            self.assertEqual(len(staging), 1)
            self.assertFalse((staging[0] / "COMPLETE").exists())

    def test_derived_reparse_boundary_fails_before_write(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            protocol, environment, _, report = _run(root)
            derived = root / "derived"
            with mock.patch.object(
                benchmark_module,
                "is_reparse_point",
                return_value=True,
            ):
                with self.assertRaises(BenchmarkProtocolError):
                    publish_synthetic_benchmark_smoke(
                        derived,
                        protocol,
                        environment,
                        report,
                    )
            self.assertFalse(derived.exists())


if __name__ == "__main__":
    unittest.main()
