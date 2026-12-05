from __future__ import annotations

import hashlib
import hmac
import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wechat_archive.analysis.real_artifact import RealDiscoveryError
from wechat_archive.experiments.legacy_backup import (
    HMAC_SIZE,
    IV_SIZE,
    PAGE_SIZE,
    RESERVE_SIZE,
    derive_legacy_page_keys,
)
from wechat_archive.experiments.official_backup_key import (
    MemoryRegion,
    MAX_CANDIDATES,
    OfficialBackupKeyError,
    ProcessTarget,
    REVIEWED_DLL_SHA256,
    REVIEWED_EXE_SHA256,
    ScanCounters,
    _CandidateRegistry,
    _scan_memory_chunks,
    _scan_processes,
    _validate_report,
    extract_hex_candidates,
    observe_official_backup_key,
    scan_memory_chunks,
    verify_and_publish_official_backup_key_observation,
    verify_published_official_backup_key_observation,
)
from wechat_archive.sources.official_backup import (
    create_official_backup_intake,
    verify_and_publish_official_backup_intake,
)


PASSPHRASE = b"0123456789abcdef0123456789abcdef"
SOURCE_ID = "official-backup-source-synthetic"
INTAKE_ID = "official-backup-intake-synthetic"
OBSERVATION_ID = "official-backup-key-observation-synthetic"
COMMIT = "a" * 40


def build_page(passphrase: bytes = PASSPHRASE) -> bytes:
    salt = bytes(range(16))
    ciphertext_size = PAGE_SIZE - 16 - RESERVE_SIZE
    ciphertext = bytes(index % 251 for index in range(ciphertext_size))
    iv = b"\xa5" * IV_SIZE
    _, hmac_key = derive_legacy_page_keys(passphrase, salt)
    page_hmac = hmac.new(
        hmac_key,
        ciphertext + iv + struct.pack("<I", 1),
        hashlib.sha1,
    ).digest()
    return (
        salt
        + ciphertext
        + iv
        + page_hmac
        + (b"\x00" * (RESERVE_SIZE - IV_SIZE - HMAC_SIZE))
    )


def publish_intake(root: Path) -> tuple[Path, str]:
    source = root / "source"
    output = root / "intake-output"
    source.mkdir()
    (source / "Backup.db").write_bytes(build_page())
    create_official_backup_intake(
        source_root=source,
        output_root=output,
        source_id=SOURCE_ID,
        intake_id=INTAKE_ID,
        operation_id="wp31-synthetic-intake",
        code_commit=COMMIT,
        rate_limit_mib_per_second=64,
        process_counter=lambda: 0,
    )
    evidence = verify_and_publish_official_backup_intake(
        source_root=source,
        output_root=output,
        source_id=SOURCE_ID,
        intake_id=INTAKE_ID,
        operation_id="wp31-synthetic-verify",
        code_commit=COMMIT,
        process_counter=lambda: 0,
    )
    return output / "derived" / INTAKE_ID, evidence["manifest_sha256"]


def fixed_binaries(root: Path) -> tuple[Path, Path, str, str]:
    exe = root / "Weixin.exe"
    dll = root / "Weixin.dll"
    exe.write_bytes(b"synthetic exe")
    dll.write_bytes(b"synthetic dll")
    return (
        exe,
        dll,
        REVIEWED_EXE_SHA256,
        REVIEWED_DLL_SHA256,
    )


def fake_scanner(
    targets: list[ProcessTarget] | tuple[ProcessTarget, ...],
    _page: bytes | bytearray,
    counters: ScanCounters,
    *,
    matched: bool = True,
) -> bool:
    counters.processes = len(targets)
    counters.regions = 2
    counters.enumerated_private_bytes = 4096
    counters.bytes_read = 2048
    counters.hex_records = 3
    counters.duplicate_candidates = 1
    counters.oracle_candidates = 2
    counters.verified_matches = int(matched)
    return matched


class CandidateScannerTests(unittest.TestCase):
    def test_candidate_split_across_chunks_matches_oracle(self) -> None:
        page = build_page()
        chunks = [
            bytearray(b"prefix!" + PASSPHRASE[:17]),
            bytearray(PASSPHRASE[17:] + b"!suffix"),
        ]
        counters = ScanCounters(
            processes=1,
            regions=1,
            enumerated_private_bytes=sum(map(len, chunks)),
            bytes_read=sum(map(len, chunks)),
        )
        self.assertTrue(scan_memory_chunks(chunks, page, counters))
        self.assertEqual(counters.oracle_candidates, 1)
        self.assertEqual(counters.verified_matches, 1)

    def test_long_hex_run_and_wrong_candidate_fail_closed(self) -> None:
        data = b"!" + (b"a" * 33) + b"!" + (b"f" * 32) + b"!"
        candidates = extract_hex_candidates(data, final=True)
        self.assertEqual(candidates, (bytearray(b"f" * 32),))
        counters = ScanCounters(processes=1)
        self.assertFalse(
            scan_memory_chunks([bytearray(data)], build_page(), counters)
        )
        self.assertEqual(counters.verified_matches, 0)

    def test_duplicate_candidate_is_counted_once_for_oracle(self) -> None:
        chunk = bytearray(
            b"!" + PASSPHRASE + b"!padding!" + PASSPHRASE + b"!"
        )
        counters = ScanCounters(processes=1)
        with mock.patch(
            "wechat_archive.experiments.official_backup_key."
            "validate_legacy_page1_hmac",
            return_value=False,
        ):
            self.assertFalse(
                scan_memory_chunks([chunk], build_page(), counters)
            )
        self.assertEqual(counters.hex_records, 2)
        self.assertEqual(counters.oracle_candidates, 1)
        self.assertEqual(counters.duplicate_candidates, 1)

    def test_capture_returns_only_verified_candidate(self) -> None:
        counters = ScanCounters(processes=1)
        seen = _CandidateRegistry(seed=1)
        captured: list[MutableSecret] = []
        try:
            self.assertTrue(
                _scan_memory_chunks(
                    [bytearray(b"!" + PASSPHRASE + b"!")],
                    build_page(),
                    counters,
                    seen,
                    captured,
                )
            )
            self.assertEqual(len(captured), 1)
            self.assertEqual(captured[0].value, PASSPHRASE)
        finally:
            seen.clear()
            for item in captured:
                item.clear()

    def test_candidate_registry_checks_exact_values_on_bucket_collision(
        self,
    ) -> None:
        registry = _CandidateRegistry(seed=1)
        first = bytearray(b"a" * 32)
        second = bytearray(b"b" * 32)
        try:
            with mock.patch.object(
                registry,
                "_bucket_key",
                return_value=7,
            ):
                self.assertTrue(registry.remember(first))
                self.assertFalse(registry.remember(first))
                self.assertTrue(registry.remember(second))
                self.assertEqual(
                    registry.take_untested_by_frequency(),
                    (
                        registry._records[0].secret,
                        registry._records[1].secret,
                    ),
                )
        finally:
            registry.clear()
            first[:] = b"\x00" * len(first)
            second[:] = b"\x00" * len(second)

    def test_processes_are_opened_enumerated_and_closed_sequentially(
        self,
    ) -> None:
        payload = bytearray(b"!" + PASSPHRASE + b"!")
        events: list[tuple[str, int]] = []

        def open_process(
            _access: int,
            _inherit: bool,
            pid: int,
        ) -> int:
            events.append(("open", pid))
            return pid + 1000

        def regions(handle: int) -> tuple[MemoryRegion, ...]:
            events.append(("regions", handle))
            return (MemoryRegion(base=0, size=len(payload)),)

        def read_memory(
            handle: int,
            _address: int,
            _size: int,
        ) -> bytearray:
            events.append(("read", handle))
            return bytearray(payload)

        def close_handle(handle: int) -> bool:
            events.append(("close", handle))
            return True

        counters = ScanCounters()
        with (
            mock.patch(
                "wechat_archive.experiments.official_backup_key."
                "kernel32.OpenProcess",
                side_effect=open_process,
            ),
            mock.patch(
                "wechat_archive.experiments.official_backup_key."
                "enumerate_memory_regions",
                side_effect=regions,
            ),
            mock.patch(
                "wechat_archive.experiments.official_backup_key."
                "_read_process_memory",
                side_effect=read_memory,
            ),
            mock.patch(
                "wechat_archive.experiments.official_backup_key."
                "kernel32.CloseHandle",
                side_effect=close_handle,
            ),
        ):
            self.assertTrue(
                _scan_processes(
                    (
                        ProcessTarget(10, 100),
                        ProcessTarget(20, 50),
                    ),
                    build_page(),
                    counters,
                    None,
                )
            )
        self.assertEqual(
            events,
            [
                ("open", 10),
                ("regions", 1010),
                ("read", 1010),
                ("close", 1010),
            ],
        )

    def test_process_oracle_runs_after_close_and_prioritizes_frequency(
        self,
    ) -> None:
        wrong = b"f" * 32
        payload = bytearray(
            b"!"
            + wrong
            + b"!"
            + PASSPHRASE
            + b"!"
            + PASSPHRASE
            + b"!"
        )
        events: list[str] = []

        def validate(
            _page: bytes | bytearray,
            candidate: bytes | bytearray,
        ) -> bool:
            events.append(candidate.decode("ascii"))
            return candidate == PASSPHRASE

        counters = ScanCounters()
        with (
            mock.patch(
                "wechat_archive.experiments.official_backup_key."
                "kernel32.OpenProcess",
                return_value=1010,
            ),
            mock.patch(
                "wechat_archive.experiments.official_backup_key."
                "enumerate_memory_regions",
                return_value=(
                    MemoryRegion(base=0, size=len(payload)),
                ),
            ),
            mock.patch(
                "wechat_archive.experiments.official_backup_key."
                "_read_process_memory",
                return_value=payload,
            ),
            mock.patch(
                "wechat_archive.experiments.official_backup_key."
                "kernel32.CloseHandle",
                side_effect=lambda _handle: events.append("closed") or True,
            ),
            mock.patch(
                "wechat_archive.experiments.official_backup_key."
                "validate_legacy_page1_hmac",
                side_effect=validate,
            ),
        ):
            self.assertTrue(
                _scan_processes(
                    (ProcessTarget(10, 100),),
                    build_page(),
                    counters,
                    None,
                )
            )
        self.assertEqual(
            events,
            ["closed", PASSPHRASE.decode("ascii")],
        )
        self.assertEqual(counters.oracle_candidates, 1)

    def test_candidate_limit_is_oracled_before_fail_closed(self) -> None:
        values = [
            f"{index:032x}".encode("ascii")
            for index in range(MAX_CANDIDATES - 1)
        ]
        values.append(PASSPHRASE)
        values.append(b"e" * 32)
        payload = bytearray(
            b"!" + b"!".join(values) + b"!"
        )
        counters = ScanCounters()

        with (
            mock.patch(
                "wechat_archive.experiments.official_backup_key."
                "kernel32.OpenProcess",
                return_value=1010,
            ),
            mock.patch(
                "wechat_archive.experiments.official_backup_key."
                "enumerate_memory_regions",
                return_value=(
                    MemoryRegion(base=0, size=len(payload)),
                ),
            ),
            mock.patch(
                "wechat_archive.experiments.official_backup_key."
                "_read_process_memory",
                return_value=payload,
            ),
            mock.patch(
                "wechat_archive.experiments.official_backup_key."
                "kernel32.CloseHandle",
                return_value=True,
            ),
            mock.patch(
                "wechat_archive.experiments.official_backup_key."
                "validate_legacy_page1_hmac",
                side_effect=lambda _page, candidate: (
                    candidate == PASSPHRASE
                ),
            ),
        ):
            self.assertTrue(
                _scan_processes(
                    (ProcessTarget(10, len(payload)),),
                    build_page(),
                    counters,
                    None,
                )
            )
        self.assertEqual(counters.oracle_candidates, MAX_CANDIDATES)
        self.assertEqual(counters.verified_matches, 1)


class ObservationArtifactTests(unittest.TestCase):
    def _observe(
        self,
        root: Path,
        *,
        matched: bool = True,
    ) -> tuple[Path, Path, str, Path, Path]:
        intake, intake_manifest = publish_intake(root)
        exe, dll, exe_hash, dll_hash = fixed_binaries(root)
        output = root / "observation-output"
        with mock.patch(
            "wechat_archive.experiments.official_backup_key."
            "_validate_fixed_binaries",
            return_value=(exe, dll),
        ):
            observe_official_backup_key(
                intake_root=intake,
                output_root=output,
                source_id=SOURCE_ID,
                intake_id=INTAKE_ID,
                intake_manifest_sha256=intake_manifest,
                observation_id=OBSERVATION_ID,
                operation_id="wp31-k3-synthetic-observe",
                code_commit=COMMIT,
                client_version="4.1.11.55",
                exe_path=exe,
                dll_path=dll,
                expected_exe_sha256=exe_hash,
                expected_dll_sha256=dll_hash,
                target_provider=lambda _exe: [ProcessTarget(123, 4096)],
                scanner=lambda targets, page, counters: fake_scanner(
                    targets,
                    page,
                    counters,
                    matched=matched,
                ),
            )
        return intake, output, intake_manifest, exe, dll

    def test_positive_observation_publishes_without_key_or_schema(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            intake, output, intake_manifest, exe, dll = self._observe(root)
            staging = output / "staging" / OBSERVATION_ID
            report = json.loads(
                (staging / "observation-report.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertFalse((staging / "COMPLETE").exists())
            self.assertEqual(
                report["result"]["key_status"],
                "verified_in_memory_then_discarded",
            )
            self.assertFalse(report["coverage"]["key_persisted"])
            self.assertFalse(report["coverage"]["schema_read"])
            self.assertNotIn(
                PASSPHRASE.decode("ascii"),
                json.dumps(report),
            )

            with mock.patch(
                "wechat_archive.experiments.official_backup_key."
                "_validate_fixed_binaries",
                return_value=(exe, dll),
            ):
                evidence = (
                    verify_and_publish_official_backup_key_observation(
                        intake_root=intake,
                        output_root=output,
                        source_id=SOURCE_ID,
                        intake_id=INTAKE_ID,
                        intake_manifest_sha256=intake_manifest,
                        observation_id=OBSERVATION_ID,
                        operation_id="wp31-k3-synthetic-publish",
                        code_commit=COMMIT,
                        exe_path=exe,
                        dll_path=dll,
                    )
                )
            artifact = output / "derived" / OBSERVATION_ID
            self.assertTrue((artifact / "COMPLETE").is_file())
            verified = verify_published_official_backup_key_observation(
                artifact,
                expected_source_id=SOURCE_ID,
                expected_intake_id=INTAKE_ID,
                expected_intake_manifest_sha256=intake_manifest,
                expected_observation_id=OBSERVATION_ID,
                expected_manifest_sha256=evidence["manifest_sha256"],
            )
            self.assertTrue(verified["page_hmac_match"])

    def test_bounded_negative_observation_is_not_overclaimed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, output, _, _, _ = self._observe(root, matched=False)
            report = json.loads(
                (
                    output
                    / "staging"
                    / OBSERVATION_ID
                    / "observation-report.json"
                ).read_text(encoding="utf-8")
            )
            self.assertEqual(
                report["result"]["key_status"],
                "unavailable_after_bounded_observation",
            )
            self.assertFalse(report["result"]["page_hmac_match"])

    def test_verifier_rejects_binding_and_report_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            intake, output, intake_manifest, exe, dll = self._observe(root)
            report_path = (
                output
                / "staging"
                / OBSERVATION_ID
                / "observation-report.json"
            )
            report = json.loads(report_path.read_text(encoding="utf-8"))
            report["scan"]["verified_matches"] = 0
            report_path.write_text(
                json.dumps(report, sort_keys=True, separators=(",", ":")),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                OfficialBackupKeyError,
                "结果无效",
            ):
                verify_and_publish_official_backup_key_observation(
                    intake_root=intake,
                    output_root=output,
                    source_id=SOURCE_ID,
                    intake_id=INTAKE_ID,
                    intake_manifest_sha256=intake_manifest,
                    observation_id=OBSERVATION_ID,
                    operation_id="wp31-k3-synthetic-tamper",
                    code_commit=COMMIT,
                    exe_path=exe,
                    dll_path=dll,
                )
            self.assertFalse(
                (
                    output / "staging" / OBSERVATION_ID / "COMPLETE"
                ).exists()
            )

    def test_sensitive_field_and_source_binding_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, output, intake_manifest, _, _ = self._observe(root)
            report = json.loads(
                (
                    output
                    / "staging"
                    / OBSERVATION_ID
                    / "observation-report.json"
                ).read_text(encoding="utf-8")
            )
            report["candidate"] = PASSPHRASE.decode("ascii")
            with self.assertRaises(OfficialBackupKeyError):
                _validate_report(
                    report,
                    expected_observation_id=OBSERVATION_ID,
                    expected_source_id=SOURCE_ID,
                    expected_intake_id=INTAKE_ID,
                    expected_intake_manifest_sha256=intake_manifest,
                )
            del report["candidate"]
            with self.assertRaisesRegex(
                OfficialBackupKeyError,
                "输入绑定错误",
            ):
                _validate_report(
                    report,
                    expected_observation_id=OBSERVATION_ID,
                    expected_source_id="official-backup-source-other",
                    expected_intake_id=INTAKE_ID,
                    expected_intake_manifest_sha256=intake_manifest,
                )

    def test_publication_failure_leaves_no_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            intake, output, intake_manifest, exe, dll = self._observe(root)
            with mock.patch(
                "wechat_archive.experiments.official_backup_key."
                "publish_staging_directory",
                side_effect=RealDiscoveryError(
                    "synthetic",
                    "synthetic",
                ),
            ):
                with self.assertRaises(OfficialBackupKeyError):
                    with mock.patch(
                        "wechat_archive.experiments.official_backup_key."
                        "_validate_fixed_binaries",
                        return_value=(exe, dll),
                    ):
                        verify_and_publish_official_backup_key_observation(
                            intake_root=intake,
                            output_root=output,
                            source_id=SOURCE_ID,
                            intake_id=INTAKE_ID,
                            intake_manifest_sha256=intake_manifest,
                            observation_id=OBSERVATION_ID,
                            operation_id=(
                                "wp31-k3-synthetic-publish-fail"
                            ),
                            code_commit=COMMIT,
                            exe_path=exe,
                            dll_path=dll,
                        )
            staging = output / "staging" / OBSERVATION_ID
            self.assertFalse((staging / "COMPLETE").exists())
            self.assertFalse((staging / "manifest.json").exists())
            self.assertFalse(
                (staging / "verification-receipt.json").exists()
            )
