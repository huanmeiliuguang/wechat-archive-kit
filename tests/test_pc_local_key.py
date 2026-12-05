from __future__ import annotations

import hashlib
import hmac
import struct
import unittest
from unittest.mock import MagicMock, patch

from wechat_archive.experiments.pc_local_key import (
    DLL_KEY_PATTERN,
    HMAC_SIZE,
    IV_SIZE,
    KEY_OBJECT_TAIL,
    PAGE_SIZE,
    RESERVE_SIZE,
    SALT_SIZE,
    MutableSecret,
    MemoryRegion,
    ProcessTarget,
    ScanCounters,
    A5Error,
    _remember_unique_candidate,
    derive_v4_page_keys,
    extract_dll_key_candidates,
    find_key_object_pointers,
    scan_processes,
    unique_page_match,
    validate_v4_page1_hmac,
    _scan_report,
)


PASSPHRASE = bytes(range(32))
INTERNAL_A = bytes(range(32, 64))
INTERNAL_B = bytes(range(64, 96))
RAW_KEY = bytes(a ^ b for a, b in zip(PASSPHRASE, INTERNAL_A, strict=True))


def build_v4_page(salt: bytes) -> bytearray:
    if len(salt) != SALT_SIZE:
        raise ValueError
    body_size = PAGE_SIZE - SALT_SIZE - RESERVE_SIZE
    ciphertext = bytes(index % 251 for index in range(body_size))
    iv = b"\xA5" * IV_SIZE
    _, hmac_key = derive_v4_page_keys(PASSPHRASE, salt)
    page_hmac = hmac.new(
        hmac_key,
        ciphertext + iv + struct.pack("<I", 1),
        hashlib.sha512,
    ).digest()
    return bytearray(salt + ciphertext + iv + page_hmac)


class DllPatternTests(unittest.TestCase):
    def test_extracts_four_immediate_chunks(self) -> None:
        chunks = [bytes([index]) * 8 for index in range(1, 5)]
        pattern = (
            b"\x48\xBA"
            + chunks[0]
            + b"\x90" * 3
            + b"\x48\xBA"
            + chunks[1]
            + b"\x90" * 4
            + b"\x48\xBA"
            + chunks[2]
            + b"\x90" * 5
            + b"\x48\xBA"
            + chunks[3]
            + b"\x90" * 6
            + b"\x48\x85\xC0"
        )
        self.assertTrue(DLL_KEY_PATTERN.fullmatch(pattern))
        candidates = extract_dll_key_candidates(b"prefix" + pattern + b"suffix")
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0].file_offset, len(b"prefix"))
        self.assertEqual(candidates[0].value, b"".join(chunks))


class MemoryObjectTests(unittest.TestCase):
    def test_finds_pointer_record_at_absolute_address(self) -> None:
        pointer = 0x123456789ABC
        data = b"noise" + struct.pack("<Q", pointer) + KEY_OBJECT_TAIL + b"end"
        records = find_key_object_pointers(data, 0x1000)
        self.assertEqual(records, ((0x1000 + len(b"noise"), pointer),))

    def test_region_contains_requires_full_32_byte_target(self) -> None:
        region = MemoryRegion(base=0x2000, size=0x100)
        self.assertTrue(region.contains(0x20E0, 32))
        self.assertFalse(region.contains(0x20F0, 32))

    def test_sanitized_scan_report_contains_counts_only(self) -> None:
        counters = ScanCounters(
            processes=2,
            regions=10,
            bytes_read=100,
            object_records=4,
            rejected_pointer_records=1,
            duplicate_pointer_records=2,
            duplicate_candidate_records=3,
            entropy_candidates=2,
            verified_records=1,
        )
        report = _scan_report(counters)
        self.assertEqual(report["rejected_pointer_records"], 1)
        self.assertEqual(report["duplicate_pointer_records"], 2)
        self.assertEqual(report["duplicate_candidate_records"], 3)
        self.assertNotIn("pid", report)
        self.assertNotIn("address", report)

    def test_candidate_limit_applies_to_unique_values(self) -> None:
        candidates = [MutableSecret(bytearray(b"\x10" * 32))]
        try:
            self.assertFalse(
                _remember_unique_candidate(candidates, bytearray(b"\x10" * 32))
            )
            with (
                patch(
                    "wechat_archive.experiments.pc_local_key.MAX_CANDIDATES",
                    1,
                ),
                self.assertRaisesRegex(A5Error, "4,096"),
            ):
                _remember_unique_candidate(candidates, bytearray(b"\xFF" * 32))
        finally:
            for candidate in candidates:
                candidate.clear()


class V4OracleTests(unittest.TestCase):
    def test_accepts_two_distinct_pages_and_one_internal_key(self) -> None:
        pages = [build_v4_page(bytes(range(16))), build_v4_page(bytes(range(16, 32)))]
        try:
            self.assertTrue(validate_v4_page1_hmac(pages[0], PASSPHRASE))
            matches = unique_page_match(RAW_KEY, [INTERNAL_A, INTERNAL_B], pages)
            try:
                self.assertEqual(len(matches), 1)
                self.assertEqual(matches[0].value, PASSPHRASE)
            finally:
                for match in matches:
                    match.clear()
        finally:
            for page in pages:
                page[:] = b"\x00" * len(page)

    def test_rejects_wrong_candidate_and_tampered_page(self) -> None:
        pages = [build_v4_page(bytes(range(16))), build_v4_page(bytes(range(16, 32)))]
        try:
            self.assertEqual(unique_page_match(b"\xFF" * 32, [INTERNAL_A], pages), [])
            pages[1][100] ^= 1
            self.assertEqual(unique_page_match(RAW_KEY, [INTERNAL_A], pages), [])
        finally:
            for page in pages:
                page[:] = b"\x00" * len(page)

    def test_scan_stops_immediately_after_unique_two_page_match(self) -> None:
        pages = [build_v4_page(bytes(range(16))), build_v4_page(bytes(range(16, 32)))]
        scan_internal = bytes((index * 7 + 11) % 256 for index in range(32))
        scan_raw = bytes(
            value ^ mask
            for value, mask in zip(PASSPHRASE, scan_internal, strict=True)
        )
        regions = (
            MemoryRegion(base=0x1000, size=32),
            MemoryRegion(base=0x3000, size=32),
        )
        record = bytearray(struct.pack("<Q", 0x3000) + KEY_OBJECT_TAIL)
        reads = [record, bytearray(scan_raw)]
        fake_kernel32 = MagicMock()
        fake_kernel32.OpenProcess.return_value = 123
        counters = ScanCounters()
        verified: list[MutableSecret] = []
        try:
            with (
                patch(
                    "wechat_archive.experiments.pc_local_key.kernel32",
                    fake_kernel32,
                ),
                patch(
                    "wechat_archive.experiments.pc_local_key.enumerate_memory_regions",
                    return_value=regions,
                ),
                patch(
                    "wechat_archive.experiments.pc_local_key._read_process_memory",
                    side_effect=reads,
                ) as read_memory,
            ):
                verified = scan_processes(
                    [ProcessTarget(pid=1, working_set=1)],
                    [scan_internal],
                    pages,
                    counters,
                )
            self.assertEqual(len(verified), 1)
            self.assertEqual(counters.verified_records, 1)
            self.assertEqual(read_memory.call_count, 2)
            fake_kernel32.CloseHandle.assert_called_once_with(123)
        finally:
            for item in verified:
                item.clear()
            record[:] = b"\x00" * len(record)
            for page in pages:
                page[:] = b"\x00" * len(page)


if __name__ == "__main__":
    unittest.main()
