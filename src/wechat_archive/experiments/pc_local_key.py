from __future__ import annotations

import argparse
import ctypes
import hashlib
import hmac
import json
import os
import re
import struct
import sys
import time
import uuid
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence


CLIENT_VERSION = "4.1.11.54"
EXPECTED_EXE_SHA256 = "5fac2ad4ba78347bcba6a29717c2872c041c106ebc91bc6d0bda662395caf750"
EXPECTED_DLL_SHA256 = "260e7b50797fb52ce6d86af215865b54628904fce67cf629c86190f6878111d8"

PAGE_SIZE = 4096
SALT_SIZE = 16
KEY_SIZE = 32
IV_SIZE = 16
HMAC_SIZE = 64
RESERVE_SIZE = 80
KDF_ITERATIONS = 256_000
HMAC_KDF_ITERATIONS = 2
HMAC_SALT_MASK = 0x3A

MAX_PROCESSES = 8
MAX_TOTAL_PRIVATE_BYTES = 4 * 1024 * 1024 * 1024
MAX_CHUNK_SIZE = 8 * 1024 * 1024
MAX_CANDIDATES = 4096

PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TOKEN_QUERY = 0x0008
TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
PAGE_NOACCESS = 0x01
PAGE_GUARD = 0x100
READABLE_PROTECTIONS = {0x02, 0x04, 0x08, 0x20, 0x40, 0x80}
MAX_USER_ADDRESS = 0x7FFFFFFFFFFF

KEY_OBJECT_TAIL = (
    (b"\x00" * 8)
    + struct.pack("<Q", KEY_SIZE)
    + struct.pack("<Q", 0x2F)
)
DLL_KEY_PATTERN = re.compile(
    b"\x48\xBA(.{8})"
    b".{3,8}?"
    b"\x48\xBA(.{8})"
    b".{3,8}?"
    b"\x48\xBA(.{8})"
    b".{3,8}?"
    b"\x48\xBA(.{8})"
    b".{3,8}?"
    b"\x48\x85\xC0",
    re.DOTALL,
)


class A5Error(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


@dataclass
class MutableSecret:
    value: bytearray

    def clear(self) -> None:
        self.value[:] = b"\x00" * len(self.value)


@dataclass(frozen=True)
class DllKeyCandidate:
    file_offset: int
    value: bytes


@dataclass(frozen=True)
class ProcessTarget:
    pid: int
    working_set: int


@dataclass(frozen=True)
class MemoryRegion:
    base: int
    size: int

    def contains(self, address: int, length: int) -> bool:
        return self.base <= address and address + length <= self.base + self.size


@dataclass
class ScanCounters:
    processes: int = 0
    regions: int = 0
    bytes_read: int = 0
    object_records: int = 0
    rejected_pointer_records: int = 0
    duplicate_pointer_records: int = 0
    duplicate_candidate_records: int = 0
    entropy_candidates: int = 0
    verified_records: int = 0


@dataclass
class ProbePages:
    pages: list[MutableSecret]
    stable: bool
    distinct_salts: bool
    account_label: str = "account-1"

    def clear(self) -> None:
        for page in self.pages:
            page.clear()


def sha256_file(path: Path, *, chunk_size: int = 4 * 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def extract_dll_key_candidates(data: bytes) -> tuple[DllKeyCandidate, ...]:
    candidates: list[DllKeyCandidate] = []
    for match in DLL_KEY_PATTERN.finditer(data):
        value = b"".join(match.group(index) for index in range(1, 5))
        candidates.append(DllKeyCandidate(match.start(), value))
    return tuple(candidates)


def derive_v4_page_keys(passphrase: bytes | bytearray, salt: bytes) -> tuple[bytes, bytes]:
    if len(passphrase) != KEY_SIZE:
        raise ValueError("V4 passphrase must be exactly 32 bytes")
    if len(salt) != SALT_SIZE:
        raise ValueError("V4 page salt must be exactly 16 bytes")
    page_key = hashlib.pbkdf2_hmac(
        "sha512",
        passphrase,
        salt,
        KDF_ITERATIONS,
        dklen=KEY_SIZE,
    )
    mac_salt = bytes(value ^ HMAC_SALT_MASK for value in salt)
    hmac_key = hashlib.pbkdf2_hmac(
        "sha512",
        page_key,
        mac_salt,
        HMAC_KDF_ITERATIONS,
        dklen=KEY_SIZE,
    )
    return page_key, hmac_key


def validate_v4_page1_hmac(page: bytes | bytearray, passphrase: bytes | bytearray) -> bool:
    if len(page) != PAGE_SIZE:
        raise ValueError("first page must be exactly 4096 bytes")
    salt = bytes(page[:SALT_SIZE])
    _, hmac_key = derive_v4_page_keys(passphrase, salt)
    mac_start = PAGE_SIZE - RESERVE_SIZE + IV_SIZE
    calculated = hmac.new(
        hmac_key,
        bytes(page[SALT_SIZE:mac_start]) + struct.pack("<I", 1),
        hashlib.sha512,
    ).digest()
    return hmac.compare_digest(calculated, bytes(page[mac_start : mac_start + HMAC_SIZE]))


def xor_key(left: bytes | bytearray, right: bytes | bytearray) -> bytearray:
    if len(left) != KEY_SIZE or len(right) != KEY_SIZE:
        raise ValueError("both XOR operands must be 32 bytes")
    return bytearray(a ^ b for a, b in zip(left, right, strict=True))


def is_potential_key(value: bytes | bytearray) -> bool:
    if len(value) != KEY_SIZE or len(set(value)) < 15:
        return False
    return sum(32 <= byte <= 126 for byte in value) <= 24


def find_key_object_pointers(data: bytes | bytearray, base_address: int) -> tuple[tuple[int, int], ...]:
    found: list[tuple[int, int]] = []
    offset = 0
    while True:
        tail_offset = data.find(KEY_OBJECT_TAIL, offset)
        if tail_offset < 0:
            break
        record_offset = tail_offset - 8
        if record_offset >= 0:
            pointer = struct.unpack_from("<Q", data, record_offset)[0]
            found.append((base_address + record_offset, pointer))
        offset = tail_offset + 1
    return tuple(found)


def unique_page_match(
    raw_candidate: bytes | bytearray,
    internal_keys: Sequence[bytes],
    pages: Sequence[bytes | bytearray],
) -> list[MutableSecret]:
    matches: list[MutableSecret] = []
    for internal_key in internal_keys:
        transformed = MutableSecret(xor_key(raw_candidate, internal_key))
        try:
            if all(validate_v4_page1_hmac(page, transformed.value) for page in pages):
                if not any(hmac.compare_digest(item.value, transformed.value) for item in matches):
                    matches.append(MutableSecret(bytearray(transformed.value)))
        finally:
            transformed.clear()
    return matches


def _read_stable_page(path: Path) -> MutableSecret:
    try:
        with path.open("rb", buffering=0) as source:
            first = bytearray(source.read(PAGE_SIZE))
            source.seek(0)
            second = bytearray(source.read(PAGE_SIZE))
    except OSError as exc:
        raise A5Error("probe_page_read_failed", "无法稳定读取加密数据库第一页") from exc
    try:
        if len(first) != PAGE_SIZE or len(second) != PAGE_SIZE:
            raise A5Error("probe_page_short", "候选数据库小于一个完整页面")
        if not hmac.compare_digest(first, second):
            raise A5Error("probe_page_changed", "数据库第一页两次读取不一致，实验已停止")
        return MutableSecret(bytearray(first))
    finally:
        first[:] = b"\x00" * len(first)
        second[:] = b"\x00" * len(second)


def _choose_two_probe_files(db_storage: Path) -> tuple[Path, Path]:
    candidates = [
        path
        for path in db_storage.rglob("*.db")
        if path.is_file() and path.stat().st_size >= PAGE_SIZE
    ]
    if len(candidates) < 2:
        raise A5Error("insufficient_probe_databases", "所选账号不足两个可用加密数据库")

    def category(path: Path) -> str:
        relative = path.relative_to(db_storage)
        return relative.parts[0].casefold() if len(relative.parts) > 1 else ""

    candidates.sort(key=lambda item: item.stat().st_mtime_ns, reverse=True)
    first = candidates[0]
    second = next(
        (path for path in candidates[1:] if category(path) != category(first)),
        candidates[1],
    )
    return first, second


def _read_config_path(config_file: Path) -> Path | None:
    raw = config_file.read_bytes()[:4096]
    for encoding in ("utf-8-sig", "gbk"):
        try:
            text = raw.decode(encoding).strip().strip('"')
        except UnicodeDecodeError:
            continue
        if not text or any(character in text for character in "\x00\r\n"):
            continue
        candidate = Path(text)
        if candidate.is_dir():
            return candidate
    return None


def discover_db_storage_directories() -> tuple[Path, ...]:
    appdata = Path(os.environ.get("APPDATA", ""))
    config_dir = appdata / "Tencent" / "xwechat" / "config"
    if not config_dir.is_dir():
        raise A5Error("wechat_config_not_found", "未找到微信 4 本地数据配置目录")
    found: set[Path] = set()
    for ini_file in sorted(config_dir.glob("*.ini")):
        try:
            root = _read_config_path(ini_file)
        except OSError:
            continue
        if root is None:
            continue
        for candidate in (root / "xwechat_files").glob("*/db_storage"):
            if candidate.is_dir():
                found.add(candidate.resolve())
    if not found:
        raise A5Error("db_storage_not_found", "未找到可用的 xwechat_files/db_storage")
    return tuple(sorted(found, key=lambda path: str(path).casefold()))


def select_probe_pages() -> ProbePages:
    accounts = discover_db_storage_directories()

    def latest_db_mtime(db_storage: Path) -> int:
        mtimes = [
            path.stat().st_mtime_ns
            for path in db_storage.rglob("*.db")
            if path.is_file() and path.stat().st_size >= PAGE_SIZE
        ]
        return max(mtimes, default=0)

    selected = max(accounts, key=latest_db_mtime)
    first_path, second_path = _choose_two_probe_files(selected)
    pages = [_read_stable_page(first_path), _read_stable_page(second_path)]
    distinct = not hmac.compare_digest(
        pages[0].value[:SALT_SIZE],
        pages[1].value[:SALT_SIZE],
    )
    if not distinct:
        for page in pages:
            page.clear()
        raise A5Error("probe_salts_not_distinct", "两个探针数据库的 salt 相同，实验已停止")
    return ProbePages(pages=pages, stable=True, distinct_salts=True)


if os.name == "nt":
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
else:  # pragma: no cover - Windows-only experiment
    kernel32 = advapi32 = psapi = None


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("PartitionId", wintypes.WORD),
        ("_padding0", wintypes.WORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("_padding1", wintypes.DWORD),
    ]


class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
        ("PrivateUsage", ctypes.c_size_t),
    ]


def _require_windows() -> None:
    if os.name != "nt":
        raise A5Error("windows_required", "A5 只支持 Windows")


def _configure_windows_apis() -> None:
    _require_windows()
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32NextW.restype = wintypes.BOOL
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    kernel32.VirtualQueryEx.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        ctypes.POINTER(MEMORY_BASIC_INFORMATION),
        ctypes.c_size_t,
    ]
    kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    kernel32.ReadProcessMemory.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    kernel32.ReadProcessMemory.restype = wintypes.BOOL
    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_uint,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    advapi32.EqualSid.restype = wintypes.BOOL
    psapi.GetProcessMemoryInfo.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(PROCESS_MEMORY_COUNTERS_EX),
        wintypes.DWORD,
    ]
    psapi.GetProcessMemoryInfo.restype = wintypes.BOOL


def _token_user_buffer(process_handle: int) -> tuple[ctypes.Array, int]:
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(process_handle, TOKEN_QUERY, ctypes.byref(token)):
        raise A5Error("process_owner_query_failed", "无法核验微信进程所有者")
    try:
        required = wintypes.DWORD()
        advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(required))
        if required.value == 0:
            raise A5Error("process_owner_query_failed", "无法核验微信进程所有者")
        buffer = ctypes.create_string_buffer(required.value)
        if not advapi32.GetTokenInformation(
            token,
            1,
            buffer,
            required.value,
            ctypes.byref(required),
        ):
            raise A5Error("process_owner_query_failed", "无法核验微信进程所有者")
        sid_pointer = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]
        return buffer, sid_pointer
    finally:
        kernel32.CloseHandle(token)


def _is_current_user_process(process_handle: int) -> bool:
    current = kernel32.GetCurrentProcess()
    current_buffer, current_sid = _token_user_buffer(current)
    target_buffer, target_sid = _token_user_buffer(process_handle)
    try:
        return bool(advapi32.EqualSid(current_sid, target_sid))
    finally:
        ctypes.memset(ctypes.addressof(current_buffer), 0, ctypes.sizeof(current_buffer))
        ctypes.memset(ctypes.addressof(target_buffer), 0, ctypes.sizeof(target_buffer))


def _query_process_path(process_handle: int) -> Path:
    capacity = wintypes.DWORD(32768)
    buffer = ctypes.create_unicode_buffer(capacity.value)
    if not kernel32.QueryFullProcessImageNameW(process_handle, 0, buffer, ctypes.byref(capacity)):
        raise A5Error("process_path_query_failed", "无法核验微信进程映像路径")
    return Path(buffer.value).resolve()


def _process_working_set(process_handle: int) -> int:
    counters = PROCESS_MEMORY_COUNTERS_EX()
    counters.cb = ctypes.sizeof(counters)
    if not psapi.GetProcessMemoryInfo(process_handle, ctypes.byref(counters), counters.cb):
        raise A5Error("process_memory_query_failed", "无法核验微信进程内存规模")
    return int(counters.WorkingSetSize)


def enumerate_process_targets(expected_exe: Path) -> tuple[ProcessTarget, ...]:
    _configure_windows_apis()
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot == INVALID_HANDLE_VALUE:
        raise A5Error("process_enumeration_failed", "无法枚举微信进程")
    targets: list[ProcessTarget] = []
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)
        ok = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while ok:
            if entry.szExeFile.casefold() == "weixin.exe":
                handle = kernel32.OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_QUERY_INFORMATION,
                    False,
                    entry.th32ProcessID,
                )
                if handle:
                    try:
                        if (
                            _is_current_user_process(handle)
                            and _query_process_path(handle) == expected_exe
                        ):
                            targets.append(
                                ProcessTarget(
                                    pid=int(entry.th32ProcessID),
                                    working_set=_process_working_set(handle),
                                )
                            )
                    finally:
                        kernel32.CloseHandle(handle)
            ok = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    if not targets:
        raise A5Error("weixin_process_not_found", "未找到符合固定路径和当前用户的 Weixin.exe")
    targets.sort(key=lambda item: item.working_set, reverse=True)
    if len(targets) > MAX_PROCESSES:
        raise A5Error("process_limit_exceeded", "符合条件的微信进程超过授权上限")
    return tuple(targets)


def count_processes_by_name(executable_name: str) -> int:
    _configure_windows_apis()
    normalized = executable_name.casefold()
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot == INVALID_HANDLE_VALUE:
        raise A5Error("process_enumeration_failed", "无法枚举本机进程")
    count = 0
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)
        ok = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while ok:
            if entry.szExeFile.casefold() == normalized:
                count += 1
            ok = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    return count


def _is_committed_readable(mbi: MEMORY_BASIC_INFORMATION) -> bool:
    protection = int(mbi.Protect)
    base_protection = protection & 0xFF
    return (
        int(mbi.State) == MEM_COMMIT
        and not protection & PAGE_GUARD
        and base_protection != PAGE_NOACCESS
        and base_protection in READABLE_PROTECTIONS
    )


def enumerate_memory_regions(
    process_handle: int,
    *,
    private_only: bool,
) -> tuple[MemoryRegion, ...]:
    regions: list[MemoryRegion] = []
    address = 0
    mbi = MEMORY_BASIC_INFORMATION()
    while address < MAX_USER_ADDRESS:
        result = kernel32.VirtualQueryEx(
            process_handle,
            ctypes.c_void_p(address),
            ctypes.byref(mbi),
            ctypes.sizeof(mbi),
        )
        if not result:
            break
        base = int(mbi.BaseAddress or 0)
        size = int(mbi.RegionSize)
        if size <= 0 or base + size <= address:
            raise A5Error("memory_map_invalid", "微信进程内存映射异常，实验已停止")
        if _is_committed_readable(mbi) and (not private_only or int(mbi.Type) == MEM_PRIVATE):
            regions.append(MemoryRegion(base=base, size=size))
        address = base + size
    return tuple(regions)


def _read_process_memory(process_handle: int, address: int, size: int) -> bytearray:
    buffer = ctypes.create_string_buffer(size)
    read = ctypes.c_size_t()
    try:
        if not kernel32.ReadProcessMemory(
            process_handle,
            ctypes.c_void_p(address),
            buffer,
            size,
            ctypes.byref(read),
        ):
            raise A5Error("memory_read_failed", "微信进程内存读取失败，实验已停止")
        if read.value != size:
            raise A5Error("memory_read_partial", "微信进程内存发生部分读取，实验已停止")
        return bytearray(buffer.raw)
    finally:
        ctypes.memset(ctypes.addressof(buffer), 0, ctypes.sizeof(buffer))


def _pointer_is_readable(pointer: int, regions: Sequence[MemoryRegion]) -> bool:
    return any(region.contains(pointer, KEY_SIZE) for region in regions)


def _add_unique_secret(collection: list[MutableSecret], value: bytearray) -> None:
    if not any(hmac.compare_digest(item.value, value) for item in collection):
        collection.append(MutableSecret(bytearray(value)))


def _remember_unique_candidate(
    collection: list[MutableSecret],
    value: bytearray,
) -> bool:
    if any(hmac.compare_digest(item.value, value) for item in collection):
        return False
    if len(collection) >= MAX_CANDIDATES:
        raise A5Error("candidate_limit_exceeded", "去重候选超过 4,096 个授权上限")
    collection.append(MutableSecret(bytearray(value)))
    return True


def scan_processes(
    targets: Sequence[ProcessTarget],
    internal_keys: Sequence[bytes],
    pages: Sequence[bytes | bytearray],
    counters: ScanCounters,
) -> list[MutableSecret]:
    counters.processes = len(targets)
    process_maps: list[
        tuple[
            ProcessTarget,
            int,
            tuple[MemoryRegion, ...],
            tuple[MemoryRegion, ...],
        ]
    ] = []
    total_bytes = 0
    try:
        for target in targets:
            handle = kernel32.OpenProcess(
                PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
                False,
                target.pid,
            )
            if not handle:
                raise A5Error("minimal_process_open_failed", "最小权限进程句柄打开失败，未尝试提权")
            scan_regions = enumerate_memory_regions(handle, private_only=True)
            readable_regions = enumerate_memory_regions(handle, private_only=False)
            total_bytes += sum(region.size for region in scan_regions)
            process_maps.append((target, handle, scan_regions, readable_regions))
        if total_bytes > MAX_TOTAL_PRIVATE_BYTES:
            raise A5Error("memory_limit_exceeded", "可读 private memory 超过 4 GiB 授权上限")

        verified: list[MutableSecret] = []
        seen_records: set[tuple[int, int]] = set()
        seen_pointer_targets: set[tuple[int, int]] = set()
        accepted_candidates: list[MutableSecret] = []
        try:
            for target, handle, scan_regions, readable_regions in process_maps:
                counters.regions += len(scan_regions)
                for region in scan_regions:
                    carry = bytearray()
                    position = 0
                    while position < region.size:
                        amount = min(MAX_CHUNK_SIZE, region.size - position)
                        current = _read_process_memory(handle, region.base + position, amount)
                        counters.bytes_read += amount
                        combined = carry + current
                        combined_base = region.base + position - len(carry)
                        records = find_key_object_pointers(combined, combined_base)
                        for record_address, pointer in records:
                            record_id = (target.pid, record_address)
                            if record_id in seen_records:
                                continue
                            seen_records.add(record_id)
                            counters.object_records += 1
                            if not _pointer_is_readable(pointer, readable_regions):
                                counters.rejected_pointer_records += 1
                                continue
                            pointer_id = (target.pid, pointer)
                            if pointer_id in seen_pointer_targets:
                                counters.duplicate_pointer_records += 1
                                continue
                            seen_pointer_targets.add(pointer_id)
                            raw = MutableSecret(_read_process_memory(handle, pointer, KEY_SIZE))
                            try:
                                if not is_potential_key(raw.value):
                                    continue
                                if not _remember_unique_candidate(accepted_candidates, raw.value):
                                    counters.duplicate_candidate_records += 1
                                    continue
                                counters.entropy_candidates += 1
                                matches = unique_page_match(raw.value, internal_keys, pages)
                                try:
                                    if matches:
                                        counters.verified_records += 1
                                    for match in matches:
                                        _add_unique_secret(verified, match.value)
                                finally:
                                    for match in matches:
                                        match.clear()
                                if len(verified) > 1:
                                    raise A5Error(
                                        "multiple_verified_keys",
                                        "双页 oracle 得到多个不同 key，实验已停止",
                                    )
                                if verified:
                                    return verified
                            finally:
                                raw.clear()
                        new_carry = (
                            bytearray(combined[-31:])
                            if len(combined) >= 31
                            else bytearray(combined)
                        )
                        carry[:] = b"\x00" * len(carry)
                        current[:] = b"\x00" * len(current)
                        combined[:] = b"\x00" * len(combined)
                        carry = new_carry
                        position += amount
                    carry[:] = b"\x00" * len(carry)
            return verified
        except BaseException:
            for item in verified:
                item.clear()
            raise
        finally:
            for candidate in accepted_candidates:
                candidate.clear()
    finally:
        for _, handle, _, _ in process_maps:
            kernel32.CloseHandle(handle)


def _publish_report(runtime_root: Path, report: dict[str, object]) -> Path:
    parent = runtime_root / "pc-local-key"
    parent.mkdir(parents=True, exist_ok=True)
    run_name = f"run-{time.strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:8]}"
    staging = parent / f".staging-{run_name}"
    final = parent / run_name
    staging.mkdir()
    report_path = staging / "report.json"
    report_bytes = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
    report_path.write_bytes(report_bytes)
    digest = hashlib.sha256(report_bytes).hexdigest()
    (staging / "COMPLETE").write_text(digest + "\n", encoding="ascii")
    staging.rename(final)
    return final / "report.json"


def _scan_report(counters: ScanCounters) -> dict[str, int]:
    return {
        "processes": counters.processes,
        "regions": counters.regions,
        "bytes_read": counters.bytes_read,
        "object_records": counters.object_records,
        "rejected_pointer_records": counters.rejected_pointer_records,
        "duplicate_pointer_records": counters.duplicate_pointer_records,
        "duplicate_candidate_records": counters.duplicate_candidate_records,
        "entropy_candidates": counters.entropy_candidates,
        "verified_records": counters.verified_records,
    }


def run_a5(exe: Path, dll: Path, runtime_root: Path) -> tuple[bool, str, Path]:
    started = time.monotonic()
    report: dict[str, object] = {
        "schema_version": 1,
        "experiment": "A5_pc_local_minimal_key_validation",
        "client_version": CLIENT_VERSION,
        "success": False,
        "result_code": "not_started",
        "limits": {
            "max_processes": MAX_PROCESSES,
            "max_private_bytes": MAX_TOTAL_PRIVATE_BYTES,
            "max_chunk_bytes": MAX_CHUNK_SIZE,
            "max_candidates": MAX_CANDIDATES,
            "probe_pages": 2,
            "page_bytes": PAGE_SIZE,
        },
        "sensitive_values_persisted": False,
        "memory_zeroization": "best_effort_mutable_buffers; interpreter_and_crypto_library_temporaries_not_guaranteed",
    }
    pages: ProbePages | None = None
    verified: list[MutableSecret] = []
    counters = ScanCounters()
    dll_data: bytearray | None = None
    try:
        if not exe.is_file() or not dll.is_file():
            raise A5Error("fixed_install_not_found", "固定版本微信安装目录不存在")
        exe_hash = sha256_file(exe)
        dll_hash = sha256_file(dll)
        report["weixin_exe_sha256"] = exe_hash
        report["weixin_dll_sha256"] = dll_hash
        if exe_hash != EXPECTED_EXE_SHA256 or dll_hash != EXPECTED_DLL_SHA256:
            raise A5Error("binary_hash_mismatch", "微信二进制哈希已变化，实验已停止")

        dll_data = bytearray(dll.read_bytes())
        dll_candidates = extract_dll_key_candidates(dll_data)
        if len(dll_candidates) != 2:
            raise A5Error("dll_candidate_count_mismatch", "DLL 内部常量候选数量不是预期的 2")
        internal_keys = [candidate.value for candidate in dll_candidates]
        report["dll_internal_candidate_count"] = len(internal_keys)
        report["dll_internal_candidate_digests"] = [
            hashlib.sha256(value).hexdigest() for value in internal_keys
        ]

        pages = select_probe_pages()
        report["probe_page_count"] = len(pages.pages)
        report["probe_pages_stable"] = pages.stable
        report["probe_salts_distinct"] = pages.distinct_salts

        targets = enumerate_process_targets(exe.resolve())
        verified = scan_processes(
            targets,
            internal_keys,
            [page.value for page in pages.pages],
            counters,
        )
        report["scan"] = {
            **_scan_report(counters),
            "unique_verified_keys": len(verified),
        }
        if len(verified) != 1:
            code = "no_unique_key" if not verified else "multiple_verified_keys"
            raise A5Error(code, "双页 oracle 未得到唯一 key，实验已停止")

        report["success"] = True
        report["result_code"] = "unique_two_page_hmac_match"
        public_message = "唯一候选通过两个不同 salt 数据库第一页 HMAC oracle"
        return True, public_message, _publish_report(
            runtime_root,
            {
                **report,
                "elapsed_ms": round((time.monotonic() - started) * 1000),
            },
        )
    except A5Error as exc:
        report["result_code"] = exc.code
        if counters.processes:
            report["scan"] = {
                **_scan_report(counters),
                "unique_verified_keys": len(verified),
            }
        return False, exc.public_message, _publish_report(
            runtime_root,
            {
                **report,
                "elapsed_ms": round((time.monotonic() - started) * 1000),
            },
        )
    except Exception:
        report["result_code"] = "internal_error_redacted"
        if counters.processes:
            report["scan"] = {
                **_scan_report(counters),
                "unique_verified_keys": len(verified),
            }
        return False, "实验发生未分类错误；详细异常未写入报告以避免路径或数据泄露", _publish_report(
            runtime_root,
            {
                **report,
                "elapsed_ms": round((time.monotonic() - started) * 1000),
            },
        )
    finally:
        for item in verified:
            item.clear()
        if pages is not None:
            pages.clear()
        if dll_data is not None:
            dll_data[:] = b"\x00" * len(dll_data)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the authorized A5 read-only key validation")
    parser.add_argument(
        "--exe-path",
        type=Path,
        default=Path(r"C:\Program Files\Tencent\Weixin\Weixin.exe"),
    )
    parser.add_argument(
        "--dll-path",
        type=Path,
        default=Path(r"C:\Program Files\Tencent\Weixin\4.1.11.54\Weixin.dll"),
    )
    parser.add_argument(
        "--runtime-root",
        type=Path,
        default=Path("runtime") / "experiments",
    )
    args = parser.parse_args(argv)
    success, message, report_path = run_a5(
        args.exe_path.resolve(),
        args.dll_path.resolve(),
        args.runtime_root.resolve(),
    )
    print(f"A5 {'SUCCESS' if success else 'FAILED'}: {message}")
    print(f"Sanitized report: {report_path}")
    return 0 if success else 2


if __name__ == "__main__":
    sys.exit(main())
