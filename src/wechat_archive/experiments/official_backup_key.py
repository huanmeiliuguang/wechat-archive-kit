"""Bounded read-only key observation for legacy official BackupFiles."""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import os
import re
import secrets
import stat
import time
from contextlib import AbstractContextManager
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from wechat_archive.analysis.real_artifact import (
    RealDiscoveryError,
    build_and_verify_staging_manifest,
    ensure_no_reparse_components,
    parse_canonical_json,
    publish_staging_directory,
    read_manifest_bound_canonical_json,
    validate_commit,
    validate_sha256,
    validate_token,
    verified_artifact,
    verify_staging_manifest,
    write_json,
)
from wechat_archive.capture.manifest import CaptureError, is_reparse_point
from wechat_archive.experiments.legacy_backup import (
    PAGE_SIZE as LEGACY_PAGE_SIZE,
    validate_legacy_page1_hmac,
)
from wechat_archive.sources.official_backup import (
    verify_published_official_backup_intake,
)


ARTIFACT_KIND = "official_backup_key_observation"
SOURCE_TYPE = "official_backup"
REVIEWED_CLIENT_VERSION = "4.1.11.55"
REVIEWED_EXE_SHA256 = (
    "ac599744a7ce7b65640ebe18c939c0d4e4a06cd039d89cddee7f1e9afc56875d"
)
REVIEWED_DLL_SHA256 = (
    "ab925b9428239def44b252d970c337034d75e66b27eb5529633dc10669fc796a"
)
OBSERVATION_ID_PATTERN = re.compile(
    r"^official-backup-key-observation-[A-Za-z0-9][A-Za-z0-9._-]{0,99}$"
)
OPERATION_ID_PATTERN = re.compile(
    r"^wp31-k3-[A-Za-z0-9][A-Za-z0-9._-]{0,99}$"
)
INTAKE_ID_PATTERN = re.compile(
    r"^official-backup-intake-[A-Za-z0-9][A-Za-z0-9._-]{0,119}$"
)
SOURCE_ID_PATTERN = re.compile(
    r"^official-backup-source-[A-Za-z0-9][A-Za-z0-9._-]{0,119}$"
)
HEX_CANDIDATE_PATTERN = re.compile(
    rb"(?<![0-9A-Fa-f])([0-9A-Fa-f]{32})(?![0-9A-Fa-f])"
)

MAX_PROCESSES = 8
MAX_TOTAL_PRIVATE_BYTES = 4 * 1024 * 1024 * 1024
MAX_CHUNK_SIZE = 8 * 1024 * 1024
MAX_CANDIDATES = 4096
MAX_USER_ADDRESS = 0x7FFFFFFFFFFF
OVERLAP_BYTES = 33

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

_PROJECT_RUNTIME_ROOT = Path(__file__).resolve().parents[3] / "runtime"
_FORBIDDEN_STRING_TOKENS = (
    "wxid_",
    "file://",
    "content://",
    "conversation:",
    "message:",
)


class OfficialBackupKeyError(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


@dataclass
class MutableSecret:
    value: bytearray

    def clear(self) -> None:
        self.value[:] = b"\x00" * len(self.value)


@dataclass
class _CandidateRecord:
    secret: MutableSecret
    count: int
    ordinal: int
    tested: bool = False


class _CandidateRegistry:
    """Fast in-memory deduplication with exact collision verification."""

    _MASK = (1 << 64) - 1
    _OFFSET = 0xCBF29CE484222325
    _PRIME = 0x100000001B3

    def __init__(self, seed: int | None = None) -> None:
        self._seed = secrets.randbits(64) if seed is None else seed
        self._buckets: dict[int, list[_CandidateRecord]] = {}
        self._records: list[_CandidateRecord] = []
        self._count = 0

    def _bucket_key(self, candidate: bytearray) -> int:
        value = self._OFFSET ^ self._seed
        for byte in candidate:
            value ^= byte
            value = (value * self._PRIME) & self._MASK
        return value

    def remember(self, candidate: bytearray) -> bool:
        bucket_key = self._bucket_key(candidate)
        bucket = self._buckets.setdefault(bucket_key, [])
        for record in bucket:
            if hmac.compare_digest(record.secret.value, candidate):
                record.count += 1
                return False
        if self._count >= MAX_CANDIDATES:
            raise OfficialBackupKeyError(
                "candidate_limit_exceeded",
                "official backup key 候选超过 4,096 个上限",
            )
        record = _CandidateRecord(
            secret=MutableSecret(bytearray(candidate)),
            count=1,
            ordinal=self._count,
        )
        bucket.append(record)
        self._records.append(record)
        self._count += 1
        return True

    @property
    def full(self) -> bool:
        return self._count == MAX_CANDIDATES

    def take_untested_by_frequency(self) -> tuple[MutableSecret, ...]:
        records = sorted(
            (
                record
                for record in self._records
                if not record.tested
            ),
            key=lambda record: (-record.count, record.ordinal),
        )
        for record in records:
            record.tested = True
        return tuple(record.secret for record in records)

    def clear(self) -> None:
        for record in self._records:
            record.secret.clear()
        self._records.clear()
        self._buckets.clear()
        self._count = 0
        self._seed = 0


@dataclass(frozen=True)
class ProcessTarget:
    pid: int
    working_set: int


@dataclass(frozen=True)
class MemoryRegion:
    base: int
    size: int


@dataclass
class ScanCounters:
    processes: int = 0
    regions: int = 0
    enumerated_private_bytes: int = 0
    bytes_read: int = 0
    hex_records: int = 0
    duplicate_candidates: int = 0
    oracle_candidates: int = 0
    verified_matches: int = 0


if os.name == "nt":
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
else:  # pragma: no cover - production target is Windows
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


def _validate_id(value: str, pattern: re.Pattern[str], field: str) -> str:
    try:
        validate_token(value, field=field)
    except ValueError as exc:
        raise OfficialBackupKeyError(
            f"{field}_invalid",
            f"official backup {field} 无效",
        ) from exc
    if pattern.fullmatch(value) is None or "wxid" in value.casefold():
        raise OfficialBackupKeyError(
            f"{field}_invalid",
            f"official backup {field} 无效",
        )
    return value


def _validate_hash(value: str, field: str) -> str:
    try:
        return validate_sha256(value, field=field)
    except ValueError as exc:
        raise OfficialBackupKeyError(
            "hash_invalid",
            f"official backup {field} 无效",
        ) from exc


def _validate_code_commit(value: str) -> str:
    try:
        return validate_commit(value, field="code_commit")
    except ValueError as exc:
        raise OfficialBackupKeyError(
            "code_commit_invalid",
            "official backup code commit 无效",
        ) from exc


def _reject_sensitive_output(value: Any) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key.casefold() in {
                "absolute_path",
                "account",
                "account_id",
                "address",
                "attachment_name",
                "body",
                "candidate",
                "candidate_digest",
                "chat_text",
                "filename",
                "key",
                "pid",
                "relative_path",
                "source_root",
            }:
                raise OfficialBackupKeyError(
                    "sensitive_output",
                    "official backup key observation 输出包含禁止字段",
                )
            _reject_sensitive_output(item)
        return
    if isinstance(value, list):
        for item in value:
            _reject_sensitive_output(item)
        return
    if not isinstance(value, str):
        return
    folded = value.casefold()
    if (
        bool(re.match(r"^[a-z]:[\\/]", value, re.IGNORECASE))
        or value.startswith(("\\\\", "/"))
        or "\\" in value
        or any(token in folded for token in _FORBIDDEN_STRING_TOKENS)
    ):
        raise OfficialBackupKeyError(
            "sensitive_output",
            "official backup key observation 输出包含敏感值",
        )


def _stable_sha256(path: Path, *, chunk_size: int = 4 * 1024 * 1024) -> str:
    try:
        resolved = path.resolve(strict=True)
        if is_reparse_point(path) or not stat.S_ISREG(resolved.lstat().st_mode):
            raise OSError("unsafe file")
        with resolved.open("rb", buffering=0) as source:
            before = os.fstat(source.fileno())
            digest = hashlib.sha256()
            while chunk := source.read(chunk_size):
                digest.update(chunk)
            after_handle = os.fstat(source.fileno())
        after_path = resolved.lstat()
    except OSError as exc:
        raise OfficialBackupKeyError(
            "fixed_input_unavailable",
            "official backup key observation 固定输入不可用",
        ) from exc
    identity = (before.st_size, before.st_mtime_ns, before.st_ino)
    if identity != (
        after_handle.st_size,
        after_handle.st_mtime_ns,
        after_handle.st_ino,
    ) or identity != (
        after_path.st_size,
        after_path.st_mtime_ns,
        after_path.st_ino,
    ):
        raise OfficialBackupKeyError(
            "fixed_input_changed",
            "official backup key observation 固定输入发生变化",
        )
    return digest.hexdigest()


def _stable_first_page(path: Path) -> MutableSecret:
    try:
        with path.open("rb", buffering=0) as source:
            before = os.fstat(source.fileno())
            first = bytearray(source.read(LEGACY_PAGE_SIZE))
            source.seek(0)
            second = bytearray(source.read(LEGACY_PAGE_SIZE))
            after = os.fstat(source.fileno())
    except OSError as exc:
        raise OfficialBackupKeyError(
            "oracle_page_unavailable",
            "official Backup.db 私有第一页不可用",
        ) from exc
    try:
        if (
            len(first) != LEGACY_PAGE_SIZE
            or len(second) != LEGACY_PAGE_SIZE
            or (before.st_size, before.st_mtime_ns, before.st_ino)
            != (after.st_size, after.st_mtime_ns, after.st_ino)
            or not hmac.compare_digest(first, second)
        ):
            raise OfficialBackupKeyError(
                "oracle_page_unstable",
                "official Backup.db 私有第一页不稳定",
            )
        return MutableSecret(bytearray(first))
    finally:
        first[:] = b"\x00" * len(first)
        second[:] = b"\x00" * len(second)


def extract_hex_candidates(
    data: bytes | bytearray,
    *,
    final: bool,
) -> tuple[bytearray, ...]:
    cutoff = len(data) if final else max(0, len(data) - OVERLAP_BYTES)
    return tuple(
        bytearray(match.group(1))
        for match in HEX_CANDIDATE_PATTERN.finditer(data)
        if match.end(1) <= cutoff
    )


def _scan_memory_chunks(
    chunks: Iterable[bytearray],
    page: bytes | bytearray,
    counters: ScanCounters,
    seen: _CandidateRegistry,
    captured: list[MutableSecret] | None = None,
) -> bool:
    carry = bytearray()
    try:
        iterator = iter(chunks)
        try:
            current = next(iterator)
        except StopIteration:
            return False
        while True:
            try:
                following = next(iterator)
                final = False
            except StopIteration:
                following = None
                final = True
            combined = carry + current
            candidates = extract_hex_candidates(combined, final=final)
            try:
                for candidate in candidates:
                    counters.hex_records += 1
                    try:
                        if not seen.remember(candidate):
                            counters.duplicate_candidates += 1
                            continue
                        counters.oracle_candidates += 1
                        if validate_legacy_page1_hmac(page, candidate):
                            counters.verified_matches = 1
                            if captured is not None:
                                captured.append(
                                    MutableSecret(bytearray(candidate))
                                )
                            return True
                    finally:
                        candidate[:] = b"\x00" * len(candidate)
            finally:
                new_carry = (
                    bytearray(combined[-OVERLAP_BYTES:])
                    if not final
                    else bytearray()
                )
                carry[:] = b"\x00" * len(carry)
                current[:] = b"\x00" * len(current)
                combined[:] = b"\x00" * len(combined)
                carry = new_carry
            if following is None:
                return False
            current = following
    finally:
        carry[:] = b"\x00" * len(carry)


def _collect_memory_chunks(
    chunks: Iterable[bytearray],
    counters: ScanCounters,
    seen: _CandidateRegistry,
) -> bool:
    carry = bytearray()
    try:
        iterator = iter(chunks)
        try:
            current = next(iterator)
        except StopIteration:
            return False
        while True:
            try:
                following = next(iterator)
                final = False
            except StopIteration:
                following = None
                final = True
            combined = carry + current
            candidates = extract_hex_candidates(combined, final=final)
            limit_reached = False
            try:
                for candidate in candidates:
                    counters.hex_records += 1
                    try:
                        if not seen.remember(candidate):
                            counters.duplicate_candidates += 1
                        elif seen.full:
                            limit_reached = True
                            break
                    finally:
                        candidate[:] = b"\x00" * len(candidate)
            finally:
                for candidate in candidates:
                    candidate[:] = b"\x00" * len(candidate)
                new_carry = (
                    bytearray(combined[-OVERLAP_BYTES:])
                    if not final
                    else bytearray()
                )
                carry[:] = b"\x00" * len(carry)
                current[:] = b"\x00" * len(current)
                combined[:] = b"\x00" * len(combined)
                carry = new_carry
            if limit_reached:
                return True
            if following is None:
                return False
            current = following
    finally:
        carry[:] = b"\x00" * len(carry)


def scan_memory_chunks(
    chunks: Iterable[bytearray],
    page: bytes | bytearray,
    counters: ScanCounters,
) -> bool:
    """Pure streaming scanner used by the Windows reader and synthetic tests."""
    seen = _CandidateRegistry()
    try:
        return _scan_memory_chunks(chunks, page, counters, seen)
    finally:
        seen.clear()


def _require_windows() -> None:
    if os.name != "nt":
        raise OfficialBackupKeyError(
            "windows_required",
            "official backup key observation 只支持 Windows",
        )


def _configure_windows_apis() -> None:
    _require_windows()
    kernel32.CreateToolhelp32Snapshot.argtypes = [
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(PROCESSENTRY32W),
    ]
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(PROCESSENTRY32W),
    ]
    kernel32.Process32NextW.restype = wintypes.BOOL
    kernel32.OpenProcess.argtypes = [
        wintypes.DWORD,
        wintypes.BOOL,
        wintypes.DWORD,
    ]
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
    if not advapi32.OpenProcessToken(
        process_handle,
        TOKEN_QUERY,
        ctypes.byref(token),
    ):
        raise OfficialBackupKeyError(
            "process_owner_query_failed",
            "无法核验微信进程所有者",
        )
    try:
        required = wintypes.DWORD()
        advapi32.GetTokenInformation(
            token,
            1,
            None,
            0,
            ctypes.byref(required),
        )
        if required.value == 0:
            raise OSError("token size unavailable")
        buffer = ctypes.create_string_buffer(required.value)
        if not advapi32.GetTokenInformation(
            token,
            1,
            buffer,
            required.value,
            ctypes.byref(required),
        ):
            raise OSError("token unavailable")
        sid_pointer = ctypes.cast(
            buffer,
            ctypes.POINTER(ctypes.c_void_p),
        )[0]
        return buffer, sid_pointer
    except OSError as exc:
        raise OfficialBackupKeyError(
            "process_owner_query_failed",
            "无法核验微信进程所有者",
        ) from exc
    finally:
        kernel32.CloseHandle(token)


def _is_current_user_process(process_handle: int) -> bool:
    current_buffer, current_sid = _token_user_buffer(
        kernel32.GetCurrentProcess()
    )
    target_buffer, target_sid = _token_user_buffer(process_handle)
    try:
        return bool(advapi32.EqualSid(current_sid, target_sid))
    finally:
        ctypes.memset(
            ctypes.addressof(current_buffer),
            0,
            ctypes.sizeof(current_buffer),
        )
        ctypes.memset(
            ctypes.addressof(target_buffer),
            0,
            ctypes.sizeof(target_buffer),
        )


def _query_process_path(process_handle: int) -> Path:
    capacity = wintypes.DWORD(32768)
    buffer = ctypes.create_unicode_buffer(capacity.value)
    if not kernel32.QueryFullProcessImageNameW(
        process_handle,
        0,
        buffer,
        ctypes.byref(capacity),
    ):
        raise OfficialBackupKeyError(
            "process_path_query_failed",
            "无法核验微信进程映像路径",
        )
    return Path(buffer.value).resolve()


def _process_working_set(process_handle: int) -> int:
    counters = PROCESS_MEMORY_COUNTERS_EX()
    counters.cb = ctypes.sizeof(counters)
    if not psapi.GetProcessMemoryInfo(
        process_handle,
        ctypes.byref(counters),
        counters.cb,
    ):
        raise OfficialBackupKeyError(
            "process_memory_query_failed",
            "无法核验微信进程内存规模",
        )
    return int(counters.WorkingSetSize)


def enumerate_process_targets(expected_exe: Path) -> tuple[ProcessTarget, ...]:
    _configure_windows_apis()
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot == INVALID_HANDLE_VALUE:
        raise OfficialBackupKeyError(
            "process_enumeration_failed",
            "无法枚举微信进程",
        )
    targets: list[ProcessTarget] = []
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)
        ok = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while ok:
            if entry.szExeFile.casefold() == "weixin.exe":
                handle = kernel32.OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION
                    | PROCESS_QUERY_INFORMATION,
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
        raise OfficialBackupKeyError(
            "weixin_process_not_found",
            "未找到固定路径和当前用户的 Weixin.exe",
        )
    targets.sort(key=lambda item: item.working_set, reverse=True)
    if len(targets) > MAX_PROCESSES:
        raise OfficialBackupKeyError(
            "process_limit_exceeded",
            "符合条件的微信进程超过 8 个上限",
        )
    return tuple(targets)


def _is_committed_readable(mbi: MEMORY_BASIC_INFORMATION) -> bool:
    protection = int(mbi.Protect)
    base_protection = protection & 0xFF
    return (
        int(mbi.State) == MEM_COMMIT
        and not protection & PAGE_GUARD
        and base_protection != PAGE_NOACCESS
        and base_protection in READABLE_PROTECTIONS
    )


def enumerate_memory_regions(process_handle: int) -> tuple[MemoryRegion, ...]:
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
            raise OfficialBackupKeyError(
                "memory_map_invalid",
                "微信进程内存映射异常，实验已停止",
            )
        if _is_committed_readable(mbi) and int(mbi.Type) == MEM_PRIVATE:
            regions.append(MemoryRegion(base=base, size=size))
        address = base + size
    return tuple(regions)


def _read_process_memory(
    process_handle: int,
    address: int,
    size: int,
) -> bytearray:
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
            raise OfficialBackupKeyError(
                "memory_read_failed",
                "微信进程内存读取失败，实验已停止",
            )
        if read.value != size:
            raise OfficialBackupKeyError(
                "memory_read_partial",
                "微信进程内存发生部分读取，实验已停止",
            )
        return bytearray(buffer.raw)
    finally:
        ctypes.memset(
            ctypes.addressof(buffer),
            0,
            ctypes.sizeof(buffer),
        )


def _scan_processes(
    targets: Sequence[ProcessTarget],
    page: bytes | bytearray,
    counters: ScanCounters,
    captured: list[MutableSecret] | None,
) -> bool:
    counters.processes = len(targets)
    seen = _CandidateRegistry()
    try:
        total = 0
        for target in targets:
            handle = kernel32.OpenProcess(
                PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
                False,
                target.pid,
            )
            if not handle:
                raise OfficialBackupKeyError(
                    "minimal_process_open_failed",
                    "最小只读权限进程句柄打开失败，未尝试提权",
                )
            try:
                regions = enumerate_memory_regions(handle)
                process_bytes = sum(region.size for region in regions)
                total += process_bytes
                if total > MAX_TOTAL_PRIVATE_BYTES:
                    raise OfficialBackupKeyError(
                        "memory_limit_exceeded",
                        "可读 private memory 超过 4 GiB 上限",
                    )
                counters.enumerated_private_bytes = total
                counters.regions += len(regions)
                limit_reached = False
                for region in regions:
                    def chunks() -> Iterable[bytearray]:
                        position = 0
                        while position < region.size:
                            amount = min(
                                MAX_CHUNK_SIZE,
                                region.size - position,
                            )
                            chunk = _read_process_memory(
                                handle,
                                region.base + position,
                                amount,
                            )
                            counters.bytes_read += amount
                            position += amount
                            yield chunk

                    if _collect_memory_chunks(
                        chunks(),
                        counters,
                        seen,
                    ):
                        limit_reached = True
                        break
            finally:
                kernel32.CloseHandle(handle)
            for candidate in seen.take_untested_by_frequency():
                counters.oracle_candidates += 1
                if validate_legacy_page1_hmac(page, candidate.value):
                    counters.verified_matches = 1
                    if captured is not None:
                        captured.append(
                            MutableSecret(bytearray(candidate.value))
                        )
                    return True
            if limit_reached:
                raise OfficialBackupKeyError(
                    "candidate_limit_exceeded",
                    "official backup key 候选达到 4,096 个且均未通过页 HMAC",
                )
        return False
    finally:
        seen.clear()


def scan_processes(
    targets: Sequence[ProcessTarget],
    page: bytes | bytearray,
    counters: ScanCounters,
) -> bool:
    return _scan_processes(targets, page, counters, None)


def acquire_process_key(
    targets: Sequence[ProcessTarget],
    page: bytes | bytearray,
    counters: ScanCounters,
) -> MutableSecret:
    """Return the single page-HMAC-verified candidate for immediate protection."""
    captured: list[MutableSecret] = []
    try:
        if not _scan_processes(targets, page, counters, captured):
            raise OfficialBackupKeyError(
                "key_unavailable",
                "有界观察未找到可由 Backup.db 页 HMAC 验证的 key",
            )
        if counters.verified_matches != 1 or len(captured) != 1:
            raise OfficialBackupKeyError(
                "key_match_ambiguous",
                "official backup key 匹配结果不唯一",
            )
        return captured.pop()
    finally:
        for item in captured:
            item.clear()


class _GlobalObservationLock(AbstractContextManager["_GlobalObservationLock"]):
    def __init__(self) -> None:
        self.path = _PROJECT_RUNTIME_ROOT / "official-backup-global.lock"
        self.stream: Any = None

    def __enter__(self) -> "_GlobalObservationLock":
        try:
            _PROJECT_RUNTIME_ROOT.mkdir(parents=True, exist_ok=True)
            self.stream = self.path.open("a+b")
            self.stream.seek(0)
            if self.stream.read(1) == b"":
                self.stream.seek(0)
                self.stream.write(b"\0")
                self.stream.flush()
            self.stream.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(self.stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:  # pragma: no cover
                import fcntl

                fcntl.flock(
                    self.stream.fileno(),
                    fcntl.LOCK_EX | fcntl.LOCK_NB,
                )
        except OSError as exc:
            if self.stream is not None:
                self.stream.close()
                self.stream = None
            raise OfficialBackupKeyError(
                "official_backup_operation_running",
                "检测到另一个 official backup operation",
            ) from exc
        return self

    def __exit__(self, *args: object) -> None:
        if self.stream is None:
            return
        try:
            self.stream.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(
                    self.stream.fileno(),
                    msvcrt.LK_UNLCK,
                    1,
                )
            else:  # pragma: no cover
                import fcntl

                fcntl.flock(self.stream.fileno(), fcntl.LOCK_UN)
        finally:
            self.stream.close()
            self.stream = None


def _operation_directory(
    output_root: Path,
    *,
    operation_id: str,
    observation_id: str,
    intake_id: str,
    code_commit: str,
    phase: str,
) -> Path:
    operation = output_root / "runtime" / operation_id
    if os.path.lexists(operation):
        raise OfficialBackupKeyError(
            "operation_id_conflict",
            "official backup key operation ID 已存在",
        )
    try:
        operation.mkdir(parents=True)
        (operation / "stdout.log").write_bytes(b"")
        (operation / "stderr.log").write_bytes(b"")
        write_json(
            operation / "state.json",
            {
                "code_commit": code_commit,
                "ended_at": None,
                "error_code": None,
                "intake_id": intake_id,
                "observation_id": observation_id,
                "operation_id": operation_id,
                "phase": phase,
                "pid": os.getpid(),
                "schema_version": 1,
                "started_at": time.time_ns(),
                "state": "running",
                "stderr_file": "stderr.log",
                "stdout_file": "stdout.log",
            },
        )
    except (OSError, RealDiscoveryError) as exc:
        raise OfficialBackupKeyError(
            "operation_state_failed",
            "official backup key operation 状态无法落盘",
        ) from exc
    return operation


def _finish_operation(
    operation: Path,
    *,
    state: str,
    error_code: str | None,
    stdout_line: str,
) -> None:
    try:
        current = parse_canonical_json(
            (operation / "state.json").read_bytes(),
            code="operation_state_failed",
            public_message="official backup key operation 状态无效",
        )
        if not isinstance(current, dict):
            raise OSError("invalid state")
        current["ended_at"] = time.time_ns()
        current["error_code"] = error_code
        current["state"] = state
        write_json(operation / "state.json", current)
        (operation / "stdout.log").write_text(
            stdout_line,
            encoding="utf-8",
            newline="\n",
        )
        (operation / "stderr.log").write_text(
            "" if error_code is None else f"error_code={error_code}\n",
            encoding="utf-8",
            newline="\n",
        )
    except (OSError, RealDiscoveryError) as exc:
        raise OfficialBackupKeyError(
            "operation_state_failed",
            "official backup key operation 状态无法落盘",
        ) from exc


def _read_intake_report(intake_root: Path) -> dict[str, Any]:
    try:
        root, _, records = verified_artifact(intake_root)
        report, _ = read_manifest_bound_canonical_json(
            root / "intake-report.json",
            records["intake-report.json"],
            code="intake_report_invalid",
            public_message="official backup intake report 无效",
        )
    except (KeyError, OSError, RealDiscoveryError) as exc:
        raise OfficialBackupKeyError(
            "intake_artifact_invalid",
            "official backup intake artifact 无效",
        ) from exc
    if not isinstance(report, dict):
        raise OfficialBackupKeyError(
            "intake_artifact_invalid",
            "official backup intake artifact 无效",
        )
    return report


def _bind_intake(
    *,
    intake_root: Path,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
) -> tuple[Path, dict[str, Any]]:
    verify_published_official_backup_intake(
        intake_root,
        expected_source_id=source_id,
        expected_intake_id=intake_id,
        expected_manifest_sha256=intake_manifest_sha256,
    )
    report = _read_intake_report(intake_root)
    try:
        member = report["database_triplet"]["members"]["database"]
        expected_db_sha256 = member["sha256"]
        expected_db_size = member["size"]
        database = intake_root.resolve(strict=True) / "copies" / "Backup.db"
    except (KeyError, OSError, TypeError) as exc:
        raise OfficialBackupKeyError(
            "intake_artifact_invalid",
            "official backup intake artifact 无效",
        ) from exc
    if (
        member.get("present") is not True
        or database.stat().st_size != expected_db_size
        or _stable_sha256(database) != expected_db_sha256
    ):
        raise OfficialBackupKeyError(
            "intake_database_mismatch",
            "official Backup.db 私有副本与 intake 不一致",
        )
    return database, report


def _validate_fixed_binaries(
    *,
    exe_path: Path,
    dll_path: Path,
    expected_exe_sha256: str,
    expected_dll_sha256: str,
) -> tuple[Path, Path]:
    try:
        exe = exe_path.resolve(strict=True)
        dll = dll_path.resolve(strict=True)
    except OSError as exc:
        raise OfficialBackupKeyError(
            "fixed_binary_unavailable",
            "固定微信二进制不可用",
        ) from exc
    if (
        exe.name.casefold() != "weixin.exe"
        or dll.name.casefold() != "weixin.dll"
        or _stable_sha256(exe) != expected_exe_sha256
        or _stable_sha256(dll) != expected_dll_sha256
    ):
        raise OfficialBackupKeyError(
            "binary_hash_mismatch",
            "微信二进制路径或 hash 与方向审查不一致",
        )
    return exe, dll


def _safe_output_root(output_root: Path, intake_root: Path) -> Path:
    try:
        output = ensure_no_reparse_components(
            output_root,
            code="output_root_unsafe",
            public_message="official backup key output root 不安全",
        )
        intake = intake_root.resolve(strict=True)
    except (OSError, RealDiscoveryError) as exc:
        raise OfficialBackupKeyError(
            "output_root_unsafe",
            "official backup key output root 不安全",
        ) from exc
    if (
        output == intake
        or output.is_relative_to(intake)
        or intake.is_relative_to(output)
    ):
        raise OfficialBackupKeyError(
            "output_root_overlaps_intake",
            "official backup key output root 与 intake 重叠",
        )
    try:
        output.mkdir(parents=True, exist_ok=True)
        output = output.resolve(strict=True)
        ensure_no_reparse_components(
            output,
            code="output_root_unsafe",
            public_message="official backup key output root 不安全",
        )
    except (OSError, RealDiscoveryError) as exc:
        raise OfficialBackupKeyError(
            "output_root_unsafe",
            "official backup key output root 不安全",
        ) from exc
    if (
        output == intake
        or output.is_relative_to(intake)
        or intake.is_relative_to(output)
    ):
        raise OfficialBackupKeyError(
            "output_root_overlaps_intake",
            "official backup key output root 与 intake 重叠",
        )
    return output


def _scan_report(counters: ScanCounters) -> dict[str, int]:
    return {
        "bytes_read": counters.bytes_read,
        "duplicate_candidates": counters.duplicate_candidates,
        "enumerated_private_bytes": counters.enumerated_private_bytes,
        "hex_records": counters.hex_records,
        "oracle_candidates": counters.oracle_candidates,
        "process_count": counters.processes,
        "region_count": counters.regions,
        "verified_matches": counters.verified_matches,
    }


def _build_report(
    *,
    observation_id: str,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    code_commit: str,
    client_version: str,
    exe_sha256: str,
    dll_sha256: str,
    database_sha256: str,
    page_sha256: str,
    counters: ScanCounters,
    matched: bool,
) -> dict[str, Any]:
    report = {
        "artifact_kind": ARTIFACT_KIND,
        "client": {
            "binary_hashes_verified": True,
            "client_version": client_version,
            "process_identity_verified": True,
            "weixin_dll_sha256": dll_sha256,
            "weixin_exe_sha256": exe_sha256,
        },
        "code_commit": code_commit,
        "coverage": {
            "full_backup_snapshot_verified": False,
            "key_persisted": False,
            "log_payload_read": False,
            "media_payload_read": False,
            "memory_dump_created": False,
            "process_memory_written": False,
            "schema_read": False,
            "semantic_interpretation": "none",
            "text_payload_read": False,
        },
        "intake_artifact_id": intake_id,
        "intake_manifest_sha256": intake_manifest_sha256,
        "limits": {
            "max_candidates": MAX_CANDIDATES,
            "max_chunk_bytes": MAX_CHUNK_SIZE,
            "max_private_bytes": MAX_TOTAL_PRIVATE_BYTES,
            "max_processes": MAX_PROCESSES,
        },
        "observation_id": observation_id,
        "oracle": {
            "backup_db_sha256": database_sha256,
            "first_page_sha256": page_sha256,
            "first_page_stable": True,
            "historical_profile": "legacy_4096_64000_hmac_sha1",
            "page_bytes": LEGACY_PAGE_SIZE,
        },
        "result": {
            "key_status": (
                "verified_in_memory_then_discarded"
                if matched
                else "unavailable_after_bounded_observation"
            ),
            "observation_complete": True,
            "page_hmac_match": matched,
        },
        "scan": _scan_report(counters),
        "schema_version": 1,
        "source_id": source_id,
        "source_type": SOURCE_TYPE,
    }
    _validate_report(
        report,
        expected_observation_id=observation_id,
        expected_source_id=source_id,
        expected_intake_id=intake_id,
        expected_intake_manifest_sha256=intake_manifest_sha256,
    )
    return report


def _validate_report(
    report: Any,
    *,
    expected_observation_id: str,
    expected_source_id: str,
    expected_intake_id: str,
    expected_intake_manifest_sha256: str,
) -> dict[str, Any]:
    if not isinstance(report, dict) or set(report) != {
        "artifact_kind",
        "client",
        "code_commit",
        "coverage",
        "intake_artifact_id",
        "intake_manifest_sha256",
        "limits",
        "observation_id",
        "oracle",
        "result",
        "scan",
        "schema_version",
        "source_id",
        "source_type",
    }:
        raise OfficialBackupKeyError(
            "report_schema_invalid",
            "official backup key observation report 字段无效",
        )
    if (
        report["schema_version"] != 1
        or report["artifact_kind"] != ARTIFACT_KIND
        or report["source_type"] != SOURCE_TYPE
        or report["observation_id"] != expected_observation_id
        or report["source_id"] != expected_source_id
        or report["intake_artifact_id"] != expected_intake_id
        or report["intake_manifest_sha256"]
        != expected_intake_manifest_sha256
    ):
        raise OfficialBackupKeyError(
            "source_binding_mismatch",
            "official backup key observation 输入绑定错误",
        )
    _validate_code_commit(report["code_commit"])
    for field in (
        "intake_manifest_sha256",
    ):
        _validate_hash(report[field], field)
    client = report["client"]
    if not isinstance(client, dict) or set(client) != {
        "binary_hashes_verified",
        "client_version",
        "process_identity_verified",
        "weixin_dll_sha256",
        "weixin_exe_sha256",
    }:
        raise OfficialBackupKeyError(
            "report_schema_invalid",
            "official backup key client 结论无效",
        )
    if (
        client["binary_hashes_verified"] is not True
        or client["process_identity_verified"] is not True
        or client["client_version"] != REVIEWED_CLIENT_VERSION
        or client["weixin_exe_sha256"] != REVIEWED_EXE_SHA256
        or client["weixin_dll_sha256"] != REVIEWED_DLL_SHA256
    ):
        raise OfficialBackupKeyError(
            "report_schema_invalid",
            "official backup key client 结论无效",
        )
    _validate_hash(client["weixin_exe_sha256"], "weixin_exe_sha256")
    _validate_hash(client["weixin_dll_sha256"], "weixin_dll_sha256")
    coverage = report["coverage"]
    if coverage != {
        "full_backup_snapshot_verified": False,
        "key_persisted": False,
        "log_payload_read": False,
        "media_payload_read": False,
        "memory_dump_created": False,
        "process_memory_written": False,
        "schema_read": False,
        "semantic_interpretation": "none",
        "text_payload_read": False,
    }:
        raise OfficialBackupKeyError(
            "scope_invalid",
            "official backup key observation scope 声明无效",
        )
    limits = report["limits"]
    if limits != {
        "max_candidates": MAX_CANDIDATES,
        "max_chunk_bytes": MAX_CHUNK_SIZE,
        "max_private_bytes": MAX_TOTAL_PRIVATE_BYTES,
        "max_processes": MAX_PROCESSES,
    }:
        raise OfficialBackupKeyError(
            "limits_invalid",
            "official backup key observation 资源边界无效",
        )
    oracle = report["oracle"]
    if not isinstance(oracle, dict) or set(oracle) != {
        "backup_db_sha256",
        "first_page_sha256",
        "first_page_stable",
        "historical_profile",
        "page_bytes",
    }:
        raise OfficialBackupKeyError(
            "oracle_invalid",
            "official backup key oracle 声明无效",
        )
    _validate_hash(oracle["backup_db_sha256"], "backup_db_sha256")
    _validate_hash(oracle["first_page_sha256"], "first_page_sha256")
    if (
        oracle["first_page_stable"] is not True
        or oracle["historical_profile"]
        != "legacy_4096_64000_hmac_sha1"
        or oracle["page_bytes"] != LEGACY_PAGE_SIZE
    ):
        raise OfficialBackupKeyError(
            "oracle_invalid",
            "official backup key oracle 声明无效",
        )
    scan = report["scan"]
    expected_scan = {
        "bytes_read",
        "duplicate_candidates",
        "enumerated_private_bytes",
        "hex_records",
        "oracle_candidates",
        "process_count",
        "region_count",
        "verified_matches",
    }
    if not isinstance(scan, dict) or set(scan) != expected_scan:
        raise OfficialBackupKeyError(
            "scan_invalid",
            "official backup key scan 计数无效",
        )
    if any(type(scan[field]) is not int or scan[field] < 0 for field in expected_scan):
        raise OfficialBackupKeyError(
            "scan_invalid",
            "official backup key scan 计数无效",
        )
    if (
        not 1 <= scan["process_count"] <= MAX_PROCESSES
        or scan["enumerated_private_bytes"] > MAX_TOTAL_PRIVATE_BYTES
        or scan["bytes_read"] > scan["enumerated_private_bytes"]
        or scan["oracle_candidates"] > MAX_CANDIDATES
        or scan["oracle_candidates"] + scan["duplicate_candidates"]
        > scan["hex_records"]
        or scan["verified_matches"] not in {0, 1}
    ):
        raise OfficialBackupKeyError(
            "scan_invalid",
            "official backup key scan 计数不闭合",
        )
    result = report["result"]
    if not isinstance(result, dict) or set(result) != {
        "key_status",
        "observation_complete",
        "page_hmac_match",
    }:
        raise OfficialBackupKeyError(
            "result_invalid",
            "official backup key observation 结果无效",
        )
    matched = scan["verified_matches"] == 1
    if result != {
        "key_status": (
            "verified_in_memory_then_discarded"
            if matched
            else "unavailable_after_bounded_observation"
        ),
        "observation_complete": True,
        "page_hmac_match": matched,
    }:
        raise OfficialBackupKeyError(
            "result_invalid",
            "official backup key observation 结果无效",
        )
    _reject_sensitive_output(report)
    return report


def observe_official_backup_key(
    *,
    intake_root: Path,
    output_root: Path,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    observation_id: str,
    operation_id: str,
    code_commit: str,
    client_version: str,
    exe_path: Path,
    dll_path: Path,
    expected_exe_sha256: str,
    expected_dll_sha256: str,
    target_provider: Callable[[Path], Sequence[ProcessTarget]] = (
        enumerate_process_targets
    ),
    scanner: Callable[
        [Sequence[ProcessTarget], bytes | bytearray, ScanCounters],
        bool,
    ] = scan_processes,
) -> dict[str, Any]:
    source_id = _validate_id(source_id, SOURCE_ID_PATTERN, "source_id")
    intake_id = _validate_id(intake_id, INTAKE_ID_PATTERN, "intake_id")
    observation_id = _validate_id(
        observation_id,
        OBSERVATION_ID_PATTERN,
        "observation_id",
    )
    operation_id = _validate_id(
        operation_id,
        OPERATION_ID_PATTERN,
        "operation_id",
    )
    intake_manifest_sha256 = _validate_hash(
        intake_manifest_sha256,
        "intake_manifest_sha256",
    )
    expected_exe_sha256 = _validate_hash(
        expected_exe_sha256,
        "expected_exe_sha256",
    )
    expected_dll_sha256 = _validate_hash(
        expected_dll_sha256,
        "expected_dll_sha256",
    )
    code_commit = _validate_code_commit(code_commit)
    if (
        client_version != REVIEWED_CLIENT_VERSION
        or expected_exe_sha256 != REVIEWED_EXE_SHA256
        or expected_dll_sha256 != REVIEWED_DLL_SHA256
    ):
        raise OfficialBackupKeyError(
            "unreviewed_client_profile",
            "微信客户端版本或 hash 不在本次方向审查范围",
        )
    output = _safe_output_root(output_root, intake_root)
    staging = output / "staging" / observation_id
    destination = output / "derived" / observation_id
    if os.path.lexists(staging) or os.path.lexists(destination):
        raise OfficialBackupKeyError(
            "observation_id_conflict",
            "official backup key observation ID 已存在",
        )
    operation = _operation_directory(
        output,
        operation_id=operation_id,
        observation_id=observation_id,
        intake_id=intake_id,
        code_commit=code_commit,
        phase="observe",
    )
    page: MutableSecret | None = None
    try:
        with _GlobalObservationLock():
            database, intake_report = _bind_intake(
                intake_root=intake_root,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
            )
            exe, _ = _validate_fixed_binaries(
                exe_path=exe_path,
                dll_path=dll_path,
                expected_exe_sha256=expected_exe_sha256,
                expected_dll_sha256=expected_dll_sha256,
            )
            page = _stable_first_page(database)
            database_sha256 = intake_report["database_triplet"]["members"][
                "database"
            ]["sha256"]
            page_sha256 = hashlib.sha256(page.value).hexdigest()
            targets = tuple(target_provider(exe))
            if not 1 <= len(targets) <= MAX_PROCESSES:
                raise OfficialBackupKeyError(
                    "process_limit_invalid",
                    "符合条件的微信进程数量不在授权范围",
                )
            counters = ScanCounters()
            matched = scanner(targets, page.value, counters)
            if counters.processes != len(targets):
                raise OfficialBackupKeyError(
                    "scan_counter_mismatch",
                    "official backup key scan 进程计数不闭合",
                )
            report = _build_report(
                observation_id=observation_id,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                code_commit=code_commit,
                client_version=client_version,
                exe_sha256=expected_exe_sha256,
                dll_sha256=expected_dll_sha256,
                database_sha256=database_sha256,
                page_sha256=page_sha256,
                counters=counters,
                matched=matched,
            )
            staging.mkdir(parents=True)
            write_json(staging / "observation-report.json", report)
        result = {
            "key_status": report["result"]["key_status"],
            "observation_id": observation_id,
            "operation_id": operation_id,
            "page_hmac_match": matched,
            "published": False,
            "staging_ready": True,
        }
        _finish_operation(
            operation,
            state="staging_ready",
            error_code=None,
            stdout_line=(
                f"observation_id={observation_id} "
                f"key_status={result['key_status']} "
                f"page_hmac_match={str(matched).lower()} "
                "staging_ready=true published=false\n"
            ),
        )
        return result
    except OfficialBackupKeyError as exc:
        _finish_operation(
            operation,
            state="failed",
            error_code=exc.code,
            stdout_line="",
        )
        raise
    except Exception as exc:
        _finish_operation(
            operation,
            state="failed",
            error_code="unclassified_observation_failure",
            stdout_line="",
        )
        raise OfficialBackupKeyError(
            "unclassified_observation_failure",
            "official backup key observation 未分类失败，已去敏停止",
        ) from exc
    finally:
        if page is not None:
            page.clear()


def _read_staging_report(staging: Path) -> tuple[dict[str, Any], bytes]:
    path = staging / "observation-report.json"
    try:
        if is_reparse_point(path) or not stat.S_ISREG(path.lstat().st_mode):
            raise OSError("unsafe report")
        raw = path.read_bytes()
        report = parse_canonical_json(
            raw,
            code="report_invalid",
            public_message="official backup key observation report 无效",
        )
    except (OSError, RealDiscoveryError) as exc:
        raise OfficialBackupKeyError(
            "report_invalid",
            "official backup key observation report 无效",
        ) from exc
    if not isinstance(report, dict):
        raise OfficialBackupKeyError(
            "report_invalid",
            "official backup key observation report 无效",
        )
    return report, raw


def verify_and_publish_official_backup_key_observation(
    *,
    intake_root: Path,
    output_root: Path,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    observation_id: str,
    operation_id: str,
    code_commit: str,
    exe_path: Path,
    dll_path: Path,
) -> dict[str, Any]:
    source_id = _validate_id(source_id, SOURCE_ID_PATTERN, "source_id")
    intake_id = _validate_id(intake_id, INTAKE_ID_PATTERN, "intake_id")
    observation_id = _validate_id(
        observation_id,
        OBSERVATION_ID_PATTERN,
        "observation_id",
    )
    operation_id = _validate_id(
        operation_id,
        OPERATION_ID_PATTERN,
        "operation_id",
    )
    intake_manifest_sha256 = _validate_hash(
        intake_manifest_sha256,
        "intake_manifest_sha256",
    )
    code_commit = _validate_code_commit(code_commit)
    output = _safe_output_root(output_root, intake_root)
    staging = output / "staging" / observation_id
    destination = output / "derived" / observation_id
    if os.path.lexists(destination):
        raise OfficialBackupKeyError(
            "observation_already_published",
            "official backup key observation 已发布",
        )
    operation = _operation_directory(
        output,
        operation_id=operation_id,
        observation_id=observation_id,
        intake_id=intake_id,
        code_commit=code_commit,
        phase="verify",
    )
    try:
        with _GlobalObservationLock():
            try:
                destination.parent.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise OfficialBackupKeyError(
                    "output_root_invalid",
                    "official backup key output root 无效",
                ) from exc
            report, report_bytes = _read_staging_report(staging)
            report = _validate_report(
                report,
                expected_observation_id=observation_id,
                expected_source_id=source_id,
                expected_intake_id=intake_id,
                expected_intake_manifest_sha256=intake_manifest_sha256,
            )
            try:
                members = {
                    entry.name
                    for entry in os.scandir(staging)
                    if not entry.is_symlink()
                }
            except OSError as exc:
                raise OfficialBackupKeyError(
                    "staging_invalid",
                    "official backup key staging 无效",
                ) from exc
            if members != {"observation-report.json"}:
                raise OfficialBackupKeyError(
                    "staging_membership_mismatch",
                    "official backup key staging 成员不闭合",
                )
            database, _ = _bind_intake(
                intake_root=intake_root,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
            )
            exe_sha256 = report["client"]["weixin_exe_sha256"]
            dll_sha256 = report["client"]["weixin_dll_sha256"]
            _validate_fixed_binaries(
                exe_path=exe_path,
                dll_path=dll_path,
                expected_exe_sha256=exe_sha256,
                expected_dll_sha256=dll_sha256,
            )
            page = _stable_first_page(database)
            try:
                if (
                    _stable_sha256(database)
                    != report["oracle"]["backup_db_sha256"]
                    or hashlib.sha256(page.value).hexdigest()
                    != report["oracle"]["first_page_sha256"]
                ):
                    raise OfficialBackupKeyError(
                        "oracle_binding_mismatch",
                        "official backup key oracle 输入绑定错误",
                    )
            finally:
                page.clear()
            receipt = {
                "intake_artifact_id": intake_id,
                "intake_manifest_sha256": intake_manifest_sha256,
                "observation_id": observation_id,
                "observation_report_sha256": hashlib.sha256(
                    report_bytes
                ).hexdigest(),
                "result": "success",
                "schema_version": 1,
                "verifier_code_commit": code_commit,
            }
            _reject_sensitive_output(receipt)
            try:
                write_json(staging / "verification-receipt.json", receipt)
                manifest_sha256 = build_and_verify_staging_manifest(staging)
                verify_staging_manifest(
                    staging,
                    expected_manifest_sha256=manifest_sha256,
                )
                publish_staging_directory(
                    staging,
                    destination,
                    manifest_sha256=manifest_sha256,
                )
            except (
                CaptureError,
                OSError,
                RealDiscoveryError,
            ) as exc:
                for name in (
                    "COMPLETE",
                    "manifest.json",
                    "verification-receipt.json",
                ):
                    try:
                        (staging / name).unlink(missing_ok=True)
                    except OSError:
                        pass
                raise OfficialBackupKeyError(
                    "publication_failed",
                    "official backup key verifier 发布失败",
                ) from exc
        result = {
            "key_status": report["result"]["key_status"],
            "manifest_sha256": manifest_sha256,
            "observation_id": observation_id,
            "operation_id": operation_id,
            "published": True,
            "verifier_result": "success",
        }
        _finish_operation(
            operation,
            state="verified_published",
            error_code=None,
            stdout_line=(
                f"observation_id={observation_id} "
                f"manifest_sha256={manifest_sha256} "
                f"key_status={result['key_status']} "
                "verifier_result=success published=true\n"
            ),
        )
        return result
    except OfficialBackupKeyError as exc:
        _finish_operation(
            operation,
            state="failed",
            error_code=exc.code,
            stdout_line="",
        )
        raise


def verify_published_official_backup_key_observation(
    artifact: Path,
    *,
    expected_source_id: str,
    expected_intake_id: str,
    expected_intake_manifest_sha256: str,
    expected_observation_id: str,
    expected_manifest_sha256: str,
) -> dict[str, Any]:
    source_id = _validate_id(
        expected_source_id,
        SOURCE_ID_PATTERN,
        "source_id",
    )
    intake_id = _validate_id(
        expected_intake_id,
        INTAKE_ID_PATTERN,
        "intake_id",
    )
    observation_id = _validate_id(
        expected_observation_id,
        OBSERVATION_ID_PATTERN,
        "observation_id",
    )
    intake_manifest = _validate_hash(
        expected_intake_manifest_sha256,
        "intake_manifest_sha256",
    )
    expected_manifest = _validate_hash(
        expected_manifest_sha256,
        "expected_manifest_sha256",
    )
    try:
        root, manifest_sha256, records = verified_artifact(artifact)
        if set(records) != {
            "observation-report.json",
            "verification-receipt.json",
        }:
            raise OSError("unexpected member")
        report, report_bytes = read_manifest_bound_canonical_json(
            root / "observation-report.json",
            records["observation-report.json"],
            code="report_invalid",
            public_message="official backup key observation report 无效",
        )
        receipt, _ = read_manifest_bound_canonical_json(
            root / "verification-receipt.json",
            records["verification-receipt.json"],
            code="receipt_invalid",
            public_message="official backup key verifier receipt 无效",
        )
    except (KeyError, OSError, RealDiscoveryError) as exc:
        raise OfficialBackupKeyError(
            "artifact_invalid",
            "official backup key observation artifact 无效",
        ) from exc
    if manifest_sha256 != expected_manifest:
        raise OfficialBackupKeyError(
            "manifest_hash_mismatch",
            "official backup key observation Manifest 不匹配",
        )
    report = _validate_report(
        report,
        expected_observation_id=observation_id,
        expected_source_id=source_id,
        expected_intake_id=intake_id,
        expected_intake_manifest_sha256=intake_manifest,
    )
    if not isinstance(receipt, dict) or receipt != {
        "intake_artifact_id": intake_id,
        "intake_manifest_sha256": intake_manifest,
        "observation_id": observation_id,
        "observation_report_sha256": hashlib.sha256(
            report_bytes
        ).hexdigest(),
        "result": "success",
        "schema_version": 1,
        "verifier_code_commit": receipt.get("verifier_code_commit"),
    }:
        raise OfficialBackupKeyError(
            "artifact_binding_invalid",
            "official backup key observation artifact 绑定无效",
        )
    _validate_code_commit(receipt["verifier_code_commit"])
    _reject_sensitive_output(receipt)
    return {
        "key_status": report["result"]["key_status"],
        "manifest_sha256": manifest_sha256,
        "observation_id": observation_id,
        "page_hmac_match": report["result"]["page_hmac_match"],
        "verifier_result": "success",
    }
