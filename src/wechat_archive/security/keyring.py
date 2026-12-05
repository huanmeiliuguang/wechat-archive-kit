from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import os
import re
import stat
import subprocess
import uuid
from ctypes import wintypes
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


CRYPTPROTECT_UI_FORBIDDEN = 0x1
TOKEN_QUERY = 0x0008
TOKEN_USER_CLASS = 1
SYSTEM_SID = "S-1-5-18"
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_KEY_EPOCH_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
MAX_KEYRING_BYTES = 64 * 1024


class KeyringError(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


class DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


class SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Sid", ctypes.c_void_p),
        ("Attributes", wintypes.DWORD),
    ]


class TOKEN_USER(ctypes.Structure):
    _fields_ = [("User", SID_AND_ATTRIBUTES)]


@dataclass(frozen=True)
class KeyringMetadata:
    schema_version: int
    protection: str
    client_version: str
    exe_sha256: str
    dll_sha256: str
    account_locator_hash: str
    key_epoch_id: str
    key_fingerprint: str
    created_at: str
    last_validated_at: str
    validated_snapshot_id: str


def _require_windows() -> None:
    if os.name != "nt":
        raise KeyringError("windows_required", "DPAPI keyring 只支持 Windows")


def _is_reparse_point(path: Path) -> bool:
    metadata = path.lstat()
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    attributes = getattr(metadata, "st_file_attributes", 0)
    return path.is_symlink() or bool(attributes & reparse_flag)


def _ensure_no_reparse_components(path: Path) -> Path:
    absolute = Path(os.path.abspath(os.fspath(path)))
    for component in (absolute, *absolute.parents):
        try:
            component.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise KeyringError(
                "keyring_path_unsafe",
                "keyring 路径边界无法验证",
            ) from exc
        if _is_reparse_point(component):
            raise KeyringError(
                "keyring_path_unsafe",
                "keyring 路径包含 reparse point",
            )
    return absolute


def _windows_libraries() -> tuple[Any, Any, Any]:
    _require_windows()
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(DATA_BLOB),
        wintypes.LPCWSTR,
        ctypes.POINTER(DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(DATA_BLOB),
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.LPWSTR),
    ]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    return (crypt32, advapi32, kernel32)


def _blob_from_mutable(value: bytearray) -> tuple[DATA_BLOB, Any]:
    if not value:
        storage = (ctypes.c_ubyte * 1)()
        return DATA_BLOB(0, ctypes.cast(storage, ctypes.POINTER(ctypes.c_ubyte))), storage
    storage = (ctypes.c_ubyte * len(value)).from_buffer(value)
    return (
        DATA_BLOB(
            len(value),
            ctypes.cast(storage, ctypes.POINTER(ctypes.c_ubyte)),
        ),
        storage,
    )


def protect_current_user(secret: bytes | bytearray) -> bytearray:
    crypt32, _advapi32, kernel32 = _windows_libraries()
    mutable = secret if isinstance(secret, bytearray) else bytearray(secret)
    input_blob, storage = _blob_from_mutable(mutable)
    output_blob = DATA_BLOB()
    try:
        ok = crypt32.CryptProtectData(
            ctypes.byref(input_blob),
            "wechat-archive-kit keyring v1",
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(output_blob),
        )
        if not ok:
            raise KeyringError(
                "dpapi_protect_failed",
                "Windows DPAPI 加密失败",
            )
        return bytearray(ctypes.string_at(output_blob.pbData, output_blob.cbData))
    finally:
        del storage
        if output_blob.pbData:
            ctypes.memset(output_blob.pbData, 0, output_blob.cbData)
            kernel32.LocalFree(output_blob.pbData)
        if not isinstance(secret, bytearray):
            clear_mutable(mutable)


def unprotect_current_user(ciphertext: bytes | bytearray) -> bytearray:
    crypt32, _advapi32, kernel32 = _windows_libraries()
    mutable = ciphertext if isinstance(ciphertext, bytearray) else bytearray(ciphertext)
    input_blob, storage = _blob_from_mutable(mutable)
    output_blob = DATA_BLOB()
    description = wintypes.LPWSTR()
    try:
        ok = crypt32.CryptUnprotectData(
            ctypes.byref(input_blob),
            ctypes.byref(description),
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(output_blob),
        )
        if not ok:
            raise KeyringError(
                "dpapi_unprotect_failed",
                "Windows DPAPI 解密或完整性验证失败",
            )
        return bytearray(ctypes.string_at(output_blob.pbData, output_blob.cbData))
    finally:
        del storage
        if description:
            kernel32.LocalFree(description)
        if output_blob.pbData:
            ctypes.memset(output_blob.pbData, 0, output_blob.cbData)
            kernel32.LocalFree(output_blob.pbData)
        if not isinstance(ciphertext, bytearray):
            clear_mutable(mutable)


def clear_mutable(value: bytearray) -> None:
    for index in range(len(value)):
        value[index] = 0


def _current_user_sid() -> str:
    _crypt32, advapi32, kernel32 = _windows_libraries()
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(),
        TOKEN_QUERY,
        ctypes.byref(token),
    ):
        raise KeyringError("current_sid_failed", "无法读取当前 Windows 用户 SID")
    sid_text = wintypes.LPWSTR()
    try:
        required = wintypes.DWORD()
        advapi32.GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            None,
            0,
            ctypes.byref(required),
        )
        if required.value == 0:
            raise KeyringError("current_sid_failed", "无法读取当前 Windows 用户 SID")
        buffer = ctypes.create_string_buffer(required.value)
        if not advapi32.GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            buffer,
            required,
            ctypes.byref(required),
        ):
            raise KeyringError("current_sid_failed", "无法读取当前 Windows 用户 SID")
        token_user = ctypes.cast(buffer, ctypes.POINTER(TOKEN_USER)).contents
        if not advapi32.ConvertSidToStringSidW(
            token_user.User.Sid,
            ctypes.byref(sid_text),
        ):
            raise KeyringError("current_sid_failed", "无法读取当前 Windows 用户 SID")
        return sid_text.value
    finally:
        if sid_text:
            kernel32.LocalFree(sid_text)
        kernel32.CloseHandle(token)


def restrict_file_acl(path: Path) -> None:
    candidate = _ensure_no_reparse_components(Path(path))
    target = candidate.resolve(strict=True)
    if not stat.S_ISREG(target.lstat().st_mode) or _is_reparse_point(target):
        raise KeyringError("keyring_acl_target_invalid", "keyring ACL 目标不是普通文件")
    current_sid = _current_user_sid()
    command = [
        "icacls.exe",
        str(target),
        "/inheritance:r",
        "/grant:r",
        f"*{current_sid}:(F)",
        f"*{SYSTEM_SID}:(F)",
    ]
    try:
        result = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise KeyringError("keyring_acl_failed", "无法限制 keyring 文件 ACL") from exc
    if result.returncode != 0:
        raise KeyringError("keyring_acl_failed", "无法限制 keyring 文件 ACL")


def restrict_directory_acl(path: Path) -> None:
    candidate = _ensure_no_reparse_components(Path(path))
    target = candidate.resolve(strict=True)
    if not stat.S_ISDIR(target.lstat().st_mode) or _is_reparse_point(target):
        raise KeyringError(
            "private_directory_acl_target_invalid",
            "私有目录 ACL 目标不是普通目录",
        )
    current_sid = _current_user_sid()
    command = [
        "icacls.exe",
        str(target),
        "/inheritance:r",
        "/grant:r",
        f"*{current_sid}:(OI)(CI)(F)",
        f"*{SYSTEM_SID}:(OI)(CI)(F)",
    ]
    try:
        result = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise KeyringError(
            "private_directory_acl_failed",
            "无法限制私有目录 ACL",
        ) from exc
    if result.returncode != 0:
        raise KeyringError(
            "private_directory_acl_failed",
            "无法限制私有目录 ACL",
        )


def audit_directory_acl(path: Path) -> dict[str, Any]:
    candidate = _ensure_no_reparse_components(Path(path))
    target = candidate.resolve(strict=True)
    if not stat.S_ISDIR(target.lstat().st_mode) or _is_reparse_point(target):
        raise KeyringError(
            "private_directory_acl_target_invalid",
            "私有目录 ACL 目标不是普通目录",
        )
    environment = os.environ.copy()
    environment["WECHAT_ARCHIVE_PRIVATE_ACL_PATH"] = str(target)
    command = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        (
            "$ErrorActionPreference='Stop';"
            "$acl=[System.IO.Directory]::GetAccessControl("
            "$env:WECHAT_ARCHIVE_PRIVATE_ACL_PATH);"
            "$rules=@($acl.Access | ForEach-Object {"
            "@{sid=$_.IdentityReference.Translate("
            "[System.Security.Principal.SecurityIdentifier]).Value;"
            "inherited=$_.IsInherited;"
            "access_type=$_.AccessControlType.ToString();"
            "rights=$_.FileSystemRights.ToString()}});"
            "@{inheritance_protected=$acl.AreAccessRulesProtected;"
            "rules=$rules} | ConvertTo-Json -Compress -Depth 4"
        ),
    ]
    try:
        result = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
            env=environment,
        )
        if result.returncode != 0:
            raise OSError("directory ACL audit command failed")
        evidence = json.loads(result.stdout)
    except (
        OSError,
        subprocess.TimeoutExpired,
        json.JSONDecodeError,
    ) as exc:
        raise KeyringError(
            "private_directory_acl_audit_failed",
            "无法审计私有目录 ACL",
        ) from exc
    rules = evidence.get("rules") if isinstance(evidence, dict) else None
    if isinstance(rules, dict):
        rules = [rules]
    expected_sids = {_current_user_sid(), SYSTEM_SID}
    if (
        evidence.get("inheritance_protected") is not True
        or not isinstance(rules, list)
        or len(rules) != 2
        or {
            rule.get("sid")
            for rule in rules
            if isinstance(rule, dict)
        }
        != expected_sids
        or any(
            not isinstance(rule, dict)
            or rule.get("inherited") is not False
            or rule.get("access_type") != "Allow"
            or "FullControl" not in str(rule.get("rights"))
            for rule in rules
        )
    ):
        raise KeyringError(
            "private_directory_acl_invalid",
            "私有目录 ACL 不满足受限合同",
        )
    return {
        "inheritance_protected": True,
        "allowed_sid_count": 2,
        "inherited_rule_count": 0,
        "full_control_only": True,
    }


def audit_file_acl(path: Path) -> dict[str, Any]:
    candidate = _ensure_no_reparse_components(Path(path))
    target = candidate.resolve(strict=True)
    if not stat.S_ISREG(target.lstat().st_mode) or _is_reparse_point(target):
        raise KeyringError("keyring_acl_target_invalid", "keyring ACL 目标不是普通文件")
    environment = os.environ.copy()
    environment["WECHAT_ARCHIVE_KEYRING_ACL_PATH"] = str(target)
    command = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        (
            "$ErrorActionPreference='Stop';"
            "$acl=[System.IO.File]::GetAccessControl("
            "$env:WECHAT_ARCHIVE_KEYRING_ACL_PATH);"
            "$rules=@($acl.Access | ForEach-Object {"
            "@{sid=$_.IdentityReference.Translate("
            "[System.Security.Principal.SecurityIdentifier]).Value;"
            "inherited=$_.IsInherited;"
            "access_type=$_.AccessControlType.ToString();"
            "rights=$_.FileSystemRights.ToString()}});"
            "@{inheritance_protected=$acl.AreAccessRulesProtected;"
            "rules=$rules} | ConvertTo-Json -Compress -Depth 4"
        ),
    ]
    try:
        result = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
            env=environment,
        )
        if result.returncode != 0:
            raise OSError("ACL audit command failed")
        evidence = json.loads(result.stdout)
    except (
        OSError,
        subprocess.TimeoutExpired,
        json.JSONDecodeError,
    ) as exc:
        raise KeyringError(
            "keyring_acl_audit_failed",
            "无法审计 keyring 文件 ACL",
        ) from exc
    rules = evidence.get("rules") if isinstance(evidence, dict) else None
    if isinstance(rules, dict):
        rules = [rules]
    expected_sids = {_current_user_sid(), SYSTEM_SID}
    if (
        evidence.get("inheritance_protected") is not True
        or not isinstance(rules, list)
        or len(rules) != 2
        or {
            rule.get("sid")
            for rule in rules
            if isinstance(rule, dict)
        }
        != expected_sids
        or any(
            not isinstance(rule, dict)
            or rule.get("inherited") is not False
            or rule.get("access_type") != "Allow"
            or rule.get("rights") != "FullControl"
            for rule in rules
        )
    ):
        raise KeyringError(
            "keyring_acl_invalid",
            "keyring 文件 ACL 不满足受限合同",
        )
    return {
        "inheritance_protected": True,
        "allowed_sid_count": 2,
        "inherited_rule_count": 0,
        "full_control_only": True,
    }


def _validate_sha256(value: str, field: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise KeyringError("keyring_metadata_invalid", f"{field} 不是有效 SHA-256")
    return value


def _validate_outer(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        raise KeyringError("keyring_schema_invalid", "keyring Schema 不受支持")
    required_strings = (
        "protection",
        "client_version",
        "exe_sha256",
        "dll_sha256",
        "account_locator_hash",
        "key_epoch_id",
        "key_fingerprint",
        "created_at",
        "last_validated_at",
        "validated_snapshot_id",
        "ciphertext",
    )
    if any(
        not isinstance(value.get(field), str) or not value[field]
        for field in required_strings
    ):
        raise KeyringError("keyring_metadata_invalid", "keyring 元数据不完整")
    if value["protection"] != "windows-dpapi-current-user":
        raise KeyringError("keyring_protection_invalid", "keyring 保护范围不受支持")
    if len(value["ciphertext"]) > MAX_KEYRING_BYTES:
        raise KeyringError("keyring_ciphertext_invalid", "keyring ciphertext 过大")
    _validate_sha256(value["exe_sha256"], "exe_sha256")
    _validate_sha256(value["dll_sha256"], "dll_sha256")
    _validate_sha256(value["account_locator_hash"], "account_locator_hash")
    fingerprint = value["key_fingerprint"]
    if not fingerprint.startswith("sha256:"):
        raise KeyringError("keyring_metadata_invalid", "key fingerprint 格式无效")
    _validate_sha256(fingerprint.removeprefix("sha256:"), "key_fingerprint")
    if not _KEY_EPOCH_ID.fullmatch(value["key_epoch_id"]):
        raise KeyringError("keyring_metadata_invalid", "key_epoch_id 格式无效")
    return value


def load_keyring(path: Path) -> tuple[KeyringMetadata, bytearray]:
    target = _ensure_no_reparse_components(Path(path))
    try:
        if target.stat().st_size > MAX_KEYRING_BYTES:
            raise KeyringError("keyring_size_invalid", "keyring 文件过大")
        if _is_reparse_point(target) or not stat.S_ISREG(target.lstat().st_mode):
            raise KeyringError("keyring_file_unsafe", "keyring 不是普通文件")
        audit_file_acl(target)
        raw = target.read_bytes()
        outer = _validate_outer(json.loads(raw.decode("utf-8")))
        ciphertext = bytearray(
            base64.b64decode(outer["ciphertext"], validate=True)
        )
    except KeyringError:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise KeyringError("keyring_read_failed", "keyring 无法读取或解析") from exc
    try:
        secret = unprotect_current_user(ciphertext)
    finally:
        clear_mutable(ciphertext)
    if len(secret) != 32:
        clear_mutable(secret)
        raise KeyringError("keyring_secret_invalid", "keyring secret 长度无效")
    fingerprint = hashlib.sha256(secret).hexdigest()
    if outer["key_fingerprint"] != f"sha256:{fingerprint}":
        clear_mutable(secret)
        raise KeyringError("keyring_fingerprint_mismatch", "keyring 指纹验证失败")
    metadata = KeyringMetadata(
        **{
            field: outer[field]
            for field in KeyringMetadata.__dataclass_fields__
        }
    )
    return metadata, secret


def save_keyring(
    path: Path,
    key_material: bytes | bytearray,
    *,
    client_version: str,
    exe_sha256: str,
    dll_sha256: str,
    account_locator_hash: str,
    key_epoch_id: str,
    validated_snapshot_id: str,
    created_at: str | None = None,
    last_validated_at: str | None = None,
    replace_existing: bool = False,
) -> KeyringMetadata:
    _require_windows()
    if len(key_material) != 32:
        raise KeyringError("key_length_invalid", "账号基础 key 必须为 32 字节")
    _validate_sha256(exe_sha256, "exe_sha256")
    _validate_sha256(dll_sha256, "dll_sha256")
    _validate_sha256(account_locator_hash, "account_locator_hash")
    if not _KEY_EPOCH_ID.fullmatch(key_epoch_id):
        raise KeyringError("keyring_metadata_invalid", "key_epoch_id 格式无效")
    target = _ensure_no_reparse_components(Path(path))
    parent = target.parent.resolve(strict=True)
    if _is_reparse_point(parent) or not parent.is_dir():
        raise KeyringError("keyring_parent_unsafe", "keyring 目录不安全")
    if target.exists() and (
        _is_reparse_point(target) or not stat.S_ISREG(target.lstat().st_mode)
    ):
        raise KeyringError("keyring_file_unsafe", "keyring 目标不是普通文件")
    if target.exists() and not replace_existing:
        raise KeyringError("keyring_exists", "keyring 已存在，拒绝静默覆盖")

    now = datetime.now(timezone.utc).isoformat()
    created = created_at or now
    validated = last_validated_at or now
    fingerprint = hashlib.sha256(key_material).hexdigest()
    ciphertext = protect_current_user(key_material)
    temporary = parent / f".{target.name}.{uuid.uuid4().hex}.tmp"
    outer = {
        "schema_version": 1,
        "protection": "windows-dpapi-current-user",
        "client_version": client_version,
        "exe_sha256": exe_sha256,
        "dll_sha256": dll_sha256,
        "account_locator_hash": account_locator_hash,
        "key_epoch_id": key_epoch_id,
        "key_fingerprint": f"sha256:{fingerprint}",
        "created_at": created,
        "last_validated_at": validated,
        "validated_snapshot_id": validated_snapshot_id,
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }
    encoded = json.dumps(
        outer,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    try:
        with temporary.open("xb") as output:
            output.write(encoded)
            output.flush()
            os.fsync(output.fileno())
        restrict_file_acl(temporary)
        metadata, round_trip = load_keyring(temporary)
        try:
            if round_trip != key_material:
                raise KeyringError(
                    "keyring_round_trip_mismatch",
                    "keyring DPAPI 回读验证失败",
                )
        finally:
            clear_mutable(round_trip)
        if target.exists() and not replace_existing:
            raise KeyringError("keyring_exists", "keyring 已存在，拒绝静默覆盖")
        os.replace(temporary, target)
        return metadata
    except Exception:
        if temporary.exists():
            try:
                temporary.unlink()
            except OSError:
                pass
        raise
    finally:
        clear_mutable(ciphertext)
