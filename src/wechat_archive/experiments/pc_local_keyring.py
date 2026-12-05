from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Sequence

from wechat_archive.experiments.pc_local_batch import (
    BatchMaterializationError,
    _resolve_without_reparse,
    select_full_snapshot,
    verify_snapshot_key,
)
from wechat_archive.experiments.pc_local_decrypt import (
    A6Error,
    acquire_validated_key,
)
from wechat_archive.experiments.pc_local_key import CLIENT_VERSION
from wechat_archive.security.keyring import (
    KeyringError,
    clear_mutable,
    load_keyring,
    save_keyring,
)
from wechat_archive.verification import (
    ArtifactVerificationError,
    verify_a7a_snapshot,
)


class PcLocalKeyringError(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


def _snapshot_controls(snapshot: Path) -> tuple[str, str]:
    manifest_path = snapshot / "manifest.json"
    complete_path = snapshot / "COMPLETE"
    plan_path = snapshot / "capture-plan.json"
    try:
        manifest_bytes = manifest_path.read_bytes()
        complete = json.loads(complete_path.read_text(encoding="utf-8"))
        plan = json.loads(plan_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PcLocalKeyringError(
            "snapshot_control_invalid",
            "A7A 快照控制文件无效",
        ) from exc
    manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
    if complete != {"schema_version": 1, "manifest_sha256": manifest_hash}:
        raise PcLocalKeyringError(
            "snapshot_complete_mismatch",
            "A7A COMPLETE 与 Manifest 不匹配",
        )
    if (
        plan.get("schema_version") != 2
        or plan.get("snapshot_id") != snapshot.name
        or not isinstance(plan.get("source_locator_sha256"), str)
        or len(plan["source_locator_sha256"]) != 64
        or any(
            character not in "0123456789abcdef"
            for character in plan["source_locator_sha256"]
        )
    ):
        raise PcLocalKeyringError(
            "snapshot_plan_invalid",
            "A7A capture plan 无效",
        )
    return manifest_hash, plan["source_locator_sha256"]


def _verified_snapshot_controls(snapshot: Path) -> tuple[str, str]:
    try:
        evidence = verify_a7a_snapshot(snapshot)
    except ArtifactVerificationError as exc:
        raise PcLocalKeyringError(
            exc.code,
            exc.public_message,
        ) from exc
    manifest_hash, account_locator_hash = _snapshot_controls(snapshot)
    if evidence.get("manifest_sha256") != manifest_hash:
        raise PcLocalKeyringError(
            "snapshot_verification_receipt_mismatch",
            "A7A 完整性复核结果与控制文件不一致",
        )
    return manifest_hash, account_locator_hash


def acquire_and_save_snapshot_key(
    exe: Path,
    dll: Path,
    workspace: Path,
    keyring_path: Path,
    *,
    snapshot_id: str,
) -> tuple[str, str]:
    root = _resolve_without_reparse(
        workspace,
        code="workspace_boundary_failed",
        public_message="keyring 只允许写入固定 G 盘工作区",
    )
    expected = _resolve_without_reparse(
        Path(r"X:\path\to\wechat-archive-kit-data"),
        code="workspace_boundary_failed",
        public_message="keyring 固定工作区边界无效",
    )
    if root != expected:
        raise PcLocalKeyringError(
            "workspace_boundary_failed",
            "keyring 只允许写入固定 G 盘工作区",
        )
    target = keyring_path.resolve(strict=False)
    secrets = _resolve_without_reparse(
        root / "secrets",
        code="keyring_boundary_failed",
        public_message="keyring secrets 目录边界无效",
    )
    runtime = _resolve_without_reparse(
        root / "runtime",
        code="keyring_report_boundary_failed",
        public_message="keyring 报告目录边界无效",
    )
    if target.parent != secrets:
        raise PcLocalKeyringError(
            "keyring_boundary_failed",
            "keyring 目标不在固定 secrets 目录",
        )
    if target.exists():
        raise PcLocalKeyringError(
            "keyring_exists",
            "真实 keyring 已存在，拒绝静默覆盖",
        )
    snapshot = select_full_snapshot(
        root / "snapshots",
        snapshot_id,
    )
    _manifest_hash, account_locator_hash = _verified_snapshot_controls(
        snapshot
    )
    account_root = snapshot / "source" / "account-1"

    acquired = None
    loaded = None
    candidate = secrets / f".{target.name}.{uuid.uuid4().hex}.pending"
    try:
        acquired, acquisition = acquire_validated_key(exe, dll)
        snapshot_verification = verify_snapshot_key(account_root, acquired.value)
        key_fingerprint = hashlib.sha256(acquired.value).hexdigest()
        key_epoch_id = f"epoch-{key_fingerprint[:16]}"
        metadata = save_keyring(
            candidate,
            acquired.value,
            client_version=CLIENT_VERSION,
            exe_sha256=str(acquisition["weixin_exe_sha256"]),
            dll_sha256=str(acquisition["weixin_dll_sha256"]),
            account_locator_hash=account_locator_hash,
            key_epoch_id=key_epoch_id,
            validated_snapshot_id=snapshot.name,
        )
        loaded_metadata, loaded = load_keyring(candidate)
        if loaded_metadata != metadata:
            raise PcLocalKeyringError(
                "keyring_metadata_round_trip_mismatch",
                "keyring 元数据回读不一致",
            )
        verify_snapshot_key(account_root, loaded)
        if target.exists():
            raise PcLocalKeyringError(
                "keyring_exists",
                "真实 keyring 在发布前已出现，拒绝覆盖",
            )
        os.replace(candidate, target)
        report = {
            "schema_version": 1,
            "success": True,
            "snapshot_id": snapshot.name,
            "key_epoch_id": key_epoch_id,
            "protection": metadata.protection,
            "probe_page_count": snapshot_verification["probe_page_count"],
            "probe_salts_distinct": snapshot_verification["probe_salts_distinct"],
            "memory_zeroization": (
                "best_effort_mutable_buffers; interpreter_dpapi_sqlcipher_and_"
                "crypto_library_temporaries_not_guaranteed"
            ),
        }
        report_path = runtime / f"keyring-{snapshot.name}.report.json"
        temporary = report_path.with_name(report_path.name + ".tmp")
        encoded = json.dumps(
            report,
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        with temporary.open("wb") as output:
            output.write(encoded)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, report_path)
        return snapshot.name, key_epoch_id
    finally:
        if acquired is not None:
            acquired.clear()
        if loaded is not None:
            clear_mutable(loaded)
        if candidate.exists():
            try:
                candidate.unlink()
            except OSError:
                pass


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Acquire, snapshot-verify, and DPAPI-protect the PC account key",
    )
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
        "--workspace",
        type=Path,
        default=Path(r"X:\path\to\wechat-archive-kit-data"),
    )
    parser.add_argument(
        "--keyring-path",
        type=Path,
        default=Path(
            r"X:\path\to\wechat-archive-kit-data\secrets\keyring.json.dpapi"
        ),
    )
    parser.add_argument("--snapshot-id", required=True)
    args = parser.parse_args(argv)
    try:
        snapshot_id, key_epoch_id = acquire_and_save_snapshot_key(
            args.exe_path,
            args.dll_path,
            args.workspace,
            args.keyring_path,
            snapshot_id=args.snapshot_id,
        )
    except (
        A6Error,
        BatchMaterializationError,
        KeyringError,
        PcLocalKeyringError,
    ) as exc:
        print(f"KEYRING FAILED: {exc.public_message}")
        return 2
    except Exception:
        print("KEYRING FAILED: 未分类错误已去敏")
        return 3
    print(f"KEYRING SUCCESS: snapshot_id={snapshot_id} key_epoch_id={key_epoch_id}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
