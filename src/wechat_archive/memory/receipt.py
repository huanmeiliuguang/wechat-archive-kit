"""Zero-PII desensitized receipt validator for cloud-master / local-data isolation."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

FORBIDDEN_KEYS = frozenset(
    {
        "body",
        "content",
        "text",
        "ocr_text",
        "asr_text",
        "transcript",
        "display_name",
        "remark",
        "nick_name",
        "nickname",
        "username",
        "sender_username",
        "room_username",
        "chat_username",
        "wxid",
        "api_key",
        "secret",
        "password",
        "token",
        "authorization",
        "snippet",
        "message_text",
        "raw_body",
        "conversation_name",
        "contact_name",
    }
)

FORBIDDEN_STRING_PATTERNS = (
    ("wxid_identifier", re.compile(r"\bwxid_[A-Za-z0-9_-]{4,}\b")),
    ("chatroom_identifier", re.compile(r"@(?:im\.)?chatroom\b")),
    ("wecom_identifier", re.compile(r"@openim\b")),
    ("secret_token_like", re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b")),
    ("bearer_header", re.compile(r"\bBearer\s+\S+", re.IGNORECASE)),
)

MAX_SAFE_STRING_LEN = 200


class PrivacyGuardError(ValueError):
    """Raised when a receipt payload violates zero-PII / zero-secret egress rules."""


def validate_desensitized_receipt(payload: Any, *, path: str = "$") -> None:
    """Recursively verify that `payload` contains zero PII, raw text, or secrets.

    Raises PrivacyGuardError on the first violation (fail-closed).
    """
    if payload is None or isinstance(payload, (bool, int, float)):
        return
    if isinstance(payload, str):
        if len(payload) > MAX_SAFE_STRING_LEN:
            raise PrivacyGuardError(
                f"string length {len(payload)} exceeds {MAX_SAFE_STRING_LEN} at {path}"
            )
        for label, pattern in FORBIDDEN_STRING_PATTERNS:
            if pattern.search(payload):
                raise PrivacyGuardError(f"forbidden pattern {label} detected at {path}")
        return
    if isinstance(payload, list):
        for idx, item in enumerate(payload):
            validate_desensitized_receipt(item, path=f"{path}[{idx}]")
        return
    if isinstance(payload, dict):
        for k, v in payload.items():
            key_str = str(k)
            key_low = key_str.lower()
            if key_low in FORBIDDEN_KEYS:
                raise PrivacyGuardError(f"forbidden key {key_str!r} at {path}")
            validate_desensitized_receipt(key_str, path=f"{path}.<key:{key_str}>")
            validate_desensitized_receipt(v, path=f"{path}.{key_str}")
        return
    raise PrivacyGuardError(f"unsupported receipt value type {type(payload).__name__} at {path}")


def emit_desensitized_receipt(payload: dict[str, Any], *, output_path: Path | str | None = None) -> str:
    """Validate payload strictly before serializing and optionally writing to disk."""
    validate_desensitized_receipt(payload)
    serialized = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True)
    if output_path is not None:
        dest = Path(output_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(serialized + "\n", encoding="utf-8")
    return serialized
