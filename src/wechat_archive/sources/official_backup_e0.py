from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from typing import Any, Iterable, Mapping, Sequence


MIB = 1024 * 1024
MAX_OFFSET = (1 << 63) - 1
TOKEN = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}")
SHA256 = re.compile(r"[0-9a-f]{64}")
WORK_FINGERPRINT = re.compile(r"official-work-[0-9a-f]{64}")
ASSOCIATION_RANK = {
    "unresolved": 0,
    "candidate": 1,
    "verified": 2,
}
ROLE_CLAIMS = {
    "verified_original",
    "source_claimed_original",
    "thumbnail",
    "preview",
    "unknown",
}


class OfficialBackupE0Error(ValueError):
    """Raised when a synthetic E0 planning contract fails closed."""


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")


def _token(value: object, field: str) -> str:
    if not isinstance(value, str) or TOKEN.fullmatch(value) is None:
        raise OfficialBackupE0Error(f"{field} is invalid")
    return value


def _sha256(value: object, field: str) -> str:
    if not isinstance(value, str) or SHA256.fullmatch(value) is None:
        raise OfficialBackupE0Error(f"{field} is invalid")
    return value


def _work_fingerprint(value: object, field: str) -> str:
    if not isinstance(value, str) or WORK_FINGERPRINT.fullmatch(value) is None:
        raise OfficialBackupE0Error(f"{field} is invalid")
    return value


def _integer(
    value: object,
    field: str,
    *,
    minimum: int = 0,
    maximum: int = MAX_OFFSET,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise OfficialBackupE0Error(f"{field} is invalid")
    if value < minimum or value > maximum:
        raise OfficialBackupE0Error(f"{field} is out of range")
    return value


def estimate_sequential_passes(
    total_bytes: int,
    rates_mib_per_second: Iterable[int],
) -> dict[str, object]:
    size = _integer(total_bytes, "total_bytes")
    rates = sorted(
        {
            _integer(rate, "rate_mib_per_second", minimum=1, maximum=1 << 20)
            for rate in rates_mib_per_second
        }
    )
    if not rates:
        raise OfficialBackupE0Error("at least one rate is required")
    estimates = []
    for rate in rates:
        seconds = size / (rate * MIB)
        estimates.append(
            {
                "rate_mib_per_second": rate,
                "seconds": round(seconds, 6),
                "minutes": round(seconds / 60, 6),
                "hours": round(seconds / 3600, 6),
            }
        )
    return {
        "schema_version": 1,
        "total_bytes": size,
        "estimates": estimates,
        "model": "sequential_single_pass_without_overhead",
    }


def work_fingerprint(segment: Mapping[str, object]) -> str:
    binding = {
        "source_generation_id": _token(
            segment.get("source_generation_id"),
            "source_generation_id",
        ),
        "backup_db_manifest_sha256": _sha256(
            segment.get("backup_db_manifest_sha256"),
            "backup_db_manifest_sha256",
        ),
        "container_id": _token(segment.get("container_id"), "container_id"),
        "offset": _integer(segment.get("offset"), "offset"),
        "encrypted_length": _integer(
            segment.get("encrypted_length"),
            "encrypted_length",
            minimum=1,
        ),
        "ciphertext_sha256": _sha256(
            segment.get("ciphertext_sha256"),
            "ciphertext_sha256",
        ),
        "parser_version": _token(
            segment.get("parser_version"),
            "parser_version",
        ),
    }
    end = binding["offset"] + binding["encrypted_length"]
    if end > MAX_OFFSET:
        raise OfficialBackupE0Error("segment end is out of range")
    return "official-work-" + hashlib.sha256(_canonical_json(binding)).hexdigest()


def plan_segment_reads(
    segments: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    normalized: list[dict[str, object]] = []
    seen_ids: set[str] = set()
    source_bindings: set[tuple[str, str]] = set()
    for raw in segments:
        segment_id = _token(raw.get("segment_id"), "segment_id")
        if segment_id in seen_ids:
            raise OfficialBackupE0Error("duplicate segment_id")
        seen_ids.add(segment_id)
        source_generation_id = _token(
            raw.get("source_generation_id"),
            "source_generation_id",
        )
        backup_db_manifest_sha256 = _sha256(
            raw.get("backup_db_manifest_sha256"),
            "backup_db_manifest_sha256",
        )
        source_bindings.add(
            (source_generation_id, backup_db_manifest_sha256)
        )
        container_id = _token(raw.get("container_id"), "container_id")
        offset = _integer(raw.get("offset"), "offset")
        length = _integer(
            raw.get("encrypted_length"),
            "encrypted_length",
            minimum=1,
        )
        end = offset + length
        if end > MAX_OFFSET:
            raise OfficialBackupE0Error("segment end is out of range")
        normalized.append(
            {
                "segment_id": segment_id,
                "container_id": container_id,
                "offset": offset,
                "encrypted_length": length,
                "end": end,
                "work_fingerprint": work_fingerprint(raw),
            }
        )
    if len(source_bindings) > 1:
        raise OfficialBackupE0Error("mixed source binding")
    source_generation_id, backup_db_manifest_sha256 = (
        next(iter(source_bindings)) if source_bindings else (None, None)
    )
    normalized.sort(
        key=lambda item: (
            str(item["container_id"]),
            int(item["offset"]),
            int(item["end"]),
            str(item["segment_id"]),
        )
    )
    batches: list[dict[str, object]] = []
    for item in normalized:
        if (
            batches
            and batches[-1]["container_id"] == item["container_id"]
            and int(item["offset"]) <= int(batches[-1]["end"])
        ):
            batch = batches[-1]
            batch["end"] = max(int(batch["end"]), int(item["end"]))
            batch["length"] = int(batch["end"]) - int(batch["offset"])
            segment_ids = batch["segment_ids"]
            if not isinstance(segment_ids, list):
                raise AssertionError("segment_ids must be a list")
            segment_ids.append(item["segment_id"])
            continue
        batches.append(
            {
                "container_id": item["container_id"],
                "offset": item["offset"],
                "end": item["end"],
                "length": item["encrypted_length"],
                "segment_ids": [item["segment_id"]],
            }
        )
    return {
        "schema_version": 1,
        "source_generation_id": source_generation_id,
        "backup_db_manifest_sha256": backup_db_manifest_sha256,
        "work_items": [
            {
                "segment_id": item["segment_id"],
                "container_id": item["container_id"],
                "offset": item["offset"],
                "encrypted_length": item["encrypted_length"],
                "work_fingerprint": item["work_fingerprint"],
            }
            for item in normalized
        ],
        "read_batches": batches,
        "declared_segment_bytes": sum(
            int(item["encrypted_length"]) for item in normalized
        ),
        "planned_read_bytes": sum(int(batch["length"]) for batch in batches),
        "gap_bytes_read": 0,
    }


def classify_work_reuse(
    work_items: Sequence[Mapping[str, object]],
    verified_receipts: Mapping[str, Mapping[str, object]],
) -> dict[str, object]:
    reused: list[str] = []
    pending: list[str] = []
    seen: set[str] = set()
    for item in sorted(work_items, key=lambda value: str(value.get("segment_id"))):
        segment_id = _token(item.get("segment_id"), "segment_id")
        fingerprint = _work_fingerprint(
            item.get("work_fingerprint"),
            "work_fingerprint",
        )
        if segment_id in seen:
            raise OfficialBackupE0Error("duplicate segment_id")
        seen.add(segment_id)
        receipt = verified_receipts.get(fingerprint)
        if receipt is not None and receipt.get("verified") is True:
            if receipt.get("work_fingerprint") != fingerprint:
                raise OfficialBackupE0Error("receipt binding is invalid")
            result_sha256 = receipt.get("result_sha256")
            _sha256(result_sha256, "result_sha256")
            reused.append(segment_id)
        else:
            pending.append(segment_id)
    return {
        "schema_version": 1,
        "reused_segment_ids": reused,
        "pending_segment_ids": pending,
        "checkpoint_advanced": False,
        "checkpoint_kind": "sealed_snapshot_inventory",
        "cursor": None,
    }


def classify_cross_source_equivalence(
    left: Mapping[str, object],
    right: Mapping[str, object],
) -> dict[str, object]:
    left_id = _token(left.get("occurrence_id"), "left.occurrence_id")
    right_id = _token(right.get("occurrence_id"), "right.occurrence_id")
    left_source = _token(left.get("source_type"), "left.source_type")
    right_source = _token(right.get("source_type"), "right.source_type")
    if left_source == right_source:
        raise OfficialBackupE0Error("equivalence requires different sources")
    occurrence_ids = sorted((left_id, right_id))
    left_native = left.get("cross_source_native_key_verified") is True
    right_native = right.get("cross_source_native_key_verified") is True
    if left_native and right_native:
        left_digest = _sha256(
            left.get("native_key_digest"),
            "left.native_key_digest",
        )
        right_digest = _sha256(
            right.get("native_key_digest"),
            "right.native_key_digest",
        )
        if left_digest == right_digest:
            return {
                "schema_version": 1,
                "status": "verified_equivalent",
                "basis": "verified_cross_source_native_key",
                "occurrence_ids": occurrence_ids,
                "physical_merge": False,
            }
        return {
            "schema_version": 1,
            "status": "native_key_conflict",
            "basis": "verified_cross_source_native_key_mismatch",
            "occurrence_ids": occurrence_ids,
            "physical_merge": False,
        }
    fields = (
        "conversation_digest",
        "sender_digest",
        "timestamp_us",
        "message_type",
        "content_sha256",
    )
    comparable = all(
        left.get(field) is not None and right.get(field) is not None
        for field in fields
    )
    if comparable:
        _sha256(left.get("conversation_digest"), "left.conversation_digest")
        _sha256(right.get("conversation_digest"), "right.conversation_digest")
        _sha256(left.get("sender_digest"), "left.sender_digest")
        _sha256(right.get("sender_digest"), "right.sender_digest")
        _integer(left.get("timestamp_us"), "left.timestamp_us")
        _integer(right.get("timestamp_us"), "right.timestamp_us")
        _token(left.get("message_type"), "left.message_type")
        _token(right.get("message_type"), "right.message_type")
        _sha256(left.get("content_sha256"), "left.content_sha256")
        _sha256(right.get("content_sha256"), "right.content_sha256")
    if comparable and all(left.get(field) == right.get(field) for field in fields):
        status = "candidate_equivalent"
        basis = "composite_fingerprint_match"
    else:
        status = "unresolved"
        basis = "insufficient_or_conflicting_evidence"
    return {
        "schema_version": 1,
        "status": status,
        "basis": basis,
        "occurrence_ids": occurrence_ids,
        "physical_merge": False,
    }


def rank_image_variants(
    variants: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    normalized: list[dict[str, object]] = []
    seen: set[str] = set()
    for raw in variants:
        variant_id = _token(raw.get("variant_id"), "variant_id")
        if variant_id in seen:
            raise OfficialBackupE0Error("duplicate variant_id")
        seen.add(variant_id)
        association_status = raw.get("association_status")
        if association_status not in ASSOCIATION_RANK:
            raise OfficialBackupE0Error("association_status is invalid")
        decode_state = raw.get("decode_state")
        if not isinstance(decode_state, str):
            raise OfficialBackupE0Error("decode_state is invalid")
        role_claim = raw.get("role_claim", "unknown")
        if role_claim not in ROLE_CLAIMS:
            raise OfficialBackupE0Error("role_claim is invalid")
        decoded = decode_state == "decoded_static_image"
        width = _integer(raw.get("width"), "width", minimum=1) if decoded else None
        height = (
            _integer(raw.get("height"), "height", minimum=1) if decoded else None
        )
        decoded_size = (
            _integer(raw.get("decoded_size"), "decoded_size", minimum=1)
            if decoded
            else None
        )
        decoded_sha256 = raw.get("decoded_sha256")
        if decoded:
            decoded_sha256 = _sha256(decoded_sha256, "decoded_sha256")
        elif decoded_sha256 is not None:
            raise OfficialBackupE0Error(
                "undecoded variant cannot claim decoded_sha256"
            )
        area = width * height if width is not None and height is not None else 0
        normalized.append(
            {
                "variant_id": variant_id,
                "association_status": association_status,
                "decode_state": decode_state,
                "role_claim": role_claim,
                "width": width,
                "height": height,
                "pixel_area": area,
                "decoded_size": decoded_size,
                "decoded_sha256": decoded_sha256,
            }
        )
    eligible = [
        item
        for item in normalized
        if item["decode_state"] == "decoded_static_image"
        and item["association_status"] != "unresolved"
    ]
    eligible.sort(
        key=lambda item: (
            -ASSOCIATION_RANK[str(item["association_status"])],
            -int(item["pixel_area"]),
            -min(int(item["width"]), int(item["height"])),
            -int(item["decoded_size"]),
            str(item["variant_id"]),
        )
    )
    preferred = eligible[0] if eligible else None
    groups: defaultdict[str, list[str]] = defaultdict(list)
    for item in normalized:
        digest = item["decoded_sha256"]
        if isinstance(digest, str):
            groups[digest].append(str(item["variant_id"]))
    normalized.sort(key=lambda item: str(item["variant_id"]))
    verified_original_variant_ids = sorted(
        str(item["variant_id"])
        for item in normalized
        if item["role_claim"] == "verified_original"
    )
    return {
        "schema_version": 1,
        "preferred_variant_id": (
            preferred["variant_id"] if preferred is not None else None
        ),
        "preferred_display_role": (
            "highest_available_variant" if preferred is not None else "unavailable"
        ),
        "original_role_verified": (
            preferred is not None
            and preferred["role_claim"] == "verified_original"
        ),
        "verified_original_variant_ids": verified_original_variant_ids,
        "variants": normalized,
        "cas_byte_equivalence_groups": [
            {
                "decoded_sha256": digest,
                "variant_ids": sorted(variant_ids),
            }
            for digest, variant_ids in sorted(groups.items())
            if len(variant_ids) > 1
        ],
        "physical_reference_merge": False,
    }
