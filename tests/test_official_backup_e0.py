from __future__ import annotations

import unittest

from wechat_archive.sources.official_backup_e0 import (
    OfficialBackupE0Error,
    classify_cross_source_equivalence,
    classify_work_reuse,
    estimate_sequential_passes,
    plan_segment_reads,
    rank_image_variants,
)


SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64


def _segment(
    segment_id: str,
    *,
    container_id: str = "container-1",
    offset: int = 0,
    length: int = 16,
    manifest: str = SHA_A,
    ciphertext: str = SHA_B,
    parser: str = "parser-v1",
) -> dict[str, object]:
    return {
        "segment_id": segment_id,
        "source_generation_id": "generation-1",
        "backup_db_manifest_sha256": manifest,
        "container_id": container_id,
        "offset": offset,
        "encrypted_length": length,
        "ciphertext_sha256": ciphertext,
        "parser_version": parser,
    }


def _occurrence(
    occurrence_id: str,
    source_type: str,
    *,
    native: str | None = None,
    content: str = SHA_C,
) -> dict[str, object]:
    value: dict[str, object] = {
        "occurrence_id": occurrence_id,
        "source_type": source_type,
        "conversation_digest": SHA_A,
        "sender_digest": SHA_B,
        "timestamp_us": 123,
        "message_type": "image",
        "content_sha256": content,
        "cross_source_native_key_verified": native is not None,
    }
    if native is not None:
        value["native_key_digest"] = native
    return value


def _variant(
    variant_id: str,
    *,
    association: str = "verified",
    width: int = 100,
    height: int = 100,
    size: int = 1000,
    digest: str = SHA_A,
    role: str = "unknown",
    decoded: bool = True,
) -> dict[str, object]:
    return {
        "variant_id": variant_id,
        "association_status": association,
        "decode_state": (
            "decoded_static_image" if decoded else "unsupported_or_opaque"
        ),
        "width": width if decoded else None,
        "height": height if decoded else None,
        "decoded_size": size if decoded else None,
        "decoded_sha256": digest if decoded else None,
        "role_claim": role,
    }


class OfficialBackupE0PlanningTests(unittest.TestCase):
    def test_pass_estimate_is_sorted_and_order_independent(self) -> None:
        first = estimate_sequential_passes(87_181_548_432, [64, 4, 32, 16, 4])
        second = estimate_sequential_passes(
            87_181_548_432,
            [4, 16, 32, 64],
        )
        self.assertEqual(first, second)
        self.assertEqual(
            [item["rate_mib_per_second"] for item in first["estimates"]],
            [4, 16, 32, 64],
        )
        self.assertAlmostEqual(first["estimates"][0]["hours"], 5.773806)

    def test_read_plan_merges_only_overlap_or_adjacency(self) -> None:
        items = [
            _segment("segment-d", container_id="container-2", offset=0, length=5),
            _segment("segment-c", offset=40, length=5),
            _segment("segment-b", offset=10, length=10),
            _segment("segment-a", offset=0, length=10),
            _segment("segment-overlap", offset=18, length=7),
        ]
        result = plan_segment_reads(items)
        self.assertEqual(result["declared_segment_bytes"], 37)
        self.assertEqual(result["planned_read_bytes"], 35)
        self.assertEqual(result["gap_bytes_read"], 0)
        self.assertEqual(
            result["read_batches"],
            [
                {
                    "container_id": "container-1",
                    "offset": 0,
                    "end": 25,
                    "length": 25,
                    "segment_ids": [
                        "segment-a",
                        "segment-b",
                        "segment-overlap",
                    ],
                },
                {
                    "container_id": "container-1",
                    "offset": 40,
                    "end": 45,
                    "length": 5,
                    "segment_ids": ["segment-c"],
                },
                {
                    "container_id": "container-2",
                    "offset": 0,
                    "end": 5,
                    "length": 5,
                    "segment_ids": ["segment-d"],
                },
            ],
        )
        self.assertEqual(result, plan_segment_reads(list(reversed(items))))

    def test_duplicate_and_out_of_range_segments_fail_closed(self) -> None:
        with self.assertRaisesRegex(OfficialBackupE0Error, "duplicate"):
            plan_segment_reads([_segment("same"), _segment("same")])
        with self.assertRaisesRegex(OfficialBackupE0Error, "out of range"):
            plan_segment_reads(
                [
                    _segment(
                        "overflow",
                        offset=(1 << 63) - 2,
                        length=3,
                    )
                ]
            )
        with self.assertRaisesRegex(OfficialBackupE0Error, "out of range"):
            plan_segment_reads([_segment("zero", length=0)])

    def test_read_plan_rejects_mixed_source_binding(self) -> None:
        with self.assertRaisesRegex(OfficialBackupE0Error, "mixed source"):
            plan_segment_reads(
                [
                    _segment("first"),
                    _segment("second", manifest=SHA_C),
                ]
            )

    def test_reuse_requires_exact_verified_fingerprint(self) -> None:
        plan = plan_segment_reads(
            [
                _segment("same"),
                _segment("changed-parser", parser="parser-v2"),
                _segment("changed-cipher", ciphertext=SHA_C),
            ]
        )
        items = plan["work_items"]
        first_fingerprint = next(
            item["work_fingerprint"]
            for item in items
            if item["segment_id"] == "same"
        )
        receipts = {
            first_fingerprint: {
                "verified": True,
                "work_fingerprint": first_fingerprint,
                "result_sha256": SHA_A,
            }
        }
        reuse = classify_work_reuse(items, receipts)
        self.assertEqual(reuse["reused_segment_ids"], ["same"])
        self.assertEqual(
            reuse["pending_segment_ids"],
            ["changed-cipher", "changed-parser"],
        )
        self.assertFalse(reuse["checkpoint_advanced"])
        self.assertIsNone(reuse["cursor"])

    def test_reuse_rejects_tampered_receipt_binding(self) -> None:
        items = plan_segment_reads([_segment("segment")])["work_items"]
        fingerprint = items[0]["work_fingerprint"]
        with self.assertRaisesRegex(OfficialBackupE0Error, "receipt binding"):
            classify_work_reuse(
                items,
                {
                    fingerprint: {
                        "verified": True,
                        "work_fingerprint": "official-work-" + "f" * 64,
                        "result_sha256": SHA_A,
                    }
                },
            )

    def test_composite_match_is_candidate_not_verified(self) -> None:
        result = classify_cross_source_equivalence(
            _occurrence("pc-occurrence", "pc-local"),
            _occurrence("official-occurrence", "official-backup"),
        )
        self.assertEqual(result["status"], "candidate_equivalent")
        self.assertFalse(result["physical_merge"])

    def test_verified_native_key_is_required_for_verified_equivalence(self) -> None:
        result = classify_cross_source_equivalence(
            _occurrence("pc-occurrence", "pc-local", native=SHA_A),
            _occurrence(
                "official-occurrence",
                "official-backup",
                native=SHA_A,
            ),
        )
        self.assertEqual(result["status"], "verified_equivalent")
        conflict = classify_cross_source_equivalence(
            _occurrence("pc-occurrence", "pc-local", native=SHA_A),
            _occurrence(
                "official-occurrence",
                "official-backup",
                native=SHA_B,
            ),
        )
        self.assertEqual(conflict["status"], "native_key_conflict")

    def test_content_match_alone_remains_unresolved(self) -> None:
        left = _occurrence("pc-occurrence", "pc-local")
        right = _occurrence("official-occurrence", "official-backup")
        right["sender_digest"] = None
        result = classify_cross_source_equivalence(left, right)
        self.assertEqual(result["status"], "unresolved")

    def test_larger_pixel_variant_wins_without_original_claim(self) -> None:
        variants = [
            _variant("small", width=320, height=240, size=50_000, digest=SHA_A),
            _variant("large", width=1600, height=1200, size=40_000, digest=SHA_B),
        ]
        result = rank_image_variants(variants)
        self.assertEqual(result["preferred_variant_id"], "large")
        self.assertEqual(
            result["preferred_display_role"],
            "highest_available_variant",
        )
        self.assertFalse(result["original_role_verified"])
        self.assertEqual(len(result["variants"]), 2)

    def test_association_and_decode_precede_dimensions(self) -> None:
        variants = [
            _variant(
                "candidate-huge",
                association="candidate",
                width=4000,
                height=3000,
                digest=SHA_A,
            ),
            _variant(
                "verified-small",
                association="verified",
                width=640,
                height=480,
                digest=SHA_B,
            ),
            _variant(
                "unresolved-huger",
                association="unresolved",
                width=8000,
                height=6000,
                digest=SHA_C,
            ),
            _variant("broken", decoded=False),
        ]
        result = rank_image_variants(variants)
        self.assertEqual(result["preferred_variant_id"], "verified-small")

    def test_bytes_only_break_equal_dimension_ties(self) -> None:
        variants = [
            _variant("smaller-bytes", size=1000, digest=SHA_A),
            _variant("larger-bytes", size=2000, digest=SHA_B),
        ]
        result = rank_image_variants(variants)
        self.assertEqual(result["preferred_variant_id"], "larger-bytes")

    def test_cas_reuse_keeps_all_variant_references(self) -> None:
        variants = [
            _variant("pc-copy", digest=SHA_A),
            _variant("official-copy", digest=SHA_A),
        ]
        first = rank_image_variants(variants)
        second = rank_image_variants(list(reversed(variants)))
        self.assertEqual(first, second)
        self.assertEqual(len(first["variants"]), 2)
        self.assertEqual(
            first["cas_byte_equivalence_groups"],
            [
                {
                    "decoded_sha256": SHA_A,
                    "variant_ids": ["official-copy", "pc-copy"],
                }
            ],
        )
        self.assertFalse(first["physical_reference_merge"])

    def test_verified_original_is_separate_from_size_preference(self) -> None:
        result = rank_image_variants(
            [
                _variant(
                    "small-original",
                    width=320,
                    height=240,
                    role="verified_original",
                    digest=SHA_A,
                ),
                _variant(
                    "large-unknown",
                    width=1600,
                    height=1200,
                    role="unknown",
                    digest=SHA_B,
                ),
            ]
        )
        self.assertEqual(result["preferred_variant_id"], "large-unknown")
        self.assertFalse(result["original_role_verified"])
        self.assertEqual(
            result["verified_original_variant_ids"],
            ["small-original"],
        )


if __name__ == "__main__":
    unittest.main()
