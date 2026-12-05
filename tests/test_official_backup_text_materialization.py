from __future__ import annotations

import inspect
import unittest

from wechat_archive.experiments import (
    official_backup_text_materialization as text_m1,
)


EXTENT_LENGTH = 4096
SNAPSHOT_MANIFEST_SHA256 = "a" * 64
MEMBER_SHA256 = "b" * 64


def varint(value: int) -> bytes:
    output = bytearray()
    while value >= 0x80:
        output.append((value & 0x7F) | 0x80)
        value >>= 7
    output.append(value)
    return bytes(output)


def uint_field(number: int, value: int) -> bytes:
    return varint(number << 3) + varint(value)


def bytes_field(number: int, value: bytes) -> bytes:
    return varint((number << 3) | 2) + varint(len(value)) + value


def fixed64_field(number: int) -> bytes:
    return varint((number << 3) | 1) + b"\x00" * 8


def fixed32_field(number: int) -> bytes:
    return varint((number << 3) | 5) + b"\x00" * 4


def builtin_string(value: bytes = b"") -> bytes:
    return bytes_field(1, value)


def compatible_message(
    *,
    field8: bool,
    body: bytes = b"private body",
    unknown_fields: bytes = b"",
) -> bytes:
    fields = [
        uint_field(1, 3),
        bytes_field(2, b"opaque"),
        bytes_field(3, builtin_string(b"sender")),
        bytes_field(4, builtin_string(b"recipient")),
        bytes_field(5, builtin_string(body)),
        uint_field(6, 0),
        uint_field(7, 10),
        uint_field(9, 7),
        uint_field(10, 2),
        bytes_field(11, builtin_string(b"media-1")),
        bytes_field(12, uint_field(1, 3)),
        bytes_field(
            13,
            uint_field(1, 1) + bytes_field(2, b"opaque-buffer"),
        ),
        uint_field(14, 4),
        uint_field(15, 5),
        uint_field(16, 1 << 40),
        uint_field(17, 6),
        uint_field(18, 10_123),
        uint_field(19, 7),
    ]
    if field8:
        fields.insert(8, bytes_field(8, b"opaque-source"))
    return b"".join(fields) + unknown_fields


def chat_list(*messages: bytes, unknown_fields: bytes = b"") -> bytes:
    return (
        uint_field(1, len(messages))
        + b"".join(bytes_field(2, message) for message in messages)
        + unknown_fields
    )


def collect(payload: bytes):
    extent_id = text_m1.stable_text_extent_occurrence_id(
        snapshot_manifest_sha256=SNAPSHOT_MANIFEST_SHA256,
        member_sha256=MEMBER_SHA256,
        offset=0,
        length=EXTENT_LENGTH,
    )
    return text_m1.collect_text_extent(
        payload,
        extent_occurrence_id=extent_id,
    )


class StableOccurrenceIdentityTests(unittest.TestCase):
    def test_extent_and_message_ids_are_locator_only(self) -> None:
        extent = text_m1.stable_text_extent_occurrence_id(
            snapshot_manifest_sha256=SNAPSHOT_MANIFEST_SHA256,
            member_sha256=MEMBER_SHA256,
            offset=16,
            length=32,
        )
        self.assertEqual(
            extent,
            text_m1.stable_text_extent_occurrence_id(
                snapshot_manifest_sha256=SNAPSHOT_MANIFEST_SHA256,
                member_sha256=MEMBER_SHA256,
                offset=16,
                length=32,
            ),
        )
        self.assertNotEqual(
            extent,
            text_m1.stable_text_extent_occurrence_id(
                snapshot_manifest_sha256=SNAPSHOT_MANIFEST_SHA256,
                member_sha256=MEMBER_SHA256,
                offset=32,
                length=32,
            ),
        )
        first = text_m1.stable_text_message_occurrence_id(
            extent_occurrence_id=extent,
            ordinal=0,
        )
        second = text_m1.stable_text_message_occurrence_id(
            extent_occurrence_id=extent,
            ordinal=1,
        )
        self.assertNotEqual(first, second)

    def test_identity_api_has_no_parser_code_or_operation_binding(self) -> None:
        extent_parameters = inspect.signature(
            text_m1.stable_text_extent_occurrence_id
        ).parameters
        message_parameters = inspect.signature(
            text_m1.stable_text_message_occurrence_id
        ).parameters
        for forbidden in ("parser_version", "code_commit", "operation_id"):
            self.assertNotIn(forbidden, extent_parameters)
            self.assertNotIn(forbidden, message_parameters)

    def test_invalid_locator_fails_closed(self) -> None:
        invalid = (
            ("z" * 64, MEMBER_SHA256, 0, 16),
            (SNAPSHOT_MANIFEST_SHA256, "z" * 64, 0, 16),
            (SNAPSHOT_MANIFEST_SHA256, MEMBER_SHA256, -1, 16),
            (SNAPSHOT_MANIFEST_SHA256, MEMBER_SHA256, 0, 17),
        )
        for snapshot_hash, member_hash, offset, length in invalid:
            with self.subTest(
                value=(snapshot_hash, member_hash, offset, length)
            ):
                with self.assertRaises(
                    text_m1.OfficialBackupTextMaterializationError
                ):
                    text_m1.stable_text_extent_occurrence_id(
                        snapshot_manifest_sha256=snapshot_hash,
                        member_sha256=member_hash,
                        offset=offset,
                        length=length,
                    )


class BoundedWireRecognitionTests(unittest.TestCase):
    def test_current_required_optional_contract_is_recognized(self) -> None:
        extent, messages = collect(
            chat_list(
                compatible_message(field8=True),
                compatible_message(field8=False),
            )
        )
        self.assertEqual(extent.terminal_status, text_m1.EXTENT_RECOGNIZED)
        self.assertEqual(extent.expected_message_count, 2)
        self.assertEqual(extent.recognized_message_count, 2)
        self.assertEqual(extent.opaque_message_count, 0)
        self.assertEqual(extent.field8_present_count, 1)
        self.assertEqual(extent.field8_absent_count, 1)
        self.assertEqual(
            extent.historical_wire_profile_status,
            text_m1.HISTORICAL_PARTIAL,
        )
        self.assertEqual(
            tuple(message.terminal_status for message in messages),
            (text_m1.MESSAGE_RECOGNIZED, text_m1.MESSAGE_RECOGNIZED),
        )
        first = messages[0].candidate
        self.assertIsNotNone(first)
        assert first is not None
        self.assertEqual(first.message_type, 3)
        self.assertEqual(first.timestamp_ms, 10_123)
        self.assertEqual(first.media_identifiers, ("media-1",))
        self.assertEqual(first.body, "private body")
        self.assertNotIn("private body", repr(first))

    def test_field8_absent_is_partial_not_opaque(self) -> None:
        extent, messages = collect(
            chat_list(compatible_message(field8=False))
        )
        self.assertEqual(messages[0].terminal_status, text_m1.MESSAGE_RECOGNIZED)
        self.assertFalse(messages[0].field8_present)
        self.assertEqual(
            messages[0].historical_wire_profile_status,
            text_m1.HISTORICAL_PARTIAL,
        )
        self.assertEqual(
            extent.historical_wire_profile_status,
            text_m1.HISTORICAL_PARTIAL,
        )

    def test_unknown_normal_wire_types_remain_recognized(self) -> None:
        unknown = (
            uint_field(20, 8)
            + fixed64_field(21)
            + bytes_field(22, b"unknown")
            + fixed32_field(23)
        )
        extent, messages = collect(
            chat_list(
                compatible_message(
                    field8=False,
                    unknown_fields=unknown,
                ),
                unknown_fields=bytes_field(30, b"top-unknown"),
            )
        )
        self.assertEqual(extent.top_level_unknown_field_count, 1)
        self.assertEqual(messages[0].terminal_status, text_m1.MESSAGE_RECOGNIZED)
        self.assertEqual(messages[0].unknown_field_count, 4)

    def test_bad_message_is_opaque_without_poisoning_neighbors(self) -> None:
        good = compatible_message(field8=False)
        duplicate_required = good + uint_field(1, 9)
        extent, messages = collect(
            chat_list(good, duplicate_required, good)
        )
        self.assertEqual(extent.expected_message_count, 3)
        self.assertEqual(extent.observed_message_count, 3)
        self.assertEqual(extent.recognized_message_count, 2)
        self.assertEqual(extent.opaque_message_count, 1)
        self.assertIsNone(extent.historical_wire_profile_status)
        self.assertEqual(
            tuple(message.terminal_status for message in messages),
            (
                text_m1.MESSAGE_RECOGNIZED,
                text_m1.MESSAGE_OPAQUE_CONTRACT,
                text_m1.MESSAGE_RECOGNIZED,
            ),
        )
        self.assertIsNone(messages[1].candidate)
        self.assertEqual(
            messages[1].error_code,
            "protobuf_cardinality_or_wire_invalid",
        )

    def test_group_wire_isolated_to_one_message(self) -> None:
        group_tag = varint((24 << 3) | 3)
        extent, messages = collect(
            chat_list(
                compatible_message(field8=False) + group_tag,
                compatible_message(field8=False),
            )
        )
        self.assertEqual(extent.terminal_status, text_m1.EXTENT_RECOGNIZED)
        self.assertEqual(messages[0].terminal_status, text_m1.MESSAGE_OPAQUE_WIRE)
        self.assertEqual(messages[1].terminal_status, text_m1.MESSAGE_RECOGNIZED)

    def test_invalid_utf8_is_opaque_value(self) -> None:
        invalid = compatible_message(field8=False, body=b"\xff")
        extent, messages = collect(chat_list(invalid))
        self.assertEqual(extent.opaque_message_count, 1)
        self.assertEqual(messages[0].terminal_status, text_m1.MESSAGE_OPAQUE_VALUE)
        self.assertEqual(messages[0].error_code, "protobuf_utf8_invalid")

    def test_message_occurrence_does_not_depend_on_body(self) -> None:
        _first_extent, first = collect(
            chat_list(compatible_message(field8=False, body=b"one"))
        )
        _second_extent, second = collect(
            chat_list(compatible_message(field8=False, body=b"two"))
        )
        self.assertEqual(
            first[0].message_occurrence_id,
            second[0].message_occurrence_id,
        )
        self.assertNotEqual(first[0].wire_sha256, second[0].wire_sha256)


class ExtentEnvelopeTests(unittest.TestCase):
    def test_invalid_envelope_never_calls_sink(self) -> None:
        observed = []
        extent_id = text_m1.stable_text_extent_occurrence_id(
            snapshot_manifest_sha256=SNAPSHOT_MANIFEST_SHA256,
            member_sha256=MEMBER_SHA256,
            offset=0,
            length=EXTENT_LENGTH,
        )
        extent = text_m1.scan_text_extent(
            uint_field(1, 2)
            + bytes_field(2, compatible_message(field8=False)),
            extent_occurrence_id=extent_id,
            message_sink=observed.append,
        )
        self.assertEqual(extent.terminal_status, text_m1.EXTENT_FAILED)
        self.assertEqual(extent.error_code, "protobuf_count_mismatch")
        self.assertEqual(observed, [])

    def test_duplicate_count_and_known_wrong_wire_fail_envelope(self) -> None:
        message = compatible_message(field8=False)
        invalid_payloads = (
            chat_list(message) + uint_field(1, 1),
            uint_field(1, 1) + uint_field(2, 1),
            uint_field(1, 1) + bytes_field(2, message) + b"\x80",
        )
        for payload in invalid_payloads:
            with self.subTest(payload=payload[-8:]):
                extent, messages = collect(payload)
                self.assertEqual(extent.terminal_status, text_m1.EXTENT_FAILED)
                self.assertEqual(messages, ())

    def test_sink_exception_is_operational_and_propagates(self) -> None:
        class SinkFailure(RuntimeError):
            pass

        def fail(_message) -> None:
            raise SinkFailure("private writer failed")

        extent_id = text_m1.stable_text_extent_occurrence_id(
            snapshot_manifest_sha256=SNAPSHOT_MANIFEST_SHA256,
            member_sha256=MEMBER_SHA256,
            offset=0,
            length=EXTENT_LENGTH,
        )
        with self.assertRaises(SinkFailure):
            text_m1.scan_text_extent(
                chat_list(compatible_message(field8=False)),
                extent_occurrence_id=extent_id,
                message_sink=fail,
            )

    def test_field_budget_is_bounded(self) -> None:
        payload = uint_field(20, 1) * 3
        with self.assertRaises(Exception) as caught:
            tuple(
                text_m1.iter_bounded_wire_fields(
                    payload,
                    maximum_fields=2,
                )
            )
        self.assertEqual(
            getattr(caught.exception, "code", None),
            "protobuf_field_budget_exceeded",
        )


class MaterializerApiTests(unittest.TestCase):
    def test_parse_text_extent_returns_requested_private_shape(self) -> None:
        extent_id = text_m1.stable_text_extent_occurrence_id(
            snapshot_manifest_sha256=SNAPSHOT_MANIFEST_SHA256,
            member_sha256=MEMBER_SHA256,
            offset=0,
            length=EXTENT_LENGTH,
        )
        good = compatible_message(field8=False)
        opaque = good + uint_field(1, 9)
        result = text_m1.parse_text_extent(
            chat_list(good, opaque),
            extent_occurrence_id=extent_id,
        )
        self.assertEqual(result.extent_occurrence_id, extent_id)
        self.assertEqual(result.message_count, 2)
        self.assertEqual(result.recognized_message_count, 1)
        self.assertEqual(result.opaque_message_count, 1)
        first, second = result.messages
        self.assertEqual(first.status, "recognized")
        self.assertIsNone(first.error_code)
        self.assertRegex(first.raw_message_sha256, r"^[0-9a-f]{64}$")
        self.assertIsNotNone(first.recognized)
        assert first.recognized is not None
        self.assertEqual(first.recognized.message_type, 3)
        self.assertEqual(first.recognized.type, 3)
        self.assertEqual(first.recognized.timestamp_ms, 10_123)
        self.assertEqual(first.recognized.body, "private body")
        self.assertEqual(first.recognized.media_ids, ("media-1",))
        self.assertNotIn("private body", repr(first.recognized))
        self.assertEqual(second.status, "opaque")
        self.assertIsNone(second.recognized)
        self.assertEqual(
            second.error_code,
            "protobuf_cardinality_or_wire_invalid",
        )

    def test_parse_text_extent_raises_sanitized_envelope_error(self) -> None:
        extent_id = text_m1.stable_text_extent_occurrence_id(
            snapshot_manifest_sha256=SNAPSHOT_MANIFEST_SHA256,
            member_sha256=MEMBER_SHA256,
            offset=0,
            length=EXTENT_LENGTH,
        )
        with self.assertRaises(text_m1.TextMaterializationError) as caught:
            text_m1.parse_text_extent(
                uint_field(1, 2)
                + bytes_field(2, compatible_message(field8=False)),
                extent_occurrence_id=extent_id,
            )
        self.assertEqual(caught.exception.code, "protobuf_count_mismatch")
        self.assertNotIn("private body", caught.exception.public_message)


if __name__ == "__main__":
    unittest.main()
