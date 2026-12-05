"""Pure TEXT recognition primitives for official-backup materialization.

This module deliberately performs no filesystem, database, logging, or
publication work.  Callers own the private transaction in which recognized
values are persisted.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Callable, Iterator, Sequence

from wechat_archive.analysis.real_artifact import canonical_json


AES_BLOCK_SIZE = 16
MAX_TEXT_CIPHERTEXT_BYTES = 16 * 1024 * 1024
MAX_PROTOBUF_MESSAGES = 100_000
TOP_LEVEL_MAX_FIELDS = MAX_PROTOBUF_MESSAGES + 1024
MESSAGE_MAX_FIELDS = 4096
NESTED_MAX_FIELDS = 256

EXTENT_ID_PATTERN = re.compile(r"^official-text-extent-[0-9a-f]{64}$")
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")

HISTORICAL_EXACT = "historical_wire_profile_exact_match"
HISTORICAL_PARTIAL = "historical_wire_profile_partial_field8_absent"

EXTENT_RECOGNIZED = "recognized_envelope"
EXTENT_FAILED = "failed_envelope"
MESSAGE_RECOGNIZED = "recognized_historical_candidate"
MESSAGE_OPAQUE_WIRE = "opaque_wire_invalid"
MESSAGE_OPAQUE_CONTRACT = "opaque_known_contract"
MESSAGE_OPAQUE_VALUE = "opaque_value_invalid"
MESSAGE_OPAQUE_BUDGET = "opaque_budget_exceeded"

_KNOWN_MESSAGE_FIELDS = frozenset(range(1, 20))


class OfficialBackupTextMaterializationError(RuntimeError):
    """Invalid API contract or non-format failure."""

    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


TextMaterializationError = OfficialBackupTextMaterializationError


class _RecognitionFailure(Exception):
    def __init__(self, code: str, category: str):
        super().__init__(code)
        self.code = code
        self.category = category


@dataclass(frozen=True)
class WireField:
    number: int
    wire_type: int
    value: int | memoryview


@dataclass(frozen=True, repr=False)
class HistoricalMessageCandidate:
    """Private historical interpretation; never suitable for public output."""

    message_occurrence_id: str
    message_type: int
    from_user: str
    to_user: str
    body: str
    body_sha256: str
    timestamp_ms: int
    legacy_id: int
    new_id: int | None
    media_identifiers: tuple[str, ...]


@dataclass(frozen=True)
class MessageRecognition:
    message_occurrence_id: str
    ordinal: int
    terminal_status: str
    wire_sha256: str
    known_field_count: int
    unknown_field_count: int
    field8_present: bool | None
    historical_wire_profile_status: str | None
    candidate: HistoricalMessageCandidate | None
    error_code: str | None


@dataclass(frozen=True)
class ExtentRecognition:
    extent_occurrence_id: str
    terminal_status: str
    expected_message_count: int | None
    observed_message_count: int
    recognized_message_count: int
    opaque_message_count: int
    field8_present_count: int
    field8_absent_count: int
    top_level_unknown_field_count: int
    historical_wire_profile_status: str | None
    error_code: str | None


@dataclass(frozen=True, repr=False)
class RecognizedMessagePayload:
    message_type: int
    timestamp_ms: int
    from_user: str
    to_user: str
    body: str
    body_sha256: str
    media_ids: tuple[str, ...]

    @property
    def type(self) -> int:
        return self.message_type


@dataclass(frozen=True)
class TextMessageResult:
    message_occurrence_id: str
    ordinal: int
    raw_message_sha256: str
    status: str
    error_code: str | None
    recognized: RecognizedMessagePayload | None


@dataclass(frozen=True)
class TextExtentResult:
    extent_occurrence_id: str
    messages: tuple[TextMessageResult, ...]
    message_count: int
    recognized_message_count: int
    opaque_message_count: int
    field8_present_count: int
    field8_absent_count: int
    top_level_unknown_field_count: int
    historical_wire_profile_status: str | None


def _api_error(code: str, message: str) -> OfficialBackupTextMaterializationError:
    return OfficialBackupTextMaterializationError(
        code,
        f"official backup TEXT materialization {message}",
    )


def _stable_id(prefix: str, domain: str, value: object) -> str:
    digest = hashlib.sha256()
    digest.update(domain.encode("ascii"))
    digest.update(b"\0")
    digest.update(canonical_json(value))
    return prefix + digest.hexdigest()


def stable_text_extent_occurrence_id(
    *,
    snapshot_manifest_sha256: str,
    member_sha256: str,
    offset: int,
    length: int,
) -> str:
    """Return the parser-independent identity of one physical TEXT extent."""

    if (
        not isinstance(snapshot_manifest_sha256, str)
        or SHA256_PATTERN.fullmatch(snapshot_manifest_sha256) is None
        or not isinstance(member_sha256, str)
        or SHA256_PATTERN.fullmatch(member_sha256) is None
        or type(offset) is not int
        or type(length) is not int
        or offset < 0
        or length < AES_BLOCK_SIZE
        or length > MAX_TEXT_CIPHERTEXT_BYTES
        or length % AES_BLOCK_SIZE
        or offset > (1 << 63) - 1 - length
    ):
        raise _api_error(
            "text_extent_occurrence_binding_invalid",
            "TEXT extent occurrence 绑定无效",
        )
    return _stable_id(
        "official-text-extent-",
        "official-text-extent-occurrence-v1",
        {
            "length": length,
            "member_sha256": member_sha256,
            "offset": offset,
            "snapshot_manifest_sha256": snapshot_manifest_sha256,
        },
    )


def stable_text_message_occurrence_id(
    *,
    extent_occurrence_id: str,
    ordinal: int,
) -> str:
    """Return the parser-independent occurrence identity within an extent."""

    if (
        not isinstance(extent_occurrence_id, str)
        or EXTENT_ID_PATTERN.fullmatch(extent_occurrence_id) is None
        or type(ordinal) is not int
        or not 0 <= ordinal < MAX_PROTOBUF_MESSAGES
    ):
        raise _api_error(
            "message_occurrence_binding_invalid",
            "message occurrence 绑定无效",
        )
    return _stable_id(
        "official-message-",
        "official-message-occurrence-v1",
        {
            "extent_occurrence_id": extent_occurrence_id,
            "ordinal": ordinal,
        },
    )


def _as_byte_view(payload: bytes | bytearray | memoryview) -> memoryview:
    try:
        view = memoryview(payload)
    except TypeError as exc:
        raise _api_error("protobuf_payload_invalid", "protobuf payload 无效") from exc
    if view.ndim != 1 or view.itemsize != 1 or not view.contiguous:
        raise _api_error("protobuf_payload_invalid", "protobuf payload 无效")
    return view.cast("B")


def _read_varint(payload: memoryview, offset: int) -> tuple[int, int]:
    value = 0
    for index in range(10):
        if offset >= len(payload):
            raise _RecognitionFailure("protobuf_truncated", "wire")
        byte = payload[offset]
        offset += 1
        if index == 9 and byte > 1:
            raise _RecognitionFailure("protobuf_varint_invalid", "wire")
        value |= (byte & 0x7F) << (index * 7)
        if not byte & 0x80:
            return value, offset
    raise _RecognitionFailure("protobuf_varint_invalid", "wire")


def iter_bounded_wire_fields(
    payload: bytes | bytearray | memoryview,
    *,
    maximum_fields: int,
) -> Iterator[WireField]:
    """Yield protobuf fields without retaining the complete field collection."""

    if type(maximum_fields) is not int or maximum_fields < 1:
        raise _api_error("protobuf_field_budget_invalid", "protobuf field budget 无效")
    data = _as_byte_view(payload)
    offset = 0
    count = 0
    while offset < len(data):
        if count >= maximum_fields:
            raise _RecognitionFailure(
                "protobuf_field_budget_exceeded",
                "budget",
            )
        tag, offset = _read_varint(data, offset)
        number = tag >> 3
        wire_type = tag & 7
        if (
            number == 0
            or number > 0x1FFFFFFF
            or wire_type in {3, 4, 6, 7}
        ):
            raise _RecognitionFailure("protobuf_wire_invalid", "wire")
        if wire_type == 0:
            value, offset = _read_varint(data, offset)
        elif wire_type == 1:
            end = offset + 8
            if end > len(data):
                raise _RecognitionFailure("protobuf_truncated", "wire")
            value = data[offset:end]
            offset = end
        elif wire_type == 2:
            length, offset = _read_varint(data, offset)
            end = offset + length
            if end < offset or end > len(data):
                raise _RecognitionFailure("protobuf_truncated", "wire")
            value = data[offset:end]
            offset = end
        elif wire_type == 5:
            end = offset + 4
            if end > len(data):
                raise _RecognitionFailure("protobuf_truncated", "wire")
            value = data[offset:end]
            offset = end
        else:  # pragma: no cover - guarded above
            raise AssertionError("unreachable")
        count += 1
        yield WireField(number, wire_type, value)


def _single(
    fields: Sequence[WireField],
    number: int,
    wire_type: int,
    *,
    required: bool,
) -> int | memoryview | None:
    occurrences = [field for field in fields if field.number == number]
    if (
        (required and len(occurrences) != 1)
        or (not required and len(occurrences) > 1)
        or (occurrences and occurrences[0].wire_type != wire_type)
    ):
        raise _RecognitionFailure(
            "protobuf_cardinality_or_wire_invalid",
            "contract",
        )
    return occurrences[0].value if occurrences else None


def _repeated(
    fields: Sequence[WireField],
    number: int,
    wire_type: int,
) -> tuple[int | memoryview, ...]:
    occurrences = [field for field in fields if field.number == number]
    if any(field.wire_type != wire_type for field in occurrences):
        raise _RecognitionFailure("protobuf_known_wire_invalid", "contract")
    return tuple(field.value for field in occurrences)


def _uint32(value: Any) -> int:
    if type(value) is not int or not 0 <= value <= 0xFFFFFFFF:
        raise _RecognitionFailure("protobuf_uint32_invalid", "contract")
    return value


def _uint64(value: Any) -> int:
    if type(value) is not int or not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise _RecognitionFailure("protobuf_uint64_invalid", "contract")
    return value


def _nested_fields(value: Any) -> tuple[WireField, ...]:
    if not isinstance(value, memoryview):
        raise _RecognitionFailure("protobuf_nested_value_invalid", "contract")
    return tuple(
        iter_bounded_wire_fields(value, maximum_fields=NESTED_MAX_FIELDS)
    )


def _builtin_string(value: Any) -> tuple[str, int]:
    fields = _nested_fields(value)
    encoded = _single(fields, 1, 2, required=False)
    try:
        decoded = (
            ""
            if encoded is None
            else bytes(encoded).decode("utf-8", errors="strict")
        )
    except UnicodeError as exc:
        raise _RecognitionFailure("protobuf_utf8_invalid", "value") from exc
    return decoded, sum(field.number != 1 for field in fields)


def _builtin_uint32(value: Any) -> int:
    fields = _nested_fields(value)
    number = _uint32(_single(fields, 1, 0, required=True))
    return number


def _builtin_buffer(value: Any) -> int:
    fields = _nested_fields(value)
    _uint32(_single(fields, 1, 0, required=True))
    _single(fields, 2, 2, required=False)
    return sum(field.number not in {1, 2} for field in fields)


def _opaque_result(
    *,
    occurrence_id: str,
    ordinal: int,
    wire_sha256: str,
    failure: _RecognitionFailure,
) -> MessageRecognition:
    status = {
        "wire": MESSAGE_OPAQUE_WIRE,
        "contract": MESSAGE_OPAQUE_CONTRACT,
        "value": MESSAGE_OPAQUE_VALUE,
        "budget": MESSAGE_OPAQUE_BUDGET,
    }[failure.category]
    return MessageRecognition(
        message_occurrence_id=occurrence_id,
        ordinal=ordinal,
        terminal_status=status,
        wire_sha256=wire_sha256,
        known_field_count=0,
        unknown_field_count=0,
        field8_present=None,
        historical_wire_profile_status=None,
        candidate=None,
        error_code=failure.code,
    )


def recognize_historical_message(
    payload: bytes | bytearray | memoryview,
    *,
    extent_occurrence_id: str,
    ordinal: int,
) -> MessageRecognition:
    """Recognize one message without allowing failure to escape its boundary."""

    occurrence_id = stable_text_message_occurrence_id(
        extent_occurrence_id=extent_occurrence_id,
        ordinal=ordinal,
    )
    view = _as_byte_view(payload)
    wire_sha256 = hashlib.sha256(view).hexdigest()
    try:
        fields = tuple(
            iter_bounded_wire_fields(
                view,
                maximum_fields=MESSAGE_MAX_FIELDS,
            )
        )
        message_type = _uint32(_single(fields, 1, 0, required=True))
        _single(fields, 2, 2, required=False)
        nested_unknown = 0
        from_user, unknown = _builtin_string(
            _single(fields, 3, 2, required=True)
        )
        nested_unknown += unknown
        to_user, unknown = _builtin_string(
            _single(fields, 4, 2, required=True)
        )
        nested_unknown += unknown
        body, unknown = _builtin_string(
            _single(fields, 5, 2, required=True)
        )
        nested_unknown += unknown
        _uint32(_single(fields, 6, 0, required=True))
        seconds = _uint32(_single(fields, 7, 0, required=True))
        field8 = _single(fields, 8, 2, required=False)
        legacy_id = _uint32(_single(fields, 9, 0, required=True))
        for number in (10, 14, 15, 17, 19):
            value = _single(fields, number, 0, required=False)
            if value is not None:
                _uint32(value)
        media_identifiers: list[str] = []
        for value in _repeated(fields, 11, 2):
            identifier, unknown = _builtin_string(value)
            nested_unknown += unknown
            if (
                not identifier
                or len(identifier) > 1024
                or any(ord(character) < 32 for character in identifier)
            ):
                raise _RecognitionFailure(
                    "media_identifier_invalid",
                    "value",
                )
            media_identifiers.append(identifier)
        for value in _repeated(fields, 12, 2):
            _builtin_uint32(value)
        buffer_value = _single(fields, 13, 2, required=False)
        if buffer_value is not None:
            nested_unknown += _builtin_buffer(buffer_value)
        new_id_value = _single(fields, 16, 0, required=False)
        new_id = None if new_id_value is None else _uint64(new_id_value)
        milliseconds_value = _single(fields, 18, 0, required=False)
        milliseconds = (
            None
            if milliseconds_value is None
            else _uint64(milliseconds_value)
        )
        timestamp_ms = seconds * 1000 if milliseconds is None else milliseconds
        unknown_field_count = (
            sum(field.number not in _KNOWN_MESSAGE_FIELDS for field in fields)
            + nested_unknown
        )
        field8_present = field8 is not None
        profile = HISTORICAL_EXACT if field8_present else HISTORICAL_PARTIAL
        candidate = HistoricalMessageCandidate(
            message_occurrence_id=occurrence_id,
            message_type=message_type,
            from_user=from_user,
            to_user=to_user,
            body=body,
            body_sha256=hashlib.sha256(body.encode("utf-8")).hexdigest(),
            timestamp_ms=timestamp_ms,
            legacy_id=legacy_id,
            new_id=new_id,
            media_identifiers=tuple(media_identifiers),
        )
        return MessageRecognition(
            message_occurrence_id=occurrence_id,
            ordinal=ordinal,
            terminal_status=MESSAGE_RECOGNIZED,
            wire_sha256=wire_sha256,
            known_field_count=sum(
                field.number in _KNOWN_MESSAGE_FIELDS for field in fields
            ),
            unknown_field_count=unknown_field_count,
            field8_present=field8_present,
            historical_wire_profile_status=profile,
            candidate=candidate,
            error_code=None,
        )
    except _RecognitionFailure as failure:
        return _opaque_result(
            occurrence_id=occurrence_id,
            ordinal=ordinal,
            wire_sha256=wire_sha256,
            failure=failure,
        )


def _inspect_envelope(
    plaintext: memoryview,
) -> tuple[int, int]:
    count_values: list[WireField] = []
    observed_messages = 0
    unknown_fields = 0
    for field in iter_bounded_wire_fields(
        plaintext,
        maximum_fields=TOP_LEVEL_MAX_FIELDS,
    ):
        if field.number == 1:
            count_values.append(field)
        elif field.number == 2:
            if field.wire_type != 2:
                raise _RecognitionFailure(
                    "protobuf_known_wire_invalid",
                    "contract",
                )
            observed_messages += 1
        else:
            unknown_fields += 1
    if len(count_values) != 1 or count_values[0].wire_type != 0:
        raise _RecognitionFailure(
            "protobuf_cardinality_or_wire_invalid",
            "contract",
        )
    count = _uint32(count_values[0].value)
    if (
        count < 1
        or count > MAX_PROTOBUF_MESSAGES
        or count != observed_messages
    ):
        raise _RecognitionFailure("protobuf_count_mismatch", "contract")
    return count, unknown_fields


def scan_text_extent(
    plaintext: bytes | bytearray | memoryview,
    *,
    extent_occurrence_id: str,
    message_sink: Callable[[MessageRecognition], None],
) -> ExtentRecognition:
    """Recognize an extent and stream terminal message results to ``message_sink``.

    The envelope is validated in a bounded first pass.  Therefore the sink is
    never called for an invalid envelope.  Exceptions from the sink are
    operational failures and intentionally propagate to the caller.
    """

    if not callable(message_sink):
        raise _api_error("message_sink_invalid", "message sink 无效")
    if (
        not isinstance(extent_occurrence_id, str)
        or EXTENT_ID_PATTERN.fullmatch(extent_occurrence_id) is None
    ):
        raise _api_error(
            "extent_occurrence_id_invalid",
            "extent occurrence ID 无效",
        )
    view = _as_byte_view(plaintext)
    if not view or len(view) > MAX_TEXT_CIPHERTEXT_BYTES:
        raise _api_error("plaintext_contract_invalid", "plaintext 合同无效")
    try:
        expected_count, top_unknown = _inspect_envelope(view)
    except _RecognitionFailure as failure:
        return ExtentRecognition(
            extent_occurrence_id=extent_occurrence_id,
            terminal_status=EXTENT_FAILED,
            expected_message_count=None,
            observed_message_count=0,
            recognized_message_count=0,
            opaque_message_count=0,
            field8_present_count=0,
            field8_absent_count=0,
            top_level_unknown_field_count=0,
            historical_wire_profile_status=None,
            error_code=failure.code,
        )

    observed = 0
    recognized = 0
    opaque = 0
    field8_present = 0
    field8_absent = 0
    for field in iter_bounded_wire_fields(
        view,
        maximum_fields=TOP_LEVEL_MAX_FIELDS,
    ):
        if field.number != 2:
            continue
        if not isinstance(field.value, memoryview):  # pragma: no cover
            raise AssertionError("validated field 2 is not length-delimited")
        result = recognize_historical_message(
            field.value,
            extent_occurrence_id=extent_occurrence_id,
            ordinal=observed,
        )
        message_sink(result)
        observed += 1
        if result.terminal_status == MESSAGE_RECOGNIZED:
            recognized += 1
            if result.field8_present:
                field8_present += 1
            else:
                field8_absent += 1
        else:
            opaque += 1
    if observed != expected_count:  # pragma: no cover - first pass guarantees it
        raise AssertionError("protobuf envelope changed between passes")
    profile = None
    if opaque == 0:
        profile = HISTORICAL_EXACT if field8_absent == 0 else HISTORICAL_PARTIAL
    return ExtentRecognition(
        extent_occurrence_id=extent_occurrence_id,
        terminal_status=EXTENT_RECOGNIZED,
        expected_message_count=expected_count,
        observed_message_count=observed,
        recognized_message_count=recognized,
        opaque_message_count=opaque,
        field8_present_count=field8_present,
        field8_absent_count=field8_absent,
        top_level_unknown_field_count=top_unknown,
        historical_wire_profile_status=profile,
        error_code=None,
    )


def collect_text_extent(
    plaintext: bytes | bytearray | memoryview,
    *,
    extent_occurrence_id: str,
) -> tuple[ExtentRecognition, tuple[MessageRecognition, ...]]:
    """Small-fixture convenience wrapper; production callers should use a sink."""

    messages: list[MessageRecognition] = []
    extent = scan_text_extent(
        plaintext,
        extent_occurrence_id=extent_occurrence_id,
        message_sink=messages.append,
    )
    return extent, tuple(messages)


def parse_text_extent(
    plaintext: bytes | bytearray | memoryview,
    *,
    extent_occurrence_id: str,
) -> TextExtentResult:
    """Parse one valid decrypted extent into recognized/opaque message results.

    Envelope failures are extent-level and raise ``TextMaterializationError``.
    Individual message failures are returned as opaque terminal results so one
    incompatible message cannot discard its recognized neighbors.
    """

    if (
        not isinstance(extent_occurrence_id, str)
        or EXTENT_ID_PATTERN.fullmatch(extent_occurrence_id) is None
    ):
        raise _api_error(
            "extent_occurrence_id_invalid",
            "extent occurrence ID 无效",
        )
    view = _as_byte_view(plaintext)
    if not view or len(view) > MAX_TEXT_CIPHERTEXT_BYTES:
        raise _api_error("plaintext_contract_invalid", "plaintext 合同无效")
    try:
        expected_count, top_unknown = _inspect_envelope(view)
    except _RecognitionFailure as failure:
        raise _api_error(failure.code, "protobuf envelope 无效") from failure

    results: list[TextMessageResult] = []
    field8_present = 0
    field8_absent = 0
    recognized_count = 0
    for field in iter_bounded_wire_fields(
        view,
        maximum_fields=TOP_LEVEL_MAX_FIELDS,
    ):
        if field.number != 2:
            continue
        if not isinstance(field.value, memoryview):  # pragma: no cover
            raise AssertionError("validated field 2 is not length-delimited")
        recognition = recognize_historical_message(
            field.value,
            extent_occurrence_id=extent_occurrence_id,
            ordinal=len(results),
        )
        recognized_payload = None
        status = "opaque"
        if recognition.candidate is not None:
            candidate = recognition.candidate
            recognized_payload = RecognizedMessagePayload(
                message_type=candidate.message_type,
                timestamp_ms=candidate.timestamp_ms,
                from_user=candidate.from_user,
                to_user=candidate.to_user,
                body=candidate.body,
                body_sha256=candidate.body_sha256,
                media_ids=candidate.media_identifiers,
            )
            status = "recognized"
            recognized_count += 1
            if recognition.field8_present:
                field8_present += 1
            else:
                field8_absent += 1
        results.append(
            TextMessageResult(
                message_occurrence_id=recognition.message_occurrence_id,
                ordinal=recognition.ordinal,
                raw_message_sha256=recognition.wire_sha256,
                status=status,
                error_code=recognition.error_code,
                recognized=recognized_payload,
            )
        )
    if len(results) != expected_count:  # pragma: no cover
        raise AssertionError("protobuf envelope changed between passes")
    opaque_count = len(results) - recognized_count
    profile = None
    if opaque_count == 0:
        profile = HISTORICAL_EXACT if field8_absent == 0 else HISTORICAL_PARTIAL
    return TextExtentResult(
        extent_occurrence_id=extent_occurrence_id,
        messages=tuple(results),
        message_count=len(results),
        recognized_message_count=recognized_count,
        opaque_message_count=opaque_count,
        field8_present_count=field8_present,
        field8_absent_count=field8_absent,
        top_level_unknown_field_count=top_unknown,
        historical_wire_profile_status=profile,
    )
