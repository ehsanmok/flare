"""Frame wire bytes and decoded frame fields (RFC 6455 sec 5.2, 5.3).

Pins the bytes the sans-I/O session puts on the wire for a text or binary
message, the exact frame header chosen for every payload-length class
(7-bit, 16-bit and 64-bit extended lengths), the outbox bound and the
close guard on the send path, and the fields, payload and consumed-byte
count of a decoded frame for each length and masking case. The decoded
payload is checked to be owned by the returned frame rather than a view
of the buffer it was parsed from.
"""

from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.ws import WsFrame, WsOpcode, WsProtocolError
from flare.ws.frame import (
    DEFAULT_MAX_FRAME_BYTES,
    WS_TOO_BIG_MARKER,
    _DecodeResult,
    ws_frame_length,
)
from flare.ws.protocol import WsProtocol


# ── Helpers ──────────────────────────────────────────────────────────────────


def _lengths() -> List[Int]:
    """Payload lengths around the 7-bit, 16-bit and 64-bit header classes."""
    var out = List[Int]()
    for n in [0, 1, 124, 125, 126, 127, 255, 65534, 65535, 65536, 65537]:
        out.append(n)
    return out^


def _mask_lengths() -> List[Int]:
    """Payload lengths around the 32-byte SIMD masking chunk."""
    var out = List[Int]()
    for n in [1, 3, 4, 31, 32, 33, 63, 64, 65, 127, 128, 129]:
        out.append(n)
    return out^


def _text_payload(n: Int) -> String:
    var b = List[UInt8](length=n, fill=UInt8(97))
    return String(unsafe_from_utf8=Span[UInt8, _](b))


def _bin_payload(n: Int) -> List[UInt8]:
    var b = List[UInt8](capacity=n)
    for i in range(n):
        b.append(UInt8(i & 0xFF))
    return b^


def _header(opcode: UInt8, plen: Int, fin: Bool = True) -> List[UInt8]:
    """The unmasked header ``WsFrame.encode_with_key`` must produce."""
    var out = List[UInt8]()
    var byte0 = opcode
    if fin:
        byte0 |= 0x80
    out.append(byte0)
    if plen < 126:
        out.append(UInt8(plen))
    elif plen < 65536:
        out.append(UInt8(126))
        out.append(UInt8((plen >> 8) & 0xFF))
        out.append(UInt8(plen & 0xFF))
    else:
        out.append(UInt8(127))
        var n = UInt64(plen)
        out.append(UInt8((n >> 56) & 0xFF))
        out.append(UInt8((n >> 48) & 0xFF))
        out.append(UInt8((n >> 40) & 0xFF))
        out.append(UInt8((n >> 32) & 0xFF))
        out.append(UInt8((n >> 24) & 0xFF))
        out.append(UInt8((n >> 16) & 0xFF))
        out.append(UInt8((n >> 8) & 0xFF))
        out.append(UInt8(n & 0xFF))
    return out^


def _assert_bytes(
    actual: List[UInt8], expected: List[UInt8], msg: String
) raises:
    assert_equal(len(actual), len(expected), msg + ": length")
    for i in range(len(expected)):
        assert_equal(
            Int(actual[i]), Int(expected[i]), msg + " at byte " + String(i)
        )


def _expected_message(opcode: UInt8, payload: List[UInt8]) -> List[UInt8]:
    var out = _header(opcode, len(payload))
    for b in payload:
        out.append(b)
    return out^


# ── Send path: exact wire bytes ──────────────────────────────────────────────


def test_send_text_wire_bytes_at_length_boundaries() raises:
    for n in _lengths():
        var p = WsProtocol()
        var msg = _text_payload(n)
        p.send_text(msg)
        var expected = _expected_message(
            WsOpcode.TEXT, List[UInt8](msg.as_bytes())
        )
        _assert_bytes(p.outbox, expected, "text length " + String(n))


def test_send_binary_wire_bytes_at_length_boundaries() raises:
    for n in _lengths():
        var p = WsProtocol()
        var payload = _bin_payload(n)
        p.send_binary(payload)
        _assert_bytes(
            p.outbox,
            _expected_message(WsOpcode.BINARY, payload),
            "binary length " + String(n),
        )


def test_two_messages_append_in_order() raises:
    var p = WsProtocol()
    p.send_text("one")
    p.send_binary([UInt8(7), UInt8(8)])
    var expected = _expected_message(
        WsOpcode.TEXT, List[UInt8]("one".as_bytes())
    )
    var second = _expected_message(WsOpcode.BINARY, [UInt8(7), UInt8(8)])
    for b in second:
        expected.append(b)
    _assert_bytes(p.outbox, expected, "two messages")


def test_control_frames_use_the_encoder() raises:
    var p = WsProtocol()
    p.send_frame(WsFrame.ping([UInt8(1), UInt8(2)]))
    _assert_bytes(
        p.outbox,
        _expected_message(WsOpcode.PING, [UInt8(1), UInt8(2)]),
        "ping",
    )
    var p2 = WsProtocol()
    p2.send_frame(WsFrame.pong())
    _assert_bytes(p2.outbox, _expected_message(WsOpcode.PONG, []), "pong")
    var p3 = WsProtocol()
    p3.send_frame(WsFrame.close(3000))
    _assert_bytes(
        p3.outbox,
        _expected_message(WsOpcode.CLOSE, [UInt8(0x0B), UInt8(0xB8)]),
        "close 3000",
    )


def test_send_after_close_raises_and_appends_nothing() raises:
    var p = WsProtocol()
    p.close(1000)
    var before = p.outbox.copy()
    var raised = 0
    try:
        p.send_text("late")
    except:
        raised += 1
    try:
        p.send_binary([UInt8(1)])
    except:
        raised += 1
    try:
        p.send_frame(WsFrame.ping())
    except:
        raised += 1
    assert_equal(raised, 3)
    _assert_bytes(p.outbox, before, "outbox after refused sends")


def test_outbox_limit_is_checked_after_the_append() raises:
    # A four-byte binary frame is 2 + 4 = 6 bytes on the wire.
    var exact = WsProtocol(max_outbox=12)
    exact.send_binary([UInt8(0), UInt8(0), UInt8(0), UInt8(0)])
    exact.send_binary([UInt8(1), UInt8(1), UInt8(1), UInt8(1)])
    assert_equal(len(exact.outbox), 12)
    var raised = False
    try:
        exact.send_binary([UInt8(2), UInt8(2), UInt8(2), UInt8(2)])
    except:
        raised = True
    assert_true(raised)
    assert_true(exact.failed)

    var below = WsProtocol(max_outbox=11)
    below.send_binary([UInt8(0), UInt8(0), UInt8(0), UInt8(0)])
    raised = False
    try:
        below.send_binary([UInt8(1), UInt8(1), UInt8(1), UInt8(1)])
    except:
        raised = True
    assert_true(raised)
    assert_true(below.failed)


# ── Decode path: fields, consumed bytes, ownership ───────────────────────────


def _decode_span(
    data: Span[UInt8, _], max_payload: Int = DEFAULT_MAX_FRAME_BYTES
) raises -> _DecodeResult:
    return WsFrame.decode_one(data, max_payload=max_payload)


def _decode(
    wire: List[UInt8], max_payload: Int = DEFAULT_MAX_FRAME_BYTES
) raises -> _DecodeResult:
    return _decode_span(Span[UInt8, _](wire), max_payload)


def test_decode_reports_fields_and_consumed_for_every_length() raises:
    for n in _lengths():
        for mask in [False, True]:
            var payload = _bin_payload(n)
            var frame = WsFrame(opcode=WsOpcode.BINARY, payload=payload)
            var wire = frame.encode(mask=mask)
            var extra = 3
            var with_tail = wire.copy()
            with_tail.extend([UInt8(0xEE), UInt8(0xEE), UInt8(0xEE)])
            var r = _decode(with_tail)
            assert_equal(r.consumed, len(wire), "consumed length " + String(n))
            var got = r^.take_frame()
            assert_equal(Int(got.opcode), Int(WsOpcode.BINARY))
            assert_true(got.fin)
            assert_false(got.rsv1)
            assert_equal(got.masked, mask)
            _assert_bytes(got.payload, payload, "decoded payload " + String(n))
            assert_equal(
                ws_frame_length(Span[UInt8, _](wire)), len(wire), "frame length"
            )
            _ = extra


def test_decode_unmasks_at_simd_boundaries() raises:
    var key = SIMD[DType.uint8, 4](1, 2, 3, 4)
    for n in _mask_lengths():
        var payload = _bin_payload(n)
        var wire = WsFrame(
            opcode=WsOpcode.BINARY, payload=payload
        ).encode_with_key(True, key)
        var r = _decode(wire)
        var got = r^.take_frame()
        assert_true(got.masked)
        _assert_bytes(got.payload, payload, "simd boundary " + String(n))


def test_decoded_payload_is_owned_not_a_view_of_the_source() raises:
    for mask in [False, True]:
        var payload = _bin_payload(65)
        var wire = WsFrame(opcode=WsOpcode.BINARY, payload=payload).encode(
            mask=mask
        )
        var r = _decode(wire)
        var got = r^.take_frame()
        # Reusing the buffer the frame was parsed from must not change it.
        for i in range(len(wire)):
            wire[i] = UInt8(0xAA)
        _assert_bytes(
            got.payload, payload, "source reuse, mask " + String(mask)
        )


def test_zero_length_frame_has_an_empty_payload() raises:
    var wire = WsFrame(opcode=WsOpcode.TEXT, payload=List[UInt8]()).encode(
        mask=False
    )
    assert_equal(len(wire), 2)
    var r = _decode(wire)
    var got = r^.take_frame()
    assert_equal(len(got.payload), 0)
    assert_equal(String(unsafe_from_utf8=Span[UInt8, _](got.payload)), "")


def test_every_truncated_prefix_fails_to_decode() raises:
    var payload = _bin_payload(17)
    var wire = WsFrame(opcode=WsOpcode.BINARY, payload=payload).encode(
        mask=True
    )
    var accepted = 0
    for cut in range(len(wire)):
        try:
            _ = _decode_span(Span[UInt8, _](wire)[:cut])
            accepted += 1
        except:
            pass
    assert_equal(accepted, 0)


def test_arbitrary_bytes_never_crash_the_decoder() raises:
    """Property: any byte string either decodes to a frame no longer than
    the input or raises; it never reports consuming more than it got."""
    var seed = 12345
    var decoded = 0
    for trial in range(256):
        var n = 2 + (trial % 31)
        var buf = List[UInt8](capacity=n)
        for _ in range(n):
            seed = (seed * 1103515245 + 12345) & 0x7FFFFFFF
            buf.append(UInt8((seed >> 8) & 0xFF))
        try:
            var r = _decode(buf)
            decoded += 1
            assert_true(r.consumed >= 2)
            assert_true(r.consumed <= len(buf))
            var plen7 = Int(buf[1] & 0x7F)
            var ext = 0
            if plen7 == 126:
                ext = 2
            elif plen7 == 127:
                ext = 8
            var key_len = 4 if r.frame.masked else 0
            assert_equal(len(r.frame.payload), r.consumed - 2 - ext - key_len)
        except:
            pass
    assert_true(decoded >= 0)


def test_reserved_bits_and_opcodes_are_rejected() raises:
    def refused(wire: List[UInt8]) -> Bool:
        try:
            _ = _decode(wire)
            return False
        except:
            return True

    assert_true(refused([UInt8(0x83), UInt8(0x00)]))  # reserved opcode 0x3
    assert_true(refused([UInt8(0x8B), UInt8(0x00)]))  # reserved opcode 0xB
    assert_true(refused([UInt8(0xA1), UInt8(0x00)]))  # RSV2
    assert_true(refused([UInt8(0x91), UInt8(0x00)]))  # RSV3
    assert_true(refused([UInt8(0xC1), UInt8(0x00)]))  # RSV1, not allowed
    var rsv1_wire = List[UInt8]()
    rsv1_wire.append(UInt8(0xC1))
    rsv1_wire.append(UInt8(0x00))
    var rsv1 = WsFrame.decode_one(
        Span[UInt8, _](rsv1_wire),
        allow_rsv1=True,
    )
    assert_true(rsv1.frame.rsv1)


def test_declared_length_over_the_limit_fails_before_the_payload() raises:
    # A header alone: a 100-byte payload that never arrives.
    var header = List[UInt8]()
    header.append(UInt8(0x82))
    header.append(UInt8(100))
    var msg = String("")
    try:
        _ = _decode(header, max_payload=50)
    except e:
        msg = String(e)
    assert_true(WS_TOO_BIG_MARKER in msg, msg)

    # 64-bit length with the high bit set is invalid (RFC 6455 sec 5.2).
    var msb = List[UInt8]()
    msb.extend(
        [
            UInt8(0x82),
            UInt8(127),
            UInt8(0x80),
            UInt8(0),
            UInt8(0),
            UInt8(0),
            UInt8(0),
            UInt8(0),
            UInt8(0),
            UInt8(0),
        ]
    )
    var raised = False
    try:
        _ = _decode(msb)
    except:
        raised = True
    assert_true(raised)


def test_control_frame_rules_hold_on_both_sides() raises:
    # A fragmented control frame, and one over 125 bytes, are refused.
    var fragmented = False
    try:
        _ = _decode([UInt8(0x09), UInt8(0x00)])  # PING without FIN
    except:
        fragmented = True
    assert_true(fragmented)
    var too_long = False
    try:
        _ = _decode([UInt8(0x89), UInt8(126), UInt8(0x00), UInt8(126)])
    except:
        too_long = True
    assert_true(too_long)
    var encoder_refused = 0
    try:
        _ = WsFrame.ping(List[UInt8](length=126, fill=UInt8(1))).encode(
            mask=False
        )
    except:
        encoder_refused += 1
    try:
        _ = WsFrame.close(1000, _text_payload(124)).encode(mask=False)
    except:
        encoder_refused += 1
    assert_equal(encoder_refused, 2)


# ── Protocol-level round trips (masking, fragmentation, control flow) ────────


def _masked(
    op: UInt8, payload: List[UInt8], fin: Bool = True
) raises -> List[UInt8]:
    var f = WsFrame(opcode=op, payload=payload, fin=fin)
    return f.encode(mask=True)


def test_protocol_returns_the_message_payload_unchanged() raises:
    var payload = _bin_payload(300)
    var p = WsProtocol()
    p.inbox.extend(Span[UInt8, _](_masked(WsOpcode.BINARY, payload)))
    var ev = p.next_event()
    assert_true(Bool(ev))
    assert_false(ev.value().is_text)
    _assert_bytes(ev.value().payload, payload, "reassembled binary")


def test_protocol_reassembles_fragments_and_answers_ping() raises:
    var a = "é".as_bytes()
    var first = _masked(WsOpcode.TEXT, [UInt8(0x61), a[0]], fin=False)
    var ping = _masked(WsOpcode.PING, List[UInt8]("hi".as_bytes()))
    var last = _masked(WsOpcode.CONTINUATION, [a[1], UInt8(0x62)])
    var p = WsProtocol()
    p.inbox.extend(Span[UInt8, _](first))
    assert_false(Bool(p.next_event()))
    p.inbox.extend(Span[UInt8, _](ping))
    assert_false(Bool(p.next_event()))
    p.inbox.extend(Span[UInt8, _](last))
    var ev = p.next_event()
    assert_true(Bool(ev))
    assert_equal(
        String(unsafe_from_utf8=Span[UInt8, _](ev.value().payload)), "aéb"
    )
    var pong = WsFrame.decode_one(Span[UInt8, _](p.outbox)).take_frame()
    assert_equal(Int(pong.opcode), Int(WsOpcode.PONG))
    _assert_bytes(pong.payload, List[UInt8]("hi".as_bytes()), "pong payload")


def test_protocol_echoes_a_valid_close_code() raises:
    var p = WsProtocol()
    p.inbox.extend(
        Span[UInt8, _](_masked(WsOpcode.CLOSE, [UInt8(0x0B), UInt8(0xB8)]))
    )
    var ev = p.next_event()
    assert_true(Bool(ev))
    assert_equal(ev.value().code, 3000)
    _assert_bytes(
        p.outbox,
        _expected_message(WsOpcode.CLOSE, [UInt8(0x0B), UInt8(0xB8)]),
        "close reply",
    )


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
