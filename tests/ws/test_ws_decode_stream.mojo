"""Decoding a stream of masked frames into message events (RFC 6455 sec 5).

Pins how ``WsProtocol`` turns received bytes into ``WsEvent``s: two
messages that arrive in one write come out in order, the event payload
belongs to the event and not to the inbox buffer it was parsed from, a
frame fed one byte at a time decodes exactly as one fed whole, and the
message limits still close the session with 1009. The decoder is also
held to two properties: a masked frame round-trips to the payload it was
built from, and no byte string makes it consume more than it received.
"""

from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.ws import WsFrame, WsOpcode
from flare.ws.frame import _DecodeResult
from flare.ws.protocol import (
    WS_EVENT_CLOSED,
    WS_EVENT_MESSAGE,
    WsEvent,
    WsProtocol,
)


# ── Helpers ──────────────────────────────────────────────────────────────────


def _payload(n: Int) -> List[UInt8]:
    var b = List[UInt8](capacity=n)
    for i in range(n):
        b.append(UInt8((i * 13 + 7) & 0xFF))
    return b^


def _masked(
    op: UInt8, payload: List[UInt8], fin: Bool = True
) raises -> List[UInt8]:
    var f = WsFrame(opcode=op, payload=payload, fin=fin)
    return f.encode_with_key(True, SIMD[DType.uint8, 4](5, 6, 7, 8))


def _bytes_of(
    ev_payload: List[UInt8], expected: List[UInt8], msg: String
) raises:
    assert_equal(len(ev_payload), len(expected), msg + ": length")
    for i in range(len(expected)):
        assert_equal(
            Int(ev_payload[i]), Int(expected[i]), msg + " at " + String(i)
        )


# ── Stream behaviour ────────────────────────────────────────────────────────


def test_two_messages_in_one_write_decode_in_order() raises:
    var one = _payload(10)
    var two = _payload(300)
    var p = WsProtocol()
    p.inbox.extend(Span[UInt8, _](_masked(WsOpcode.BINARY, one)))
    p.inbox.extend(Span[UInt8, _](_masked(WsOpcode.BINARY, two)))

    var first = p.next_event()
    assert_true(Bool(first))
    assert_equal(first.value().kind, WS_EVENT_MESSAGE)
    assert_false(first.value().is_text)
    _bytes_of(first.value().payload, one, "first message")

    var second = p.next_event()
    assert_true(Bool(second))
    _bytes_of(second.value().payload, two, "second message")

    assert_false(Bool(p.next_event()))
    assert_equal(len(p.inbox), 0)


def test_a_text_message_is_flagged_and_keeps_its_utf8_bytes() raises:
    var text = "héllo — 日本語"
    var p = WsProtocol()
    p.inbox.extend(
        Span[UInt8, _](_masked(WsOpcode.TEXT, List[UInt8](text.as_bytes())))
    )
    var ev = p.next_event()
    assert_true(Bool(ev))
    assert_equal(ev.value().kind, WS_EVENT_MESSAGE)
    assert_true(ev.value().is_text)
    assert_equal(
        String(unsafe_from_utf8=Span[UInt8, _](ev.value().payload)), text
    )


def test_a_frame_fed_one_byte_at_a_time_decodes_whole() raises:
    var payload = _payload(65)
    var wire = _masked(WsOpcode.BINARY, payload)
    var p = WsProtocol()
    var ev: Optional[WsEvent] = None
    for i in range(len(wire)):
        p.inbox.append(wire[i])
        var next = p.next_event()
        if next:
            ev = Optional[WsEvent](next.take())
        elif i + 1 < len(wire):
            assert_false(p.finished())
    # ``next_event`` yields only once the frame is complete.
    assert_true(Bool(ev))
    _bytes_of(ev.value().payload, payload, "byte-at-a-time")


def test_event_payload_survives_reuse_of_the_inbox() raises:
    var one = _payload(40)
    var two = _payload(41)
    var p = WsProtocol()
    p.inbox.extend(Span[UInt8, _](_masked(WsOpcode.BINARY, one)))
    var ev = p.next_event()
    assert_true(Bool(ev))
    # Overwrite the inbox storage with a second frame, then prove the
    # first event's payload did not alias it.
    p.inbox.extend(Span[UInt8, _](_masked(WsOpcode.BINARY, two)))
    var second = p.next_event()
    assert_true(Bool(second))
    _bytes_of(ev.value().payload, one, "first payload after inbox reuse")
    _bytes_of(second.value().payload, two, "second payload")


def test_fragments_across_separate_writes_reassemble() raises:
    var a = "é".as_bytes()
    var first_payload = List[UInt8]("a".as_bytes())
    first_payload.append(a[0])
    var tail = List[UInt8]()
    tail.append(a[1])
    tail.append(UInt8(98))

    var first = _masked(WsOpcode.TEXT, first_payload, fin=False)
    var last = _masked(WsOpcode.CONTINUATION, tail)
    var p = WsProtocol()
    var split = len(first) // 2
    p.inbox.extend(Span[UInt8, _](first)[:split])
    assert_false(Bool(p.next_event()))
    p.inbox.extend(Span[UInt8, _](first)[split : len(first)])
    assert_false(Bool(p.next_event()))
    p.inbox.extend(Span[UInt8, _](last))
    var ev = p.next_event()
    assert_true(Bool(ev))
    assert_true(ev.value().is_text)
    assert_equal(
        String(unsafe_from_utf8=Span[UInt8, _](ev.value().payload)), "aéb"
    )


def test_a_message_over_the_limit_closes_with_1009() raises:
    var p = WsProtocol(max_message=10)
    var six = _payload(6)
    p.inbox.extend(Span[UInt8, _](_masked(WsOpcode.BINARY, six, fin=False)))
    assert_false(Bool(p.next_event()))
    p.inbox.extend(Span[UInt8, _](_masked(WsOpcode.CONTINUATION, six)))
    var ev = p.next_event()
    assert_true(Bool(ev))
    assert_equal(ev.value().kind, WS_EVENT_CLOSED)
    assert_equal(ev.value().code, 1009)
    assert_true(p.finished())
    # The queued CLOSE carries the same code.
    var close = WsFrame.decode_one(Span[UInt8, _](p.outbox)).take_frame()
    assert_equal(Int(close.opcode), Int(WsOpcode.CLOSE))
    assert_equal(Int(close.payload[0]) * 256 + Int(close.payload[1]), 1009)


def test_a_declared_frame_over_the_limit_closes_with_1009() raises:
    # Header only: a masked 100-byte frame under a 50-byte limit.
    var header = List[UInt8]()
    header.append(UInt8(0x82))
    header.append(UInt8(0x80 | 100))
    header.extend([UInt8(0), UInt8(0), UInt8(0), UInt8(0)])
    var p = WsProtocol(max_message=50)
    p.inbox.extend(Span[UInt8, _](header))
    var ev = p.next_event()
    assert_true(Bool(ev))
    assert_equal(ev.value().kind, WS_EVENT_CLOSED)
    assert_equal(ev.value().code, 1009)


# ── Properties of the decoder ───────────────────────────────────────────────


def test_property_a_masked_frame_round_trips_to_its_payload() raises:
    var seed = 987654321
    var key = SIMD[DType.uint8, 4](0x9A, 0xBC, 0xDE, 0xF0)
    for trial in range(200):
        seed = (seed * 1103515245 + 12345) & 0x7FFFFFFF
        var n = seed % 700
        var payload = List[UInt8](capacity=n)
        for _ in range(n):
            seed = (seed * 1103515245 + 12345) & 0x7FFFFFFF
            payload.append(UInt8((seed >> 9) & 0xFF))
        var wire = WsFrame(
            opcode=WsOpcode.BINARY, payload=payload
        ).encode_with_key(True, key)
        var r = WsFrame.decode_one(Span[UInt8, _](wire))
        assert_equal(r.consumed, len(wire), "trial " + String(trial))
        _bytes_of(r.frame.payload, payload, "trial " + String(trial))


def test_property_arbitrary_bytes_never_consume_more_than_received() raises:
    var seed = 24681357
    for trial in range(300):
        seed = (seed * 1103515245 + 12345) & 0x7FFFFFFF
        var n = 2 + (seed % 48)
        var buf = List[UInt8](capacity=n)
        for _ in range(n):
            seed = (seed * 1103515245 + 12345) & 0x7FFFFFFF
            buf.append(UInt8((seed >> 11) & 0xFF))
        var decoded: Optional[_DecodeResult] = None
        try:
            decoded = Optional[_DecodeResult](
                WsFrame.decode_one(Span[UInt8, _](buf))
            )
        except:
            pass
        if decoded:
            var r = decoded.take()
            assert_true(r.consumed >= 2, "trial " + String(trial))
            assert_true(r.consumed <= len(buf), "trial " + String(trial))
            var plen7 = Int(buf[1] & 0x7F)
            var ext = 0
            if plen7 == 126:
                ext = 2
            elif plen7 == 127:
                ext = 8
            var key_len = 4 if r.frame.masked else 0
            assert_equal(
                len(r.frame.payload),
                r.consumed - 2 - ext - key_len,
                "trial " + String(trial),
            )


def test_property_any_byte_stream_leaves_the_session_in_a_sound_state() raises:
    var seed = 13579
    for _ in range(200):
        var p = WsProtocol(max_message=4096, max_outbox=1 << 20)
        seed = (seed * 1103515245 + 12345) & 0x7FFFFFFF
        var n = 2 + (seed % 24)
        for _ in range(n):
            seed = (seed * 1103515245 + 12345) & 0x7FFFFFFF
            p.inbox.append(UInt8((seed >> 13) & 0xFF))
        var events = 0
        while events < 4:
            var ev = p.next_event()
            if not ev:
                break
            events += 1
            if ev.value().kind == WS_EVENT_CLOSED:
                assert_true(p.finished())
                break
        # Whatever the bytes were, the outbox stays under its bound and
        # the session reports a definite finished/not-finished answer.
        assert_true(len(p.outbox) <= (1 << 20) + 130)
        _ = p.finished()


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
