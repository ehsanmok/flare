"""Wire bytes and outbox bookkeeping on the sending side (RFC 6455 sec 5.2).

Pins the exact bytes a frame encodes to for every payload-length class,
masked and unmasked alike, including where the masking key sits and how
the SIMD-masking path XORs the payload. It also pins that the public
frame constructor copies its payload, and that a reserved bit or an
oversized control frame cannot be encoded. On the session side it pins that
a message is appended to whatever the outbox already holds, that a
message over ``max_outbox`` still leaves the bytes it queued followed by
a CLOSE 1008, and that ``consumed`` drops exactly the prefix it is given
and never rewrites the rest.
"""

from std.testing import TestSuite, assert_equal, assert_true

from flare.ws import WsFrame, WsOpcode
from flare.ws.frame import ws_frame_length
from flare.ws.protocol import WsProtocol


# ── Helpers ──────────────────────────────────────────────────────────────────


def _payload(n: Int) -> List[UInt8]:
    """``n`` bytes with a position-dependent value, so a shifted or
    aliased copy shows up in the comparison."""
    var b = List[UInt8](capacity=n)
    for i in range(n):
        b.append(UInt8((i * 7 + 3) & 0xFF))
    return b^


def _header(opcode: UInt8, plen: Int, mask: Bool) -> List[UInt8]:
    var out = List[UInt8]()
    out.append(UInt8(opcode | 0x80))
    var mask_bit = UInt8(0x80) if mask else UInt8(0)
    if plen < 126:
        out.append(mask_bit | UInt8(plen))
    elif plen < 65536:
        out.append(mask_bit | UInt8(126))
        out.append(UInt8((plen >> 8) & 0xFF))
        out.append(UInt8(plen & 0xFF))
    else:
        out.append(mask_bit | UInt8(127))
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


def _unmasked_expected(opcode: UInt8, payload: List[UInt8]) -> List[UInt8]:
    var out = _header(opcode, len(payload), False)
    out.extend(Span[UInt8, _](payload))
    return out^


def _masked_expected(
    opcode: UInt8, payload: List[UInt8], key: SIMD[DType.uint8, 4]
) -> List[UInt8]:
    var out = _header(opcode, len(payload), True)
    for i in range(4):
        out.append(key[i])
    for i in range(len(payload)):
        out.append(payload[i] ^ key[i & 3])
    return out^


def _hash(data: List[UInt8]) -> UInt64:
    var h = UInt64(1469598103934665603)
    for b in data:
        h = (h ^ UInt64(Int(b))) * UInt64(1099511628211)
    return h


def _assert_bytes(
    actual: List[UInt8], expected: List[UInt8], msg: String
) raises:
    assert_equal(len(actual), len(expected), msg + ": length")
    if len(expected) <= 512:
        for i in range(len(expected)):
            assert_equal(
                Int(actual[i]), Int(expected[i]), msg + " at byte " + String(i)
            )
        return
    # For long payloads the header and the tail are compared byte by byte
    # and the whole content by a running hash, which keeps the test quick
    # without weakening the comparison.
    for i in range(16):
        assert_equal(Int(actual[i]), Int(expected[i]), msg + " header")
    for i in range(len(expected) - 16, len(expected)):
        assert_equal(Int(actual[i]), Int(expected[i]), msg + " tail")
    assert_equal(_hash(actual), _hash(expected), msg + ": content")


def _lengths() -> List[Int]:
    """One length on each side of every header-class boundary."""
    var out = List[Int]()
    for n in [0, 1, 124, 125, 126, 127, 255, 65534, 65535, 65536, 65537]:
        out.append(n)
    return out^


# ── Encoding: exact bytes, masked and unmasked ───────────────────────────────


def test_unmasked_encode_bytes_for_every_length_class() raises:
    for n in _lengths():
        var payload = _payload(n)
        var wire = WsFrame(
            opcode=WsOpcode.BINARY, payload=payload
        ).encode_with_key(False, SIMD[DType.uint8, 4](1, 2, 3, 4))
        _assert_bytes(
            wire,
            _unmasked_expected(WsOpcode.BINARY, payload),
            "unmasked length " + String(n),
        )


def test_masked_encode_bytes_for_every_length_class() raises:
    var key = SIMD[DType.uint8, 4](0x11, 0x22, 0x33, 0x44)
    for n in _lengths():
        var payload = _payload(n)
        var wire = WsFrame(
            opcode=WsOpcode.BINARY, payload=payload
        ).encode_with_key(True, key)
        _assert_bytes(
            wire,
            _masked_expected(WsOpcode.BINARY, payload, key),
            "masked length " + String(n),
        )


def test_masked_encode_at_simd_boundaries() raises:
    var key = SIMD[DType.uint8, 4](0xFE, 0x01, 0x7F, 0x80)
    for n in [1, 2, 3, 4, 31, 32, 33, 63, 64, 65, 96, 97]:
        var payload = _payload(n)
        var wire = WsFrame(
            opcode=WsOpcode.TEXT, payload=payload
        ).encode_with_key(True, key)
        _assert_bytes(
            wire,
            _masked_expected(WsOpcode.TEXT, payload, key),
            "simd boundary " + String(n),
        )


def test_control_frames_above_125_bytes_are_refused() raises:
    # RFC 6455 sec 5.5: a control frame carries at most 125 bytes. The
    # encoder is the last gate, so a caller-built PING still cannot put an
    # oversized control frame on the wire.
    var at_limit = WsFrame(
        opcode=WsOpcode.PING, payload=List[UInt8](length=125, fill=UInt8(65))
    )
    var wire = at_limit.encode_with_key(False, SIMD[DType.uint8, 4](0, 0, 0, 0))
    assert_equal(len(wire), 2 + 125)
    assert_equal(Int(wire[1]), 125)

    var over = WsFrame(
        opcode=WsOpcode.PING, payload=List[UInt8](length=126, fill=UInt8(65))
    )
    var raised = False
    try:
        _ = over.encode()
    except:
        raised = True
    assert_true(raised)


def test_rsv1_without_an_extension_is_refused() raises:
    # RFC 6455 sec 5.2: a reserved bit must be zero unless an extension
    # defines it. Encoding must fail rather than emit the bit.
    var f = WsFrame(opcode=WsOpcode.TEXT, payload=List[UInt8](), rsv1=True)
    var raised = False
    try:
        _ = f.encode()
    except:
        raised = True
    assert_true(raised)


def test_the_frame_constructor_copies_the_payload_it_is_given() raises:
    # The public constructor keeps its own bytes: a caller may reuse or
    # mutate the list it passed without changing the frame.
    var data = List[UInt8]()
    data.append(UInt8(1))
    data.append(UInt8(2))
    data.append(UInt8(3))
    var f = WsFrame(opcode=WsOpcode.BINARY, payload=data)
    data.append(UInt8(4))
    data[0] = UInt8(9)
    assert_equal(len(f.payload), 3)
    assert_equal(Int(f.payload[0]), 1)
    assert_equal(Int(f.payload[1]), 2)
    assert_equal(Int(f.payload[2]), 3)
    var expected = List[UInt8]()
    expected.append(UInt8(1))
    expected.append(UInt8(2))
    expected.append(UInt8(3))
    _assert_bytes(
        f.encode_with_key(False, SIMD[DType.uint8, 4](0, 0, 0, 0)),
        _unmasked_expected(WsOpcode.BINARY, expected),
        "constructor copy",
    )


def test_encode_with_an_all_zero_key_leaves_the_payload_plain() raises:
    # A zero key is the identity mask; the bytes must still carry the
    # four key bytes on the wire.
    var payload = _payload(33)
    var wire = WsFrame(opcode=WsOpcode.BINARY, payload=payload).encode_with_key(
        True, SIMD[DType.uint8, 4](0, 0, 0, 0)
    )
    _assert_bytes(
        wire,
        _masked_expected(
            WsOpcode.BINARY, payload, SIMD[DType.uint8, 4](0, 0, 0, 0)
        ),
        "zero key",
    )


# ── Session outbox: append, overflow, consume ────────────────────────────────


def test_send_appends_after_what_the_outbox_already_holds() raises:
    var p = WsProtocol()
    p.send_frame(WsFrame.ping([UInt8(9)]))
    p.send_text("hello")
    p.send_binary([UInt8(1), UInt8(2), UInt8(3)])

    var expected = _unmasked_expected(WsOpcode.PING, [UInt8(9)])
    var text = _unmasked_expected(
        WsOpcode.TEXT, List[UInt8]("hello".as_bytes())
    )
    var binary = _unmasked_expected(
        WsOpcode.BINARY, [UInt8(1), UInt8(2), UInt8(3)]
    )
    expected.extend(Span[UInt8, _](text))
    expected.extend(Span[UInt8, _](binary))
    _assert_bytes(p.outbox, expected, "ping then text then binary")


def test_outbox_overflow_keeps_the_frame_and_appends_close_1008() raises:
    # A three-byte binary message is five wire bytes; the limit is four.
    var p = WsProtocol(max_outbox=4)
    var raised = False
    try:
        p.send_binary([UInt8(1), UInt8(2), UInt8(3)])
    except:
        raised = True
    assert_true(raised)
    assert_true(p.failed)
    assert_true(p.close_sent)

    # The offending frame is in the outbox, immediately followed by a
    # CLOSE carrying 1008 (0x03 0xF0).
    var first_len = ws_frame_length(Span[UInt8, _](p.outbox))
    assert_equal(first_len, 5)
    var expected = _unmasked_expected(
        WsOpcode.BINARY, [UInt8(1), UInt8(2), UInt8(3)]
    )
    expected.extend(
        Span[UInt8, _](
            _unmasked_expected(WsOpcode.CLOSE, [UInt8(0x03), UInt8(0xF0)])
        )
    )
    _assert_bytes(p.outbox, expected, "frame then close after overflow")

    # Nothing may be sent after that CLOSE.
    var before = p.outbox.copy()
    raised = False
    try:
        p.send_text("late")
    except:
        raised = True
    assert_true(raised)
    _assert_bytes(p.outbox, before, "outbox after refused send")


def _tail(prefix: Int, all: List[UInt8]) -> List[UInt8]:
    var out = List[UInt8](capacity=len(all) - prefix)
    out.extend(Span[UInt8, _](all)[prefix : len(all)])
    return out^


def test_consumed_drops_exactly_the_prefix_given() raises:
    var p = WsProtocol()
    p.send_text("hello")
    p.send_binary([UInt8(7), UInt8(8), UInt8(9)])
    var all = p.outbox.copy()
    var first_len = ws_frame_length(Span[UInt8, _](all))
    assert_equal(first_len, 7)

    # A partial drop is byte-exact: the tail of the first frame survives.
    p.consumed(3)
    _assert_bytes(p.outbox, _tail(3, all), "partial consume")

    # Dropping the rest of the first frame leaves the second one intact.
    p.consumed(first_len - 3)
    _assert_bytes(
        p.outbox,
        _unmasked_expected(WsOpcode.BINARY, [UInt8(7), UInt8(8), UInt8(9)]),
        "consume to frame boundary",
    )

    p.consumed(len(p.outbox))
    assert_equal(len(p.outbox), 0)
    p.consumed(1)
    assert_equal(len(p.outbox), 0)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
