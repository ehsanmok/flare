"""Byte-exact HTTP/3 frame and response-writer encoding.

Pins the bytes ``encode_http3_frame`` and the response writers
(``encode_response_head``, ``encode_response_data``,
``encode_response_trailers``) append, against a reference built here
from first principles (RFC 9000 sec 16 varints, RFC 9114 sec 7.1 frame
layout):

- type and length varints at every width boundary (1, 2, 4, 8 bytes),
  including reserved grease types;
- append-only: bytes already in ``out`` are never touched, whatever the
  buffer's capacity, and a reused buffer carries no earlier frame;
- encode/decode round trips over a deterministic pseudo-random sweep;
- invalid input (a frame type over 2^62 - 1, an out-of-range status, a
  pseudo-header among the fields) raises and leaves ``out`` unchanged.
"""

from std.testing import (
    TestSuite,
    assert_equal,
    assert_raises,
    assert_true,
)

from flare.http.wire import HeaderMap
from flare.http3.frame import (
    H3_FRAME_TYPE_DATA,
    H3_FRAME_TYPE_HEADERS,
    decode_http3_frame,
    encode_http3_frame,
)
from flare.http3.response_writer import (
    encode_response_data,
    encode_response_head,
    encode_response_trailers,
)
from flare.qpack import (
    QpackHeader,
    decode_field_section,
    encode_field_line,
    encode_field_section,
)
from flare.quic.varint import decode_varint


# ── Reference encoders ─────────────────────────────────────────────────


def _ref_varint(v: UInt64, mut out: List[UInt8]):
    """RFC 9000 sec 16 shortest-form varint, written out longhand."""
    if v < UInt64(64):
        out.append(UInt8(v))
    elif v < UInt64(1 << 14):
        out.append(UInt8(0x40 | Int(v >> 8)))
        out.append(UInt8(Int(v & 0xFF)))
    elif v < UInt64(1 << 30):
        out.append(UInt8(0x80 | Int(v >> 24)))
        for s in [16, 8, 0]:
            out.append(UInt8(Int((v >> UInt64(s)) & 0xFF)))
    else:
        out.append(UInt8(0xC0 | Int(v >> 56)))
        for s in [48, 40, 32, 24, 16, 8, 0]:
            out.append(UInt8(Int((v >> UInt64(s)) & 0xFF)))


def _ref_frame(t: UInt64, payload: List[UInt8]) -> List[UInt8]:
    var out = List[UInt8]()
    _ref_varint(t, out)
    _ref_varint(UInt64(len(payload)), out)
    for i in range(len(payload)):
        out.append(payload[i])
    return out^


def _pattern(n: Int, size: Int) -> List[UInt8]:
    """Position-dependent bytes so a reorder or duplicate shows up."""
    var out = List[UInt8](capacity=size)
    for i in range(size):
        out.append(UInt8((i * 7 + n * 13 + i // 251) % 251))
    return out^


def _assert_bytes(got: List[UInt8], want: List[UInt8], what: String) raises:
    assert_equal(len(got), len(want), what + ": length")
    for i in range(len(want)):
        if got[i] != want[i]:
            raise Error(
                what
                + ": byte "
                + String(i)
                + " is "
                + String(Int(got[i]))
                + ", want "
                + String(Int(want[i]))
            )


def _concat(a: List[UInt8], b: List[UInt8]) -> List[UInt8]:
    var out = a.copy()
    for i in range(len(b)):
        out.append(b[i])
    return out^


struct _Lcg(Movable):
    var s: UInt64

    def __init__(out self, seed: UInt64):
        self.s = seed

    def next(mut self) -> UInt64:
        self.s = self.s * UInt64(6364136223846793005) + UInt64(
            1442695040888963407
        )
        return self.s >> 11

    def below(mut self, n: Int) -> Int:
        return Int(self.next() % UInt64(n))


comptime _VARINT_MAX = UInt64((1 << 62) - 1)


def _boundary_types() -> List[UInt64]:
    var t = List[UInt64]()
    t.append(UInt64(H3_FRAME_TYPE_DATA))
    t.append(UInt64(H3_FRAME_TYPE_HEADERS))
    t.append(UInt64(0x04))  # SETTINGS
    t.append(UInt64(0x07))  # GOAWAY
    t.append(UInt64(0x21))  # grease, 1-byte varint
    t.append(UInt64(63))
    t.append(UInt64(64))
    t.append(UInt64(0x1F * 3 + 0x21))  # grease, 2-byte varint
    t.append(UInt64(16383))
    t.append(UInt64(16384))
    t.append(UInt64(0x1F * 100000 + 0x21))  # grease, 4-byte varint
    t.append(UInt64((1 << 30) - 1))
    t.append(UInt64(1 << 30))
    t.append(UInt64(0x1F) * UInt64(40000000) + UInt64(0x21))  # 8-byte grease
    t.append(_VARINT_MAX)
    return t^


def _boundary_lengths() -> List[Int]:
    var l = List[Int]()
    for v in [0, 1, 62, 63, 64, 65, 16382, 16383, 16384, 16385, 70000]:
        l.append(v)
    return l^


# ── encode_http3_frame ─────────────────────────────────────────────────


def test_frame_bytes_at_every_varint_width() raises:
    """Each (type, length) pair across the 1/2/4/8-byte varint
    boundaries encodes to exactly type-varint, length-varint, payload,
    appended after the bytes already in ``out``."""
    var types = _boundary_types()
    var lens = _boundary_lengths()
    for ti in range(len(types)):
        for li in range(len(lens)):
            var payload = _pattern(ti * 31 + li, lens[li])
            var out = List[UInt8]()
            out.append(UInt8(0xEE))
            out.append(UInt8(0xEF))
            encode_http3_frame(types[ti], Span[UInt8, _](payload), out)
            var want = List[UInt8]()
            want.append(UInt8(0xEE))
            want.append(UInt8(0xEF))
            want = _concat(want, _ref_frame(types[ti], payload))
            _assert_bytes(
                out,
                want,
                "type " + String(types[ti]) + " len " + String(lens[li]),
            )


def test_frame_append_at_capacity_edges() raises:
    """The encoder appends correctly whether ``out`` has no capacity,
    is exactly full, or has spare room; the prefix is never touched."""
    var payload = _pattern(3, 300)
    var want_frame = _ref_frame(UInt64(H3_FRAME_TYPE_DATA), payload)

    var empty = List[UInt8]()
    encode_http3_frame(H3_FRAME_TYPE_DATA, Span[UInt8, _](payload), empty)
    _assert_bytes(empty, want_frame, "empty out")

    var full = List[UInt8](capacity=4)
    for v in [1, 2, 3, 4]:
        full.append(UInt8(v))
    encode_http3_frame(H3_FRAME_TYPE_DATA, Span[UInt8, _](payload), full)
    var want_full = List[UInt8]()
    for v in [1, 2, 3, 4]:
        want_full.append(UInt8(v))
    _assert_bytes(full, _concat(want_full, want_frame), "full out")

    var roomy = List[UInt8](capacity=4096)
    roomy.append(UInt8(9))
    encode_http3_frame(H3_FRAME_TYPE_DATA, Span[UInt8, _](payload), roomy)
    var want_roomy = List[UInt8]()
    want_roomy.append(UInt8(9))
    _assert_bytes(roomy, _concat(want_roomy, want_frame), "roomy out")


def test_reused_buffer_carries_no_earlier_frame() raises:
    """A buffer that held a large frame, cleared and reused for a small
    one, holds exactly the small frame."""
    var out = List[UInt8]()
    var big = _pattern(1, 20000)
    encode_http3_frame(H3_FRAME_TYPE_DATA, Span[UInt8, _](big), out)
    out.clear()
    var small = _pattern(2, 5)
    encode_http3_frame(H3_FRAME_TYPE_HEADERS, Span[UInt8, _](small), out)
    _assert_bytes(
        out, _ref_frame(UInt64(H3_FRAME_TYPE_HEADERS), small), "reuse"
    )


def test_frame_round_trip_sweep() raises:
    """Pseudo-random types and payload lengths, many frames appended to
    one shared buffer: the buffer equals the reference concatenation
    and decodes back frame by frame to the same types and payloads."""
    var rng = _Lcg(UInt64(0x9E3779B97F4A7C15))
    var out = List[UInt8]()
    var want = List[UInt8]()
    var types = List[UInt64]()
    var payloads = List[List[UInt8]]()
    for k in range(300):
        var t: UInt64
        var pick = rng.below(4)
        if pick == 0:
            t = UInt64(rng.below(64))
        elif pick == 1:
            t = UInt64(rng.below(1 << 14))
        elif pick == 2:
            t = UInt64(rng.below(1 << 30))
        else:
            t = rng.next() & _VARINT_MAX
        var n: Int
        if rng.below(8) == 0:
            n = rng.below(40000)
        else:
            n = rng.below(200)
        var p = _pattern(k, n)
        encode_http3_frame(t, Span[UInt8, _](p), out)
        want = _concat(want, _ref_frame(t, p))
        types.append(t)
        payloads.append(p^)
    _assert_bytes(out, want, "sweep")

    var pos = 0
    for k in range(len(types)):
        var view = Span[UInt8, _](out)[pos:]
        var f = decode_http3_frame(view)
        assert_equal(f.frame_type.raw, types[k])
        _assert_bytes(f.payload, payloads[k], "decoded payload " + String(k))
        var tv = decode_varint(view)
        var lv = decode_varint(view[tv.consumed :])
        pos += tv.consumed + lv.consumed + Int(lv.value)
    assert_equal(pos, len(out), "nothing trails the last frame")


def test_frame_type_over_varint_max_raises_untouched() raises:
    """A frame type above 2^62 - 1 cannot be encoded: the call raises and
    ``out`` keeps exactly its previous bytes."""
    var out = List[UInt8]()
    out.append(UInt8(0x55))
    var payload = _pattern(0, 10)
    with assert_raises():
        encode_http3_frame(_VARINT_MAX + 1, Span[UInt8, _](payload), out)
    assert_equal(len(out), 1)
    assert_equal(Int(out[0]), 0x55)


# ── Response writers ───────────────────────────────────────────────────


def test_response_data_is_one_data_frame() raises:
    """``encode_response_data`` appends exactly one DATA frame for the
    payload, including the 2-byte frame for an empty payload."""
    var lens = _boundary_lengths()
    for li in range(len(lens)):
        var p = _pattern(li, lens[li])
        var out = List[UInt8]()
        out.append(UInt8(0x7F))
        encode_response_data(Span[UInt8, _](p), out)
        var want = List[UInt8]()
        want.append(UInt8(0x7F))
        want = _concat(want, _ref_frame(UInt64(H3_FRAME_TYPE_DATA), p))
        _assert_bytes(out, want, "data len " + String(lens[li]))


def _ref_head(
    status: Int, names: List[String], values: List[String]
) -> List[UInt8]:
    """HEADERS frame: two-byte static-only prefix, ``:status``, then
    the given (already lowercased) fields in order."""
    var section = List[UInt8]()
    section.append(UInt8(0))
    section.append(UInt8(0))
    encode_field_line(":status", String(status), section)
    for i in range(len(names)):
        encode_field_line(names[i], values[i], section)
    return _ref_frame(UInt64(H3_FRAME_TYPE_HEADERS), section)


def test_response_head_bytes() raises:
    """The HEADERS frame carries ``:status`` first, lowercases names,
    keeps field order and drops HTTP/1.1 connection-specific fields."""
    var h = HeaderMap()
    h.append("Content-Type", "text/plain")
    h.append("Connection", "keep-alive")
    h.append("x-a", "1")
    h.append("Transfer-Encoding", "chunked")
    h.append("X-B", "two")
    h.append("Keep-Alive", "timeout=5")
    h.append("set-cookie", "a=1")
    h.append("Upgrade", "h2c")
    h.append("set-cookie", "b=2")
    h.append("Proxy-Connection", "x")
    var out = List[UInt8]()
    out.append(UInt8(0x11))
    encode_response_head(200, h, out)
    var names = List[String]()
    var values = List[String]()
    for pair in [
        ("content-type", "text/plain"),
        ("x-a", "1"),
        ("x-b", "two"),
        ("set-cookie", "a=1"),
        ("set-cookie", "b=2"),
    ]:
        names.append(String(pair[0]))
        values.append(String(pair[1]))
    var want = List[UInt8]()
    want.append(UInt8(0x11))
    want = _concat(want, _ref_head(200, names, values))
    _assert_bytes(out, want, "head")

    # The frame decodes back to the same field list.
    var f = decode_http3_frame(Span[UInt8, _](out)[1:])
    assert_equal(f.frame_type.raw, UInt64(H3_FRAME_TYPE_HEADERS))
    var fields = decode_field_section(Span[UInt8, _](f.payload))
    assert_equal(len(fields), 6)
    assert_equal(fields[0].name, ":status")
    assert_equal(fields[0].value, "200")
    for i in range(len(names)):
        assert_equal(fields[i + 1].name, names[i])
        assert_equal(fields[i + 1].value, values[i])


def test_response_head_length_varint_boundary() raises:
    """HEADERS payloads of 60..70 bytes straddle the 1/2-byte length
    varint boundary and still match the reference byte for byte."""
    for extra in range(0, 12):
        var v = String("")
        for _ in range(40 + extra):
            v += "v"
        var h = HeaderMap()
        h.append("x-pad", v)
        var out = List[UInt8]()
        encode_response_head(404, h, out)
        var names = List[String]()
        names.append(String("x-pad"))
        var values = List[String]()
        values.append(v)
        _assert_bytes(
            out, _ref_head(404, names, values), "pad " + String(extra)
        )


def test_response_head_every_status_code() raises:
    """Every status 100..599 encodes and decodes back to itself."""
    var h = HeaderMap()
    h.append("x", "y")
    for status in range(100, 600):
        var out = List[UInt8]()
        encode_response_head(status, h, out)
        var names = List[String]()
        names.append(String("x"))
        var values = List[String]()
        values.append(String("y"))
        _assert_bytes(out, _ref_head(status, names, values), String(status))


def test_response_head_rejects_bad_input_untouched() raises:
    """An out-of-range status or a pseudo-header among the fields raises
    and leaves ``out`` exactly as it was."""
    var good = HeaderMap()
    good.append("x", "y")
    for status in [0, 99, 600, 1000, -1]:
        var out = List[UInt8]()
        out.append(UInt8(0x42))
        with assert_raises():
            encode_response_head(status, good, out)
        assert_equal(len(out), 1)
        assert_equal(Int(out[0]), 0x42)

    var bad = HeaderMap()
    bad.append("x", "y")
    bad.append(":path", "/")
    var out = List[UInt8]()
    out.append(UInt8(0x42))
    with assert_raises():
        encode_response_head(200, bad, out)
    assert_equal(len(out), 1)
    assert_equal(Int(out[0]), 0x42)


def test_response_trailers_bytes() raises:
    """Trailers are one HEADERS frame over the lowercased field section;
    a pseudo-header among them raises and leaves ``out`` unchanged."""
    var tr = List[QpackHeader]()
    tr.append(QpackHeader("Grpc-Status", "0"))
    tr.append(QpackHeader("grpc-message", "fine"))
    var out = List[UInt8]()
    out.append(UInt8(0x01))
    encode_response_trailers(tr, out)
    var lower = List[QpackHeader]()
    lower.append(QpackHeader("grpc-status", "0"))
    lower.append(QpackHeader("grpc-message", "fine"))
    var section = List[UInt8]()
    encode_field_section(lower, section)
    var want = List[UInt8]()
    want.append(UInt8(0x01))
    want = _concat(want, _ref_frame(UInt64(H3_FRAME_TYPE_HEADERS), section))
    _assert_bytes(out, want, "trailers")

    var bad = List[QpackHeader]()
    bad.append(QpackHeader("ok", "1"))
    bad.append(QpackHeader(":status", "200"))
    var out2 = List[UInt8]()
    out2.append(UInt8(0x33))
    with assert_raises():
        encode_response_trailers(bad, out2)
    assert_equal(len(out2), 1)
    assert_equal(Int(out2[0]), 0x33)


def test_full_response_sequence_in_one_buffer() raises:
    """HEADERS, DATA and trailers appended to one buffer form exactly the
    concatenation of the three reference frames, in that order."""
    var h = HeaderMap()
    h.append("content-type", "application/octet-stream")
    var body = _pattern(5, 16384)
    var tr = List[QpackHeader]()
    tr.append(QpackHeader("x-sum", "16384"))
    var out = List[UInt8]()
    encode_response_head(200, h, out)
    encode_response_data(Span[UInt8, _](body), out)
    encode_response_trailers(tr, out)

    var names = List[String]()
    names.append(String("content-type"))
    var values = List[String]()
    values.append(String("application/octet-stream"))
    var want = _ref_head(200, names, values)
    want = _concat(want, _ref_frame(UInt64(H3_FRAME_TYPE_DATA), body))
    var section = List[UInt8]()
    encode_field_section(tr, section)
    want = _concat(want, _ref_frame(UInt64(H3_FRAME_TYPE_HEADERS), section))
    _assert_bytes(out, want, "sequence")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
