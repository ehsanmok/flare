"""How an HTTP/2 server connection frames and HPACK-encodes a response.

Drives :class:`Http2Connection` byte for byte: a client preface and GET
go in, ``emit_response`` queues the answer, and ``drain`` hands back the
wire bytes. Every check works on those bytes:

- the frame layer is pinned exactly (type, flags, stream id, length,
  DATA payload, nothing left over after the last frame);
- header blocks are decoded with a fresh :class:`HpackDecoder` and the
  field list is compared in order, duplicates included; the encoder must
  never touch the decoder's dynamic table;
- send windows, stream state, the frame-size split and the window-parked
  body path are checked after each response.

The HPACK bytes themselves are not pinned: any valid encoding that
decodes to the same fields with no dynamic-table use, and is no larger
than the literal form with name indexing, passes.
"""

from std.testing import (
    TestSuite,
    assert_equal,
    assert_false,
    assert_raises,
    assert_true,
)

from flare.http import HeaderMap, Response
from flare.http.handler import Handler
from flare.http.request import Request
from flare.http2 import (
    Frame,
    FrameFlags,
    FrameType,
    H2_PREFACE,
    Http2Connection,
    HpackDecoder,
    HpackEncoder,
    HpackHeader,
    StreamState,
    encode_frame,
)
from flare.http2.hpack import HpackStaticTable
from flare.testing import H2cTestClient


comptime _DATA = 0x0
comptime _HEADERS = 0x1
comptime _CONTINUATION = 0x9
comptime _ES = 0x1
comptime _EH = 0x4


# ── Wire helpers ─────────────────────────────────────────────────────────


@fieldwise_init
struct _Wire(Copyable, Movable):
    """One frame as it appeared on the wire."""

    var type: Int
    var flags: Int
    var sid: Int
    var payload: List[UInt8]


def _frames(bytes: List[UInt8]) raises -> List[_Wire]:
    """Split ``bytes`` into frames; every byte must belong to a frame."""
    var out = List[_Wire]()
    var off = 0
    while off < len(bytes):
        assert_true(off + 9 <= len(bytes), "truncated frame header")
        var n = (
            (Int(bytes[off]) << 16)
            | (Int(bytes[off + 1]) << 8)
            | Int(bytes[off + 2])
        )
        var sid = (
            ((Int(bytes[off + 5]) & 0x7F) << 24)
            | (Int(bytes[off + 6]) << 16)
            | (Int(bytes[off + 7]) << 8)
            | Int(bytes[off + 8])
        )
        assert_true(off + 9 + n <= len(bytes), "truncated frame payload")
        var p = List[UInt8](capacity=n)
        p.extend(Span(bytes)[off + 9 : off + 9 + n])
        out.append(_Wire(Int(bytes[off + 3]), Int(bytes[off + 4]), sid, p^))
        off += 9 + n
    assert_equal(off, len(bytes))
    return out^


def _decode(block: List[UInt8]) raises -> List[HpackHeader]:
    """Decode one header block with a fresh decoder and check the
    encoder left the dynamic table alone."""
    var dec = HpackDecoder()
    var out = dec.decode(Span[UInt8, _](block))
    assert_equal(len(dec.dynamic), 0)
    assert_equal(dec.dynamic_size, 0)
    assert_equal(dec.max_size, 4096)
    return out^


def _headers_at(
    frames: List[_Wire], i: Int, sid: Int, end_stream: Bool
) raises -> List[HpackHeader]:
    """``frames[i]`` is one complete HEADERS frame on ``sid`` with exactly
    END_HEADERS (plus END_STREAM when asked); return its fields."""
    assert_equal(frames[i].type, _HEADERS)
    assert_equal(frames[i].sid, sid)
    var want = _EH | _ES if end_stream else _EH
    assert_equal(frames[i].flags, want)
    return _decode(frames[i].payload)


def _expect_data(
    frames: List[_Wire], i: Int, sid: Int, flags: Int, body: List[UInt8]
) raises:
    assert_equal(frames[i].type, _DATA)
    assert_equal(frames[i].sid, sid)
    assert_equal(frames[i].flags, flags)
    _assert_bytes(frames[i].payload, body)


def _assert_bytes(got: List[UInt8], want: List[UInt8]) raises:
    assert_equal(len(got), len(want))
    for i in range(len(want)):
        if got[i] != want[i]:
            assert_equal(Int(got[i]), Int(want[i]), "byte " + String(i))


def _assert_fields(
    got: List[HpackHeader], names: List[String], values: List[String]
) raises:
    assert_equal(len(got), len(names))
    for i in range(len(names)):
        assert_equal(got[i].name, names[i])
        assert_equal(got[i].value, values[i])


def _bytes(s: String) -> List[UInt8]:
    return List[UInt8](s.as_bytes())


def _pattern(n: Int, seed: Int = 0) -> List[UInt8]:
    var out = List[UInt8](capacity=n)
    for i in range(n):
        out.append(UInt8((i * 7 + seed) % 251))
    return out^


# ── Client side ──────────────────────────────────────────────────────────


def _preface() -> List[UInt8]:
    var out = List[UInt8](String(H2_PREFACE).as_bytes())
    var st = Frame()
    st.header.type = FrameType.SETTINGS()
    out.extend(Span[UInt8, _](encode_frame(st)))
    return out^


def _get(sid: Int) -> List[UInt8]:
    var enc = HpackEncoder()
    var hdrs = List[HpackHeader]()
    hdrs.append(HpackHeader(":method", "GET"))
    hdrs.append(HpackHeader(":scheme", "http"))
    hdrs.append(HpackHeader(":path", "/r" + String(sid)))
    hdrs.append(HpackHeader(":authority", "example.com"))
    var f = Frame()
    f.header.type = FrameType.HEADERS()
    f.header.stream_id = sid
    f.header.flags = FrameFlags(
        FrameFlags.END_HEADERS() | FrameFlags.END_STREAM()
    )
    f.payload = enc.encode(Span[HpackHeader, _](hdrs))
    return encode_frame(f)


def _window_update(sid: Int, inc: Int) -> List[UInt8]:
    var f = Frame()
    f.header.type = FrameType.WINDOW_UPDATE()
    f.header.stream_id = sid
    f.payload = List[UInt8]()
    f.payload.append(UInt8((inc >> 24) & 0x7F))
    f.payload.append(UInt8((inc >> 16) & 0xFF))
    f.payload.append(UInt8((inc >> 8) & 0xFF))
    f.payload.append(UInt8(inc & 0xFF))
    return encode_frame(f)


def _server(n_streams: Int = 1) raises -> Http2Connection:
    """A server that has read the preface and ``n_streams`` GETs on
    streams 1, 3, 5, ... with its own control frames drained."""
    var c = Http2Connection()
    c.feed(Span[UInt8, _](_preface()))
    for i in range(n_streams):
        c.feed(Span[UInt8, _](_get(2 * i + 1)))
    _ = c.drain()
    var ids = c.take_completed_streams()
    assert_equal(len(ids), n_streams)
    for i in range(len(ids)):
        _ = c.take_request(ids[i])
    return c^


def _set_windows(
    mut c: Http2Connection, sid: Int, conn: Int, stream: Int
) raises:
    c.conn.send_window = conn
    var s = c.conn.streams[sid].copy()
    s.send_window = stream
    c.conn.streams[sid] = s^


def _is_closed(c: Http2Connection, sid: Int) raises -> Bool:
    return c.conn.streams[sid].state.value == StreamState.CLOSED().value


# ── Frame shapes ─────────────────────────────────────────────────────────


def test_status_only_response_is_one_headers_frame_with_end_stream() raises:
    var c = _server()
    c.emit_response(1, Response(status=204))
    var f = _frames(c.drain())
    assert_equal(len(f), 1)
    var names = List[String]()
    names.append(":status")
    var values = List[String]()
    values.append("204")
    _assert_fields(_headers_at(f, 0, 1, True), names, values)
    assert_true(_is_closed(c, 1))


def test_buffered_body_is_headers_then_one_data_frame_with_end_stream() raises:
    var c = _server()
    var body = _bytes('{"message":"Hello, World!"}')
    var resp = Response(status=200, body=body.copy())
    resp.headers.set("Content-Type", "application/json")
    resp.headers.set("Content-Length", String(len(body)))
    c.emit_response(1, resp^)
    var out = c.drain()
    var f = _frames(out)
    assert_equal(len(f), 2)
    var names = List[String]()
    var values = List[String]()
    names.append(":status")
    values.append("200")
    names.append("content-type")
    values.append("application/json")
    names.append("content-length")
    values.append(String(len(body)))
    _assert_fields(_headers_at(f, 0, 1, False), names, values)
    _expect_data(f, 1, 1, _ES, body)
    # The DATA frame header is byte-exact and the body is its tail.
    var hlen = 9 + len(f[0].payload)
    assert_equal(len(out), hlen + 9 + len(body))
    assert_equal(Int(out[hlen]), 0)
    assert_equal(Int(out[hlen + 1]), 0)
    assert_equal(Int(out[hlen + 2]), len(body))
    assert_equal(Int(out[hlen + 3]), _DATA)
    assert_equal(Int(out[hlen + 4]), _ES)
    assert_equal(Int(out[hlen + 8]), 1)


def test_trailers_with_body_end_the_stream_on_the_trailing_headers() raises:
    var c = _server()
    var body = _pattern(37)
    var resp = Response(status=200, body=body.copy())
    resp.headers.set("Content-Type", "application/grpc")
    resp.trailers.set("Grpc-Status", "0")
    resp.trailers.set("GRPC-Message", "OK done")
    c.emit_response(1, resp^)
    var f = _frames(c.drain())
    assert_equal(len(f), 3)
    var hn = List[String]()
    var hv = List[String]()
    hn.append(":status")
    hv.append("200")
    hn.append("content-type")
    hv.append("application/grpc")
    _assert_fields(_headers_at(f, 0, 1, False), hn, hv)
    _expect_data(f, 1, 1, 0, body)
    var tn = List[String]()
    var tv = List[String]()
    tn.append("grpc-status")
    tv.append("0")
    tn.append("grpc-message")
    tv.append("OK done")
    _assert_fields(_headers_at(f, 2, 1, True), tn, tv)
    assert_true(_is_closed(c, 1))


def test_trailers_without_body_are_two_headers_frames() raises:
    var c = _server()
    var resp = Response(status=200)
    resp.headers.set("content-type", "application/grpc")
    resp.trailers.set("grpc-status", "5")
    c.emit_response(1, resp^)
    var f = _frames(c.drain())
    assert_equal(len(f), 2)
    var hn = List[String]()
    var hv = List[String]()
    hn.append(":status")
    hv.append("200")
    hn.append("content-type")
    hv.append("application/grpc")
    _assert_fields(_headers_at(f, 0, 1, False), hn, hv)
    var tn = List[String]()
    var tv = List[String]()
    tn.append("grpc-status")
    tv.append("5")
    _assert_fields(_headers_at(f, 1, 1, True), tn, tv)


# ── Field names and values ───────────────────────────────────────────────


def test_names_are_lowercased_and_values_kept_byte_for_byte() raises:
    var c = _server()
    var long_value = String("")
    for i in range(300):
        long_value += chr(33 + (i % 94))
    var v126 = String("")
    for _ in range(126):
        v126 += "a"
    var v127 = v126 + "b"
    var v128 = v127 + "c"
    var resp = Response(status=200)
    resp.headers.append("X-MiXeD-Name", "MiXeD Value")
    resp.headers.append("X_Under.Score-9", "")
    resp.headers.append("X-Tilde~|^`!#$%&'*+", "sym")
    resp.headers.append("Set-Cookie", "a=1; Path=/")
    resp.headers.append("SET-COOKIE", "b=2; HttpOnly")
    resp.headers.append("X-Utf8", "héllo wörld ☃")
    resp.headers.append("X-Long", long_value)
    resp.headers.append("X-V126", v126)
    resp.headers.append("X-V127", v127)
    resp.headers.append("X-V128", v128)
    resp.headers.append("ACCEPT-RANGES", "bytes")
    c.emit_response(1, resp^)
    var f = _frames(c.drain())
    assert_equal(len(f), 1)
    var n = List[String]()
    var v = List[String]()
    n.append(":status")
    v.append("200")
    n.append("x-mixed-name")
    v.append("MiXeD Value")
    n.append("x_under.score-9")
    v.append("")
    n.append("x-tilde~|^`!#$%&'*+")
    v.append("sym")
    n.append("set-cookie")
    v.append("a=1; Path=/")
    n.append("set-cookie")
    v.append("b=2; HttpOnly")
    n.append("x-utf8")
    v.append("héllo wörld ☃")
    n.append("x-long")
    v.append(long_value)
    n.append("x-v126")
    v.append(v126)
    n.append("x-v127")
    v.append(v127)
    n.append("x-v128")
    v.append(v128)
    n.append("accept-ranges")
    v.append("bytes")
    _assert_fields(_headers_at(f, 0, 1, True), n, v)


def test_hop_by_hop_fields_are_dropped_and_lookalikes_kept() raises:
    var c = _server()
    var resp = Response(status=200, body=_bytes("x"))
    resp.headers.append("Connection", "keep-alive")
    resp.headers.append("connection-x", "1")
    resp.headers.append("TRANSFER-ENCODING", "chunked")
    resp.headers.append("x-connection", "2")
    resp.headers.append("Keep-Alive", "timeout=5")
    resp.headers.append("keep-alives", "3")
    resp.headers.append("Proxy-Connection", "close")
    resp.headers.append("proxy-connections", "4")
    resp.headers.append("UpGrade", "h2c")
    resp.headers.append("upgrade-insecure-requests", "5")
    resp.headers.append("transfer-encodings", "6")
    c.emit_response(1, resp^)
    var f = _frames(c.drain())
    assert_equal(len(f), 2)
    var n = List[String]()
    var v = List[String]()
    n.append(":status")
    v.append("200")
    n.append("connection-x")
    v.append("1")
    n.append("x-connection")
    v.append("2")
    n.append("keep-alives")
    v.append("3")
    n.append("proxy-connections")
    v.append("4")
    n.append("upgrade-insecure-requests")
    v.append("5")
    n.append("transfer-encodings")
    v.append("6")
    _assert_fields(_headers_at(f, 0, 1, False), n, v)
    _expect_data(f, 1, 1, _ES, _bytes("x"))


def test_every_status_code_round_trips() raises:
    """The seven ``:status`` values in the static table and every other
    three-digit code decode to the same status."""
    var c = _server()
    for status in range(100, 600):
        var sid = 2 * (status - 100) + 3
        c.feed(Span[UInt8, _](_get(sid)))
        _ = c.take_request(sid)
        c.emit_response(sid, Response(status=status))
        var f = _frames(c.drain())
        assert_equal(len(f), 1)
        var got = _headers_at(f, 0, sid, True)
        assert_equal(len(got), 1)
        assert_equal(got[0].name, ":status")
        assert_equal(got[0].value, String(status))


def test_static_table_names_and_lookalikes_round_trip() raises:
    """Every static-table name, with its table value and with another
    value, plus names that share a length and first byte with a table
    name, decode back to exactly what was sent."""
    var static = HpackDecoder().static.copy()
    var n = List[String]()
    var v = List[String]()
    for j in range(1, 62):
        var name = static[j].name
        if name.startswith(":") or _is_hop(name):
            continue
        n.append(name)
        v.append(static[j].value)
        n.append(name)
        v.append(static[j].value + "x")
        n.append(name)
        v.append("")
    var extra_n = List[String]()
    extra_n.append("content-typo")
    extra_n.append("content-locatio")
    extra_n.append("content-languagx")
    extra_n.append("content-encodinh")
    extra_n.append("content-lengtx")
    extra_n.append("agx")
    extra_n.append("vix")
    extra_n.append("dat")
    extra_n.append("data")
    extra_n.append("etah")
    extra_n.append("if-rangx")
    extra_n.append("status")
    extra_n.append("grpc-status")
    extra_n.append("grpc-message")
    extra_n.append("a")
    extra_n.append("accept-encodinh")
    for i in range(len(extra_n)):
        n.append(extra_n[i])
        v.append("200")
    n.append("accept-encoding")
    v.append("gzip, deflate")
    n.append("accept-encoding")
    v.append("gzip")
    n.append("accept-encoding")
    v.append("gzip, deflatE")
    var c = _server()
    var resp = Response(status=200)
    for i in range(len(n)):
        resp.headers.append(n[i], v[i])
    c.emit_response(1, resp^)
    var f = _frames(c.drain())
    assert_equal(len(f), 1)
    var want_n = List[String]()
    var want_v = List[String]()
    want_n.append(":status")
    want_v.append("200")
    for i in range(len(n)):
        want_n.append(n[i])
        want_v.append(v[i])
    _assert_fields(_headers_at(f, 0, 1, True), want_n, want_v)


def test_huffman_encoding_server_responses_decode_the_same() raises:
    var c = _server()
    c.conn.hpack_encoder.allow_huffman = True
    var resp = Response(status=404, body=_bytes("missing"))
    resp.headers.set("Content-Type", "text/plain; charset=utf-8")
    resp.headers.set("X-Request-Id", "0f8fad5b-d9cb-469f-a165-70867728950e")
    resp.trailers.set("X-Checksum", "abc123")
    c.emit_response(1, resp^)
    var f = _frames(c.drain())
    assert_equal(len(f), 3)
    var n = List[String]()
    var v = List[String]()
    n.append(":status")
    v.append("404")
    n.append("content-type")
    v.append("text/plain; charset=utf-8")
    n.append("x-request-id")
    v.append("0f8fad5b-d9cb-469f-a165-70867728950e")
    _assert_fields(_headers_at(f, 0, 1, False), n, v)
    _expect_data(f, 1, 1, 0, _bytes("missing"))
    var tn = List[String]()
    var tv = List[String]()
    tn.append("x-checksum")
    tv.append("abc123")
    _assert_fields(_headers_at(f, 2, 1, True), tn, tv)


def test_header_block_larger_than_a_frame_still_decodes() raises:
    """A 20 KB field value: the block (in one HEADERS frame or split
    across CONTINUATION) decodes to the same fields, and the body
    follows it."""
    var c = _server()
    var big = String("")
    for i in range(20000):
        big += chr(97 + (i % 26))
    var resp = Response(status=200, body=_bytes("tail"))
    resp.headers.set("X-Big", big)
    resp.headers.set("X-After", "after")
    c.emit_response(1, resp^)
    var f = _frames(c.drain())
    assert_equal(f[0].type, _HEADERS)
    assert_equal(f[0].sid, 1)
    assert_equal(f[0].flags & _ES, 0)
    var block = f[0].payload.copy()
    var i = 0
    while (f[i].flags & _EH) == 0:
        i += 1
        assert_equal(f[i].type, _CONTINUATION)
        assert_equal(f[i].sid, 1)
        block.extend(Span(f[i].payload))
    var n = List[String]()
    var v = List[String]()
    n.append(":status")
    v.append("200")
    n.append("x-big")
    v.append(big)
    n.append("x-after")
    v.append("after")
    _assert_fields(_decode(block), n, v)
    assert_equal(len(f), i + 2)
    _expect_data(f, i + 1, 1, _ES, _bytes("tail"))


# ── Windows, frame size and parking ──────────────────────────────────────


def test_send_windows_shrink_by_the_body_and_the_stream_closes() raises:
    var c = _server(2)
    var cw = c.conn.send_window
    var sw1 = c.conn.streams[1].send_window
    var sw3 = c.conn.streams[3].send_window
    c.emit_response(1, Response(status=200, body=_pattern(1000)))
    assert_equal(c.conn.send_window, cw - 1000)
    assert_equal(c.conn.streams[1].send_window, sw1 - 1000)
    assert_true(_is_closed(c, 1))
    var resp = Response(status=200, body=_pattern(300))
    resp.trailers.set("grpc-status", "0")
    c.emit_response(3, resp^)
    assert_equal(c.conn.send_window, cw - 1300)
    assert_equal(c.conn.streams[3].send_window, sw3 - 300)
    assert_true(_is_closed(c, 3))
    _ = _frames(c.drain())


def test_response_on_an_unknown_stream_raises_and_queues_nothing() raises:
    var c = _server()
    with assert_raises():
        c.emit_response(99, Response(status=200, body=_bytes("x")))
    assert_equal(len(c.drain()), 0)


def test_body_of_exactly_max_frame_size_is_one_data_frame() raises:
    var c = _server()
    var body = _pattern(16384)
    c.emit_response(1, Response(status=200, body=body.copy()))
    var f = _frames(c.drain())
    assert_equal(len(f), 2)
    _ = _headers_at(f, 0, 1, False)
    _expect_data(f, 1, 1, _ES, body)


def test_body_one_over_max_frame_size_is_split() raises:
    var c = _server()
    var body = _pattern(16385)
    var cw = c.conn.send_window
    c.emit_response(1, Response(status=200, body=body.copy()))
    var f = _frames(c.drain())
    assert_equal(len(f), 4)
    _ = _headers_at(f, 0, 1, False)
    var first = List[UInt8]()
    first.extend(Span(body)[0:16384])
    var second = List[UInt8]()
    second.extend(Span(body)[16384:16385])
    _expect_data(f, 1, 1, 0, first)
    _expect_data(f, 2, 1, 0, second)
    _expect_data(f, 3, 1, _ES, List[UInt8]())
    assert_equal(c.conn.send_window, cw - 16385)
    assert_true(_is_closed(c, 1))


def test_body_equal_to_the_window_goes_out_whole() raises:
    var c = _server()
    _set_windows(c, 1, 50, 10)
    var body = _pattern(10)
    c.emit_response(1, Response(status=200, body=body.copy()))
    var f = _frames(c.drain())
    assert_equal(len(f), 2)
    _ = _headers_at(f, 0, 1, False)
    _expect_data(f, 1, 1, _ES, body)
    assert_equal(c.conn.send_window, 40)
    assert_equal(c.conn.streams[1].send_window, 0)


def test_body_one_over_the_window_parks_until_window_update() raises:
    var c = _server()
    _set_windows(c, 1, 10, 100)
    var body = _pattern(11, 3)
    var resp = Response(status=200, body=body.copy())
    resp.headers.set("X-Parked", "yes")
    c.emit_response(1, resp^)
    var f = _frames(c.drain())
    assert_equal(len(f), 2)
    var n = List[String]()
    var v = List[String]()
    n.append(":status")
    v.append("200")
    n.append("x-parked")
    v.append("yes")
    _assert_fields(_headers_at(f, 0, 1, False), n, v)
    var head = List[UInt8]()
    head.extend(Span(body)[0:10])
    _expect_data(f, 1, 1, 0, head)
    assert_false(_is_closed(c, 1))
    c.feed(Span[UInt8, _](_window_update(0, 100)))
    var g = _frames(c.drain())
    assert_equal(len(g), 2)
    var tail = List[UInt8]()
    tail.extend(Span(body)[10:11])
    _expect_data(g, 0, 1, 0, tail)
    _expect_data(g, 1, 1, _ES, List[UInt8]())
    assert_true(_is_closed(c, 1))
    assert_equal(c.conn.send_window, 99)


def test_parked_body_with_trailers_ends_on_the_trailing_headers() raises:
    """The gRPC shape over a window smaller than the body: data first,
    the trailers only once the whole body has gone out."""
    var c = _server()
    var body = _pattern(70000, 5)
    var resp = Response(status=200, body=body.copy())
    resp.headers.set("content-type", "application/grpc")
    resp.trailers.set("Grpc-Status", "0")
    c.emit_response(1, resp^)
    var f = _frames(c.drain())
    _ = _headers_at(f, 0, 1, False)
    var got = List[UInt8]()
    for i in range(1, len(f)):
        assert_equal(f[i].type, _DATA)
        assert_equal(f[i].flags, 0)
        assert_true(len(f[i].payload) <= 16384)
        got.extend(Span(f[i].payload))
    assert_equal(len(got), 65535)
    c.feed(Span[UInt8, _](_window_update(0, 10000)))
    c.feed(Span[UInt8, _](_window_update(1, 10000)))
    var g = _frames(c.drain())
    var k = 0
    while k < len(g) and g[k].type == _DATA:
        assert_equal(g[k].sid, 1)
        assert_equal(g[k].flags, 0)
        got.extend(Span(g[k].payload))
        k += 1
    _assert_bytes(got, body)
    assert_equal(len(g), k + 1)
    var tn = List[String]()
    var tv = List[String]()
    tn.append("grpc-status")
    tv.append("0")
    _assert_fields(_headers_at(g, k, 1, True), tn, tv)
    assert_true(_is_closed(c, 1))


# ── Outbox reuse ─────────────────────────────────────────────────────────


def test_bytes_queued_before_the_response_are_kept() raises:
    """The server's SETTINGS and SETTINGS ACK are still in the outbox
    when the response is queued; both survive, in order, ahead of it."""
    var c = Http2Connection()
    c.feed(Span[UInt8, _](_preface()))
    c.feed(Span[UInt8, _](_get(1)))
    var ids = c.take_completed_streams()
    assert_equal(len(ids), 1)
    _ = c.take_request(1)
    var body = _bytes("hello")
    c.emit_response(1, Response(status=200, body=body.copy()))
    var f = _frames(c.drain())
    assert_equal(len(f), 4)
    assert_equal(f[0].type, 0x4)
    assert_equal(f[0].flags, 0)
    assert_equal(f[1].type, 0x4)
    assert_equal(f[1].flags, 0x1)
    assert_equal(len(f[1].payload), 0)
    _ = _headers_at(f, 2, 1, False)
    _expect_data(f, 3, 1, _ES, body)


def test_two_responses_queued_before_one_drain_stay_in_order() raises:
    var c = _server(2)
    var long_body = _pattern(5000, 11)
    var r3 = Response(status=500, body=long_body.copy())
    r3.headers.set("X-Long-Header-Name-Only-On-Three", "v" * 400)
    r3.trailers.set("x-trailer-three", "t3")
    c.emit_response(3, r3^)
    var r1 = Response(status=201, body=_bytes("ok"))
    r1.headers.set("Location", "/r/1")
    c.emit_response(1, r1^)
    var f = _frames(c.drain())
    assert_equal(len(f), 5)
    var n3 = List[String]()
    var v3 = List[String]()
    n3.append(":status")
    v3.append("500")
    n3.append("x-long-header-name-only-on-three")
    v3.append("v" * 400)
    _assert_fields(_headers_at(f, 0, 3, False), n3, v3)
    _expect_data(f, 1, 3, 0, long_body)
    var tn = List[String]()
    var tv = List[String]()
    tn.append("x-trailer-three")
    tv.append("t3")
    _assert_fields(_headers_at(f, 2, 3, True), tn, tv)
    var n1 = List[String]()
    var v1 = List[String]()
    n1.append(":status")
    v1.append("201")
    n1.append("location")
    v1.append("/r/1")
    _assert_fields(_headers_at(f, 3, 1, False), n1, v1)
    _expect_data(f, 4, 1, _ES, _bytes("ok"))


def test_short_response_after_a_long_one_carries_no_stale_bytes() raises:
    var c = _server(2)
    var r1 = Response(status=200, body=_pattern(9000, 1))
    for i in range(40):
        r1.headers.append("X-Field-" + String(i), "value-" + String(i) * 20)
    r1.trailers.set("x-t", "long")
    c.emit_response(1, r1^)
    _ = _frames(c.drain())
    c.emit_response(3, Response(status=204))
    var out = c.drain()
    var f = _frames(out)
    assert_equal(len(f), 1)
    var n = List[String]()
    var v = List[String]()
    n.append(":status")
    v.append("204")
    _assert_fields(_headers_at(f, 0, 3, True), n, v)
    assert_equal(len(out), 9 + len(f[0].payload))


# ── Through the handler ──────────────────────────────────────────────────


@fieldwise_init
struct _HeaderHandler(Copyable, Handler):
    """Answers with mixed-case and hop-by-hop fields and a fixed body."""

    var size: Int

    def serve(self, req: Request) raises -> Response:
        var resp = Response(status=200, body=_pattern(self.size, 9))
        resp.headers.set("Content-Type", "application/octet-stream")
        resp.headers.set("X-Path", req.url)
        resp.headers.set("Connection", "keep-alive")
        resp.headers.set("Keep-Alive", "timeout=5")
        resp.headers.set("Cache-Control", "no-cache")
        return resp^


def test_handler_response_round_trips_over_h2c() raises:
    var client = H2cTestClient(_HeaderHandler(size=4096))
    var resp = client.get("/download")
    assert_equal(resp.status, 200)
    assert_equal(resp.headers.get("content-type"), "application/octet-stream")
    assert_equal(resp.headers.get("x-path"), "/download")
    assert_equal(resp.headers.get("cache-control"), "no-cache")
    assert_false(resp.headers.contains("connection"))
    assert_false(resp.headers.contains("keep-alive"))
    for i in range(len(resp.headers._keys)):
        var k = resp.headers._keys[i]
        assert_equal(k, k.lower())
    _assert_bytes(resp.body, _pattern(4096, 9))


# ── Properties ───────────────────────────────────────────────────────────


struct _Rng(Movable):
    var s: UInt64

    def __init__(out self, seed: UInt64):
        self.s = seed * 6364136223846793005 + 1442695040888963407

    def next(mut self, n: Int) -> Int:
        self.s = self.s * 6364136223846793005 + 1442695040888963407
        return Int((self.s >> 33) % UInt64(n))


comptime _TOKEN = "abcdefghijklmnopqrstuvwxyz0123456789-_.!#$%&'*+^`|~"


def _rand_name(mut r: _Rng, upper: Bool) -> String:
    var out = String("")
    var n = 1 + r.next(24)
    var t = String(_TOKEN)
    var tp = t.unsafe_ptr()
    for _ in range(n):
        var ch = Int(tp[unsafe_offset=r.next(t.byte_length())])
        if upper and ch >= 97 and ch <= 122 and r.next(2) == 0:
            ch -= 32
        out += chr(ch)
    return out^


def _rand_value(mut r: _Rng) -> String:
    var kind = r.next(10)
    var n = r.next(20)
    if kind == 0:
        return String("")
    if kind == 1:
        n = 120 + r.next(20)
    elif kind == 2:
        n = 250 + r.next(100)
    var out = String("")
    for _ in range(n):
        if r.next(40) == 0:
            out += "é"
        else:
            out += chr(32 + r.next(95))
    return out^


def _int_len(v: Int, prefix: Int) -> Int:
    var cap = (1 << prefix) - 1
    if v < cap:
        return 1
    var rest = v - cap
    var n = 2
    while rest >= 128:
        rest >>= 7
        n += 1
    return n


def _literal_bound(headers: List[HpackHeader], static: HpackStaticTable) -> Int:
    """Size of the block as literals without indexing, with the name
    taken from the static table when it is there."""
    var total = 0
    for i in range(len(headers)):
        var idx = 0
        for j in range(1, 62):
            if static[j].name == headers[i].name:
                idx = j
                break
        total += _int_len(idx, 4)
        if idx == 0:
            var nl = headers[i].name.byte_length()
            total += _int_len(nl, 7) + nl
        var vl = headers[i].value.byte_length()
        total += _int_len(vl, 7) + vl
    return total


def _rand_fields(mut r: _Rng, static: HpackStaticTable) -> List[HpackHeader]:
    var out = List[HpackHeader]()
    var count = r.next(16)
    for _ in range(count):
        var pick = r.next(4)
        if pick == 0:
            out.append(static[1 + r.next(61)].copy())
        elif pick == 1:
            out.append(HpackHeader(static[1 + r.next(61)].name, _rand_value(r)))
        else:
            out.append(HpackHeader(_rand_name(r, False), _rand_value(r)))
    return out^


def test_encoder_round_trips_random_field_lists() raises:
    """Seeded random field lists (static pairs, static names with other
    values, arbitrary names; values across the 7-bit length boundary)
    decode to the input with no dynamic-table use. Encoding is
    deterministic, field by field independent, never larger than the
    literal form with name indexing, and Huffman never makes it larger."""
    var static = HpackDecoder().static.copy()
    var r = _Rng(0x5EED)
    var raw = HpackEncoder()
    var huff = HpackEncoder()
    huff.allow_huffman = True
    for _ in range(150):
        var hs = _rand_fields(r, static)
        var a = raw.encode(Span[HpackHeader, _](hs))
        var b = raw.encode(Span[HpackHeader, _](hs))
        _assert_bytes(a, b)
        assert_true(len(a) <= _literal_bound(hs, static))
        var joined = List[UInt8]()
        for i in range(len(hs)):
            var one = List[HpackHeader]()
            one.append(hs[i].copy())
            joined.extend(Span(raw.encode(Span[HpackHeader, _](one))))
        _assert_bytes(a, joined)
        var h = huff.encode(Span[HpackHeader, _](hs))
        assert_true(len(h) <= len(a))
        _assert_decodes_to(a, hs)
        _assert_decodes_to(h, hs)


def _assert_decodes_to(block: List[UInt8], hs: List[HpackHeader]) raises:
    var got = _decode(block)
    assert_equal(len(got), len(hs))
    for i in range(len(hs)):
        assert_equal(got[i].name, hs[i].name)
        assert_equal(got[i].value, hs[i].value)


def test_status_pseudo_header_is_one_static_lookup_or_less() raises:
    """``:status`` never costs more than the name-indexed literal: one
    prefix byte, one length byte and three digits."""
    var enc = HpackEncoder()
    for status in range(100, 600):
        var hs = List[HpackHeader]()
        hs.append(HpackHeader(":status", String(status)))
        var b = enc.encode(Span[HpackHeader, _](hs))
        assert_true(len(b) >= 1 and len(b) <= 5)
        var got = _decode(b)
        assert_equal(len(got), 1)
        assert_equal(got[0].name, ":status")
        assert_equal(got[0].value, String(status))


def _is_hop(lk: String) -> Bool:
    return (
        lk == "connection"
        or lk == "transfer-encoding"
        or lk == "keep-alive"
        or lk == "proxy-connection"
        or lk == "upgrade"
    )


def test_emit_response_round_trips_random_responses() raises:
    """Seeded random responses (mixed-case names, hop-by-hop fields
    mixed in, bodies of 0 to 20000 bytes, optional trailers) several to
    a connection, drained together or one at a time: every frame,
    field and body byte matches what was asked for."""
    var static = HpackDecoder().static.copy()
    var r = _Rng(0xC0FFEE)
    for round in range(25):
        var streams = 1 + r.next(4)
        var c = _server(streams)
        var huffman = r.next(3) == 0
        c.conn.hpack_encoder.allow_huffman = huffman
        var drain_each = r.next(2) == 0
        var out = List[UInt8]()
        var want_n = List[List[String]]()
        var want_v = List[List[String]]()
        var want_tn = List[List[String]]()
        var want_tv = List[List[String]]()
        var bodies = List[List[UInt8]]()
        for s in range(streams):
            var sid = 2 * s + 1
            var status = 100 + r.next(500)
            var size = r.next(4) * r.next(5001)
            var body = _pattern(size, round * 7 + s)
            var resp = Response(status=status, body=body.copy())
            var n = List[String]()
            var v = List[String]()
            n.append(":status")
            v.append(String(status))
            for _ in range(r.next(10)):
                var name: String
                var hop = r.next(6)
                if hop == 0:
                    name = "Connection"
                elif hop == 1:
                    name = "UPGRADE"
                elif hop == 2:
                    name = static[1 + 14 + r.next(47)].name.upper()
                else:
                    name = _rand_name(r, True)
                var value = _rand_value(r)
                resp.headers.append(name, value)
                if not _is_hop(name.lower()):
                    n.append(name.lower())
                    v.append(value)
            var tn = List[String]()
            var tv = List[String]()
            if r.next(3) == 0:
                for _ in range(1 + r.next(3)):
                    var name = _rand_name(r, True)
                    var value = _rand_value(r)
                    resp.trailers.append(name, value)
                    tn.append(name.lower())
                    tv.append(value)
            var cw = c.conn.send_window
            c.emit_response(sid, resp^)
            assert_equal(c.conn.send_window, cw - size)
            assert_true(_is_closed(c, sid))
            want_n.append(n^)
            want_v.append(v^)
            want_tn.append(tn^)
            want_tv.append(tv^)
            bodies.append(body^)
            if drain_each:
                out.extend(Span(c.drain()))
        out.extend(Span(c.drain()))
        var f = _frames(out)
        var i = 0
        for s in range(streams):
            var sid = 2 * s + 1
            var has_body = len(bodies[s]) > 0
            var has_tr = len(want_tn[s]) > 0
            _assert_fields(
                _headers_at(f, i, sid, not has_body and not has_tr),
                want_n[s],
                want_v[s],
            )
            i += 1
            if has_body:
                _expect_data(f, i, sid, 0 if has_tr else _ES, bodies[s])
                i += 1
            if has_tr:
                _assert_fields(
                    _headers_at(f, i, sid, True), want_tn[s], want_tv[s]
                )
                i += 1
        assert_equal(i, len(f))


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
