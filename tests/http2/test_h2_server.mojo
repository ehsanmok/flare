"""End-to-end driver tests for ``flare.http2.server``.

Drives an :class:`Http2Connection` synchronously: feeds the RFC 9113
preface + a single GET request frame, takes the parsed
:class:`flare.http.Request`, builds a :class:`flare.http.Response`,
calls :meth:`emit_response`, and asserts the drain stream contains a
well-formed HEADERS [+ DATA] response frame.
"""

from std.testing import assert_equal, assert_false, assert_raises, assert_true

from flare.http import HeaderMap, Method, Request, Response
from flare.http2.frame import encode_frame_header_into, patch_frame_length
from flare.http2 import (
    Frame,
    FrameFlags,
    FrameType,
    Http2Config,
    Http2Connection,
    H2_PREFACE,
    HpackDecoder,
    HpackEncoder,
    HpackHeader,
    detect_h2c_upgrade,
    encode_frame,
    is_h2_alpn,
    parse_frame,
)


def _raw_preface() -> List[UInt8]:
    """Just the 24-octet client magic."""
    return List[UInt8](String(H2_PREFACE).as_bytes())


def _preface_bytes() -> List[UInt8]:
    """The magic followed by the empty SETTINGS frame RFC 9113 sec 3.4
    requires as the client's first frame."""
    var out = _raw_preface()
    var st = Frame()
    st.header.type = FrameType.SETTINGS()
    out.extend(Span[UInt8, _](encode_frame(st)))
    return out^


def _build_get_request_frame() raises -> List[UInt8]:
    var enc = HpackEncoder()
    var hdrs = List[HpackHeader]()
    hdrs.append(HpackHeader(":method", "GET"))
    hdrs.append(HpackHeader(":scheme", "https"))
    hdrs.append(HpackHeader(":path", "/api/users"))
    hdrs.append(HpackHeader(":authority", "example.com"))
    hdrs.append(HpackHeader("user-agent", "h2-test"))
    var f = Frame()
    f.header.type = FrameType.HEADERS()
    f.header.stream_id = 1
    f.header.flags = FrameFlags(
        FrameFlags.END_HEADERS() | FrameFlags.END_STREAM()
    )
    f.payload = enc.encode(Span[HpackHeader, _](hdrs))
    return encode_frame(f)


def test_long_lived_connection_keeps_a_bounded_stream_table() raises:
    """Closed streams are pruned as new ones open, so a connection that
    serves many requests does not keep every stream it ever saw."""
    var c = Http2Connection()
    c.feed(Span[UInt8, _](_preface_bytes()))
    _ = c.drain()
    var enc = HpackEncoder()
    var served = 0
    for i in range(600):
        var sid = 2 * i + 1
        var hdrs = List[HpackHeader]()
        hdrs.append(HpackHeader(":method", "GET"))
        hdrs.append(HpackHeader(":scheme", "http"))
        hdrs.append(HpackHeader(":path", "/" + String(i)))
        hdrs.append(HpackHeader(":authority", "example.com"))
        var f = Frame()
        f.header.type = FrameType.HEADERS()
        f.header.stream_id = sid
        f.header.flags = FrameFlags(
            FrameFlags.END_HEADERS() | FrameFlags.END_STREAM()
        )
        f.payload = enc.encode(Span[HpackHeader, _](hdrs))
        c.feed(Span[UInt8, _](encode_frame(f)))
        for id in c.take_completed_streams():
            var req = c.take_request(id)
            if req.url == "/" + String(i):
                served += 1
            c.emit_response(id, Response(status=204))
        _ = c.drain()
    assert_equal(served, 600)
    assert_true(len(c.conn.streams) <= 256)


def test_alpn_dispatch() raises:
    assert_true(is_h2_alpn("h2"))
    assert_false(is_h2_alpn("http/1.1"))
    assert_false(is_h2_alpn(""))


def test_h2c_upgrade_detection() raises:
    var h = HeaderMap()
    assert_false(detect_h2c_upgrade(h))
    h.set("Upgrade", "h2c")
    assert_false(detect_h2c_upgrade(h))
    h.set("HTTP2-Settings", "AAMAAABkAAQAoAAAAAIAAAAA")
    assert_true(detect_h2c_upgrade(h))
    var h2 = HeaderMap()
    h2.set("Upgrade", "websocket")
    h2.set("HTTP2-Settings", "AAMAAABkAAQAoAAAAAIAAAAA")
    assert_false(detect_h2c_upgrade(h2))


def test_preface_only_emits_settings() raises:
    var c = Http2Connection()
    c.feed(Span[UInt8, _](_preface_bytes()))
    var bytes = c.drain()
    assert_true(len(bytes) >= 9)
    var maybe = parse_frame(Span[UInt8, _](bytes))
    assert_true(Bool(maybe))
    var f = maybe.value().copy()
    assert_equal(Int(f.header.type.value), 0x4)  # SETTINGS


def test_bad_preface_goaways() raises:
    """RFC 9113 sec 3.4: a bad preface is answered with
    GOAWAY(PROTOCOL_ERROR) and a close, not a bare disconnect. Raising
    left the peer to time out with no idea why."""
    var c = Http2Connection()
    var bad = String("PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n")
    var bytes = List[UInt8](bad.as_bytes())
    c.feed(Span[UInt8, _](bytes))
    assert_true(c.conn.goaway_sent)
    var out = c.drain()
    var frames = _walk_frames(out)
    assert_true(len(frames) >= 1)
    var last = frames[len(frames) - 1].copy()
    assert_equal(Int(last.header.type.value), 0x7)  # GOAWAY
    assert_equal(Int(last.payload[7]), 0x1)  # PROTOCOL_ERROR


def test_request_round_trip() raises:
    var c = Http2Connection()
    c.feed(Span[UInt8, _](_preface_bytes()))
    var hf = _build_get_request_frame()
    c.feed(Span[UInt8, _](hf))
    var ids = c.take_completed_streams()
    assert_equal(len(ids), 1)
    assert_equal(ids[0], 1)

    var req = c.take_request(1)
    assert_equal(req.method, "GET")
    assert_equal(req.url, "/api/users")
    assert_equal(req.version, "HTTP/2")
    assert_equal(req.headers.get("host"), "example.com")
    assert_equal(req.headers.get("user-agent"), "h2-test")

    var resp = Response(status=200)
    resp.headers.set("Content-Type", "application/json")
    resp.body = List[UInt8](String('{"ok":true}').as_bytes())
    c.emit_response(1, resp^)

    var bytes = c.drain()
    # Initial SETTINGS and the ACK of the client's SETTINGS, then HEADERS,
    # then DATA.
    var frames = _walk_frames(bytes)
    assert_equal(len(frames), 4)
    assert_equal(Int(frames[0].header.type.value), 0x4)
    assert_equal(Int(frames[1].header.type.value), 0x4)
    assert_true(frames[1].header.flags.has(FrameFlags.ACK()))

    var headers_frame = frames[2].copy()
    assert_equal(Int(headers_frame.header.type.value), 0x1)
    assert_equal(headers_frame.header.stream_id, 1)
    assert_true(headers_frame.header.flags.has(FrameFlags.END_HEADERS()))
    assert_false(headers_frame.header.flags.has(FrameFlags.END_STREAM()))

    var data_frame = frames[3].copy()
    assert_equal(Int(data_frame.header.type.value), 0x0)
    assert_equal(data_frame.header.stream_id, 1)
    assert_true(data_frame.header.flags.has(FrameFlags.END_STREAM()))
    assert_equal(len(data_frame.payload), 11)


def _walk_frames(bytes: List[UInt8]) raises -> List[Frame]:
    """Parse every complete frame in ``bytes`` into a list."""
    var out = List[Frame]()
    var off = 0
    while off < len(bytes):
        var rest = List[UInt8](capacity=len(bytes) - off)
        for i in range(off, len(bytes)):
            rest.append(bytes[i])
        var m = parse_frame(Span[UInt8, _](rest))
        if not m:
            break
        var f = m.value().copy()
        off += 9 + f.header.length
        out.append(f^)
    return out^


def _drive_get(mut c: Http2Connection) raises -> Int:
    """Feed the preface + a GET on stream 1 and return the stream id."""
    c.feed(Span[UInt8, _](_preface_bytes()))
    c.feed(Span[UInt8, _](_build_get_request_frame()))
    _ = c.drain()  # discard preface SETTINGS
    var ids = c.take_completed_streams()
    return ids[0]


def _emit_matches_make_response(
    body: List[UInt8], var trailers: List[HpackHeader]
) raises:
    var hdrs = List[HpackHeader]()
    hdrs.append(HpackHeader("content-type", "text/plain"))
    hdrs.append(HpackHeader("set-cookie", "a=1"))
    hdrs.append(HpackHeader("set-cookie", "b=2"))
    hdrs.append(HpackHeader("x-custom", "v"))
    var resp = Response(status=201, body=body.copy())
    for i in range(len(hdrs)):
        resp.headers.append(hdrs[i].name, hdrs[i].value)
    for i in range(len(trailers)):
        resp.trailers.append(trailers[i].name, trailers[i].value)
    var c = Http2Connection()
    var sid = _drive_get(c)
    c.emit_response(sid, resp^)
    var got = c.drain()

    var ref_conn = Http2Connection()
    _ = _drive_get(ref_conn)
    var frames = ref_conn.conn.make_response_with_trailers(
        sid,
        201,
        Span[HpackHeader, _](hdrs),
        Span[UInt8, _](body),
        Span[HpackHeader, _](trailers),
    )
    var want = List[UInt8]()
    for i in range(len(frames)):
        want.extend(Span(encode_frame(frames[i])))
    assert_equal(len(got), len(want))
    for i in range(len(want)):
        assert_equal(got[i], want[i], "byte " + String(i))


def test_emit_response_bytes_match_make_response_with_trailers() raises:
    """The outbox path and the frame-list path produce the same bytes:
    no body, a body, and a body with trailers."""
    var body = List[UInt8]("hello".as_bytes())
    var trailers = List[HpackHeader]()
    trailers.append(HpackHeader("grpc-status", "0"))
    trailers.append(HpackHeader("grpc-message", "ok"))
    _emit_matches_make_response(List[UInt8](), List[HpackHeader]())
    _emit_matches_make_response(body, List[HpackHeader]())
    _emit_matches_make_response(body, trailers.copy())
    _emit_matches_make_response(List[UInt8](), trailers^)


def test_patch_frame_length_is_bounds_checked() raises:
    var out = List[UInt8]()
    out.append(UInt8(0xEE))
    encode_frame_header_into(FrameType.HEADERS(), FrameFlags(), 1, 0, out)
    patch_frame_length(out, 1, 0x123456)
    assert_equal(Int(out[0]), 0xEE)
    assert_equal(Int(out[1]), 0x12)
    assert_equal(Int(out[2]), 0x34)
    assert_equal(Int(out[3]), 0x56)
    with assert_raises():
        patch_frame_length(out, 2, 0)  # header would run past the end
    with assert_raises():
        patch_frame_length(out, -1, 0)
    with assert_raises():
        patch_frame_length(out, 1, 1 << 24)
    with assert_raises():
        patch_frame_length(out, 1, -1)
    assert_equal(Int(out[1]), 0x12)


def test_header_block_too_large_for_a_frame_raises_and_queues_nothing() raises:
    """A block of 2^24 bytes or more cannot be framed: the response
    raises and none of the half-written HEADERS frame is left queued,
    where it used to go out with a wrapped length."""
    var c = Http2Connection()
    var sid = _drive_get(c)
    var resp = Response(status=200)
    resp.headers.set("x-big", String("a") * (1 << 24))
    with assert_raises():
        c.emit_response(sid, resp^)
    assert_equal(len(c.drain()), 0)


def test_stream_response_incremental_frames() raises:
    """Incremental begin/queue/end emit HEADERS (no END_STREAM), DATA
    chunks, then trailing HEADERS(END_STREAM) carrying trailers."""
    var c = Http2Connection()
    var sid = _drive_get(c)
    var resp = Response(status=200)
    resp.headers.set("Content-Type", "text/plain")
    resp.trailers.set("grpc-status", "0")
    c.begin_stream_response(sid, resp^)
    _ = c.queue_stream_data(
        sid, Span[UInt8, _](List[UInt8](String("AB").as_bytes()))
    )
    _ = c.queue_stream_data(
        sid, Span[UInt8, _](List[UInt8](String("CDE").as_bytes()))
    )
    var tk = List[String]()
    tk.append("grpc-status")
    var tv = List[String]()
    tv.append("0")
    c.end_stream_response(sid, tk, tv)

    var frames = _walk_frames(c.drain())
    assert_equal(len(frames), 4)
    # Leading HEADERS: END_HEADERS, not END_STREAM.
    assert_equal(Int(frames[0].header.type.value), 0x1)
    assert_true(frames[0].header.flags.has(FrameFlags.END_HEADERS()))
    assert_false(frames[0].header.flags.has(FrameFlags.END_STREAM()))
    # Two DATA frames, neither END_STREAM.
    assert_equal(Int(frames[1].header.type.value), 0x0)
    assert_equal(len(frames[1].payload), 2)
    assert_false(frames[1].header.flags.has(FrameFlags.END_STREAM()))
    assert_equal(Int(frames[2].header.type.value), 0x0)
    assert_equal(len(frames[2].payload), 3)
    # Trailing HEADERS: END_STREAM closes the stream.
    assert_equal(Int(frames[3].header.type.value), 0x1)
    assert_true(frames[3].header.flags.has(FrameFlags.END_STREAM()))


def test_stream_response_no_trailers_ends_with_empty_data() raises:
    """Without trailers the stream closes on an empty DATA(END_STREAM)."""
    var c = Http2Connection()
    var sid = _drive_get(c)
    var resp = Response(status=200)
    c.begin_stream_response(sid, resp^)
    _ = c.queue_stream_data(
        sid, Span[UInt8, _](List[UInt8](String("x").as_bytes()))
    )
    c.end_stream_response(sid, List[String](), List[String]())

    var frames = _walk_frames(c.drain())
    assert_equal(len(frames), 3)
    assert_equal(Int(frames[2].header.type.value), 0x0)  # DATA
    assert_equal(len(frames[2].payload), 0)
    assert_true(frames[2].header.flags.has(FrameFlags.END_STREAM()))


def test_stream_data_bounded_by_send_window() raises:
    """The queue_stream_data path sends only up to the send window and
    reports the consumed byte count so the caller can stash the tail."""
    var c = Http2Connection()
    var sid = _drive_get(c)
    # Shrink the per-stream + connection send windows to 3 bytes.
    c.conn.send_window = 3
    var s = c.conn.streams[sid].copy()
    s.send_window = 3
    c.conn.streams[sid] = s^
    var resp = Response(status=200)
    c.begin_stream_response(sid, resp^)
    var big = List[UInt8](String("HELLO").as_bytes())
    var n = c.queue_stream_data(sid, Span[UInt8, _](big))
    assert_equal(n, 3)  # only the window's worth went out
    var n2 = c.queue_stream_data(sid, Span[UInt8, _](big))
    assert_equal(n2, 0)  # window now exhausted


def test_partial_feed_buffers_frames() raises:
    """A frame split across two ``feed`` calls must be parsed exactly once."""
    var c = Http2Connection()
    c.feed(Span[UInt8, _](_preface_bytes()))
    var hf = _build_get_request_frame()
    var first = List[UInt8](capacity=5)
    for i in range(5):
        first.append(hf[i])
    var second = List[UInt8](capacity=len(hf) - 5)
    for i in range(5, len(hf)):
        second.append(hf[i])
    c.feed(Span[UInt8, _](first))
    var ids = c.take_completed_streams()
    assert_equal(len(ids), 0)
    c.feed(Span[UInt8, _](second))
    var ids2 = c.take_completed_streams()
    assert_equal(len(ids2), 1)


def test_repeated_fields_and_cookie_crumbs_survive() raises:
    """Browsers split cookies into one field per crumb (RFC 9113 sec
    8.2.3); take_request used ``set`` and kept only the last one."""
    var c = Http2Connection()
    c.feed(Span[UInt8, _](_preface_bytes()))
    var enc = HpackEncoder()
    var hdrs = List[HpackHeader]()
    hdrs.append(HpackHeader(":method", "GET"))
    hdrs.append(HpackHeader(":scheme", "https"))
    hdrs.append(HpackHeader(":path", "/"))
    hdrs.append(HpackHeader(":authority", "example.com"))
    hdrs.append(HpackHeader("cookie", "a=1"))
    hdrs.append(HpackHeader("x-a", "one"))
    hdrs.append(HpackHeader("cookie", "b=2"))
    hdrs.append(HpackHeader("x-a", "two"))
    var f = Frame()
    f.header.type = FrameType.HEADERS()
    f.header.stream_id = 1
    f.header.flags = FrameFlags(
        FrameFlags.END_HEADERS() | FrameFlags.END_STREAM()
    )
    f.payload = enc.encode(Span[HpackHeader, _](hdrs))
    c.feed(Span[UInt8, _](encode_frame(f)))
    var ready = c.take_completed_streams()
    assert_equal(len(ready), 1)
    var req = c.take_request(1)
    assert_equal(req.headers.get("cookie"), "a=1; b=2")
    assert_equal(len(req.headers.get_all("x-a")), 2)
    var jar = req.cookies()
    assert_equal(jar.get("a"), "1")
    assert_equal(jar.get("b"), "2")


def _raw_headers_frame(sid: Int, block: List[UInt8]) -> List[UInt8]:
    var f = Frame()
    f.header.type = FrameType.HEADERS()
    f.header.stream_id = sid
    f.header.flags = FrameFlags(
        FrameFlags.END_HEADERS() | FrameFlags.END_STREAM()
    )
    f.payload = block.copy()
    return encode_frame(f)


def _get_block(tail: List[UInt8]) -> List[UInt8]:
    """``GET http /`` as indexed static fields, followed by ``tail``."""
    var b = List[UInt8]()
    b.append(0x82)
    b.append(0x86)
    b.append(0x84)
    for x in tail:
        b.append(x)
    return b^


def _insert_xa_b() -> List[UInt8]:
    """Literal with incremental indexing, new name: ``x-a: b``."""
    var t = List[UInt8]()
    t.append(0x40)
    t.append(0x03)
    t.append(UInt8(ord("x")))
    t.append(UInt8(ord("-")))
    t.append(UInt8(ord("a")))
    t.append(0x01)
    t.append(UInt8(ord("b")))
    return t^


def _goaway_code(bytes: List[UInt8]) raises -> Int:
    for f in _walk_frames(bytes):
        if f.header.type.value == 7:
            return (
                (Int(f.payload[4]) << 24)
                | (Int(f.payload[5]) << 16)
                | (Int(f.payload[6]) << 8)
                | Int(f.payload[7])
            )
    return -1


def _stream_has(
    c: Http2Connection, sid: Int, name: String, value: String
) raises -> Bool:
    if sid not in c.conn.streams:
        return False
    for h in c.conn.streams[sid].headers:
        if h.name == name and h.value == value:
            return True
    return False


def test_egress_frames_follow_the_peers_max_frame_size() raises:
    """A server that advertises 32 KiB frames still sends no DATA frame
    over the 16 KiB a peer that never raised SETTINGS_MAX_FRAME_SIZE
    accepts (RFC 9113 sec 4.2), and still accepts 32 KiB itself."""
    var cfg = Http2Config()
    cfg.max_frame_size = 32768
    var c = Http2Connection.with_config(cfg^)
    assert_equal(c.conn.local_max_frame_size, 32768)
    var sid = _drive_get(c)
    var resp = Response(status=200)
    resp.body = List[UInt8](length=20000, fill=UInt8(120))
    c.emit_response(sid, resp^)
    var data = 0
    for f in _walk_frames(c.drain()):
        if f.header.type.value == FrameType.DATA().value:
            assert_true(f.header.length <= 16384)
            data += f.header.length
    var pending = 0
    if sid in c.pending_body:
        pending = len(c.pending_body[sid]) - c.pending_pos[sid]
    assert_equal(data + pending, 20000)


def _small_table_server() raises -> Http2Connection:
    var cfg = Http2Config()
    cfg.header_table_size = 0
    var c = Http2Connection.with_config(cfg^)
    c.feed(Span[UInt8, _](_preface_bytes()))
    return c^


def test_reduced_table_size_applies_only_after_the_peers_size_update() raises:
    """HPACK-03: we advertise SETTINGS_HEADER_TABLE_SIZE = 0, but the peer's
    encoder keeps its 4096-octet table until it has seen the SETTINGS and
    sent a size update (RFC 7541 sec 4.2). Shrinking our decoder at
    construction discarded the first insert, so the peer's next index was
    out of range and a legal connection died with COMPRESSION_ERROR."""
    var c = _small_table_server()
    # We still tell the peer 0, so its encoder will shrink and signal it.
    var first = _walk_frames(c.drain())
    var advertised = False
    for f in first:
        if f.header.type.value == 4 and len(f.payload) >= 6:
            if Int(f.payload[0]) == 0 and Int(f.payload[1]) == 1:
                advertised = True
    assert_true(advertised)
    # Before the peer has applied it: insert on stream 1, index on stream 3.
    c.feed(Span[UInt8, _](_raw_headers_frame(1, _get_block(_insert_xa_b()))))
    var idx = List[UInt8]()
    idx.append(UInt8(0x80 | 62))
    c.feed(Span[UInt8, _](_raw_headers_frame(3, _get_block(idx))))
    assert_equal(_goaway_code(c.drain()), -1)
    assert_true(_stream_has(c, 3, "x-a", "b"))


def test_peer_size_update_to_the_advertised_size_is_honoured() raises:
    """After the peer's size update to 0 the table is empty and capped at the
    advertised size: the earlier entry is gone and a larger update is a
    COMPRESSION_ERROR."""
    var c = _small_table_server()
    c.feed(Span[UInt8, _](_raw_headers_frame(1, _get_block(_insert_xa_b()))))
    var upd = List[UInt8]()
    upd.append(0x20)  # dynamic table size update to 0
    upd.append(0x82)
    upd.append(0x86)
    upd.append(0x84)
    upd.append(UInt8(0x80 | 62))  # nothing left to index
    _ = c.drain()
    c.feed(Span[UInt8, _](_raw_headers_frame(3, upd)))
    assert_equal(_goaway_code(c.drain()), 9)  # COMPRESSION_ERROR

    var c2 = _small_table_server()
    var big = List[UInt8]()
    big.append(0x3F)  # size update, prefix 31 saturated
    big.append(0x01)  # 31 + 1 = 32 > advertised 0
    big.append(0x82)
    big.append(0x86)
    big.append(0x84)
    _ = c2.drain()
    c2.feed(Span[UInt8, _](_raw_headers_frame(1, big)))
    assert_equal(_goaway_code(c2.drain()), 9)


def _first_frame_verdict(ty: FrameType, flags: UInt8, n: Int) raises -> Int:
    """GOAWAY code the server answers when ``ty`` is the first frame after the
    preface, or -1 when it does not send a GOAWAY."""
    var c = Http2Connection()
    c.feed(Span[UInt8, _](_raw_preface()))
    _ = c.drain()
    var f = Frame()
    f.header.type = ty.copy()
    f.header.flags = FrameFlags(flags)
    f.header.stream_id = 0
    f.payload = List[UInt8](length=n, fill=UInt8(0))
    f.header.length = n
    c.feed(Span[UInt8, _](encode_frame(f)))
    return _goaway_code(c.drain())


def test_first_frame_after_the_preface_must_be_settings() raises:
    """H2-08: the client preface "MUST be followed by a SETTINGS frame"
    (RFC 9113 sec 3.4). Any other first frame, a PING, a SETTINGS ACK or a
    WINDOW_UPDATE, is GOAWAY(PROTOCOL_ERROR), and nothing is answered
    before it (no PING ACK)."""
    assert_equal(_first_frame_verdict(FrameType.PING(), UInt8(0), 8), 1)
    assert_equal(
        _first_frame_verdict(FrameType.SETTINGS(), FrameFlags.ACK(), 0), 1
    )
    assert_equal(
        _first_frame_verdict(FrameType.WINDOW_UPDATE(), UInt8(0), 4), 1
    )
    # No PING ACK went out.
    var c = Http2Connection()
    c.feed(Span[UInt8, _](_raw_preface()))
    _ = c.drain()
    var ping = Frame()
    ping.header.type = FrameType.PING()
    ping.payload = List[UInt8](length=8, fill=UInt8(0))
    ping.header.length = 8
    c.feed(Span[UInt8, _](encode_frame(ping)))
    for f in _walk_frames(c.drain()):
        assert_false(f.header.type.value == 6, "PING answered before SETTINGS")


def test_settings_first_then_other_frames_are_served() raises:
    """H2-08: an (empty) SETTINGS first, then PING, is fine; and so is a
    SETTINGS with content."""
    var c = Http2Connection()
    c.feed(Span[UInt8, _](_raw_preface()))
    _ = c.drain()
    var st = Frame()
    st.header.type = FrameType.SETTINGS()
    c.feed(Span[UInt8, _](encode_frame(st)))
    var ping = Frame()
    ping.header.type = FrameType.PING()
    ping.payload = List[UInt8](length=8, fill=UInt8(0))
    ping.header.length = 8
    c.feed(Span[UInt8, _](encode_frame(ping)))
    var out = c.drain()
    assert_equal(_goaway_code(out), -1)
    var acked = False
    for f in _walk_frames(out):
        if f.header.type.value == 6 and (f.header.flags.bits & 1) != 0:
            acked = True
    assert_true(acked)


def _post_frame(sid: Int) -> List[UInt8]:
    """HEADERS for ``POST http /`` (static fields) with no END_STREAM."""
    var f = Frame()
    f.header.type = FrameType.HEADERS()
    f.header.stream_id = sid
    f.header.flags = FrameFlags(FrameFlags.END_HEADERS())
    f.payload = [UInt8(0x83), UInt8(0x86), UInt8(0x84)]
    return encode_frame(f)


def _data_bytes(sid: Int, n: Int, end_stream: Bool) -> List[UInt8]:
    var f = Frame()
    f.header.type = FrameType.DATA()
    f.header.stream_id = sid
    if end_stream:
        f.header.flags = FrameFlags(FrameFlags.END_STREAM())
    f.payload = List[UInt8](length=n, fill=UInt8(0x61))
    return encode_frame(f)


def _window_updates(bytes: List[UInt8]) raises -> List[Frame]:
    var out = List[Frame]()
    for f in _walk_frames(bytes):
        if f.header.type.value == FrameType.WINDOW_UPDATE().value:
            out.append(f.copy())
    return out^


def _increment(f: Frame) -> Int:
    return (
        (Int(f.payload[0]) << 24)
        | (Int(f.payload[1]) << 16)
        | (Int(f.payload[2]) << 8)
        | Int(f.payload[3])
    ) & 0x7FFFFFFF


def _ready_server() raises -> Http2Connection:
    var c = Http2Connection()
    c.feed(Span[UInt8, _](_preface_bytes()))
    _ = c.drain()
    return c^


def test_a_request_body_in_one_frame_draws_one_window_update() raises:
    """HEADERS plus one END_STREAM DATA frame: no stream WINDOW_UPDATE
    (the peer has ended the stream) and one connection WINDOW_UPDATE
    carrying the body's length."""
    var c = _ready_server()
    var batch = _post_frame(1)
    batch.extend(Span[UInt8, _](_data_bytes(1, 11, True)))
    c.feed(Span[UInt8, _](batch))
    var wu = _window_updates(c.drain())
    assert_equal(len(wu), 1)
    assert_equal(wu[0].header.stream_id, 0)
    assert_equal(_increment(wu[0]), 11)
    assert_equal(c.conn.recv_window, 65535)
    assert_equal(c.conn.withheld_conn_credit, 0)


def test_one_read_of_several_bodies_draws_one_window_update() raises:
    """Three POSTs in one read: one connection WINDOW_UPDATE with the sum
    of their bodies, and none for the streams."""
    var c = _ready_server()
    var batch = List[UInt8]()
    for i in range(3):
        var sid = 1 + 2 * i
        batch.extend(Span[UInt8, _](_post_frame(sid)))
        batch.extend(Span[UInt8, _](_data_bytes(sid, 100 * (i + 1), True)))
    c.feed(Span[UInt8, _](batch))
    var wu = _window_updates(c.drain())
    assert_equal(len(wu), 1)
    assert_equal(wu[0].header.stream_id, 0)
    assert_equal(_increment(wu[0]), 600)
    assert_equal(len(c.take_completed_streams()), 3)


def test_a_read_without_data_octets_writes_no_window_update() raises:
    """A read carrying only HEADERS, or an empty END_STREAM DATA frame,
    consumes no window and writes no WINDOW_UPDATE."""
    var c = _ready_server()
    c.feed(Span[UInt8, _](_post_frame(1)))
    assert_equal(len(_window_updates(c.drain())), 0)
    c.feed(Span[UInt8, _](_data_bytes(1, 0, True)))
    assert_equal(len(_window_updates(c.drain())), 0)
    assert_equal(len(c.take_completed_streams()), 1)


def test_a_read_ending_in_a_connection_error_returns_no_credit() raises:
    """DATA, then DATA on stream 0 (a connection error) in one read: the
    GOAWAY is the last frame and no WINDOW_UPDATE is written for a
    connection that is ending."""
    var c = _ready_server()
    var batch = _post_frame(1)
    batch.extend(Span[UInt8, _](_data_bytes(1, 1000, False)))
    batch.extend(Span[UInt8, _](_data_bytes(0, 10, False)))
    c.feed(Span[UInt8, _](batch))
    var out = c.drain()
    var fs = _walk_frames(out)
    assert_equal(Int(fs[len(fs) - 1].header.type.value), 0x7)
    for f in fs:
        if f.header.type.value == FrameType.WINDOW_UPDATE().value:
            assert_true(f.header.stream_id != 0, "connection credit sent")


def _get_frame(sid: Int) raises -> List[UInt8]:
    var enc = HpackEncoder()
    var hdrs = List[HpackHeader]()
    hdrs.append(HpackHeader(":method", "GET"))
    hdrs.append(HpackHeader(":scheme", "https"))
    hdrs.append(HpackHeader(":path", "/ok"))
    hdrs.append(HpackHeader(":authority", "example.com"))
    var f = Frame()
    f.header.type = FrameType.HEADERS()
    f.header.stream_id = sid
    f.header.flags = FrameFlags(
        FrameFlags.END_HEADERS() | FrameFlags.END_STREAM()
    )
    f.payload = enc.encode(Span[HpackHeader, _](hdrs))
    return encode_frame(f)


def _settings_table_size_frame(sz: Int) -> List[UInt8]:
    var f = Frame()
    f.header.type = FrameType.SETTINGS()
    f.payload.append(UInt8(0x00))
    f.payload.append(UInt8(0x01))
    f.payload.append(UInt8((sz >> 24) & 0xFF))
    f.payload.append(UInt8((sz >> 16) & 0xFF))
    f.payload.append(UInt8((sz >> 8) & 0xFF))
    f.payload.append(UInt8(sz & 0xFF))
    return encode_frame(f)


def test_emit_response_fast_dynamic_table_reuse() raises:
    """Repeated fast 200 responses index repeatable headers and emit 2-byte
    indexed HEADERS blocks on stream 3+."""
    var c = _ready_server()
    var dec = HpackDecoder()

    c.feed(Span[UInt8, _](_get_frame(1)))
    var r1 = Response(200, "OK", List[UInt8]("hi".as_bytes()))
    r1.headers.set("content-type", "text/plain")
    c.emit_response_fast(1, r1^)
    var fs1 = _walk_frames(c.drain())
    assert_equal(len(fs1), 2)
    var h1 = dec.decode(Span[UInt8, _](fs1[0].payload))
    assert_equal(len(h1), 2)
    assert_equal(h1[0].name, ":status")
    assert_equal(h1[0].value, "200")
    assert_equal(h1[1].name, "content-type")
    assert_equal(h1[1].value, "text/plain")

    c.feed(Span[UInt8, _](_get_frame(3)))
    var r2 = Response(200, "OK", List[UInt8]("yo".as_bytes()))
    r2.headers.set("content-type", "text/plain")
    c.emit_response_fast(3, r2^)
    var fs2 = _walk_frames(c.drain())
    assert_equal(len(fs2), 2)
    # 0x88 (:status 200) + 0xBE (dyn index 62: content-type: text/plain)
    assert_equal(len(fs2[0].payload), 2)
    var h2 = dec.decode(Span[UInt8, _](fs2[0].payload))
    assert_equal(len(h2), 2)
    assert_equal(h2[1].name, "content-type")
    assert_equal(h2[1].value, "text/plain")


def test_emit_response_fast_grpc_dynamic_headers_and_trailer() raises:
    """Repeated gRPC OK responses index content-type and grpc-status: 0,
    compressing response HEADERS to 2 bytes and TRAILERS to 1 byte."""
    var c = _ready_server()
    var dec = HpackDecoder()

    for sid_idx in range(2):
        var sid = 1 + sid_idx * 2
        c.feed(Span[UInt8, _](_get_frame(sid)))
        var r = Response(200, "OK", List[UInt8]("12345".as_bytes()))
        r.headers.set("content-type", "application/grpc")
        r.trailers.set("grpc-status", "0")
        c.emit_response_fast(sid, r^)
        var fs = _walk_frames(c.drain())
        assert_equal(len(fs), 3)
        if sid == 3:
            assert_equal(len(fs[0].payload), 2)
            assert_equal(len(fs[2].payload), 1)
        var hs = dec.decode(Span[UInt8, _](fs[0].payload))
        assert_equal(hs[0].value, "200")
        assert_equal(hs[1].name, "content-type")
        assert_equal(hs[1].value, "application/grpc")
        var ts = dec.decode(Span[UInt8, _](fs[2].payload))
        assert_equal(len(ts), 1)
        assert_equal(ts[0].name, "grpc-status")
        assert_equal(ts[0].value, "0")


def test_emit_response_fast_respects_zero_peer_table_size() raises:
    """When the peer advertises SETTINGS_HEADER_TABLE_SIZE=0, the fast encoder
    never inserts dynamic entries and a 0-sized peer decoder decodes cleanly."""
    var c = Http2Connection()
    var pref = _raw_preface()
    pref.extend(Span[UInt8, _](_settings_table_size_frame(0)))
    c.feed(Span[UInt8, _](pref))
    _ = c.drain()

    var dec = HpackDecoder()
    dec.settings_max_size = 0
    dec.max_size = 0

    for sid_idx in range(2):
        var sid = 1 + sid_idx * 2
        c.feed(Span[UInt8, _](_get_frame(sid)))
        var r = Response(200, "OK", List[UInt8]("ok".as_bytes()))
        r.headers.set("content-type", "text/plain")
        c.emit_response_fast(sid, r^)
        var fs = _walk_frames(c.drain())
        var hs = dec.decode(Span[UInt8, _](fs[0].payload))
        assert_equal(hs[1].name, "content-type")
        assert_equal(hs[1].value, "text/plain")
        assert_equal(len(dec.dynamic), 0)


def test_emit_response_fast_mid_conn_table_shrink_emits_size_update() raises:
    """Mid-connection peer SETTINGS_HEADER_TABLE_SIZE shrink -> 0 -> 4096 emits
    RFC 7541 §6.3 dynamic table size updates and keeps the decoder in sync."""
    var c = _ready_server()
    var dec = HpackDecoder()

    # Stream 1 inserts content-type: text/plain.
    c.feed(Span[UInt8, _](_get_frame(1)))
    var r1 = Response(200, "OK", List[UInt8]("a".as_bytes()))
    r1.headers.set("content-type", "text/plain")
    c.emit_response_fast(1, r1^)
    var fs1 = _walk_frames(c.drain())
    _ = dec.decode(Span[UInt8, _](fs1[0].payload))
    assert_equal(len(dec.dynamic), 1)

    # Peer shrinks table cap to 0, then restores to 4096 before next response.
    c.feed(Span[UInt8, _](_settings_table_size_frame(0)))
    dec.settings_max_size = 0
    _ = c.drain()
    c.feed(Span[UInt8, _](_settings_table_size_frame(4096)))
    dec.settings_max_size = 4096
    _ = c.drain()

    # Stream 3 must carry size update 0 (then 4096) and stay synced.
    c.feed(Span[UInt8, _](_get_frame(3)))
    var r3 = Response(200, "OK", List[UInt8]("b".as_bytes()))
    r3.headers.set("content-type", "text/plain")
    c.emit_response_fast(3, r3^)
    var fs3 = _walk_frames(c.drain())
    var h3 = dec.decode(Span[UInt8, _](fs3[0].payload))
    assert_equal(h3[1].name, "content-type")
    assert_equal(h3[1].value, "text/plain")
    assert_equal(len(dec.dynamic), 0)

    # Stream 5 re-inserts and stream 7 hits the restored dynamic table.
    for sid_idx in range(2):
        var sid = 5 + sid_idx * 2
        c.feed(Span[UInt8, _](_get_frame(sid)))
        var r = Response(200, "OK", List[UInt8]("c".as_bytes()))
        r.headers.set("content-type", "text/plain")
        c.emit_response_fast(sid, r^)
        var fs = _walk_frames(c.drain())
        var h = dec.decode(Span[UInt8, _](fs[0].payload))
        assert_equal(h[1].value, "text/plain")
        if sid == 7:
            assert_equal(len(fs[0].payload), 2)


def test_emit_response_fast_multi_header_index_shift_and_non_indexable() raises:
    """Inserting header 0 in a multi-header response shifts existing dynamic
    indices for header 1; non-indexable headers (content-length, etag) never
    churn the table."""
    var c = _ready_server()
    var dec = HpackDecoder()

    # Stream 1 inserts cache-control: max-age=60 at dyn idx 0 (62).
    c.feed(Span[UInt8, _](_get_frame(1)))
    var r1 = Response(200, "OK", List[UInt8]("x".as_bytes()))
    r1.headers.set("cache-control", "max-age=60")
    r1.headers.set("content-length", "1")
    r1.headers.set("etag", '"abc"')
    c.emit_response_fast(1, r1^)
    var fs1 = _walk_frames(c.drain())
    var h1 = dec.decode(Span[UInt8, _](fs1[0].payload))
    assert_equal(len(h1), 4)
    assert_equal(len(dec.dynamic), 1)

    # Stream 3 inserts content-type (header 0) BEFORE referencing cache-control
    # (header 1, now shifted from 62 -> 63!).
    c.feed(Span[UInt8, _](_get_frame(3)))
    var r3 = Response(200, "OK", List[UInt8]("xy".as_bytes()))
    r3.headers.set("content-type", "application/json")
    r3.headers.set("cache-control", "max-age=60")
    r3.headers.set("content-length", "2")
    c.emit_response_fast(3, r3^)
    var fs3 = _walk_frames(c.drain())
    var h3 = dec.decode(Span[UInt8, _](fs3[0].payload))
    assert_equal(len(h3), 4)
    assert_equal(h3[1].name, "content-type")
    assert_equal(h3[1].value, "application/json")
    assert_equal(h3[2].name, "cache-control")
    assert_equal(h3[2].value, "max-age=60")
    assert_equal(h3[3].name, "content-length")
    assert_equal(h3[3].value, "2")
    assert_equal(len(dec.dynamic), 2)


def main() raises:
    test_a_request_body_in_one_frame_draws_one_window_update()
    test_one_read_of_several_bodies_draws_one_window_update()
    test_a_read_without_data_octets_writes_no_window_update()
    test_a_read_ending_in_a_connection_error_returns_no_credit()
    test_emit_response_fast_dynamic_table_reuse()
    test_emit_response_fast_grpc_dynamic_headers_and_trailer()
    test_emit_response_fast_respects_zero_peer_table_size()
    test_emit_response_fast_mid_conn_table_shrink_emits_size_update()
    test_emit_response_fast_multi_header_index_shift_and_non_indexable()
    test_alpn_dispatch()
    test_h2c_upgrade_detection()
    test_preface_only_emits_settings()
    test_bad_preface_goaways()
    test_request_round_trip()
    test_stream_response_incremental_frames()
    test_stream_response_no_trailers_ends_with_empty_data()
    test_stream_data_bounded_by_send_window()
    test_partial_feed_buffers_frames()
    test_repeated_fields_and_cookie_crumbs_survive()
    test_reduced_table_size_applies_only_after_the_peers_size_update()
    test_peer_size_update_to_the_advertised_size_is_honoured()
    test_first_frame_after_the_preface_must_be_settings()
    test_settings_first_then_other_frames_are_served()
    test_egress_frames_follow_the_peers_max_frame_size()
    test_long_lived_connection_keeps_a_bounded_stream_table()
    test_emit_response_bytes_match_make_response_with_trailers()
    test_patch_frame_length_is_bounds_checked()
    test_header_block_too_large_for_a_frame_raises_and_queues_nothing()
    print("test_h2_server: 28 passed")
