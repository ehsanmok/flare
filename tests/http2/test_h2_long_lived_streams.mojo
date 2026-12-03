"""Stream handling on a long-lived HTTP/2 server connection.

Client stream ids only grow (RFC 9113 sec 5.1.1), so a connection that
serves thousands of requests reaches ids far past the first few
hundred, and streams whose ids are equal modulo 256 or 512 are open at
the same time. These tests drive :class:`Http2Connection` through that
range and pin what the peer sees: each request is routed to its own
stream with its own body, responses carry the right stream id, the
concurrency limit is exact, and late frames on finished streams
(retained or already pruned) get the same treatment as on a young
connection.
"""

from std.testing import assert_equal, assert_false, assert_true

from flare.http import Response
from flare.http2 import (
    Frame,
    FrameFlags,
    FrameType,
    Http2Config,
    Http2Connection,
    H2_PREFACE,
    HpackEncoder,
    HpackHeader,
    encode_frame,
    parse_frame,
)


comptime _LONG = 700
"""Streams served before the late-frame checks: ids up to 1399, well past
the first 256."""


def _preface() -> List[UInt8]:
    var out = List[UInt8](String(H2_PREFACE).as_bytes())
    var st = Frame()
    st.header.type = FrameType.SETTINGS()
    out.extend(Span[UInt8, _](encode_frame(st)))
    return out^


def _headers(
    mut enc: HpackEncoder, sid: Int, method: String, path: String, end: Bool
) raises -> List[UInt8]:
    var hdrs = List[HpackHeader]()
    hdrs.append(HpackHeader(":method", method))
    hdrs.append(HpackHeader(":scheme", "http"))
    hdrs.append(HpackHeader(":path", path))
    hdrs.append(HpackHeader(":authority", "example.com"))
    var f = Frame()
    f.header.type = FrameType.HEADERS()
    f.header.stream_id = sid
    var flags = FrameFlags.END_HEADERS()
    if end:
        flags = flags | FrameFlags.END_STREAM()
    f.header.flags = FrameFlags(flags)
    f.payload = enc.encode(Span[HpackHeader, _](hdrs))
    return encode_frame(f)


def _data(sid: Int, body: String, end: Bool) -> List[UInt8]:
    var f = Frame()
    f.header.type = FrameType.DATA()
    f.header.stream_id = sid
    f.header.flags = FrameFlags(FrameFlags.END_STREAM() if end else UInt8(0))
    f.payload = List[UInt8](body.as_bytes())
    return encode_frame(f)


def _rst(sid: Int, code: Int) -> List[UInt8]:
    var f = Frame()
    f.header.type = FrameType.RST_STREAM()
    f.header.stream_id = sid
    f.payload.append(UInt8((code >> 24) & 0xFF))
    f.payload.append(UInt8((code >> 16) & 0xFF))
    f.payload.append(UInt8((code >> 8) & 0xFF))
    f.payload.append(UInt8(code & 0xFF))
    return encode_frame(f)


def _window_update(sid: Int, inc: Int) -> List[UInt8]:
    var f = Frame()
    f.header.type = FrameType.WINDOW_UPDATE()
    f.header.stream_id = sid
    f.payload.append(UInt8((inc >> 24) & 0x7F))
    f.payload.append(UInt8((inc >> 16) & 0xFF))
    f.payload.append(UInt8((inc >> 8) & 0xFF))
    f.payload.append(UInt8(inc & 0xFF))
    return encode_frame(f)


def _frames(bytes: List[UInt8]) raises -> List[Frame]:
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


def _code(f: Frame) -> Int:
    """Error code of a RST_STREAM (offset 0) or GOAWAY (offset 4)."""
    var o = 4 if Int(f.header.type.value) == 0x7 else 0
    return (
        (Int(f.payload[o]) << 24)
        | (Int(f.payload[o + 1]) << 16)
        | (Int(f.payload[o + 2]) << 8)
        | Int(f.payload[o + 3])
    )


def _body_text(f: Frame) -> String:
    return String(unsafe_from_utf8=Span[UInt8, _](f.payload))


def _serve_one(
    mut c: Http2Connection, mut enc: HpackEncoder, sid: Int, label: String
) raises:
    """One POST on ``sid`` with a two-frame body, answered with a body
    naming the stream; checks the request and the response frames."""
    c.feed(Span[UInt8, _](_headers(enc, sid, "POST", "/r/" + label, end=False)))
    c.feed(Span[UInt8, _](_data(sid, "a" + label, end=False)))
    assert_equal(len(c.take_completed_streams()), 0)
    c.feed(Span[UInt8, _](_data(sid, "z", end=True)))
    var ids = c.take_completed_streams()
    assert_equal(len(ids), 1)
    assert_equal(ids[0], sid)
    var req = c.take_request(sid)
    assert_equal(req.method, "POST")
    assert_equal(req.url, "/r/" + label)
    assert_equal(
        String(unsafe_from_utf8=Span[UInt8, _](req.body)), "a" + label + "z"
    )
    var resp = Response(status=200)
    resp.body = List[UInt8](String("s" + String(sid)).as_bytes())
    c.emit_response(sid, resp^)
    assert_equal(len(c.take_completed_streams()), 0)
    var out = _frames(c.drain())
    var saw_headers = False
    var saw_data = False
    for i in range(len(out)):
        var t = Int(out[i].header.type.value)
        assert_true(t != 0x7, "unexpected GOAWAY")
        assert_true(t != 0x3, "unexpected RST_STREAM")
        if t == 0x1:
            assert_equal(out[i].header.stream_id, sid)
            saw_headers = True
        elif t == 0x0:
            assert_equal(out[i].header.stream_id, sid)
            assert_equal(_body_text(out[i]), "s" + String(sid))
            assert_true(out[i].header.flags.has(FrameFlags.END_STREAM()))
            saw_data = True
    assert_true(saw_headers)
    assert_true(saw_data)


def _fresh() raises -> Http2Connection:
    var c = Http2Connection()
    c.feed(Span[UInt8, _](_preface()))
    _ = c.drain()
    return c^


def test_thousands_of_sequential_streams_are_each_served_once() raises:
    """1500 streams in order on one connection (ids 1..2999): each request
    reaches its own stream with its own body, each response goes out on
    that stream, and nothing stays active or ready afterwards."""
    var c = _fresh()
    var enc = HpackEncoder()
    for i in range(1500):
        var sid = 2 * i + 1
        _serve_one(c, enc, sid, String(i))
        assert_equal(c.conn.streams.active_count(), 0)
    assert_false(c.conn.goaway_sent)
    assert_true(len(c.conn.streams) <= 256)
    assert_equal(c.conn.last_peer_stream_id, 2999)


def test_concurrent_streams_with_colliding_ids_keep_separate_state() raises:
    """Streams 1025, 1281, 1537, 2049 and 3073 (equal modulo 256, and in
    pairs modulo 512) are open together on a connection that has already
    served 512 streams. Interleaved DATA lands on the right stream, the
    completed set is ascending, and responses sent in reverse order
    carry their own ids."""
    var c = _fresh()
    var enc = HpackEncoder()
    for i in range(512):
        _serve_one(c, enc, 2 * i + 1, String(i))
    var sids: List[Int] = [1025, 1281, 1537, 2049, 3073]
    for i in range(len(sids)):
        c.feed(
            Span[UInt8, _](
                _headers(enc, sids[i], "POST", "/c/" + String(sids[i]), False)
            )
        )
    assert_equal(c.conn.streams.active_count(), len(sids))
    for round in range(3):
        var k = len(sids) - 1
        while k >= 0:
            var sid = sids[k]
            c.feed(
                Span[UInt8, _](
                    _data(sid, String(sid) + "." + String(round) + ";", False)
                )
            )
            k -= 1
    assert_equal(len(c.take_completed_streams()), 0)
    var order: List[Int] = [2, 0, 4, 1, 3]
    for i in range(len(order)):
        c.feed(Span[UInt8, _](_data(sids[order[i]], "end", True)))
    var ready = c.take_completed_streams()
    assert_equal(len(ready), len(sids))
    for i in range(len(sids)):
        assert_equal(ready[i], sids[i])
    for i in range(len(sids)):
        var sid = sids[i]
        var req = c.take_request(sid)
        assert_equal(req.url, "/c/" + String(sid))
        var want = String("")
        for round in range(3):
            want += String(sid) + "." + String(round) + ";"
        want += "end"
        assert_equal(String(unsafe_from_utf8=Span[UInt8, _](req.body)), want)
    var k = len(sids) - 1
    while k >= 0:
        var resp = Response(status=200)
        resp.body = List[UInt8](String("s" + String(sids[k])).as_bytes())
        c.emit_response(sids[k], resp^)
        k -= 1
    var out = _frames(c.drain())
    var data_seen = 0
    for i in range(len(out)):
        assert_true(Int(out[i].header.type.value) != 0x7)
        if Int(out[i].header.type.value) == 0x0:
            assert_equal(
                _body_text(out[i]), "s" + String(out[i].header.stream_id)
            )
            data_seen += 1
    assert_equal(data_seen, len(sids))
    assert_equal(c.conn.streams.active_count(), 0)
    assert_equal(len(c.take_completed_streams()), 0)


def test_a_live_stream_and_a_finished_one_sharing_low_bits() raises:
    """Stream 1 is finished and still retained while 257 and 513 open.
    Reads and resets on one never reach the other."""
    var c = _fresh()
    var enc = HpackEncoder()
    _serve_one(c, enc, 1, "first")
    c.feed(Span[UInt8, _](_headers(enc, 257, "GET", "/b", False)))
    c.feed(Span[UInt8, _](_headers(enc, 513, "GET", "/c", False)))
    assert_equal(c.conn.streams.active_count(), 2)
    assert_true(1 in c.conn.streams)

    # A RST_STREAM on the finished stream 1 is not an error and does not
    # touch 257 or 513.
    c.feed(Span[UInt8, _](_rst(1, 0x8)))
    assert_false(c.conn.goaway_sent)
    var reset = c.take_reset_streams()
    assert_equal(len(reset), 1)
    assert_equal(reset[0], 1)
    assert_equal(c.conn.streams.active_count(), 2)

    # Resetting 513 closes it alone.
    c.feed(Span[UInt8, _](_rst(513, 0x8)))
    reset = c.take_reset_streams()
    assert_equal(len(reset), 1)
    assert_equal(reset[0], 513)
    assert_equal(c.conn.streams.active_count(), 1)
    assert_true(c.stream_is_open(257))
    assert_false(c.stream_is_open(513))
    assert_false(c.stream_is_open(1))

    c.feed(Span[UInt8, _](_data(257, "ok", True)))
    var ready = c.take_completed_streams()
    assert_equal(len(ready), 1)
    assert_equal(ready[0], 257)
    var req = c.take_request(257)
    assert_equal(req.url, "/b")
    assert_equal(String(unsafe_from_utf8=Span[UInt8, _](req.body)), "ok")
    assert_false(c.conn.goaway_sent)


def test_late_frames_on_a_recent_stream_after_a_long_run() raises:
    """After 700 streams, the stream just finished is still known: a
    RST_STREAM on it is reported to the cancel path, a WINDOW_UPDATE is
    absorbed, and the connection stays up."""
    var c = _fresh()
    var enc = HpackEncoder()
    for i in range(_LONG):
        _serve_one(c, enc, 2 * i + 1, String(i))
    var last = 2 * (_LONG - 1) + 1
    c.feed(Span[UInt8, _](_window_update(last, 100)))
    c.feed(Span[UInt8, _](_rst(last, 0x8)))
    assert_false(c.conn.goaway_sent)
    var reset = c.take_reset_streams()
    assert_equal(len(reset), 1)
    assert_equal(reset[0], last)
    var out = _frames(c.drain())
    for i in range(len(out)):
        assert_true(Int(out[i].header.type.value) != 0x7)
        assert_true(Int(out[i].header.type.value) != 0x3)
    # The connection still serves new streams afterwards.
    _serve_one(c, enc, last + 2, "after")


def test_late_frames_on_a_long_gone_stream_after_a_long_run() raises:
    """After 700 streams, stream 1 has been dropped from the table. A
    RST_STREAM or WINDOW_UPDATE on it is ignored (it is closed, not
    idle) and is not reported as a reset."""
    var c = _fresh()
    var enc = HpackEncoder()
    for i in range(_LONG):
        _serve_one(c, enc, 2 * i + 1, String(i))
    assert_false(1 in c.conn.streams)
    c.feed(Span[UInt8, _](_window_update(1, 100)))
    c.feed(Span[UInt8, _](_rst(1, 0x8)))
    c.feed(Span[UInt8, _](_rst(513, 0x8)))
    assert_false(c.conn.goaway_sent)
    assert_equal(len(c.take_reset_streams()), 0)
    assert_equal(len(c.drain()), 0)
    assert_false(c.stream_is_open(1))
    _serve_one(c, enc, 2 * _LONG + 1, "after")


def test_headers_on_a_retained_finished_stream_is_stream_closed() raises:
    """A second HEADERS on the stream that just finished, after 700
    streams, is a connection error STREAM_CLOSED (RFC 9113 sec 5.1)."""
    var c = _fresh()
    var enc = HpackEncoder()
    for i in range(_LONG):
        _serve_one(c, enc, 2 * i + 1, String(i))
    var last = 2 * (_LONG - 1) + 1
    c.feed(Span[UInt8, _](_headers(enc, last, "GET", "/again", True)))
    assert_true(c.conn.goaway_sent)
    var out = _frames(c.drain())
    var g = out[len(out) - 1].copy()
    assert_equal(Int(g.header.type.value), 0x7)
    assert_equal(_code(g), 0x5)


def test_headers_on_a_pruned_stream_id_is_a_protocol_error() raises:
    """Reusing stream id 1 after 700 streams is a connection error
    PROTOCOL_ERROR: ids are never reused (RFC 9113 sec 5.1.1)."""
    var c = _fresh()
    var enc = HpackEncoder()
    for i in range(_LONG):
        _serve_one(c, enc, 2 * i + 1, String(i))
    c.feed(Span[UInt8, _](_headers(enc, 1, "GET", "/again", True)))
    assert_true(c.conn.goaway_sent)
    var out = _frames(c.drain())
    var g = out[len(out) - 1].copy()
    assert_equal(Int(g.header.type.value), 0x7)
    assert_equal(_code(g), 0x1)
    assert_equal(len(c.take_completed_streams()), 0)


def test_data_on_finished_streams_is_stream_closed() raises:
    """DATA on a finished stream, whether still retained or long pruned,
    is a connection error STREAM_CLOSED after a long run."""
    var targets: List[Int] = [2 * (_LONG - 1) + 1, 1, 257]
    for t in range(len(targets)):
        var c = _fresh()
        var enc = HpackEncoder()
        for i in range(_LONG):
            _serve_one(c, enc, 2 * i + 1, String(i))
        c.feed(Span[UInt8, _](_data(targets[t], "x", True)))
        assert_true(c.conn.goaway_sent)
        var out = _frames(c.drain())
        var g = out[len(out) - 1].copy()
        assert_equal(Int(g.header.type.value), 0x7)
        assert_equal(_code(g), 0x5)


def test_frames_on_idle_ids_after_a_long_run_are_protocol_errors() raises:
    """After 700 streams, an id above the highest one opened is idle:
    RST_STREAM on it is a connection error PROTOCOL_ERROR."""
    var c = _fresh()
    var enc = HpackEncoder()
    for i in range(_LONG):
        _serve_one(c, enc, 2 * i + 1, String(i))
    c.feed(Span[UInt8, _](_rst(2 * _LONG + 1 + 512, 0x8)))
    assert_true(c.conn.goaway_sent)
    var out = _frames(c.drain())
    var g = out[len(out) - 1].copy()
    assert_equal(Int(g.header.type.value), 0x7)
    assert_equal(_code(g), 0x1)


def test_concurrency_limit_is_exact_across_colliding_live_ids() raises:
    """With a limit of 300 and 400 streams already served, 300 streams
    open at once span 600 ids, so many share low bits. All 300 are
    admitted, the 301st is refused with REFUSED_STREAM, every body lands
    on its own stream, and finishing one admits one more."""
    var cfg = Http2Config()
    cfg.max_concurrent_streams = 300
    var c = Http2Connection.with_config(cfg^)
    c.feed(Span[UInt8, _](_preface()))
    _ = c.drain()
    var enc = HpackEncoder()
    for i in range(400):
        _serve_one(c, enc, 2 * i + 1, String(i))
    var first = 801
    var limit = 300
    for i in range(limit):
        var sid = first + 2 * i
        c.feed(
            Span[UInt8, _](
                _headers(enc, sid, "POST", "/l/" + String(sid), False)
            )
        )
    assert_equal(c.conn.streams.active_count(), limit)
    var out = _frames(c.drain())
    for i in range(len(out)):
        assert_true(Int(out[i].header.type.value) != 0x3)
        assert_true(Int(out[i].header.type.value) != 0x7)

    var over = first + 2 * limit
    c.feed(Span[UInt8, _](_headers(enc, over, "GET", "/over", True)))
    out = _frames(c.drain())
    var refused = False
    for i in range(len(out)):
        if Int(out[i].header.type.value) == 0x3:
            assert_equal(out[i].header.stream_id, over)
            assert_equal(_code(out[i]), 0x7)
            refused = True
    assert_true(refused)
    assert_false(c.conn.goaway_sent)
    assert_equal(c.conn.streams.active_count(), limit)

    # Bodies in a scattered order; each lands on its own stream.
    for j in range(limit):
        var i = (j * 7) % limit
        var sid = first + 2 * i
        c.feed(Span[UInt8, _](_data(sid, "b" + String(sid), True)))
    var ready = c.take_completed_streams()
    assert_equal(len(ready), limit)
    for i in range(limit):
        assert_equal(ready[i], first + 2 * i)
    for i in range(limit):
        var sid = first + 2 * i
        var req = c.take_request(sid)
        assert_equal(req.url, "/l/" + String(sid))
        assert_equal(
            String(unsafe_from_utf8=Span[UInt8, _](req.body)), "b" + String(sid)
        )
    # Requests taken but not answered: still active.
    assert_equal(c.conn.streams.active_count(), limit)
    c.emit_response(first, Response(status=204))
    assert_equal(c.conn.streams.active_count(), limit - 1)
    _ = c.drain()
    var next = over + 2
    c.feed(Span[UInt8, _](_headers(enc, next, "GET", "/next", True)))
    out = _frames(c.drain())
    for i in range(len(out)):
        assert_true(Int(out[i].header.type.value) != 0x3)
    # Ready lists every unanswered complete request, ascending: the 299
    # taken but not answered, then the new one.
    var r2 = c.take_completed_streams()
    assert_equal(len(r2), limit)
    for i in range(limit - 1):
        assert_equal(r2[i], first + 2 * (i + 1))
    assert_equal(r2[limit - 1], next)
    assert_equal(c.conn.streams.active_count(), limit)


def main() raises:
    from std.testing import TestSuite

    TestSuite.discover_tests[__functions_in_module()]().run()
