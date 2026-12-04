"""Per-stream bookkeeping on an HTTP/2 server connection.

Every request edits its stream record several times: HEADERS opens it,
DATA appends to it, ``take_request`` empties it, the response marks it
started and closes it, WINDOW_UPDATE and SETTINGS move its send window,
and resets close it early. The stream table keeps two summaries of those
records, the number of active streams (which enforces
``SETTINGS_MAX_CONCURRENT_STREAMS``) and the ascending list of requests
ready for dispatch. These tests pin, through :class:`Http2Connection`,
that both summaries always equal a recount of the records, that each
early exit leaves the record exactly as it does today, and that request
and response bytes never cross between streams, whether the frames
arrive in one read or split across many.
"""

from std.collections import Dict
from std.testing import (
    TestSuite,
    assert_equal,
    assert_false,
    assert_raises,
    assert_true,
)

from flare.http import HttpClient, HttpServer, Request, Response
from flare.http2 import (
    Frame,
    FrameFlags,
    FrameType,
    Http2Config,
    Http2Connection,
    H2_PREFACE,
    HpackEncoder,
    HpackHeader,
    StreamState,
    encode_frame,
)
from flare.net import SocketAddr
from flare.testing import fork_server, kill_forked_server


# ── Frame builders (client side) ────────────────────────────────────────


def _preface() -> List[UInt8]:
    var out = List[UInt8](String(H2_PREFACE).as_bytes())
    var st = Frame()
    st.header.type = FrameType.SETTINGS()
    out.extend(Span[UInt8, _](encode_frame(st)))
    return out^


def _headers(
    mut enc: HpackEncoder,
    sid: Int,
    method: String,
    path: String,
    end: Bool,
    content_length: Int = -1,
) raises -> List[UInt8]:
    var hdrs = List[HpackHeader]()
    hdrs.append(HpackHeader(":method", method))
    hdrs.append(HpackHeader(":scheme", "http"))
    hdrs.append(HpackHeader(":path", path))
    hdrs.append(HpackHeader(":authority", "example.com"))
    if content_length >= 0:
        hdrs.append(HpackHeader("content-length", String(content_length)))
    var f = Frame()
    f.header.type = FrameType.HEADERS()
    f.header.stream_id = sid
    var flags = FrameFlags.END_HEADERS()
    if end:
        flags = flags | FrameFlags.END_STREAM()
    f.header.flags = FrameFlags(flags)
    f.payload = enc.encode(Span[HpackHeader, _](hdrs))
    return encode_frame(f)


def _req_byte(sid: Int, i: Int) -> UInt8:
    """Request body octet ``i`` of stream ``sid``: differs per stream so a
    body landing on the wrong stream, or an earlier body's bytes showing
    through, is caught."""
    return UInt8((sid * 7 + i * 13) % 251)


def _resp_byte(sid: Int, i: Int) -> UInt8:
    return UInt8((sid * 3 + i * 5 + 1) % 253)


def _data(sid: Int, start: Int, n: Int, end: Bool) -> List[UInt8]:
    """DATA on ``sid`` carrying request octets ``start .. start+n``."""
    var f = Frame()
    f.header.type = FrameType.DATA()
    f.header.stream_id = sid
    if end:
        f.header.flags = FrameFlags(FrameFlags.END_STREAM())
    var p = List[UInt8](capacity=n)
    for i in range(n):
        p.append(_req_byte(sid, start + i))
    f.payload = p^
    return encode_frame(f)


def _u32_frame(ty: FrameType, sid: Int, v: Int) -> List[UInt8]:
    var f = Frame()
    f.header.type = ty.copy()
    f.header.stream_id = sid
    f.payload.append(UInt8((v >> 24) & 0xFF))
    f.payload.append(UInt8((v >> 16) & 0xFF))
    f.payload.append(UInt8((v >> 8) & 0xFF))
    f.payload.append(UInt8(v & 0xFF))
    return encode_frame(f)


def _window_update(sid: Int, inc: Int) -> List[UInt8]:
    return _u32_frame(FrameType.WINDOW_UPDATE(), sid, inc)


def _rst(sid: Int, code: Int) -> List[UInt8]:
    return _u32_frame(FrameType.RST_STREAM(), sid, code)


def _settings_initial_window(v: Int) -> List[UInt8]:
    var f = Frame()
    f.header.type = FrameType.SETTINGS()
    f.payload.append(UInt8(0))
    f.payload.append(UInt8(4))
    f.payload.append(UInt8((v >> 24) & 0xFF))
    f.payload.append(UInt8((v >> 16) & 0xFF))
    f.payload.append(UInt8((v >> 8) & 0xFF))
    f.payload.append(UInt8(v & 0xFF))
    return encode_frame(f)


def _response(sid: Int, n: Int) raises -> Response:
    var body = List[UInt8](capacity=n)
    for i in range(n):
        body.append(_resp_byte(sid, i))
    var r = Response(status=200, body=body^)
    r.headers.set("x-stream", String(sid))
    return r^


# ── Server output walker ────────────────────────────────────────────────


@fieldwise_init
struct _Out(Copyable, Movable):
    """What the server wrote, per stream."""

    var heads: Dict[Int, Int]
    """HEADERS frames sent on each stream."""
    var body_len: Dict[Int, Int]
    """DATA octets sent on each stream, all checked against ``_resp_byte``."""
    var ended: Dict[Int, Int]
    """END_STREAM flags sent on each stream."""
    var rst: Dict[Int, Int]
    """Last RST_STREAM error code sent on each stream."""
    var goaway: Int
    """Error code of a GOAWAY, or -1."""

    def __init__(out self):
        self.heads = Dict[Int, Int]()
        self.body_len = Dict[Int, Int]()
        self.ended = Dict[Int, Int]()
        self.rst = Dict[Int, Int]()
        self.goaway = -1


def _bump(mut d: Dict[Int, Int], k: Int, by: Int) raises:
    d[k] = d.get(k, 0) + by


def _u32(b: List[UInt8], at: Int) -> Int:
    return (
        (Int(b[at]) << 24)
        | (Int(b[at + 1]) << 16)
        | (Int(b[at + 2]) << 8)
        | Int(b[at + 3])
    )


def _absorb(mut o: _Out, bytes: List[UInt8]) raises:
    """Walk the complete frames in ``bytes`` (a drain is always whole
    frames) and record them, checking every response DATA octet."""
    var off = 0
    while off + 9 <= len(bytes):
        var n = (
            (Int(bytes[off]) << 16)
            | (Int(bytes[off + 1]) << 8)
            | Int(bytes[off + 2])
        )
        var ty = Int(bytes[off + 3])
        var flags = Int(bytes[off + 4])
        var sid = _u32(bytes, off + 5) & 0x7FFFFFFF
        var p = off + 9
        assert_true(p + n <= len(bytes), "truncated frame in a drain")
        if ty == 0x1:
            _bump(o.heads, sid, 1)
        elif ty == 0x0:
            var have = o.body_len.get(sid, 0)
            for i in range(n):
                assert_equal(
                    bytes[p + i],
                    _resp_byte(sid, have + i),
                    "response octet on stream " + String(sid),
                )
            _bump(o.body_len, sid, n)
        elif ty == 0x3:
            o.rst[sid] = _u32(bytes, p)
        elif ty == 0x7:
            o.goaway = _u32(bytes, p + 4)
        if (ty == 0x0 or ty == 0x1) and (flags & 0x1) != 0:
            _bump(o.ended, sid, 1)
        off = p + n
    assert_equal(off, len(bytes), "drain ended mid-frame")


# ── The invariant ───────────────────────────────────────────────────────


def _check_books(c: Http2Connection) raises:
    """The active count and the ready list equal a recount of every stream
    record, from the record fields themselves."""
    var active = 0
    var ready = List[Int]()
    for e in c.conn.streams.items():
        ref s = e[1]
        var st = s.state.value
        if (
            st == StreamState.OPEN().value
            or st == StreamState.HALF_CLOSED_LOCAL().value
            or st == StreamState.HALF_CLOSED_REMOTE().value
        ):
            active += 1
        if (
            s.headers_complete
            and s.data_complete
            and not s.response_started
            and st != StreamState.CLOSED().value
        ):
            ready.append(e[0])
    # Insertion sort: the recount comes out in table order.
    for i in range(1, len(ready)):
        var v = ready[i]
        var j = i
        while j > 0 and ready[j - 1] > v:
            ready[j] = ready[j - 1]
            j -= 1
        ready[j] = v
    assert_equal(c.conn.streams.active_count(), active, "active count")
    var got = c.take_completed_streams()
    assert_equal(len(got), len(ready), "ready list length")
    for i in range(len(ready)):
        assert_equal(got[i], ready[i], "ready list order")


def _state(c: Http2Connection, sid: Int) raises -> Int:
    return c.conn.streams[sid].state.value


def _ready_server(var cfg: Http2Config) raises -> Http2Connection:
    var c = Http2Connection.with_config(cfg^)
    c.feed(Span[UInt8, _](_preface()))
    _ = c.drain()
    return c^


# ── Randomized traffic ──────────────────────────────────────────────────


struct _Lcg:
    var s: UInt64

    def __init__(out self, seed: Int):
        self.s = UInt64(seed) * 6364136223846793005 + 1442695040888963407

    def next(mut self, n: Int) -> Int:
        self.s = self.s * 6364136223846793005 + 1442695040888963407
        return Int((self.s >> 33) % UInt64(n))


def _pick(mut rng: _Lcg, ids: List[Int]) -> Int:
    if len(ids) == 0:
        return -1
    return ids[rng.next(len(ids))]


def _run_random(seed: Int, var cfg: Http2Config, steps: Int) raises:
    """Drive one connection with a seeded mix of everything a client and a
    handler do to a stream, checking the books after every step, every
    request body when it is taken, and every response octet sent."""
    var c = _ready_server(cfg^)
    var enc = HpackEncoder()
    var rng = _Lcg(seed)
    var out = _Out()
    var next_sid = 1
    var sent = Dict[Int, Int]()  # request octets sent per stream
    var declared = Dict[Int, Int]()  # content-length per stream, if any
    var resp_len = Dict[Int, Int]()  # response length emitted per stream
    var reset_by_peer = Dict[Int, Int]()
    var taken = List[Int]()  # taken, not yet answered
    var was_taken = Dict[Int, Int]()

    for _ in range(steps):
        if c.conn.goaway_sent:
            break
        var op = rng.next(12)
        # Streams the client may still send DATA on.
        var open = List[Int]()
        for sid in c.conn.streams.ids():
            if _state(c, sid) == StreamState.OPEN().value:
                open.append(sid)
        var known = c.conn.streams.ids()

        if op <= 2:
            var sid = next_sid
            next_sid += 2
            var with_body = rng.next(3) != 0
            var cl = -1
            if with_body and rng.next(4) == 0:
                cl = rng.next(5000)
                declared[sid] = cl
            sent[sid] = 0
            var method = String("POST") if with_body else String("GET")
            c.feed(
                Span[UInt8, _](
                    _headers(
                        enc, sid, method, "/r/" + String(sid), not with_body, cl
                    )
                )
            )
        elif op <= 4:
            var sid = _pick(rng, open)
            if sid > 0:
                var n = rng.next(6000)
                var end = rng.next(3) == 0
                var at = sent.get(sid, 0)
                var batch = _data(sid, at, n, end)
                sent[sid] = at + n
                # Split the read at a random point, sometimes mid-header.
                var cut = rng.next(len(batch) + 1)
                c.feed(Span[UInt8, _](batch)[:cut])
                c.feed(Span[UInt8, _](batch)[cut:])
        elif op == 5:
            var sid = _pick(rng, known)
            if sid > 0 and rng.next(2) == 0:
                reset_by_peer[sid] = 1
                c.feed(Span[UInt8, _](_rst(sid, 0x8)))
        elif op == 6:
            var sid = _pick(rng, known)
            if sid > 0 and _state(c, sid) != StreamState.CLOSED().value:
                c.feed(Span[UInt8, _](_window_update(sid, 1 + rng.next(70000))))
        elif op == 7:
            c.feed(Span[UInt8, _](_window_update(0, 1 + rng.next(200000))))
        elif op == 8:
            var sizes = [0, 1, 100, 16384, 65535, 200000]
            c.feed(
                Span[UInt8, _](
                    _settings_initial_window(sizes[rng.next(len(sizes))])
                )
            )
        elif op <= 10:
            # A taken request stays ready until answered; it is never
            # taken twice.
            var ready = List[Int]()
            for id in c.take_completed_streams():
                if id not in was_taken:
                    ready.append(id)
            var sid = _pick(rng, ready)
            if sid > 0:
                var req = c.take_request(sid)
                assert_equal(req.url, "/r/" + String(sid))
                var n = sent.get(sid, 0)
                assert_equal(len(req.body), n, "body length " + String(sid))
                for i in range(n):
                    assert_equal(req.body[i], _req_byte(sid, i))
                if sid in declared:
                    assert_equal(n, declared[sid])
                taken.append(sid)
                was_taken[sid] = 1
        else:
            if len(taken) > 0:
                var k = rng.next(len(taken))
                var sid = taken.pop(k)
                var sizes = [0, 13, 1000, 20000, 70000]
                var n = sizes[rng.next(len(sizes))]
                resp_len[sid] = n
                c.emit_response(sid, _response(sid, n))
        _absorb(out, c.drain())
        _check_books(c)

    # Answer whatever is still taken, then open every window until the
    # parked responses have all drained.
    if not c.conn.goaway_sent:
        while len(taken) > 0:
            var sid = taken.pop()
            resp_len[sid] = 20000
            c.emit_response(sid, _response(sid, 20000))
            _absorb(out, c.drain())
            _check_books(c)
        for _ in range(64):
            if len(c.pending_body) == 0 or c.conn.goaway_sent:
                break
            var batch = _window_update(0, 1 << 24)
            for e in c.pending_body.items():
                batch.extend(Span[UInt8, _](_window_update(e.key, 1 << 22)))
            c.feed(Span[UInt8, _](batch))
            _absorb(out, c.drain())
            _check_books(c)
        assert_equal(len(c.pending_body), 0, "parked responses left")

    # One head per answered stream, the whole body, one END_STREAM; a
    # stream the peer reset may have been cut short.
    var answered = 0
    for e in resp_len.items():
        var sid = e.key
        if sid in reset_by_peer or sid in out.rst:
            continue
        if c.conn.goaway_sent:
            continue
        answered += 1
        assert_equal(out.heads.get(sid, 0), 1, "heads on " + String(sid))
        assert_equal(out.body_len.get(sid, 0), e.value, "body " + String(sid))
        assert_equal(out.ended.get(sid, 0), 1, "END_STREAM on " + String(sid))
    # Nothing is ever sent on a stream that was not answered.
    for e in out.heads.items():
        assert_true(e.key in resp_len, "head on unanswered " + String(e.key))
    # The mix only ever provokes stream errors, so every seed runs to the
    # end and answers requests.
    assert_false(c.conn.goaway_sent, "seed " + String(seed) + " hit GOAWAY")
    assert_true(answered >= 10, "seed " + String(seed) + " answered too few")


def test_stream_counts_match_a_recount_under_random_traffic() raises:
    """Property: across seeded mixes of opens, split DATA, resets, window
    updates, SETTINGS window changes, takes and responses (parked and
    not), the active count and the ready list always equal a recount of
    the stream records, every taken body is exactly the bytes sent on its
    stream, and every response arrives whole on its own stream."""
    for seed in range(1, 9):
        _run_random(seed, Http2Config(), 400)


def test_counts_stay_exact_at_tight_limits_under_random_traffic() raises:
    """Property: the same mix with a concurrency limit of 4, a 9000-byte
    request body cap and a 7000-byte stream receive window, so refusals,
    body-cap resets and receive-window resets happen often."""
    for seed in range(101, 107):
        var cfg = Http2Config()
        cfg.max_concurrent_streams = 4
        cfg.max_body_size = 9000
        cfg.initial_window_size = 7000
        _run_random(seed, cfg^, 400)


# ── Early exits leave the record as they do today ───────────────────────


def test_window_update_overflow_resets_only_that_stream() raises:
    """A stream WINDOW_UPDATE past 2^31-1 resets that stream with
    FLOW_CONTROL_ERROR: it is closed, its send window is left where it
    was, it stops counting as active, and its sibling is still served."""
    var c = _ready_server(Http2Config())
    var enc = HpackEncoder()
    c.feed(Span[UInt8, _](_headers(enc, 1, "POST", "/a", False)))
    c.feed(Span[UInt8, _](_headers(enc, 3, "POST", "/b", False)))
    _ = c.drain()
    assert_equal(c.conn.streams.active_count(), 2)
    c.feed(Span[UInt8, _](_window_update(1, 0x7FFFFFFF)))
    var o = _Out()
    _absorb(o, c.drain())
    assert_equal(o.rst.get(1, -1), 0x3)
    assert_equal(o.goaway, -1)
    assert_equal(_state(c, 1), StreamState.CLOSED().value)
    assert_equal(c.conn.streams[1].send_window, 65535)
    assert_equal(c.conn.streams.active_count(), 1)
    _check_books(c)
    c.feed(Span[UInt8, _](_data(3, 0, 10, True)))
    var ready = c.take_completed_streams()
    assert_equal(len(ready), 1)
    assert_equal(ready[0], 3)
    var req = c.take_request(3)
    assert_equal(len(req.body), 10)
    _check_books(c)


def test_data_past_the_stream_window_resets_and_returns_credit() raises:
    """DATA larger than the stream's receive window resets the stream with
    FLOW_CONTROL_ERROR, keeps none of the body, leaves the window at its
    overdrawn value and hands back the frame's connection credit."""
    var cfg = Http2Config()
    cfg.initial_window_size = 1000
    var c = _ready_server(cfg^)
    var enc = HpackEncoder()
    c.feed(Span[UInt8, _](_headers(enc, 1, "POST", "/a", False)))
    _ = c.drain()
    c.feed(Span[UInt8, _](_data(1, 0, 1001, False)))
    var bytes = c.drain()
    var o = _Out()
    _absorb(o, bytes)
    assert_equal(o.rst.get(1, -1), 0x3)
    assert_equal(_state(c, 1), StreamState.CLOSED().value)
    assert_equal(c.conn.streams[1].recv_window, -1)
    assert_equal(len(c.conn.streams[1].data), 0)
    assert_equal(c.conn.recv_window, 65535)
    _check_books(c)


def test_content_length_mismatches_reset_and_leave_the_ready_list() raises:
    """A body shorter than content-length at END_STREAM, and a body that
    runs past it mid-stream, both reset the stream with PROTOCOL_ERROR
    and never reach the ready list. The short body is kept on the closed
    record; the overrun body is dropped."""
    var c = _ready_server(Http2Config())
    var enc = HpackEncoder()
    c.feed(Span[UInt8, _](_headers(enc, 1, "POST", "/short", False, 10)))
    c.feed(Span[UInt8, _](_data(1, 0, 5, True)))
    c.feed(Span[UInt8, _](_headers(enc, 3, "POST", "/long", False, 10)))
    c.feed(Span[UInt8, _](_data(3, 0, 6, False)))
    c.feed(Span[UInt8, _](_data(3, 6, 6, False)))
    var o = _Out()
    _absorb(o, c.drain())
    assert_equal(o.rst.get(1, -1), 0x1)
    assert_equal(o.rst.get(3, -1), 0x1)
    assert_equal(_state(c, 1), StreamState.CLOSED().value)
    assert_equal(_state(c, 3), StreamState.CLOSED().value)
    assert_equal(len(c.conn.streams[1].data), 5)
    assert_equal(c.conn.streams[1].received_body_bytes, 5)
    assert_equal(len(c.conn.streams[3].data), 0)
    assert_equal(c.conn.streams[3].received_body_bytes, 12)
    assert_equal(len(c.take_completed_streams()), 0)
    assert_equal(c.conn.streams.active_count(), 0)
    _check_books(c)


def test_body_over_the_cap_resets_and_drops_the_record_contents() raises:
    """A body past the configured cap resets the stream with
    ENHANCE_YOUR_CALM and drops both its body and its header list."""
    var cfg = Http2Config()
    cfg.max_body_size = 100
    var c = _ready_server(cfg^)
    var enc = HpackEncoder()
    c.feed(Span[UInt8, _](_headers(enc, 1, "POST", "/big", False)))
    c.feed(Span[UInt8, _](_data(1, 0, 60, False)))
    c.feed(Span[UInt8, _](_data(1, 60, 60, True)))
    var o = _Out()
    _absorb(o, c.drain())
    assert_equal(o.rst.get(1, -1), 0xB)
    assert_equal(_state(c, 1), StreamState.CLOSED().value)
    assert_equal(len(c.conn.streams[1].data), 0)
    assert_equal(len(c.conn.streams[1].headers), 0)
    assert_equal(len(c.take_completed_streams()), 0)
    _check_books(c)


def test_a_failed_response_head_is_not_dispatched_again() raises:
    """A response whose head cannot be framed raises and queues nothing,
    but the stream is already marked started: it leaves the ready list,
    stays half-closed and active, and a later response still goes out
    and closes it."""
    var c = _ready_server(Http2Config())
    var enc = HpackEncoder()
    c.feed(Span[UInt8, _](_headers(enc, 1, "GET", "/a", True)))
    _ = c.drain()
    _ = c.take_request(1)
    var big = Response(status=200)
    big.headers.set("x-big", String("a") * (1 << 24))
    with assert_raises():
        c.emit_response(1, big^)
    assert_equal(len(c.drain()), 0)
    assert_true(c.conn.streams[1].response_started)
    assert_equal(_state(c, 1), StreamState.HALF_CLOSED_REMOTE().value)
    assert_equal(len(c.take_completed_streams()), 0)
    assert_equal(c.conn.streams.active_count(), 1)
    _check_books(c)
    c.emit_response(1, _response(1, 5))
    var o = _Out()
    _absorb(o, c.drain())
    assert_equal(o.heads.get(1, 0), 1)
    assert_equal(o.body_len.get(1, 0), 5)
    assert_equal(o.ended.get(1, 0), 1)
    assert_equal(_state(c, 1), StreamState.CLOSED().value)
    assert_equal(c.conn.streams.active_count(), 0)
    _check_books(c)


def test_taken_request_stays_ready_until_answered() raises:
    """Taking a request empties its record (header list and body move into
    the request) but does not answer it: it stays active and stays in the
    ready list until a response is scheduled."""
    var c = _ready_server(Http2Config())
    var enc = HpackEncoder()
    c.feed(Span[UInt8, _](_headers(enc, 1, "POST", "/a", False)))
    c.feed(Span[UInt8, _](_data(1, 0, 300, True)))
    _ = c.drain()
    var req = c.take_request(1)
    assert_equal(req.url, "/a")
    assert_equal(len(req.body), 300)
    assert_equal(len(c.conn.streams[1].data), 0)
    assert_equal(len(c.conn.streams[1].headers), 0)
    var ready = c.take_completed_streams()
    assert_equal(len(ready), 1)
    assert_equal(ready[0], 1)
    assert_equal(c.conn.streams.active_count(), 1)
    _check_books(c)
    c.emit_response(1, Response(status=204))
    assert_equal(len(c.take_completed_streams()), 0)
    assert_equal(c.conn.streams.active_count(), 0)
    _check_books(c)


def test_unknown_streams_are_refused_by_take_and_emit() raises:
    """``take_request`` and ``emit_response`` on an id with no record
    raise and leave the table untouched."""
    var c = _ready_server(Http2Config())
    with assert_raises():
        _ = c.take_request(7)
    with assert_raises():
        c.emit_response(7, Response(status=200))
    assert_equal(len(c.conn.streams), 0)
    assert_equal(len(c.drain()), 0)
    _check_books(c)


# ── Send-window accounting on the response paths ────────────────────────


def test_responses_spend_stream_and_connection_windows() raises:
    """A response that fits spends its body from both send windows. One
    that does not is parked: the stream's window goes to zero, it stays
    open and active but out of the ready list, and a WINDOW_UPDATE sends
    the rest and closes it."""
    var c = _ready_server(Http2Config())
    var enc = HpackEncoder()
    for sid in [1, 3, 5]:
        c.feed(Span[UInt8, _](_headers(enc, sid, "GET", "/x", True)))
    _ = c.drain()
    var o = _Out()
    c.emit_response(1, _response(1, 1000))
    c.emit_response(3, _response(3, 2000))
    assert_equal(c.conn.send_window, 65535 - 3000)
    assert_equal(c.conn.streams[1].send_window, 64535)
    assert_equal(c.conn.streams[3].send_window, 63535)
    _absorb(o, c.drain())

    c.emit_response(5, _response(5, 70000))
    _absorb(o, c.drain())
    assert_equal(c.conn.streams[5].send_window, 3000)
    assert_equal(c.conn.send_window, 0)
    assert_equal(o.body_len.get(5, 0), 62535)
    assert_equal(_state(c, 5), StreamState.HALF_CLOSED_REMOTE().value)
    assert_equal(c.conn.streams.active_count(), 1)
    assert_equal(len(c.take_completed_streams()), 0)
    _check_books(c)

    c.feed(Span[UInt8, _](_window_update(0, 100000)))
    _absorb(o, c.drain())
    assert_equal(o.body_len.get(5, 0), 65535)
    assert_equal(c.conn.streams[5].send_window, 0)
    assert_equal(o.ended.get(5, 0), 0)
    _check_books(c)

    c.feed(Span[UInt8, _](_window_update(5, 10000)))
    _absorb(o, c.drain())
    assert_equal(o.body_len.get(5, 0), 70000)
    assert_equal(o.ended.get(5, 0), 1)
    assert_equal(o.heads.get(5, 0), 1)
    assert_equal(c.conn.streams[5].send_window, 10000 - 4465)
    assert_equal(_state(c, 5), StreamState.CLOSED().value)
    assert_equal(c.conn.streams.active_count(), 0)
    _check_books(c)


def test_settings_window_change_moves_only_live_streams() raises:
    """A SETTINGS_INITIAL_WINDOW_SIZE change shifts the send window of
    every stream not yet closed by the delta, and leaves closed streams
    alone. A change that would push a live stream past 2^31-1 is a
    connection FLOW_CONTROL_ERROR and leaves that stream's window as it
    was."""
    var c = _ready_server(Http2Config())
    var enc = HpackEncoder()
    c.feed(Span[UInt8, _](_headers(enc, 1, "POST", "/open", False)))
    c.feed(Span[UInt8, _](_headers(enc, 3, "GET", "/done", True)))
    _ = c.drain()
    c.emit_response(3, _response(3, 100))
    _ = c.drain()
    c.feed(Span[UInt8, _](_settings_initial_window(100000)))
    _ = c.drain()
    assert_equal(c.conn.streams[1].send_window, 100000)
    assert_equal(c.conn.streams[3].send_window, 65435)
    _check_books(c)

    c.feed(Span[UInt8, _](_window_update(1, 0x7FFFFFFF - 100000 - 10)))
    _ = c.drain()
    assert_equal(c.conn.streams[1].send_window, 0x7FFFFFFF - 10)
    c.feed(Span[UInt8, _](_settings_initial_window(100011)))
    var o = _Out()
    _absorb(o, c.drain())
    assert_equal(o.goaway, 0x3)
    assert_equal(c.conn.streams[1].send_window, 0x7FFFFFFF - 10)
    _check_books(c)


# ── Split reads ─────────────────────────────────────────────────────────


def _serve_batch(chunk: Int) raises -> List[UInt8]:
    """Feed 40 requests (bodies of varied length, some shrinking after a
    longer one) in reads of ``chunk`` bytes, answer each with a body of
    its own, and return the response bytes."""
    var c = _ready_server(Http2Config())
    var enc = HpackEncoder()
    var wire = List[UInt8]()
    for i in range(40):
        var sid = 2 * i + 1
        var n = ((i * 977) % 3000) if i % 5 != 0 else 0
        var path = "/" + String(i)
        if n == 0:
            wire.extend(Span[UInt8, _](_headers(enc, sid, "GET", path, True)))
        else:
            wire.extend(Span[UInt8, _](_headers(enc, sid, "POST", path, False)))
            var half = n // 2
            wire.extend(Span[UInt8, _](_data(sid, 0, half, False)))
            wire.extend(Span[UInt8, _](_data(sid, half, n - half, True)))
    var off = 0
    while off < len(wire):
        var end = off + chunk
        if end > len(wire):
            end = len(wire)
        c.feed(Span[UInt8, _](wire)[off:end])
        _check_books(c)
        off = end
    _ = c.drain()
    var ready = c.take_completed_streams()
    assert_equal(len(ready), 40)
    for k in range(40):
        var sid = ready[k]
        assert_equal(sid, 2 * k + 1)
        var req = c.take_request(sid)
        assert_equal(req.url, "/" + String(k))
        var n = ((k * 977) % 3000) if k % 5 != 0 else 0
        assert_equal(len(req.body), n)
        for i in range(n):
            assert_equal(req.body[i], _req_byte(sid, i))
        c.emit_response(sid, _response(sid, (k * 37) % 1500))
        _check_books(c)
    return c.drain()


def test_split_reads_serve_the_same_requests_and_bytes() raises:
    """The same 40 requests fed in one read, byte by byte, and in 7- and
    4096-byte reads produce the same requests and byte-identical
    responses."""
    var whole = _serve_batch(1 << 30)
    var o = _Out()
    _absorb(o, whole)
    for chunk in [1, 7, 4096]:
        var got = _serve_batch(chunk)
        assert_equal(len(got), len(whole), "chunk " + String(chunk))
        for i in range(len(whole)):
            assert_equal(got[i], whole[i], "byte " + String(i))


# ── Real socket ─────────────────────────────────────────────────────────


def _echo(req: Request) raises -> Response:
    var r = Response(status=200, body=req.body.copy())
    r.headers.set("x-len", String(len(req.body)))
    return r^


def test_h2c_echo_over_a_real_socket_keeps_each_body() raises:
    """Over a real h2c connection, 300 POSTs with bodies that grow past the
    flow-control window and then shrink each come back byte-exact, so no
    request ever sees another request's bytes."""
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var port = Int(srv.local_addr().port)
    var pid = fork_server(srv^, _echo)
    try:
        var base = String("http://127.0.0.1:") + String(port)
        with HttpClient(prefer_h2c=True, base_url=base) as cl:
            for i in range(300):
                var n = (i * 7919) % 90000 if i % 3 != 0 else i % 17
                var body = List[UInt8](capacity=n)
                for j in range(n):
                    body.append(_req_byte(i, j))
                var r = cl.post("/echo/" + String(i), body^)
                assert_equal(r.status, 200)
                assert_equal(r.headers.get("x-len"), String(n))
                assert_equal(len(r.body), n, "echo " + String(i))
                for j in range(n):
                    assert_equal(r.body[j], _req_byte(i, j))
    finally:
        kill_forked_server(pid)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
