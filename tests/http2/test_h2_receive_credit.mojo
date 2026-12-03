"""Receive-side flow-control credit of the HTTP/2 server and client.

The peer's view of flare's receive windows is the sum of the
WINDOW_UPDATE frames flare writes. These tests drive
:class:`Http2Connection` and :class:`Http2ClientConnection` through
``feed``/``drain`` and check, from those bytes alone, that:

- every DATA payload byte (padding included) comes back as connection
  credit by the end of the ``feed`` call that completed the frame, so a
  well-behaved peer never stalls below the buffered-body cap;
- stream credit only ever goes to streams that carried DATA, and never
  exceeds what they sent;
- bodies the server discards (content-length mismatch) still return
  their connection credit;
- request bodies are reassembled per stream whatever the read split;
- a connection error is the last frame written;
- past the buffered-body cap connection credit is withheld until a
  handler takes a body, then returned in full.
"""

from std.collections import Dict
from std.testing import assert_equal, assert_false, assert_true, TestSuite

from flare.http import Response
from flare.http2 import (
    Frame,
    FrameFlags,
    FrameType,
    Http2ClientConnection,
    Http2Connection,
    H2_PREFACE,
    HpackEncoder,
    HpackHeader,
    encode_frame,
    parse_frame,
)


comptime _BUFFERED_CAP = 64 * 1024 * 1024
"""The per-connection buffered request body cap the server enforces."""


# ── wire helpers ─────────────────────────────────────────────────────────


def _preface() -> List[UInt8]:
    """Client magic followed by an empty SETTINGS frame."""
    var out = List[UInt8](String(H2_PREFACE).as_bytes())
    var st = Frame()
    st.header.type = FrameType.SETTINGS()
    out.extend(Span[UInt8, _](encode_frame(st)))
    return out^


def _raw(ty: Int, flags: Int, sid: Int, payload: List[UInt8]) -> List[UInt8]:
    var out = List[UInt8](capacity=9 + len(payload))
    var n = len(payload)
    out.append(UInt8((n >> 16) & 0xFF))
    out.append(UInt8((n >> 8) & 0xFF))
    out.append(UInt8(n & 0xFF))
    out.append(UInt8(ty))
    out.append(UInt8(flags))
    out.append(UInt8((sid >> 24) & 0x7F))
    out.append(UInt8((sid >> 16) & 0xFF))
    out.append(UInt8((sid >> 8) & 0xFF))
    out.append(UInt8(sid & 0xFF))
    out.extend(Span[UInt8, _](payload))
    return out^


def _post(
    mut enc: HpackEncoder,
    sid: Int,
    end_stream: Bool = False,
    content_length: Int = -1,
) -> List[UInt8]:
    """HEADERS for ``POST /upload`` on ``sid``."""
    var hdrs = List[HpackHeader]()
    hdrs.append(HpackHeader(":method", "POST"))
    hdrs.append(HpackHeader(":scheme", "http"))
    hdrs.append(HpackHeader(":path", "/upload"))
    hdrs.append(HpackHeader(":authority", "example.com"))
    if content_length >= 0:
        hdrs.append(HpackHeader("content-length", String(content_length)))
    var flags = 0x4  # END_HEADERS
    if end_stream:
        flags |= 0x1
    return _raw(0x1, flags, sid, enc.encode(Span[HpackHeader, _](hdrs)))


def _data(
    sid: Int, n: Int, end_stream: Bool = False, fill: Int = 0x61
) -> List[UInt8]:
    var flags = 0x1 if end_stream else 0
    return _raw(0x0, flags, sid, List[UInt8](length=n, fill=UInt8(fill)))


def _padded_data(
    sid: Int, n: Int, pad: Int, end_stream: Bool, fill: Int = 0x70
) -> List[UInt8]:
    """A PADDED DATA frame: payload is 1 + ``n`` + ``pad`` octets."""
    var p = List[UInt8](capacity=1 + n + pad)
    p.append(UInt8(pad))
    for _ in range(n):
        p.append(UInt8(fill))
    for _ in range(pad):
        p.append(0)
    var flags = 0x8
    if end_stream:
        flags |= 0x1
    return _raw(0x0, flags, sid, p)


def _frames(bytes: List[UInt8]) raises -> List[Frame]:
    var out = List[Frame]()
    var off = 0
    while off < len(bytes):
        var got = parse_frame(Span[UInt8, _](bytes)[off:])
        if not got:
            raise Error("trailing partial frame in output")
        var f = got.value().copy()
        off += 9 + f.header.length
        out.append(f^)
    return out^


def _increment(f: Frame) -> Int:
    return (
        (Int(f.payload[0]) << 24)
        | (Int(f.payload[1]) << 16)
        | (Int(f.payload[2]) << 8)
        | Int(f.payload[3])
    ) & 0x7FFFFFFF


def _credit(bytes: List[UInt8], sid: Int) raises -> Int:
    """Sum of WINDOW_UPDATE increments for ``sid`` (0 = connection)."""
    var total = 0
    var fs = _frames(bytes)
    for i in range(len(fs)):
        if (
            Int(fs[i].header.type.value) == 0x8
            and fs[i].header.stream_id == sid
        ):
            total += _increment(fs[i])
    return total


def _count(bytes: List[UInt8], ty: Int) raises -> Int:
    var n = 0
    var fs = _frames(bytes)
    for i in range(len(fs)):
        if Int(fs[i].header.type.value) == ty:
            n += 1
    return n


def _error_code(bytes: List[UInt8], ty: Int, sid: Int = -1) raises -> Int:
    """Error code of the first GOAWAY (7) / RST_STREAM (3) frame, or -1."""
    var fs = _frames(bytes)
    for i in range(len(fs)):
        if Int(fs[i].header.type.value) != ty:
            continue
        if sid >= 0 and fs[i].header.stream_id != sid:
            continue
        var at = 4 if ty == 7 else 0
        return (
            (Int(fs[i].payload[at]) << 24)
            | (Int(fs[i].payload[at + 1]) << 16)
            | (Int(fs[i].payload[at + 2]) << 8)
            | Int(fs[i].payload[at + 3])
        )
    return -1


def _assert_only_updates_for(bytes: List[UInt8], sids: List[Int]) raises:
    """Every WINDOW_UPDATE in ``bytes`` targets 0 or one of ``sids``."""
    var fs = _frames(bytes)
    for i in range(len(fs)):
        if Int(fs[i].header.type.value) != 0x8:
            continue
        var sid = fs[i].header.stream_id
        if sid == 0:
            continue
        var ok = False
        for j in range(len(sids)):
            if sids[j] == sid:
                ok = True
        assert_true(ok, "WINDOW_UPDATE for stream " + String(sid))


def _server() raises -> Http2Connection:
    var c = Http2Connection()
    c.feed(Span[UInt8, _](_preface()))
    _ = c.drain()
    return c^


def _assert_body(body: List[UInt8], n: Int, fill: Int) raises:
    assert_equal(len(body), n)
    for i in range(len(body)):
        if Int(body[i]) != fill:
            raise Error("body byte " + String(i) + " is " + String(body[i]))


# ── server: one request ──────────────────────────────────────────────────


def test_one_body_frame_returns_exactly_its_connection_credit() raises:
    """A POST whose body is one END_STREAM DATA frame gets its payload
    back as connection credit in the same drain, and the response that
    follows is HEADERS + DATA with no flow-control frames mixed in."""
    var c = _server()
    var enc = HpackEncoder()
    var batch = _post(enc, 1)
    batch.extend(Span[UInt8, _](_data(1, 11, True, 0x62)))
    c.feed(Span[UInt8, _](batch))
    var out = c.drain()
    assert_equal(_credit(out, 0), 11)
    assert_true(_credit(out, 1) <= 11)
    assert_equal(_count(out, 0x8), len(_frames(out)))  # only WINDOW_UPDATEs
    _assert_only_updates_for(out, [1])

    var ids = c.take_completed_streams()
    assert_equal(len(ids), 1)
    assert_equal(ids[0], 1)
    var req = c.take_request(1)
    assert_equal(req.method, "POST")
    _assert_body(req.body, 11, 0x62)
    # Nothing was withheld, so taking the body releases nothing.
    assert_equal(_credit(c.drain(), 0), 0)

    var resp = Response(status=200)
    resp.body = List[UInt8](String("ok").as_bytes())
    c.emit_response(1, resp^)
    var fs = _frames(c.drain())
    assert_equal(len(fs), 2)
    assert_equal(Int(fs[0].header.type.value), 0x1)
    assert_equal(fs[0].header.stream_id, 1)
    assert_equal(Int(fs[1].header.type.value), 0x0)
    assert_equal(fs[1].header.stream_id, 1)
    assert_true(fs[1].header.flags.has(FrameFlags.END_STREAM()))
    assert_equal(len(fs[1].payload), 2)
    assert_equal(Int(fs[1].payload[0]), 0x6F)
    assert_equal(Int(fs[1].payload[1]), 0x6B)


def test_body_over_many_frames_returns_all_connection_credit() raises:
    """Five DATA frames in one read: the connection credit covers all
    five, the stream credit covers at least the four non-final ones (an
    upload larger than the stream window must not stall) and never more
    than was sent."""
    var c = _server()
    var enc = HpackEncoder()
    var batch = _post(enc, 1)
    for i in range(5):
        batch.extend(Span[UInt8, _](_data(1, 1000, i == 4)))
    c.feed(Span[UInt8, _](batch))
    var out = c.drain()
    assert_equal(_credit(out, 0), 5000)
    var sc = _credit(out, 1)
    assert_true(sc >= 4000 and sc <= 5000, "stream credit " + String(sc))
    assert_equal(_error_code(out, 7), -1)
    _ = c.take_completed_streams()
    _assert_body(c.take_request(1).body, 5000, 0x61)


def test_stream_credit_keeps_a_large_upload_moving() raises:
    """A body larger than the initial stream window, sent by a peer that
    only spends the credit it was given, completes."""
    var c = _server()
    var enc = HpackEncoder()
    c.feed(Span[UInt8, _](_post(enc, 1)))
    _ = c.drain()
    var total = 200_000
    var sent = 0
    var conn_win = 65535
    var stream_win = 65535
    var rounds = 0
    while sent < total:
        rounds += 1
        assert_true(rounds < 1000, "upload stalled at " + String(sent))
        var batch = List[UInt8]()
        while sent < total:
            var n = min(16384, conn_win, stream_win, total - sent)
            if n == 0:
                break
            batch.extend(Span[UInt8, _](_data(1, n, sent + n == total)))
            sent += n
            conn_win -= n
            stream_win -= n
        assert_true(len(batch) > 0, "peer has no window at " + String(sent))
        c.feed(Span[UInt8, _](batch))
        var out = c.drain()
        assert_equal(_error_code(out, 7), -1)
        conn_win += _credit(out, 0)
        stream_win += _credit(out, 1)
        assert_equal(conn_win, 65535)  # every byte so far credited back
    _ = c.take_completed_streams()
    _assert_body(c.take_request(1).body, total, 0x61)


def test_padding_is_credited_with_the_data() raises:
    """A PADDED DATA frame credits the whole payload (pad length octet,
    data and padding); the body holds only the data."""
    var c = _server()
    var enc = HpackEncoder()
    var batch = _post(enc, 1)
    batch.extend(Span[UInt8, _](_padded_data(1, 5, 10, True)))
    c.feed(Span[UInt8, _](batch))
    var out = c.drain()
    assert_equal(_credit(out, 0), 16)
    assert_true(_credit(out, 1) <= 16)
    _ = c.take_completed_streams()
    _assert_body(c.take_request(1).body, 5, 0x70)


def test_empty_end_stream_frame_grants_no_credit() raises:
    """An empty END_STREAM DATA frame consumes no window, so nothing is
    written back for it."""
    var c = _server()
    var enc = HpackEncoder()
    var batch = _post(enc, 1)
    batch.extend(Span[UInt8, _](_data(1, 0, True)))
    c.feed(Span[UInt8, _](batch))
    var out = c.drain()
    assert_equal(len(out), 0)
    var ids = c.take_completed_streams()
    assert_equal(len(ids), 1)
    assert_equal(len(c.take_request(1).body), 0)


def test_discarded_bodies_still_return_connection_credit() raises:
    """Bodies the server rejects for a content-length mismatch (too long
    mid-stream, too long at END_STREAM, too short at END_STREAM) are reset
    with PROTOCOL_ERROR, but their bytes still come back as connection
    credit, and a valid upload in the same read is unaffected."""
    var c = _server()
    var enc = HpackEncoder()
    var batch = _post(enc, 1, content_length=5)
    batch.extend(Span[UInt8, _](_data(1, 10, True)))
    batch.extend(Span[UInt8, _](_post(enc, 3, content_length=5)))
    batch.extend(Span[UInt8, _](_data(3, 10, False)))
    batch.extend(Span[UInt8, _](_post(enc, 5, content_length=10)))
    batch.extend(Span[UInt8, _](_data(5, 4, True)))
    batch.extend(Span[UInt8, _](_post(enc, 7, content_length=6)))
    batch.extend(Span[UInt8, _](_data(7, 6, True, 0x7A)))
    c.feed(Span[UInt8, _](batch))
    var out = c.drain()
    assert_equal(_error_code(out, 7), -1)
    assert_equal(_error_code(out, 3, 1), 1)
    assert_equal(_error_code(out, 3, 3), 1)
    assert_equal(_error_code(out, 3, 5), 1)
    assert_equal(_error_code(out, 3, 7), -1)
    assert_equal(_credit(out, 0), 10 + 10 + 4 + 6)
    _assert_only_updates_for(out, [7])
    assert_true(_credit(out, 7) <= 6)
    var ids = c.take_completed_streams()
    assert_equal(len(ids), 1)
    assert_equal(ids[0], 7)
    _assert_body(c.take_request(7).body, 6, 0x7A)


def test_interleaved_streams_keep_their_own_bodies() raises:
    """DATA for three streams interleaved in one read: each body holds
    only its own bytes, the connection credit is the sum, and each
    stream's credit is bounded by what it sent."""
    var c = _server()
    var enc = HpackEncoder()
    var batch = _post(enc, 1)
    batch.extend(Span[UInt8, _](_post(enc, 3)))
    batch.extend(Span[UInt8, _](_post(enc, 5)))
    for r in range(4):
        var last = r == 3
        batch.extend(Span[UInt8, _](_data(1, 100 + r, last, 0x41)))
        batch.extend(Span[UInt8, _](_data(3, 200 + r, last, 0x42)))
        batch.extend(Span[UInt8, _](_data(5, 300 + r, last, 0x43)))
    c.feed(Span[UInt8, _](batch))
    var out = c.drain()
    var n1 = 100 * 4 + 6
    var n3 = 200 * 4 + 6
    var n5 = 300 * 4 + 6
    assert_equal(_credit(out, 0), n1 + n3 + n5)
    assert_true(_credit(out, 1) <= n1)
    assert_true(_credit(out, 3) <= n3)
    assert_true(_credit(out, 5) <= n5)
    _assert_only_updates_for(out, [1, 3, 5])
    assert_equal(len(c.take_completed_streams()), 3)
    _assert_body(c.take_request(1).body, n1, 0x41)
    _assert_body(c.take_request(3).body, n3, 0x42)
    _assert_body(c.take_request(5).body, n5, 0x43)


def test_a_full_window_in_one_read_is_accepted_and_credited() raises:
    """A peer may spend the whole initial window before reading anything:
    65535 octets of DATA arriving in one read are accepted and credited
    back in full."""
    var c = _server()
    var enc = HpackEncoder()
    var batch = _post(enc, 1)
    for _ in range(3):
        batch.extend(Span[UInt8, _](_data(1, 16384)))
    batch.extend(Span[UInt8, _](_data(1, 16383, True)))
    c.feed(Span[UInt8, _](batch))
    var out = c.drain()
    assert_equal(_error_code(out, 7), -1)
    assert_equal(_error_code(out, 3), -1)
    assert_equal(_credit(out, 0), 65535)
    _ = c.take_completed_streams()
    _assert_body(c.take_request(1).body, 65535, 0x61)


def test_overrunning_withheld_credit_is_a_flow_control_error() raises:
    """Once the server withholds connection credit (bodies past the
    buffered cap), one DATA octet beyond the window the peer was granted
    is a connection error of type FLOW_CONTROL_ERROR."""
    var c = _server()
    var enc = HpackEncoder()
    comptime BODY = 9 * 1024 * 1024
    var conn_win = 65535
    var stream_win = 65535
    var sid = 1
    var cur_sent = 0
    c.feed(Span[UInt8, _](_post(enc, sid)))
    _ = c.drain()
    var rounds = 0
    while True:
        rounds += 1
        assert_true(rounds < 100_000)
        var batch = List[UInt8]()
        while True:
            if cur_sent == BODY:
                sid += 2
                cur_sent = 0
                stream_win = 65535
                batch.extend(Span[UInt8, _](_post(enc, sid)))
            var n = min(16384, conn_win, stream_win, BODY - cur_sent)
            if n == 0:
                break
            batch.extend(Span[UInt8, _](_data(sid, n, cur_sent + n == BODY)))
            cur_sent += n
            conn_win -= n
            stream_win -= n
        if len(batch) == 0:
            break
        c.feed(Span[UInt8, _](batch))
        var out = c.drain()
        assert_equal(_error_code(out, 7), -1)
        conn_win += _credit(out, 0)
        stream_win += _credit(out, sid)
    assert_equal(conn_win, 0)
    assert_true(stream_win > 0)
    c.feed(Span[UInt8, _](_data(sid, 1)))
    assert_equal(_error_code(c.drain(), 7), 3)


# ── server: read splits ──────────────────────────────────────────────────


def _add(
    mut wire: List[UInt8],
    mut ends: List[Int],
    mut lens: List[Int],
    piece: List[UInt8],
    is_data: Bool,
):
    wire.extend(Span[UInt8, _](piece))
    if is_data:
        ends.append(len(wire))
        lens.append(len(piece) - 9)


def test_every_feed_returns_the_credit_of_the_frames_it_completed() raises:
    """Property over read splits: whatever the chunk size, after each
    ``feed`` the connection credit written so far equals the payload of
    every DATA frame that has fully arrived, and the bodies come out
    the same."""
    var enc = HpackEncoder()
    var wire = List[UInt8]()
    var ends = List[Int]()  # offset just past each DATA frame
    var lens = List[Int]()  # its payload length

    _add(wire, ends, lens, _post(enc, 1), False)
    _add(wire, ends, lens, _data(1, 700, False, 0x31), True)
    _add(wire, ends, lens, _post(enc, 3), False)
    _add(wire, ends, lens, _data(3, 1, False, 0x33), True)
    _add(wire, ends, lens, _data(1, 0, False), True)
    _add(wire, ends, lens, _padded_data(1, 300, 20, False, 0x31), True)
    _add(wire, ends, lens, _data(3, 5000, False, 0x33), True)
    _add(wire, ends, lens, _data(1, 16384, False, 0x31), True)
    _add(wire, ends, lens, _data(3, 123, True, 0x33), True)
    _add(wire, ends, lens, _data(1, 9, True, 0x31), True)

    var sizes: List[Int] = [1, 2, 3, 7, 9, 10, 13, 64, 1000, 4096, 16393]
    sizes.append(len(wire))
    for si in range(len(sizes)):
        var step = sizes[si]
        var c = _server()
        var fed = 0
        var credited = 0
        while fed < len(wire):
            var end = min(fed + step, len(wire))
            c.feed(Span[UInt8, _](wire)[fed:end])
            fed = end
            var out = c.drain()
            assert_equal(_error_code(out, 7), -1)
            credited += _credit(out, 0)
            var expect = 0
            for k in range(len(ends)):
                if ends[k] <= fed:
                    expect += lens[k]
            assert_equal(
                credited,
                expect,
                "chunk " + String(step) + " at offset " + String(fed),
            )
        assert_equal(len(c.take_completed_streams()), 2)
        _assert_body(c.take_request(1).body, 700 + 300 + 16384 + 9, 0x31)
        _assert_body(c.take_request(3).body, 1 + 5000 + 123, 0x33)


def test_sequential_uploads_past_the_window_never_stall() raises:
    """A hundred 1000-byte uploads, one per read, total more than the
    initial connection window. A peer that only spends credit it was
    granted can always send the next one, and each read returns
    exactly its own body's credit."""
    var c = _server()
    var enc = HpackEncoder()
    var conn_win = 65535
    for i in range(100):
        var sid = 1 + 2 * i
        assert_true(conn_win >= 1000, "window " + String(conn_win))
        var batch = _post(enc, sid)
        batch.extend(Span[UInt8, _](_data(sid, 1000, True, 0x30 + i % 10)))
        conn_win -= 1000
        c.feed(Span[UInt8, _](batch))
        var out = c.drain()
        assert_equal(_error_code(out, 7), -1)
        assert_equal(_credit(out, 0), 1000)
        _assert_only_updates_for(out, [sid])
        conn_win += _credit(out, 0)
        var ids = c.take_completed_streams()
        assert_equal(len(ids), 1)
        _assert_body(c.take_request(sid).body, 1000, 0x30 + i % 10)
        var resp = Response(status=204)
        c.emit_response(sid, resp^)
        var fs = _frames(c.drain())
        assert_equal(len(fs), 1)
        assert_equal(Int(fs[0].header.type.value), 0x1)
        assert_equal(fs[0].header.stream_id, sid)


def test_connection_error_is_the_last_frame_written() raises:
    """DATA on stream 0 after a partial upload is a connection error:
    GOAWAY(PROTOCOL_ERROR) is the last frame written, and later reads
    write nothing."""
    var c = _server()
    var enc = HpackEncoder()
    var batch = _post(enc, 1)
    batch.extend(Span[UInt8, _](_data(1, 1000)))
    batch.extend(Span[UInt8, _](_data(0, 10)))
    batch.extend(Span[UInt8, _](_data(1, 1000, True)))
    c.feed(Span[UInt8, _](batch))
    var fs = _frames(c.drain())
    assert_true(len(fs) >= 1)
    var last = fs[len(fs) - 1].copy()
    assert_equal(Int(last.header.type.value), 0x7)
    assert_equal(_count(c.drain(), 0x7), 0)
    var after = _post(enc, 3)
    after.extend(Span[UInt8, _](_data(3, 10, True)))
    c.feed(Span[UInt8, _](after))
    assert_equal(len(c.drain()), 0)
    var code = (
        (Int(last.payload[4]) << 24)
        | (Int(last.payload[5]) << 16)
        | (Int(last.payload[6]) << 8)
        | Int(last.payload[7])
    )
    assert_equal(code, 1)


def test_buffered_body_cap_withholds_then_restores_connection_credit() raises:
    """Uploads that buffer more than the per-connection cap stall the
    peer: connection credit stops only once more than the cap is
    buffered, the overshoot is bounded, and each body a handler takes
    lets the peer continue. In the end every byte sent was credited."""
    var c = _server()
    var enc = HpackEncoder()
    comptime BODY = 9 * 1024 * 1024
    comptime STREAMS = 8
    var conn_win = 65535
    var stream_win = 65535
    var sent = 0
    var taken = 0
    var credited = 0
    var stalls = 0
    var next_take = 0  # index of the next stream to hand to a handler
    var cur = 0  # stream being uploaded
    var cur_sent = 0
    var started = False
    var rounds = 0
    while cur < STREAMS:
        rounds += 1
        assert_true(rounds < 100_000)
        var batch = List[UInt8]()
        while cur < STREAMS:
            var sid = 1 + 2 * cur
            if not started:
                batch.extend(Span[UInt8, _](_post(enc, sid)))
                started = True
                stream_win = 65535
            var n = min(16384, conn_win, stream_win, BODY - cur_sent)
            if n == 0:
                break
            batch.extend(
                Span[UInt8, _](_data(sid, n, cur_sent + n == BODY, 0x41 + cur))
            )
            cur_sent += n
            sent += n
            conn_win -= n
            stream_win -= n
            if cur_sent == BODY:
                cur += 1
                cur_sent = 0
                started = False
        if len(batch) == 0:
            # Out of connection window: the server is withholding.
            stalls += 1
            assert_equal(conn_win, 0)
            var buffered = sent - taken
            assert_true(
                buffered > _BUFFERED_CAP,
                "stalled with only " + String(buffered) + " buffered",
            )
            assert_true(
                buffered <= _BUFFERED_CAP + 2 * 65535,
                "credit kept flowing to " + String(buffered),
            )
            assert_true(next_take < cur, "stalled with no complete body")
            var tsid = 1 + 2 * next_take
            _ = c.take_completed_streams()
            _assert_body(c.take_request(tsid).body, BODY, 0x41 + next_take)
            next_take += 1
            taken += BODY
            var out = c.drain()
            var got = _credit(out, 0)
            credited += got
            conn_win += got
            continue
        c.feed(Span[UInt8, _](batch))
        var out = c.drain()
        assert_equal(_error_code(out, 7), -1)
        var got = _credit(out, 0)
        credited += got
        conn_win += got
        stream_win += _credit(out, 1 + 2 * cur) if started else 0
        assert_true(credited <= sent)
        if sent - taken <= _BUFFERED_CAP:
            assert_equal(credited, sent)
    assert_true(stalls >= 1)
    _ = c.take_completed_streams()
    while next_take < STREAMS:
        _assert_body(
            c.take_request(1 + 2 * next_take).body, BODY, 0x41 + next_take
        )
        next_take += 1
    credited += _credit(c.drain(), 0)
    assert_equal(credited, sent)
    assert_equal(sent, BODY * STREAMS)


# ── client ───────────────────────────────────────────────────────────────


struct _Tally(Copyable, Movable):
    var received: Int
    """Response DATA payload octets the server wrote."""
    var credit: Int
    """Connection credit the client wrote."""

    def __init__(out self):
        self.received = 0
        self.credit = 0


def _shuttle(
    mut client: Http2ClientConnection,
    mut server: Http2Connection,
    mut t: _Tally,
) raises:
    """Move bytes both ways until both sides are quiet."""
    for _ in range(64):
        var moved = False
        var c_out = client.drain()
        if len(c_out) > 0:
            t.credit += _credit(c_out, 0)
            server.feed(Span[UInt8, _](c_out))
            moved = True
        var s_out = server.drain()
        if len(s_out) > 0:
            var fs = _frames(s_out)
            for i in range(len(fs)):
                if Int(fs[i].header.type.value) == 0x0:
                    t.received += len(fs[i].payload)
            client.feed(Span[UInt8, _](s_out))
            moved = True
        if not moved:
            return
    raise Error("shuttle did not settle")


def test_client_returns_credit_for_response_bodies() raises:
    """Twelve 8000-byte responses (more than the initial window) all
    arrive, and the client hands back exactly as much connection credit
    as it received DATA."""
    var client = Http2ClientConnection()
    var server = Http2Connection()
    var t = _Tally()
    # The client's first bytes start with the 24-octet magic.
    server.feed(Span[UInt8, _](client.drain()))
    _shuttle(client, server, t)
    for i in range(12):
        var sid = client.next_stream_id()
        var empty = List[UInt8]()
        client.send_request(
            sid,
            "GET",
            "http",
            "example.com",
            "/",
            List[HpackHeader](),
            Span(empty),
        )
        _shuttle(client, server, t)
        _ = server.take_completed_streams()
        _ = server.take_request(sid)
        var resp = Response(status=200)
        resp.body = List[UInt8](length=8000, fill=UInt8(0x61 + i))
        server.emit_response(sid, resp^)
        _shuttle(client, server, t)
        assert_true(client.response_ready(sid), "response " + String(i))
        var r = client.take_response(sid)
        _assert_body(r.body, 8000, 0x61 + i)
        _shuttle(client, server, t)
    assert_equal(t.received, 12 * 8000)
    assert_equal(t.credit, t.received)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
