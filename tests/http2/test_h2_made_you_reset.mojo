"""Regression tests for HTTP/2 MadeYouReset (CVE-2025-8671) and control-frame floods.

Verifies:
- Server-initiated RST_STREAM (WINDOW_UPDATE(0), WINDOW_UPDATE overflow,
  PRIORITY self-dependency, Content-Length mismatch) appends the stream id to
  ``reset_streams`` so parked / deferred handlers and streaming responses are
  cancelled immediately instead of burning backend resources.
- Repeating client-triggered server resets past ``_SERVER_RST_FLOOD_THRESHOLD``
  (200) escalates to ``GOAWAY(ENHANCE_YOUR_CALM)`` on both slow and fast paths.
- Non-ACK PING, non-ACK SETTINGS, PRIORITY, and empty non-END_STREAM DATA
  floods escalate to ``GOAWAY(ENHANCE_YOUR_CALM)``.
- Healthy interleaved requests and periodic PINGs decay cleanly without tripping.
"""

from std.testing import assert_equal, assert_false, assert_true, TestSuite

from flare.http import Response, Status
from flare.http2 import (
    Frame,
    FrameFlags,
    FrameType,
    H2_PREFACE,
    HpackEncoder,
    HpackHeader,
    Http2Connection,
    Http2ErrorCode,
    encode_frame,
    parse_frame,
)
from flare.http2.state import (
    Connection,
    _CONTROL_FLOOD_THRESHOLD,
    _EMPTY_DATA_FLOOD_THRESHOLD,
    _SERVER_RST_FLOOD_THRESHOLD,
)


def _preface_bytes() -> List[UInt8]:
    var out = List[UInt8](String(H2_PREFACE).as_bytes())
    var st = Frame()
    st.header.type = FrameType.SETTINGS()
    out.extend(Span[UInt8, _](encode_frame(st)))
    return out^


def _headers_frame(
    sid: Int,
    mut enc: HpackEncoder,
    end_stream: Bool = False,
    content_length: String = "",
) raises -> Frame:
    var hdrs = List[HpackHeader]()
    hdrs.append(HpackHeader(":method", "POST" if not end_stream else "GET"))
    hdrs.append(HpackHeader(":scheme", "https"))
    hdrs.append(HpackHeader(":path", "/work"))
    hdrs.append(HpackHeader(":authority", "example.com"))
    if content_length.byte_length() > 0:
        hdrs.append(HpackHeader("content-length", content_length))
    var f = Frame()
    f.header.type = FrameType.HEADERS()
    f.header.stream_id = sid
    var flags = FrameFlags.END_HEADERS()
    if end_stream:
        flags |= FrameFlags.END_STREAM()
    f.header.flags = FrameFlags(flags)
    f.payload = enc.encode(Span[HpackHeader, _](hdrs))
    f.header.length = len(f.payload)
    return f^


def _window_update_frame(sid: Int, inc: Int) -> Frame:
    var f = Frame()
    f.header.type = FrameType.WINDOW_UPDATE()
    f.header.stream_id = sid
    f.payload.append(UInt8((inc >> 24) & 0x7F))
    f.payload.append(UInt8((inc >> 16) & 0xFF))
    f.payload.append(UInt8((inc >> 8) & 0xFF))
    f.payload.append(UInt8(inc & 0xFF))
    f.header.length = 4
    return f^


def _priority_frame(sid: Int, dep: Int) -> Frame:
    var f = Frame()
    f.header.type = FrameType.PRIORITY()
    f.header.stream_id = sid
    f.payload.append(UInt8((dep >> 24) & 0x7F))
    f.payload.append(UInt8((dep >> 16) & 0xFF))
    f.payload.append(UInt8((dep >> 8) & 0xFF))
    f.payload.append(UInt8(dep & 0xFF))
    f.payload.append(UInt8(15))
    f.header.length = 5
    return f^


def _ping_frame() -> Frame:
    var f = Frame()
    f.header.type = FrameType.PING()
    for i in range(8):
        f.payload.append(UInt8(i))
    f.header.length = 8
    return f^


def _goaway_error_in_bytes(data: List[UInt8]) raises -> Int:
    """Scan encoded H2 frames and return the GOAWAY error code, or -1."""
    var off = 0
    while off + 9 <= len(data):
        var plen = (
            (Int(data[off]) << 16)
            | (Int(data[off + 1]) << 8)
            | Int(data[off + 2])
        )
        if off + 9 + plen > len(data):
            break
        var parsed = parse_frame(Span[UInt8, _](data)[off : off + 9 + plen])
        if not parsed:
            break
        var f = parsed.value().copy()
        if (
            f.header.type.value == FrameType.GOAWAY().value
            and len(f.payload) >= 8
        ):
            return (
                (Int(f.payload[4]) << 24)
                | (Int(f.payload[5]) << 16)
                | (Int(f.payload[6]) << 8)
                | Int(f.payload[7])
            )
        off += 9 + plen
    return -1


def _drain_outbox(mut srv: Http2Connection) -> List[UInt8]:
    var out = srv.outbox.copy()
    srv.outbox.clear()
    return out^


def test_window_update_zero_propagates_to_reset_streams() raises:
    var c = Connection()
    var enc = HpackEncoder()
    _ = c.handle_frame(_headers_frame(1, enc, end_stream=False))
    var out = c.handle_frame(_window_update_frame(1, 0))
    assert_equal(len(out), 1)
    assert_equal(
        Int(out[0].header.type.value), Int(FrameType.RST_STREAM().value)
    )
    assert_equal(len(c.reset_streams), 1)
    assert_equal(c.reset_streams[0], 1)


def test_window_update_overflow_propagates_to_reset_streams() raises:
    var c = Connection()
    var enc = HpackEncoder()
    _ = c.handle_frame(_headers_frame(1, enc, end_stream=False))
    var out = c.handle_frame(_window_update_frame(1, 0x7FFFFFFF))
    assert_equal(len(out), 1)
    assert_equal(
        Int(out[0].header.type.value), Int(FrameType.RST_STREAM().value)
    )
    assert_equal(len(c.reset_streams), 1)
    assert_equal(c.reset_streams[0], 1)


def test_priority_self_dependency_propagates_to_reset_streams() raises:
    var c = Connection()
    var enc = HpackEncoder()
    _ = c.handle_frame(_headers_frame(1, enc, end_stream=False))
    var out = c.handle_frame(_priority_frame(1, 1))
    assert_equal(len(out), 1)
    assert_equal(
        Int(out[0].header.type.value), Int(FrameType.RST_STREAM().value)
    )
    assert_equal(len(c.reset_streams), 1)
    assert_equal(c.reset_streams[0], 1)


def test_made_you_reset_flood_triggers_goaway_enhance_your_calm() raises:
    var c = Connection()
    var enc = HpackEncoder()
    var saw_goaway = False
    var goaway_code = -1
    var total = _SERVER_RST_FLOOD_THRESHOLD + 5
    for i in range(total):
        var sid = 2 * i + 1
        _ = c.handle_frame(_headers_frame(sid, enc, end_stream=False))
        var out = c.handle_frame(_window_update_frame(sid, 0))
        for j in range(len(out)):
            if out[j].header.type.value == FrameType.GOAWAY().value:
                saw_goaway = True
                goaway_code = (
                    (Int(out[j].payload[4]) << 24)
                    | (Int(out[j].payload[5]) << 16)
                    | (Int(out[j].payload[6]) << 8)
                    | Int(out[j].payload[7])
                )
    assert_true(saw_goaway, "MadeYouReset flood must emit GOAWAY")
    assert_equal(goaway_code, Http2ErrorCode.ENHANCE_YOUR_CALM().value)
    assert_true(c.goaway_sent)


def test_made_you_reset_fast_path_cl_mismatch_triggers_goaway() raises:
    var srv = Http2Connection()
    srv.feed(Span[UInt8, _](_preface_bytes()))
    _ = _drain_outbox(srv)

    var enc = HpackEncoder()
    var saw_goaway_code = -1
    for i in range(_SERVER_RST_FLOOD_THRESHOLD + 5):
        var sid = 2 * i + 1
        var raw = encode_frame(
            _headers_frame(sid, enc, end_stream=True, content_length="10")
        )
        srv.feed(Span[UInt8, _](raw))
        var resets = srv.take_reset_streams()
        assert_equal(len(resets), 1)
        assert_equal(resets[0], sid)
        var out = _drain_outbox(srv)
        var code = _goaway_error_in_bytes(out)
        if code >= 0:
            saw_goaway_code = code
            break
    assert_equal(saw_goaway_code, Http2ErrorCode.ENHANCE_YOUR_CALM().value)


def test_ping_flood_fast_path_triggers_goaway_enhance_your_calm() raises:
    var srv = Http2Connection()
    srv.feed(Span[UInt8, _](_preface_bytes()))
    _ = _drain_outbox(srv)

    var ping_bytes = encode_frame(_ping_frame())
    var saw_goaway_code = -1
    for _ in range(_CONTROL_FLOOD_THRESHOLD + 5):
        srv.feed(Span[UInt8, _](ping_bytes))
        var out = _drain_outbox(srv)
        var code = _goaway_error_in_bytes(out)
        if code >= 0:
            saw_goaway_code = code
            break
    assert_equal(saw_goaway_code, Http2ErrorCode.ENHANCE_YOUR_CALM().value)


def test_settings_flood_triggers_goaway_enhance_your_calm() raises:
    var c = Connection()
    var saw_goaway = False
    var goaway_code = -1
    for _ in range(_CONTROL_FLOOD_THRESHOLD + 5):
        var st = Frame()
        st.header.type = FrameType.SETTINGS()
        var out = c.handle_frame(st^)
        for j in range(len(out)):
            if out[j].header.type.value == FrameType.GOAWAY().value:
                saw_goaway = True
                goaway_code = (
                    (Int(out[j].payload[4]) << 24)
                    | (Int(out[j].payload[5]) << 16)
                    | (Int(out[j].payload[6]) << 8)
                    | Int(out[j].payload[7])
                )
        if saw_goaway:
            break
    assert_true(saw_goaway, "SETTINGS flood must emit GOAWAY")
    assert_equal(goaway_code, Http2ErrorCode.ENHANCE_YOUR_CALM().value)


def test_priority_flood_triggers_goaway_enhance_your_calm() raises:
    var c = Connection()
    var saw_goaway = False
    var goaway_code = -1
    for _ in range(_CONTROL_FLOOD_THRESHOLD + 5):
        var out = c.handle_frame(_priority_frame(1, 0))
        for j in range(len(out)):
            if out[j].header.type.value == FrameType.GOAWAY().value:
                saw_goaway = True
                goaway_code = (
                    (Int(out[j].payload[4]) << 24)
                    | (Int(out[j].payload[5]) << 16)
                    | (Int(out[j].payload[6]) << 8)
                    | Int(out[j].payload[7])
                )
        if saw_goaway:
            break
    assert_true(saw_goaway, "PRIORITY flood must emit GOAWAY")
    assert_equal(goaway_code, Http2ErrorCode.ENHANCE_YOUR_CALM().value)


def test_empty_data_flood_triggers_goaway_enhance_your_calm() raises:
    var srv = Http2Connection()
    srv.feed(Span[UInt8, _](_preface_bytes()))
    _ = _drain_outbox(srv)

    var enc = HpackEncoder()
    var open_bytes = encode_frame(_headers_frame(1, enc, end_stream=False))
    srv.feed(Span[UInt8, _](open_bytes))
    _ = _drain_outbox(srv)

    var empty_data = Frame()
    empty_data.header.type = FrameType.DATA()
    empty_data.header.stream_id = 1
    var empty_bytes = encode_frame(empty_data)

    var saw_goaway_code = -1
    for _ in range(_EMPTY_DATA_FLOOD_THRESHOLD + 5):
        srv.feed(Span[UInt8, _](empty_bytes))
        var out = _drain_outbox(srv)
        var code = _goaway_error_in_bytes(out)
        if code >= 0:
            saw_goaway_code = code
            break
    assert_equal(saw_goaway_code, Http2ErrorCode.ENHANCE_YOUR_CALM().value)


def test_healthy_interleaved_requests_and_pings_do_not_trip() raises:
    var srv = Http2Connection()
    srv.feed(Span[UInt8, _](_preface_bytes()))
    _ = _drain_outbox(srv)

    var enc = HpackEncoder()
    var ping_bytes = encode_frame(_ping_frame())
    for i in range(_CONTROL_FLOOD_THRESHOLD + 200):
        var sid = 2 * i + 1
        var req_bytes = encode_frame(_headers_frame(sid, enc, end_stream=True))
        srv.feed(Span[UInt8, _](req_bytes))
        _ = srv.take_request(sid)
        srv.emit_response(sid, Response(Status.OK))
        srv.feed(Span[UInt8, _](ping_bytes))
        var out = _drain_outbox(srv)
        assert_equal(_goaway_error_in_bytes(out), -1)
    assert_false(srv.conn.goaway_sent)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
