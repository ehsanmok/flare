"""Deterministic property tests for HTTP/2 frame & stream state machine.

Covers four high-impact RFC 9113 state-machine defects:
  * H2-08 (2ab32f02): The first frame after the 24-octet client preface
    MUST be a non-ACK SETTINGS frame; PING, SETTINGS ACK, WINDOW_UPDATE,
    or HEADERS first draws GOAWAY(PROTOCOL_ERROR).
  * H2-11 (16841b0d): ``SETTINGS_MAX_CONCURRENT_STREAMS = 0`` admits no
    new stream (refuses every client stream with RST_STREAM(REFUSED_STREAM)),
    while positive limits admit up to ``max_concurrent_streams`` streams.
  * H2-07 (079afaa0): Any GOAWAY with payload length < 8 octets draws
    GOAWAY(FRAME_SIZE_ERROR); length >= 8 is accepted.
  * H2-01 (0a8720b8): Connection-level ``recv_window`` is a hard bound on
    inbound DATA frames; DATA exceeding ``recv_window`` draws
    GOAWAY(FLOW_CONTROL_ERROR).
  * Also checks H2-06 (HEADERS on stream 0 -> GOAWAY(PROTOCOL_ERROR)) and
    H2-15 (even client stream id -> GOAWAY(PROTOCOL_ERROR)).
"""

from std.testing import assert_equal, assert_true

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
from flare.http2.state import Connection


def _mk_frame(
    ft: FrameType,
    flags: UInt8,
    sid: Int,
    var payload: List[UInt8],
) -> Frame:
    var f = Frame()
    f.header.length = len(payload)
    f.header.type = ft.copy()
    f.header.flags = FrameFlags(flags)
    f.header.stream_id = sid
    f.payload = payload^
    return f^


def _goaway_error_code(frames: List[Frame]) -> Int:
    for i in range(len(frames)):
        if (
            frames[i].header.type.value == FrameType.GOAWAY().value
            and len(frames[i].payload) >= 8
        ):
            return (
                (Int(frames[i].payload[4]) << 24)
                | (Int(frames[i].payload[5]) << 16)
                | (Int(frames[i].payload[6]) << 8)
                | Int(frames[i].payload[7])
            )
    return -1


def _first_goaway_in_bytes(buf: Span[UInt8, _]) raises -> Int:
    var off = 0
    while off + 9 <= len(buf):
        var got = parse_frame(buf[off:])
        if not got:
            break
        var f = got.take()
        off += 9 + f.header.length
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
    return -1


def _encoded_get_headers() -> List[UInt8]:
    var hdrs = List[HpackHeader]()
    hdrs.append(HpackHeader(":method", "GET"))
    hdrs.append(HpackHeader(":scheme", "https"))
    hdrs.append(HpackHeader(":path", "/"))
    hdrs.append(HpackHeader(":authority", "example.com"))
    var enc = HpackEncoder()
    return enc.encode(hdrs)


def test_preface_must_be_followed_by_non_ack_settings() raises:
    """H2-08: PING, SETTINGS ACK, WINDOW_UPDATE first all draw GOAWAY(PROTOCOL_ERROR).
    """
    var preface = List[UInt8](String(H2_PREFACE).as_bytes())

    var bad_frames = List[Frame]()
    bad_frames.append(
        _mk_frame(
            FrameType.PING(),
            UInt8(0),
            0,
            List[UInt8](length=8, fill=UInt8(0)),
        )
    )
    bad_frames.append(
        _mk_frame(
            FrameType.SETTINGS(),
            FrameFlags.ACK(),
            0,
            List[UInt8](),
        )
    )
    var wu = List[UInt8](length=4, fill=UInt8(0))
    wu[3] = UInt8(1)
    bad_frames.append(_mk_frame(FrameType.WINDOW_UPDATE(), UInt8(0), 0, wu^))

    for i in range(len(bad_frames)):
        var srv = Http2Connection()
        var wire = preface.copy()
        var fb = encode_frame(bad_frames[i])
        for b in fb:
            wire.append(b)
        srv.feed(Span[UInt8, _](wire))
        var code = _first_goaway_in_bytes(Span[UInt8, _](srv.outbox))
        assert_equal(
            code,
            Http2ErrorCode.PROTOCOL_ERROR().value,
            "H2-08: non-SETTINGS first frame #"
            + String(i)
            + " must emit GOAWAY(PROTOCOL_ERROR)",
        )

    # Valid empty non-ACK SETTINGS first succeeds with no GOAWAY.
    var srv_ok = Http2Connection()
    var wire_ok = preface.copy()
    var ok_settings = encode_frame(
        _mk_frame(FrameType.SETTINGS(), UInt8(0), 0, List[UInt8]())
    )
    for b in ok_settings:
        wire_ok.append(b)
    srv_ok.feed(Span[UInt8, _](wire_ok))
    assert_equal(_first_goaway_in_bytes(Span[UInt8, _](srv_ok.outbox)), -1)
    assert_true(srv_ok.peer_settings_seen)


def test_max_concurrent_streams_zero_refuses_every_stream() raises:
    """H2-11: max_concurrent_streams == 0 refuses every new stream."""
    var conn = Connection()
    conn.max_concurrent_streams = 0
    var block = _encoded_get_headers()

    for k in range(3):
        var sid = 1 + 2 * k
        var f = _mk_frame(
            FrameType.HEADERS(), FrameFlags.END_HEADERS(), sid, block.copy()
        )
        var reply = conn.handle_frame(f^)
        var saw_refused = False
        for i in range(len(reply)):
            if (
                reply[i].header.type.value == FrameType.RST_STREAM().value
                and reply[i].header.stream_id == sid
                and len(reply[i].payload) >= 4
            ):
                var ec = (
                    (Int(reply[i].payload[0]) << 24)
                    | (Int(reply[i].payload[1]) << 16)
                    | (Int(reply[i].payload[2]) << 8)
                    | Int(reply[i].payload[3])
                )
                if ec == Http2ErrorCode.REFUSED_STREAM().value:
                    saw_refused = True
        assert_true(
            saw_refused,
            "H2-11: stream "
            + String(sid)
            + " must be refused when max_concurrent_streams == 0",
        )


def test_goaway_shorter_than_8_octets_is_frame_size_error() raises:
    """H2-07: GOAWAY payload length 0..7 -> FRAME_SIZE_ERROR; >= 8 -> accepted.
    """
    for plen in range(0, 8):
        var conn = Connection()
        var f = _mk_frame(
            FrameType.GOAWAY(),
            UInt8(0),
            0,
            List[UInt8](length=plen, fill=UInt8(0)),
        )
        var reply = conn.handle_frame(f^)
        assert_equal(
            _goaway_error_code(reply),
            Http2ErrorCode.FRAME_SIZE_ERROR().value,
            "H2-07: GOAWAY plen=" + String(plen) + " must be FRAME_SIZE_ERROR",
        )

    for plen in range(8, 13):
        var conn = Connection()
        var f = _mk_frame(
            FrameType.GOAWAY(),
            UInt8(0),
            0,
            List[UInt8](length=plen, fill=UInt8(0)),
        )
        var reply = conn.handle_frame(f^)
        assert_equal(_goaway_error_code(reply), -1)
        assert_true(conn.goaway_received)


def test_connection_recv_window_enforced_on_data() raises:
    """H2-01: DATA exceeding connection recv_window draws GOAWAY(FLOW_CONTROL_ERROR).
    """
    var conn = Connection()
    var block = _encoded_get_headers()
    _ = conn.handle_frame(
        _mk_frame(FrameType.HEADERS(), FrameFlags.END_HEADERS(), 1, block^)
    )

    conn.recv_window = 16
    var reply = conn.handle_frame(
        _mk_frame(
            FrameType.DATA(),
            UInt8(0),
            1,
            List[UInt8](length=17, fill=UInt8(0x41)),
        )
    )
    assert_equal(
        _goaway_error_code(reply),
        Http2ErrorCode.FLOW_CONTROL_ERROR().value,
        "H2-01: DATA > recv_window must emit GOAWAY(FLOW_CONTROL_ERROR)",
    )


def test_headers_on_stream_zero_and_even_stream_id() raises:
    """H2-06 / H2-15: HEADERS on stream 0 or even stream id -> PROTOCOL_ERROR.
    """
    var block = _encoded_get_headers()

    var c0 = Connection()
    assert_equal(
        _goaway_error_code(
            c0.handle_frame(
                _mk_frame(
                    FrameType.HEADERS(),
                    FrameFlags.END_HEADERS(),
                    0,
                    block.copy(),
                )
            )
        ),
        Http2ErrorCode.PROTOCOL_ERROR().value,
    )

    var c2 = Connection()
    assert_equal(
        _goaway_error_code(
            c2.handle_frame(
                _mk_frame(
                    FrameType.HEADERS(), FrameFlags.END_HEADERS(), 2, block^
                )
            )
        ),
        Http2ErrorCode.PROTOCOL_ERROR().value,
    )


def main() raises:
    test_preface_must_be_followed_by_non_ack_settings()
    test_max_concurrent_streams_zero_refuses_every_stream()
    test_goaway_shorter_than_8_octets_is_frame_size_error()
    test_connection_recv_window_enforced_on_data()
    test_headers_on_stream_zero_and_even_stream_id()
    print("PASS: test_h2_state_machine_property")
