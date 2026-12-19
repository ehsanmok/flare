"""Unit tests for QUIC connection + stream state machines
(``flare.quic.state`` -- RFC 9000 §3 + §10).

The state machine is exercised through :func:`handle_frame_buf`,
which parses one wire frame from the supplied buffer and routes
the matching :trait:`FrameHandler` callback into the connection's
state transitions. Each test builds the frame bytes with the
per-type encoder and asserts the resulting :class:`ConnectionEvents`
plus the connection-level bookkeeping (``last_activity_us``,
``ack_pending``, the stream map).
"""

from std.testing import assert_equal, assert_true, assert_false
from std.collections import List
from std.collections.span import Span

from flare.quic import (
    CONN_STATE_CLOSING,
    CONN_STATE_DRAINING,
    CONN_STATE_ESTABLISHED,
    CONN_STATE_HANDSHAKE,
    Connection,
    ConnectionEvents,
    STREAM_STATE_HALF_CLOSED_REMOTE,
    STREAM_STATE_OPEN,
    Stream,
    apply_handshake_done,
    apply_max_data,
    connection_close,
    empty_events,
    handle_frame_buf,
    is_idle_timeout_expired,
    mark_handshake_complete,
    new_connection,
    new_stream,
)
from flare.quic.state import (
    apply_reset_stream,
    apply_stop_sending,
    dispatch_frames,
)
from flare.quic.frame import (
    AckFrame,
    AckRange,
    ConnectionCloseFrame,
    EcnCounts,
    FRAME_TYPE_ACK,
    FRAME_TYPE_CONNECTION_CLOSE_TRANSPORT,
    FRAME_TYPE_HANDSHAKE_DONE,
    FRAME_TYPE_MAX_DATA,
    FRAME_TYPE_PADDING,
    FRAME_TYPE_PING,
    FRAME_TYPE_STREAM_BASE,
    MaxDataFrame,
    NewConnectionIdFrame,
    PathChallengeFrame,
    PathResponseFrame,
    ResetStreamFrame,
    RetireConnectionIdFrame,
    StopSendingFrame,
    StreamFrame,
    encode_ack,
    encode_connection_close,
    encode_handshake_done,
    encode_max_data,
    encode_new_connection_id,
    encode_padding,
    encode_path_challenge,
    encode_path_response,
    encode_ping,
    encode_retire_connection_id,
    encode_stream,
)


def _ncid_bytes(
    seq: UInt64, retire: UInt64, cid_byte: UInt8
) raises -> List[UInt8]:
    """Encode one NEW_CONNECTION_ID with a 4-byte CID + 16-byte
    reset token, all derived from ``cid_byte`` for easy asserts."""
    var cid = List[UInt8]()
    for _ in range(4):
        cid.append(cid_byte)
    var token = List[UInt8]()
    for _ in range(16):
        token.append(cid_byte)
    var buf = List[UInt8]()
    encode_new_connection_id(
        NewConnectionIdFrame(
            sequence_number=seq,
            retire_prior_to=retire,
            connection_id=cid^,
            stateless_reset_token=token^,
        ),
        buf,
    )
    return buf^


def _path_data(fill: UInt8) -> List[UInt8]:
    var d = List[UInt8]()
    for _ in range(8):
        d.append(fill)
    return d^


def test_initial_connection_state() raises:
    var conn = new_connection()
    assert_equal(conn.state, CONN_STATE_HANDSHAKE)
    assert_false(conn.handshake_complete)
    assert_equal(conn.last_activity_us, UInt64(0))


def test_handshake_done_advances_state() raises:
    var conn = new_connection()
    var events = empty_events()
    var buf = List[UInt8]()
    encode_handshake_done(buf)
    var consumed = handle_frame_buf(
        conn, Span[UInt8, _](buf), UInt64(100), events
    )
    assert_equal(consumed, 1)
    assert_true(events.handshake_done)
    assert_true(conn.handshake_complete)
    assert_equal(conn.state, CONN_STATE_ESTABLISHED)


def test_unknown_frame_body_is_not_reparsed() raises:
    """QUIC-01: ``21 1c 00 00 00`` is an unknown frame type 0x21 followed
    by bytes that would be a CONNECTION_CLOSE. The payload is a
    FRAME_ENCODING_ERROR; the body must never run as frames."""
    var conn = new_connection()
    var events = empty_events()
    var payload = List[UInt8]()
    payload.append(0x21)
    payload.append(0x1C)
    payload.append(0x00)
    payload.append(0x00)
    payload.append(0x00)
    var raised = False
    try:
        dispatch_frames(
            conn, Span[UInt8, _](payload), UInt64(100), events, False
        )
    except e:
        raised = True
        assert_true("FRAME_ENCODING_ERROR" in String(e))
    assert_true(raised, "unknown frame type was accepted")
    assert_false(events.connection_closed)
    assert_equal(conn.state, CONN_STATE_CLOSING)
    assert_equal(conn.close_error_code, UInt64(0x07))


def test_handshake_done_does_not_reopen_closed_connection() raises:
    """QUIC-04: CONNECTION_CLOSE then HANDSHAKE_DONE in one payload leaves
    the connection DRAINING, and HANDSHAKE_DONE after a local close leaves it
    CLOSING (RFC 9000 sec 10.2: closing / draining only lead to closed)."""
    var conn = new_connection()
    var events = empty_events()
    var payload = List[UInt8]()
    payload.append(0x1C)  # CONNECTION_CLOSE (transport)
    payload.append(0x00)
    payload.append(0x00)
    payload.append(0x00)
    encode_handshake_done(payload)
    dispatch_frames(conn, Span[UInt8, _](payload), UInt64(100), events, False)
    assert_true(events.connection_closed)
    assert_equal(conn.state, CONN_STATE_DRAINING)
    assert_false(events.handshake_done)
    assert_false(conn.handshake_complete)

    var conn2 = new_connection()
    var ev2 = empty_events()
    connection_close(conn2, UInt64(0), "bye")
    assert_equal(conn2.state, CONN_STATE_CLOSING)
    var hd = List[UInt8]()
    encode_handshake_done(hd)
    _ = handle_frame_buf(conn2, Span[UInt8, _](hd), UInt64(200), ev2)
    assert_equal(conn2.state, CONN_STATE_CLOSING)
    assert_false(ev2.handshake_done)


def test_mark_handshake_complete_explicit_hook() raises:
    var conn = new_connection()
    var events = empty_events()
    mark_handshake_complete(conn, UInt64(50), events)
    assert_true(events.handshake_done)
    assert_equal(conn.state, CONN_STATE_ESTABLISHED)


def test_stream_frame_opens_stream() raises:
    var conn = new_connection()
    var data = List[UInt8]()
    data.append(UInt8(0x41))
    var buf = List[UInt8]()
    encode_stream(
        StreamFrame(
            stream_id=UInt64(4), offset=UInt64(0), data=data^, fin=False
        ),
        buf,
    )
    var events = empty_events()
    _ = handle_frame_buf(conn, Span[UInt8, _](buf), UInt64(100), events)
    assert_equal(len(events.new_streams), 1)
    assert_equal(events.new_streams[0], UInt64(4))
    assert_equal(len(events.finished_streams), 0)


def test_stream_frame_with_fin_finishes_stream() raises:
    var conn = new_connection()
    var data = List[UInt8]()
    data.append(UInt8(0x41))
    var buf = List[UInt8]()
    encode_stream(
        StreamFrame(
            stream_id=UInt64(0), offset=UInt64(0), data=data^, fin=True
        ),
        buf,
    )
    var events = empty_events()
    _ = handle_frame_buf(conn, Span[UInt8, _](buf), UInt64(100), events)
    assert_equal(len(events.finished_streams), 1)
    var s_opt = conn.streams.get(UInt64(0))
    assert_true(Bool(s_opt))
    assert_equal(s_opt.value().state, STREAM_STATE_HALF_CLOSED_REMOTE)


def test_ack_eliciting_flag_flips_pending() raises:
    var conn = new_connection()
    var events = empty_events()
    var buf = List[UInt8]()
    encode_ping(buf)
    _ = handle_frame_buf(conn, Span[UInt8, _](buf), UInt64(100), events)
    assert_true(conn.ack_pending)


def test_padding_does_not_flip_ack_pending() raises:
    var conn = new_connection()
    var events = empty_events()
    var buf = List[UInt8]()
    encode_padding(1, buf)
    _ = handle_frame_buf(conn, Span[UInt8, _](buf), UInt64(100), events)
    assert_false(conn.ack_pending)


def test_max_data_advances_send_limit() raises:
    var conn = new_connection(initial_max_data=UInt64(1000))
    var buf = List[UInt8]()
    encode_max_data(MaxDataFrame(maximum_data=UInt64(5000)), buf)
    var events = empty_events()
    _ = handle_frame_buf(conn, Span[UInt8, _](buf), UInt64(100), events)
    assert_equal(conn.max_data_send, UInt64(5000))


def test_connection_close_frame_drains() raises:
    var conn = new_connection()
    var hs_events = empty_events()
    mark_handshake_complete(conn, UInt64(50), hs_events)
    var reason = List[UInt8]()
    for b in String("oops").as_bytes():
        reason.append(b)
    var buf = List[UInt8]()
    encode_connection_close(
        ConnectionCloseFrame(
            application=False,
            error_code=UInt64(0x100),
            frame_type=UInt64(0),
            reason_phrase=reason^,
        ),
        buf,
    )
    var events = empty_events()
    _ = handle_frame_buf(conn, Span[UInt8, _](buf), UInt64(200), events)
    assert_true(events.connection_closed)
    assert_equal(events.error_code, UInt64(0x100))
    assert_equal(conn.state, CONN_STATE_DRAINING)


def test_connection_close_explicit_helper() raises:
    var conn = new_connection()
    connection_close(conn, UInt64(0x42), "bye")
    assert_equal(conn.close_error_code, UInt64(0x42))
    assert_equal(len(conn.close_reason), 3)


def test_idle_timeout_detection() raises:
    var conn = new_connection(idle_timeout_us=UInt64(1_000_000))
    var events = empty_events()
    var buf = List[UInt8]()
    encode_ping(buf)
    _ = handle_frame_buf(conn, Span[UInt8, _](buf), UInt64(100), events)
    assert_false(is_idle_timeout_expired(conn, UInt64(500_000)))
    assert_true(is_idle_timeout_expired(conn, UInt64(2_000_000)))


def test_flow_control_violation_raises() raises:
    var conn = new_connection(initial_max_data=UInt64(2))
    var data = List[UInt8]()
    for _ in range(10):
        data.append(UInt8(0x41))
    var buf = List[UInt8]()
    encode_stream(
        StreamFrame(
            stream_id=UInt64(0), offset=UInt64(0), data=data^, fin=False
        ),
        buf,
    )
    var events = empty_events()
    var raised = False
    try:
        _ = handle_frame_buf(conn, Span[UInt8, _](buf), UInt64(100), events)
    except:
        raised = True
    assert_true(raised)


def test_ack_frame_advances_largest_acked() raises:
    # An inbound ACK names the largest packet WE sent that the peer
    # received -- it advances largest_acked_by_peer and must leave
    # largest_received_packet (our inbound pn-decode base) untouched.
    var conn = new_connection()
    var ack = AckFrame(
        largest_acknowledged=UInt64(42),
        ack_delay=UInt64(0),
        first_ack_range=UInt64(0),
        ranges=List[AckRange](),
        ecn=List[EcnCounts](),
    )
    var buf = List[UInt8]()
    encode_ack(ack, buf)
    var events = empty_events()
    _ = handle_frame_buf(conn, Span[UInt8, _](buf), UInt64(100), events)
    assert_equal(conn.largest_acked_by_peer, UInt64(42))
    assert_equal(conn.largest_received_packet, UInt64(0))


def test_new_connection_id_stores_peer_cid() raises:
    var conn = new_connection()
    var events = empty_events()
    var buf = _ncid_bytes(UInt64(1), UInt64(0), UInt8(0xAB))
    _ = handle_frame_buf(conn, Span[UInt8, _](buf), UInt64(100), events)
    var got = conn.peer_cids.get(UInt64(1))
    assert_true(Bool(got))
    assert_equal(len(got.value().cid), 4)
    assert_equal(got.value().cid[0], UInt8(0xAB))
    assert_equal(len(events.retire_connection_ids), 0)
    assert_true(conn.ack_pending)


def test_new_connection_id_retire_prior_to_queues_retire() raises:
    var conn = new_connection()
    var events = empty_events()
    var b0 = _ncid_bytes(UInt64(0), UInt64(0), UInt8(0x10))
    _ = handle_frame_buf(conn, Span[UInt8, _](b0), UInt64(100), events)
    var b1 = _ncid_bytes(UInt64(1), UInt64(0), UInt8(0x11))
    _ = handle_frame_buf(conn, Span[UInt8, _](b1), UInt64(100), events)
    # seq=2, retire_prior_to=2 retires seqs 0 and 1.
    var ev2 = empty_events()
    var b2 = _ncid_bytes(UInt64(2), UInt64(2), UInt8(0x12))
    _ = handle_frame_buf(conn, Span[UInt8, _](b2), UInt64(100), ev2)
    assert_false(Bool(conn.peer_cids.get(UInt64(0))))
    assert_false(Bool(conn.peer_cids.get(UInt64(1))))
    assert_true(Bool(conn.peer_cids.get(UInt64(2))))
    assert_equal(len(ev2.retire_connection_ids), 2)
    assert_equal(conn.active_dcid_seq, UInt64(2))


def test_new_connection_id_bad_length_raises() raises:
    # Hand-craft a NCID with a zero-length CID; the parser must
    # reject it before the handler runs.
    var conn = new_connection()
    var events = empty_events()
    var buf = List[UInt8]()
    buf.append(UInt8(0x18))  # NEW_CONNECTION_ID
    buf.append(UInt8(0))  # sequence_number = 0
    buf.append(UInt8(0))  # retire_prior_to = 0
    buf.append(UInt8(0))  # cid length = 0 (illegal)
    var raised = False
    try:
        _ = handle_frame_buf(conn, Span[UInt8, _](buf), UInt64(100), events)
    except:
        raised = True
    assert_true(raised)


def test_retire_connection_id_acks() raises:
    var conn = new_connection()
    var events = empty_events()
    var buf = List[UInt8]()
    encode_retire_connection_id(
        RetireConnectionIdFrame(sequence_number=UInt64(3)), buf
    )
    _ = handle_frame_buf(conn, Span[UInt8, _](buf), UInt64(100), events)
    assert_true(conn.ack_pending)


def test_path_challenge_queues_response() raises:
    var conn = new_connection()
    var events = empty_events()
    var buf = List[UInt8]()
    encode_path_challenge(PathChallengeFrame(data=_path_data(UInt8(0x7E))), buf)
    _ = handle_frame_buf(conn, Span[UInt8, _](buf), UInt64(100), events)
    assert_equal(len(events.path_responses), 1)
    assert_equal(len(events.path_responses[0]), 8)
    assert_equal(events.path_responses[0][0], UInt8(0x7E))


def test_path_response_validates_matching_challenge() raises:
    var conn = new_connection()
    conn.outgoing_path_challenge = _path_data(UInt8(0x55))
    var events = empty_events()
    var buf = List[UInt8]()
    encode_path_response(PathResponseFrame(data=_path_data(UInt8(0x55))), buf)
    _ = handle_frame_buf(conn, Span[UInt8, _](buf), UInt64(100), events)
    assert_true(events.path_validated)
    assert_true(conn.path_validated)
    assert_equal(len(conn.outgoing_path_challenge), 0)


def test_path_response_mismatch_ignored() raises:
    var conn = new_connection()
    conn.outgoing_path_challenge = _path_data(UInt8(0x55))
    var events = empty_events()
    var buf = List[UInt8]()
    encode_path_response(PathResponseFrame(data=_path_data(UInt8(0x66))), buf)
    _ = handle_frame_buf(conn, Span[UInt8, _](buf), UInt64(100), events)
    assert_false(events.path_validated)
    assert_false(conn.path_validated)
    # The outstanding probe is untouched by a non-matching echo.
    assert_equal(len(conn.outgoing_path_challenge), 8)


def test_new_connection_id_is_bounded_and_not_overwritten() raises:
    """Every NEW_CONNECTION_ID was stored, past the
    active_connection_id_limit of 2 we advertise, and a repeated
    sequence number replaced the CID stored under it."""
    var conn = new_connection()
    var events = empty_events()
    var b1 = _ncid_bytes(UInt64(1), UInt64(0), UInt8(0x21))
    _ = handle_frame_buf(conn, Span[UInt8, _](b1), UInt64(100), events)
    # An exact retransmit is fine.
    _ = handle_frame_buf(conn, Span[UInt8, _](b1), UInt64(100), events)
    var clash = _ncid_bytes(UInt64(1), UInt64(0), UInt8(0x99))
    var raised = False
    try:
        _ = handle_frame_buf(conn, Span[UInt8, _](clash), UInt64(100), events)
    except:
        raised = True
    assert_true(raised, "a reused sequence number was accepted")
    assert_equal(conn.peer_cids.get(UInt64(1)).value().cid[0], UInt8(0x21))
    var conn2 = new_connection()
    var ev2 = empty_events()
    var n1 = _ncid_bytes(UInt64(1), UInt64(0), UInt8(0x31))
    _ = handle_frame_buf(conn2, Span[UInt8, _](n1), UInt64(100), ev2)
    var n2 = _ncid_bytes(UInt64(2), UInt64(0), UInt8(0x32))
    var over = False
    try:
        _ = handle_frame_buf(conn2, Span[UInt8, _](n2), UInt64(100), ev2)
    except:
        over = True
    assert_true(over, "a third active CID was accepted")


def test_reset_and_stop_sending_are_recorded_independently() raises:
    """QUIC-18: RESET_STREAM (receive half) and STOP_SENDING (send half)
    used to overwrite one shared state, so whichever came second hid the
    first (RFC 9000 sec 3.1, 3.2)."""
    var rs = ResetStreamFrame(UInt64(0), UInt64(1), UInt64(0))
    var ss = StopSendingFrame(UInt64(0), UInt64(2))

    # RESET_STREAM then STOP_SENDING: both halves are reset.
    var a = new_connection(UInt64(30_000_000), UInt64(1 << 20))
    a.streams[UInt64(0)] = new_stream(UInt64(0), UInt64(1 << 20))
    apply_reset_stream(a, rs)
    apply_stop_sending(a, ss)
    assert_true(a.streams[UInt64(0)].peer_reset, "RESET_STREAM was lost")
    assert_true(a.streams[UInt64(0)].send_reset)

    # STOP_SENDING then RESET_STREAM: same result in the other order.
    var b = new_connection(UInt64(30_000_000), UInt64(1 << 20))
    b.streams[UInt64(0)] = new_stream(UInt64(0), UInt64(1 << 20))
    apply_stop_sending(b, ss)
    assert_true(b.streams[UInt64(0)].send_reset)
    assert_false(b.streams[UInt64(0)].peer_reset)
    apply_reset_stream(b, rs)
    assert_true(b.streams[UInt64(0)].peer_reset)
    assert_true(b.streams[UInt64(0)].send_reset, "STOP_SENDING was lost")

    # A lone frame touches only its own half.
    var c = new_connection(UInt64(30_000_000), UInt64(1 << 20))
    c.streams[UInt64(0)] = new_stream(UInt64(0), UInt64(1 << 20))
    apply_reset_stream(c, rs)
    assert_true(c.streams[UInt64(0)].peer_reset)
    assert_false(c.streams[UInt64(0)].send_reset)


def main() raises:
    test_initial_connection_state()
    test_handshake_done_advances_state()
    test_unknown_frame_body_is_not_reparsed()
    test_handshake_done_does_not_reopen_closed_connection()
    test_reset_and_stop_sending_are_recorded_independently()
    test_mark_handshake_complete_explicit_hook()
    test_stream_frame_opens_stream()
    test_stream_frame_with_fin_finishes_stream()
    test_ack_eliciting_flag_flips_pending()
    test_padding_does_not_flip_ack_pending()
    test_max_data_advances_send_limit()
    test_connection_close_frame_drains()
    test_connection_close_explicit_helper()
    test_idle_timeout_detection()
    test_flow_control_violation_raises()
    test_ack_frame_advances_largest_acked()
    test_new_connection_id_stores_peer_cid()
    test_new_connection_id_retire_prior_to_queues_retire()
    test_new_connection_id_bad_length_raises()
    test_retire_connection_id_acks()
    test_path_challenge_queues_response()
    test_path_response_validates_matching_challenge()
    test_path_response_mismatch_ignored()
    test_new_connection_id_is_bounded_and_not_overwritten()
    print("test_quic_state: 23 passed")
