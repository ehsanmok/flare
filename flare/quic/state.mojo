"""QUIC connection + stream state machines (RFC 9000 §3 + §13)."""

from std.collections import List, Optional, Dict
from std.memory import Pointer
from std.collections.span import Span
from ._state_helpers import (
    append_ack_ranges,
    expand_ack_ranges,
    frame_allowed_before_1rtt,
    is_known_frame_type,
)
from .frame import (
    AckFrequencyFrame,
    EcnCounts,
    AckFrame,
    AckRange,
    ConnectionCloseFrame,
    CryptoFrame,
    DataBlockedFrame,
    DatagramFrame,
    FrameHandler,
    MaxDataFrame,
    MaxStreamDataFrame,
    MaxStreamsFrame,
    NewConnectionIdFrame,
    NewTokenFrame,
    PathChallengeFrame,
    PathResponseFrame,
    ResetStreamFrame,
    RetireConnectionIdFrame,
    StopSendingFrame,
    StreamDataBlockedFrame,
    StreamFrame,
    StreamsBlockedFrame,
    parse_frame_into,
)


from ._state_types import (
    STREAM_STATE_IDLE,
    STREAM_STATE_OPEN,
    STREAM_STATE_HALF_CLOSED_LOCAL,
    STREAM_STATE_HALF_CLOSED_REMOTE,
    STREAM_STATE_RESET_SENT,
    STREAM_STATE_RESET_RECVD,
    STREAM_STATE_CLOSED,
    Stream,
    ConnectionEvents,
    new_stream,
    empty_events,
)


comptime CONN_STATE_HANDSHAKE: Int = 0
comptime CONN_STATE_ESTABLISHED: Int = 1
comptime CONN_STATE_CLOSING: Int = 2
comptime CONN_STATE_DRAINING: Int = 3
comptime CONN_STATE_CLOSED: Int = 4


comptime _CID_MIN_LEN: Int = 1
comptime _CID_MAX_LEN: Int = 20
comptime _RESET_TOKEN_LEN: Int = 16
comptime _PATH_DATA_LEN: Int = 8


@fieldwise_init
struct _PeerConnId(Copyable):
    """One entry in the peer's connection-ID table (RFC 9000 §5.1.1): a Source CID the peer issued via NEW_CONNECTION_ID
    """

    var cid: List[UInt8]
    var reset_token: List[UInt8]


@fieldwise_init
struct Connection(Copyable):
    """Top-level connection state."""

    var state: Int
    var handshake_complete: Bool
    var idle_timeout_us: UInt64
    var last_activity_us: UInt64
    var max_data_send: UInt64
    var max_data_recv: UInt64
    var bytes_in_flight: UInt64
    var streams: Dict[UInt64, Stream]
    var ack_pending: Bool
    var largest_received_packet: UInt64
    var largest_acked_by_peer: UInt64
    var close_error_code: UInt64
    var close_reason: List[UInt8]
    var peer_cids: Dict[UInt64, _PeerConnId]
    var active_dcid_seq: UInt64
    var peer_retire_prior_to: UInt64
    var outgoing_path_challenge: List[UInt8]
    var path_validated: Bool
    var is_server: Bool
    var adv_max_streams_bidi: UInt64
    var adv_max_streams_uni: UInt64
    var check_stream_ids: Bool
    var next_local_bidi: UInt64
    var next_local_uni: UInt64
    var peer_initial_max_stream_data: UInt64
    var new_token: List[UInt8]
    var ack_freq_set: Bool
    var ack_freq_seq: UInt64
    var ack_threshold: UInt64
    var ack_max_delay_us: UInt64
    var ack_immediate: Bool
    var ack_unacked: Int
    var ack_first_us: UInt64
    var max_datagram_recv: UInt64


comptime MIN_ACK_DELAY_US: UInt64 = 1000


def note_ack_eliciting(mut conn: Connection, now_us: UInt64):
    """An ack-eliciting packet was received."""
    if conn.ack_unacked == 0:
        conn.ack_first_us = now_us
    conn.ack_unacked += 1


def ack_due(conn: Connection, now_us: UInt64) -> Bool:
    """Whether an owed ACK goes out now: always, unless the peer asked for fewer with ACK_FREQUENCY.
    """
    if not conn.ack_freq_set or conn.ack_immediate:
        return True
    return (
        UInt64(conn.ack_unacked) > conn.ack_threshold
        or now_us >= conn.ack_first_us + conn.ack_max_delay_us
    )


def note_ack_sent(mut conn: Connection):
    conn.ack_unacked = 0
    conn.ack_immediate = False


comptime MAX_QUEUED_DATAGRAM_BYTES: Int = 64 * 1024


def new_connection(
    idle_timeout_us: UInt64 = UInt64(30_000_000),
    initial_max_data: UInt64 = UInt64(1 << 20),
    is_server: Bool = False,
    adv_max_streams_bidi: UInt64 = UInt64(100),
    adv_max_streams_uni: UInt64 = UInt64(3),
    check_stream_ids: Bool = False,
) -> Connection:
    """Build a fresh :class:`Connection` in the HANDSHAKE state."""
    return Connection(
        state=CONN_STATE_HANDSHAKE,
        handshake_complete=False,
        idle_timeout_us=idle_timeout_us,
        last_activity_us=UInt64(0),
        max_data_send=initial_max_data,
        max_data_recv=initial_max_data,
        bytes_in_flight=UInt64(0),
        streams=Dict[UInt64, Stream](),
        ack_pending=False,
        largest_received_packet=UInt64(0),
        largest_acked_by_peer=UInt64(0),
        close_error_code=UInt64(0),
        close_reason=List[UInt8](),
        peer_cids=Dict[UInt64, _PeerConnId](),
        active_dcid_seq=UInt64(0),
        peer_retire_prior_to=UInt64(0),
        outgoing_path_challenge=List[UInt8](),
        path_validated=False,
        is_server=is_server,
        adv_max_streams_bidi=adv_max_streams_bidi,
        adv_max_streams_uni=adv_max_streams_uni,
        check_stream_ids=check_stream_ids,
        next_local_bidi=UInt64(1) if is_server else UInt64(0),
        next_local_uni=UInt64(3) if is_server else UInt64(2),
        peer_initial_max_stream_data=initial_max_data,
        new_token=List[UInt8](),
        ack_freq_set=False,
        ack_freq_seq=0,
        ack_threshold=1,
        ack_max_delay_us=25_000,
        ack_immediate=False,
        ack_unacked=0,
        ack_first_us=0,
        max_datagram_recv=UInt64(0),
    )


comptime STREAM_FRAME_RECV_HALF: Int = 0
comptime STREAM_FRAME_SEND_HALF: Int = 1
comptime STREAM_FRAME_DATA: Int = 2


def mark_local_stream_opened(mut conn: Connection, sid: UInt64):
    """Record that we opened local stream ``sid`` by sending on it outside ``conn.streams`` (the server's HTTP/3 control stream), so
    """
    if (sid & UInt64(2)) != 0:
        if sid >= conn.next_local_uni:
            conn.next_local_uni = sid + UInt64(4)
    elif sid >= conn.next_local_bidi:
        conn.next_local_bidi = sid + UInt64(4)


def check_stream_frame_id(mut conn: Connection, sid: UInt64, kind: Int) raises:
    """RFC 9000 §4.6 / §19.4 / §19.5 / §19.8 / §19.10 / §19.13: check the stream id of a received stream frame (``kind`` is one of
    """
    var server_initiated = (sid & UInt64(1)) != 0
    var mine = server_initiated == conn.is_server
    var uni = (sid & UInt64(2)) != 0
    if not mine:
        var limit = (
            conn.adv_max_streams_uni if uni else conn.adv_max_streams_bidi
        )
        if (sid >> 2) + 1 > limit:
            connection_close(
                conn,
                QUIC_STREAM_LIMIT_ERROR,
                "stream id above the stream limit",
            )
            raise Error("QUIC STREAM_LIMIT_ERROR: stream id above the limit")
    var opened = sid in conn.streams or sid < (
        conn.next_local_uni if uni else conn.next_local_bidi
    )
    var bad: Bool
    if kind == STREAM_FRAME_SEND_HALF:
        bad = (uni and not mine) or (mine and not opened)
    elif kind == STREAM_FRAME_DATA:
        bad = (uni and mine) or (mine and not opened)
    else:
        bad = uni and mine
    if bad:
        connection_close(
            conn,
            QUIC_STREAM_STATE_ERROR,
            "frame names a stream half that does not exist",
        )
        raise Error(
            "QUIC STREAM_STATE_ERROR: wrong direction or unopened stream"
        )


@always_inline
def _arrive(mut conn: Connection, now_us: UInt64, ack_eliciting: Bool):
    conn.last_activity_us = now_us
    if ack_eliciting:
        conn.ack_pending = True


def apply_stream(
    mut conn: Connection,
    sf: StreamFrame,
    mut events: ConnectionEvents,
) raises:
    """Apply a STREAM frame (§19.8) to the connection."""
    var sid = sf.stream_id
    var existing = conn.streams.get(sid)
    var s: Stream
    if Bool(existing):
        s = existing.value()
    else:
        s = new_stream(sid, conn.max_data_recv)
        s.max_send_data = conn.peer_initial_max_stream_data
        events.new_streams.append(sid)
    if sf.offset > s.max_recv_data or UInt64(len(sf.data)) > (
        s.max_recv_data - sf.offset
    ):
        connection_close(
            conn,
            QUIC_FLOW_CONTROL_ERROR,
            "stream flow-control limit exceeded",
        )
        raise Error(
            "quic state: stream " + String(sid) + " flow-control violation"
        )
    var end = sf.offset + UInt64(len(sf.data))
    if end > s.recv_offset:
        s.recv_offset = end
    if sf.fin and not s.fin_received:
        s.fin_received = True
        events.finished_streams.append(sid)
        if s.state == STREAM_STATE_OPEN:
            s.state = STREAM_STATE_HALF_CLOSED_REMOTE
        elif s.state == STREAM_STATE_HALF_CLOSED_LOCAL:
            s.state = STREAM_STATE_CLOSED
    conn.streams[sid] = s
    events.stream_chunks.append(sf.copy())


def apply_ack(mut conn: Connection, ack: AckFrame):
    """Apply an ACK frame to the connection-level bookkeeping."""
    if ack.largest_acknowledged > conn.largest_acked_by_peer:
        conn.largest_acked_by_peer = ack.largest_acknowledged


def apply_connection_close(
    mut conn: Connection,
    cc: ConnectionCloseFrame,
    mut events: ConnectionEvents,
):
    """Apply a CONNECTION_CLOSE frame to the connection."""
    conn.state = CONN_STATE_DRAINING
    conn.close_error_code = cc.error_code
    var reason = List[UInt8]()
    for i in range(len(cc.reason_phrase)):
        reason.append(cc.reason_phrase[i])
    conn.close_reason = reason^
    events.connection_closed = True
    events.error_code = cc.error_code


def apply_max_data(mut conn: Connection, m: MaxDataFrame):
    """Apply a MAX_DATA frame: monotonically advance the connection's send-side flow-control limit.
    """
    if m.maximum_data > conn.max_data_send:
        conn.max_data_send = m.maximum_data


def apply_max_stream_data(mut conn: Connection, m: MaxStreamDataFrame):
    """Apply a MAX_STREAM_DATA frame: advance the per-stream send high-water-mark for the addressed stream (no-op if the stream
    """
    var sid = m.stream_id
    var s_opt = conn.streams.get(sid)
    if Bool(s_opt):
        var s = s_opt.value()
        if m.maximum_stream_data > s.max_send_data:
            s.max_send_data = m.maximum_stream_data
        conn.streams[sid] = s


def apply_reset_stream(mut conn: Connection, rs: ResetStreamFrame):
    """Apply a RESET_STREAM frame: transition the stream to RESET_RECVD and record the receive-half reset in ``peer_reset``
    """
    var sid = rs.stream_id
    var s_opt = conn.streams.get(sid)
    if Bool(s_opt):
        var s = s_opt.value()
        s.state = STREAM_STATE_RESET_RECVD
        s.peer_reset = True
        conn.streams[sid] = s


def apply_stop_sending(mut conn: Connection, ss: StopSendingFrame):
    """Apply a STOP_SENDING frame: transition the stream to RESET_SENT and record the send-half reset in ``send_reset``
    """
    var sid = ss.stream_id
    var s_opt = conn.streams.get(sid)
    if Bool(s_opt):
        var s = s_opt.value()
        s.state = STREAM_STATE_RESET_SENT
        s.send_reset = True
        conn.streams[sid] = s


def apply_handshake_done(mut conn: Connection, mut events: ConnectionEvents):
    """Apply a HANDSHAKE_DONE frame: flip the connection to ESTABLISHED and surface the event.
    """
    if conn.state != CONN_STATE_HANDSHAKE:
        return
    conn.handshake_complete = True
    conn.state = CONN_STATE_ESTABLISHED
    events.handshake_done = True


def apply_new_connection_id(
    mut conn: Connection,
    ncid: NewConnectionIdFrame,
    mut events: ConnectionEvents,
) raises:
    """Apply a NEW_CONNECTION_ID frame (RFC 9000 §19.15)."""
    if (
        len(ncid.connection_id) < _CID_MIN_LEN
        or len(ncid.connection_id) > _CID_MAX_LEN
    ):
        raise Error("quic state: NEW_CONNECTION_ID length out of [1, 20]")
    if len(ncid.stateless_reset_token) != _RESET_TOKEN_LEN:
        raise Error(
            "quic state: NEW_CONNECTION_ID reset token must be 16 bytes"
        )
    if ncid.retire_prior_to > ncid.sequence_number:
        raise Error(
            "quic state: NEW_CONNECTION_ID retire_prior_to > sequence_number"
        )
    var seq = ncid.sequence_number
    if seq in conn.peer_cids:
        # A retransmit repeats the frame exactly. Anything else reuses
        ref have = conn.peer_cids[seq]
        if (
            have.cid != ncid.connection_id
            or have.reset_token != ncid.stateless_reset_token
        ):
            connection_close(
                conn,
                QUIC_PROTOCOL_VIOLATION,
                "NEW_CONNECTION_ID reuses a sequence number",
            )
            raise Error("quic state: NEW_CONNECTION_ID sequence reused")
        return
    if seq < conn.peer_retire_prior_to:
        events.retire_connection_ids.append(seq)
        return
    conn.peer_cids[seq] = _PeerConnId(
        cid=ncid.connection_id.copy(),
        reset_token=ncid.stateless_reset_token.copy(),
    )
    if ncid.retire_prior_to > conn.peer_retire_prior_to:
        conn.peer_retire_prior_to = ncid.retire_prior_to
    if ncid.retire_prior_to > UInt64(0):
        var to_retire = List[UInt64]()
        for entry in conn.peer_cids.items():
            if entry.key < ncid.retire_prior_to:
                to_retire.append(entry.key)
        for i in range(len(to_retire)):
            _ = conn.peer_cids.pop(to_retire[i])
            events.retire_connection_ids.append(to_retire[i])
        if conn.active_dcid_seq < ncid.retire_prior_to:
            conn.active_dcid_seq = ncid.sequence_number
    # RFC 9000 sec 5.1.1: more active CIDs than we allow (the
    # CONNECTION_ID_LIMIT_ERROR. They were stored without limit.
    var active = len(conn.peer_cids)
    if UInt64(0) not in conn.peer_cids and conn.peer_retire_prior_to == 0:
        active += 1
    if active > LOCAL_ACTIVE_CONNECTION_ID_LIMIT:
        connection_close(
            conn,
            QUIC_CONNECTION_ID_LIMIT_ERROR,
            "peer issued more connection IDs than active_connection_id_limit",
        )
        raise Error("quic state: CONNECTION_ID_LIMIT_ERROR")


def apply_retire_connection_id(
    mut conn: Connection,
    rcid: RetireConnectionIdFrame,
    mut events: ConnectionEvents,
):
    """Apply a RETIRE_CONNECTION_ID frame (RFC 9000 §19.16): the peer is retiring one of the CIDs WE issued.
    """
    events.retired_local_cids.append(rcid.sequence_number)


def apply_path_challenge(
    mut conn: Connection,
    pc: PathChallengeFrame,
    mut events: ConnectionEvents,
) raises:
    """Apply a PATH_CHALLENGE frame (RFC 9000 §19.17): queue a PATH_RESPONSE echoing the exact 8-byte payload so the peer can
    """
    if len(pc.data) != _PATH_DATA_LEN:
        raise Error("quic state: PATH_CHALLENGE data must be 8 bytes")
    events.path_responses.append(pc.data.copy())


def apply_path_response(
    mut conn: Connection,
    pr: PathResponseFrame,
    mut events: ConnectionEvents,
) raises:
    """Apply a PATH_RESPONSE frame (RFC 9000 §19.18): if it echoes our outstanding PATH_CHALLENGE byte-for-byte, the probed path is
    """
    if len(pr.data) != _PATH_DATA_LEN:
        raise Error("quic state: PATH_RESPONSE data must be 8 bytes")
    if len(conn.outgoing_path_challenge) != _PATH_DATA_LEN:
        return
    for i in range(_PATH_DATA_LEN):
        if pr.data[i] != conn.outgoing_path_challenge[i]:
            return
    conn.path_validated = True
    conn.outgoing_path_challenge = List[UInt8]()
    events.path_validated = True


@fieldwise_init
struct _ConnFrameHandler(FrameHandler):
    """:trait:`FrameHandler` impl bridging the parser into the connection state machines.
    """

    var conn_addr: Int
    var events_addr: Int
    var now_us: UInt64

    @always_inline
    def _conn(self) -> Pointer[Connection, MutUntrackedOrigin]:
        return Pointer[Connection, MutUntrackedOrigin](
            unsafe_from_address=self.conn_addr
        )

    @always_inline
    def _events(
        self,
    ) -> Pointer[ConnectionEvents, MutUntrackedOrigin]:
        return Pointer[ConnectionEvents, MutUntrackedOrigin](
            unsafe_from_address=self.events_addr
        )

    def on_padding(mut self, count: Int) raises:
        _arrive(self._conn()[], self.now_us, ack_eliciting=False)

    def on_ping(mut self) raises:
        _arrive(self._conn()[], self.now_us, ack_eliciting=True)

    def on_ack(mut self, ack: AckFrame) raises:
        _arrive(self._conn()[], self.now_us, ack_eliciting=False)
        apply_ack(self._conn()[], ack)
        append_ack_ranges(ack, self._events()[].acked_ranges)
        if len(ack.ecn) > 0:
            self._events()[].ack_ecn.append(ack.ecn[0])

    def on_reset_stream(mut self, rs: ResetStreamFrame) raises:
        if self._conn()[].check_stream_ids:
            check_stream_frame_id(
                self._conn()[], rs.stream_id, STREAM_FRAME_RECV_HALF
            )
        _arrive(self._conn()[], self.now_us, ack_eliciting=True)
        self._events()[].reset_streams.append(rs)
        apply_reset_stream(self._conn()[], rs)

    def on_stop_sending(mut self, ss: StopSendingFrame) raises:
        if self._conn()[].check_stream_ids:
            check_stream_frame_id(
                self._conn()[], ss.stream_id, STREAM_FRAME_SEND_HALF
            )
        _arrive(self._conn()[], self.now_us, ack_eliciting=True)
        var sid = ss.stream_id
        var already_reset = False
        if sid in self._conn()[].streams:
            already_reset = self._conn()[].streams[sid].send_reset
        if not already_reset:
            self._events()[].stop_sending_resets.append(ss)
        apply_stop_sending(self._conn()[], ss)

    def on_crypto(mut self, c: CryptoFrame) raises:
        _arrive(self._conn()[], self.now_us, ack_eliciting=True)
        self._events()[].crypto_frames.append(c.copy())

    def on_new_token(mut self, t: NewTokenFrame) raises:
        # RFC 9000 sec 19.7: only a server issues tokens.
        if self._conn()[].is_server:
            connection_close(
                self._conn()[],
                QUIC_PROTOCOL_VIOLATION,
                "NEW_TOKEN received by a server",
            )
            raise Error("QUIC PROTOCOL_VIOLATION: NEW_TOKEN sent to a server")
        _arrive(self._conn()[], self.now_us, ack_eliciting=True)
        self._conn()[].new_token = t.token.copy()

    def on_stream(mut self, sf: StreamFrame) raises:
        if self._conn()[].check_stream_ids:
            check_stream_frame_id(
                self._conn()[], sf.stream_id, STREAM_FRAME_DATA
            )
        _arrive(self._conn()[], self.now_us, ack_eliciting=True)
        apply_stream(self._conn()[], sf, self._events()[])

    def on_max_data(mut self, m: MaxDataFrame) raises:
        _arrive(self._conn()[], self.now_us, ack_eliciting=True)
        apply_max_data(self._conn()[], m)

    def on_max_stream_data(mut self, m: MaxStreamDataFrame) raises:
        if self._conn()[].check_stream_ids:
            check_stream_frame_id(
                self._conn()[], m.stream_id, STREAM_FRAME_SEND_HALF
            )
        _arrive(self._conn()[], self.now_us, ack_eliciting=True)
        apply_max_stream_data(self._conn()[], m)

    def on_max_streams(mut self, m: MaxStreamsFrame) raises:
        _arrive(self._conn()[], self.now_us, ack_eliciting=True)

    def on_data_blocked(mut self, db: DataBlockedFrame) raises:
        _arrive(self._conn()[], self.now_us, ack_eliciting=True)

    def on_stream_data_blocked(mut self, sdb: StreamDataBlockedFrame) raises:
        if self._conn()[].check_stream_ids:
            check_stream_frame_id(
                self._conn()[], sdb.stream_id, STREAM_FRAME_RECV_HALF
            )
        _arrive(self._conn()[], self.now_us, ack_eliciting=True)

    def on_streams_blocked(mut self, sb: StreamsBlockedFrame) raises:
        _arrive(self._conn()[], self.now_us, ack_eliciting=True)

    def on_new_connection_id(mut self, ncid: NewConnectionIdFrame) raises:
        _arrive(self._conn()[], self.now_us, ack_eliciting=True)
        apply_new_connection_id(self._conn()[], ncid, self._events()[])

    def on_retire_connection_id(mut self, rcid: RetireConnectionIdFrame) raises:
        _arrive(self._conn()[], self.now_us, ack_eliciting=True)
        apply_retire_connection_id(self._conn()[], rcid, self._events()[])

    def on_path_challenge(mut self, pc: PathChallengeFrame) raises:
        _arrive(self._conn()[], self.now_us, ack_eliciting=True)
        apply_path_challenge(self._conn()[], pc, self._events()[])

    def on_path_response(mut self, pr: PathResponseFrame) raises:
        _arrive(self._conn()[], self.now_us, ack_eliciting=True)
        apply_path_response(self._conn()[], pr, self._events()[])

    def on_connection_close(mut self, cc: ConnectionCloseFrame) raises:
        _arrive(self._conn()[], self.now_us, ack_eliciting=False)
        apply_connection_close(self._conn()[], cc, self._events()[])

    def on_handshake_done(mut self) raises:
        if self._conn()[].is_server:
            # RFC 9000 §19.20: only a server sends HANDSHAKE_DONE.
            connection_close(
                self._conn()[],
                QUIC_PROTOCOL_VIOLATION,
                "HANDSHAKE_DONE received by a server",
            )
            raise Error(
                "QUIC PROTOCOL_VIOLATION: HANDSHAKE_DONE sent to a server"
            )
        _arrive(self._conn()[], self.now_us, ack_eliciting=True)
        apply_handshake_done(self._conn()[], self._events()[])

    def on_ack_frequency(mut self, f: AckFrequencyFrame) raises:
        _arrive(self._conn()[], self.now_us, ack_eliciting=True)
        if f.request_max_ack_delay < MIN_ACK_DELAY_US:
            connection_close(
                self._conn()[],
                QUIC_PROTOCOL_VIOLATION,
                "ACK_FREQUENCY delay below min_ack_delay",
            )
            raise Error("QUIC PROTOCOL_VIOLATION: ACK_FREQUENCY delay")
        if f.sequence_number < self._conn()[].ack_freq_seq:
            return  # an older request, superseded
        ref c = self._conn()[]
        c.ack_freq_seq = f.sequence_number + 1
        c.ack_freq_set = True
        c.ack_threshold = f.ack_eliciting_threshold
        c.ack_max_delay_us = f.request_max_ack_delay

    def on_immediate_ack(mut self) raises:
        _arrive(self._conn()[], self.now_us, ack_eliciting=True)
        self._conn()[].ack_immediate = True

    def on_datagram(mut self, dg: DatagramFrame) raises:
        # RFC 9221 §5: DATAGRAM frames are ack-eliciting; the payload
        # sans-I/O layer keeps no per-datagram ordering or retransmit
        # (RFC 9221 sec 3); they used to be accepted from any peer.
        var n = len(dg.data)
        var size = 1 + n
        if dg.has_length:
            size += 1 if n < 64 else (2 if n < 16384 else 4)
        if UInt64(size) > self._conn()[].max_datagram_recv:
            connection_close(
                self._conn()[],
                QUIC_PROTOCOL_VIOLATION,
                "DATAGRAM frame not allowed or too large",
            )
            raise Error("QUIC PROTOCOL_VIOLATION: DATAGRAM frame refused")
        _arrive(self._conn()[], self.now_us, ack_eliciting=True)
        self._events()[].datagrams.append(dg.data.copy())


def handle_frame_buf(
    mut conn: Connection,
    buf: Span[UInt8, _],
    now_us: UInt64,
    mut events: ConnectionEvents,
) raises -> Int:
    """Apply one wire frame from the start of ``buf`` to the connection state machines.
    """
    if conn.state == CONN_STATE_CLOSED:
        return len(buf)
    var conn_addr = Int(Pointer[Connection, _](to=conn))
    var events_addr = Int(Pointer[ConnectionEvents, _](to=events))
    var h = _ConnFrameHandler(
        conn_addr=conn_addr, events_addr=events_addr, now_us=now_us
    )
    try:
        return parse_frame_into(buf, h)
    except e:
        if conn.state != CONN_STATE_CLOSING:
            connection_close(conn, QUIC_FRAME_ENCODING_ERROR, String(e))
        raise e^


comptime QUIC_FRAME_ENCODING_ERROR: UInt64 = 0x07
comptime QUIC_PROTOCOL_VIOLATION: UInt64 = 0x0A
comptime QUIC_CONNECTION_ID_LIMIT_ERROR: UInt64 = 0x09
comptime QUIC_FLOW_CONTROL_ERROR: UInt64 = 0x03
comptime QUIC_STREAM_LIMIT_ERROR: UInt64 = 0x04
comptime QUIC_STREAM_STATE_ERROR: UInt64 = 0x05
comptime LOCAL_ACTIVE_CONNECTION_ID_LIMIT: Int = 2


def dispatch_frames(
    mut conn: Connection,
    payload: Span[UInt8, _],
    now_us: UInt64,
    mut events: ConnectionEvents,
    before_1rtt: Bool,
) raises:
    """Apply every frame in a decrypted packet payload."""
    if len(payload) == 0:
        connection_close(
            conn,
            QUIC_PROTOCOL_VIOLATION,
            "packet contains no frames",
        )
        raise Error("QUIC PROTOCOL_VIOLATION: packet contains no frames")
    var cursor = 0
    while cursor < len(payload):
        if (
            before_1rtt
            and is_known_frame_type(payload[cursor:])
            and not frame_allowed_before_1rtt(payload[cursor:])
        ):
            connection_close(
                conn,
                QUIC_PROTOCOL_VIOLATION,
                "frame type not permitted in Initial or Handshake packets",
            )
            raise Error(
                "QUIC PROTOCOL_VIOLATION: frame type "
                + String(Int(payload[cursor]))
                + " before 1-RTT"
            )
        var consumed = handle_frame_buf(conn, payload[cursor:], now_us, events)
        if consumed <= 0:
            break
        cursor += consumed


def mark_handshake_complete(
    mut conn: Connection, now_us: UInt64, mut events: ConnectionEvents
):
    """Explicit hook the TLS handshake adapter calls when its key schedule reaches HANDSHAKE_DONE.
    """
    if conn.state == CONN_STATE_HANDSHAKE:
        conn.handshake_complete = True
        conn.state = CONN_STATE_ESTABLISHED
        events.handshake_done = True
        conn.last_activity_us = now_us


def is_idle_timeout_expired(conn: Connection, now_us: UInt64) -> Bool:
    """Whether the idle timeout has elapsed since ``last_activity_us``."""
    if conn.last_activity_us == UInt64(0):
        return False
    if conn.idle_timeout_us == UInt64(0):
        return False
    return (now_us - conn.last_activity_us) >= conn.idle_timeout_us


def connection_close(
    mut conn: Connection,
    error_code: UInt64,
    reason: String,
    application: Bool = False,
):
    """Mark the connection as closing with the given error code + reason."""
    if (
        conn.state == CONN_STATE_CLOSING
        or conn.state == CONN_STATE_DRAINING
        or conn.state == CONN_STATE_CLOSED
    ):
        return
    conn.state = CONN_STATE_CLOSING
    conn.close_error_code = error_code
    var bytes = List[UInt8]()
    for c in reason.as_bytes():
        bytes.append(c)
    conn.close_reason = bytes^
