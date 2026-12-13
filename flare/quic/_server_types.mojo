"""``flare.quic._server_types`` -- QUIC server value types."""

from std.hash import Hasher
from std.collections import Dict, List, Optional
from std.collections.span import Span

from ._server_0rtt import EarlyDataReplayGuard
from ._server_support import _ack_record
from .crypto import QuicAead
from .packet import (
    ConnectionId,
    LongHeader,
    PACKET_TYPE_HANDSHAKE,
    PACKET_TYPE_INITIAL,
    parse_long_header,
)
from .protection import (
    unprotect_1rtt_packet,
    unprotect_handshake_packet,
    unprotect_initial_packet,
)
from ._ecn import EcnValidator
from ._pmtud import PmtuDiscovery
from .state import (
    MIN_ACK_DELAY_US,
    CONN_STATE_CLOSED,
    Connection,
    ConnectionEvents,
    dispatch_frames,
    empty_events,
    handle_frame_buf,
    new_connection,
)
from .transport_params import (
    empty_transport_parameters,
    encode_transport_parameters,
)
from ..http3.server import Http3Config
from ..tls.rustls_quic import RustlsQuicConfig


# -- Per-stream response egress ---------------------------------------


struct _StreamTx(Copyable):
    """Response bytes queued on one request stream, and how far they have gone out.
    """

    var head: List[UInt8]
    var head_pos: Int
    var buf: List[UInt8]
    var pos: Int
    var off: UInt64
    var done: Bool
    var src_addr: Int
    var trailer_bytes: List[UInt8]
    var blocked_at: UInt64
    """Stream limit we last sent STREAM_DATA_BLOCKED for, so a stalled stream reports each limit once."""

    def __init__(out self):
        self.head = List[UInt8]()
        self.head_pos = 0
        self.buf = List[UInt8]()
        self.pos = 0
        self.off = 0
        self.done = False
        self.src_addr = 0
        self.trailer_bytes = List[UInt8]()
        self.blocked_at = UInt64.MAX

    def pending(self) -> Int:
        """Queued bytes not yet framed."""
        return len(self.head) - self.head_pos + len(self.buf) - self.pos

    def append_range(self, mut out: List[UInt8], start: Int, n: Int) raises:
        """Append ``n`` queued bytes from ``start`` (past the first unframed one) to ``out``; raises, appending nothing, if out of range.
        """
        if start < 0 or n < 0 or start + n > self.pending():
            raise Error("quic: stream send range out of bounds")
        var head_left = len(self.head) - self.head_pos
        var from_head = 0
        if start < head_left:
            from_head = min(n, head_left - start)
            var h = self.head_pos + start
            out.extend(Span[UInt8, _](self.head)[h : h + from_head])
        if n > from_head:
            var b = self.pos + max(start - head_left, 0)
            out.extend(Span[UInt8, _](self.buf)[b : b + n - from_head])

    def consume(mut self, n: Int):
        """Mark ``n`` queued bytes framed, ``head`` first."""
        var from_head = min(n, len(self.head) - self.head_pos)
        self.head_pos += from_head
        self.pos += n - from_head
        self.off += UInt64(n)
        if self.pos == len(self.buf):
            self.buf = List[UInt8]()
            self.pos = 0
        elif self.pos >= 65536 and self.pos * 2 >= len(self.buf):
            var rest = List[UInt8](capacity=len(self.buf) - self.pos)
            rest.extend(Span[UInt8, _](self.buf)[self.pos :])
            self.buf = rest^
            self.pos = 0


# -- Configuration carrier ----------------------------------------------


@fieldwise_init
struct Http3Tunnel(Copyable, ImplicitlyCopyable):
    """An accepted extended CONNECT stream (RFC 9220)."""

    var slot: Int
    var stream_id: Int
    var serial: UInt64


struct QuicServerConfig(Copyable, Defaultable):
    """Bind-time configuration for the QUIC server reactor."""

    var host: String
    """IPv4/IPv6 address to bind the UDP listener to."""

    var port: UInt16
    """UDP port. Default 0 means "let the kernel pick" -- caller reads the resolved port back via"""

    var rustls_config: RustlsQuicConfig
    """The rustls QUIC server configuration carrier."""

    var aead_choice: Int
    """AEAD selector codepoint (:class:`flare.quic.crypto.QuicAead`)."""

    var max_idle_timeout_ms: UInt64
    """RFC 9000 §10.1 max-idle-timeout in milliseconds."""

    var max_udp_payload_size: UInt64
    """RFC 9000 §18.2 max-udp-payload-size transport parameter -- the largest UDP datagram payload the server is willing to"""

    var initial_max_data: UInt64
    """RFC 9000 §4 connection-level flow-control limit -- total bytes the server is willing to receive across all streams"""

    var initial_max_streams_bidi: UInt64
    """RFC 9000 §4.6 client-initiated bidi streams limit."""

    var initial_max_streams_uni: UInt64
    """RFC 9000 §4.6 client-initiated uni streams limit."""

    var max_connections: Int
    """Most live connection slots."""
    var local_cid_length: Int
    """Length in bytes of the Connection IDs this server issues to peers."""

    var early_data_strike_window_ms: UInt64
    """How long (ms) an accepted 0-RTT connection's original DCID is remembered for cross-connection replay defense"""

    var require_address_validation: Bool
    """RFC 9000 sec 8.1: when ``True``, the server answers a token-less Initial with a Retry packet (address-validation round-trip) instead"""

    var retry_token_max_age_ms: UInt64
    """Maximum age (ms) a Retry token is accepted after issuance."""

    var num_workers: Int
    """Workers sharing this listener's port (``SO_REUSEPORT``); 1 for a single-socket listener."""
    var worker_id: Int
    """This listener's index among :attr:`num_workers`."""
    var cid_route_key: List[UInt8]
    """Key every worker uses to tell which worker owns a CID; drawn at bind time when empty and shared with the other workers."""
    var inbox_table: Int
    """Address of the workers' forwarded-datagram inboxes (0 when single-worker)."""
    var http3: Http3Config
    """HTTP/3 settings every accepted connection's driver is built with (field-section limit, QPACK capacity, extended CONNECT, GOAWAY"""
    var key_update_interval: UInt64
    """1-RTT packets sent under one key before the server starts a key update (RFC 9001 sec 6)."""
    var ecn: Bool
    """Mark 1-RTT packets ECT(0) and treat the client's CE reports as congestion (RFC 9000 sec 13.4, RFC 9002 sec 7.1)."""
    var max_datagram_frame_size: UInt64
    """``max_datagram_frame_size`` to advertise (RFC 9221 sec 3); 0, the default, leaves DATAGRAM frames off and a peer that sends one is"""
    var max_pto_count: Int
    """Consecutive probe timeouts before the connection is given up on."""

    def __init__(out self):
        self.host = String("0.0.0.0")
        self.port = UInt16(0)
        self.rustls_config = RustlsQuicConfig()
        self.aead_choice = QuicAead.AES_128_GCM
        self.max_idle_timeout_ms = UInt64(30_000)
        self.max_udp_payload_size = UInt64(1452)
        self.initial_max_data = UInt64(1 << 20)  # 1 MiB
        self.initial_max_streams_bidi = UInt64(100)
        self.initial_max_streams_uni = UInt64(3)
        self.local_cid_length = 8
        self.max_connections = 10_000
        self.early_data_strike_window_ms = UInt64(10_000)
        self.require_address_validation = False
        self.retry_token_max_age_ms = UInt64(10_000)
        self.max_pto_count = 10
        self.max_datagram_frame_size = UInt64(0)
        self.ecn = True
        self.key_update_interval = UInt64(1) << 23
        self.http3 = Http3Config()
        self.num_workers = 1
        self.worker_id = 0
        self.cid_route_key = List[UInt8]()
        self.inbox_table = 0


# -- Per-connection driver ----------------------------------------------


struct QuicConnection(Copyable):
    """Per-connection driver wrapping :class:`flare.quic.state.Connection`."""

    var conn: Connection
    """Sans-I/O connection state."""

    var local_cid: ConnectionId
    """The Connection ID the server chose for this connection (RFC 9000 §5.1)."""

    var initial_dcid: ConnectionId
    """The Destination CID of the client's first Initial."""

    var peer_cid: ConnectionId
    """The Connection ID the client picked for incoming server-to-client packets."""

    var alive: Bool
    """Whether the connection is still in HANDSHAKE / ESTABLISHED state."""

    var idle_timer_id: UInt64
    """Timer-wheel id of the currently-scheduled idle-timeout entry (0 if none)."""
    var pto_timer_id: UInt64
    """Timer-wheel id of this slot's armed PTO, or 0 when nothing is in flight."""

    var rx_handshake_secret: List[UInt8]
    """Inbound Handshake-level readiness marker (RFC 9001 §5.1)."""

    var tx_handshake_secret: List[UInt8]
    """Outbound Handshake-level readiness marker."""

    var rx_1rtt_secret: List[UInt8]
    """Inbound 1-RTT readiness marker."""

    var tx_1rtt_secret: List[UInt8]
    """Outbound 1-RTT traffic secret. Populated alongside :attr:`rx_1rtt_secret`."""

    var rx_early_secret: List[UInt8]
    """Inbound 0-RTT (EarlyData) readiness marker (RFC 9001 §4.1)."""

    var tx_initial_pn: UInt64
    """Next packet number to use on the outbound Initial path."""

    var tx_initial_offset: UInt64
    """Cumulative offset of CRYPTO bytes the server has emitted at the Initial encryption level."""

    var tx_handshake_pn: UInt64
    """Next packet number to use on the outbound Handshake path."""

    var tx_handshake_offset: UInt64
    """Cumulative CRYPTO offset at the Handshake level."""

    var tx_1rtt_pn: UInt64
    """Next packet number to use on the outbound 1-RTT path."""

    var send_timer_id: UInt64
    """Armed timer that resumes egress once the pacer allows it (0 when none)."""
    var ctrl_off: UInt64
    """Bytes sent so far on the server's HTTP/3 control stream."""
    var ctrl_tx: List[UInt8]
    """Control-stream frames (GOAWAY) queued for the next 1-RTT flight."""
    var issued_cids: Dict[UInt64, CidKey]
    """Connection IDs we issued that are still routable, as table keys by sequence number (0 is the handshake CID)."""
    var peer_cid_limit: UInt64
    """The peer's ``active_connection_id_limit`` (RFC 9000 sec 18.2)."""
    var cid_replenish: Int
    """Connection IDs to issue in the next 1-RTT flight, replacing ones the peer retired."""

    var key_phase: Bool
    """1-RTT key phase bit we send (RFC 9001 sec 6): flips on every key update, ours or the peer's."""
    var phase_first_pn: UInt64
    """First packet number sent in the current key phase."""

    var amp_rx: Int
    """Bytes received from the peer's address while it is unvalidated."""
    var amp_tx: Int
    """Bytes sent to it in that time."""
    var addr_validated: Bool
    """Set by a valid Retry token or the first decrypted Handshake packet; lifts the 3x limit."""

    var fc_adv_max_data: UInt64
    """Connection-level stream data we have allowed the peer to send: the initial_max_data transport parameter, then each MAX_DATA sent."""
    var fc_adv_max_bidi: UInt64
    """Client bidi streams we have allowed: initial_max_streams_bidi, then each MAX_STREAMS sent."""
    var fc_stream_end: Dict[Int, UInt64]
    """Highest byte offset seen per open stream."""
    var fc_received: UInt64
    """Sum of :attr:`fc_stream_end` over every stream ever opened."""
    var fc_consumed: UInt64
    """Stream bytes the application is done with: answered request streams, and control / QPACK stream bytes as they are read."""
    var fc_closed_bidi: UInt64
    """Client request streams answered and closed."""
    var fc_tx_sent: UInt64
    """New stream bytes sent, summed over streams; bounded by the peer's MAX_DATA (``conn.max_data_send``)."""
    var fc_blocked_at: UInt64
    """MAX_DATA we last sent DATA_BLOCKED for."""
    var fc_stream_window: UInt64
    """Receive window granted per stream beyond what has arrived."""
    var fc_last_grant_ms: UInt64
    """Time of the last MAX_STREAM_DATA grant, for the auto-tuning."""
    var fc_grants: List[Int]
    """Streams whose receive limit was raised since the last 1-RTT flight; each gets a MAX_STREAM_DATA in the next one."""
    var h3_tx: Dict[Int, _StreamTx]
    """Response egress per request stream."""

    var rx_largest: List[UInt64]
    """Largest packet number received per packet-number space: [0] Initial, [1] Handshake, [2] application (0-RTT and 1-RTT share it,"""

    var rx_lh_ranges: List[List[UInt64]]
    """Received packet numbers in the Initial [0] and Handshake [1] spaces, as ACK ranges, so each level is acknowledged in its own"""
    var lh_ack_pending: List[Bool]
    """Per long-header space: an ack-eliciting packet arrived there and has not been acknowledged yet."""

    var initial_keys_discarded: Bool
    """Set once a Handshake packet has decrypted: from then on the server drops Initial packets (RFC 9001 sec 4.9.1)."""

    var early_guard: EarlyDataReplayGuard
    """Per-connection 0-RTT admission control (anti-replay window + byte budget)."""

    var closing: Bool
    """Set by ``_close_for`` once a CONNECTION_CLOSE went out (RFC 9000 sec 10.2): the slot is no longer :attr:`alive` but stays routable and"""
    var closing_rx: Int
    """Packets received while :attr:`closing`; the CONNECTION_CLOSE answers are rate limited by it (RFC 9000 sec 10.2.1)."""
    var close_frame: List[UInt8]
    """The encoded, padded CONNECTION_CLOSE sent on every answer."""

    var peer_idle_ms: UInt64
    """The client's ``max_idle_timeout`` (ms); 0 until its transport parameters were read, or when it advertises none."""
    var idle_sent_since_rx: Bool
    """Whether an ack-eliciting packet was sent since the last packet that was received and processed."""
    var peer_max_datagram: UInt64
    """The client's ``max_datagram_frame_size`` (RFC 9221 sec 3); 0 until its transport parameters were read, or when it takes no DATAGRAMs."""
    var dg_rx: List[List[UInt8]]
    """DATAGRAM payloads received and not yet taken."""
    var dg_tx: List[List[UInt8]]
    """DATAGRAM payloads queued for the next drain."""
    var dg_rx_bytes: Int
    var dg_tx_bytes: Int
    var stop_tx: List[Int]
    """Streams answered before the client finished its request: each is sent STOP_SENDING (H3_NO_ERROR) so the rest of the upload stops"""
    var ecn_rx: List[UInt64]
    """ECT(0), ECT(1) and CE counts of 1-RTT packets received, reported in ACK_ECN frames (RFC 9000 sec 13.4.1)."""
    var ecn_tx: EcnValidator
    var ecn_mark: Bool
    """1-RTT packets go out marked ECT(0) (``QuicServerConfig.ecn``), until validation fails on this path."""
    var pmtu: PmtuDiscovery
    """Datagram size validated on this path (RFC 9000 sec 14.3)."""
    var serial: UInt64
    """Distinguishes this connection from others given the same slot."""
    var fc_tunnel_credited: Dict[Int, UInt64]
    """Per tunnel stream, the bytes already counted as consumed when the application took them (:meth:`QuicListener.take_http3_tunnel`)."""

    def __init__(
        out self,
        local_cid: ConnectionId,
        peer_cid: ConnectionId,
        idle_timeout_us: UInt64 = UInt64(30_000_000),
        initial_max_data: UInt64 = UInt64(1 << 20),
    ):
        self.conn = new_connection(
            idle_timeout_us,
            initial_max_data,
            is_server=True,
            check_stream_ids=True,
        )
        self.local_cid = local_cid.copy()
        self.initial_dcid = local_cid.copy()
        self.peer_cid = peer_cid.copy()
        self.alive = True
        self.idle_timer_id = UInt64(0)
        self.pto_timer_id = UInt64(0)
        self.peer_idle_ms = UInt64(0)
        self.idle_sent_since_rx = False
        self.peer_max_datagram = 0
        self.dg_rx = List[List[UInt8]]()
        self.dg_tx = List[List[UInt8]]()
        self.dg_rx_bytes = 0
        self.dg_tx_bytes = 0
        self.serial = 0
        self.pmtu = PmtuDiscovery()
        self.stop_tx = List[Int]()
        self.ecn_rx = List[UInt64](length=3, fill=0)
        self.ecn_tx = EcnValidator()
        self.ecn_mark = False
        self.fc_tunnel_credited = Dict[Int, UInt64]()
        self.closing = False
        self.closing_rx = 0
        self.close_frame = List[UInt8]()
        self.rx_handshake_secret = List[UInt8]()
        self.tx_handshake_secret = List[UInt8]()
        self.rx_1rtt_secret = List[UInt8]()
        self.tx_1rtt_secret = List[UInt8]()
        self.rx_early_secret = List[UInt8]()
        self.tx_initial_pn = UInt64(0)
        self.tx_initial_offset = UInt64(0)
        self.tx_handshake_pn = UInt64(0)
        self.tx_handshake_offset = UInt64(0)
        self.tx_1rtt_pn = UInt64(0)
        self.send_timer_id = 0
        self.ctrl_off = 0
        self.ctrl_tx = List[UInt8]()
        self.issued_cids = Dict[UInt64, CidKey]()
        self.peer_cid_limit = UInt64(2)
        self.cid_replenish = 0
        self.key_phase = False
        self.phase_first_pn = UInt64(0)
        self.amp_rx = 0
        self.amp_tx = 0
        self.addr_validated = False
        self.fc_adv_max_data = initial_max_data
        self.fc_adv_max_bidi = UInt64(100)
        self.fc_stream_end = Dict[Int, UInt64]()
        self.fc_received = 0
        self.fc_consumed = 0
        self.fc_closed_bidi = 0
        self.fc_tx_sent = 0
        self.fc_blocked_at = UInt64.MAX
        self.fc_stream_window = initial_max_data
        self.fc_last_grant_ms = 0
        self.fc_grants = List[Int]()
        self.h3_tx = Dict[Int, _StreamTx]()
        # Nothing may be sent until the client's transport parameters
        # are known; _client_params_ok raises both limits.
        self.conn.max_data_send = 0
        self.conn.peer_initial_max_stream_data = 0
        self.rx_largest = List[UInt64](length=3, fill=UInt64(0))
        self.rx_lh_ranges = List[List[UInt64]](length=2, fill=List[UInt64]())
        self.lh_ack_pending = List[Bool](length=2, fill=False)
        self.initial_keys_discarded = False
        self.early_guard = EarlyDataReplayGuard()

    def install_handshake_keys(
        mut self,
        var rx_secret: List[UInt8],
        var tx_secret: List[UInt8],
    ):
        """Install per-direction Handshake traffic secrets (RFC 9001 §5.1), called when rustls emits its first
        """
        self.rx_handshake_secret = rx_secret^
        self.tx_handshake_secret = tx_secret^

    def install_1rtt_keys(
        mut self,
        var rx_secret: List[UInt8],
        var tx_secret: List[UInt8],
    ):
        """Install per-direction 1-RTT (application) traffic secrets, called on rustls's ``KeyChange::OneRtt`` -- the
        """
        self.rx_1rtt_secret = rx_secret^
        self.tx_1rtt_secret = tx_secret^

    def install_early_data_keys(mut self, var rx_secret: List[UInt8]):
        """Stamp the inbound 0-RTT (EarlyData) readiness marker (RFC 9001 §4.1) once the listener has confirmed rustls
        """
        self.rx_early_secret = rx_secret^

    def on_idle_expired(mut self):
        """RFC 9000 §10.1.2 -- silent close on idle timeout."""
        self.alive = False
        self.conn.state = CONN_STATE_CLOSED
        self.idle_timer_id = UInt64(0)
        self.pto_timer_id = UInt64(0)

    def handle_packet(
        mut self,
        datagram: Span[UInt8, _],
        now_us: UInt64,
        aead_choice: Int = QuicAead.AES_128_GCM,
    ) raises -> ConnectionEvents:
        """Drive one inbound datagram through the per-packet decrypt + frame dispatch pipeline.
        """
        var events = empty_events()
        if len(datagram) < 1:
            return events^
        var first = Int(datagram[0])
        var is_long = (first & 0x80) != 0
        if not is_long:
            return self._handle_1rtt_packet(datagram, now_us, aead_choice)
        var lh: LongHeader
        try:
            lh = parse_long_header(datagram)
        except:
            return events^
        if lh.packet_type == PACKET_TYPE_INITIAL:
            return self._handle_initial_packet(datagram, now_us, aead_choice)
        if lh.packet_type == PACKET_TYPE_HANDSHAKE:
            return self._handle_handshake_packet(datagram, now_us, aead_choice)
        # 0-RTT (1) and Retry (3) are not handled here -- see
        # docstring.
        return events^

    def _handle_initial_packet(
        mut self,
        datagram: Span[UInt8, _],
        now_us: UInt64,
        aead_choice: Int,
    ) raises -> ConnectionEvents:
        """Per-level Initial decrypt + frame dispatch."""
        var events = empty_events()
        var up = unprotect_initial_packet(
            datagram,
            self.initial_dcid,
            is_server=True,
            largest_received_pn=self.rx_largest[0],
            aead_choice=aead_choice,
        )
        dispatch_frames(
            self.conn, Span[UInt8, _](up.payload), now_us, events, True
        )
        self._note_received(0, up.packet_number)
        return events^

    def _handle_handshake_packet(
        mut self,
        datagram: Span[UInt8, _],
        now_us: UInt64,
        aead_choice: Int,
    ) raises -> ConnectionEvents:
        """Per-level Handshake decrypt + frame dispatch."""
        var events = empty_events()
        if len(self.rx_handshake_secret) == 0:
            return events^
        var up = unprotect_handshake_packet(
            datagram,
            Span[UInt8, _](self.rx_handshake_secret),
            self.rx_largest[1],
            aead_choice=aead_choice,
        )
        dispatch_frames(
            self.conn, Span[UInt8, _](up.payload), now_us, events, True
        )
        self._note_received(1, up.packet_number)
        return events^

    def _handle_1rtt_packet(
        mut self,
        datagram: Span[UInt8, _],
        now_us: UInt64,
        aead_choice: Int,
    ) raises -> ConnectionEvents:
        """Per-level 1-RTT decrypt + frame dispatch."""
        var events = empty_events()
        if len(self.rx_1rtt_secret) == 0:
            return events^
        var up = unprotect_1rtt_packet(
            datagram,
            Span[UInt8, _](self.rx_1rtt_secret),
            self.rx_largest[2],
            self.local_cid.length(),
            aead_choice=aead_choice,
        )
        dispatch_frames(
            self.conn, Span[UInt8, _](up.payload), now_us, events, False
        )
        self._note_received(2, up.packet_number)
        return events^

    def _note_received(mut self, space: Int, pn: UInt64):
        """Record ``pn`` as received in ``space`` (see :attr:`rx_largest`, and the long-header ACK ranges);
        """
        if space < 2:
            _ack_record(self.rx_lh_ranges[space], pn)
        if pn > self.rx_largest[space]:
            self.rx_largest[space] = pn
        if pn > self.conn.largest_received_packet:
            self.conn.largest_received_packet = pn

    def dispatch_plaintext(
        mut self,
        plaintext: Span[UInt8, _],
        now_us: UInt64,
        packet_number: UInt64,
        before_1rtt: Bool = False,
        space: Int = 2,
    ) raises -> ConnectionEvents:
        """Drive already-decrypted frame bytes through the sans-I/O state machine.
        """
        var events = empty_events()
        dispatch_frames(self.conn, plaintext, now_us, events, before_1rtt)
        self._note_received(space, packet_number)
        return events^


# -- Connection ID table ------------------------------------------------


@fieldwise_init
struct CidKey(Copyable, Equatable, Hashable, ImplicitlyCopyable):
    """A Connection ID (at most 20 bytes, RFC 9000 sec 17.2) as a fixed-size key: the bytes packed into three words, with the length
    """

    var a: UInt64
    var b: UInt64
    var c: UInt64

    def __init__(out self, cid: ConnectionId):
        self = CidKey.of(Span[UInt8, _](cid.bytes))

    @staticmethod
    def of(bytes: Span[UInt8, _]) -> CidKey:
        var w = (UInt64(0), UInt64(0), UInt64(0))
        var n = min(len(bytes), 20)
        for i in range(n):
            var v = UInt64(bytes[i]) << UInt64((i & 7) * 8)
            if i < 8:
                w[0] |= v
            elif i < 16:
                w[1] |= v
            else:
                w[2] |= v
        return CidKey(w[0], w[1], w[2] | (UInt64(n) << 56))

    def __eq__(self, other: Self) -> Bool:
        return self.a == other.a and self.b == other.b and self.c == other.c

    def __ne__(self, other: Self) -> Bool:
        return not self == other

    def __hash__[H: Hasher](self, mut hasher: H):
        self.a.__hash__(hasher)
        self.b.__hash__(hasher)
        self.c.__hash__(hasher)


struct ConnectionIdTable(Copyable, Defaultable, Sized):
    """Per-listener routing table from Connection ID to connection slot (RFC 9000 sec 5.1).
    """

    var cid_to_slot: Dict[CidKey, Int]

    def __init__(out self):
        self.cid_to_slot = Dict[CidKey, Int]()

    def register(mut self, cid: CidKey, slot: Int):
        """Add (or overwrite) a CID -> slot mapping."""
        self.cid_to_slot[cid] = slot

    def lookup(self, cid: CidKey) -> Int:
        """The slot for ``cid``, or -1."""
        return self.cid_to_slot.get(cid, -1)

    def retire(mut self, cid: CidKey):
        """Drop a CID -> slot mapping, if present."""
        _ = self.cid_to_slot.pop(cid, -1)

    def __len__(self) -> Int:
        return len(self.cid_to_slot)


# -- CID hex helper (used by the dispatch table key) -------------------


@always_inline
def _hex_nibble(n: Int) -> UInt8:
    """Return the lowercase ASCII byte for a single hex nibble."""
    if n < 10:
        return UInt8(48 + n)  # '0'..'9'
    return UInt8(87 + n)  # 'a'..'f'


def cid_to_hex(cid: ConnectionId) -> String:
    """Encode a CID's bytes as lowercase hex."""
    var out = List[UInt8]()
    for i in range(len(cid.bytes)):
        var b = Int(cid.bytes[i])
        out.append(_hex_nibble((b >> 4) & 0xF))
        out.append(_hex_nibble(b & 0xF))
    out.append(UInt8(0))  # null terminator for String constructor
    return String(unsafe_from_utf8=Span[UInt8, _](out[: len(out) - 1]))


# -- Transport-parameter encoding (handshake setup, cold path) ---------


def _encode_server_transport_params(
    config: QuicServerConfig,
    local_cid: ConnectionId,
    original_dcid: ConnectionId,
    retry_scid: List[UInt8] = List[UInt8](),
) raises -> List[UInt8]:
    """Encode the server's QUIC transport parameters for the TLS handshake."""
    var tp = empty_transport_parameters()
    tp.original_destination_connection_id = original_dcid.bytes.copy()
    tp.initial_source_connection_id = local_cid.bytes.copy()
    tp.retry_source_connection_id = retry_scid.copy()
    tp.max_idle_timeout = Optional(config.max_idle_timeout_ms)
    tp.initial_max_data = Optional(config.initial_max_data)
    tp.initial_max_stream_data_bidi_local = Optional(config.initial_max_data)
    tp.initial_max_stream_data_bidi_remote = Optional(config.initial_max_data)
    tp.initial_max_stream_data_uni = Optional(config.initial_max_data)
    tp.initial_max_streams_bidi = Optional(config.initial_max_streams_bidi)
    tp.initial_max_streams_uni = Optional(config.initial_max_streams_uni)
    tp.active_connection_id_limit = Optional(UInt64(2))
    tp.max_udp_payload_size = Optional(config.max_udp_payload_size)
    tp.min_ack_delay = Optional(MIN_ACK_DELAY_US)
    if config.max_datagram_frame_size > 0:
        tp.max_datagram_frame_size = Optional(config.max_datagram_frame_size)
    return encode_transport_parameters(tp)
