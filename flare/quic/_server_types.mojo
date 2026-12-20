"""``flare.quic._server_types`` -- QUIC server value types."""

from std.hash import Hasher
from std.collections import Dict, List, Optional
from std.collections.span import Span
from std.memory import ArcPointer, Pointer

from ..http.response import _SharedBody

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
    QUIC_PROTOCOL_VIOLATION,
    Connection,
    ConnectionEvents,
    connection_close,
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


struct _StreamTx(Copyable):
    """Response bytes queued on one request stream, and how far they have gone out.
    """

    var head: List[UInt8]
    var head_pos: Int
    var buf: List[UInt8]
    var shared: Optional[ArcPointer[_SharedBody]]
    var pos: Int
    var off: UInt64
    var done: Bool
    var src_addr: Int
    var trailer_bytes: List[UInt8]
    var blocked_at: UInt64

    def __init__(out self):
        self.head = List[UInt8]()
        self.head_pos = 0
        self.buf = List[UInt8]()
        self.shared = None
        self.pos = 0
        self.off = 0
        self.done = False
        self.src_addr = 0
        self.trailer_bytes = List[UInt8]()
        self.blocked_at = UInt64.max

    @always_inline
    def _body_total_len(self) -> Int:
        if self.shared:
            return self.shared.value()[].length
        return len(self.buf)

    def pending(self) -> Int:
        """Queued bytes not yet framed."""
        return (
            len(self.head) - self.head_pos + self._body_total_len() - self.pos
        )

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
            var count = n - from_head
            if self.shared:
                var ptr = Pointer[UInt8, ImmAnyOrigin](
                    unsafe_from_address=self.shared.value()[].ptr
                )
                out.extend(
                    Span[UInt8, ImmAnyOrigin](
                        unsafe_ptr=ptr.unsafe_offset(b), length=count
                    )
                )
            else:
                out.extend(Span[UInt8, _](self.buf)[b : b + count])

    def consume(mut self, n: Int):
        """Mark ``n`` queued bytes framed, ``head`` first."""
        var from_head = min(n, len(self.head) - self.head_pos)
        self.head_pos += from_head
        self.pos += n - from_head
        self.off += UInt64(n)
        if self.shared:
            if self.pos >= self.shared.value()[].length:
                self.shared = None
                self.pos = 0
            return
        if self.pos == len(self.buf):
            self.buf = List[UInt8]()
            self.pos = 0
        elif self.pos >= 65536 and self.pos * 2 >= len(self.buf):
            var rest = List[UInt8](capacity=len(self.buf) - self.pos)
            rest.extend(Span[UInt8, _](self.buf)[self.pos :])
            self.buf = rest^
            self.pos = 0


@fieldwise_init
struct Http3Tunnel(Copyable, ImplicitlyCopyable):
    """An accepted extended CONNECT stream (RFC 9220)."""

    var slot: Int
    var stream_id: Int
    var serial: UInt64


struct QuicServerConfig(Copyable, Defaultable):
    """Bind-time configuration for the QUIC server reactor."""

    var host: String

    var port: UInt16

    var rustls_config: RustlsQuicConfig

    var aead_choice: Int

    var max_idle_timeout_ms: UInt64

    var handshake_timeout_ms: UInt64

    var max_udp_payload_size: UInt64

    var initial_max_data: UInt64

    var initial_max_streams_bidi: UInt64

    var initial_max_streams_uni: UInt64

    var max_connections: Int
    var max_pending_handshakes: Int
    var local_cid_length: Int

    var early_data_strike_window_ms: UInt64

    var require_address_validation: Bool

    var retry_token_max_age_ms: UInt64

    var num_workers: Int
    var worker_id: Int
    var cid_route_key: List[UInt8]
    var inbox_table: Int
    var http3: Http3Config
    var key_update_interval: UInt64
    var ecn: Bool
    var max_datagram_frame_size: UInt64
    var max_pto_count: Int

    def __init__(out self):
        self.host = String("0.0.0.0")
        self.port = UInt16(0)
        self.rustls_config = RustlsQuicConfig()
        self.aead_choice = QuicAead.AES_128_GCM
        self.max_idle_timeout_ms = UInt64(30_000)
        self.handshake_timeout_ms = UInt64(5_000)
        self.max_udp_payload_size = UInt64(1452)
        self.initial_max_data = UInt64(1 << 20)  # 1 MiB
        self.initial_max_streams_bidi = UInt64(100)
        self.initial_max_streams_uni = UInt64(16)
        self.local_cid_length = 8
        self.max_connections = 10_000
        self.max_pending_handshakes = 1_024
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


struct QuicConnection(Copyable):
    """Per-connection driver wrapping :class:`flare.quic.state.Connection`."""

    var conn: Connection

    var local_cid: ConnectionId

    var initial_dcid: ConnectionId

    var peer_cid: ConnectionId

    var alive: Bool

    var idle_timer_id: UInt64
    var pto_timer_id: UInt64

    var rx_handshake_secret: List[UInt8]

    var tx_handshake_secret: List[UInt8]

    var rx_1rtt_secret: List[UInt8]

    var tx_1rtt_secret: List[UInt8]

    var rx_early_secret: List[UInt8]

    var tx_initial_pn: UInt64

    var tx_initial_offset: UInt64

    var tx_handshake_pn: UInt64

    var tx_handshake_offset: UInt64

    var tx_1rtt_pn: UInt64

    var skipped_1rtt_pns: List[UInt64]
    var next_skip_1rtt_pn: UInt64
    var skip_1rtt_seed: UInt64

    var send_timer_id: UInt64
    var ctrl_off: UInt64
    var ctrl_tx: List[UInt8]
    var issued_cids: Dict[UInt64, CidKey]
    var peer_cid_limit: UInt64
    var cid_replenish: Int

    var key_phase: Bool
    var phase_first_pn: UInt64

    var amp_rx: Int
    var amp_tx: Int
    var addr_validated: Bool

    var fc_adv_max_data: UInt64
    var fc_adv_max_bidi: UInt64
    var fc_stream_end: Dict[Int, UInt64]
    var fc_received: UInt64
    var fc_consumed: UInt64
    var fc_closed_bidi: UInt64
    var fc_tx_sent: UInt64
    var fc_blocked_at: UInt64
    var fc_stream_window: UInt64
    var fc_last_grant_ms: UInt64
    var fc_grants: List[Int]
    var h3_tx: Dict[Int, _StreamTx]

    var rx_largest: List[UInt64]

    var rx_lh_ranges: List[List[UInt64]]
    var lh_ack_pending: List[Bool]

    var initial_keys_discarded: Bool

    var early_guard: EarlyDataReplayGuard

    var closing: Bool
    var closing_rx: Int
    var close_frame: List[UInt8]
    var close_level: Int

    var peer_idle_ms: UInt64
    var idle_sent_since_rx: Bool
    var peer_max_datagram: UInt64
    var dg_rx: List[List[UInt8]]
    var dg_tx: List[List[UInt8]]
    var dg_rx_bytes: Int
    var dg_tx_bytes: Int
    var stop_tx: List[Int]
    var h3_reset_tx: List[Tuple[Int, Int]]
    var ecn_rx: List[UInt64]
    var ecn_tx: EcnValidator
    var ecn_mark: Bool
    var pmtu: PmtuDiscovery
    var serial: UInt64
    var fc_tunnel_credited: Dict[Int, UInt64]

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
        self.h3_reset_tx = List[Tuple[Int, Int]]()
        self.ecn_rx = List[UInt64](length=3, fill=0)
        self.ecn_tx = EcnValidator()
        self.ecn_mark = False
        self.fc_tunnel_credited = Dict[Int, UInt64]()
        self.closing = False
        self.closing_rx = 0
        self.close_frame = List[UInt8]()
        self.close_level = 3  # QuicEncryptionLevel.APPLICATION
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
        self.skipped_1rtt_pns = List[UInt64]()
        var cid_k = CidKey(local_cid)
        var seed = cid_k.a ^ (cid_k.b * UInt64(0x9E3779B97F4A7C15)) ^ UInt64(1)
        self.skip_1rtt_seed = seed
        self.next_skip_1rtt_pn = UInt64(16) + (seed & UInt64(0x3F))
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
        self.fc_blocked_at = UInt64.max
        self.fc_stream_window = initial_max_data
        self.fc_last_grant_ms = 0
        self.fc_grants = List[Int]()
        self.h3_tx = Dict[Int, _StreamTx]()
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

    def alloc_tx_1rtt_pn(mut self) -> UInt64:
        """Return the next 1-RTT packet number to send, periodically skipping
        one unsent PN as an Optimistic ACK trap (RFC 9000 §21.4 / CVE-2025-4820).
        """
        if self.tx_1rtt_pn == self.next_skip_1rtt_pn:
            if len(self.skipped_1rtt_pns) >= 8:
                _ = self.skipped_1rtt_pns.pop(0)
            self.skipped_1rtt_pns.append(self.tx_1rtt_pn)
            self.tx_1rtt_pn += UInt64(1)
            var x = self.skip_1rtt_seed | UInt64(1)
            x ^= x >> UInt64(12)
            x ^= x << UInt64(25)
            x ^= x >> UInt64(27)
            self.skip_1rtt_seed = x
            self.next_skip_1rtt_pn = (
                self.tx_1rtt_pn + UInt64(32) + (x & UInt64(0x5F))
            )
        return self.tx_1rtt_pn

    def ack_hits_skipped_1rtt_pn(self, acked_ranges: List[UInt64]) -> Bool:
        """Return True if any [lo, hi] ACK range covers a skipped 1-RTT PN."""
        var n_skip = len(self.skipped_1rtt_pns)
        if n_skip == 0:
            return False
        var i = 0
        while i + 1 < len(acked_ranges):
            var lo = acked_ranges[i]
            var hi = acked_ranges[i + 1]
            for j in range(n_skip):
                var sp = self.skipped_1rtt_pns[j]
                if sp >= lo and sp <= hi:
                    return True
            i += 2
        return False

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
        return events^

    def _handle_initial_packet(
        mut self,
        datagram: Span[UInt8, _],
        now_us: UInt64,
        aead_choice: Int,
    ) raises -> ConnectionEvents:
        var events = empty_events()
        var up = unprotect_initial_packet(
            datagram,
            self.initial_dcid,
            is_server=True,
            largest_received_pn=self.rx_largest[0],
            aead_choice=aead_choice,
        )
        if len(up.header) > 0 and (Int(up.header[0]) & 0x0C) != 0:
            connection_close(
                self.conn,
                QUIC_PROTOCOL_VIOLATION,
                "non-zero reserved bits in Initial header",
            )
            raise Error(
                "QUIC PROTOCOL_VIOLATION: non-zero reserved bits in Initial"
                " header"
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
        var events = empty_events()
        if len(self.rx_handshake_secret) == 0:
            return events^
        var up = unprotect_handshake_packet(
            datagram,
            Span[UInt8, _](self.rx_handshake_secret),
            self.rx_largest[1],
            aead_choice=aead_choice,
        )
        if len(up.header) > 0 and (Int(up.header[0]) & 0x0C) != 0:
            connection_close(
                self.conn,
                QUIC_PROTOCOL_VIOLATION,
                "non-zero reserved bits in Handshake header",
            )
            raise Error(
                "QUIC PROTOCOL_VIOLATION: non-zero reserved bits in Handshake"
                " header"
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
        if len(up.header) > 0 and (Int(up.header[0]) & 0x18) != 0:
            connection_close(
                self.conn,
                QUIC_PROTOCOL_VIOLATION,
                "non-zero reserved bits in Short header",
            )
            raise Error(
                "QUIC PROTOCOL_VIOLATION: non-zero reserved bits in Short"
                " header"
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


@always_inline
def _hex_nibble(n: Int) -> UInt8:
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


def _encode_server_transport_params(
    config: QuicServerConfig,
    local_cid: ConnectionId,
    original_dcid: ConnectionId,
    retry_scid: List[UInt8] = List[UInt8](),
) raises -> List[UInt8]:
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
