"""``flare.quic.server`` -- QUIC server reactor."""

# TODO(2026-08-31, track-quic-listener): this module is dominated by the
# single ``QuicListener`` struct (bind / tick / run / shutdown + the
# per-datagram dispatch loop). Mojo cannot split one struct's methods
# across files, so the file stays over the 1000-line bar; the value
# types (QuicServerConfig / QuicConnection / ConnectionIdTable) and pure
# helpers already moved to ``_server_types`` / ``_server_support``.
# Further shrinking needs the cold dispatch methods reworked into free
# functions. Allowlisted in tests/tools/check_reactor_size.sh until then.

from std.collections import Dict, List
from std.collections.span import Span
from std.memory import ArcPointer
from std.os import getenv

from ..net.address import IpAddr, SocketAddr
from ..udp import UdpSocket
from ..udp.batch import (
    BatchReceiver,
    UdpBatchUnsupported,
    send_segmented,
    udp_batch_supported,
)
from flare.crypto.hmac import hmac_sha256

from .crypto import QuicAead
from .frame import (
    ConnectionCloseFrame,
    CryptoFrame,
    DataBlockedFrame,
    MaxDataFrame,
    MaxStreamDataFrame,
    MaxStreamsFrame,
    NewConnectionIdFrame,
    NewTokenFrame,
    PathResponseFrame,
    ResetStreamFrame,
    StopSendingFrame,
    StreamDataBlockedFrame,
    StreamFrame,
    DatagramFrame,
    EcnCounts,
    encode_ack,
    encode_datagram,
    encode_connection_close,
    encode_crypto,
    encode_data_blocked,
    encode_handshake_done,
    encode_max_data,
    encode_max_stream_data,
    encode_max_streams,
    encode_new_connection_id,
    encode_new_token,
    encode_path_response,
    encode_ping,
    encode_reset_stream,
    encode_stop_sending,
    encode_stream_data_blocked,
)
from .packet import (
    ConnectionId,
    InitialExtras,
    LongHeader,
    MAX_CID_LENGTH,
    PACKET_TYPE_INITIAL,
    QUIC_VERSION_1,
    PACKET_TYPE_HANDSHAKE,
    encode_long_header,
    parse_initial_extras,
    parse_long_header,
    parse_short_header,
)
from .protection import (
    decode_packet_number,
    protect_initial_packet,
)
from .varint import decode_varint, encode_varint
from .transport_params import (
    check_client_transport_params,
    decode_transport_parameters,
)
from .state import (
    CONN_STATE_CLOSING,
    CONN_STATE_DRAINING,
    MAX_QUEUED_DATAGRAM_BYTES,
    QUIC_FLOW_CONTROL_ERROR,
    QUIC_PROTOCOL_VIOLATION,
    QUIC_STREAM_LIMIT_ERROR,
    QUIC_STREAM_STATE_ERROR,
    Connection,
    ConnectionEvents,
    connection_close,
    empty_events,
    ack_due,
    mark_handshake_complete,
    mark_local_stream_opened,
    note_ack_eliciting,
    note_ack_sent,
)
from ..http3.server import (
    H3_CLOSED_CRITICAL_STREAM,
    H3_DATAGRAM_ERROR,
    H3_SERVER_CONTROL_STREAM_ID,
    Http3Connection,
    h3_error_code,
)
from ..http3.response_writer import (
    encode_response_data,
    encode_response_trailers,
)
from ..http.request import Request
from ..http.wire import HeaderMap
from ..http.response import Response, _SharedBody
from ..http.response_stream import ChunkSourceBox
from ..http.cancel import Cancel
from ..qpack import QpackHeader
from ..runtime import Pool
from .timers import (
    TIMER_KIND_ACK_DELAY,
    TIMER_KIND_IDLE,
    TIMER_KIND_PTO,
    decode_timer_token,
    encode_timer_token,
)
from ..runtime.timer_wheel import TimerWheel
from ..tls.rustls_quic import (
    QuicEncryptionLevel,
    RustlsQuicAcceptor,
    RustlsQuicConfig,
)
from ..tls._rustls_quic_ffi import (
    _do_accept,
    _do_alert,
    _do_feed_crypto,
    _do_have_keys,
    _do_header_decrypt,
    _do_header_encrypt,
    _do_install_early_keys,
    _do_is_handshake_complete,
    _do_key_update,
    _do_packet_decrypt,
    _do_packet_decrypt_1rtt,
    _do_packet_encrypt,
    _do_peer_transport_params,
    _do_session_free,
    _do_take_crypto,
    _packet_encrypt_to,
)
from ._pmtud import split_frames
from .packet import (
    encode_short_header,
    encode_short_header_into,
    packet_number_length,
)
from .retry import (
    NEW_TOKEN_VERSION,
    encode_retry_packet,
    encode_version_negotiation,
    mint_new_token,
    mint_retry_token,
    validate_new_token,
    validate_retry_token,
)
from ._server_0rtt import (
    EarlyDataReplayGuard,
    EarlyDataStrikeSet,
    early_data_packet_len,
)
from ._server_migration import MigrationProbe, new_path_challenge
from ._server_support import (
    QUIC_CRYPTO_BUFFER_EXCEEDED,
    QUIC_TRANSPORT_PARAMETER_ERROR,
    _ACK_MAX_RANGES,
    _ack_contains,
    _CryptoReasm,
    _CryptoStream,
    _SessionSlot,
    _ack_from_ranges,
    _ack_record,
    _bufsize_from_env,
    _effective_idle_ms,
    _encode_h3_stream_frame,
    _encode_h3_stream_header,
    _inbound_level_for_datagram,
    _monotonic_ms,
    _random_bytes,
    _ready_sentinel,
)
from ._loss_recovery import LossRecovery
from ._worker_route import (
    DatagramInbox,
    attach_quic_reuseport_cbpf,
    cid_owner,
    inbox_at,
)
from ._server_types import (
    CidKey,
    ConnectionIdTable,
    Http3Tunnel,
    QuicConnection,
    QuicServerConfig,
    _StreamTx,
    _encode_server_transport_params,
    cid_to_hex,
)


comptime _NEW_TOKEN_MAX_AGE_MS: UInt64 = 24 * 3600 * 1000


def _ip_bytes(peer: SocketAddr) -> List[UInt8]:
    return List[UInt8](String(peer.ip).as_bytes())


comptime _AEAD_TAG_BYTES: Int = 16
comptime _MAX_CLOSING_MS: UInt64 = 10_000
comptime _MIN_INITIAL_DATAGRAM: Int = 1200
comptime _HANDSHAKE_CHUNK: Int = 1100
comptime _LONG_PACKET_OVERHEAD: Int = 80

# never blocks mid-run (RFC 9000 sec 19.9 / 19.11). 64 MiB of
comptime _MAX_DATA_WINDOW: UInt64 = 64 * 1024 * 1024
comptime _MAX_STREAMS_BIDI_WINDOW: UInt64 = 4096
comptime _MAX_STREAM_WINDOW: UInt64 = 16 * 1024 * 1024
comptime _STREAM_PULL_HIGH_WATER: Int = 64 * 1024
comptime _MAX_ISSUED_CIDS: UInt64 = 4
comptime _H3_REQUEST_CANCELLED: UInt64 = 0x10C
comptime _GSO_MIN_DATAGRAMS: Int = 8
comptime _GSO_MAX_SEGMENTS: Int = 16
comptime _H3_NO_ERROR: UInt64 = 0x100

comptime _RX_BATCH: Int = 64

comptime _DEFAULT_QUIC_RCVBUF: Int = 0
comptime _DEFAULT_QUIC_SNDBUF: Int = 0


struct QuicListener(Movable):
    """UDP listener + per-connection dispatcher."""

    var config: QuicServerConfig
    var cid_table: ConnectionIdTable
    var connections: List[QuicConnection]
    var _next_serial: UInt64
    var _streamed_bodies: List[Http3Tunnel]
    var _dirty: List[Int]
    var _ready: List[Int]
    var _slot_marks: List[UInt8]
    var tls_acceptor: RustlsQuicAcceptor
    var free_slots: List[Int]
    var slot_free: List[Bool]
    var tls_sessions: List[_SessionSlot]
    var tls_egress_queues: List[List[UInt8]]
    var tls_handshake_egress_queues: List[List[UInt8]]
    var crypto_reasm: List[_CryptoReasm]
    var tls_1rtt_egress_queues: List[List[UInt8]]
    var peer_addrs: List[SocketAddr]
    var migration_probe: List[MigrationProbe]
    var loss: List[LossRecovery]
    var loss_init: List[LossRecovery]
    var loss_hs: List[LossRecovery]
    var rx_1rtt_ranges: List[List[UInt64]]
    var rx_1rtt_ack_pending: List[Bool]
    var handshake_done_sent: List[Bool]
    var next_local_cid_seq: List[UInt64]
    var pending_migration_tx: List[List[UInt8]]
    var rx_stream_bytes: List[UInt64]
    var rx_bidi_stream_count: List[UInt64]
    var http3_connections: List[Http3Connection]
    var _drain_deadline_ms: UInt64
    var _open_sources: Int
    var early_strike: EarlyDataStrikeSet
    var timer_wheel: TimerWheel
    var _reset_key: List[UInt8]
    var _retry_key: List[UInt8]
    var _socket: UdpSocket
    var _local_addr: SocketAddr
    var _pmtu_probing: Bool
    var _stopping: Bool
    var _rx_batch: BatchReceiver
    var _gso_ok: Bool
    var _gso_active: Bool
    var _gso_buf: List[UInt8]
    var _gso_seg: Int
    var _gso_count: Int
    var _gso_peer: SocketAddr
    var _fwd_data: List[UInt8]
    var _fwd_lens: List[Int]
    var _fwd_peers: List[SocketAddr]
    var _rcv_timeout_ms: Int
    var _rx_batch_ok: Bool
    var _rx_ecn: Int
    var _tx_ecn: Int
    var _gso_ecn: Int
    var _tick_now_ms: UInt64
    var _tick_dirty: List[Int]

    def __init__(
        out self,
        config: QuicServerConfig,
        var sock: UdpSocket,
        addr: SocketAddr,
        var tls_acceptor: RustlsQuicAcceptor,
    ) raises:
        """Wrap an already-bound :class:`UdpSocket`. Internal -- callers use :meth:`bind`.
        """
        self.config = config.copy()
        self.cid_table = ConnectionIdTable()
        self.connections = List[QuicConnection]()
        self._next_serial = 1
        self._dirty = List[Int]()
        self._streamed_bodies = List[Http3Tunnel]()
        self._ready = List[Int]()
        self._slot_marks = List[UInt8]()
        self.tls_acceptor = tls_acceptor^
        self.tls_sessions = List[_SessionSlot]()
        self.tls_egress_queues = List[List[UInt8]]()
        self.tls_handshake_egress_queues = List[List[UInt8]]()
        self.crypto_reasm = List[_CryptoReasm]()
        self.tls_1rtt_egress_queues = List[List[UInt8]]()
        self.peer_addrs = List[SocketAddr]()
        self.migration_probe = List[MigrationProbe]()
        self.loss = List[LossRecovery]()
        self.loss_init = List[LossRecovery]()
        self.loss_hs = List[LossRecovery]()
        self.rx_1rtt_ranges = List[List[UInt64]]()
        self.rx_1rtt_ack_pending = List[Bool]()
        self.handshake_done_sent = List[Bool]()
        self.next_local_cid_seq = List[UInt64]()
        self.pending_migration_tx = List[List[UInt8]]()
        self.rx_stream_bytes = List[UInt64]()
        self.rx_bidi_stream_count = List[UInt64]()
        self.free_slots = List[Int]()
        self.slot_free = List[Bool]()
        self.http3_connections = List[Http3Connection]()
        self._open_sources = 0
        self._drain_deadline_ms = 0
        self.early_strike = EarlyDataStrikeSet(
            window_ms=config.early_data_strike_window_ms
        )
        self.timer_wheel = TimerWheel(now_ms=_monotonic_ms())
        self._reset_key = _random_bytes(32)
        self._retry_key = _random_bytes(32)
        if len(config.cid_route_key) > 0:
            self._retry_key = hmac_sha256(
                config.cid_route_key, List[UInt8]("flare token key".as_bytes())
            )
        self._pmtu_probing = sock.try_set_dont_fragment() and (
            getenv("FLARE_QUIC_NO_DF", "0") != "1"
        )
        self._socket = sock^
        self._local_addr = addr
        self._stopping = False
        self._rx_batch = BatchReceiver(
            capacity=_RX_BATCH,
            max_payload=Int(config.max_udp_payload_size),
        )
        self._gso_ok = udp_batch_supported() and (
            getenv("FLARE_QUIC_NO_GSO", "0") != "1"
        )
        self._gso_active = False
        self._gso_buf = List[UInt8]()
        self._gso_seg = 0
        self._gso_count = 0
        self._gso_peer = addr
        self._rcv_timeout_ms = -1
        self._fwd_data = List[UInt8]()
        self._fwd_lens = List[Int]()
        self._fwd_peers = List[SocketAddr]()
        self._rx_ecn = 0
        self._tx_ecn = 0
        self._gso_ecn = 0
        self._tick_now_ms = UInt64(0)
        self._tick_dirty = List[Int]()
        self._rx_batch_ok = udp_batch_supported() and (
            getenv("FLARE_QUIC_NO_BATCH", "0") != "1"
        )

    @always_inline
    def _now_ms(self) -> UInt64:
        return self._tick_now_ms if self._tick_now_ms != 0 else _monotonic_ms()

    def __deinit__(deinit self):
        """Drop the listener: release every rustls session in the slab exactly once.
        """
        for i in range(len(self.tls_sessions)):
            var h = self.tls_sessions[i].handle
            if h != 0:
                self.tls_acceptor.free_session(h)
        for i in range(len(self.connections)):
            for entry in self.connections[i].h3_tx.items():
                if entry.value.src_addr != 0:
                    Pool[ChunkSourceBox].free(entry.value.src_addr)

    @staticmethod
    def bind(config: QuicServerConfig) raises -> QuicListener:
        """Open the UDP socket and bind it to ``config.host`` / ``config.port``.
        """
        if config.http3.h3_datagram and config.max_datagram_frame_size == 0:
            raise Error(
                "QuicListener.bind: http3.h3_datagram needs"
                " max_datagram_frame_size > 0 (RFC 9297 sec 2.1.1)"
            )
        var ip = IpAddr.parse(config.host)
        var addr = SocketAddr(ip, config.port)
        var sock = UdpSocket.bind(addr, reuse_port=config.num_workers > 1)
        var rcvbuf = _bufsize_from_env(
            "FLARE_QUIC_RCVBUF", _DEFAULT_QUIC_RCVBUF
        )
        if rcvbuf > 0:
            try:
                sock.set_recv_buffer(rcvbuf)
            except:
                pass
        var sndbuf = _bufsize_from_env(
            "FLARE_QUIC_SNDBUF", _DEFAULT_QUIC_SNDBUF
        )
        if sndbuf > 0:
            try:
                sock.set_send_buffer(sndbuf)
            except:
                pass
        var actual = sock.local_addr()
        # Read clients' ECN marks; ours are marked per packet.
        sock.set_ecn(0)
        var acceptor = RustlsQuicAcceptor(config.rustls_config.copy())
        var cfg = config.copy()
        if cfg.num_workers > 1 and len(cfg.cid_route_key) == 0:
            cfg.cid_route_key = _random_bytes(32)
        return QuicListener(cfg, sock^, actual, acceptor^)

    def local_addr(self) -> SocketAddr:
        """Return the address the UDP socket is actually bound to."""
        return self._local_addr

    def bound(self) -> Bool:
        """Whether the UDP socket is bound. True for every listener returned by :meth:`bind`.
        """
        return True

    def connection_count(self) -> Int:
        """Number of connection slots currently allocated."""
        return len(self.connections)

    def dispatch_datagram(
        mut self, datagram: Span[UInt8, _], peer: SocketAddr
    ) raises -> Int:
        """Route a single UDP datagram to the right connection slot."""
        if len(datagram) < 1:
            return -1
        var first = Int(datagram[0])
        var is_long = (first & 0x80) != 0
        var slot: Int
        if is_long:
            slot = self._dispatch_long(datagram, peer)
        else:
            slot = self._dispatch_short(datagram, peer)
            # Unknown-DCID short-header datagram (RFC 9000 sec 10.3): the
            if slot < 0:
                if not self._forward_foreign(datagram, peer):
                    self._maybe_send_stateless_reset(datagram, peer)
                return -1
            # Connection migration (RFC 9000 sec 9): a short-header
            # RFC 9000 sec 8 / sec 9 path validation: a 1-RTT packet
            if slot >= 0 and slot < len(self.connections):
                var authed = self._handle_inbound(slot, datagram)
                if (
                    authed
                    and slot < len(self.peer_addrs)
                    and self.peer_addrs[slot] != peer
                ):
                    self._begin_path_validation(slot, peer, len(datagram))
                self._mark(slot, 1)
            return slot
        if slot >= 0 and slot < len(self.connections):
            _ = self._handle_inbound(slot, datagram)
            self._mark(slot, 1)
        return slot

    def _handle_inbound(
        mut self, slot: Int, datagram: Span[UInt8, _]
    ) raises -> Bool:
        var now_us = self._now_ms() * UInt64(1000)
        # Closing state (RFC 9000 sec 10.2.1): nothing in the packet is
        if (
            slot >= 0
            and slot < len(self.connections)
            and self.connections[slot].closing
        ):
            self._answer_closing(slot)
            return False
        if slot >= 0 and slot < len(self.connections):
            self.connections[slot].amp_rx += len(datagram)
        # (RFC 9000 sec 12.2): e.g. an Initial-level ACK ahead of a
        var n = len(datagram)
        var offset = 0
        var processed_any = False
        var authed_1rtt = False
        while offset < n:
            var first = Int(datagram[offset])
            if first == 0:
                break
            var sub = datagram[offset:]
            var lvl = _inbound_level_for_datagram(sub)
            var is_long = (first & 0x80) != 0
            var packet_len: Int
            if is_long:
                try:
                    var lh = parse_long_header(sub)
                    if lvl == QuicEncryptionLevel.INITIAL:
                        var ie = parse_initial_extras(sub, lh.payload_offset)
                        packet_len = (
                            lh.payload_offset
                            + ie.consumed
                            + Int(ie.payload_length)
                        )
                    elif lvl == QuicEncryptionLevel.HANDSHAKE:
                        var lv = decode_varint(sub[lh.payload_offset :])
                        packet_len = (
                            lh.payload_offset + lv.consumed + Int(lv.value)
                        )
                    elif (
                        lvl == QuicEncryptionLevel.EARLY_DATA
                        and len(self.connections[slot].rx_early_secret) != 0
                    ):
                        packet_len = early_data_packet_len(sub)
                    else:
                        break
                except:
                    break
                if packet_len <= 0 or offset + packet_len > n:
                    break
            else:
                packet_len = n - offset
            var ok = self._process_one_packet(
                slot, datagram[offset : offset + packet_len], lvl, now_us
            )
            if ok and lvl == QuicEncryptionLevel.APPLICATION:
                authed_1rtt = True
            # RFC 9000 sec 10.1: only a packet that was received and
            if ok:
                processed_any = True
            offset += packet_len
        if processed_any:
            self.connections[slot].idle_sent_since_rx = False
            _ = self.schedule_idle_timeout(slot)
        return authed_1rtt

    def _process_one_packet(
        mut self,
        slot: Int,
        packet: Span[UInt8, _],
        inbound_lvl: Int,
        now_us: UInt64,
    ) raises -> Bool:
        """Decrypt + dispatch a single (already de-coalesced) QUIC packet at ``inbound_lvl``.
        """
        var local_cid_len = self.connections[slot].local_cid.length()
        var events = empty_events()
        var ok = True
        if inbound_lvl == QuicEncryptionLevel.INITIAL:
            if self.connections[slot].initial_keys_discarded:
                ok = False  # RFC 9001 sec 4.9.1
            else:
                try:
                    self.connections[slot].conn.ack_pending = False
                    events = self.connections[slot].handle_packet(
                        packet, now_us
                    )
                    if self.connections[slot].conn.ack_pending:
                        self.connections[slot].lh_ack_pending[0] = True
                except:
                    ok = False
                    self._close_after_state_error(slot, inbound_lvl)
        elif inbound_lvl == QuicEncryptionLevel.HANDSHAKE:
            if len(self.connections[slot].rx_handshake_secret) == 0:
                ok = False  # keys not installed yet; drop
            else:
                try:
                    var dec = self._decrypt_post_initial(
                        slot, packet, inbound_lvl, local_cid_len
                    )
                    self.connections[slot].conn.ack_pending = False
                    events = self.connections[slot].dispatch_plaintext(
                        Span[UInt8, _](dec[0]), now_us, dec[1], True, 1
                    )
                    if self.connections[slot].conn.ack_pending:
                        self.connections[slot].lh_ack_pending[1] = True
                    # (RFC 9001 sec 4.9.1): stop tracking its packets.
                    if not self.connections[slot].initial_keys_discarded:
                        self.loss_init[slot] = LossRecovery()
                        self.connections[slot].lh_ack_pending[0] = False
                    self.connections[slot].initial_keys_discarded = True
                    # address (RFC 9000 sec 8.1).
                    self.connections[slot].addr_validated = True
                except:
                    ok = False
                    self._close_after_state_error(slot, inbound_lvl)
        elif inbound_lvl == QuicEncryptionLevel.APPLICATION:
            if len(self.connections[slot].rx_1rtt_secret) == 0:
                ok = False
            else:
                try:
                    var dec = self._decrypt_post_initial(
                        slot, packet, inbound_lvl, local_cid_len
                    )
                    # (a retransmit that crossed our ACK, or a replay):
                    if _ack_contains(self.rx_1rtt_ranges[slot], dec[1]):
                        raise Error("duplicate packet")
                    self.connections[slot].conn.ack_pending = False
                    events = self.connections[slot].dispatch_plaintext(
                        Span[UInt8, _](dec[0]), now_us, dec[1]
                    )
                    # gaps and all (RFC 9000 sec 13.2 / 21.4).
                    _ack_record(self.rx_1rtt_ranges[slot], dec[1])
                    self._count_ecn(slot)
                    # (RFC 9000 sec 13.2.1).
                    if self.connections[slot].conn.ack_pending:
                        self.rx_1rtt_ack_pending[slot] = True
                        note_ack_eliciting(self.connections[slot].conn, now_us)
                except:
                    ok = False
                    self._close_after_state_error(slot, inbound_lvl)
        elif inbound_lvl == QuicEncryptionLevel.EARLY_DATA:
            if len(self.connections[slot].rx_early_secret) == 0:
                ok = False  # 0-RTT keys not installed: drop
            else:
                try:
                    var dec = self._decrypt_post_initial(
                        slot, packet, inbound_lvl, local_cid_len
                    )
                    # Cross-connection replay defense (RFC 9001 sec
                    var admit_ok = True
                    if not self.connections[slot].early_guard.any_seen:
                        var now_ms = now_us // UInt64(1000)
                        var odcid = cid_to_hex(
                            self.connections[slot].initial_dcid
                        )
                        if not self.early_strike.strike(odcid, now_ms):
                            admit_ok = False
                    # Anti-replay + byte-budget admission (RFC 9001
                    if admit_ok and self.connections[slot].early_guard.admit(
                        dec[1], len(dec[0])
                    ):
                        events = self.connections[slot].dispatch_plaintext(
                            Span[UInt8, _](dec[0]), now_us, dec[1]
                        )
                        self._count_ecn(slot)
                    else:
                        ok = False
                except:
                    ok = False
                    self._close_after_state_error(slot, inbound_lvl)
        else:
            ok = False  # Retry not handled here
        if not ok:
            return False
        if len(events.datagrams) > 0 and not self._queue_datagrams(
            slot, events
        ):
            return True
        self._dispatch_crypto_frames(slot, events, inbound_lvl)
        if not self.connections[slot].alive:
            return False
        if inbound_lvl == QuicEncryptionLevel.APPLICATION:
            self._consume_acks(slot, events)
            self._retire_local_cids(slot, events)
        elif inbound_lvl == QuicEncryptionLevel.INITIAL or (
            inbound_lvl == QuicEncryptionLevel.HANDSHAKE
        ):
            self._consume_lh_acks(slot, events, inbound_lvl)
        # Requests only from 1-RTT, or 0-RTT the early guard admitted.
        if (
            inbound_lvl == QuicEncryptionLevel.APPLICATION
            or inbound_lvl == QuicEncryptionLevel.EARLY_DATA
        ):
            self._route_http3_stream_chunks(slot, events)
        self._stash_migration_egress(slot, events)
        # candidate path is validated (RFC 9000 sec 8.2). Promote it to
        if events.path_validated and slot < len(self.migration_probe):
            if self.migration_probe[slot].probing and slot < len(
                self.peer_addrs
            ):
                self.peer_addrs[slot] = self.migration_probe[slot].candidate
            self.migration_probe[slot].on_validated()
        return True

    def _count_ecn(mut self, slot: Int):
        """Count the codepoint of the application-space packet just processed (RFC 9000 sec 13.4.1): ECT(0) = 2, ECT(1) = 1, CE = 3.
        """
        if self._rx_ecn == 0:
            return
        ref e = self.connections[slot].ecn_rx
        e[0 if self._rx_ecn == 2 else (1 if self._rx_ecn == 1 else 2)] += 1

    def _begin_path_validation(
        mut self, slot: Int, peer: SocketAddr, datagram_len: Int
    ) raises:
        """Start (or refresh) server-initiated validation of a new peer address (RFC 9000 sec 8.2).
        """
        if slot < 0 or slot >= len(self.migration_probe):
            return
        if not self.migration_probe[slot].should_start(peer):
            self.migration_probe[slot].note_rx(peer, UInt64(datagram_len))
            return
        self.migration_probe[slot].start(peer, UInt64(datagram_len))
        var data = _random_bytes(8)
        self.connections[slot].conn.outgoing_path_challenge = data.copy()
        var frame = new_path_challenge(data)
        var buf = self.pending_migration_tx[slot].copy()
        for i in range(len(frame)):
            buf.append(frame[i])
        self.pending_migration_tx[slot] = buf^

    def _stash_migration_egress(
        mut self, slot: Int, events: ConnectionEvents
    ) raises:
        """Encode the migration frames surfaced this packet (PATH_RESPONSE echoes for inbound PATH_CHALLENGEs, RFC 9000
        """
        if slot < 0 or slot >= len(self.pending_migration_tx):
            return
        if len(events.path_responses) == 0:
            return
        var buf = self.pending_migration_tx[slot].copy()
        for i in range(len(events.path_responses)):
            encode_path_response(
                PathResponseFrame(data=events.path_responses[i].copy()), buf
            )
        self.pending_migration_tx[slot] = buf^

    def _issue_new_connection_id(
        mut self, slot: Int, mut plaintext: List[UInt8]
    ) raises:
        """Encode a NEW_CONNECTION_ID frame (RFC 9000 sec 19.15) into ``plaintext`` granting the peer a fresh server Source
        """
        if slot < 0 or slot >= len(self.next_local_cid_seq):
            return
        var cid_len = self.config.local_cid_length
        if cid_len <= 0 or cid_len > MAX_CID_LENGTH:
            return
        var seq = self.next_local_cid_seq[slot]
        var new_cid = self._new_local_cid()
        var cid_bytes = new_cid.bytes.copy()
        # for this CID (RFC 9000 sec 10.3) reproduces the same 16 bytes
        var token = self._stateless_reset_token(new_cid)
        encode_new_connection_id(
            NewConnectionIdFrame(
                sequence_number=seq,
                retire_prior_to=UInt64(0),
                connection_id=cid_bytes^,
                stateless_reset_token=token^,
            ),
            plaintext,
        )
        var key = CidKey(new_cid)
        self.cid_table.register(key, slot)
        self.connections[slot].issued_cids[seq] = key
        self.next_local_cid_seq[slot] = seq + UInt64(1)

    def _retire_local_cids(mut self, slot: Int, events: ConnectionEvents):
        """Unroute the CIDs the peer retired and queue replacements (RFC 9000 sec 5.1.2).
        """
        for i in range(len(events.retired_local_cids)):
            var seq = events.retired_local_cids[i]
            if seq >= self.next_local_cid_seq[slot]:
                self._close_for(
                    slot,
                    QUIC_PROTOCOL_VIOLATION,
                    "RETIRE_CONNECTION_ID for a CID never issued",
                )
                return
            var key = self.connections[slot].issued_cids.get(seq)
            if key:
                _ = self.connections[slot].issued_cids.pop(seq, key.value())
                self.cid_table.retire(key.value())
                self.connections[slot].cid_replenish += 1

    def _new_local_cid(self) raises -> ConnectionId:
        var n = self.config.local_cid_length
        var b = _random_bytes(n)
        var w = self.config.num_workers
        if w > 1 and n > 0:
            var mask = self.config.cid_route_key[0] if len(
                self.config.cid_route_key
            ) > 0 else UInt8(0)
            var v = Int(b[0])
            v = v - (v % w) + self.config.worker_id
            if v >= 256:
                v -= w
            b[0] = UInt8(v) ^ mask
        return ConnectionId(bytes=b^)

    def attach_reuseport_cbpf(self) -> Bool:
        """Attach the Linux ``SO_ATTACH_REUSEPORT_CBPF`` CID steering filter to
        this listener's UDP socket so 1-RTT and Handshake packets land directly
        on their owning worker thread without cross-worker forwarding.
        """
        return attach_quic_reuseport_cbpf(
            self._socket._socket.fd,
            self.config.num_workers,
            self.config.cid_route_key,
        )

    def _forward_foreign(
        mut self, datagram: Span[UInt8, _], peer: SocketAddr
    ) raises -> Bool:
        """Hand a short-header packet for an unknown CID to the worker that owns the CID, if that is another worker of this listener (a
        """
        if self.config.num_workers <= 1 or self.config.inbox_table == 0:
            return False
        var n = self.config.local_cid_length
        if len(datagram) < 1 + n:
            return False
        var cid = List[UInt8](capacity=n)
        cid.extend(datagram[1 : 1 + n])
        var owner = cid_owner(
            self.config.cid_route_key, cid, self.config.num_workers
        )
        if owner == self.config.worker_id:
            return False
        _ = inbox_at(self.config.inbox_table, owner)[].push(datagram, peer)
        return True

    def _take_forwarded(mut self, mut dirty: List[Int]) raises:
        if self.config.inbox_table == 0:
            return
        inbox_at(self.config.inbox_table, self.config.worker_id)[].take(
            self._fwd_data, self._fwd_lens, self._fwd_peers
        )
        var pos = 0
        for i in range(len(self._fwd_lens)):
            var n = self._fwd_lens[i]
            var data = List[UInt8](capacity=n)
            data.extend(Span[UInt8, _](self._fwd_data)[pos : pos + n])
            pos += n
            var peer = self._fwd_peers[i]
            var slot = self.dispatch_datagram(Span[UInt8, _](data), peer)
            if slot >= 0 and slot not in dirty:
                dirty.append(slot)

    def _stateless_reset_token(self, cid: ConnectionId) raises -> List[UInt8]:
        """Derive the 16-byte stateless-reset token for ``cid`` (RFC 9000 sec 10.3.1): the first 16 bytes of
        """
        var mac = hmac_sha256(self._reset_key, cid.bytes.copy())
        var token = List[UInt8](capacity=16)
        for i in range(16):
            token.append(mac[i])
        return token^

    def _build_stateless_reset(
        self, dcid: ConnectionId, triggering_len: Int
    ) raises -> List[UInt8]:
        """Build a stateless-reset datagram for an unknown short-header ``dcid`` (RFC 9000 sec 10.3).
        """
        comptime MIN_RESET_LEN = 21
        if triggering_len <= MIN_RESET_LEN:
            return List[UInt8]()
        var total = triggering_len - 1
        if total > 64:
            total = 64
        var rand_len = total - 16
        var out = _random_bytes(rand_len)
        out[0] = (out[0] & 0x3F) | 0x40  # clear long-header + key-phase noise
        var token = self._stateless_reset_token(dcid)
        for i in range(16):
            out.append(token[i])
        return out^

    def _decrypt_post_initial(
        mut self,
        slot: Int,
        datagram: Span[UInt8, _],
        level: Int,
        dcid_length: Int,
    ) raises -> Tuple[List[UInt8], UInt64]:
        """Strip header protection + AEAD-decrypt a Handshake or 1-RTT datagram through the slot's rustls session, which
        """
        if slot < 0 or slot >= len(self.tls_sessions):
            raise Error("_decrypt_post_initial: slot out of range")
        var handle = self.tls_sessions[slot].handle
        if handle == 0:
            raise Error("_decrypt_post_initial: NULL session handle")
        # always last in its datagram (RFC 9000 sec 12.2), so it runs
        var pn_offset: Int
        var packet_end: Int
        if (
            level == QuicEncryptionLevel.HANDSHAKE
            or level == QuicEncryptionLevel.EARLY_DATA
        ):
            var lh = parse_long_header(datagram)
            var len_var = decode_varint(datagram[lh.payload_offset :])
            pn_offset = lh.payload_offset + len_var.consumed
            packet_end = pn_offset + Int(len_var.value)
            if packet_end > len(datagram):
                raise Error(
                    "_decrypt_post_initial: handshake length exceeds datagram"
                )
        else:
            pn_offset = parse_short_header(datagram, dcid_length).payload_offset
            packet_end = len(datagram)
        # (RFC 9001 sec 5.4.2); that window must fit the datagram.
        var sample_offset = pn_offset + 4
        if sample_offset + 16 > len(datagram):
            raise Error(
                "_decrypt_post_initial: HP sample window exceeds packet"
            )
        var sample = List[UInt8]()
        for i in range(16):
            sample.append(datagram[sample_offset + i])
        var first_local: UInt8 = datagram[0]
        var pn_local = List[UInt8]()
        for i in range(4):
            pn_local.append(datagram[pn_offset + i])
        var first_addr = Int(Pointer(to=first_local))
        _do_header_decrypt(
            self.tls_acceptor._fns,
            handle,
            level,
            Span(sample),
            first_addr,
            Int(pn_local.unsafe_ptr()),
            4,
        )
        var pn_length = (Int(first_local) & 0x03) + 1
        var truncated_pn = UInt64(0)
        for i in range(pn_length):
            truncated_pn = (truncated_pn << 8) | UInt64(pn_local[i])
        var space = 1 if level == QuicEncryptionLevel.HANDSHAKE else 2
        var packet_number = decode_packet_number(
            truncated_pn,
            pn_length,
            self.connections[slot].rx_largest[space],
        )
        var header = List[UInt8](capacity=pn_offset + pn_length)
        header.append(first_local)
        header.extend(datagram[1:pn_offset])
        header.extend(Span[UInt8, _](pn_local)[:pn_length])
        var ciphertext_start = pn_offset + pn_length
        if ciphertext_start > packet_end:
            raise Error("_decrypt_post_initial: pn length exceeds packet end")
        var payload = List[UInt8](capacity=packet_end - ciphertext_start)
        payload.extend(datagram[ciphertext_start:packet_end])
        # 16-byte tag (RFC 9001 sec 5.3), so the plaintext is exactly
        if level == QuicEncryptionLevel.APPLICATION:
            # The key phase bit picks the key (RFC 9001 sec 6.3). A
            var phase = (Int(first_local) >> 2) & 1
            if (
                _do_packet_decrypt_1rtt(
                    self.tls_acceptor._fns,
                    handle,
                    phase,
                    packet_number,
                    header,
                    payload,
                )
                == 1
            ):
                ref c = self.connections[slot]
                c.key_phase = not c.key_phase
                c.phase_first_pn = c.tx_1rtt_pn
        else:
            _ = _do_packet_decrypt(
                self.tls_acceptor._fns,
                handle,
                level,
                packet_number,
                header,
                payload,
            )
        comptime QUIC_AEAD_TAG_LEN = 16
        var plaintext_len = len(payload) - QUIC_AEAD_TAG_LEN
        if plaintext_len < 0:
            raise Error("_decrypt_post_initial: payload shorter than AEAD tag")
        # RFC 9000 §17.2 / §17.3.1: reserved bits MUST be 0 (checked only
        # after AEAD verification succeeds).
        if level == QuicEncryptionLevel.APPLICATION:
            if (Int(first_local) & 0x18) != 0:
                connection_close(
                    self.connections[slot].conn,
                    QUIC_PROTOCOL_VIOLATION,
                    "non-zero reserved bits in Short header",
                )
                raise Error(
                    "QUIC PROTOCOL_VIOLATION: non-zero reserved bits in Short"
                    " header"
                )
        elif (Int(first_local) & 0x0C) != 0:
            connection_close(
                self.connections[slot].conn,
                QUIC_PROTOCOL_VIOLATION,
                "non-zero reserved bits in Long header",
            )
            raise Error(
                "QUIC PROTOCOL_VIOLATION: non-zero reserved bits in Long header"
            )
        payload.resize(plaintext_len, 0)
        return (payload^, packet_number)

    def _dispatch_crypto_frames(
        mut self, slot: Int, events: ConnectionEvents, inbound_lvl: Int
    ) raises:
        """Forward inbound CRYPTO frame bytes to the slot's rustls QUIC session, drain outbound CRYPTO bytes at
        """
        if slot < 0 or slot >= len(self.tls_sessions):
            return
        var handle = self.tls_sessions[slot].handle
        if handle == 0:
            return

        # reorder CRYPTO frames within a packet (RFC 9000 sec 19.6);
        # share the parent packet's encryption level (RFC 9001
        var fed_crypto = False
        if (
            len(events.crypto_frames) > 0
            and inbound_lvl >= 0
            and inbound_lvl < 4
        ):
            ref reasm = self.crypto_reasm[slot]
            try:
                for i in range(len(events.crypto_frames)):
                    reasm.levels[inbound_lvl].insert(
                        events.crypto_frames[i].offset,
                        events.crypto_frames[i].data,
                    )
            except:
                self._close_for(
                    slot,
                    QUIC_CRYPTO_BUFFER_EXCEEDED,
                    "CRYPTO data too far ahead of the handshake",
                )
                return
            var ordered = reasm.levels[inbound_lvl].drain_contiguous()
            if len(ordered) > 0:
                var rc = _do_feed_crypto(
                    self.tls_acceptor._lib, handle, inbound_lvl, ordered
                )
                if rc < 0:
                    var alert = 80  # TLS internal_error fallback
                    try:
                        var a = _do_alert(self.tls_acceptor._lib, handle)
                        if a >= 0:
                            alert = a
                    except:
                        pass
                    self._close_for(
                        slot,
                        UInt64(0x100 + alert),
                        "TLS handshake alert",
                        level=inbound_lvl,
                    )
                    return
                fed_crypto = True

        if not fed_crypto and len(self.connections[slot].rx_1rtt_secret) != 0:
            return

        try:
            var out_initial = _do_take_crypto(
                self.tls_acceptor._lib,
                handle,
                QuicEncryptionLevel.INITIAL,
            )
            for k in range(len(out_initial)):
                self.tls_egress_queues[slot].append(out_initial[k])
        except:
            pass
        try:
            var out_hs = _do_take_crypto(
                self.tls_acceptor._lib,
                handle,
                QuicEncryptionLevel.HANDSHAKE,
            )
            for k in range(len(out_hs)):
                self.tls_handshake_egress_queues[slot].append(out_hs[k])
        except:
            pass
        try:
            var out_1rtt = _do_take_crypto(
                self.tls_acceptor._lib,
                handle,
                QuicEncryptionLevel.APPLICATION,
            )
            for k in range(len(out_1rtt)):
                self.tls_1rtt_egress_queues[slot].append(out_1rtt[k])
        except:
            pass

        var have_hs = (
            _do_have_keys(
                self.tls_acceptor._lib,
                handle,
                QuicEncryptionLevel.HANDSHAKE,
            )
            == 1
        )
        var have_1rtt = (
            _do_have_keys(
                self.tls_acceptor._lib,
                handle,
                QuicEncryptionLevel.APPLICATION,
            )
            == 1
        )
        if have_hs and len(self.connections[slot].rx_handshake_secret) == 0:
            self.connections[slot].install_handshake_keys(
                _ready_sentinel(), _ready_sentinel()
            )
        if have_1rtt and len(self.connections[slot].rx_1rtt_secret) == 0:
            self.connections[slot].install_1rtt_keys(
                _ready_sentinel(), _ready_sentinel()
            )
            # rustls has just processed (RFC 9000 sec 7.4, 18.2).
            if not self._client_params_ok(slot, handle):
                return
        # The client's Finished completes the handshake (RFC 9001 sec
        if (
            inbound_lvl == QuicEncryptionLevel.HANDSHAKE
            and not self.connections[slot].conn.handshake_complete
            and _do_is_handshake_complete(self.tls_acceptor._lib, handle)
        ):
            var hs_events = empty_events()
            mark_handshake_complete(
                self.connections[slot].conn, UInt64(0), hs_events
            )
            _ = self.schedule_idle_timeout(slot)

        # exist and 0-RTT was accepted (RFC 9001 sec 4.1).
        var early_budget = self.config.rustls_config.max_early_data_size
        if (
            early_budget > UInt32(0)
            and len(self.connections[slot].rx_early_secret) == 0
        ):
            if _do_install_early_keys(self.tls_acceptor._lib, handle) == 1:
                self.connections[slot].install_early_data_keys(
                    _ready_sentinel()
                )
                self.connections[slot].early_guard = EarlyDataReplayGuard(
                    max_bytes=UInt64(Int(early_budget))
                )

    def _client_params_ok(mut self, slot: Int, handle: Int) -> Bool:
        """Validate the client's ``quic_transport_parameters`` once the 1-RTT keys exist (RFC 9000 sec 7.3, 7.4, 18.2): they must decode,
        """
        var raw = List[UInt8]()
        try:
            raw = _do_peer_transport_params(self.tls_acceptor._lib, handle)
        except:
            pass
        try:
            check_client_transport_params(
                Span[UInt8, _](raw), self.connections[slot].peer_cid.bytes
            )
        except e:
            self._close_for(slot, QUIC_TRANSPORT_PARAMETER_ERROR, String(e))
            return False
        # (RFC 9000 sec 10.1): remember the client's and re-arm with it.
        try:
            var tp = decode_transport_parameters(Span[UInt8, _](raw))
            if Bool(tp.max_idle_timeout):
                self.connections[
                    slot
                ].peer_idle_ms = tp.max_idle_timeout.value()
            _ = self.schedule_idle_timeout(slot)
            # The client's flow-control limits on what we send (RFC 9000
            # sec 18.2): its connection limit, and the limit of each
            ref c = self.connections[slot].conn
            var md = tp.initial_max_data.or_else(UInt64(0))
            if md > c.max_data_send:
                c.max_data_send = md
            self.connections[
                slot
            ].peer_cid_limit = tp.active_connection_id_limit.or_else(UInt64(2))
            self.connections[
                slot
            ].peer_max_datagram = tp.max_datagram_frame_size.or_else(0)
            self.http3_connections[slot].peer_quic_datagram = (
                self.connections[slot].peer_max_datagram > 0
            )
            self.connections[slot].pmtu.set_ceiling(
                min(
                    Int(self.config.max_udp_payload_size),
                    Int(tp.max_udp_payload_size.or_else(65527)),
                )
            )
            var msd = tp.initial_max_stream_data_bidi_local.or_else(UInt64(0))
            c.peer_initial_max_stream_data = msd
            var open_sids = List[UInt64]()
            for entry in c.streams.items():
                open_sids.append(entry.key)
            for i in range(len(open_sids)):
                ref st = c.streams[open_sids[i]]
                if st.max_send_data < msd:
                    st.max_send_data = msd
        except:
            pass
        return True

    def _route_http3_stream_chunks(
        mut self, slot: Int, events: ConnectionEvents
    ) raises:
        """Route every STREAM frame surfaced on ``events`` to the slot's :class:`flare.http3.Http3Connection`.
        """
        if slot < 0 or slot >= len(self.http3_connections):
            return
        if (
            len(events.stream_chunks) == 0
            and len(events.reset_streams) == 0
            and len(events.stop_sending_resets) == 0
        ):
            return
        # RFC 9114 §6.2.1: peer RESET_STREAM on a critical uni stream or
        # STOP_SENDING on the server's control/QPACK uni stream is
        # H3_CLOSED_CRITICAL_STREAM (0x104).
        for i in range(len(events.stop_sending_resets)):
            var ss_sid = Int(events.stop_sending_resets[i].stream_id)
            if (
                ss_sid == H3_SERVER_CONTROL_STREAM_ID
                or ss_sid == 7
                or ss_sid == 11
            ):
                self._close_for(
                    slot,
                    H3_CLOSED_CRITICAL_STREAM,
                    "peer sent STOP_SENDING on server critical uni stream",
                    application=True,
                )
                return
        for i in range(len(events.reset_streams)):
            var rs_sid = Int(events.reset_streams[i].stream_id)
            try:
                self.http3_connections[slot].on_stream_reset(rs_sid)
            except e:
                var msg = String(e)
                self._close_for(slot, h3_error_code(msg), msg, application=True)
                return
        if len(events.stream_chunks) == 0:
            return
        self._mark(slot, 2)
        # Limits are enforced here too (RFC 9000 sec 4). Any stream id
        for i in range(len(events.stream_chunks)):
            var sid = Int(events.stream_chunks[i].stream_id)
            var is_uni = (sid & 0x2) != 0
            var plen = len(events.stream_chunks[i].data)
            if (sid & 0x1) != 0:
                self._close_for(slot, QUIC_STREAM_STATE_ERROR, "stream id")
                return
            if slot < len(self.rx_stream_bytes):
                self.rx_stream_bytes[slot] += UInt64(plen)
            ref qc = self.connections[slot]
            if not is_uni:
                var count = UInt64((sid >> 2) + 1)
                if count > qc.fc_adv_max_bidi:
                    self._close_for(
                        slot, QUIC_STREAM_LIMIT_ERROR, "too many streams"
                    )
                    return
                if (
                    slot < len(self.rx_bidi_stream_count)
                    and count > self.rx_bidi_stream_count[slot]
                ):
                    self.rx_bidi_stream_count[slot] = count
            elif UInt64((sid >> 2) + 1) > qc.conn.adv_max_streams_uni:
                # RFC 9000 sec 4.6: the unidirectional limit we sent is
                self._close_for(
                    slot,
                    QUIC_STREAM_LIMIT_ERROR,
                    "too many unidirectional streams",
                )
                return
            var end = events.stream_chunks[i].offset + UInt64(plen)
            var prev = qc.fc_stream_end.get(sid, UInt64(0))
            if end > prev:
                qc.fc_stream_end[sid] = end
                qc.fc_received += end - prev
                if is_uni:
                    qc.fc_consumed += end - prev
            if qc.fc_received > qc.fc_adv_max_data:
                self._close_for(
                    slot, QUIC_FLOW_CONTROL_ERROR, "stream data past MAX_DATA"
                )
                return
        ref h3 = self.http3_connections[slot]
        var h3_code = UInt64(0)
        var h3_reason = String("")
        for i in range(len(events.stream_chunks)):
            # request stream already answered (a retransmit crossing
            try:
                h3.feed_stream_frame(
                    Int(events.stream_chunks[i].stream_id),
                    events.stream_chunks[i].offset,
                    Span[UInt8, _](events.stream_chunks[i].data),
                    events.stream_chunks[i].fin,
                )
            except e:
                h3_reason = String(e)
                h3_code = h3_error_code(h3_reason)
                break
        if h3_code == 0 and h3.connection_error_code != 0:
            h3_code = h3.connection_error_code
            h3_reason = h3.connection_error_reason
        if h3_code != 0:
            self._close_for(slot, h3_code, h3_reason, application=True)
            return
        if len(h3.pending_stream_resets) > 0:
            for ri in range(len(h3.pending_stream_resets)):
                self.connections[slot].h3_reset_tx.append(
                    h3.pending_stream_resets[ri]
                )
            h3.pending_stream_resets.clear()
            self._mark(slot, 1)
        for i in range(len(events.stream_chunks)):
            if events.stream_chunks[i].fin:
                continue
            var sid = Int(events.stream_chunks[i].stream_id)
            if self.http3_connections[slot].body_backlog(sid) >= 0:
                continue  # credited as its handler reads (_credit_bodies)
            var delivered = self.http3_connections[slot].delivered_offset(sid)
            self._grant_stream_credit(slot, sid, delivered)

    def _grant_stream_credit(mut self, slot: Int, sid: Int, end: UInt64):
        """Keep a client stream's receive limit a window ahead of the bytes delivered in order, ``end`` (RFC 9000 sec 4.2): once less
        """
        ref qc = self.connections[slot]
        var usid = UInt64(sid)
        if usid not in qc.conn.streams:
            return
        try:
            ref st = qc.conn.streams[usid]
            if st.fin_received:
                return
            var window = qc.fc_stream_window
            if st.max_recv_data - end >= window // 2:
                return
            var now = self._now_ms()
            var srtt = self.loss[slot].smoothed_rtt if slot < len(
                self.loss
            ) else UInt64(0)
            if (
                qc.fc_last_grant_ms != 0
                and now - qc.fc_last_grant_ms < 2 * max(srtt, UInt64(1))
                and window < _MAX_STREAM_WINDOW
            ):
                window = min(window * 2, _MAX_STREAM_WINDOW)
                qc.fc_stream_window = window
            qc.fc_last_grant_ms = now
            st.max_recv_data = end + window
            qc.fc_grants.append(sid)
        except:
            pass

    def take_http3_completed_streams(self, slot: Int) raises -> List[Int]:
        """Return the stream ids ready for handler dispatch on ``slot``. Delegates to
        """
        if slot < 0 or slot >= len(self.http3_connections):
            return List[Int]()
        return self.http3_connections[slot].take_completed_streams()

    def take_http3_completed_streams_into(
        self, slot: Int, mut out: List[Int]
    ) raises:
        """Populate ``out`` with stream ids ready for handler dispatch on ``slot``.
        """
        if slot < 0 or slot >= len(self.http3_connections):
            out.clear()
            return
        self.http3_connections[slot].take_completed_streams_into(out)

    def take_http3_request(
        mut self, slot: Int, stream_id: Int
    ) raises -> Request:
        """Materialize the :class:`flare.http.Request` for ``(slot, stream_id)``.
        """
        if slot < 0 or slot >= len(self.http3_connections):
            raise Error(
                "take_http3_request: slot " + String(slot) + " out of range"
            )
        ref h3 = self.http3_connections[slot]
        var req = h3.take_request(stream_id)
        if req.body_pipe:
            self._streamed_bodies.append(
                Http3Tunnel(slot, stream_id, self.connections[slot].serial)
            )
        return req^

    def take_http3_request_into(
        mut self, slot: Int, stream_id: Int, mut req: Request
    ) raises:
        """Materialize ``(slot, stream_id)`` into a caller-recycled ``Request``.
        """
        if slot < 0 or slot >= len(self.http3_connections):
            raise Error(
                "take_http3_request: slot " + String(slot) + " out of range"
            )
        ref h3 = self.http3_connections[slot]
        h3.take_request_into(stream_id, req)
        if req.body_pipe:
            self._streamed_bodies.append(
                Http3Tunnel(slot, stream_id, self.connections[slot].serial)
            )

    def _append_http3_egress(
        mut self,
        slot: Int,
        stream_id: Int,
        var head: List[UInt8],
        var rest: List[UInt8],
    ) raises:
        ref txs = self.connections[slot].h3_tx
        if stream_id not in txs:
            var st = _StreamTx()
            st.head = head^
            st.buf = rest^
            txs[stream_id] = st^
            return
        ref st = txs[stream_id]
        st.buf.extend(Span[UInt8, _](head))
        st.buf.extend(Span[UInt8, _](rest))

    def _emit_http3_split(
        mut self, slot: Int, stream_id: Int, var response: Response
    ) raises:
        """Encode ``response`` through the stream's HTTP/3 driver and queue it, its body moved (or zero-copy shared) rather than copied.
        """
        ref h3 = self.http3_connections[slot]
        if (
            response._shared_body.blob != 0
            and len(response.body) == 0
            and response._inline_len == 0
            and response.trailers.len() == 0
        ):
            var body_len = response._shared_body.length
            h3.emit_response_head_only(
                stream_id, response.status, response.headers, body_len
            )
            var head = h3.take_response_frames(stream_id)
            ref txs = self.connections[slot].h3_tx
            if stream_id not in txs:
                var st = _StreamTx()
                st.head = head^
                var sb = _SharedBody()
                swap(sb, response._shared_body)
                st.shared = ArcPointer(sb^)
                txs[stream_id] = st^
                return
            # Fallback if stream already had queued bytes.
            var rest = response._take_body_into_list()
            self._append_http3_egress(slot, stream_id, head^, rest^)
            return
        var rest = h3.emit_response_split(stream_id, response^)
        var head = h3.take_response_frames(stream_id)
        self._append_http3_egress(slot, stream_id, head^, rest^)

    def emit_http3_response(
        mut self, slot: Int, stream_id: Int, var response: Response
    ) raises:
        """Encode ``response`` and queue it on the stream's egress for the 1-RTT drain (:meth:`_drain_1rtt_coalesced`), which frames it
        """
        if slot < 0 or slot >= len(self.http3_connections):
            raise Error(
                "emit_http3_response: slot " + String(slot) + " out of range"
            )
        # Detect streaming before the response is moved into the driver.
        if response.body_stream:
            # Take the source out; pre-encode trailers (emitted after the
            var src = response.body_stream.take()
            var trailer_bytes = List[UInt8]()
            if response.trailers.len() > 0:
                var tr = List[QpackHeader]()
                for i in range(response.trailers.len()):
                    tr.append(
                        QpackHeader(
                            String(response.trailers._key_ref(i)),
                            String(response.trailers._val_ref(i)),
                        )
                    )
                encode_response_trailers(tr, trailer_bytes)
                # They go out after the last chunk, not after HEADERS.
                response.trailers = HeaderMap()
            self._mark(slot, 1)
            self._emit_http3_split(slot, stream_id, response^)
            ref st = self.connections[slot].h3_tx[stream_id]
            st.src_addr = Pool[ChunkSourceBox].alloc_move(src^)
            st.trailer_bytes = trailer_bytes^
            self._open_sources += 1
            return
        self._mark(slot, 1)
        var early = not self.http3_connections[slot].stream_fin_received(
            stream_id
        )
        self._emit_http3_split(slot, stream_id, response^)
        self.connections[slot].h3_tx[stream_id].done = True
        if early:
            self.connections[slot].stop_tx.append(stream_id)

    def reset_http3_stream(
        mut self, slot: Int, stream_id: Int, error_code: Int
    ):
        """Queue RESET_STREAM + STOP_SENDING with ``error_code`` on ``stream_id``.
        """
        if slot < 0 or slot >= len(self.connections):
            return
        self.connections[slot].h3_reset_tx.append(
            Tuple[Int, Int](stream_id, error_code)
        )
        self._mark(slot, 1)

    def slot_serial(self, slot: Int) -> UInt64:
        """The serial of the connection now in ``slot`` (0 when out of range).
        """
        if slot < 0 or slot >= len(self.connections):
            return 0
        return self.connections[slot].serial

    def http3_request_live(
        self, slot: Int, serial: UInt64, stream_id: Int
    ) -> Bool:
        """Whether a request stream taken from connection ``serial`` in ``slot`` can still be answered: that connection is up (not
        """
        if (
            slot < 0
            or slot >= len(self.connections)
            or self.connections[slot].serial != serial
            or not self.connections[slot].alive
            or self.connections[slot].conn.state == CONN_STATE_CLOSING
            or self.connections[slot].conn.state == CONN_STATE_DRAINING
        ):
            return False
        var s = self.connections[slot].conn.streams.get(UInt64(stream_id))
        return Bool(s) and not s.value().peer_reset and not s.value().send_reset

    def abandon_http3_request(
        mut self, slot: Int, serial: UInt64, stream_id: Int
    ):
        """Give up an unanswered request stream the peer cancelled, so it no longer counts as in flight.
        """
        if (
            slot < 0
            or slot >= len(self.connections)
            or self.connections[slot].serial != serial
            or not self.connections[slot].alive
        ):
            return
        try:
            var s = self.connections[slot].conn.streams.get(UInt64(stream_id))
            if s and s.value().send_reset:
                self._append_http3_egress(
                    slot, stream_id, List[UInt8](), List[UInt8]()
                )
                self._mark(slot, 1)
            else:
                self._reclaim_http3_stream(slot, stream_id)
        except:
            pass

    def udp_fd(self) -> Int:
        """The listener's UDP socket, borrowed, for readiness registration."""
        return self._socket.fd()

    def take_http3_response_egress(
        mut self, slot: Int, stream_id: Int
    ) raises -> List[UInt8]:
        """Take the response bytes queued on ``stream_id`` and not yet framed, bypassing the 1-RTT drain.
        """
        if slot < 0 or slot >= len(self.connections):
            return List[UInt8]()
        ref txs = self.connections[slot].h3_tx
        if stream_id not in txs:
            return List[UInt8]()
        ref st = txs[stream_id]
        var out = List[UInt8](capacity=st.pending())
        st.append_range(out, 0, st.pending())
        st.consume(st.pending())
        if st.done and st.src_addr == 0:
            _ = txs.pop(stream_id)
        return out^

    def open_http3_tunnel(
        mut self, slot: Int, stream_id: Int
    ) raises -> Http3Tunnel:
        """Accept the extended CONNECT request on ``stream_id`` (taken with :meth:`take_http3_request`): queue a 200 HEADERS and keep the
        """
        self._mark(slot, 1)
        self._emit_http3_split(slot, stream_id, Response(status=200))
        return Http3Tunnel(slot, stream_id, self.connections[slot].serial)

    def is_http3_tunnel_request(self, slot: Int, stream_id: Int) -> Bool:
        """Whether the request on ``stream_id`` is an extended CONNECT (RFC 9220), ready before the client ends the stream.
        """
        if slot < 0 or slot >= len(self.http3_connections):
            return False
        return self.http3_connections[slot].is_tunnel(stream_id)

    def _tunnel_live(self, t: Http3Tunnel) -> Bool:
        return (
            t.slot >= 0
            and t.slot < len(self.connections)
            and self.connections[t.slot].serial == t.serial
            and self.connections[t.slot].alive
            and t.stream_id in self.connections[t.slot].h3_tx
        )

    def http3_tunnel_open(self, t: Http3Tunnel) -> Bool:
        """Whether ``t`` still carries bytes both ways: neither side has ended or reset it and its connection is up.
        """
        if not self._tunnel_live(t):
            return False
        var s = self.connections[t.slot].conn.streams.get(UInt64(t.stream_id))
        if not s or s.value().peer_reset or s.value().send_reset:
            return False
        var done = True
        try:
            done = self.connections[t.slot].h3_tx[t.stream_id].done
        except:
            pass
        if done:
            return False
        try:
            return not self.http3_connections[t.slot].stream_fin_received(
                t.stream_id
            )
        except:
            return False

    def send_http3_tunnel(
        mut self, t: Http3Tunnel, data: Span[UInt8, _]
    ) raises -> Bool:
        """Queue ``data`` as one DATA frame on ``t``; False once our side has ended or been reset (the peer having ended its side does not
        """
        if not self._tunnel_live(t):
            return False
        var s = self.connections[t.slot].conn.streams.get(UInt64(t.stream_id))
        if not s or s.value().send_reset:
            return False
        try:
            if self.connections[t.slot].h3_tx[t.stream_id].done:
                return False
        except:
            return False
        self._mark(t.slot, 1)
        encode_response_data(
            data, self.connections[t.slot].h3_tx[t.stream_id].buf
        )
        return True

    def take_http3_tunnel(mut self, t: Http3Tunnel) -> List[UInt8]:
        """The bytes the peer sent on ``t`` since the last call."""
        if not self._tunnel_live(t):
            return List[UInt8]()
        ref h3 = self.http3_connections[t.slot]
        var data = h3.take_stream_body(t.stream_id)
        var delivered = h3.delivered_offset(t.stream_id)
        ref qc = self.connections[t.slot]
        var prev = qc.fc_tunnel_credited.get(t.stream_id, UInt64(0))
        if delivered > prev:
            qc.fc_consumed += delivered - prev
            qc.fc_tunnel_credited[t.stream_id] = delivered
        return data^

    def close_http3_tunnel(mut self, t: Http3Tunnel):
        """End our side of ``t``: FIN after the queued bytes, then the stream is reclaimed.
        """
        if self._tunnel_live(t):
            self._mark(t.slot, 1)
            try:
                self.connections[t.slot].h3_tx[t.stream_id].done = True
            except:
                pass

    def _credit_bodies(mut self):
        """Grant stream and connection credit for streamed request bodies as their handlers read them (RFC 9000 sec 4.2), so an unread
        """
        if len(self._streamed_bodies) == 0:
            return
        var keep = List[Http3Tunnel]()
        for i in range(len(self._streamed_bodies)):
            var t = self._streamed_bodies[i]
            if (
                t.slot >= len(self.connections)
                or self.connections[t.slot].serial != t.serial
            ):
                continue
            var backlog = self.http3_connections[t.slot].body_backlog(
                t.stream_id
            )
            if backlog < 0:
                continue
            var end = self.http3_connections[t.slot].delivered_offset(
                t.stream_id
            ) - UInt64(backlog)
            ref qc = self.connections[t.slot]
            var prev = qc.fc_tunnel_credited.get(t.stream_id, UInt64(0))
            if end > prev:
                qc.fc_consumed += end - prev
                qc.fc_tunnel_credited[t.stream_id] = end
                self._grant_stream_credit(t.slot, t.stream_id, end)
                self._mark(t.slot, 1)
            keep.append(t)
        self._streamed_bodies = keep^

    def pump_http3_streams(mut self, cancel: Cancel) raises -> Int:
        """Advance every active HTTP/3 streaming response by one chunk."""
        self._credit_bodies()
        if self._open_sources == 0:
            return 0
        var advanced = 0
        for slot in range(len(self.connections)):
            if len(self.connections[slot].h3_tx) == 0:
                continue
            var sids = List[Int]()
            for entry in self.connections[slot].h3_tx.items():
                if (
                    entry.value.src_addr != 0
                    and entry.value.pending() < _STREAM_PULL_HIGH_WATER
                ):
                    sids.append(entry.key)
            for i in range(len(sids)):
                var sid = sids[i]
                var src_addr = self.connections[slot].h3_tx[sid].src_addr
                var chunk = (
                    Pool[ChunkSourceBox].get_ptr(src_addr)[].next(cancel)
                )
                ref st = self.connections[slot].h3_tx[sid]
                if chunk:
                    if len(chunk.value()) > 0:
                        encode_response_data(
                            Span[UInt8, _](chunk.value()), st.buf
                        )
                else:
                    Pool[ChunkSourceBox].free(src_addr)
                    st.src_addr = 0
                    st.buf.extend(Span[UInt8, _](st.trailer_bytes))
                    st.trailer_bytes = List[UInt8]()
                    st.done = True
                    self._open_sources -= 1
                advanced += 1
                self._mark(slot, 1)
        return advanced

    def _dispatch_long(
        mut self, datagram: Span[UInt8, _], peer: SocketAddr
    ) raises -> Int:
        """Long-header path: parse the full header, route by DCID, and accept an Initial packet against an unknown DCID.
        """
        if len(datagram) >= 7 and not _is_quic_v1(datagram):
            self._maybe_negotiate_version(datagram, peer)
            return -1
        var lh: LongHeader
        try:
            lh = parse_long_header(datagram)
        except:
            return -1
        if (
            lh.packet_type == PACKET_TYPE_INITIAL
            and len(datagram) < _MIN_INITIAL_DATAGRAM
        ):
            return -1  # RFC 9000 sec 14.1
        var slot = self.cid_table.lookup(CidKey(lh.dcid))
        if slot >= 0:
            return slot
        if lh.packet_type == PACKET_TYPE_INITIAL:
            var retry_odcid = Optional[ConnectionId]()
            if self.config.require_address_validation:
                if self._new_token_ok(lh, datagram, peer):
                    # unvalidated (3x limit) until the handshake proves
                    return self._accept_initial(lh, peer)
                retry_odcid = self._retry_gate(lh, datagram, peer)
                if not retry_odcid:
                    # do not commit handshake state for this datagram.
                    return -1
            return self._accept_initial(lh, peer, retry_odcid)
        return -1

    def _maybe_negotiate_version(
        mut self, datagram: Span[UInt8, _], peer: SocketAddr
    ):
        """Answer a long-header packet of a version we do not speak with Version Negotiation (RFC 9000 sec 6.1), listing QUIC v1 and a
        """
        if len(datagram) < _MIN_INITIAL_DATAGRAM:
            return
        if (
            datagram[1] == 0
            and datagram[2] == 0
            and datagram[3] == 0
            and datagram[4] == 0
        ):
            return
        var dlen = Int(datagram[5])
        if dlen > MAX_CID_LENGTH or 7 + dlen > len(datagram):
            return
        var slen = Int(datagram[6 + dlen])
        if slen > MAX_CID_LENGTH or 7 + dlen + slen > len(datagram):
            return
        var dcid = ConnectionId(
            bytes=_copy(Span[UInt8, _](datagram)[6 : 6 + dlen])
        )
        var scid = ConnectionId(
            bytes=List[UInt8](
                Span[UInt8, _](datagram)[7 + dlen : 7 + dlen + slen]
            )
        )
        var versions = List[UInt32]()
        versions.append(QUIC_VERSION_1)
        versions.append(UInt32(0x1A2A3A4A))
        try:
            var vn = encode_version_negotiation(scid, dcid, versions)
            _ = self.send_to(Span[UInt8, _](vn), peer)
        except:
            pass

    def _new_token_ok(
        self, lh: LongHeader, datagram: Span[UInt8, _], peer: SocketAddr
    ) -> Bool:
        """Whether the Initial carries a NEW_TOKEN token this listener issued to the client's IP address (RFC 9000 sec 8.1.3).
        """
        try:
            var extras = parse_initial_extras(datagram, lh.payload_offset)
            return validate_new_token(
                self._retry_key,
                extras.token,
                _ip_bytes(peer),
                _monotonic_ms(),
                _NEW_TOKEN_MAX_AGE_MS,
            )
        except:
            return False

    def _retry_gate(
        mut self, lh: LongHeader, datagram: Span[UInt8, _], peer: SocketAddr
    ) raises -> Optional[ConnectionId]:
        """RFC 9000 sec 8.1 address-validation gate for an unknown-DCID Initial.
        """
        var addr_bytes = List[UInt8](String(peer).as_bytes())
        var now = _monotonic_ms()
        var extras: InitialExtras
        try:
            extras = parse_initial_extras(datagram, lh.payload_offset)
        except:
            return None  # malformed Initial -> drop
        if len(extras.token) == 0 or extras.token[0] == NEW_TOKEN_VERSION:
            try:
                var token = mint_retry_token(
                    self._retry_key, addr_bytes, lh.dcid, now
                )
                var scid = ConnectionId(
                    bytes=_random_bytes(self.config.local_cid_length)
                )
                var retry = encode_retry_packet(
                    lh.version, lh.scid, scid, token, lh.dcid
                )
                _ = self.send_to(Span[UInt8, _](retry), peer)
            except:
                pass  # best-effort; a failed Retry just drops the Initial
            return None
        var odcid = validate_retry_token(
            self._retry_key,
            extras.token,
            addr_bytes,
            now,
            self.config.retry_token_max_age_ms,
        )
        return odcid^  # the recovered ODCID, or None to drop

    def _dispatch_short(
        mut self, datagram: Span[UInt8, _], peer: SocketAddr
    ) raises -> Int:
        """Short-header path: parse with the listener's pinned DCID length, route by DCID.
        """
        var sh_dcid_len = self.config.local_cid_length
        if sh_dcid_len <= 0 or sh_dcid_len > MAX_CID_LENGTH:
            return -1
        var sh = parse_short_header(datagram, sh_dcid_len)
        return self.cid_table.lookup(CidKey(sh.dcid))

    def _maybe_send_stateless_reset(
        mut self, datagram: Span[UInt8, _], peer: SocketAddr
    ) raises:
        """Emit a stateless reset for an unknown-DCID short-header datagram (RFC 9000 sec 10.3), best-effort.
        """
        var sh_dcid_len = self.config.local_cid_length
        if sh_dcid_len <= 0 or sh_dcid_len > MAX_CID_LENGTH:
            return
        var dcid: ConnectionId
        try:
            dcid = parse_short_header(datagram, sh_dcid_len).dcid.copy()
        except:
            return
        var reset = self._build_stateless_reset(dcid, len(datagram))
        if len(reset) == 0:
            return
        try:
            _ = self.send_to(Span[UInt8, _](reset), peer)
        except:
            pass

    def _accept_initial(
        mut self,
        lh: LongHeader,
        peer: SocketAddr,
        retry_odcid: Optional[ConnectionId] = Optional[ConnectionId](),
    ) raises -> Int:
        """Allocate a new connection slot for an Initial packet with an unknown DCID.
        """
        # (RFC 9000 sec 7.2). The client's DCID stays registered too,
        # for its Initial retransmits and for Initial keys.
        var local_cid = self._new_local_cid()
        var peer_cid = lh.scid.copy()
        var qc = QuicConnection(
            local_cid,
            peer_cid,
            self.config.max_idle_timeout_ms * UInt64(1_000),
            self.config.initial_max_data,
        )
        qc.pmtu.set_probing(self._pmtu_probing)
        qc.initial_dcid = lh.dcid.copy()
        qc.fc_adv_max_data = self.config.initial_max_data
        qc.fc_adv_max_bidi = self.config.initial_max_streams_bidi
        qc.conn.adv_max_streams_bidi = self.config.initial_max_streams_bidi
        qc.conn.adv_max_streams_uni = self.config.initial_max_streams_uni
        qc.conn.max_datagram_recv = self.config.max_datagram_frame_size
        qc.ecn_mark = self.config.ecn and udp_batch_supported()
        qc.serial = self._next_serial
        self._next_serial += 1
        if retry_odcid:
            qc.addr_validated = True  # the Retry token proved it
        var live = len(self.connections) - len(self.free_slots)
        if live >= self.config.max_connections or self._drain_deadline_ms != 0:
            return -1
        if (
            self.config.max_pending_handshakes > 0
            and self._pending_handshake_count()
            >= self.config.max_pending_handshakes
        ):
            return -1
        var reuse = len(self.free_slots) > 0
        var slot: Int
        if reuse:
            slot = self.free_slots.pop()
            self.slot_free[slot] = False
            self.connections[slot] = qc^
        else:
            slot = len(self.connections)
            self.connections.append(qc^)
            self.slot_free.append(False)
        var original_dcid = lh.dcid.copy()
        var retry_scid = List[UInt8]()
        if retry_odcid:
            original_dcid = retry_odcid.value().copy()
            retry_scid = lh.dcid.bytes.copy()
        var session = self._new_session_slot(
            local_cid, original_dcid, retry_scid
        )
        if reuse:
            self.tls_sessions[slot] = session^
            self.tls_egress_queues[slot] = List[UInt8]()
            self.tls_handshake_egress_queues[slot] = List[UInt8]()
            self.crypto_reasm[slot] = _CryptoReasm()
            self.tls_1rtt_egress_queues[slot] = List[UInt8]()
            self.peer_addrs[slot] = peer
            self.migration_probe[slot] = MigrationProbe()
            self.rx_1rtt_ranges[slot] = List[UInt64]()
            self.rx_1rtt_ack_pending[slot] = False
            self.handshake_done_sent[slot] = False
            self.next_local_cid_seq[slot] = UInt64(1)
            self.pending_migration_tx[slot] = List[UInt8]()
            self.rx_stream_bytes[slot] = UInt64(0)
            self.rx_bidi_stream_count[slot] = UInt64(0)
            self.http3_connections[slot] = Http3Connection.with_config(
                self.config.http3
            )
            self.loss[slot] = LossRecovery()
            self.loss_init[slot] = LossRecovery()
            self.loss_hs[slot] = LossRecovery()
        else:
            self.tls_sessions.append(session^)
            self.tls_egress_queues.append(List[UInt8]())
            self.tls_handshake_egress_queues.append(List[UInt8]())
            self.crypto_reasm.append(_CryptoReasm())
            self.tls_1rtt_egress_queues.append(List[UInt8]())
            self.peer_addrs.append(peer)
            self.migration_probe.append(MigrationProbe())
            self.rx_1rtt_ranges.append(List[UInt64]())
            self.rx_1rtt_ack_pending.append(False)
            self.handshake_done_sent.append(False)
            self.next_local_cid_seq.append(UInt64(1))
            self.pending_migration_tx.append(List[UInt8]())
            self.rx_stream_bytes.append(UInt64(0))
            self.rx_bidi_stream_count.append(UInt64(0))
            self.http3_connections.append(
                Http3Connection.with_config(self.config.http3)
            )
            self.loss.append(LossRecovery())
            self.loss_init.append(LossRecovery())
            self.loss_hs.append(LossRecovery())
        self.cid_table.register(CidKey(local_cid), slot)
        self.connections[slot].issued_cids[UInt64(0)] = CidKey(local_cid)
        self.cid_table.register(CidKey(lh.dcid), slot)
        _ = self.schedule_idle_timeout(slot)
        return slot

    def _new_session_slot(
        mut self,
        local_cid: ConnectionId,
        original_dcid: ConnectionId,
        retry_scid: List[UInt8] = List[UInt8](),
    ) -> _SessionSlot:
        if self.tls_acceptor._opaque_handle == 0:
            return _SessionSlot(handle=0)
        var tp_blob: List[UInt8]
        try:
            tp_blob = _encode_server_transport_params(
                self.config, local_cid, original_dcid, retry_scid
            )
        except:
            return _SessionSlot(handle=0)
        try:
            var handle = _do_accept(
                self.tls_acceptor._lib,
                self.tls_acceptor._opaque_handle,
                tp_blob,
            )
            return _SessionSlot(handle=handle)
        except:
            return _SessionSlot(handle=0)

    def tick(mut self, timeout_ms: Int = 100, wait: Bool = True) raises -> Bool:
        """Drain a burst of inbound datagrams and pump egress."""
        if wait and timeout_ms != self._rcv_timeout_ms:
            # One setsockopt per change, not one per loop turn.
            self._socket.set_recv_timeout(timeout_ms)
            self._rcv_timeout_ms = timeout_ms
        # (RFC 9000 sec 13.2.1 asks for one per two ack-eliciting).
        var dirty = List[Int]()
        swap(dirty, self._tick_dirty)
        dirty.clear()
        if self._rx_batch_ok:
            try:
                var n = self._rx_batch.recv(self._socket.fd(), wait=wait)
                self._tick_now_ms = _monotonic_ms()
                for i in range(n):
                    self._rx_ecn = self._rx_batch.ecn(i)
                    var nslot = self.dispatch_datagram(
                        self._rx_batch.message(i), self._rx_batch.sender(i)
                    )
                    if nslot >= 0 and nslot not in dirty:
                        dirty.append(nslot)
                self._rx_ecn = 0
                self._take_forwarded(dirty)
                if n == 0:
                    _ = self.drain_all_egress()
                    self._tick_now_ms = UInt64(0)
                    swap(dirty, self._tick_dirty)
                    return False
                self._drain_slots(dirty)
                self._tick_now_ms = UInt64(0)
                swap(dirty, self._tick_dirty)
                return True
            except e:
                self._rx_ecn = 0
                self._tick_now_ms = UInt64(0)
                if String(e).startswith("UdpBatchUnsupported"):
                    self._rx_batch_ok = False
                else:
                    self._drain_slots(dirty)
                    swap(dirty, self._tick_dirty)
                    raise e^
        var buf = List[UInt8]()
        buf.resize(unsafe_uninit_length=Int(self.config.max_udp_payload_size))
        var sender: SocketAddr
        var got: Int
        try:
            var pair = self._socket.recv_from(
                Span[UInt8, _](buf)
            ) if wait else self._socket.try_recv_from(Span[UInt8, _](buf))
            got = pair[0]
            sender = pair[1]
        except e:
            var msg = String(e)
            if msg.startswith("Timeout") or msg.startswith("recvfrom"):
                var fwd = List[Int]()
                self._take_forwarded(fwd)
                _ = self.drain_all_egress()
                swap(dirty, self._tick_dirty)
                return False
            swap(dirty, self._tick_dirty)
            raise e^
        if got <= 0:
            var fwd = List[Int]()
            self._take_forwarded(fwd)
            _ = self.drain_all_egress()
            swap(dirty, self._tick_dirty)
            return False
        self._tick_now_ms = _monotonic_ms()
        try:
            var slot = self.dispatch_datagram(Span[UInt8, _](buf[:got]), sender)
            if slot >= 0:
                dirty.append(slot)
            for _ in range(_RX_BATCH - 1):
                var nb_got: Int
                var nb_sender: SocketAddr
                try:
                    var nb = self._socket.try_recv_from(Span[UInt8, _](buf))
                    nb_got = nb[0]
                    nb_sender = nb[1]
                except:
                    break
                if nb_got <= 0:
                    break
                var nslot = self.dispatch_datagram(
                    Span[UInt8, _](buf[:nb_got]), nb_sender
                )
                if nslot >= 0 and nslot not in dirty:
                    dirty.append(nslot)
            self._take_forwarded(dirty)
            self._drain_slots(dirty)
        except e:
            self._tick_now_ms = UInt64(0)
            swap(dirty, self._tick_dirty)
            raise e^
        self._tick_now_ms = UInt64(0)
        swap(dirty, self._tick_dirty)
        return True

    def _drain_slots(mut self, slots: List[Int]) raises:
        for i in range(len(slots)):
            _ = self._drain_and_send(slots[i])

    def poll_timeout_ms(self, max_ms: Int = 100) -> Int:
        """How long :meth:`tick` may block: until the next timer (PTO, loss time, idle, closing) is due, at most ``max_ms`` and at least
        """
        var now = _monotonic_ms()
        var next = self.timer_wheel.next_fire_ms()
        if next <= now:
            return 1
        return max(1, min(max_ms, Int(next - now)))

    def send_to(
        mut self, datagram: Span[UInt8, _], addr: SocketAddr
    ) raises -> Int:
        """Emit a single fully-protected QUIC datagram on the listener's UDP socket, ECN-marked when the 1-RTT packet just
        """
        var ecn = self._tx_ecn
        self._tx_ecn = 0
        if ecn != 0:
            return send_segmented(self._socket.fd(), addr, datagram, 0, ecn)
        return self._socket.send_to(datagram, addr)

    def _mark(mut self, slot: Int, bit: UInt8):
        if slot >= len(self._slot_marks):
            self._slot_marks.resize(slot + 1, UInt8(0))
        if self._slot_marks[slot] & bit != 0:
            return
        self._slot_marks[slot] |= bit
        if bit == 1:
            self._dirty.append(slot)
        else:
            self._ready.append(slot)

    def ready_slots(self) -> List[Int]:
        """:meth:`take_ready_slots` without consuming them."""
        return self._ready.copy()

    def take_ready_slots(mut self) -> List[Int]:
        """The slots that received request-stream data since the last call; only these can have new completed requests.
        """
        var out = List[Int]()
        swap(out, self._ready)
        for i in range(len(out)):
            self._slot_marks[out[i]] &= ~UInt8(2)
        return out^

    def take_ready_slots_into(mut self, mut out: List[Int]):
        """Populate ``out`` with slots that received request-stream data (reuses caller storage).
        """
        out.clear()
        swap(out, self._ready)
        for i in range(len(out)):
            self._slot_marks[out[i]] &= ~UInt8(2)

    def drain_all_egress(mut self) raises -> Int:
        """Drain the egress of every slot something was queued on since the last call (a packet, a response, a tunnel or datagram send,
        """
        var slots = List[Int]()
        swap(slots, self._dirty)
        for i in range(len(slots)):
            self._slot_marks[slots[i]] &= ~UInt8(1)
        var emitted = 0
        for i in range(len(slots)):
            if self._drain_and_send(slots[i]):
                emitted += 1
        return emitted

    def _drain_and_send(mut self, slot: Int) raises -> Bool:
        if slot < 0 or slot >= len(self.connections):
            return False
        if slot >= len(self.peer_addrs):
            return False
        if not self.connections[slot].alive:
            return False
        # RFC 9000 sec 10.2.2: a draining endpoint sends no packet.
        if self.connections[slot].conn.state == CONN_STATE_DRAINING:
            return False
        var emitted = False
        var peer = self.peer_addrs[slot]
        # from it (RFC 9000 sec 8.1). What does not fit stays queued
        # levels, coalesced into one datagram (RFC 9000 sec 12.2): the
        while True:
            ref qc = self.connections[slot]
            var init_q = len(self.tls_egress_queues[slot])
            var hs_ready = len(qc.tx_handshake_secret) > 0
            var hs_q = len(self.tls_handshake_egress_queues[slot])
            if not hs_ready:
                hs_q = 0
            # discarded (RFC 9001 sec 4.9).
            var want_init = not qc.initial_keys_discarded and (
                init_q > 0 or qc.lh_ack_pending[0]
            )
            var want_hs = (
                hs_ready
                and not self.handshake_done_sent[slot]
                and (hs_q > 0 or qc.lh_ack_pending[1])
            )
            if not want_init and not want_hs:
                break
            var take_i = min(init_q, _HANDSHAKE_CHUNK) if want_init else 0
            var take_h = min(hs_q, _HANDSHAKE_CHUNK - take_i)
            var est = take_i + take_h + 2 * _LONG_PACKET_OVERHEAD
            if take_i > 0 and est < _MIN_INITIAL_DATAGRAM:
                est = _MIN_INITIAL_DATAGRAM
            if not self._amplification_allows(slot, est):
                break
            var hs_dg = List[UInt8]()
            if want_hs:
                hs_dg = self._build_handshake_response(
                    slot, max_bytes=take_h if take_h > 0 else -1
                )
                if len(hs_dg) > 0:
                    self.tls_handshake_egress_queues[slot] = _queue_rest(
                        self.tls_handshake_egress_queues[slot], take_h
                    )
            var datagram = List[UInt8]()
            if want_init:
                datagram = self._build_initial_response(
                    slot,
                    max_bytes=take_i if take_i > 0 else -1,
                    pad_to=_MIN_INITIAL_DATAGRAM - len(hs_dg),
                )
                if len(datagram) > 0:
                    self.tls_egress_queues[slot] = _queue_rest(
                        self.tls_egress_queues[slot], take_i
                    )
            datagram.extend(Span[UInt8, _](hs_dg))
            if len(datagram) == 0:
                break
            _ = self.send_to(Span[UInt8, _](datagram), peer)
            self.connections[slot].amp_tx += len(datagram)
            emitted = True
            self._rearm_pto_timer(slot)
        if (
            slot < len(self.tls_1rtt_egress_queues)
            and len(self.tls_1rtt_egress_queues[slot]) > 0
        ):
            var rtt_dg = self._build_1rtt_handshake_crypto(slot)
            if len(rtt_dg) > 0:
                _ = self.send_to(Span[UInt8, _](rtt_dg), peer)
                self.tls_1rtt_egress_queues[slot] = List[UInt8]()
                emitted = True
        # 1-RTT ACK (+ HANDSHAKE_DONE once). Only emit once a real
        # never sent is a protocol violation (RFC 9000 sec 13.1).
        # retransmits forever (sec 13.2). HANDSHAKE_DONE (sec 19.20)
        if self._drain_migration_probe(slot):
            emitted = True
        if self._drain_1rtt_coalesced(slot, peer):
            emitted = True
        return emitted

    def _drain_migration_probe(mut self, slot: Int) raises -> Bool:
        if slot < 0 or slot >= len(self.pending_migration_tx):
            return False
        if len(self.pending_migration_tx[slot]) == 0:
            return False
        if not self._has_1rtt_keys(slot):
            return False
        var probing = (
            slot < len(self.migration_probe)
            and self.migration_probe[slot].probing
        )
        var dest: SocketAddr
        if probing:
            dest = self.migration_probe[slot].candidate
        else:
            dest = self.peer_addrs[slot]
        var frames = self.pending_migration_tx[slot].copy()
        if probing:
            var est = (
                len(frames)
                + self.connections[slot].peer_cid.length()
                + 1  # short-header flags byte
                + 2  # packet-number length
                + 16  # AEAD tag
            )
            if not self.migration_probe[slot].amplification_allows(est):
                return False
        # address under an anti-amplification budget, and RFC 9002
        var dg = self._build_1rtt_response(slot, frames^)
        if len(dg) == 0:
            return False
        _ = self.send_to(Span[UInt8, _](dg), dest)
        self.pending_migration_tx[slot] = List[UInt8]()
        if probing:
            self.migration_probe[slot].note_tx(len(dg))
        return True

    def _close_after_state_error(mut self, slot: Int, level: Int = -1):
        """A frame the state machine rejected (PROTOCOL_VIOLATION, STREAM_STATE_ERROR, ...) has already put the connection into
        """
        if (
            slot >= 0
            and slot < len(self.connections)
            and self.connections[slot].alive
            and self.connections[slot].conn.state == CONN_STATE_CLOSING
        ):
            self._close_for(
                slot,
                self.connections[slot].conn.close_error_code,
                "frame rejected",
                level=level,
            )

    def _pick_close_level(
        self, slot: Int, application: Bool, requested_level: Int
    ) -> Int:
        """Choose the RFC 9000 §10.2.3 encryption level for CONNECTION_CLOSE."""
        if application:
            return QuicEncryptionLevel.APPLICATION
        ref c = self.connections[slot]
        if requested_level == QuicEncryptionLevel.INITIAL:
            if not c.initial_keys_discarded:
                return QuicEncryptionLevel.INITIAL
        if requested_level == QuicEncryptionLevel.HANDSHAKE:
            if len(c.tx_handshake_secret) > 0:
                return QuicEncryptionLevel.HANDSHAKE
            if not c.initial_keys_discarded:
                return QuicEncryptionLevel.INITIAL
        if requested_level == QuicEncryptionLevel.APPLICATION:
            if c.conn.handshake_complete and len(c.tx_1rtt_secret) > 0:
                return QuicEncryptionLevel.APPLICATION
        if c.conn.handshake_complete and len(c.tx_1rtt_secret) > 0:
            return QuicEncryptionLevel.APPLICATION
        if c.tx_handshake_pn > UInt64(0) and len(c.tx_handshake_secret) > 0:
            return QuicEncryptionLevel.HANDSHAKE
        if not c.initial_keys_discarded:
            return QuicEncryptionLevel.INITIAL
        if len(c.tx_handshake_secret) > 0:
            return QuicEncryptionLevel.HANDSHAKE
        return QuicEncryptionLevel.APPLICATION

    def _build_close_datagram(
        mut self, slot: Int, level: Int, var frame: List[UInt8]
    ) raises -> List[UInt8]:
        if level == QuicEncryptionLevel.INITIAL:
            return self._build_initial_response(slot, frames=frame)
        if level == QuicEncryptionLevel.HANDSHAKE:
            var dg = self._build_handshake_response(slot, frames=frame)
            if len(dg) > 0:
                return dg^
            return self._build_initial_response(slot, frames=frame)
        return self._build_1rtt_response(slot, frame^)

    def _close_for(
        mut self,
        slot: Int,
        code: UInt64,
        reason: String,
        application: Bool = False,
        level: Int = -1,
    ):
        """Close ``slot`` with error ``code`` at the appropriate QUIC encryption level (RFC 9000 §10.2.3).
        """
        connection_close(self.connections[slot].conn, code, reason)
        self.connections[slot].alive = False
        self._enter_closing(slot, code, application, level)

    def _enter_closing(
        mut self,
        slot: Int,
        code: UInt64,
        application: Bool = False,
        level: Int = -1,
    ):
        """Send CONNECTION_CLOSE(``code``) and keep ``slot`` routable for three PTOs (capped at :data:`_MAX_CLOSING_MS`), answering each
        """
        if slot < 0 or slot >= len(self.peer_addrs):
            return
        var close_lvl = self._pick_close_level(slot, application, level)
        # RFC 9000 §10.2.3: application CONNECTION_CLOSE (0x1d) is only valid in 1-RTT.
        var use_app = (
            application and close_lvl == QuicEncryptionLevel.APPLICATION
        )
        try:
            var plaintext = List[UInt8]()
            encode_connection_close(
                ConnectionCloseFrame(use_app, code, UInt64(0), List[UInt8]()),
                plaintext,
            )
            # Enough ciphertext for the header-protection sample.
            while len(plaintext) < 16:
                plaintext.append(UInt8(0))
            var frame = plaintext.copy()
            var dg = self._build_close_datagram(slot, close_lvl, plaintext^)
            if len(dg) == 0:
                return
            _ = self.send_to(Span[UInt8, _](dg), self.peer_addrs[slot].copy())
            self.connections[slot].close_frame = frame^
            self.connections[slot].close_level = close_lvl
        except:
            return
        var period = UInt64(3) * self.loss[
            slot
        ].pto_interval_ms() if slot < len(self.loss) else UInt64(0)
        if period > _MAX_CLOSING_MS:
            period = _MAX_CLOSING_MS
        if period < UInt64(1):
            period = UInt64(1)
        try:
            self._cancel_pto_timer(slot)
            var old_id = self.connections[slot].idle_timer_id
            if old_id != UInt64(0):
                _ = self.timer_wheel.cancel(old_id)
            self.connections[slot].idle_timer_id = self.timer_wheel.schedule(
                after_ms=Int(period),
                token=encode_timer_token(TIMER_KIND_IDLE, slot),
            )
            self.connections[slot].closing = True
            self.connections[slot].closing_rx = 0
        except:
            pass

    def _answer_closing(mut self, slot: Int):
        """A packet arrived for a closing slot: answer with CONNECTION_CLOSE (RFC 9000 sec 10.2.1), for the 1st, 2nd, 4th, 8th, ...
        """
        if slot >= len(self.peer_addrs):
            return
        self.connections[slot].closing_rx += 1
        var n = self.connections[slot].closing_rx
        if (n & (n - 1)) != 0:
            return
        try:
            var dg = self._build_close_datagram(
                slot,
                self.connections[slot].close_level,
                self.connections[slot].close_frame.copy(),
            )
            if len(dg) > 0:
                _ = self.send_to(
                    Span[UInt8, _](dg), self.peer_addrs[slot].copy()
                )
        except:
            pass

    def _note_stream_consumed(mut self, slot: Int, sid: Int):
        """A request stream was answered: its bytes and its stream slot count toward the next grant.
        """
        ref qc = self.connections[slot]
        if sid in qc.fc_stream_end:
            try:
                qc.fc_consumed += qc.fc_stream_end.pop(
                    sid
                ) - qc.fc_tunnel_credited.pop(sid, UInt64(0))
            except:
                pass
        if (sid & 0x3) == 0:
            qc.fc_closed_bidi += 1

    def _amplification_allows(self, slot: Int, crypto_bytes: Int) -> Bool:
        """Whether a long-header packet carrying ``crypto_bytes`` fits the slot's 3x anti-amplification budget (RFC 9000 sec 8.1).
        """
        ref c = self.connections[slot]
        if c.addr_validated:
            return True
        return c.amp_tx + crypto_bytes + _LONG_PACKET_OVERHEAD <= 3 * c.amp_rx

    def _has_1rtt_keys(self, slot: Int) -> Bool:
        """True if the slot has installed 1-RTT traffic secrets (handshake complete).
        """
        if slot < 0 or slot >= len(self.connections):
            return False
        return len(self.connections[slot].tx_1rtt_secret) > 0

    def _drain_1rtt_coalesced(
        mut self, slot: Int, peer: SocketAddr
    ) raises -> Bool:
        """Coalesced 1-RTT egress: pack the pending ACK frame and every ready H3 response STREAM frame for ``slot`` into as
        """
        if not self._has_1rtt_keys(slot):
            return False
        # datagram stays within the validated path size (RFC 9000
        var budget = self.connections[slot].pmtu.current - 64
        if budget < 64:
            budget = 64
        var plaintext = List[UInt8](capacity=budget + 64)
        var emitted = False

        var now_us = self._now_ms() * UInt64(1000)
        var owe_ack = (
            self.rx_1rtt_ack_pending[slot]
            and len(self.rx_1rtt_ranges[slot]) >= 2
        )
        if owe_ack and not ack_due(self.connections[slot].conn, now_us):
            # Held back as the peer asked (ACK_FREQUENCY) until its delay.
            owe_ack = False
            ref c = self.connections[slot].conn
            self._arm_send_timer(
                slot,
                Int((c.ack_first_us + c.ack_max_delay_us - now_us) // 1000) + 1,
            )
        var first_flight = (
            not self.handshake_done_sent[slot]
            and self.connections[slot].conn.handshake_complete
        )
        if owe_ack or first_flight:
            if owe_ack:
                var ack = _ack_from_ranges(self.rx_1rtt_ranges[slot], UInt64(0))
                ref e = self.connections[slot].ecn_rx
                if e[0] + e[1] + e[2] > 0:
                    ack.ecn.append(EcnCounts(ect0=e[0], ect1=e[1], ce=e[2]))
                encode_ack(ack, plaintext)
            if not self.handshake_done_sent[slot]:
                encode_handshake_done(plaintext)
            ref qc = self.connections[slot]
            var want_data = qc.fc_consumed + _MAX_DATA_WINDOW
            if want_data > qc.fc_adv_max_data:
                qc.fc_adv_max_data = want_data
            var want_bidi = qc.fc_closed_bidi + _MAX_STREAMS_BIDI_WINDOW
            if want_bidi > qc.fc_adv_max_bidi:
                qc.fc_adv_max_bidi = want_bidi
                qc.conn.adv_max_streams_bidi = want_bidi
            var max_data = MaxDataFrame(maximum_data=qc.fc_adv_max_data)
            encode_max_data(max_data, plaintext)
            var max_streams = MaxStreamsFrame(
                unidirectional=False,
                maximum_streams=qc.fc_adv_max_bidi,
            )
            encode_max_streams(max_streams, plaintext)
            if not self.handshake_done_sent[slot]:
                # Spare CIDs up to the peer's limit (RFC 9000 sec 5.1.1),
                var want = min(
                    self.connections[slot].peer_cid_limit, _MAX_ISSUED_CIDS
                )
                for _ in range(1, Int(want)):
                    self._issue_new_connection_id(slot, plaintext)
                # Retry round trip (RFC 9000 sec 8.1.3).
                if self.config.require_address_validation:
                    encode_new_token(
                        NewTokenFrame(
                            mint_new_token(
                                self._retry_key,
                                _ip_bytes(self.peer_addrs[slot]),
                                _monotonic_ms(),
                            )
                        ),
                        plaintext,
                    )
                # RFC 9114 sec 6.2.1: each side MUST initiate its control
                var control = self.http3_connections[
                    slot
                ].take_control_stream_start()
                if len(control) > 0:
                    _encode_h3_stream_frame(
                        plaintext,
                        UInt64(H3_SERVER_CONTROL_STREAM_ID),
                        UInt64(0),
                        Span[UInt8, _](control),
                        fin=False,
                    )
                    self.connections[slot].ctrl_off = UInt64(len(control))
                    mark_local_stream_opened(
                        self.connections[slot].conn,
                        UInt64(H3_SERVER_CONTROL_STREAM_ID),
                    )
            if owe_ack:
                self.rx_1rtt_ack_pending[slot] = False
                note_ack_sent(self.connections[slot].conn)
            if not self.handshake_done_sent[slot] and slot < len(self.loss_hs):
                # (RFC 9001 sec 4.9.2).
                self.loss_hs[slot] = LossRecovery()
                self.connections[slot].lh_ack_pending[1] = False
            self.handshake_done_sent[slot] = True

        # Control-stream frames (GOAWAY) after the stream's SETTINGS.
        if (
            len(self.connections[slot].ctrl_tx) > 0
            and self.handshake_done_sent[slot]
        ):
            var frames = List[UInt8]()
            swap(frames, self.connections[slot].ctrl_tx)
            if budget - len(plaintext) < len(frames) + 24:
                if self._flush_1rtt(slot, plaintext, peer, budget):
                    emitted = True
            _encode_h3_stream_frame(
                plaintext,
                UInt64(H3_SERVER_CONTROL_STREAM_ID),
                self.connections[slot].ctrl_off,
                Span[UInt8, _](frames),
                fin=False,
            )
            self.connections[slot].ctrl_off += UInt64(len(frames))

        # Answered before the request ended: ask the client to stop.
        for i in range(len(self.connections[slot].stop_tx)):
            if budget - len(plaintext) < 24:
                if self._flush_1rtt(slot, plaintext, peer, budget):
                    emitted = True
            encode_stop_sending(
                StopSendingFrame(
                    UInt64(self.connections[slot].stop_tx[i]), _H3_NO_ERROR
                ),
                plaintext,
            )
        self.connections[slot].stop_tx.clear()

        # Malformed HTTP/3 request streams: RESET_STREAM + STOP_SENDING (RFC 9114 §4.1.2).
        for i in range(len(self.connections[slot].h3_reset_tx)):
            var item = self.connections[slot].h3_reset_tx[i]
            var rsid = item[0]
            var rcode = UInt64(item[1])
            if budget - len(plaintext) < 48:
                if self._flush_1rtt(slot, plaintext, peer, budget):
                    emitted = True
            encode_reset_stream(
                ResetStreamFrame(UInt64(rsid), rcode, UInt64(0)),
                plaintext,
            )
            var fin_done = False
            try:
                fin_done = self.http3_connections[slot].stream_fin_received(
                    rsid
                )
            except:
                pass
            if not fin_done:
                encode_stop_sending(
                    StopSendingFrame(UInt64(rsid), rcode),
                    plaintext,
                )
            try:
                self.http3_connections[slot].close_request_stream(rsid)
            except:
                pass
        self.connections[slot].h3_reset_tx.clear()

        # Replacements for CIDs the peer retired (RFC 9000 sec 5.1.2).
        while (
            self.connections[slot].cid_replenish > 0
            and self.handshake_done_sent[slot]
        ):
            if budget - len(plaintext) < 48:
                if self._flush_1rtt(slot, plaintext, peer, budget):
                    emitted = True
            self._issue_new_connection_id(slot, plaintext)
            self.connections[slot].cid_replenish -= 1

        # Receive credit raised since the last flight (RFC 9000 sec 4.2).
        if len(self.connections[slot].fc_grants) > 0:
            var grants = List[Int]()
            swap(grants, self.connections[slot].fc_grants)
            for i in range(len(grants)):
                var s_opt = self.connections[slot].conn.streams.get(
                    UInt64(grants[i])
                )
                if not s_opt:
                    continue
                if budget - len(plaintext) < 24:
                    if self._flush_1rtt(slot, plaintext, peer, budget):
                        emitted = True
                encode_max_stream_data(
                    MaxStreamDataFrame(
                        UInt64(grants[i]), s_opt.value().max_recv_data
                    ),
                    plaintext,
                )

        if len(self.connections[slot].dg_tx) > 0:
            if self._flush_1rtt(slot, plaintext, peer, budget):
                emitted = True
            if self._drain_datagrams(slot, peer, budget):
                emitted = True

        # MAX_DATA (RFC 9000 sec 4.1) and the congestion window (RFC 9002
        comptime _STREAM_HDR_MAX = 24
        var sids = List[Int]()
        var queued = 0
        for entry in self.connections[slot].h3_tx.items():
            sids.append(entry.key)
            queued += entry.value.pending()
        self._gso_active = (
            self._gso_ok and queued >= _GSO_MIN_DATAGRAMS * budget
        )
        var cc_open = True
        var dg_admitted = False
        for i in range(len(sids)):
            var sid = sids[i]
            var st = self.connections[slot].h3_tx.pop(sid)
            var s_opt = self.connections[slot].conn.streams.get(UInt64(sid))
            if not s_opt or s_opt.value().send_reset:
                # RESET_STREAM (RFC 9000 sec 3.5).
                if s_opt:
                    if budget - len(plaintext) < 32:
                        if self._flush_1rtt(slot, plaintext, peer, budget):
                            emitted = True
                        dg_admitted = False
                    encode_reset_stream(
                        ResetStreamFrame(
                            UInt64(sid), _H3_REQUEST_CANCELLED, st.off
                        ),
                        plaintext,
                    )
                if st.src_addr != 0:
                    Pool[ChunkSourceBox].free(st.src_addr)
                    self._open_sources -= 1
                self._reclaim_http3_stream(slot, sid)
                continue
            var stream_limit = s_opt.value().max_send_data
            var conn_limit = self.connections[slot].conn.max_data_send
            var conn_sent = self.connections[slot].fc_tx_sent
            var stream_room = (
                Int(stream_limit - st.off) if stream_limit > st.off else 0
            )
            var conn_room = (
                Int(conn_limit - conn_sent) if conn_limit > conn_sent else 0
            )
            var avail = min(st.pending(), min(stream_room, conn_room))
            var fin_now = st.done and avail == st.pending()
            var sent = 0
            var fin_sent = False
            while cc_open and (sent < avail or (fin_now and not fin_sent)):
                var room = budget - len(plaintext) - _STREAM_HDR_MAX
                if room <= 0:
                    if self._flush_1rtt(slot, plaintext, peer, budget):
                        emitted = True
                    dg_admitted = False
                    room = budget - _STREAM_HDR_MAX
                if not dg_admitted:
                    if not self.loss[slot].can_send(UInt64(budget)):
                        cc_open = False
                        break
                    var wait = self.loss[slot].pace_admit(
                        self._now_ms(), UInt64(budget)
                    )
                    if wait > 0:
                        # Paced: resume when the bucket refills.
                        cc_open = False
                        self._arm_send_timer(slot, Int(wait))
                        break
                    dg_admitted = True
                var take = min(room, avail - sent)
                var fin = fin_now and sent + take == avail
                _encode_h3_stream_header(
                    plaintext, UInt64(sid), st.off + UInt64(sent), take, fin
                )
                st.append_range(plaintext, sent, take)
                sent += take
                fin_sent = fin
            st.consume(sent)
            self.connections[slot].fc_tx_sent += UInt64(sent)
            if fin_sent:
                self._reclaim_http3_stream(slot, sid)
                continue
            if cc_open and st.pending() > 0:
                # Held by flow control: tell the peer, once per limit
                # (RFC 9000 sec 4.1, sec 19.12-19.13).
                if budget - len(plaintext) < 24:
                    if self._flush_1rtt(slot, plaintext, peer, budget):
                        emitted = True
                    dg_admitted = False
                if stream_room <= avail and st.blocked_at != stream_limit:
                    encode_stream_data_blocked(
                        StreamDataBlockedFrame(UInt64(sid), stream_limit),
                        plaintext,
                    )
                    st.blocked_at = stream_limit
                elif (
                    conn_room <= avail
                    and self.connections[slot].fc_blocked_at != conn_limit
                ):
                    encode_data_blocked(DataBlockedFrame(conn_limit), plaintext)
                    self.connections[slot].fc_blocked_at = conn_limit
            self.connections[slot].h3_tx[sid] = st^

        if len(plaintext) > 0 and self._emit_1rtt(slot, plaintext^, peer):
            emitted = True
        self._flush_gso()
        self._gso_active = False
        if self.handshake_done_sent[slot] and self._probe_pmtu(slot, peer):
            emitted = True
        return emitted

    def _probe_pmtu(mut self, slot: Int, peer: SocketAddr) raises -> Bool:
        """Send the next path-MTU probe, if one is due (RFC 9000 sec 14.3): a PING padded to the size under test, outside loss
        """
        ref pm = self.connections[slot].pmtu
        var now = self._now_ms()
        pm.check_lost(now, self.loss[slot].pto_interval_ms())
        var size = pm.want_probe(now)
        if size == 0:
            return False
        var frames = List[UInt8](capacity=size)
        encode_ping(frames)
        # Short header + 4-byte packet number + AEAD tag.
        var overhead = 1 + len(self.connections[slot].peer_cid.bytes) + 4 + 16
        frames.resize(size - overhead, UInt8(0))
        var dg = self._build_1rtt_response(slot, frames^, pn_length=4)
        if len(dg) == 0:
            return False
        var pn = self.connections[slot].tx_1rtt_pn - UInt64(1)
        self.connections[slot].pmtu.on_probe_sent(pn, len(dg), now)
        try:
            _ = self.send_to(Span[UInt8, _](dg), peer)
        except:
            # A probe is best-effort (RFC 9002 sec 14.4); a local send
            self.connections[slot].pmtu.on_probe_failed()
            return False
        return True

    def send_datagram(mut self, slot: Int, payload: Span[UInt8, _]) -> Bool:
        """Queue ``payload`` as an unreliable DATAGRAM (RFC 9221) for the next drain.
        """
        if slot < 0 or slot >= len(self.connections):
            return False
        ref c = self.connections[slot]
        var n = len(payload)
        var frame = n + 9  # type + length varint, at most
        if (
            UInt64(frame) > c.peer_max_datagram
            or frame > c.pmtu.current - 64
            or c.dg_tx_bytes + n > MAX_QUEUED_DATAGRAM_BYTES
        ):
            return False
        c.dg_tx_bytes += n
        c.dg_tx.append(List[UInt8](payload))
        self._mark(slot, 1)
        return True

    def _queue_datagrams(mut self, slot: Int, events: ConnectionEvents) -> Bool:
        """Queue the DATAGRAM payloads received in one packet, up to the queue cap.
        """
        for i in range(len(events.datagrams)):
            ref d = events.datagrams[i]
            if self.config.http3.h3_datagram:
                var sid = -1
                try:
                    var q = decode_varint(Span[UInt8, _](d))
                    if q.value < UInt64(1) << 60:
                        sid = Int(q.value) * 4
                except:
                    pass
                if sid < 0:
                    self._close_for(
                        slot,
                        H3_DATAGRAM_ERROR,
                        "malformed HTTP Datagram",
                        application=True,
                    )
                    return False
                if not (
                    sid in self.connections[slot].h3_tx
                    and self.http3_connections[slot].is_tunnel(sid)
                ):
                    continue
            ref qd = self.connections[slot]
            if qd.dg_rx_bytes + len(d) <= MAX_QUEUED_DATAGRAM_BYTES:
                qd.dg_rx_bytes += len(d)
                qd.dg_rx.append(d.copy())
        return True

    def send_http3_datagram(
        mut self, t: Http3Tunnel, payload: Span[UInt8, _]
    ) raises -> Bool:
        """Send ``payload`` as an HTTP Datagram (RFC 9297) on tunnel ``t``."""
        if (
            not self.config.http3.h3_datagram
            or not self.http3_tunnel_open(t)
            or not self.http3_connections[t.slot].peer_settings_h3_datagram
        ):
            return False
        var dg = encode_varint(UInt64(t.stream_id // 4))
        dg.extend(payload)
        return self.send_datagram(t.slot, Span[UInt8, _](dg))

    def take_http3_datagrams(mut self, t: Http3Tunnel) -> List[List[UInt8]]:
        """The HTTP Datagram payloads received on tunnel ``t`` since the last call, Quarter Stream ID removed.
        """
        var out = List[List[UInt8]]()
        if not self._tunnel_live(t):
            return out^
        ref qd = self.connections[t.slot]
        var keep = List[List[UInt8]]()
        for i in range(len(qd.dg_rx)):
            ref d = qd.dg_rx[i]
            try:
                var q = decode_varint(Span[UInt8, _](d))
                if Int(q.value) * 4 == t.stream_id:
                    qd.dg_rx_bytes -= len(d)
                    out.append(_copy(Span[UInt8, _](d)[q.consumed :]))
                    continue
            except:
                pass
            keep.append(d.copy())
        qd.dg_rx = keep^
        return out^

    def take_datagrams(mut self, slot: Int) -> List[List[UInt8]]:
        """The DATAGRAM payloads received on ``slot`` since the last call, in arrival order.
        """
        var out = List[List[UInt8]]()
        if slot >= 0 and slot < len(self.connections):
            swap(out, self.connections[slot].dg_rx)
            self.connections[slot].dg_rx_bytes = 0
        return out^

    def _drain_datagrams(
        mut self, slot: Int, peer: SocketAddr, budget: Int
    ) raises -> Bool:
        """Send the queued DATAGRAMs, packed into packets of their own: they count against the congestion window and the pacer, but are
        """
        var dgs = List[List[UInt8]]()
        swap(dgs, self.connections[slot].dg_tx)
        self.connections[slot].dg_tx_bytes = 0
        var frames = List[UInt8](capacity=budget)
        var emitted = False
        var i = 0
        while i < len(dgs):
            if len(frames) + len(dgs[i]) + 9 > budget:
                emitted = self._send_untracked(slot, frames, peer) or emitted
                frames.clear()
            if len(frames) == 0:
                if not self.loss[slot].can_send(UInt64(budget)):
                    break
                var wait = self.loss[slot].pace_admit(
                    self._now_ms(), UInt64(budget)
                )
                if wait > 0:
                    self._arm_send_timer(slot, Int(wait))
                    break
            encode_datagram(DatagramFrame(dgs[i].copy(), True), frames)
            i += 1
        emitted = self._send_untracked(slot, frames, peer) or emitted
        ref c = self.connections[slot]
        while i < len(dgs):
            c.dg_tx_bytes += len(dgs[i])
            c.dg_tx.append(dgs[i].copy())
            i += 1
        return emitted

    def _send_untracked(
        mut self, slot: Int, mut frames: List[UInt8], peer: SocketAddr
    ) raises -> Bool:
        """Send ``frames`` as an ack-eliciting 1-RTT packet whose frames loss recovery does not keep, and leave ``frames`` empty.
        """
        if len(frames) == 0:
            return False
        var taken = List[UInt8]()
        swap(taken, frames)
        return self._emit_1rtt(slot, taken^, peer, keep_frames=False)

    def _reclaim_http3_stream(mut self, slot: Int, sid: Int) raises:
        """Drop the H3 driver's and the QUIC connection's state for a finished or abandoned response stream (its egress record is
        """
        self.http3_connections[slot].close_request_stream(sid)
        self._note_stream_consumed(slot, sid)
        if UInt64(sid) in self.connections[slot].conn.streams:
            _ = self.connections[slot].conn.streams.pop(UInt64(sid))

    def _arm_send_timer(mut self, slot: Int, after_ms: Int) raises:
        """Wake the slot's egress in ``after_ms`` (the pacer is holding data back), unless a wake-up is already armed.
        """
        if self.connections[slot].send_timer_id != UInt64(0):
            return
        self.connections[slot].send_timer_id = self.timer_wheel.schedule(
            after_ms=after_ms,
            token=encode_timer_token(TIMER_KIND_ACK_DELAY, slot),
        )

    def _flush_1rtt(
        mut self,
        slot: Int,
        mut plaintext: List[UInt8],
        peer: SocketAddr,
        budget: Int,
    ) raises -> Bool:
        """Send ``plaintext`` as one ack-eliciting 1-RTT datagram and leave it empty for the next.
        """
        if len(plaintext) == 0:
            return False
        var frames = plaintext^
        plaintext = List[UInt8](capacity=budget + 64)
        if self._gso_active:
            # the same size, which a GSO send requires (RFC 9000 sec
            frames.resize(budget, UInt8(0))
        return self._emit_1rtt(slot, frames^, peer)

    def _emit_1rtt(
        mut self,
        slot: Int,
        var frames: List[UInt8],
        peer: SocketAddr,
        keep_frames: Bool = True,
    ) raises -> Bool:
        """Build ``frames`` as one ack-eliciting 1-RTT datagram directly in the send batch, then send it now, or keep it queued for one GSO
        """
        var buf = List[UInt8]()
        swap(buf, self._gso_buf)
        var start = len(buf)
        var n: Int
        try:
            n = self._seal_1rtt_into(
                slot, frames^, buf, ack_eliciting=True, keep_frames=keep_frames
            )
        except e:
            buf.resize(start, UInt8(0))
            swap(buf, self._gso_buf)
            raise e^
        swap(buf, self._gso_buf)
        var ecn = self._tx_ecn
        self._tx_ecn = 0
        if n == 0:
            return False
        if self._gso_count > 0 and (
            self._gso_peer != peer or n > self._gso_seg or ecn != self._gso_ecn
        ):
            var dg = List[UInt8](Span[UInt8, _](self._gso_buf)[start:])
            self._gso_buf.resize(start, UInt8(0))
            self._flush_gso()
            self._gso_buf.extend(Span[UInt8, _](dg))
        if self._gso_count == 0:
            self._gso_seg = n
            self._gso_peer = peer
            self._gso_ecn = ecn
        self._gso_count += 1
        if (
            not self._gso_active
            or self._gso_count >= _GSO_MAX_SEGMENTS
            or n < self._gso_seg
        ):
            self._flush_gso()
        return True

    def _flush_gso(mut self) raises:
        """Send the queued datagrams: one ``sendmsg`` with a ``UDP_SEGMENT`` size when there are several.
        """
        if self._gso_count == 0:
            return
        var peer = self._gso_peer
        var buf = List[UInt8]()
        swap(buf, self._gso_buf)
        try:
            if self._gso_count == 1:
                self._tx_ecn = self._gso_ecn
                _ = self.send_to(Span[UInt8, _](buf), peer)
            else:
                try:
                    _ = send_segmented(
                        self._socket.fd(),
                        peer,
                        Span[UInt8, _](buf),
                        self._gso_seg,
                        self._gso_ecn,
                    )
                except:
                    self._gso_ok = False
                    self._gso_active = False
                    var pos = 0
                    while pos < len(buf):
                        var end = min(pos + self._gso_seg, len(buf))
                        self._tx_ecn = self._gso_ecn
                        _ = self.send_to(Span[UInt8, _](buf)[pos:end], peer)
                        pos = end
        finally:
            buf.clear()
            swap(buf, self._gso_buf)
            self._gso_count = 0

    def _take_lh_ack(mut self, slot: Int, space: Int) raises -> List[UInt8]:
        """The ACK frame owed for long-header ``space`` (0 Initial, 1 Handshake), or nothing; clears the debt.
        """
        var out = List[UInt8]()
        ref c = self.connections[slot]
        if c.lh_ack_pending[space] and len(c.rx_lh_ranges[space]) >= 2:
            encode_ack(_ack_from_ranges(c.rx_lh_ranges[space], 0), out)
        c.lh_ack_pending[space] = False
        return out^

    def _build_initial_response(
        mut self,
        slot: Int,
        pn_length: Int = 2,
        max_bytes: Int = 0,
        frames: List[UInt8] = List[UInt8](),
        pad_to: Int = 0,
    ) raises -> List[UInt8]:
        """Materialize a server-side Initial packet that carries the slot's pending egress CRYPTO bytes.
        """
        if slot < len(self.connections) and (
            self.connections[slot].conn.state == CONN_STATE_DRAINING
            or self.connections[slot].initial_keys_discarded
        ):
            return List[UInt8]()  # RFC 9000 sec 10.2.2 / RFC 9001 sec 4.9.1
        # space leads when one is owed (RFC 9000 sec 13.1).
        var qbytes = List[UInt8]()
        var payload = self._take_lh_ack(slot, 0)
        var ack_len = len(payload)
        if len(frames) > 0:
            payload.extend(Span[UInt8, _](frames))
        elif max_bytes >= 0:
            qbytes = _queue_prefix(self.tls_egress_queues[slot], max_bytes)
            if len(qbytes) > 0:
                encode_crypto(
                    CryptoFrame(
                        offset=self.connections[slot].tx_initial_offset,
                        data=qbytes.copy(),
                    ),
                    payload,
                )
        if len(payload) == 0:
            return List[UInt8]()
        var eliciting = len(payload) > ack_len
        var tracked = _copy(Span[UInt8, _](payload)[ack_len:])
        # RFC 9000 sec 14.1: a datagram carrying an ack-eliciting Initial
        if eliciting and pad_to > 0:
            var size = (
                len(payload)
                + 1
                + 4
                + 2
                + self.connections[slot].peer_cid.length()
                + self.connections[slot].local_cid.length()
                + 1
                + 2
                + pn_length
                + 16
            )
            if size < pad_to:
                payload.resize(len(payload) + pad_to - size, UInt8(0))
        var conn = self.connections[slot].copy()
        var first_bits = (pn_length - 1) & 0x3
        var prefix = encode_long_header(
            PACKET_TYPE_INITIAL,
            QUIC_VERSION_1,
            conn.peer_cid,
            conn.local_cid,
            type_specific_bits=first_bits,
        )
        # responses per RFC 9000 §17.2.2 -- only the client may
        var token_len_var = encode_varint(UInt64(0))
        for i in range(len(token_len_var)):
            prefix.append(token_len_var[i])
        # AEAD tag per RFC 9000 §17.2.5.
        var payload_total = UInt64(len(payload) + pn_length + 16)
        var len_var = encode_varint(payload_total)
        for i in range(len(len_var)):
            prefix.append(len_var[i])
        var pn = conn.tx_initial_pn
        var datagram = protect_initial_packet(
            Span[UInt8, _](prefix),
            packet_number=pn,
            pn_length=pn_length,
            plaintext=Span[UInt8, _](payload),
            dcid=conn.initial_dcid,
            is_server=True,
        )
        # counters so the next drain emits a fresh pn + offset.
        conn.tx_initial_pn = pn + UInt64(1)
        conn.tx_initial_offset = conn.tx_initial_offset + UInt64(len(qbytes))
        self.connections[slot] = conn^
        if (
            eliciting
            and slot < len(self.loss_init)
            and self.connections[slot].conn.state != CONN_STATE_CLOSING
        ):
            self.loss_init[slot].on_sent(
                pn, tracked^, _monotonic_ms(), size=UInt64(len(datagram))
            )
        return datagram^

    def _build_handshake_response(
        mut self,
        slot: Int,
        pn_length: Int = 2,
        max_bytes: Int = 0,
        frames: List[UInt8] = List[UInt8](),
    ) raises -> List[UInt8]:
        """Wrap the slot's pending Handshake-level CRYPTO bytes into a long-header Handshake packet, AEAD-protected via
        """
        if slot < 0 or slot >= len(self.connections):
            return List[UInt8]()
        if self.connections[slot].conn.state == CONN_STATE_DRAINING:
            return List[UInt8]()  # RFC 9000 sec 10.2.2
        if slot >= len(self.tls_handshake_egress_queues):
            return List[UInt8]()
        if (
            len(self.tls_handshake_egress_queues[slot]) == 0
            and len(frames) == 0
            and not self.connections[slot].lh_ack_pending[1]
        ):
            return List[UInt8]()
        var conn = self.connections[slot].copy()
        # hasn't yet emitted KeyChange::Handshake then tx_handshake
        if len(conn.tx_handshake_secret) == 0:
            return List[UInt8]()
        var handle = self.tls_sessions[slot].handle
        if handle == 0:
            return List[UInt8]()
        if pn_length < 1 or pn_length > 4:
            raise Error(
                "_build_handshake_response: pn_length out of [1, 4]: "
                + String(pn_length)
            )
        var qbytes = List[UInt8]()
        var payload = self._take_lh_ack(slot, 1)
        var ack_len = len(payload)
        if len(frames) > 0:
            payload.extend(Span[UInt8, _](frames))
        elif max_bytes >= 0:
            qbytes = _queue_prefix(
                self.tls_handshake_egress_queues[slot], max_bytes
            )
            if len(qbytes) > 0:
                encode_crypto(
                    CryptoFrame(
                        offset=conn.tx_handshake_offset, data=qbytes.copy()
                    ),
                    payload,
                )
        if len(payload) == 0:
            return List[UInt8]()
        var tracked = _copy(Span[UInt8, _](payload)[ack_len:])
        # Handshake level per RFC 9000 §17.2.4).
        var first_bits = (pn_length - 1) & 0x3
        var prefix = encode_long_header(
            PACKET_TYPE_HANDSHAKE,
            QUIC_VERSION_1,
            conn.peer_cid,
            conn.local_cid,
            type_specific_bits=first_bits,
        )
        var payload_total = UInt64(len(payload) + pn_length + 16)
        var len_var = encode_varint(payload_total)
        for i in range(len(len_var)):
            prefix.append(len_var[i])
        # 3. Build the unprotected header = prefix + pn bytes.
        var pn = conn.tx_handshake_pn
        var unprotected_header = List[UInt8]()
        for i in range(len(prefix)):
            unprotected_header.append(prefix[i])
        for i in range(pn_length):
            var shift = (pn_length - 1 - i) * 8
            unprotected_header.append(UInt8((Int(pn) >> shift) & 0xFF))
        var encrypted_payload = payload.copy()
        var tag = _do_packet_encrypt(
            self.tls_acceptor._fns,
            handle,
            QuicEncryptionLevel.HANDSHAKE,
            pn,
            unprotected_header,
            encrypted_payload,
        )
        # 5. Assemble the protected datagram = header + ciphertext + tag.
        var protected = List[UInt8]()
        for i in range(len(unprotected_header)):
            protected.append(unprotected_header[i])
        for i in range(len(encrypted_payload)):
            protected.append(encrypted_payload[i])
        for i in range(len(tag)):
            protected.append(tag[i])
        # 6. Apply header protection via rustls at level 2.
        var pn_offset = len(unprotected_header) - pn_length
        var sample_offset = pn_offset + 4
        if sample_offset + 16 > len(protected):
            raise Error(
                "_build_handshake_response: ciphertext too short for HP sample"
            )
        var sample = List[UInt8]()
        for i in range(16):
            sample.append(protected[sample_offset + i])
        var first_local: UInt8 = protected[0]
        var pn_local = List[UInt8]()
        for i in range(pn_length):
            pn_local.append(protected[pn_offset + i])
        var first_addr = Int(Pointer(to=first_local))
        _do_header_encrypt(
            self.tls_acceptor._fns,
            handle,
            QuicEncryptionLevel.HANDSHAKE,
            Span(sample),
            first_addr,
            Int(pn_local.unsafe_ptr()),
            pn_length,
        )
        protected[0] = first_local
        for i in range(pn_length):
            protected[pn_offset + i] = pn_local[i]
        # 7. Advance the per-connection Handshake counters.
        conn.tx_handshake_pn = pn + UInt64(1)
        conn.tx_handshake_offset = conn.tx_handshake_offset + UInt64(
            len(qbytes)
        )
        # ``conn`` was copied before the owed ACK was taken above.
        conn.lh_ack_pending[1] = False
        self.connections[slot] = conn^
        if (
            len(tracked) > 0
            and slot < len(self.loss_hs)
            and self.connections[slot].conn.state != CONN_STATE_CLOSING
        ):
            self.loss_hs[slot].on_sent(
                pn, tracked^, _monotonic_ms(), size=UInt64(len(protected))
            )
        return protected^

    def _build_1rtt_response(
        mut self,
        slot: Int,
        var plaintext: List[UInt8],
        var pn_length: Int = 2,
        ack_eliciting: Bool = False,
        keep_frames: Bool = True,
    ) raises -> List[UInt8]:
        """Wrap an arbitrary 1-RTT plaintext payload (CRYPTO bytes from rustls's post-handshake KeyChange::OneRtt path, OR STREAM-frame H3
        """
        var out = List[UInt8](
            capacity=1 + MAX_CID_LENGTH + 4 + len(plaintext) + _AEAD_TAG_BYTES
        )
        _ = self._seal_1rtt_into(
            slot, plaintext^, out, pn_length, ack_eliciting, keep_frames
        )
        return out^

    def _seal_1rtt_into(
        mut self,
        slot: Int,
        var frames: List[UInt8],
        mut out: List[UInt8],
        var pn_length: Int = 2,
        ack_eliciting: Bool = False,
        keep_frames: Bool = True,
    ) raises -> Int:
        """Append ``frames`` to ``out`` as one protected short-header 1-RTT packet.
        """
        if slot < 0 or slot >= len(self.connections):
            return 0
        # RFC 9000 sec 10.2.2: "An endpoint in the draining state MUST NOT
        # retransmits, the delayed-ACK timer) goes through this builder.
        if self.connections[slot].conn.state == CONN_STATE_DRAINING:
            return 0
        if len(self.connections[slot].tx_1rtt_secret) == 0:
            return 0
        if slot >= len(self.tls_sessions):
            return 0
        var handle = self.tls_sessions[slot].handle
        if handle == 0:
            return 0
        if pn_length < 1 or pn_length > 4:
            raise Error(
                "_seal_1rtt_into: pn_length out of [1, 4]: " + String(pn_length)
            )
        var pn = self.connections[slot].alloc_tx_1rtt_pn()
        if slot < len(self.loss):
            pn_length = max(
                pn_length,
                packet_number_length(
                    pn,
                    self.loss[slot].largest_acked,
                    self.loss[slot].has_largest_acked,
                ),
            )
        # packet number (RFC 9001 sec 5.4.2) and must lie within the
        if pn_length + len(frames) < 4:
            raise Error("_seal_1rtt_into: ciphertext too short for HP sample")
        # (RFC 9001 sec 6.1, 6.6).
        ref kc = self.connections[slot]
        if (
            pn - kc.phase_first_pn >= self.config.key_update_interval
            and slot < len(self.loss)
            and self.loss[slot].has_largest_acked
            and self.loss[slot].largest_acked >= kc.phase_first_pn
        ):
            _ = _do_key_update(self.tls_acceptor._lib, handle)
            kc.key_phase = not kc.key_phase
            kc.phase_first_pn = pn
        var hdr = 1 + kc.peer_cid.length() + pn_length
        var n = hdr + len(frames) + _AEAD_TAG_BYTES
        var start = len(out)
        try:
            out.reserve(start + n)
            encode_short_header_into(
                kc.peer_cid, False, kc.key_phase, pn_length, out
            )
            for i in range(pn_length):
                var shift = (pn_length - 1 - i) * 8
                out.append(UInt8((Int(pn) >> shift) & 0xFF))
            out.extend(Span[UInt8, _](frames))
            out.resize(unsafe_uninit_length=start + n)
            var base = Int(out.unsafe_ptr()) + start
            _packet_encrypt_to(
                self.tls_acceptor._fns,
                handle,
                QuicEncryptionLevel.APPLICATION,
                pn,
                Span(out)[start : start + hdr],
                base + hdr,
                len(frames),
                base + hdr + len(frames),
            )
            var pn_offset = hdr - pn_length
            var sample = start + pn_offset + 4
            _do_header_encrypt(
                self.tls_acceptor._fns,
                handle,
                QuicEncryptionLevel.APPLICATION,
                Span(out)[sample : sample + 16],
                base,
                base + pn_offset,
                pn_length,
            )
        except e:
            out.resize(start, UInt8(0))
            raise e^
        self.connections[slot].tx_1rtt_pn = pn + UInt64(1)
        # RFC 9000 sec 10.1: the first ack-eliciting packet sent after a
        if ack_eliciting and not self.connections[slot].idle_sent_since_rx:
            self.connections[slot].idle_sent_since_rx = True
            _ = self.schedule_idle_timeout(slot)
        # Only ack-eliciting packets are tracked: RFC 9002 sec 2 defines
        # retransmittable.
        if ack_eliciting and slot < len(self.loss):
            if not keep_frames:
                frames = List[UInt8]()
            self.loss[slot].on_sent(pn, frames^, self._now_ms(), size=UInt64(n))
            # shut for good (RFC 9002 sec 6.2.1: arm on every send).
            if self.connections[slot].pto_timer_id == UInt64(0):
                self._rearm_pto_timer(slot)
        self._tx_ecn = 2 if self.connections[slot].ecn_mark else 0
        return n

    def _build_1rtt_handshake_crypto(
        mut self, slot: Int, pn_length: Int = 2
    ) raises -> List[UInt8]:
        """Wrap the slot's pending 1-RTT-level CRYPTO bytes (rustls post-handshake messages: NewSessionTicket etc.)
        """
        if slot >= len(self.tls_1rtt_egress_queues):
            return List[UInt8]()
        if len(self.tls_1rtt_egress_queues[slot]) == 0:
            return List[UInt8]()
        if slot < 0 or slot >= len(self.connections):
            return List[UInt8]()
        var qbytes = self.tls_1rtt_egress_queues[slot].copy()
        var crypto = CryptoFrame(offset=UInt64(0), data=qbytes^)
        var plaintext = List[UInt8]()
        encode_crypto(crypto, plaintext)
        return self._build_1rtt_response(
            slot, plaintext^, pn_length, ack_eliciting=True
        )

    def run(mut self) raises:
        """Run the listener's event loop. Blocks until :meth:`shutdown` flips the stop flag.
        """
        while not self._stopping:
            _ = self.tick(timeout_ms=100)
            var now_ms = _monotonic_ms()
            _ = self.advance_timers(now_ms)

    def begin_drain(mut self, timeout_ms: Int) raises:
        """Start a graceful shutdown (RFC 9114 sec 5.2): every live connection is sent GOAWAY naming the next request stream it may
        """
        var wait = UInt64(timeout_ms) if timeout_ms > 0 else UInt64(0)
        self._drain_deadline_ms = _monotonic_ms() + wait + 1
        for slot in range(len(self.connections)):
            if not self.connections[slot].alive:
                continue
            if self.http3_connections[slot].goaway_emitted:
                continue
            var next_id = UInt64(4) * self.rx_bidi_stream_count[slot]
            var goaway = self.http3_connections[slot].emit_goaway(next_id)
            self.connections[slot].ctrl_tx.extend(Span[UInt8, _](goaway))
            self._mark(slot, 1)

    def drain_step(mut self) raises -> Bool:
        """Advance a drain started by :meth:`begin_drain`: close (H3_NO_ERROR, RFC 9114 sec 5.2) each connection with no request left in flight,
        """
        if self._drain_deadline_ms == 0:
            return False
        var expired = _monotonic_ms() >= self._drain_deadline_ms
        var live = 0
        for slot in range(len(self.connections)):
            if not self.connections[slot].alive:
                continue
            var busy = (
                self.http3_connections[slot].active_request_count() > 0
                or len(self.connections[slot].h3_tx) > 0
                or len(self.connections[slot].ctrl_tx) > 0
            )
            if busy and not expired:
                live += 1
                continue
            self._close_for(slot, _H3_NO_ERROR, "", application=True)
        return live == 0

    def shutdown(mut self):
        """Request the event loop to exit."""
        self._stopping = True

    def _pending_handshake_count(self) -> Int:
        var count = 0
        for i in range(len(self.connections)):
            if (
                i < len(self.slot_free)
                and not self.slot_free[i]
                and self.connections[i].alive
                and not self.connections[i].conn.handshake_complete
            ):
                count += 1
        return count

    def schedule_idle_timeout(mut self, slot: Int) raises -> UInt64:
        """Arm the idle timer for ``slot`` from the current wheel tick."""
        if slot < 0 or slot >= len(self.connections):
            raise Error(
                "schedule_idle_timeout: slot " + String(slot) + " out of range"
            )
        var old_id = self.connections[slot].idle_timer_id
        if old_id != UInt64(0):
            _ = self.timer_wheel.cancel(old_id)
        var pto_ms = UInt64(0)
        if slot < len(self.loss):
            pto_ms = self.loss[slot].pto_interval_ms()
        var effective = _effective_idle_ms(
            self.config.max_idle_timeout_ms,
            self.connections[slot].peer_idle_ms,
            pto_ms,
        )
        # NDSS 2026 Connection Hold-On Flood defense: bound incomplete
        # handshakes to handshake_timeout_ms until 1-RTT completes (while still
        # honouring effective == 0 when both sides disable idle timeouts).
        if (
            not self.connections[slot].conn.handshake_complete
            and effective > UInt64(0)
            and self.config.handshake_timeout_ms > UInt64(0)
            and self.config.handshake_timeout_ms < effective
        ):
            effective = self.config.handshake_timeout_ms
        if effective == UInt64(0):
            self.connections[slot].idle_timer_id = UInt64(0)
            return UInt64(0)
        var token = encode_timer_token(TIMER_KIND_IDLE, slot)
        var id = self.timer_wheel.schedule(after_ms=Int(effective), token=token)
        self.connections[slot].idle_timer_id = id
        return id

    def advance_timers(mut self, now_ms: UInt64) raises -> Int:
        """Advance the wheel to ``now_ms`` and dispatch every fired timer token to the matching action (per
        """
        var fired = List[UInt64]()
        self.timer_wheel.advance(now_ms, fired)
        for i in range(len(fired)):
            var decoded = decode_timer_token(fired[i])
            var slot = decoded.slot
            if slot < 0 or slot >= len(self.connections):
                continue
            # A closing slot (RFC 9000 sec 10.2) is ended by its closing
            if (
                self.connections[slot].closing
                and decoded.kind != TIMER_KIND_IDLE
            ):
                continue
            if decoded.kind == TIMER_KIND_IDLE:
                self.connections[slot].on_idle_expired()
            elif decoded.kind == TIMER_KIND_ACK_DELAY:
                # Deferred ACK, or the pacer's resume.
                self.connections[slot].send_timer_id = UInt64(0)
                if slot < len(self.peer_addrs):
                    var peer = self.peer_addrs[slot]
                    _ = self._drain_1rtt_coalesced(slot, peer)
            elif decoded.kind == TIMER_KIND_PTO:
                self._on_pto_expired(slot)
            if not self.connections[slot].alive:
                self._reclaim_slot(slot)
        return len(fired)

    def _on_pto_expired(mut self, slot: Int) raises:
        if slot < 0 or slot >= len(self.peer_addrs):
            return
        if slot >= len(self.loss):
            return
        # the attempt count. Past the configured limit, close the slot
        var probes = self.loss[slot].pto_count
        if slot < len(self.loss_hs):
            probes = max(
                probes,
                max(
                    self.loss_init[slot].pto_count, self.loss_hs[slot].pto_count
                ),
            )
        if probes > self.config.max_pto_count:
            self.connections[slot].alive = False
            self._cancel_pto_timer(slot)
            return
        var peer = self.peer_addrs[slot]
        # The loss-time timer (RFC 9002 sec 6.1.2) shares this one: a
        # (RFC 8899 sec 4.3): fall back so the re-sends get through.
        if self.loss[slot].pto_count >= 1:
            self.connections[slot].pmtu.on_black_hole(self._now_ms())
        # may be dropped for the mark (RFC 9000 sec 13.4.2.1): stop.
        if (
            self.loss[slot].pto_count >= 2
            and not self.connections[slot].ecn_tx.counted
        ):
            self.connections[slot].ecn_mark = False
        var lost = self.loss[slot].detect_lost(self._now_ms())
        if len(lost) > 0:
            for i in range(len(lost)):
                self._resend(slot, lost[i], peer)
            self._rearm_pto_timer(slot)
            return
        # (RFC 9002 sec 6.2.4). The Initial goes first: a client without
        if slot < len(self.loss_hs):
            var di = self.loss_init[slot].pto_deadline()
            var dh = self.loss_hs[slot].pto_deadline()
            if di != 0 or dh != 0:
                if di != 0:
                    var lost = self.loss_init[slot].fire_pto()
                    self._resend_lh(slot, QuicEncryptionLevel.INITIAL, lost)
                if dh != 0:
                    var lost = self.loss_hs[slot].fire_pto()
                    self._resend_lh(slot, QuicEncryptionLevel.HANDSHAKE, lost)
                self._rearm_pto_timer(slot)
                return
        var frames = self.loss[slot].fire_pto()
        if len(frames) > 0:
            self._resend(slot, frames, peer)
        else:
            _ = self._drain_1rtt_coalesced(slot, peer)
        self._rearm_pto_timer(slot)

    def _consume_acks(mut self, slot: Int, events: ConnectionEvents) raises:
        if slot < 0 or slot >= len(self.loss):
            return
        if len(events.acked_ranges) == 0:
            return
        # RFC 9000 sec 13.1: acknowledging a packet never sent is a
        var next_pn = self.connections[slot].tx_1rtt_pn
        if events.acked_ranges[1] >= next_pn:
            self._close_for(
                slot,
                QUIC_PROTOCOL_VIOLATION,
                "ACK for a packet that was never sent",
            )
            return
        # RFC 9000 sec 21.4 / CVE-2025-4820: Optimistic ACK trap.
        if self.connections[slot].ack_hits_skipped_1rtt_pn(events.acked_ranges):
            self._close_for(
                slot,
                QUIC_PROTOCOL_VIOLATION,
                "ACK for a skipped packet number",
            )
            return
        var prev_largest = self.loss[slot].largest_acked
        var had_largest = self.loss[slot].has_largest_acked
        var now = self._now_ms()
        _ = self.loss[slot].on_ack_ranges(events.acked_ranges, now, next_pn)
        self.connections[slot].pmtu.on_acked(events.acked_ranges)
        if self.connections[slot].ecn_mark:
            # (RFC 9000 sec 13.4.2.1): reordered ones carry older counts.
            var advanced = (
                not had_largest or self.loss[slot].largest_acked > prev_largest
            )
            ref lr = self.loss[slot]
            if self.connections[slot].ecn_tx.on_ack(
                lr.last_newly_acked if advanced else 0, events.ack_ecn
            ):
                lr.cc.on_congestion_event(lr.last_acked_sent_ms, now)
            self.connections[slot].ecn_mark = self.connections[slot].ecn_tx.ok
        self._retransmit_lost(slot)
        self._rearm_pto_timer(slot)

    def _consume_lh_acks(
        mut self, slot: Int, events: ConnectionEvents, level: Int
    ) raises:
        """Feed an Initial or Handshake ACK to that space's loss recovery and re-send the CRYPTO of any packet now lost (RFC 9002
        """
        if len(events.acked_ranges) == 0 or slot >= len(self.loss_hs):
            return
        var is_init = level == QuicEncryptionLevel.INITIAL
        var next_pn = self.connections[slot].tx_initial_pn if is_init else (
            self.connections[slot].tx_handshake_pn
        )
        if events.acked_ranges[1] >= next_pn:
            self._close_for(
                slot,
                QUIC_PROTOCOL_VIOLATION,
                "ACK for a packet that was never sent",
            )
            return
        var lost: List[List[UInt8]]
        if is_init:
            _ = self.loss_init[slot].on_ack_ranges(
                events.acked_ranges, _monotonic_ms(), next_pn
            )
            lost = self.loss_init[slot].detect_lost(_monotonic_ms())
        else:
            _ = self.loss_hs[slot].on_ack_ranges(
                events.acked_ranges, _monotonic_ms(), next_pn
            )
            lost = self.loss_hs[slot].detect_lost(_monotonic_ms())
        for i in range(len(lost)):
            self._resend_lh(slot, level, lost[i])
        self._rearm_pto_timer(slot)

    def _resend_lh(mut self, slot: Int, level: Int, frames: List[UInt8]) raises:
        """Re-send long-header CRYPTO ``frames`` in a fresh packet at ``level``, within the anti-amplification budget (RFC 9000 sec
        """
        if len(frames) == 0 or slot >= len(self.peer_addrs):
            return
        var is_init = level == QuicEncryptionLevel.INITIAL
        var est = len(frames) + _LONG_PACKET_OVERHEAD
        if is_init and est < _MIN_INITIAL_DATAGRAM:
            est = _MIN_INITIAL_DATAGRAM
        if not self._amplification_allows(slot, est):
            return
        var dg: List[UInt8]
        if is_init:
            dg = self._build_initial_response(
                slot, frames=frames, pad_to=_MIN_INITIAL_DATAGRAM
            )
        else:
            dg = self._build_handshake_response(slot, frames=frames)
        if len(dg) == 0:
            return
        _ = self.send_to(Span[UInt8, _](dg), self.peer_addrs[slot].copy())
        self.connections[slot].amp_tx += len(dg)

    def _retransmit_lost(mut self, slot: Int) raises:
        if slot < 0 or slot >= len(self.loss):
            return
        if slot >= len(self.peer_addrs):
            return
        var peer = self.peer_addrs[slot]
        var lost = self.loss[slot].detect_lost(_monotonic_ms())
        for i in range(len(lost)):
            self._resend(slot, lost[i], peer)

    def _resend(
        mut self, slot: Int, frames: List[UInt8], peer: SocketAddr
    ) raises:
        """Re-send a lost packet's frames under fresh packet numbers, split to the current path size.
        """
        if len(frames) == 0:
            return
        var parts = split_frames(
            Span[UInt8, _](frames), self.connections[slot].pmtu.current - 64
        )
        for i in range(len(parts)):
            var dg = self._build_1rtt_response(
                slot, parts[i].copy(), ack_eliciting=True
            )
            if len(dg) > 0:
                _ = self.send_to(Span[UInt8, _](dg), peer)

    def _cancel_pto_timer(mut self, slot: Int) raises:
        if slot < 0 or slot >= len(self.connections):
            return
        var old_id = self.connections[slot].pto_timer_id
        if old_id != UInt64(0):
            _ = self.timer_wheel.cancel(old_id)
            self.connections[slot].pto_timer_id = UInt64(0)

    def _rearm_pto_timer(mut self, slot: Int) raises:
        if slot < 0 or slot >= len(self.connections):
            return
        if slot >= len(self.loss):
            return
        self._cancel_pto_timer(slot)
        var deadline = self.loss[slot].pto_deadline()
        var lt = self.loss[slot].loss_deadline()
        if lt != 0 and (deadline == 0 or lt < deadline):
            deadline = lt
        if slot < len(self.loss_hs):
            var di = self.loss_init[slot].pto_deadline()
            var dh = self.loss_hs[slot].pto_deadline()
            if di != 0 and (deadline == 0 or di < deadline):
                deadline = di
            if dh != 0 and (deadline == 0 or dh < deadline):
                deadline = dh
        if deadline == UInt64(0):
            return
        var now = self._now_ms()
        var after_ms = 1 if deadline <= now else Int(deadline - now)
        var token = encode_timer_token(TIMER_KIND_PTO, slot)
        self.connections[slot].pto_timer_id = self.timer_wheel.schedule(
            after_ms=after_ms, token=token
        )

    def _reclaim_slot(mut self, slot: Int) raises:
        """Retire a dead slot's CIDs, cancel its timers, free its rustls session and streaming sources, and put the slot on
        """
        if slot < 0 or slot >= len(self.connections):
            return
        if slot < len(self.slot_free) and self.slot_free[slot]:
            return
        self._retire_slot_cids(slot)
        if self.connections[slot].idle_timer_id != UInt64(0):
            _ = self.timer_wheel.cancel(self.connections[slot].idle_timer_id)
            self.connections[slot].idle_timer_id = UInt64(0)
        self._cancel_pto_timer(slot)
        if slot < len(self.tls_sessions):
            var h = self.tls_sessions[slot].handle
            if h != 0:
                self.tls_acceptor.free_session(h)
                self.tls_sessions[slot] = _SessionSlot(handle=0)
        for entry in self.connections[slot].h3_tx.items():
            if entry.value.src_addr != 0:
                Pool[ChunkSourceBox].free(entry.value.src_addr)
                self._open_sources -= 1
        self.connections[slot].h3_tx = Dict[Int, _StreamTx]()
        if slot < len(self.slot_free):
            self.slot_free[slot] = True
        self.free_slots.append(slot)

    def _retire_slot_cids(mut self, slot: Int) raises:
        if slot < 0 or slot >= len(self.connections):
            return
        for entry in self.connections[slot].issued_cids.items():
            self.cid_table.retire(entry.value)
        self.cid_table.retire(CidKey(self.connections[slot].local_cid))
        self.cid_table.retire(CidKey(self.connections[slot].initial_dcid))

    def close(mut self):
        """Close the underlying UDP socket."""
        self._socket.close()


def _copy(s: Span[UInt8, _]) -> List[UInt8]:
    var out = List[UInt8](capacity=len(s))
    out.extend(s)
    return out^


def _queue_prefix(q: List[UInt8], max_bytes: Int) -> List[UInt8]:
    """The first ``max_bytes`` of ``q`` (all of it when ``max_bytes`` is 0 or larger than ``q``).
    """
    var n = len(q) if max_bytes <= 0 or max_bytes > len(q) else max_bytes
    return _copy(Span[UInt8, _](q)[:n])


def _queue_rest(q: List[UInt8], sent: Int) -> List[UInt8]:
    if sent >= len(q):
        return List[UInt8]()
    return _copy(Span[UInt8, _](q)[sent:])


def _is_quic_v1(datagram: Span[UInt8, _]) -> Bool:
    """Whether a long-header datagram carries QUIC version 1 (the version field is bytes 1..4, RFC 8999 sec 5.1).
    """
    return (
        datagram[1] == 0
        and datagram[2] == 0
        and datagram[3] == 0
        and datagram[4] == 1
    )
