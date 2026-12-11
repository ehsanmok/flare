"""``flare.quic.client`` -- QUIC v1 client connection driver.

The client-role mirror of :class:`flare.quic.server.QuicListener`'s
per-connection path, collapsed to a single connection over one
connected UDP flow. It reuses every codec the server reuses --
packet headers (:mod:`flare.quic.packet`), frames
(:mod:`flare.quic.frame`), the sans-I/O state machine
(:class:`flare.quic.state.Connection`), Initial-level AEAD
(:func:`flare.quic.protection.protect_initial_packet` /
``unprotect_initial_packet``), and the rustls QUIC session for
Handshake / 1-RTT protection -- and only adds the client-role
bits: a client-chosen Initial DCID, the ClientHello first flight,
client-direction Initial secrets (``is_server=False``), and the
client packet-number spaces.

## Handshake flow (RFC 9001 §4 + RFC 9000 §7)

1. :meth:`QuicClientConnection.start` picks a random Initial DCID
   (the value both ends derive Initial secrets from, RFC 9001
   §5.2) and a client Source CID, builds a
   :class:`flare.tls.rustls_quic.RustlsQuicSession` via the
   connector, drains the ClientHello, and emits the first Initial
   packet padded to >= 1200 bytes (RFC 9000 §14.1).
2. :meth:`poll` drains the inbound socket queue: the server's
   Initial (ServerHello) decrypts off the Initial secret; its
   Handshake flight (EncryptedExtensions / Certificate /
   CertificateVerify / Finished) decrypts through the rustls
   session. Inbound CRYPTO feeds rustls; outbound CRYPTO (the
   client Finished) drains back out and ships in a Handshake
   packet. ACKs are emitted per packet-number space.
3. Once rustls reports the handshake complete and installs 1-RTT
   keys, the connection is ESTABLISHED and the H3 layer
   drives request / response STREAM frames through
   :meth:`send_stream` / :meth:`poll`.

## Scope / ceilings

This driver targets the common single-path, low-loss case the
HTTP/3 client needs:

- Minimal PTO-driven retransmission for the 1-RTT (request) path
  via :mod:`flare.quic._loss_recovery`: ack-eliciting 1-RTT packets
  are tracked, retired as ACKs arrive, and retransmitted on a probe
  timeout. This is not the full RFC 9002 implementation -- it omits
  ACK-based loss detection, an RTT estimator + congestion control, and
  handshake-level (Initial / Handshake CRYPTO) + server-side
  response retransmit. Those are tracked as a loss-recovery
  follow-up. During the handshake a dropped Finished is still
  recovered by the peer re-driving our flight.
- STREAM sends are fragmented into path-MTU-sized packets. The caller
  pumps the connection when peer flow-control credit is exhausted.
- The server's advertised transport parameters are decoded once the
  handshake completes (:meth:`QuicClientConnection._apply_peer_transport_
  params`): the client clamps its egress datagram size to the peer's
  ``max_udp_payload_size`` and gates STREAM sends on the peer's
  per-stream / connection flow-control limits, including subsequent
  MAX_DATA / MAX_STREAM_DATA updates.

References:
- RFC 9000 §7 "Cryptographic and Transport Handshake".
- RFC 9001 §4-§5 "Packet Protection" + "Initial secrets".
- RFC 9000 §14.1 "Initial datagram size" (>= 1200 bytes).
"""

# TODO(2026-12-31, track-quic-client): this module is dominated by the single
# ``QuicClientConnection`` struct (handshake drive + 1-RTT egress + loss
# recovery + 0-RTT EarlyData + migration). Mojo cannot split one struct's
# methods across files, so the file sits over the 1000-line Pass-B cap.
# Planned decomposition tracks the same struct-method-split language support
# as the listener. Allowlisted in tests/tools/check_reactor_size.sh until then.
from std.collections import Dict, List, Optional
from std.memory import Pointer
from std.collections.span import Span
from std.os import getenv

from ..net.address import IpAddr, SocketAddr
from ..udp import UdpSocket
from ..udp.batch import BatchReceiver, udp_batch_supported
from .crypto import QuicAead
from .frame import (
    AckFrame,
    ConnectionCloseFrame,
    CryptoFrame,
    DatagramFrame,
    EcnCounts,
    PathChallengeFrame,
    PathResponseFrame,
    RetireConnectionIdFrame,
    StreamFrame,
    ResetStreamFrame,
    StopSendingFrame,
    MaxDataFrame,
    MaxStreamDataFrame,
    encode_reset_stream,
    encode_stop_sending,
    encode_max_data,
    encode_max_stream_data,
    encode_ack,
    encode_connection_close,
    encode_crypto,
    encode_datagram,
    encode_path_challenge,
    encode_path_response,
    encode_ping,
    encode_retire_connection_id,
    encode_stream,
)
from ._ecn import EcnValidator
from ._pmtud import PmtuDiscovery, split_frames
from .packet import (
    ConnectionId,
    LongHeader,
    PACKET_TYPE_HANDSHAKE,
    PACKET_TYPE_INITIAL,
    PACKET_TYPE_RETRY,
    PACKET_TYPE_ZERO_RTT,
    QUIC_VERSION_1,
    encode_long_header,
    encode_short_header,
    packet_number_length,
    parse_initial_extras,
    parse_long_header,
    parse_short_header,
)
from .retry import verify_retry_integrity
from .protection import (
    decode_packet_number,
    protect_initial_packet,
    unprotect_initial_packet,
)
from .state import (
    MIN_ACK_DELAY_US,
    ack_due,
    note_ack_eliciting,
    note_ack_sent,
    CONN_STATE_CLOSED,
    CONN_STATE_CLOSING,
    CONN_STATE_DRAINING,
    CONN_STATE_ESTABLISHED,
    Connection,
    ConnectionEvents,
    empty_events,
    handle_frame_buf,
    is_idle_timeout_expired,
    new_connection,
    new_stream,
    STREAM_STATE_RESET_SENT,
)
from .transport_params import (
    DEFAULT_MAX_UDP_PAYLOAD_SIZE,
    PeerSendLimits,
    check_server_transport_params,
    decode_transport_parameters,
    derive_peer_send_limits,
    empty_transport_parameters,
    encode_transport_parameters,
)
from .varint import decode_varint, encode_varint
from ._loss_recovery import LossRecovery
from ._server_support import (
    _CryptoReasm,
    _effective_idle_ms,
    _ack_from_ranges,
    _ack_record,
    _inbound_level_for_datagram,
    _monotonic_ms,
)
from ..tls.rustls_quic import (
    QuicEncryptionLevel,
    RustlsQuicConnector,
    RustlsQuicSession,
)


# Plaintext padding floor for the ClientHello-carrying Initial so
# the protected datagram clears the RFC 9000 §14.1 1200-byte
# minimum. 1162 plaintext bytes plus the long header (~26 bytes)
# and the 16-byte AEAD tag exceed 1200 comfortably for any 8-byte
# CID pair; PADDING frames are the all-zero 0x00 byte (RFC 9000
# §19.1) so we just append zeros.
comptime _INITIAL_PAD_FLOOR: Int = 1162

# Cap on datagrams drained per :meth:`poll`. One blocking recv
# followed by this many non-blocking drains lets a single poll
# consume the server's whole flight (separate Initial + Handshake
# datagrams) before the caller acts on the surfaced events.
comptime _POLL_BATCH: Int = 16

comptime _AEAD_TAG_LEN: Int = 16


def _random_cid(n: Int) raises -> ConnectionId:
    """Return a fresh random Connection ID of ``n`` bytes.

    Drawn from the OS CSPRNG: a guessable CID lets an off-path
    attacker spoof packets (RFC 9000 sec 5.1). The old clock-derived
    fallback for a failed ``/dev/urandom`` read is gone; this raises.
    """
    from flare.crypto.random import random_bytes

    return ConnectionId(bytes=random_bytes(n))


def _encode_client_transport_params(
    scid: ConnectionId,
    max_idle_timeout_ms: UInt64,
    initial_max_data: UInt64,
    max_datagram_frame_size: UInt64 = 0,
    max_udp_payload_size: Int = 1452,
) raises -> List[UInt8]:
    """Encode the client's QUIC transport parameters (RFC 9000
    §18) for the ClientHello ``quic_transport_parameters``
    extension.

    The client advertises its own Source CID (mandatory per
    RFC 9000 §7.3 -- a handshake whose params omit the source CID
    is rejected), the connection-level + per-stream flow-control
    windows, and a generous stream count so the response side
    never blocks. ``original_destination_connection_id`` and the
    ``retry_source_connection_id`` are server-only and omitted.
    """
    var tp = empty_transport_parameters()
    tp.initial_source_connection_id = scid.bytes.copy()
    tp.max_idle_timeout = Optional(max_idle_timeout_ms)
    tp.initial_max_data = Optional(initial_max_data)
    tp.initial_max_stream_data_bidi_local = Optional(initial_max_data)
    tp.initial_max_stream_data_bidi_remote = Optional(initial_max_data)
    tp.initial_max_stream_data_uni = Optional(initial_max_data)
    tp.initial_max_streams_bidi = Optional(_CLIENT_MAX_STREAMS)
    tp.initial_max_streams_uni = Optional(_CLIENT_MAX_STREAMS)
    tp.active_connection_id_limit = Optional(UInt64(2))
    tp.max_udp_payload_size = Optional(UInt64(max_udp_payload_size))
    tp.min_ack_delay = Optional(MIN_ACK_DELAY_US)
    if max_datagram_frame_size > 0:
        tp.max_datagram_frame_size = Optional(max_datagram_frame_size)
    return encode_transport_parameters(tp)


comptime _CLIENT_MAX_STREAMS: UInt64 = UInt64(16)
"""``initial_max_streams_bidi`` / ``_uni`` the client advertises."""


struct _EarlySend(Copyable):
    """One application STREAM send made at 0-RTT (EarlyData).

    Buffered so the flight can be replayed at 1-RTT if the server
    rejects early data (RFC 9001 sec 4.6 -- a client that sent 0-RTT
    data the server did not accept retransmits it once the handshake
    completes). Records the exact ``(stream_id, data, fin)`` so the
    replay reproduces byte-identical STREAM frames on the same stream.
    """

    var stream_id: UInt64
    var data: List[UInt8]
    var fin: Bool

    def __init__(out self, stream_id: UInt64, var data: List[UInt8], fin: Bool):
        self.stream_id = stream_id
        self.data = data^
        self.fin = fin


struct QuicClientConnection(Movable):
    """A single client-role QUIC connection over a connected UDP flow.

    Owns the UDP socket, the rustls client session, and the
    sans-I/O :class:`flare.quic.state.Connection`. Construct via
    :meth:`start` (non-blocking: sends the first Initial) or
    :meth:`connect` (blocks until the handshake completes). After
    the handshake the H3 layer drives streams via
    :meth:`open_bidi_stream`, :meth:`send_stream`, and :meth:`poll`.
    """

    var conn: Connection
    """Sans-I/O connection state: per-stream + flow-control
    bookkeeping, reused unchanged from the server path."""

    var session: RustlsQuicSession
    """The rustls client session: drives the TLS 1.3 handshake inside
    CRYPTO frames and holds the Handshake / 1-RTT AEAD keys."""

    var sock: UdpSocket
    var peer: SocketAddr

    var initial_dcid: ConnectionId
    """Client-chosen Destination CID placed on the first Initial.
    Both ends derive Initial secrets from this value (RFC 9001
    §5.2); it is the AEAD ``dcid`` for every Initial packet
    regardless of any later CID change."""

    var first_dcid: ConnectionId
    """The DCID of our very first Initial, before any Retry. The
    server must echo it as ``original_destination_connection_id``."""
    var retry_scid: List[UInt8]
    """Source CID of the Retry we followed, empty if none."""
    var server_scid: List[UInt8]
    """Source CID of the server's first Initial; the server must echo
    it as ``initial_source_connection_id``."""

    var dcid: ConnectionId
    """Outbound Destination CID for routing. Starts equal to
    :attr:`initial_dcid`; switches to the server's Source CID once
    the first server long-header packet is parsed (RFC 9000 §7.2)."""

    var scid: ConnectionId
    """Client Source CID -- our own identity. Its length is the
    pinned DCID length for parsing inbound short-header 1-RTT
    packets (RFC 9000 §17.3)."""

    var aead_choice: Int
    var max_udp_payload_size: Int

    var tx_initial_pn: UInt64
    var tx_initial_offset: UInt64
    var tx_handshake_pn: UInt64
    var tx_handshake_offset: UInt64
    var tx_1rtt_pn: UInt64
    var key_phase: Bool
    """1-RTT key phase bit we send; flips on every key update
    (RFC 9001 sec 6)."""

    var tx_initial_crypto: List[UInt8]
    """Outbound Initial-level CRYPTO awaiting egress (the
    ClientHello before it is first sent; empty afterwards)."""
    var tx_handshake_crypto: List[UInt8]
    """Outbound Handshake-level CRYPTO (the client Finished)."""
    var tx_1rtt_crypto: List[UInt8]
    """Outbound 1-RTT-level CRYPTO (rare client post-handshake
    messages)."""

    var rx_initial_ranges: List[UInt64]
    var rx_handshake_ranges: List[UInt64]
    var rx_1rtt_ranges: List[UInt64]
    var rx_initial_ack_pending: Bool
    var rx_handshake_ack_pending: Bool
    var rx_1rtt_ack_pending: Bool
    var rx_initial_largest: UInt64
    var rx_handshake_largest: UInt64
    var rx_1rtt_largest: UInt64

    var reasm: _CryptoReasm
    var have_hs_keys: Bool
    var have_1rtt_keys: Bool
    var got_server_cid: Bool
    var established: Bool

    var retry_token: List[UInt8]
    """Address-validation token from an inbound Retry (RFC 9000 sec 8.1),
    echoed on every subsequent Initial. Empty until a Retry arrives."""
    var retried: Bool
    """True once a Retry has been consumed; further Retries are ignored
    (RFC 9000 sec 17.2.5.2)."""
    var first_initial_crypto: List[UInt8]
    """Cached ClientHello CRYPTO so the Initial can be re-sent verbatim
    (with the token + new Initial keys) after a Retry."""

    var next_bidi_stream: UInt64
    """Next client-initiated bidirectional stream id to hand out
    (RFC 9000 §2.1: client bidi ids are 0, 4, 8, ...)."""
    var next_uni_stream: UInt64
    """Next client-initiated unidirectional stream id to hand out
    (RFC 9000 §2.1: client uni ids are 2, 6, 10, ...). H3 opens
    three of these per connection: control + QPACK encoder/decoder.
    """
    var send_offsets: Dict[UInt64, UInt64]
    """Per-stream cumulative send offset for outbound STREAM
    frames."""
    var _loss: LossRecovery
    """Minimal PTO loss recovery (RFC 9002 §6.2) for ack-eliciting
    1-RTT packets: retransmits unacked request frames on a probe
    timeout. See :mod:`flare.quic._loss_recovery`."""
    var enable_0rtt: Bool
    """Opt-in TLS session resumption / 0-RTT (RFC 9001 §4.6). Off by
    default so the standard path is byte-for-byte unchanged. When the
    same :class:`RustlsQuicConnector` is reused for a later connection
    to a server that issued a 0-RTT-capable ticket, rustls resumes the
    session and (in-process only -- rustls 0.23 has no cross-process
    ticket export) exposes early keys."""
    var _early_keys_ready: Bool
    """Whether rustls installed 0-RTT (EarlyData) keys for this
    connection -- True only on a resumed connection whose ticket
    allowed early data. See :meth:`early_data_ready`."""
    var _early_flight: List[_EarlySend]
    """Application STREAM sends emitted at 0-RTT (via
    :meth:`send_stream_early`), retained so :meth:`finish_early_data`
    can replay them at 1-RTT if the server rejects early data. Empty on
    a non-0-RTT connection."""
    var _rx: Optional[BatchReceiver]
    """recvmmsg receiver (Linux): it also delivers each datagram's ECN
    codepoint."""
    var _rx_ecn: Int
    var ecn_rx: List[UInt64]
    """ECT(0), ECT(1) and CE counts of 1-RTT packets received, reported
    in ACK_ECN frames (RFC 9000 sec 13.4.1)."""
    var _ecn_tx: EcnValidator
    var _ecn_mark: Bool
    """Sent packets are marked ECT(0), until the server's counts fail
    validation or never come (RFC 9000 sec 13.4.2)."""
    var _pmtu: PmtuDiscovery
    """Datagram size validated on the path (RFC 9000 sec 14.3); sends
    fill to it, :attr:`max_udp_payload_size` is the receive size."""
    var _peer_limits: PeerSendLimits
    """The server's send-constraining transport parameters, decoded once
    the handshake completes (see :meth:`_apply_peer_transport_params`).
    Until then the generous local defaults stand."""
    var _peer_limits_known: Bool
    """Whether :attr:`_peer_limits` has been populated from the peer's
    decoded ``quic_transport_parameters`` (one-shot, post-handshake)."""
    var _conn_send_total: UInt64
    """Cumulative application STREAM bytes sent on this connection, gated
    against the peer's connection-level ``initial_max_data`` once known
    (RFC 9000 §4.1 connection flow control)."""
    var _idle_local_ms: UInt64
    """Our ``max_idle_timeout`` (ms); 0 means none advertised."""
    var _idle_peer_ms: UInt64
    """The server's ``max_idle_timeout`` (ms) once its transport
    parameters are read; 0 until then or when it advertises none."""
    var _idle_sent_since_rx: Bool
    """Whether an ack-eliciting packet was sent since the last packet that
    was received and processed; only the first such send restarts the idle
    timer (RFC 9000 sec 10.1)."""

    def __init__(
        out self,
        var conn: Connection,
        var session: RustlsQuicSession,
        var sock: UdpSocket,
        peer: SocketAddr,
        var initial_dcid: ConnectionId,
        var scid: ConnectionId,
        aead_choice: Int,
        max_udp_payload_size: Int,
    ):
        self.conn = conn^
        # RFC 9000 sec 4.6 / 19: stream frames are checked against the
        # stream limits this client advertises.
        self.conn.check_stream_ids = True
        self.conn.adv_max_streams_bidi = _CLIENT_MAX_STREAMS
        self.conn.adv_max_streams_uni = _CLIENT_MAX_STREAMS
        self.session = session^
        self.sock = sock^
        self.peer = peer
        self.dcid = initial_dcid.copy()
        self.first_dcid = initial_dcid.copy()
        self.retry_scid = List[UInt8]()
        self.server_scid = List[UInt8]()
        self.initial_dcid = initial_dcid^
        self.scid = scid^
        self.aead_choice = aead_choice
        self.max_udp_payload_size = max_udp_payload_size
        self.tx_initial_pn = UInt64(0)
        self.tx_initial_offset = UInt64(0)
        self.tx_handshake_pn = UInt64(0)
        self.tx_handshake_offset = UInt64(0)
        self.tx_1rtt_pn = UInt64(0)
        self.key_phase = False
        self.tx_initial_crypto = List[UInt8]()
        self.tx_handshake_crypto = List[UInt8]()
        self.tx_1rtt_crypto = List[UInt8]()
        self.rx_initial_ranges = List[UInt64]()
        self.rx_handshake_ranges = List[UInt64]()
        self.rx_1rtt_ranges = List[UInt64]()
        self.rx_initial_ack_pending = False
        self.rx_handshake_ack_pending = False
        self.rx_1rtt_ack_pending = False
        self.rx_initial_largest = UInt64(0)
        self.rx_handshake_largest = UInt64(0)
        self.rx_1rtt_largest = UInt64(0)
        self.reasm = _CryptoReasm()
        self.have_hs_keys = False
        self.have_1rtt_keys = False
        self.got_server_cid = False
        self.established = False
        self.retry_token = List[UInt8]()
        self.retried = False
        self.first_initial_crypto = List[UInt8]()
        self.next_bidi_stream = UInt64(0)
        self.next_uni_stream = UInt64(2)
        self.send_offsets = Dict[UInt64, UInt64]()
        self._loss = LossRecovery()
        self.enable_0rtt = False
        self._early_keys_ready = False
        self._early_flight = List[_EarlySend]()
        self._peer_limits = PeerSendLimits(
            max_data=UInt64(0),
            max_stream_data_bidi_remote=UInt64(0),
            max_stream_data_uni=UInt64(0),
            max_udp_payload_size=DEFAULT_MAX_UDP_PAYLOAD_SIZE,
            max_datagram_frame_size=UInt64(0),
            max_streams_bidi=UInt64(0),
            max_streams_uni=UInt64(0),
        )
        self._peer_limits_known = False
        self._pmtu = PmtuDiscovery()
        self._rx = None
        self._rx_ecn = 0
        self.ecn_rx = List[UInt64](length=3, fill=0)
        self._ecn_tx = EcnValidator()
        self._ecn_mark = False
        self._conn_send_total = UInt64(0)
        self._idle_local_ms = self.conn.idle_timeout_us // UInt64(1_000)
        self._idle_peer_ms = UInt64(0)
        self._idle_sent_since_rx = False
        # The idle period starts when the connection does (the first
        # Initial is an ack-eliciting send).
        self.conn.last_activity_us = _monotonic_ms() * UInt64(1_000)

    @staticmethod
    def start(
        peer: SocketAddr,
        connector: RustlsQuicConnector,
        server_name: String,
        max_idle_timeout_ms: UInt64 = UInt64(30_000),
        initial_max_data: UInt64 = UInt64(1 << 20),
        max_udp_payload_size: Int = 1452,
        aead_choice: Int = QuicAead.AES_128_GCM,
        enable_0rtt: Bool = False,
        max_datagram_frame_size: UInt64 = 0,
        token: List[UInt8] = List[UInt8](),
        ecn: Bool = True,
    ) raises -> QuicClientConnection:
        """Open a client connection and emit the first Initial
        (ClientHello) packet without blocking on the response.

        Picks the Initial DCID + client SCID, builds the rustls
        client session with the encoded client transport
        parameters, drains the ClientHello, and ships the padded
        Initial datagram. Drive the handshake to completion with
        :meth:`poll` (or use :meth:`connect` for the blocking
        convenience).

        ``max_datagram_frame_size`` > 0 accepts DATAGRAM frames up to
        that size (RFC 9221); they arrive in ``poll``'s
        ``events.datagrams``. ``token`` is an earlier connection's
        :meth:`address_token` for the same server, which spares a Retry
        round trip (RFC 9000 sec 8.1.3). ``ecn`` marks packets ECT(0) and
        reports the server's marks (RFC 9000 sec 13.4; Linux).
        """
        var initial_dcid = _random_cid(8)
        var scid = _random_cid(8)
        var tp = _encode_client_transport_params(
            scid,
            max_idle_timeout_ms,
            initial_max_data,
            max_datagram_frame_size,
            max_udp_payload_size,
        )
        var session = connector.connect(server_name, tp)
        # Bind an ephemeral local UDP port; the peer address is
        # carried explicitly on every send_to so a plain bound
        # socket (no connect(2)) is enough.
        var local = SocketAddr(IpAddr.parse("0.0.0.0"), UInt16(0))
        var sock = UdpSocket.bind(local)
        var pmtu_probing = sock.try_set_dont_fragment() and (
            getenv("FLARE_QUIC_NO_DF", "0") != "1"
        )
        var conn = new_connection(
            max_idle_timeout_ms * UInt64(1_000), initial_max_data
        )
        conn.max_datagram_recv = max_datagram_frame_size
        var self = QuicClientConnection(
            conn^,
            session^,
            sock^,
            peer,
            initial_dcid^,
            scid^,
            aead_choice,
            max_udp_payload_size,
        )
        self.enable_0rtt = enable_0rtt
        self.retry_token = token.copy()
        self._pmtu.set_probing(pmtu_probing)
        if ecn and udp_batch_supported():
            self.sock.set_ecn(2)
            self._ecn_mark = True
            self._rx = BatchReceiver(
                capacity=_POLL_BATCH, max_payload=max_udp_payload_size
            )
        self._send_first_initial()
        if enable_0rtt:
            # On a resumed connection (same connector reused, server
            # issued a 0-RTT-capable ticket) rustls exposes the
            # EarlyData keys once the ClientHello is written (the
            # first_initial drain above); capture them so a later send
            # can ride 0-RTT when the server driver pumps early-data
            # packets (tracked follow-up). A fresh connection returns
            # no early keys -- a harmless no-op.
            self._early_keys_ready = self.session.install_early_keys()
        return self^

    @staticmethod
    def connect(
        peer: SocketAddr,
        connector: RustlsQuicConnector,
        server_name: String,
        handshake_timeout_ms: Int = 5_000,
        max_idle_timeout_ms: UInt64 = UInt64(30_000),
        initial_max_data: UInt64 = UInt64(1 << 20),
        max_udp_payload_size: Int = 1452,
        aead_choice: Int = QuicAead.AES_128_GCM,
        enable_0rtt: Bool = False,
        max_datagram_frame_size: UInt64 = 0,
        token: List[UInt8] = List[UInt8](),
        ecn: Bool = True,
    ) raises -> QuicClientConnection:
        """Open a client connection and block until the QUIC + TLS
        handshake completes (or ``handshake_timeout_ms`` elapses).

        Raises on timeout. On return the connection is
        ESTABLISHED and ready for :meth:`send_stream`.

        ``enable_0rtt`` opts into session resumption (RFC 9001 §4.6):
        reuse the same :class:`RustlsQuicConnector` across connections
        so a later one resumes the cached session. Off by default.
        """
        var self = QuicClientConnection.start(
            peer,
            connector,
            server_name,
            max_idle_timeout_ms,
            initial_max_data,
            max_udp_payload_size,
            aead_choice,
            enable_0rtt,
            max_datagram_frame_size,
            token,
            ecn,
        )
        var deadline = _monotonic_ms() + UInt64(handshake_timeout_ms)
        while not self.established:
            if _monotonic_ms() > deadline:
                raise Error(
                    "quic client: handshake timed out after "
                    + String(handshake_timeout_ms)
                    + " ms"
                )
            _ = self.poll(timeout_ms=100)
        return self^

    # ── First flight ────────────────────────────────────────────────

    def _send_first_initial(mut self) raises:
        """Drain the ClientHello from rustls and emit the padded
        first Initial datagram (RFC 9000 §14.1)."""
        var ch = self.session.take_crypto(QuicEncryptionLevel.INITIAL)
        if len(ch) == 0:
            raise Error(
                "quic client: rustls produced no ClientHello on connect"
            )
        # Cache the ClientHello so a Retry can re-send it verbatim (with
        # the token + Retry-derived Initial keys).
        self.first_initial_crypto = ch.copy()
        var dg = self._build_initial(ch, pad=True, with_ack=False)
        _ = self.sock.send_to(Span[UInt8, _](dg), self.peer)
        self.tx_initial_offset += UInt64(len(ch))

    # ── Poll loop ───────────────────────────────────────────────────

    def poll(mut self, timeout_ms: Int = 100) raises -> ConnectionEvents:
        """Receive a burst of inbound datagrams, advance the
        handshake / stream state, flush pending ACKs + CRYPTO, and
        return the per-call :class:`ConnectionEvents`.

        Blocks up to ``timeout_ms`` for the first datagram, then
        drains the rest of the socket queue non-blocking (up to
        :data:`_POLL_BATCH`) so one poll consumes a whole server
        flight. Returns empty events on a clean timeout.
        """
        var events = empty_events()
        var wait = timeout_ms
        if self.rx_1rtt_ack_pending and self.conn.ack_freq_set:
            # Wake for a held-back ACK's deadline.
            var due = self.conn.ack_first_us + self.conn.ack_max_delay_us
            var now = _monotonic_ms() * UInt64(1000)
            wait = min(wait, Int((due - min(due, now)) // 1000) + 1)
        self.sock.set_recv_timeout(wait)
        if self._rx:
            var n = self._rx.value().recv(self.sock.fd(), wait=True)
            if n == 0:
                self._drain_egress()
                self._check_pto()
                self._check_idle(events)
                return events^
            for i in range(n):
                self._rx_ecn = self._rx.value().ecn(i)
                self._process_datagram(self._rx.value().message(i), events)
            self._rx_ecn = 0
            self._after_receive(events)
            return events^
        var buf = List[UInt8]()
        buf.resize(self.max_udp_payload_size, 0)
        var got: Int
        try:
            var pair = self.sock.recv_from(Span[UInt8, _](buf))
            got = pair[0]
        except e:
            var msg = String(e)
            if msg.startswith("Timeout") or msg.startswith("recvfrom"):
                self._drain_egress()
                self._check_pto()
                self._check_idle(events)
                return events^
            raise e^
        if got > 0:
            self._process_datagram(Span[UInt8, _](buf[:got]), events)
        for _ in range(_POLL_BATCH - 1):
            var nb_got: Int
            try:
                var nb = self.sock.try_recv_from(Span[UInt8, _](buf))
                nb_got = nb[0]
            except:
                break
            if nb_got <= 0:
                break
            self._process_datagram(Span[UInt8, _](buf[:nb_got]), events)
        self._after_receive(events)
        return events^

    def _after_receive(mut self, mut events: ConnectionEvents) raises:
        """Everything a poll does once a burst has been processed."""
        self._flush_migration(events)
        if len(events.acked_ranges) > 0:
            var prev_largest = self._loss.largest_acked
            var had_largest = self._loss.has_largest_acked
            var now = _monotonic_ms()
            _ = self._loss.on_ack_ranges(
                events.acked_ranges, now, self.tx_1rtt_pn
            )
            self._pmtu.on_acked(events.acked_ranges)
            if self._ecn_mark:
                # Only an ACK that moves the largest acknowledged is
                # checked (RFC 9000 sec 13.4.2.1).
                var advanced = (
                    not had_largest or self._loss.largest_acked > prev_largest
                )
                if self._ecn_tx.on_ack(
                    self._loss.last_newly_acked if advanced else 0,
                    events.ack_ecn,
                ):
                    self._loss.cc.on_congestion_event(
                        self._loss.last_acked_sent_ms, now
                    )
                if not self._ecn_tx.ok:
                    self._stop_marking()
            self._retransmit_lost()
        self._drain_egress()
        self._check_pto()
        self._probe_pmtu()
        if self.session.is_handshake_complete() and self.have_1rtt_keys:
            self.established = True
            if not self._peer_limits_known:
                self._apply_peer_transport_params()
                self._check_peer_cids()
        self._check_idle(events)

    def _stop_marking(mut self):
        self._ecn_mark = False
        try:
            self.sock.set_ecn(0)
        except:
            pass

    def _check_idle(mut self, mut events: ConnectionEvents):
        """RFC 9000 sec 10.1: silently close the connection once it has
        been idle for the effective timeout -- the minimum of the two
        advertised ``max_idle_timeout`` values, at least three PTOs, and
        none when both are 0. ``conn.last_activity_us`` moves when a packet
        is processed (``_dispatch_frames``) and on the first ack-eliciting
        send after one (:meth:`_note_ack_eliciting_send`). Reports the
        close through ``events.connection_closed`` once."""
        if self.conn.state == CONN_STATE_CLOSED:
            return
        var eff = _effective_idle_ms(
            self._idle_local_ms,
            self._idle_peer_ms,
            self._loss.pto_interval_ms(),
        )
        self.conn.idle_timeout_us = eff * UInt64(1_000)
        if is_idle_timeout_expired(self.conn, _monotonic_ms() * UInt64(1_000)):
            self.conn.state = CONN_STATE_CLOSED
            self.established = False
            events.connection_closed = True

    def _note_ack_eliciting_send(mut self):
        """The first ack-eliciting packet sent after a processed one
        restarts the idle timer; later sends in the same period do not
        (RFC 9000 sec 10.1)."""
        if not self._idle_sent_since_rx:
            self._idle_sent_since_rx = True
            self.conn.last_activity_us = _monotonic_ms() * UInt64(1_000)

    def _apply_peer_transport_params(mut self):
        """Decode the server's ``quic_transport_parameters`` (surfaced by
        rustls after the handshake flight) and apply its send-side
        limits, once.

        Caps path-MTU probing at the peer's advertised receive maximum so
        we never emit a datagram the server would drop (RFC 9000 §18.2 --
        the decoder already enforces the 1200-byte floor). The flow-control limits land in :attr:`_peer_limits` for
        :meth:`send_stream` to honour. Best-effort: a missing / malformed
        extension (or the NULL-session test path) leaves the generous
        local defaults in place."""
        var raw: List[UInt8]
        try:
            raw = self.session.peer_transport_params()
        except:
            return
        if len(raw) == 0:
            return
        try:
            var tp = decode_transport_parameters(Span[UInt8, _](raw))
            self._peer_limits = derive_peer_send_limits(tp)
            self._peer_limits_known = True
            if Bool(tp.max_idle_timeout):
                self._idle_peer_ms = tp.max_idle_timeout.value()
            self.conn.max_data_send = self._peer_limits.max_data
            self._pmtu.set_ceiling(
                min(
                    self.max_udp_payload_size,
                    Int(self._peer_limits.max_udp_payload_size),
                )
            )
        except:
            # Malformed peer params: keep defaults rather than fail the
            # established connection (the handshake already succeeded).
            pass

    def _check_peer_cids(mut self) raises:
        """RFC 9000 sec 7.3: the server's transport parameters must name
        the CIDs this handshake actually used, or a middlebox that
        rewrote them goes undetected. The client never checked, which is
        also why the server's wrong ODCID after a Retry went unnoticed
        in flare's own tests. A missing extension (the NULL-session test
        path) is skipped, like the limits in
        :meth:`_apply_peer_transport_params`."""
        var raw: List[UInt8]
        try:
            raw = self.session.peer_transport_params()
        except:
            return
        if len(raw) == 0:
            return
        try:
            check_server_transport_params(
                Span[UInt8, _](raw),
                self.first_dcid.bytes,
                self.server_scid,
                self.retried,
                self.retry_scid,
            )
        except e:
            self.established = False
            raise e^

    def _retransmit_lost(mut self) raises:
        """Retransmit frames from packets the ACK-based loss detector
        (RFC 9002 section 6.1) just declared lost: each lost packet's
        frames ride a fresh 1-RTT packet (frames are retransmitted,
        packet numbers are not reused). A no-op until 1-RTT keys exist
        or when nothing is lost."""
        if not self.have_1rtt_keys:
            return
        var lost = self._loss.detect_lost(_monotonic_ms())
        for i in range(len(lost)):
            self._resend(lost[i])

    def _check_pto(mut self) raises:
        """Fire the PTO if the probe timer has elapsed with
        ack-eliciting 1-RTT data still in flight: retransmit the
        oldest unacked frames in a fresh packet (RFC 9002 §6.2).
        A no-op until 1-RTT keys are installed or when nothing is
        outstanding."""
        if not self.have_1rtt_keys:
            return
        if self._loss.outstanding() == 0:
            return
        var deadline = self._loss.pto_deadline()
        if deadline == UInt64(0) or _monotonic_ms() < deadline:
            return
        # A second PTO in a row above the base path size is a black hole
        # (RFC 8899 sec 4.3): fall back so the re-sends get through.
        if self._loss.pto_count >= 1:
            self._pmtu.on_black_hole(_monotonic_ms())
        # Marked packets that never come back acknowledged with ECN counts
        # may be dropped for the mark (RFC 9000 sec 13.4.2.1): stop.
        if (
            self._ecn_mark
            and self._loss.pto_count >= 2
            and not self._ecn_tx.counted
        ):
            self._stop_marking()
        self._resend(self._loss.fire_pto())

    def _resend(mut self, frames: List[UInt8]) raises:
        """Re-send a lost packet's frames in fresh packets, split to the
        current path size."""
        if len(frames) == 0:
            return
        var parts = split_frames(
            Span[UInt8, _](frames),
            self._pmtu.current - len(self.dcid.bytes) - 21,
        )
        for i in range(len(parts)):
            var dg = self._build_1rtt(parts[i].copy(), ack_eliciting=True)
            if len(dg) > 0:
                _ = self.sock.send_to(Span[UInt8, _](dg), self.peer)

    def _flush_migration(mut self, events: ConnectionEvents) raises:
        """Send the migration frames surfaced this poll: a
        PATH_RESPONSE for every inbound PATH_CHALLENGE (RFC 9000
        sec 8.2 -- proves our reachability when the peer probes a
        path) and a RETIRE_CONNECTION_ID for every peer CID a
        NEW_CONNECTION_ID's ``retire_prior_to`` obsoleted (sec
        5.1.2). Each frame rides its own padded 1-RTT packet."""
        if not self.have_1rtt_keys:
            return
        for i in range(len(events.path_responses)):
            var payload = List[UInt8]()
            encode_path_response(
                PathResponseFrame(data=events.path_responses[i].copy()), payload
            )
            self._send_padded_1rtt(payload^)
        for i in range(len(events.retire_connection_ids)):
            var payload = List[UInt8]()
            encode_retire_connection_id(
                RetireConnectionIdFrame(
                    sequence_number=events.retire_connection_ids[i]
                ),
                payload,
            )
            self._send_padded_1rtt(payload^)

    def _probe_pmtu(mut self) raises:
        """Send the next path-MTU probe, if one is due: a PING padded to
        the size under test, outside loss recovery (RFC 9002 sec 14.4)."""
        if not self.established or not self._peer_limits_known:
            return
        var now = _monotonic_ms()
        self._pmtu.check_lost(now, self._loss.pto_interval_ms())
        var size = self._pmtu.want_probe(now)
        if size == 0:
            return
        var frames = List[UInt8](capacity=size)
        encode_ping(frames)
        frames.resize(size - (1 + len(self.dcid.bytes) + 4 + 16), UInt8(0))
        var pn = self.tx_1rtt_pn
        var dg = self._build_1rtt(frames^, pn_length=4)
        if len(dg) > 0:
            self._pmtu.on_probe_sent(pn, len(dg), now)
            try:
                _ = self.sock.send_to(Span[UInt8, _](dg), self.peer)
            except:
                # A probe is best-effort (RFC 9002 sec 14.4); a local send
                # failure rules the size out instead of failing the poll.
                self._pmtu.on_probe_failed()

    def _send_padded_1rtt(
        mut self, var payload: List[UInt8], ack_eliciting: Bool = False
    ) raises:
        """Pad a small frame buffer to the header-protection sample
        floor (RFC 9001 sec 5.4.2 needs 4 bytes past the pn offset +
        a 16-byte sample), wrap it in a 1-RTT packet, and send it to
        the current peer."""
        while len(payload) < 16:
            payload.append(UInt8(0))
        var dg = self._build_1rtt(payload^, ack_eliciting=ack_eliciting)
        if len(dg) > 0:
            _ = self.sock.send_to(Span[UInt8, _](dg), self.peer)

    def _handle_retry(
        mut self, datagram: Span[UInt8, _], lh: LongHeader
    ) raises:
        """Consume an inbound Retry (RFC 9000 sec 8.1): verify its
        integrity tag against the original DCID, capture the token +
        server-chosen SCID, and re-send the cached ClientHello with the
        token and Retry-derived Initial keys."""
        var pkt = List[UInt8]()
        for i in range(len(datagram)):
            pkt.append(datagram[i])
        if not verify_retry_integrity(pkt, self.initial_dcid):
            return  # spoofed / corrupt Retry -> ignore
        var token = List[UInt8]()
        for i in range(lh.payload_offset, len(datagram) - 16):
            token.append(datagram[i])
        if len(self.first_initial_crypto) == 0:
            return  # nothing cached to re-send (shouldn't happen)
        self.retry_token = token^
        self.retried = True
        # The Retry's SCID becomes the new DCID + Initial-key source,
        # until the server's first Initial names its own CID (RFC 9000
        # sec 7.2).
        self.initial_dcid = lh.scid.copy()
        self.dcid = lh.scid.copy()
        self.retry_scid = lh.scid.bytes.copy()
        self.got_server_cid = False
        # Re-send the ClientHello at CRYPTO offset 0 with the token.
        self.tx_initial_offset = UInt64(0)
        var ch = self.first_initial_crypto.copy()
        var dg = self._build_initial(ch, pad=True, with_ack=False)
        _ = self.sock.send_to(Span[UInt8, _](dg), self.peer)
        self.tx_initial_offset += UInt64(len(ch))

    def _process_datagram(
        mut self, datagram: Span[UInt8, _], mut events: ConnectionEvents
    ) raises:
        """De-coalesce a datagram into its constituent packets
        (RFC 9000 §12.2) and dispatch each by encryption level.

        A long-header packet's self-describing length bounds the
        scan; a short-header (1-RTT) packet is always last and
        runs to the datagram end. Decrypt / parse failures drop
        the offending packet silently (RFC 9001 §5.2)."""
        # RFC 9000 sec 8.1: a Retry arrives as its own datagram before
        # any handshake keys exist. Intercept it before the coalescing
        # scan (which stops on Retry) and re-send the Initial with the
        # token. Only the first Retry is honored.
        if len(datagram) >= 1 and (Int(datagram[0]) & 0x80) != 0:
            if not self.retried:
                try:
                    var lh0 = parse_long_header(datagram)
                    if lh0.packet_type == PACKET_TYPE_RETRY:
                        self._handle_retry(datagram, lh0)
                        return
                except:
                    pass
        var n = len(datagram)
        var offset = 0
        while offset < n:
            var first = Int(datagram[offset])
            if first == 0:
                break  # trailing PADDING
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
                    else:
                        break  # 0-RTT / Retry: stop the scan
                except:
                    break
                if packet_len <= 0 or offset + packet_len > n:
                    break
            else:
                packet_len = n - offset
            self._process_one_packet(
                datagram[offset : offset + packet_len], lvl, events
            )
            offset += packet_len

    def _process_one_packet(
        mut self,
        packet: Span[UInt8, _],
        lvl: Int,
        mut events: ConnectionEvents,
    ) raises:
        """Decrypt + frame-dispatch one de-coalesced packet at
        ``lvl``. Initial decrypts off the client-direction Initial
        secret; Handshake + 1-RTT decrypt through rustls. Records
        the received packet number into the matching ACK range and
        feeds inbound CRYPTO to rustls."""
        if lvl == QuicEncryptionLevel.INITIAL:
            try:
                if not self.got_server_cid:
                    var lh = parse_long_header(packet)
                    self.dcid = lh.scid.copy()
                    self.server_scid = lh.scid.bytes.copy()
                    self.got_server_cid = True
                var up = unprotect_initial_packet(
                    packet,
                    self.initial_dcid,
                    is_server=False,
                    largest_received_pn=self.rx_initial_largest,
                    aead_choice=self.aead_choice,
                )
                self._dispatch_frames(Span[UInt8, _](up.payload), events)
                if up.packet_number > self.rx_initial_largest:
                    self.rx_initial_largest = up.packet_number
                _ack_record(self.rx_initial_ranges, up.packet_number)
                self.rx_initial_ack_pending = True
            except:
                self._fail_on_state_error(events)
                return
        elif lvl == QuicEncryptionLevel.HANDSHAKE:
            if not self.have_hs_keys:
                return
            try:
                var dec = self._decrypt_post_initial(packet, lvl)
                self._dispatch_frames(Span[UInt8, _](dec[0]), events)
                if dec[1] > self.rx_handshake_largest:
                    self.rx_handshake_largest = dec[1]
                _ack_record(self.rx_handshake_ranges, dec[1])
                self.rx_handshake_ack_pending = True
            except:
                self._fail_on_state_error(events)
                return
        elif lvl == QuicEncryptionLevel.APPLICATION:
            if not self.have_1rtt_keys:
                return
            try:
                self.conn.ack_pending = False
                var dec = self._decrypt_post_initial(packet, lvl)
                self._dispatch_frames(Span[UInt8, _](dec[0]), events)
                if dec[1] > self.rx_1rtt_largest:
                    self.rx_1rtt_largest = dec[1]
                _ack_record(self.rx_1rtt_ranges, dec[1])
                if self.conn.ack_pending:
                    self.rx_1rtt_ack_pending = True
                    note_ack_eliciting(
                        self.conn, _monotonic_ms() * UInt64(1000)
                    )
                if self._rx_ecn != 0:
                    # ECT(0) = 2, ECT(1) = 1, CE = 3 (RFC 9000 sec 13.4.1).
                    self.ecn_rx[
                        0 if self._rx_ecn
                        == 2 else (1 if self._rx_ecn == 1 else 2)
                    ] += 1
            except:
                self._fail_on_state_error(events)
                return
        else:
            return
        self._pump_crypto(lvl, events)

    def _fail_on_state_error(mut self, mut events: ConnectionEvents):
        """A frame the state machine rejected (STREAM_STATE_ERROR,
        STREAM_LIMIT_ERROR, PROTOCOL_VIOLATION, ...) has already put the
        connection into CLOSING: end it. Send a CONNECTION_CLOSE with the
        error code when 1-RTT keys exist (RFC 9000 sec 10.2, 11.1), mark the
        connection closed and report it through ``connection_closed``."""
        if self.conn.state != CONN_STATE_CLOSING:
            return
        var code = self.conn.close_error_code
        if self.have_1rtt_keys:
            try:
                var payload = List[UInt8]()
                encode_connection_close(
                    ConnectionCloseFrame(
                        application=False,
                        error_code=code,
                        frame_type=UInt64(0),
                        reason_phrase=List[UInt8](),
                    ),
                    payload,
                )
                while len(payload) < 16:
                    payload.append(UInt8(0))
                var dg = self._build_1rtt(payload^, ack_eliciting=False)
                if len(dg) > 0:
                    _ = self.sock.send_to(Span[UInt8, _](dg), self.peer)
            except:
                pass
        self.conn.state = CONN_STATE_CLOSED
        self.established = False
        events.connection_closed = True
        events.error_code = code

    def _dispatch_frames(
        mut self, plaintext: Span[UInt8, _], mut events: ConnectionEvents
    ) raises:
        """Walk the decrypted packet payload frame by frame
        through the sans-I/O state machine (RFC 9000 §12.4). A packet
        that decrypted restarts the idle timer (RFC 9000 sec 10.1) via
        the clock handed to the state machine."""
        self._idle_sent_since_rx = False
        var cursor = 0
        while cursor < len(plaintext):
            var consumed = handle_frame_buf(
                self.conn,
                plaintext[cursor:],
                _monotonic_ms() * UInt64(1_000),
                events,
            )
            if consumed <= 0:
                break
            cursor += consumed
        self._answer_stop_sending(events)

    def _answer_stop_sending(mut self, mut events: ConnectionEvents) raises:
        """RFC 9000 sec 3.5: answer each STOP_SENDING for a stream whose
        send half was not reset yet with a RESET_STREAM that copies the
        error code and carries the final size (bytes sent so far)."""
        if len(events.stop_sending_resets) == 0 or not self.have_1rtt_keys:
            return  # nothing to answer, or no 1-RTT keys to answer with
        var payload = List[UInt8]()
        for i in range(len(events.stop_sending_resets)):
            var ss = events.stop_sending_resets[i].copy()
            var final_size = UInt64(0)
            if ss.stream_id in self.send_offsets:
                final_size = self.send_offsets[ss.stream_id]
            encode_reset_stream(
                ResetStreamFrame(
                    ss.stream_id, ss.application_error_code, final_size
                ),
                payload,
            )
        events.stop_sending_resets = List[StopSendingFrame]()
        self._send_padded_1rtt(payload^, ack_eliciting=True)

    def _decrypt_post_initial(
        mut self, datagram: Span[UInt8, _], level: Int
    ) raises -> Tuple[List[UInt8], UInt64]:
        """Strip header protection + AEAD-decrypt a Handshake or
        1-RTT packet through the rustls session (mirror of the
        server's ``_decrypt_post_initial`` with client-side CID
        lengths and per-space largest-pn). Returns ``(plaintext,
        packet_number)``; raises on any bounds / FFI / AEAD
        failure so the caller drops the packet."""
        var pn_offset: Int
        var packet_end: Int
        var largest: UInt64
        if level == QuicEncryptionLevel.HANDSHAKE:
            var lh = parse_long_header(datagram)
            var len_var = decode_varint(datagram[lh.payload_offset :])
            pn_offset = lh.payload_offset + len_var.consumed
            packet_end = pn_offset + Int(len_var.value)
            if packet_end > len(datagram):
                raise Error("quic client: handshake length exceeds datagram")
            largest = self.rx_handshake_largest
        else:
            pn_offset = parse_short_header(
                datagram, self.scid.length()
            ).payload_offset
            packet_end = len(datagram)
            largest = self.rx_1rtt_largest
        var sample_offset = pn_offset + 4
        if sample_offset + 16 > len(datagram):
            raise Error("quic client: HP sample window exceeds packet")
        var sample = List[UInt8]()
        for i in range(16):
            sample.append(datagram[sample_offset + i])
        var first_local: UInt8 = datagram[0]
        var pn_local = List[UInt8]()
        for i in range(4):
            pn_local.append(datagram[pn_offset + i])
        var first_addr = Int(Pointer(to=first_local))
        self.session.header_decrypt(
            level,
            sample,
            first_addr,
            Int(pn_local.unsafe_ptr()),
            4,
        )
        var pn_length = (Int(first_local) & 0x03) + 1
        var truncated_pn = UInt64(0)
        for i in range(pn_length):
            truncated_pn = (truncated_pn << 8) | UInt64(pn_local[i])
        var packet_number = decode_packet_number(
            truncated_pn, pn_length, largest
        )
        var header = List[UInt8]()
        header.append(first_local)
        for i in range(1, pn_offset):
            header.append(datagram[i])
        for i in range(pn_length):
            header.append(pn_local[i])
        var ciphertext_start = pn_offset + pn_length
        if ciphertext_start > packet_end:
            raise Error("quic client: pn length exceeds packet end")
        var payload = List[UInt8]()
        for i in range(ciphertext_start, packet_end):
            payload.append(datagram[i])
        if level == QuicEncryptionLevel.APPLICATION:
            # The key phase bit picks the key; a packet that opens under
            # the next generation is the peer's key update (RFC 9001
            # sec 6.3), answered in the new phase from here on.
            var phase = (Int(first_local) >> 2) & 1
            if (
                self.session.packet_decrypt_1rtt(
                    phase, packet_number, header, payload
                )
                == 1
            ):
                self.key_phase = not self.key_phase
        else:
            _ = self.session.packet_decrypt(
                level, packet_number, header, payload
            )
        var plaintext_len = len(payload) - _AEAD_TAG_LEN
        if plaintext_len < 0:
            raise Error("quic client: payload shorter than AEAD tag")
        var plaintext = List[UInt8]()
        for i in range(plaintext_len):
            plaintext.append(payload[i])
        return (plaintext^, packet_number)

    def _pump_crypto(
        mut self, inbound_lvl: Int, mut events: ConnectionEvents
    ) raises:
        """Feed inbound CRYPTO (reassembled in order) to rustls,
        drain outbound CRYPTO at every level into the egress
        queues, and flip the per-level key-readiness flags once
        rustls installs Handshake / 1-RTT keys."""
        if 0 <= inbound_lvl < 4 and len(events.crypto_frames) > 0:
            # Raises CRYPTO_BUFFER_EXCEEDED past the reassembly window,
            # which ends the connection attempt.
            for i in range(len(events.crypto_frames)):
                self.reasm.levels[inbound_lvl].insert(
                    events.crypto_frames[i].offset,
                    events.crypto_frames[i].data,
                )
            var ordered = self.reasm.levels[inbound_lvl].drain_contiguous()
            if len(ordered) > 0:
                self.session.feed_crypto(inbound_lvl, ordered)
        # New crypto frames consumed this pump must not leak into
        # the next packet's events; the caller reads stream_chunks
        # only, so clear the crypto list after feeding.
        events.crypto_frames = List[CryptoFrame]()
        try:
            var oi = self.session.take_crypto(QuicEncryptionLevel.INITIAL)
            for k in range(len(oi)):
                self.tx_initial_crypto.append(oi[k])
        except:
            pass
        try:
            var oh = self.session.take_crypto(QuicEncryptionLevel.HANDSHAKE)
            for k in range(len(oh)):
                self.tx_handshake_crypto.append(oh[k])
        except:
            pass
        try:
            var oa = self.session.take_crypto(QuicEncryptionLevel.APPLICATION)
            for k in range(len(oa)):
                self.tx_1rtt_crypto.append(oa[k])
        except:
            pass
        if self.session.have_keys(QuicEncryptionLevel.HANDSHAKE):
            self.have_hs_keys = True
        if self.session.have_keys(QuicEncryptionLevel.APPLICATION):
            self.have_1rtt_keys = True

    # ── Egress ──────────────────────────────────────────────────────

    def _drain_egress(mut self) raises:
        """Flush every pending egress flight: Initial ACK +
        leftover CRYPTO, the Handshake Finished + ACK, and the
        1-RTT ACK + post-handshake CRYPTO. Each level is its own
        datagram; the server de-coalesces and ACKs independently
        per packet-number space."""
        if self.rx_initial_ack_pending or len(self.tx_initial_crypto) > 0:
            var crypto = self.tx_initial_crypto^
            self.tx_initial_crypto = List[UInt8]()
            var dg = self._build_initial(crypto, pad=False, with_ack=True)
            if len(dg) > 0:
                _ = self.sock.send_to(Span[UInt8, _](dg), self.peer)
                self.tx_initial_offset += UInt64(len(crypto))
                self.rx_initial_ack_pending = False
        if self.have_hs_keys and (
            len(self.tx_handshake_crypto) > 0 or self.rx_handshake_ack_pending
        ):
            var crypto = self.tx_handshake_crypto^
            self.tx_handshake_crypto = List[UInt8]()
            var dg = self._build_handshake(crypto, with_ack=True)
            if len(dg) > 0:
                _ = self.sock.send_to(Span[UInt8, _](dg), self.peer)
                self.tx_handshake_offset += UInt64(len(crypto))
                self.rx_handshake_ack_pending = False
        # An owed ACK waits as the server asked (ACK_FREQUENCY), unless a
        # packet goes out anyway.
        var ack_now = self.rx_1rtt_ack_pending and (
            ack_due(self.conn, _monotonic_ms() * UInt64(1000))
            or len(self.tx_1rtt_crypto) > 0
        )
        if self.have_1rtt_keys and (ack_now or len(self.tx_1rtt_crypto) > 0):
            var payload = List[UInt8]()
            if ack_now and len(self.rx_1rtt_ranges) >= 2:
                var ack = _ack_from_ranges(self.rx_1rtt_ranges, UInt64(0))
                ref e = self.ecn_rx
                if e[0] + e[1] + e[2] > 0:
                    ack.ecn.append(EcnCounts(ect0=e[0], ect1=e[1], ce=e[2]))
                encode_ack(ack, payload)
            var carries_crypto = len(self.tx_1rtt_crypto) > 0
            if carries_crypto:
                var cf = CryptoFrame(
                    offset=UInt64(0), data=self.tx_1rtt_crypto^
                )
                self.tx_1rtt_crypto = List[UInt8]()
                encode_crypto(cf, payload)
            if len(payload) > 0:
                # Ack-eliciting only when the packet carries CRYPTO;
                # an ACK-only packet must not be tracked for PTO.
                var dg = self._build_1rtt(
                    payload^, ack_eliciting=carries_crypto
                )
                if len(dg) > 0:
                    _ = self.sock.send_to(Span[UInt8, _](dg), self.peer)
            if ack_now:
                self.rx_1rtt_ack_pending = False
                note_ack_sent(self.conn)

    def _build_initial(
        mut self,
        crypto_bytes: List[UInt8],
        pad: Bool,
        with_ack: Bool,
        pn_length: Int = 2,
    ) raises -> List[UInt8]:
        """Build a protected client Initial datagram carrying
        ``crypto_bytes`` (offset = :attr:`tx_initial_offset`),
        optionally an Initial-space ACK, and PADDING to the
        §14.1 floor when ``pad``. Advances :attr:`tx_initial_pn`."""
        if self.conn.state == CONN_STATE_DRAINING:
            return List[UInt8]()  # RFC 9000 sec 10.2.2: send nothing
        var payload = List[UInt8]()
        if len(crypto_bytes) > 0:
            self._note_ack_eliciting_send()
            var cf = CryptoFrame(
                offset=self.tx_initial_offset, data=crypto_bytes.copy()
            )
            encode_crypto(cf, payload)
        if with_ack and len(self.rx_initial_ranges) >= 2:
            var ack = _ack_from_ranges(self.rx_initial_ranges, UInt64(0))
            encode_ack(ack, payload)
        if len(payload) == 0:
            return List[UInt8]()
        if pad:
            while len(payload) < _INITIAL_PAD_FLOOR:
                payload.append(UInt8(0))
        var first_bits = (pn_length - 1) & 0x3
        var prefix = encode_long_header(
            PACKET_TYPE_INITIAL,
            QUIC_VERSION_1,
            self.dcid,
            self.scid,
            type_specific_bits=first_bits,
        )
        var token_len_var = encode_varint(UInt64(len(self.retry_token)))
        for i in range(len(token_len_var)):
            prefix.append(token_len_var[i])
        for i in range(len(self.retry_token)):
            prefix.append(self.retry_token[i])
        var payload_total = UInt64(len(payload) + pn_length + _AEAD_TAG_LEN)
        var len_var = encode_varint(payload_total)
        for i in range(len(len_var)):
            prefix.append(len_var[i])
        var pn = self.tx_initial_pn
        var dg = protect_initial_packet(
            Span[UInt8, _](prefix),
            packet_number=pn,
            pn_length=pn_length,
            plaintext=Span[UInt8, _](payload),
            dcid=self.initial_dcid,
            is_server=False,
            aead_choice=self.aead_choice,
        )
        self.tx_initial_pn = pn + UInt64(1)
        return dg^

    def _build_handshake(
        mut self,
        crypto_bytes: List[UInt8],
        with_ack: Bool,
        pn_length: Int = 2,
    ) raises -> List[UInt8]:
        """Build a protected client Handshake datagram carrying the
        Finished CRYPTO (offset = :attr:`tx_handshake_offset`) plus
        an optional Handshake-space ACK. AEAD + header protection
        route through rustls at level 2. Advances
        :attr:`tx_handshake_pn`."""
        if self.conn.state == CONN_STATE_DRAINING:
            return List[UInt8]()  # RFC 9000 sec 10.2.2: send nothing
        var payload = List[UInt8]()
        if len(crypto_bytes) > 0:
            self._note_ack_eliciting_send()
            var cf = CryptoFrame(
                offset=self.tx_handshake_offset, data=crypto_bytes.copy()
            )
            encode_crypto(cf, payload)
        if with_ack and len(self.rx_handshake_ranges) >= 2:
            var ack = _ack_from_ranges(self.rx_handshake_ranges, UInt64(0))
            encode_ack(ack, payload)
        if len(payload) == 0:
            return List[UInt8]()
        var first_bits = (pn_length - 1) & 0x3
        var prefix = encode_long_header(
            PACKET_TYPE_HANDSHAKE,
            QUIC_VERSION_1,
            self.dcid,
            self.scid,
            type_specific_bits=first_bits,
        )
        var payload_total = UInt64(len(payload) + pn_length + _AEAD_TAG_LEN)
        var len_var = encode_varint(payload_total)
        for i in range(len(len_var)):
            prefix.append(len_var[i])
        var pn = self.tx_handshake_pn
        var dg = self._protect_via_rustls(
            QuicEncryptionLevel.HANDSHAKE, prefix^, payload^, pn, pn_length
        )
        self.tx_handshake_pn = pn + UInt64(1)
        return dg^

    def _build_0rtt(
        mut self,
        var plaintext: List[UInt8],
        pn_length: Int = 2,
    ) raises -> List[UInt8]:
        """Build a protected 0-RTT (EarlyData) long-header datagram
        around an already-encoded ``plaintext`` frame buffer.

        Shape mirrors :meth:`_build_handshake` (long header with an
        explicit Length varint, RFC 9000 sec 17.2.3) but the packet
        type is ZERO_RTT and AEAD + header protection route through
        rustls at :data:`QuicEncryptionLevel.EARLY_DATA`. A 0-RTT
        packet carries no token (only Initial does) and no ACK (the
        client cannot acknowledge anything before the handshake).

        The packet number is drawn from the **shared application
        packet-number space** (:attr:`tx_1rtt_pn`), because 0-RTT and
        1-RTT are one number space (RFC 9000 sec 12.3); 1-RTT egress
        after the handshake therefore continues the sequence with no
        special handling. The DCID is the client-chosen
        :attr:`initial_dcid` (still in :attr:`dcid` at first-flight
        time), which the server routes on and binds the 0-RTT keys to.
        """
        if self.conn.state == CONN_STATE_DRAINING:
            return List[UInt8]()  # RFC 9000 sec 10.2.2: send nothing
        if len(plaintext) == 0:
            return List[UInt8]()
        var first_bits = (pn_length - 1) & 0x3
        var prefix = encode_long_header(
            PACKET_TYPE_ZERO_RTT,
            QUIC_VERSION_1,
            self.dcid,
            self.scid,
            type_specific_bits=first_bits,
        )
        var payload_total = UInt64(len(plaintext) + pn_length + _AEAD_TAG_LEN)
        var len_var = encode_varint(payload_total)
        for i in range(len(len_var)):
            prefix.append(len_var[i])
        var pn = self.tx_1rtt_pn
        # 0-RTT STREAM frames are ack-eliciting; snapshot them before the
        # protect call consumes ``plaintext`` so a lost-but-not-rejected
        # 0-RTT packet retransmits. 0-RTT and 1-RTT share one packet-
        # number space (RFC 9000 §12.3), so the retransmit rides a fresh
        # 1-RTT packet via the normal loss path -- exactly the upgrade
        # path described above.
        self._note_ack_eliciting_send()
        var frames_copy = plaintext.copy()
        var dg = self._protect_via_rustls(
            QuicEncryptionLevel.EARLY_DATA, prefix^, plaintext^, pn, pn_length
        )
        self.tx_1rtt_pn = pn + UInt64(1)
        self._loss.on_sent(pn, frames_copy^, _monotonic_ms())
        return dg^

    def _build_1rtt(
        mut self,
        var plaintext: List[UInt8],
        var pn_length: Int = 2,
        ack_eliciting: Bool = False,
        keep_frames: Bool = True,
    ) raises -> List[UInt8]:
        """Build a protected 1-RTT short-header datagram around an
        already-encoded ``plaintext`` frame buffer. AEAD + header
        protection route through rustls at level 3. Advances
        :attr:`tx_1rtt_pn`.

        When ``ack_eliciting`` is True the plaintext frames are
        registered with the loss-recovery tracker (under this
        packet's number) so a PTO can retransmit them if the peer's
        ACK never arrives. ACK-only / PADDING-only packets pass
        False so they are not tracked (RFC 9002 §2 -- they are not
        ack-eliciting)."""
        if self.conn.state == CONN_STATE_DRAINING:
            return List[UInt8]()  # RFC 9000 sec 10.2.2: send nothing
        var frames_copy = List[UInt8]()
        if ack_eliciting:
            if keep_frames:
                frames_copy = plaintext.copy()
            self._note_ack_eliciting_send()
        pn_length = max(
            pn_length,
            packet_number_length(
                self.tx_1rtt_pn,
                self._loss.largest_acked,
                self._loss.has_largest_acked,
            ),
        )
        var prefix = encode_short_header(
            self.dcid,
            spin_bit=False,
            key_phase=self.key_phase,
            pn_length=pn_length,
        )
        var pn = self.tx_1rtt_pn
        var dg = self._protect_via_rustls(
            QuicEncryptionLevel.APPLICATION,
            prefix^,
            plaintext^,
            pn,
            pn_length,
        )
        self.tx_1rtt_pn = pn + UInt64(1)
        if ack_eliciting:
            self._loss.on_sent(
                pn, frames_copy^, _monotonic_ms(), size=UInt64(len(dg))
            )
        return dg^

    def _protect_via_rustls(
        mut self,
        level: Int,
        var prefix: List[UInt8],
        var payload: List[UInt8],
        pn: UInt64,
        pn_length: Int,
    ) raises -> List[UInt8]:
        """Shared AEAD + header-protection tail for Handshake +
        1-RTT egress: append the packet number to ``prefix`` to
        form the unprotected header (AAD), encrypt ``payload`` in
        place via rustls, append the tag, then header-protect the
        first byte + packet-number bytes (RFC 9001 §5.3-§5.4)."""
        if pn_length < 1 or pn_length > 4:
            raise Error("quic client: pn_length out of [1, 4]")
        var header = prefix^
        for i in range(pn_length):
            var shift = (pn_length - 1 - i) * 8
            header.append(UInt8((Int(pn) >> shift) & 0xFF))
        var encrypted = payload^
        var tag = self.session.packet_encrypt(level, pn, header, encrypted)
        var header_len = len(header)
        var protected = header^
        protected.reserve(header_len + len(encrypted) + len(tag))
        for i in range(len(encrypted)):
            protected.append(encrypted[i])
        for i in range(len(tag)):
            protected.append(tag[i])
        var pn_offset = header_len - pn_length
        var sample_offset = pn_offset + 4
        if sample_offset + 16 > len(protected):
            raise Error("quic client: ciphertext too short for HP sample")
        var sample = List[UInt8]()
        for i in range(16):
            sample.append(protected[sample_offset + i])
        var first_local: UInt8 = protected[0]
        var pn_local = List[UInt8]()
        for i in range(pn_length):
            pn_local.append(protected[pn_offset + i])
        var first_addr = Int(Pointer(to=first_local))
        self.session.header_encrypt(
            level,
            sample,
            first_addr,
            Int(pn_local.unsafe_ptr()),
            pn_length,
        )
        protected[0] = first_local
        for i in range(pn_length):
            protected[pn_offset + i] = pn_local[i]
        return protected^

    # ── Stream surface (consumed by the HTTP/3 layer) ────────────────

    def open_bidi_stream(mut self) -> UInt64:
        """Allocate the next client-initiated bidirectional stream
        id (RFC 9000 §2.1: 0, 4, 8, ...). The H3 request layer
        opens one bidi stream per request."""
        var sid = self.next_bidi_stream
        self.next_bidi_stream += UInt64(4)
        self.conn.next_local_bidi = self.next_bidi_stream
        return sid

    def open_uni_stream(mut self) -> UInt64:
        """Allocate the next client-initiated unidirectional stream
        id (RFC 9000 §2.1: 2, 6, 10, ...). H3 opens three of these
        per connection (control + QPACK encoder/decoder)."""
        var sid = self.next_uni_stream
        self.next_uni_stream += UInt64(4)
        self.conn.next_local_uni = self.next_uni_stream
        return sid

    def _stream_chunk_cap(self) -> Int:
        """Max STREAM payload bytes that fit in one 1-RTT packet,
        leaving room for the short header (1 + dcid + up to a 4-byte
        packet number), the STREAM frame header (type + three
        varints, <= 25 bytes), and the 16-byte AEAD tag."""
        return self._pmtu.current - len(self.dcid.bytes) - 46

    def send_stream(
        mut self, stream_id: UInt64, data: List[UInt8], fin: Bool
    ) raises:
        """Send ``data`` (with optional FIN) on ``stream_id``,
        fragmenting across as many 1-RTT STREAM frames / packets as
        the path MTU requires and advancing the per-stream offset.
        An empty FIN-only send emits a single zero-length frame so a
        body-less request still closes its stream."""
        if not self.have_1rtt_keys:
            raise Error("quic client: send_stream before 1-RTT keys")
        if self.conn.state == CONN_STATE_DRAINING:
            raise Error("quic client: send_stream on a draining connection")
        # RFC 9000 sec 3.1: no STREAM frames after the sender resets.
        if (
            stream_id in self.conn.streams
            and self.conn.streams[stream_id].send_reset
        ):
            raise Error("quic client: send_stream on a reset stream")
        if stream_id not in self.conn.streams:
            var s = new_stream(stream_id, self.conn.max_data_recv)
            if self._peer_limits_known:
                s.max_send_data = (
                    self._peer_limits.max_stream_data_uni if stream_id % 4
                    == 2 else self._peer_limits.max_stream_data_bidi_remote
                )
            self.conn.streams[stream_id] = s
        var cap = self._stream_chunk_cap()
        if cap < 1:
            raise Error("quic client: MTU too small for a STREAM frame")
        var off = UInt64(0)
        if stream_id in self.send_offsets:
            off = self.send_offsets[stream_id]
        var total = len(data)
        self._check_send_limits(stream_id, off, UInt64(total))
        var sent = 0
        while True:
            var take = total - sent
            if take > cap:
                take = cap
            var is_last = (sent + take) >= total
            var chunk = List[UInt8](capacity=take)
            for i in range(take):
                chunk.append(data[sent + i])
            var sf = StreamFrame(
                stream_id=stream_id,
                offset=off,
                data=chunk^,
                fin=(fin and is_last),
            )
            var payload = List[UInt8]()
            encode_stream(sf, payload, emit_length=True)
            var dg = self._build_1rtt(payload^, ack_eliciting=True)
            if len(dg) > 0:
                _ = self.sock.send_to(Span[UInt8, _](dg), self.peer)
            off += UInt64(take)
            sent += take
            if is_last:
                break
        self.send_offsets[stream_id] = off
        self._conn_send_total += UInt64(total)

    def send_datagram(mut self, payload: Span[UInt8, _]) raises -> Bool:
        """Send ``payload`` now as an unreliable DATAGRAM (RFC 9221) in a
        packet of its own, never retransmitted (sec 5.2). False, and
        nothing sent, before the server's transport parameters are known,
        when it takes no DATAGRAMs or the frame exceeds its
        ``max_datagram_frame_size`` or one packet, or when the congestion
        window is full."""
        var frame = len(payload) + 9  # type + length varint, at most
        if (
            not self.have_1rtt_keys
            or not self._peer_limits_known
            or UInt64(frame) > self._peer_limits.max_datagram_frame_size
            or frame > self._stream_chunk_cap()
            or not self._loss.can_send(UInt64(self.max_udp_payload_size))
        ):
            return False
        var frames = List[UInt8](capacity=frame)
        var data = List[UInt8](capacity=len(payload))
        data.extend(payload)
        encode_datagram(DatagramFrame(data^, True), frames)
        while len(frames) < 16:
            frames.append(UInt8(0))  # header-protection sample floor
        var dg = self._build_1rtt(
            frames^, ack_eliciting=True, keep_frames=False
        )
        if len(dg) == 0:
            return False
        _ = self.sock.send_to(Span[UInt8, _](dg), self.peer)
        return True

    def cancel_stream(mut self, stream_id: UInt64) raises:
        """Cancel both directions of an HTTP/3 request (H3_REQUEST_CANCELLED).
        """
        var final_size = UInt64(0)
        if stream_id in self.send_offsets:
            final_size = self.send_offsets[stream_id]
        # Mark the stream reset *before* the frame goes out. RFC 9000
        # sec 3.1 forbids STREAM frames once the sender has reset, and
        # nothing here changed local state, so a later send_stream on
        # the same id happily emitted more data and kept advancing
        # send_offsets. A PTO retransmit of this RESET_STREAM would then
        # carry a final size different from the one the peer first saw,
        # which is a FINAL_SIZE_ERROR on their side.
        if stream_id in self.conn.streams:
            var s = self.conn.streams[stream_id]
            s.state = STREAM_STATE_RESET_SENT
            s.send_reset = True
            self.conn.streams[stream_id] = s
        var payload = List[UInt8]()
        encode_stop_sending(StopSendingFrame(stream_id, UInt64(0x10C)), payload)
        encode_reset_stream(
            ResetStreamFrame(stream_id, UInt64(0x10C), final_size), payload
        )
        self._send_padded_1rtt(payload^, ack_eliciting=True)

    def send_capacity(self, stream_id: UInt64) raises -> Int:
        """Current flow-control credit for a client-initiated stream."""
        if not self._peer_limits_known:
            return 16384
        var limit = (
            self._peer_limits.max_stream_data_uni if stream_id % 4
            == 2 else self._peer_limits.max_stream_data_bidi_remote
        )
        if stream_id in self.conn.streams:
            limit = max(limit, self.conn.streams[stream_id].max_send_data)
        var offset = UInt64(0)
        if stream_id in self.send_offsets:
            offset = self.send_offsets[stream_id]
        var total_limit = max(
            self._peer_limits.max_data, self.conn.max_data_send
        )
        if offset >= limit or self._conn_send_total >= total_limit:
            return 0
        return Int(
            min(
                UInt64(16384),
                min(limit - offset, total_limit - self._conn_send_total),
            )
        )

    def stream_reset(self, stream_id: UInt64) raises -> Bool:
        if stream_id in self.conn.streams:
            return self.conn.streams[stream_id].peer_reset
        return False

    def release_stream_credit(
        mut self, stream_id: UInt64, consumed: UInt64
    ) raises:
        """Replenish receive credit for newly consumed, ordered stream bytes."""
        if consumed == 0 or stream_id not in self.conn.streams:
            return
        var s = self.conn.streams[stream_id]
        s.max_recv_data += consumed
        self.conn.max_data_recv += consumed
        self.conn.streams[stream_id] = s
        var payload = List[UInt8]()
        encode_max_stream_data(
            MaxStreamDataFrame(stream_id, s.max_recv_data), payload
        )
        encode_max_data(MaxDataFrame(self.conn.max_data_recv), payload)
        # Credit updates must survive loss even when the peer has no credit
        # left to send another STREAM frame and trigger a fresh update.
        self._send_padded_1rtt(payload^, ack_eliciting=True)

    def _check_send_limits(
        mut self, stream_id: UInt64, off: UInt64, length: UInt64
    ) raises:
        """Enforce the peer's flow-control limits before a STREAM send
        (RFC 9000 §4.1). A no-op until the peer's transport parameters
        are decoded; once known, a send that would push the stream past
        the peer's per-stream limit or the connection past its
        current MAX_DATA raises rather than emitting bytes the server
        is entitled to drop as a FLOW_CONTROL_ERROR.

        The HTTP/3 upload driver checks send_capacity and polls for updated
        credit before calling this method."""
        if not self._peer_limits_known:
            return
        var stream_limit: UInt64
        if stream_id % UInt64(4) == UInt64(2):
            stream_limit = self._peer_limits.max_stream_data_uni
        else:
            stream_limit = self._peer_limits.max_stream_data_bidi_remote
        if stream_id in self.conn.streams:
            stream_limit = max(
                stream_limit, self.conn.streams[stream_id].max_send_data
            )
        if off + length > stream_limit:
            raise Error(
                "quic client: stream "
                + String(stream_id)
                + " send exceeds peer MAX_STREAM_DATA ("
                + String(stream_limit)
                + ")"
            )
        if self._conn_send_total + length > max(
            self._peer_limits.max_data, self.conn.max_data_send
        ):
            raise Error(
                "quic client: connection send exceeds peer MAX_DATA ("
                + String(self._peer_limits.max_data)
                + ")"
            )

    def send_stream_early(
        mut self, stream_id: UInt64, data: List[UInt8], fin: Bool
    ) raises:
        """Send ``data`` (with optional FIN) on ``stream_id`` at 0-RTT
        (EarlyData), before the handshake completes.

        The 0-RTT counterpart of :meth:`send_stream`: same
        MTU-bounded STREAM-frame fragmentation and per-stream offset
        bookkeeping (it shares :attr:`send_offsets`), but each frame
        rides a :meth:`_build_0rtt` packet protected with the resumed
        connection's EarlyData keys. Requires
        :attr:`_early_keys_ready` (a resumed connection that installed
        0-RTT keys -- see :meth:`early_data_ready`).

        The full send is recorded in :attr:`_early_flight` so
        :meth:`finish_early_data` can replay it at 1-RTT if the server
        rejects early data. The emitted 0-RTT packets are registered with
        the loss-recovery tracker (see :meth:`_build_0rtt`), so a lost
        0-RTT packet is retransmitted as 1-RTT once keys are up (the
        shared packet-number space makes this transparent).

        On the *reject* path the registered 0-RTT packets are
        never acked (the server discarded them), so the PTO eventually
        re-sends their frames in addition to :meth:`finish_early_data`'s
        explicit 1-RTT replay. Both carry identical stream offsets, so
        the receiver dedupes them -- the only cost is a few redundant
        packets on rejection. Upgrade path: a drop-by-pn on the loss
        tracker invoked from the reject branch.
        """
        if not self._early_keys_ready:
            raise Error("quic client: send_stream_early before early keys")
        var cap = self._stream_chunk_cap()
        if cap < 1:
            raise Error("quic client: MTU too small for a STREAM frame")
        self._early_flight.append(_EarlySend(stream_id, data.copy(), fin))
        var off = UInt64(0)
        if stream_id in self.send_offsets:
            off = self.send_offsets[stream_id]
        var total = len(data)
        var sent = 0
        while True:
            var take = total - sent
            if take > cap:
                take = cap
            var is_last = (sent + take) >= total
            var chunk = List[UInt8](capacity=take)
            for i in range(take):
                chunk.append(data[sent + i])
            var sf = StreamFrame(
                stream_id=stream_id,
                offset=off,
                data=chunk^,
                fin=(fin and is_last),
            )
            var payload = List[UInt8]()
            encode_stream(sf, payload, emit_length=True)
            var dg = self._build_0rtt(payload^)
            if len(dg) > 0:
                _ = self.sock.send_to(Span[UInt8, _](dg), self.peer)
            off += UInt64(take)
            sent += take
            if is_last:
                break
        self.send_offsets[stream_id] = off

    def finish_early_data(mut self) raises -> Bool:
        """Resolve the 0-RTT flight after the handshake completes.

        Call once the connection is ESTABLISHED. Returns ``True`` when
        the server accepted early data (the 0-RTT flight stands, nothing
        more to send) and ``False`` when it rejected it (RFC 9001 sec
        4.6) -- in which case the recorded flight
        (:attr:`_early_flight`) is replayed at 1-RTT so the request
        still completes, transparently to the caller.

        A rejected 0-RTT flight leaves no stream state on the server
        (rustls drops the early data), so the replay resends the
        identical STREAM frames on the **same** stream ids from offset
        0: each distinct early stream's offset is reset, then every
        recorded send is re-emitted in order via :meth:`send_stream`
        (1-RTT). The H3 response reader keys on the stream id, so it is
        oblivious to which flight delivered the request.
        """
        if not self.enable_0rtt or len(self._early_flight) == 0:
            return True
        if self.early_data_accepted():
            self._early_flight = List[_EarlySend]()
            return True
        # Rejected: reset each distinct early stream's send offset, then
        # replay the recorded flight at 1-RTT in order.
        var flight = self._early_flight^
        self._early_flight = List[_EarlySend]()
        for i in range(len(flight)):
            self.send_offsets[flight[i].stream_id] = UInt64(0)
        for i in range(len(flight)):
            self.send_stream(flight[i].stream_id, flight[i].data, flight[i].fin)
        return False

    def keepalive(mut self) raises:
        """Send a 1-RTT PING to keep a pooled-idle connection alive
        and elicit a server ACK (RFC 9000 §10.1.2). A no-op until
        1-RTT keys are installed."""
        if not self.have_1rtt_keys:
            return
        var payload = List[UInt8]()
        encode_ping(payload)
        # Pad with PADDING frames (0x00) so the protected packet has
        # enough ciphertext for the header-protection sample (RFC 9001
        # sec 5.4.2 needs 4 bytes past the packet-number offset + a
        # 16-byte sample).
        while len(payload) < 16:
            payload.append(UInt8(0))
        var dg = self._build_1rtt(payload^, ack_eliciting=True)
        if len(dg) > 0:
            _ = self.sock.send_to(Span[UInt8, _](dg), self.peer)

    # ── Connection migration (RFC 9000 §9) ──────────────────────────

    def migrate(mut self, rebind: Bool = True) raises -> Bool:
        """Migrate the connection to a fresh network path.

        Switches the active Destination CID to a spare the server
        granted via NEW_CONNECTION_ID (RFC 9000 §9.5 requires an
        unused CID per path so the two paths cannot be linked),
        optionally rebinds the local UDP socket to a new ephemeral
        port (the address change that defines a migration), and
        probes the new path with a PATH_CHALLENGE (§8.2). The peer
        echoes a PATH_RESPONSE which :meth:`poll` matches to mark
        :attr:`path_validated`. The old CID is retired.

        Returns ``False`` if the connection is not established or the
        server has not granted a spare CID yet (no migration is
        possible without one). Use :meth:`migrate_and_validate` for
        the blocking convenience that polls until the new path is
        confirmed.
        """
        if not self.established:
            return False
        var active = self.conn.active_dcid_seq
        var best_seq = active
        var found = False
        for entry in self.conn.peer_cids.items():
            if entry.key != active and (not found or entry.key > best_seq):
                best_seq = entry.key
                found = True
        if not found:
            return False
        var spare_cid = self.conn.peer_cids[best_seq].cid.copy()
        self.dcid = ConnectionId(bytes=spare_cid^)
        self.conn.active_dcid_seq = best_seq
        if rebind:
            var local = SocketAddr(IpAddr.parse("0.0.0.0"), UInt16(0))
            var newsock = UdpSocket.bind(local)
            var pmtu_probing = newsock.try_set_dont_fragment() and (
                getenv("FLARE_QUIC_NO_DF", "0") != "1"
            )
            if self._rx:
                newsock.set_ecn(2 if self._ecn_mark else 0)
            self.sock.close()
            self.sock = newsock^
            self._pmtu.set_probing(pmtu_probing)
        var probe = _random_cid(8)
        var challenge = probe.bytes.copy()
        self.conn.outgoing_path_challenge = challenge.copy()
        self.conn.path_validated = False
        var cpayload = List[UInt8]()
        encode_path_challenge(PathChallengeFrame(data=challenge^), cpayload)
        self._send_padded_1rtt(cpayload^)
        var rpayload = List[UInt8]()
        encode_retire_connection_id(
            RetireConnectionIdFrame(sequence_number=active), rpayload
        )
        self._send_padded_1rtt(rpayload^)
        return True

    def migrate_and_validate(
        mut self, rebind: Bool = True, timeout_ms: Int = 2_000
    ) raises -> Bool:
        """Migrate (see :meth:`migrate`) then block until the new
        path is validated by a PATH_RESPONSE or ``timeout_ms``
        elapses. Returns ``True`` on a validated path."""
        if not self.migrate(rebind):
            return False
        var deadline = _monotonic_ms() + UInt64(timeout_ms)
        while not self.conn.path_validated:
            if _monotonic_ms() > deadline:
                return False
            _ = self.poll(timeout_ms=100)
        return True

    # ── Accessors ───────────────────────────────────────────────────

    def initiate_key_update(mut self) raises:
        """Start a 1-RTT key update (RFC 9001 sec 6.1): later packets go
        out under the next key generation and the other phase bit."""
        _ = self.session.key_update()
        self.key_phase = not self.key_phase

    def address_token(self) -> List[UInt8]:
        """The server's latest NEW_TOKEN token (empty if none), to pass as
        ``token`` when connecting to it again (RFC 9000 sec 8.1.3)."""
        return self.conn.new_token.copy()

    def is_established(self) -> Bool:
        """Whether the QUIC + TLS handshake has completed and 1-RTT
        keys are installed."""
        return self.established

    def early_data_ready(self) -> Bool:
        """Whether this connection resumed a session and rustls
        installed 0-RTT (EarlyData) keys (RFC 9001 §4.6). True only
        when :attr:`enable_0rtt` was set, the same connector was
        reused, and the server's prior ticket allowed early data.

        When True, :meth:`send_stream_early` emits application STREAM
        frames in 0-RTT (EarlyData) packets and
        :meth:`finish_early_data` resolves acceptance after the
        handshake (replaying at 1-RTT on rejection)."""
        return self._early_keys_ready

    def early_data_accepted(self) -> Bool:
        """Whether the server accepted early data for this resumed
        connection (RFC 8446 §4.2.10; meaningful after the handshake
        completes). False on a fresh connection or when 0-RTT was not
        enabled. A client that sent 0-RTT data must replay it at
        1-RTT when this is False."""
        if not self.enable_0rtt:
            return False
        return self.session.is_early_data_accepted()

    def path_validated(self) -> Bool:
        """Whether the most recent :meth:`migrate` probe has been
        confirmed by a matching PATH_RESPONSE (RFC 9000 §8.2)."""
        return self.conn.path_validated

    def active_dcid_seq(self) -> UInt64:
        """Sequence number of the peer Connection ID currently used
        as the active Destination CID (0 is the handshake CID)."""
        return self.conn.active_dcid_seq

    def peer_cid_count(self) -> Int:
        """Number of spare peer Connection IDs learned via
        NEW_CONNECTION_ID. A migration needs at least one."""
        return len(self.conn.peer_cids)

    def alpn(self) raises -> String:
        """Negotiated ALPN identifier (e.g. ``"h3"``). Meaningful
        only after the handshake completes."""
        return self.session.selected_alpn()

    def local_addr(self) -> SocketAddr:
        """The ephemeral local UDP address the client bound to."""
        return self.sock.local_addr()

    def shutdown(mut self) raises:
        """Gracefully close: send a 1-RTT application-level
        CONNECTION_CLOSE (RFC 9000 sec 10.2, error 0) so the peer
        tears the connection down immediately instead of waiting out
        its idle timeout, then close the socket. A no-op send until
        1-RTT keys are installed."""
        if self.have_1rtt_keys:
            var cc = ConnectionCloseFrame(
                application=True,
                error_code=UInt64(0),
                frame_type=UInt64(0),
                reason_phrase=List[UInt8](),
            )
            var payload = List[UInt8]()
            encode_connection_close(cc, payload)
            while len(payload) < 16:
                payload.append(UInt8(0))
            var dg = self._build_1rtt(payload^)
            if len(dg) > 0:
                _ = self.sock.send_to(Span[UInt8, _](dg), self.peer)
        self.sock.close()

    def close(mut self):
        """Close the underlying UDP socket. Idempotent."""
        self.sock.close()
