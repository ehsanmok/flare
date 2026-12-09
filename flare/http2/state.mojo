"""HTTP/2 state machines (RFC 9113 §5).

This module pairs the byte-level :mod:`frame` codec and the
:mod:`hpack` codec with the per-stream / per-connection state
machines that make a sequence of frames a *valid* HTTP/2 session.

What lives here:

- :class:`StreamState` — the 6 RFC 9113 §5.1 stream states.
- :class:`Stream` — per-stream record (id, state, flow-control
  windows, accumulated header / data buffers).
- :class:`Connection` — connection-level state: open streams,
  next-stream-id watermark, peer + local SETTINGS, the receive
  window, and the GOAWAY / RST_STREAM machinery.
- :class:`Http2Error` — typed connection / stream errors with their
  RFC 9113 §7 error codes.

The state machine is enforced by :meth:`Connection.handle_frame`
which is the one entry point higher layers (the server reactor)
call for every parsed frame. Returns a list of *outgoing* frames
the caller must enqueue (e.g. SETTINGS ACK, RST_STREAM, GOAWAY).

Connection-level concerns *not* implemented :

- Priority dependency tree (deprecated by RFC 9113 §5.3.2 — frames
  are accepted and ignored).
- Server push (we never originate PUSH_PROMISE).
"""

# TODO(2026-12-31, track-http2-state): this module is dominated by the
# single ``Connection`` struct -- frame validation, stream state,
# per-stream and connection flow control, header-block assembly, and the
# GOAWAY / RST_STREAM machinery, all reached through ``handle_frame``.
# Mojo cannot split one struct's methods across files, so the file sits
# over the 1000-line Pass-B cap. The enums and the ``Stream`` record
# could move out, but they are only ~200 lines and would not bring it
# under. Allowlisted in tests/tools/check_reactor_size.sh until then.
from std.builtin.globals import global_constant
from std.collections import Dict, Optional

from .frame import (
    Frame,
    FrameFlags,
    FrameHeader,
    FrameType,
    H2_DEFAULT_FRAME_SIZE,
    encode_frame,
)
from .hpack import (
    HPACK_BUDGET_ERROR,
    HpackDecoder,
    HpackEncoder,
    HpackHeader,
)
from .stream_slab import SlabEntry, StreamSlab


# ── H2 error codes (RFC 9113 §7) ────────────────────────────────────────


comptime _MAX_BUFFERED_REQUEST_BYTES: Int = 64 * 1024 * 1024
"""Request body bytes one server connection buffers before it stops
returning connection-level flow-control credit."""

comptime _RESET_BY_US_REMEMBERED: Int = 1024
"""How many of our own RST_STREAMs are remembered for ignoring the
peer's in-flight frames. Bounded so a reset flood cannot grow it."""


comptime _F_NAME: UInt8 = 1
"""An octet a field name may hold after its first byte (RFC 9113 sec
8.2.1): 0x21-0x7E except ``A``-``Z`` and ``:``."""
comptime _F_VALUE: UInt8 = 2
"""An octet a field value may hold: anything but NUL, LF and CR."""


def _make_field_class_table() -> Array[UInt8, 256]:
    """Build the ``_F_NAME`` / ``_F_VALUE`` bits of every octet."""
    var t = Array[UInt8, 256](fill=UInt8(0))
    for i in range(256):
        var bits = UInt8(0)
        if i >= 0x21 and i <= 0x7E and not (i >= 65 and i <= 90) and i != 58:
            bits |= _F_NAME
        if i != 0 and i != 10 and i != 13:
            bits |= _F_VALUE
        t[i] = bits
    return t^


comptime _FIELD_CLASS = _make_field_class_table()
"""Class bits of every octet, built once at compile time."""


@always_inline
def _field_class(c: UInt8) -> UInt8:
    """The ``_FIELD_CLASS`` bits of ``c``: one load from the read-only
    global."""
    return global_constant[_FIELD_CLASS]()[Int(c)]


def _is_valid_field_value(v: String) -> Bool:
    """RFC 9113 sec 8.2.1: no NUL / CR / LF, no leading or trailing SP
    or HTAB."""
    var n = v.byte_length()
    if n == 0:
        return True
    var p = v.unsafe_ptr()
    var first = p[unsafe_offset=0]
    var last = p[unsafe_offset=n - 1]
    if first == 32 or first == 9 or last == 32 or last == 9:
        return False
    for k in range(n):
        if not (_field_class(p[unsafe_offset=k]) & _F_VALUE):
            return False
    return True


def h2_setting_error(id: Int, v: Int) -> Int:
    """The RFC 9113 sec 6.5.2 error code for SETTINGS pair ``(id, v)``,
    or 0 when it is valid. Every place a peer's settings are applied --
    a SETTINGS frame and the h2c ``HTTP2-Settings`` header -- goes
    through this one check."""
    if id == 0x2 and v != 0 and v != 1:  # SETTINGS_ENABLE_PUSH
        return Http2ErrorCode.PROTOCOL_ERROR().value
    if id == 0x4 and v > 0x7FFFFFFF:  # SETTINGS_INITIAL_WINDOW_SIZE
        return Http2ErrorCode.FLOW_CONTROL_ERROR().value
    if id == 0x5 and (v < H2_DEFAULT_FRAME_SIZE or v > 16777215):
        return Http2ErrorCode.PROTOCOL_ERROR().value  # SETTINGS_MAX_FRAME_SIZE
    return 0


struct Http2ErrorCode(Copyable, Defaultable):
    """One of the 14 RFC 9113 §7 error codes."""

    var value: Int

    def __init__(out self):
        self.value = 0

    def __init__(out self, v: Int):
        self.value = v

    @staticmethod
    def NO_ERROR() -> Http2ErrorCode:
        return Http2ErrorCode(0x0)

    @staticmethod
    def PROTOCOL_ERROR() -> Http2ErrorCode:
        return Http2ErrorCode(0x1)

    @staticmethod
    def INTERNAL_ERROR() -> Http2ErrorCode:
        return Http2ErrorCode(0x2)

    @staticmethod
    def FLOW_CONTROL_ERROR() -> Http2ErrorCode:
        return Http2ErrorCode(0x3)

    @staticmethod
    def SETTINGS_TIMEOUT() -> Http2ErrorCode:
        return Http2ErrorCode(0x4)

    @staticmethod
    def STREAM_CLOSED() -> Http2ErrorCode:
        return Http2ErrorCode(0x5)

    @staticmethod
    def FRAME_SIZE_ERROR() -> Http2ErrorCode:
        return Http2ErrorCode(0x6)

    @staticmethod
    def REFUSED_STREAM() -> Http2ErrorCode:
        return Http2ErrorCode(0x7)

    @staticmethod
    def CANCEL() -> Http2ErrorCode:
        return Http2ErrorCode(0x8)

    @staticmethod
    def COMPRESSION_ERROR() -> Http2ErrorCode:
        return Http2ErrorCode(0x9)

    @staticmethod
    def ENHANCE_YOUR_CALM() -> Http2ErrorCode:
        return Http2ErrorCode(0xB)


# ── DoS mitigation caps (RFC 9113 security considerations) ───────────────
comptime _CONTINUATION_FRAME_CAP: Int = 64
"""Max CONTINUATION frames per header block before the stream is
RST'd (CVE-2024-27316 CONTINUATION flood)."""
comptime _DEFAULT_HARD_HEADER_CAP: Int = 1 << 20
"""Fallback header-list byte ceiling when ``max_header_list_size``
is unset (0), so an unbounded HEADERS+CONTINUATION accumulation
still cannot grow without limit."""
comptime _MAX_WINDOW: Int = 2147483647
"""RFC 9113 sec 6.9.1: a flow-control window may not exceed 2^31-1."""
comptime _RST_FLOOD_THRESHOLD: Int = 500
"""Connection-lifetime inbound RST_STREAM count that trips a
GOAWAY(ENHANCE_YOUR_CALM) (CVE-2023-44487 rapid reset).
ponytail: lifetime cap, not a time-windowed token bucket --
``handle_frame`` is sans-clock. A legitimate peer that cancels
>500 streams on one connection gets GOAWAY and reconnects; the
upgrade path is a clock-fed bucket if that ever bites."""


struct Http2Error(Copyable, Defaultable):
    """A typed HTTP/2 error. ``stream_id == 0`` means connection error."""

    var code: Http2ErrorCode
    var stream_id: Int
    var debug: String

    def __init__(out self):
        self.code = Http2ErrorCode()
        self.stream_id = 0
        self.debug = ""

    def __init__(
        out self, var code: Http2ErrorCode, stream_id: Int, var debug: String
    ):
        self.code = code^
        self.stream_id = stream_id
        self.debug = debug^


# ── Stream state machine (RFC 9113 §5.1) ────────────────────────────────


struct StreamState(Copyable, Defaultable):
    """Stream lifecycle states. Numeric values are intentional."""

    var value: Int

    def __init__(out self):
        self.value = 0  # IDLE

    def __init__(out self, v: Int):
        self.value = v

    @staticmethod
    def IDLE() -> StreamState:
        return StreamState(0)

    @staticmethod
    def OPEN() -> StreamState:
        return StreamState(1)

    @staticmethod
    def HALF_CLOSED_LOCAL() -> StreamState:
        return StreamState(2)

    @staticmethod
    def HALF_CLOSED_REMOTE() -> StreamState:
        return StreamState(3)

    @staticmethod
    def CLOSED() -> StreamState:
        return StreamState(4)


comptime StreamId = Int


struct Stream(Copyable, Defaultable, SlabEntry):
    """Per-stream record."""

    var id: StreamId
    var state: StreamState
    var headers: List[HpackHeader]
    var initial_header_count: Int
    var data: List[UInt8]
    var received_body_bytes: Int
    var response_body_allowed: Bool
    var defer_body_credit: Bool
    """Return DATA credit on body drains for a streaming response reader."""
    var pending_body_credit: Int
    var send_window: Int
    var recv_window: Int
    var headers_complete: Bool
    var data_complete: Bool
    var header_list_bytes: Int
    """Running RFC 9113 6.5.2 header-list size (sum of
    ``name + value + 32`` over every field decoded so far for this
    stream, across HEADERS + CONTINUATION). Enforced against the
    connection cap to reject oversized header blocks."""
    var continuation_count: Int
    """CONTINUATION frames seen for this stream's header block;
    capped to stop a CONTINUATION flood."""
    var content_length: Int
    """Declared ``content-length``, or ``-1`` when absent. RFC 9113
    sec 8.1.2.6 makes a mismatch against the DATA actually received a
    malformed request."""
    var response_started: Bool
    """Set once a response has been scheduled for this stream.

    ``take_completed_streams`` uses it to decide whether a stream still
    needs dispatching. The stream state alone is not enough: a response
    whose body does not fit the peer's send window is parked and the
    stream stays open, so a state-only guard re-dispatches the handler
    on every WINDOW_UPDATE and re-sends the whole response head."""

    var extended_connect_protocol: String
    """RFC 8441 ``:protocol`` pseudo-header value when the stream
    was opened with ``:method = CONNECT``. Empty string otherwise.
    The unified WebSocket-over-HTTP/2 dispatcher uses this to
    route ``"websocket"`` Extended CONNECT streams to the WS
    handler instead of treating them as a regular CONNECT proxy
    request."""

    def __init__(out self):
        self.id = 0
        self.state = StreamState()
        self.headers = List[HpackHeader]()
        self.initial_header_count = 0
        self.data = List[UInt8]()
        self.received_body_bytes = 0
        self.response_body_allowed = True
        self.defer_body_credit = False
        self.pending_body_credit = 0
        self.send_window = 65535
        self.recv_window = 65535
        self.headers_complete = False
        self.data_complete = False
        self.header_list_bytes = 0
        self.continuation_count = 0
        self.content_length = -1
        self.response_started = False
        self.extended_connect_protocol = ""

    def slab_active(self) -> Bool:
        var st = self.state.value
        return (
            st == StreamState.OPEN().value
            or st == StreamState.HALF_CLOSED_LOCAL().value
            or st == StreamState.HALF_CLOSED_REMOTE().value
        )

    def slab_ready(self) -> Bool:
        """A request fully buffered and not yet dispatched; see
        ``Http2Connection.take_completed_streams``."""
        return (
            self.headers_complete
            and self.data_complete
            and not self.response_started
            and self.state.value != StreamState.CLOSED().value
        )


# ── Connection ──────────────────────────────────────────────────────────


struct Connection(Copyable, Defaultable):
    """Per-connection HTTP/2 state."""

    var streams: StreamSlab[Stream]
    """Per-connection stream table. See :mod:`flare.http2.stream_slab`
    for the design rationale -- dense small-int keys hit a
    flat-array fast path; large IDs spill into a Dict overflow.
    Drop-in API parity with the prior ``Dict[StreamId, Stream]``."""
    var hpack_decoder: HpackDecoder
    var hpack_encoder: HpackEncoder
    var max_frame_size: Int
    var max_concurrent_streams: Int
    var max_request_body_size: Int
    """Maximum buffered request bytes per stream; defaults to 10 MiB.

    Server requests are buffered until END_STREAM, so receive credit alone
    cannot bound them. This limit does not apply to client response bodies.
    """
    var initial_window_size: Int
    """Our SETTINGS_INITIAL_WINDOW_SIZE: the receive window each new
    stream starts with, and what we advertise."""
    var peer_initial_window_size: Int
    """The peer's SETTINGS_INITIAL_WINDOW_SIZE: the *send* window each
    new stream starts with. One field used to serve both, so the peer's
    value overwrote ours (and vice versa), and the two ends disagreed
    about every stream's window."""
    var max_header_list_size: Int
    """SETTINGS_MAX_HEADER_LIST_SIZE (RFC 9113 §6.5.2). ``0`` means
    unset / advertise no cap (the RFC default). ``Http2Config``
    sets this to 8192 by default; emitted only when ``> 0``."""

    var send_window: Int
    var recv_window: Int
    """Connection-level receive window: what the peer may still send.
    DATA debits it; every WINDOW_UPDATE(0) we emit credits it, so credit
    withheld above ``_MAX_BUFFERED_REQUEST_BYTES`` is a hard bound, not a
    request: DATA past it is GOAWAY(FLOW_CONTROL_ERROR) (RFC 9113 §6.9.1)."""
    var goaway_received: Bool
    var preface_seen: Bool
    var settings_acked: Bool
    var is_client: Bool
    """When ``True``, this :class:`Connection` is driven from the
    client side (``flare.http2.client.Http2ClientConnection``).
    Affects the :meth:`handle_frame` HEADERS-receive transition:
    a stream we sent HEADERS+END_STREAM on (HALF_CLOSED_LOCAL)
    that receives HEADERS+END_STREAM transitions to CLOSED, not
    HALF_CLOSED_REMOTE. Defaults to ``False`` (server semantics)
    so existing server callers are unchanged."""
    var enable_connect_protocol: Bool
    """When ``True``, the server advertises
    ``SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`` (RFC 8441) in its
    initial SETTINGS frame. Required for clients to issue an
    ``Extended CONNECT`` request (the WebSocket-over-HTTP/2
    bootstrap). Default ``False`` so existing servers don't
    accidentally opt into bootstrapping protocols they can't
    speak; flipped to ``True`` by the unified
    :class:`flare.http.HttpServer` once the unified
    :class:`flare.ws.WsServer` is wired in (Phase 6)."""
    var peer_header_table_size: Int
    """The peer's SETTINGS_HEADER_TABLE_SIZE: the dynamic table limit
    for *our encoder*. Our encoder never indexes, so this is recorded
    only. Applying it to our decoder -- as this code once did -- made a
    peer's 0 evict entries its own encoder still referenced, and its
    2^32-1 lift our decoder's memory bound."""

    var peer_enable_connect_protocol: Bool
    """When ``True``, the *peer* advertised
    ``SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`` in its initial
    SETTINGS. The HTTP/2 client checks this before issuing an
    Extended CONNECT (RFC 8441 §3 SHOULD); if the server didn't
    advertise the setting, the client falls back to the
    HTTP/1.1 Upgrade dance for WebSocket."""
    var rst_stream_count: Int
    """Connection-lifetime count of inbound RST_STREAM frames.
    Trips a GOAWAY(ENHANCE_YOUR_CALM) past ``_RST_FLOOD_THRESHOLD``
    (rapid-reset mitigation)."""
    var goaway_sent: Bool
    """Set once the driver has queued a GOAWAY so it is emitted at
    most once."""
    var last_peer_stream_id: Int
    """Highest peer-initiated stream id seen. Feeds the GOAWAY
    last-stream-id field and the RFC 9113 sec 5.1.1 monotonicity check
    (a peer must not open a stream numbered below one it already
    opened)."""
    var max_local_stream_id: Int
    """Client role: highest stream id this endpoint has opened (0 if none).
    ``last_peer_stream_id`` only tracks peer-initiated ids, so without this
    a client cannot tell a stream it opened and finished with from one that
    was never opened (``_idle_id``)."""
    var local_max_frame_size: Int
    """The SETTINGS_MAX_FRAME_SIZE *we* advertise, and therefore the
    largest inbound frame we accept (RFC 9113 sec 4.2).

    Distinct from ``max_frame_size``, which the peer's SETTINGS
    overwrites to describe what *it* accepts and which egress sizes
    against. Sharing one field would let a peer raise our own inbound
    ceiling by advertising a large value."""
    var continuing_stream: Int
    """Stream whose header block is still open, ``0`` when none.

    RFC 9113 sec 6.10 makes a header block an atomic unit: between a
    HEADERS without END_HEADERS and the CONTINUATION that carries it,
    no other frame -- on any stream -- may appear."""
    var header_block: List[UInt8]
    """Accumulated header-block fragments for ``continuing_stream``.

    Decoding must wait for END_HEADERS: HPACK is a stream cipher over
    the whole block, so a field can straddle the HEADERS/CONTINUATION
    boundary and per-fragment decoding corrupts it."""
    var header_block_end_stream: Bool
    """END_STREAM seen on the HEADERS that opened ``header_block``."""
    var buffered_request_bytes: Int
    """Request body bytes buffered on streams whose request has not been
    taken yet (server side)."""
    var withheld_conn_credit: Int
    """Connection-level WINDOW_UPDATE credit not yet returned (server
    side): deferred to the end of the read that carried the DATA, or held
    back while ``buffered_request_bytes`` is over the cap."""
    var reset_by_us: List[Int]
    """Streams we sent RST_STREAM on, most recent last, bounded. DATA the
    peer had in flight for them is dropped quietly; it used to be a
    connection-level STREAM_CLOSED that tore down every other stream."""
    var header_block_refuse: Int
    """Non-zero: the open block belongs to a stream being refused, with
    this RST_STREAM error code. The block is still decoded when it
    completes -- RFC 9113 sec 4.3: every header block updates the
    connection-wide HPACK context, refused or not."""
    var header_block_continuations: Int
    """CONTINUATION frames seen on the open block (flood guard). Kept on
    the connection: at most one block is open (sec 6.10), and a refused
    stream has no entry in ``streams`` to count on."""
    var reset_streams: List[Int]
    """Stream ids that received an inbound RST_STREAM since the
    last :meth:`take_reset_streams` call (RFC 9113 §6.4). Drained
    by :class:`flare.http._h2_conn_handle.Http2ConnHandle` before each
    handler-dispatch round so per-stream :class:`CancelCell`
    plumbing can flip the right cell. The driver also tracks the
    transition via :class:`StreamState.CLOSED`; the explicit list
    exists so the reactor can react in O(1) per RST_STREAM rather
    than scanning every open stream."""

    def __init__(out self):
        self.streams = StreamSlab[Stream]()
        self.hpack_decoder = HpackDecoder()
        self.hpack_encoder = HpackEncoder()
        self.max_frame_size = H2_DEFAULT_FRAME_SIZE
        self.max_concurrent_streams = 100
        self.max_request_body_size = 10 * 1024 * 1024
        self.initial_window_size = 65535
        self.peer_initial_window_size = 65535
        self.max_header_list_size = 0  # unset / unbounded (RFC default)
        self.send_window = 65535
        self.recv_window = 65535
        self.goaway_received = False
        self.preface_seen = False
        self.settings_acked = False
        self.is_client = False
        self.enable_connect_protocol = False
        self.peer_header_table_size = 4096
        self.peer_enable_connect_protocol = False
        self.rst_stream_count = 0
        self.goaway_sent = False
        self.last_peer_stream_id = 0
        self.max_local_stream_id = 0
        self.local_max_frame_size = H2_DEFAULT_FRAME_SIZE
        self.continuing_stream = 0
        self.header_block = List[UInt8]()
        self.header_block_end_stream = False
        self.header_block_refuse = 0
        self.header_block_continuations = 0
        self.reset_by_us = List[Int]()
        self.buffered_request_bytes = 0
        self.withheld_conn_credit = 0
        self.reset_streams = List[Int]()

    def _make_settings(self, ack: Bool) -> Frame:
        """Server-side initial SETTINGS frame (or empty ACK).

        Emits one (id, value) pair for every server SETTING that
        differs from its RFC 9113 / RFC 7541 protocol default. The
        legacy default ``Connection()`` shape (``max_concurrent_streams
        = 100``, all others at RFC defaults) emits a single
        ``SETTINGS_MAX_CONCURRENT_STREAMS = 100`` pair so the wire
        bytes stay byte-for-byte identical to the original driver
        (``test_preface_only_emits_settings`` still passes
        unchanged). ``Http2Connection.with_config(Http2Config(...))``
        with non-default fields adds the corresponding pairs.
        """
        var f = Frame()
        f.header.type = FrameType.SETTINGS()
        f.header.stream_id = 0
        if ack:
            f.header.flags = FrameFlags(FrameFlags.ACK())
            return f^
        var p = List[UInt8]()

        # SETTINGS_HEADER_TABLE_SIZE = 0x1 — only when != RFC 7541 default.
        # The advertised value, not the decoder's current size: the
        # latter stays at 4096 until the peer's size update (HPACK-03).
        if self.hpack_decoder.settings_max_size != 4096:
            self._append_setting(p, 0x1, self.hpack_decoder.settings_max_size)

        # SETTINGS_MAX_CONCURRENT_STREAMS = 0x3 — flare always
        # advertises its bound (RFC 9113 §6.5.2 has no protocol
        # default; not advertising it lets a hostile peer open
        # arbitrarily many streams).
        self._append_setting(p, 0x3, self.max_concurrent_streams)

        # SETTINGS_INITIAL_WINDOW_SIZE = 0x4 — only when != RFC default.
        if self.initial_window_size != 65535:
            self._append_setting(p, 0x4, self.initial_window_size)

        # SETTINGS_MAX_FRAME_SIZE = 0x5 — only when != RFC default.
        if self.local_max_frame_size != H2_DEFAULT_FRAME_SIZE:
            self._append_setting(p, 0x5, self.local_max_frame_size)

        # SETTINGS_MAX_HEADER_LIST_SIZE = 0x6 — only when set
        # (``0`` = unset, RFC default is "unlimited").
        if self.max_header_list_size > 0:
            self._append_setting(p, 0x6, self.max_header_list_size)

        # SETTINGS_ENABLE_CONNECT_PROTOCOL = 0x8 (RFC 8441) --
        # only when the server has opted in. Tells the peer it
        # MAY use Extended CONNECT (``:method = CONNECT`` +
        # ``:protocol = websocket``) on this connection. Skipped
        # by default so a vanilla HTTP/2 server never accidentally
        # advertises a capability it can't service.
        if self.enable_connect_protocol:
            self._append_setting(p, 0x8, 1)

        f.payload = p^
        return f^

    def _append_setting(self, mut buf: List[UInt8], id: Int, value: Int):
        """Append one 6-byte SETTINGS pair (RFC 9113 §6.5.1):
        big-endian 2-byte id then big-endian 4-byte value."""
        buf.append(UInt8((id >> 8) & 0xFF))
        buf.append(UInt8(id & 0xFF))
        buf.append(UInt8((value >> 24) & 0xFF))
        buf.append(UInt8((value >> 16) & 0xFF))
        buf.append(UInt8((value >> 8) & 0xFF))
        buf.append(UInt8(value & 0xFF))

    def initial_settings(self) -> Frame:
        """The first SETTINGS frame the server emits after preface."""
        return self._make_settings(False)

    def _ensure_stream(mut self, sid: StreamId) raises -> Stream:
        if sid in self.streams:
            return self.streams[sid].copy()
        # A connection that serves many requests used to keep every
        # stream it ever saw: memory grew with the connection's age, and
        # every HEADERS walked the whole table to count active streams.
        # Once the table passes the threshold, drop every CLOSED entry.
        # That is amortised O(1) per stream, and it keeps recently
        # closed streams around for late frames.
        if len(self.streams) >= self._prune_threshold():
            self._prune_closed_streams()
        var s = Stream()
        s.id = sid
        s.state = StreamState.IDLE()
        s.send_window = self.peer_initial_window_size
        s.recv_window = self.initial_window_size
        return s^

    def note_local_stream(mut self, sid: Int):
        """Record that this endpoint opened stream ``sid`` (client role)."""
        if sid > self.max_local_stream_id:
            self.max_local_stream_id = sid

    def _idle_id(self, sid: Int) -> Bool:
        """Whether a stream id that is absent from the table names an *idle*
        stream (RFC 9113 sec 5.1), as opposed to one already closed and
        dropped from the table.

        Server role: ids above the highest the peer opened, and every even
        id. Client role:
        ``last_peer_stream_id`` stays 0, so use the highest id this client
        opened; an even id is server-initiated and, with push disabled, is
        never opened (H2-03).
        """
        if self.is_client:
            return sid > self.max_local_stream_id or (sid % 2) == 0
        # Server role: a client opens only odd ids (sec 5.1.1) and the
        # server opens none (push is disabled), so every even id is idle
        # whatever the highest request id is (H2-15).
        return sid > self.last_peer_stream_id or (sid % 2) == 0

    def _prune_threshold(self) -> Int:
        var t = self.max_concurrent_streams * 2
        return t if t > 256 else 256

    def _prune_closed_streams(mut self) raises:
        for sid in self.streams.ids():
            if self.streams[sid].state.value == StreamState.CLOSED().value:
                _ = self.streams.pop(sid)

    def _put_stream(mut self, var s: Stream):
        self.streams[s.id] = s^

    def _header_list_cap(self) -> Int:
        """Effective header-list byte ceiling: the negotiated
        ``max_header_list_size`` when set, else the hard fallback."""
        if self.max_header_list_size > 0:
            return self.max_header_list_size
        return _DEFAULT_HARD_HEADER_CAP

    def _header_block_ceiling(self) -> Int:
        """Hard ceiling on a header block, both as raw bytes accumulated
        across CONTINUATION frames and as decoded list size. Lists
        between the negotiated cap and this ceiling are decoded in full
        and refused with RST_STREAM, which keeps HPACK in step; past it
        the connection is closed."""
        var c = self._header_list_cap() * 4
        return c if c > 262144 else 262144

    def _rst_stream_frame(mut self, sid: Int, error_code: Int) -> Frame:
        """Build a RST_STREAM frame (RFC 9113 6.4), and remember that we
        reset ``sid``: frames the peer sent before our RST arrived must
        be ignored, not treated as errors (sec 5.1, "closed")."""
        self.reset_by_us.append(sid)
        if len(self.reset_by_us) > _RESET_BY_US_REMEMBERED:
            _ = self.reset_by_us.pop(0)
        var f = Frame()
        f.header.type = FrameType.RST_STREAM()
        f.header.stream_id = sid
        f.header.flags = FrameFlags(UInt8(0))
        var p = List[UInt8]()
        p.append(UInt8((error_code >> 24) & 0xFF))
        p.append(UInt8((error_code >> 16) & 0xFF))
        p.append(UInt8((error_code >> 8) & 0xFF))
        p.append(UInt8(error_code & 0xFF))
        f.payload = p^
        f.header.length = len(f.payload)
        return f^

    def _recount_buffered_request_bytes(mut self) -> Int:
        """Exact buffered total, from the streams still open. The running
        counter only goes down when a request is taken; resets and
        pruning drop bodies too, so it is recomputed whenever it claims
        the cap is reached. O(streams), and only near the cap."""
        var n = 0
        for entry in self.streams.items():
            if entry[1].state.value != StreamState.CLOSED().value:
                n += len(entry[1].data)
        self.buffered_request_bytes = n
        return n

    def release_request_credit(mut self, released: Int) -> List[Frame]:
        """Account ``released`` body bytes as handed to a handler, and
        return the withheld connection credit once buffering is back
        under the cap."""
        var out = List[Frame]()
        self.buffered_request_bytes -= released
        if self.buffered_request_bytes < 0:
            self.buffered_request_bytes = 0
        if (
            self.withheld_conn_credit > 0
            and self.buffered_request_bytes <= _MAX_BUFFERED_REQUEST_BYTES
        ):
            out.append(self._conn_window_update(self.withheld_conn_credit))
            self.withheld_conn_credit = 0
        return out^

    def _conn_window_update(mut self, credit: Int) -> Frame:
        """WINDOW_UPDATE(0, credit), adding ``credit`` back to
        ``recv_window``.

        Every connection-level credit this endpoint grants goes through
        here, so ``recv_window`` always equals the window the peer is
        entitled to (RFC 9113 sec 6.9.1). H2-01.
        """
        self.recv_window += credit
        return Self._window_update_frame(0, credit)

    def _close_if_known(mut self, sid: Int):
        if sid in self.streams:
            try:
                var s = self.streams[sid].copy()
                s.state = StreamState.CLOSED()
                self._put_stream(s^)
            except:
                pass

    @staticmethod
    def _window_update_frame(sid: Int, credit: Int) -> Frame:
        var f = Frame()
        f.header.type = FrameType.WINDOW_UPDATE()
        f.header.stream_id = sid
        f.payload.append(UInt8((credit >> 24) & 0x7F))
        f.payload.append(UInt8((credit >> 16) & 0xFF))
        f.payload.append(UInt8((credit >> 8) & 0xFF))
        f.payload.append(UInt8(credit & 0xFF))
        f.header.length = 4
        return f^

    def _goaway_frame(self, last_stream_id: Int, error_code: Int) -> Frame:
        """Build a GOAWAY frame (RFC 9113 6.8)."""
        var f = Frame()
        f.header.type = FrameType.GOAWAY()
        f.header.stream_id = 0
        f.header.flags = FrameFlags(UInt8(0))
        var p = List[UInt8]()
        var lsi = last_stream_id & 0x7FFFFFFF
        p.append(UInt8((lsi >> 24) & 0xFF))
        p.append(UInt8((lsi >> 16) & 0xFF))
        p.append(UInt8((lsi >> 8) & 0xFF))
        p.append(UInt8(lsi & 0xFF))
        p.append(UInt8((error_code >> 24) & 0xFF))
        p.append(UInt8((error_code >> 16) & 0xFF))
        p.append(UInt8((error_code >> 8) & 0xFF))
        p.append(UInt8(error_code & 0xFF))
        f.payload = p^
        f.header.length = len(f.payload)
        return f^

    def _conn_error(mut self, code: Int) -> List[Frame]:
        """Queue a GOAWAY carrying ``code`` and return it as the frame
        list for a connection error.

        RFC 9113 sec 5.4.1: a connection error is reported with GOAWAY
        before closing. Raising instead drops the connection with no
        frame at all, which leaves a conforming peer unable to tell a
        protocol rejection from a crash or a dead network."""
        var out = List[Frame]()
        if not self.goaway_sent:
            self.goaway_sent = True
            out.append(self._goaway_frame(self.last_peer_stream_id, code))
        return out^

    def _strip_pad_and_priority(
        self, f: Frame, has_priority_field: Bool
    ) raises -> List[UInt8]:
        """Return the frame's real payload with the RFC 9113 sec 6.1 /
        sec 6.2 padding and priority prefixes removed.

        Raises when the declared pad length does not leave room for
        itself, which sec 6.1 makes a connection error."""
        ref p = f.payload
        var start = 0
        var end = len(p)
        if f.header.flags.has(FrameFlags.PADDED()):
            if end < 1:
                raise Error("h2: PADDED frame with empty payload")
            var pad = Int(p[0])
            start = 1
            if pad > end - 1:
                raise Error("h2: pad length exceeds payload")
            end -= pad
        if has_priority_field and f.header.flags.has(FrameFlags.PRIORITY()):
            if end - start < 5:
                raise Error("h2: PRIORITY prefix truncated")
            start += 5
        return List[UInt8](Span(p)[start:end])

    @staticmethod
    def _is_connection_specific(name: String) -> Bool:
        """RFC 9113 sec 8.2.2: fields that carry HTTP/1.1 connection
        semantics and are malformed in HTTP/2."""
        return (
            name == "connection"
            or name == "keep-alive"
            or name == "proxy-connection"
            or name == "transfer-encoding"
            or name == "upgrade"
        )

    @staticmethod
    def _is_request_pseudo(name: String) -> Bool:
        return (
            name == ":method"
            or name == ":scheme"
            or name == ":path"
            or name == ":authority"
            or name == ":protocol"
        )

    def _validate_request_headers(
        self, hdrs: List[HpackHeader], is_trailers: Bool
    ) -> Bool:
        """See :func:`validate_request_fields`."""
        var method_at = -1
        var path_at = -1
        return validate_request_fields(
            hdrs, is_trailers, self.enable_connect_protocol, method_at, path_at
        )

    @staticmethod
    def _declared_content_length(hdrs: List[HpackHeader]) -> Int:
        """The request's ``content-length``: ``-1`` when absent, ``-2``
        when malformed, otherwise the number every field denotes.

        RFC 9110 sec 8.6: ``Content-Length = 1*DIGIT``; a recipient MUST
        prevent integer-conversion overflow, and a message whose
        content-length fields differ is malformed. The value used to be
        folded into a wrapping 64-bit ``Int`` (2^64 + 5 read as 5) from the
        first field only, so flare's view of the body length could differ
        from an intermediary's (H2-05).
        """
        var declared = -1
        for i in range(len(hdrs)):
            if hdrs[i].name == "content-length":
                var v = hdrs[i].value
                if v.byte_length() == 0:
                    return -2
                var acc = 0
                var p = v.unsafe_ptr()
                for k in range(v.byte_length()):
                    var c = Int(p[unsafe_offset=k])
                    if c < 48 or c > 57:
                        return -2
                    if acc > (Int.MAX - (c - 48)) // 10:
                        return -2
                    acc = acc * 10 + (c - 48)
                if declared >= 0 and acc != declared:
                    return -2
                declared = acc
        return declared

    def _active_stream_count(self) -> Int:
        """Streams that count against SETTINGS_MAX_CONCURRENT_STREAMS
        (RFC 9113 sec 5.1.2: open plus either half-closed state).
        ``Stream.slab_active`` is the predicate; the slab keeps the
        count exact on every write."""
        return self.streams.active_count()

    def _commit_header_block(mut self, sid: StreamId) raises -> List[Frame]:
        """Decode the accumulated header block for ``sid``, validate it,
        and apply the resulting stream-state transition.

        Decoding happens here rather than per frame because HPACK is
        stateful across the whole block."""
        var out = List[Frame]()
        var block = self.header_block^
        self.header_block = List[UInt8]()
        var end_stream = self.header_block_end_stream
        self.header_block_end_stream = False

        var hdrs: List[HpackHeader]
        try:
            hdrs = self.hpack_decoder.decode(
                Span[UInt8, _](block), self._header_block_ceiling()
            )
        except e:
            # A block expanding past the ceiling is a decode bomb, and
            # the decode stopped midway: the table is out of step.
            if HPACK_BUDGET_ERROR in String(e):
                return self._conn_error(
                    Http2ErrorCode.ENHANCE_YOUR_CALM().value
                )
            # sec 4.3: the HPACK context is connection-wide, so a
            # decode failure poisons every later block.
            return self._conn_error(Http2ErrorCode.COMPRESSION_ERROR().value)

        var refuse = self.header_block_refuse
        self.header_block_refuse = 0
        if refuse != 0:
            # Decoded only to keep HPACK in step; the fields are dropped.
            out.append(self._rst_stream_frame(sid, refuse))
            if sid in self.streams:
                var rs = self.streams[sid].copy()
                rs.state = StreamState.CLOSED()
                self._put_stream(rs^)
            return out^

        if sid not in self.streams:
            self._put_stream(self._ensure_stream(sid))
        var is_trailers = self.streams[sid].headers_complete
        var cap = self._header_list_cap()
        var is_client = self.is_client
        var valid = is_client or self._validate_request_headers(
            hdrs, is_trailers
        )
        # The record is edited in place from here on. Every exit
        # finishes writing it before the next call on ``self`` (the
        # RST_STREAM it queues), and nothing below touches the table.
        ref s = self.streams.edit(sid)

        # Size cap first: it is the DoS guard, so it should fire on an
        # oversized list whether or not the list is also malformed.
        for j in range(len(hdrs)):
            s.header_list_bytes += (
                hdrs[j].name.byte_length() + hdrs[j].value.byte_length() + 32
            )
            if s.header_list_bytes > cap:
                s.state = StreamState.CLOSED()
                out.append(
                    self._rst_stream_frame(
                        sid, Http2ErrorCode.ENHANCE_YOUR_CALM().value
                    )
                )
                return out^

        if not valid:
            s.state = StreamState.CLOSED()
            out.append(
                self._rst_stream_frame(
                    sid, Http2ErrorCode.PROTOCOL_ERROR().value
                )
            )
            return out^

        if is_client:
            # RFC 9113 sec 8.1.1: a malformed response "MUST be treated
            # as a stream error of type PROTOCOL_ERROR". These checks
            # used to raise, and Connection.handle_frame raises straight
            # out through Http2ClientConnection.feed, whose contract is
            # for the caller to GOAWAY and close the socket. So one bad
            # response on stream 5 tore down streams 1, 3 and 7 with it.
            # Raising also discarded the stream record's update, including
            # the recv_window decrement taken for this frame, and left a
            # caller that recovers with flow-control accounting the peer
            # does not share.
            #
            # The same function already answers three other violations
            # this way: the header-list cap and the server-side request
            # check above, and the content-length mismatch below.
            var bad = False
            var status = 0
            var regular = False
            for field in hdrs:
                if (
                    field.name.byte_length() == 0
                    or field.name != field.name.lower()
                    or Connection._is_connection_specific(field.name)
                ):
                    bad = True
                    break
                if field.name == ":status":
                    if (
                        is_trailers
                        or status != 0
                        or regular
                        or field.value.byte_length() != 3
                    ):
                        bad = True
                        break
                    var digits_ok = True
                    for b in field.value.as_bytes():
                        if b < 48 or b > 57:
                            digits_ok = False
                            break
                    if not digits_ok:
                        bad = True
                        break
                    status = Int(field.value)
                elif field.name.startswith(":"):
                    bad = True
                    break
                else:
                    regular = True
                    if is_trailers and field.name == "content-length":
                        bad = True
                        break
            if not bad:
                var declared = -1
                for field in hdrs:
                    if field.name == "content-length":
                        var n = 0
                        var bytes = field.value.as_bytes()
                        if len(bytes) == 0:
                            bad = True
                            break
                        var num_ok = True
                        for b in bytes:
                            if (
                                b < 48
                                or b > 57
                                or n > (Int.MAX - Int(b - 48)) // 10
                            ):
                                num_ok = False
                                break
                            n = n * 10 + Int(b - 48)
                        if not num_ok:
                            bad = True
                            break
                        if declared >= 0 and n != declared:
                            bad = True
                            break
                        declared = n
            var informational = False
            if not bad:
                if not is_trailers:
                    if status < 100 or status > 599 or status == 101:
                        bad = True
                    elif status < 200:
                        if end_stream:
                            bad = True
                        else:
                            informational = True
                    elif status == 204 or status == 304:
                        s.response_body_allowed = False
                elif not end_stream:
                    bad = True
            if bad:
                s.state = StreamState.CLOSED()
                s.data = List[UInt8]()
                s.headers = List[HpackHeader]()
                out.append(
                    self._rst_stream_frame(
                        sid, Http2ErrorCode.PROTOCOL_ERROR().value
                    )
                )
                return out^
            if informational:
                return out^

        for j in range(len(hdrs)):
            # RFC 8441 sec 4: capture ``:protocol`` on Extended CONNECT
            # so the WsServer bridge can route it.
            if hdrs[j].name == ":protocol":
                s.extended_connect_protocol = hdrs[j].value
        if not is_trailers:
            s.content_length = Connection._declared_content_length(hdrs)
        # The decoded list is ours: hand it over rather than copy it.
        if len(s.headers) == 0:
            s.headers = hdrs^
        else:
            s.headers.extend(hdrs^)
        if not is_trailers:
            s.initial_header_count = len(s.headers)
            if is_client and not s.response_body_allowed:
                s.content_length = -1
        s.headers_complete = True

        if s.content_length == -2:
            # A malformed content-length (non-digits, overflow, or fields
            # that disagree) makes the request malformed (RFC 9113 sec
            # 8.1.1): stream error, not a body length to trust.
            s.state = StreamState.CLOSED()
            s.data = List[UInt8]()
            s.headers = List[HpackHeader]()
            out.append(
                self._rst_stream_frame(
                    sid, Http2ErrorCode.PROTOCOL_ERROR().value
                )
            )
            return out^

        if end_stream:
            # sec 8.1.2.6: a declared content-length must match the DATA
            # actually delivered.
            if (
                s.content_length >= 0
                and s.received_body_bytes != s.content_length
            ):
                s.state = StreamState.CLOSED()
                out.append(
                    self._rst_stream_frame(
                        sid, Http2ErrorCode.PROTOCOL_ERROR().value
                    )
                )
                return out^
            s.data_complete = True
            if (
                is_client
                and s.state.value == StreamState.HALF_CLOSED_LOCAL().value
            ):
                s.state = StreamState.CLOSED()
            else:
                s.state = StreamState.HALF_CLOSED_REMOTE()
        else:
            if (
                is_client
                and s.state.value == StreamState.HALF_CLOSED_LOCAL().value
            ):
                pass
            else:
                s.state = StreamState.OPEN()
        return out^

    def handle_frame(mut self, var f: Frame) raises -> List[Frame]:
        """Apply ``f`` to the connection state, return reply frames."""
        var out = List[Frame]()
        var ft = f.header.type.value
        var sid = f.header.stream_id
        # Payload length, not ``header.length``: the wire decoder keeps
        # the two in step, but in-process callers build a frame by
        # setting ``payload`` alone and leave the header field at zero.
        var plen = len(f.payload)

        # ── RFC 9113 sec 6.10: an open header block is atomic ────────
        # Between a HEADERS without END_HEADERS and its closing
        # CONTINUATION nothing else may arrive, on this stream or any
        # other. Checked before everything else because a frame that
        # interleaves here is a connection error whatever else is wrong
        # with it.
        if self.continuing_stream != 0:
            if ft != FrameType.CONTINUATION().value or sid != (
                self.continuing_stream
            ):
                return self._conn_error(Http2ErrorCode.PROTOCOL_ERROR().value)
            self.header_block_continuations += 1
            if self.header_block_continuations > _CONTINUATION_FRAME_CAP:
                # CONTINUATION flood (CVE-2024-27316).
                self.continuing_stream = 0
                self.header_block = List[UInt8]()
                return self._conn_error(
                    Http2ErrorCode.ENHANCE_YOUR_CALM().value
                )
            # This branch returns before the frame-size check below, so
            # each CONTINUATION was accepted at up to 16 MiB: 64 of them
            # buffered a gigabyte. It also stripped padding, a flag
            # CONTINUATION does not have (RFC 9113 sec 6.10).
            if plen > self.local_max_frame_size:
                self.continuing_stream = 0
                self.header_block = List[UInt8]()
                return self._conn_error(Http2ErrorCode.FRAME_SIZE_ERROR().value)
            if len(self.header_block) + plen > self._header_block_ceiling():
                self.continuing_stream = 0
                self.header_block = List[UInt8]()
                return self._conn_error(
                    Http2ErrorCode.ENHANCE_YOUR_CALM().value
                )
            self.header_block.extend(Span[UInt8, _](f.payload))
            if not f.header.flags.has(FrameFlags.END_HEADERS()):
                return out^
            self.continuing_stream = 0
            return self._commit_header_block(sid)

        # ── RFC 9113 sec 6 frame-shape validation ────────────────────
        # Each of these is a connection error the peer must be told
        # about. Checked before any per-type handling so a malformed
        # frame never reaches state that assumes it is well-formed.
        if ft == FrameType.PING().value:
            if sid != 0:
                return self._conn_error(Http2ErrorCode.PROTOCOL_ERROR().value)
            if plen != 8:
                return self._conn_error(Http2ErrorCode.FRAME_SIZE_ERROR().value)
        elif ft == FrameType.GOAWAY().value:
            if sid != 0:
                return self._conn_error(Http2ErrorCode.PROTOCOL_ERROR().value)
            # sec 6.8: last-stream-id (4) + error code (4), then optional
            # debug data; anything shorter is too small for its mandatory
            # fields (sec 4.2).
            if plen < 8:
                return self._conn_error(Http2ErrorCode.FRAME_SIZE_ERROR().value)
        elif ft == FrameType.SETTINGS().value:
            if sid != 0:
                return self._conn_error(Http2ErrorCode.PROTOCOL_ERROR().value)
            if f.header.flags.has(FrameFlags.ACK()) and plen != 0:
                return self._conn_error(Http2ErrorCode.FRAME_SIZE_ERROR().value)
            if (plen % 6) != 0:
                return self._conn_error(Http2ErrorCode.FRAME_SIZE_ERROR().value)
        elif ft == FrameType.PRIORITY().value:
            if sid == 0:
                return self._conn_error(Http2ErrorCode.PROTOCOL_ERROR().value)
            if plen != 5:
                return self._conn_error(Http2ErrorCode.FRAME_SIZE_ERROR().value)
            # sec 5.3.1: a stream cannot depend on itself.
            var dep = (
                (Int(f.payload[0]) << 24)
                | (Int(f.payload[1]) << 16)
                | (Int(f.payload[2]) << 8)
                | Int(f.payload[3])
            ) & 0x7FFFFFFF
            if dep == sid:
                # sec 5.1: RST_STREAM must not be sent on an idle stream,
                # so there the only report is a connection error (H2-16).
                if sid not in self.streams and self._idle_id(sid):
                    return self._conn_error(
                        Http2ErrorCode.PROTOCOL_ERROR().value
                    )
                out.append(
                    self._rst_stream_frame(
                        sid, Http2ErrorCode.PROTOCOL_ERROR().value
                    )
                )
                self._close_if_known(sid)
                return out^
        elif ft == FrameType.RST_STREAM().value:
            if sid == 0:
                return self._conn_error(Http2ErrorCode.PROTOCOL_ERROR().value)
            if plen != 4:
                return self._conn_error(Http2ErrorCode.FRAME_SIZE_ERROR().value)
            # sec 6.4: RST_STREAM on a stream the peer never opened.
            if sid not in self.streams and self._idle_id(sid):
                return self._conn_error(Http2ErrorCode.PROTOCOL_ERROR().value)
        elif ft == FrameType.WINDOW_UPDATE().value:
            if plen != 4:
                return self._conn_error(Http2ErrorCode.FRAME_SIZE_ERROR().value)
        elif ft == FrameType.DATA().value:
            if sid == 0:
                return self._conn_error(Http2ErrorCode.PROTOCOL_ERROR().value)
        elif ft == FrameType.PUSH_PROMISE().value:
            # sec 8.4: we advertise SETTINGS_ENABLE_PUSH = 0, so a
            # client sending one is a protocol violation. flare never
            # originates push either.
            return self._conn_error(Http2ErrorCode.PROTOCOL_ERROR().value)

        # sec 4.2: any frame larger than the size we advertised.
        if plen > self.local_max_frame_size:
            return self._conn_error(Http2ErrorCode.FRAME_SIZE_ERROR().value)

        # sec 5.1.1: peer-initiated stream ids are odd and must strictly
        # increase. An id at or below the highest one seen that is not
        # still in the table was used up already: finished, or refused
        # (a refused stream is never stored but still consumes its id).
        # Before any stream id has been seen there is nothing to reuse;
        # stream 0 is rejected further down.
        if ft == FrameType.HEADERS().value and not self.is_client:
            if sid != 0 and (sid % 2) == 0:
                return self._conn_error(Http2ErrorCode.PROTOCOL_ERROR().value)
            if (
                self.last_peer_stream_id > 0
                and sid <= self.last_peer_stream_id
                and sid not in self.streams
            ):
                return self._conn_error(Http2ErrorCode.PROTOCOL_ERROR().value)
            if sid > self.last_peer_stream_id:
                self.last_peer_stream_id = sid

        if ft == FrameType.SETTINGS().value:
            if f.header.flags.has(FrameFlags.ACK()):
                self.settings_acked = True
                return out^
            # Apply each (id, value) pair.
            if (f.header.length % 6) != 0:
                raise Error("h2: SETTINGS payload not a multiple of 6")
            var i = 0
            while i + 6 <= len(f.payload):
                var id = (Int(f.payload[i]) << 8) | Int(f.payload[i + 1])
                var v = (
                    (Int(f.payload[i + 2]) << 24)
                    | (Int(f.payload[i + 3]) << 16)
                    | (Int(f.payload[i + 4]) << 8)
                    | Int(f.payload[i + 5])
                )
                # RFC 9113 sec 6.5.2 bounds. Out-of-range values are
                # connection errors, not values to clamp: accepting one
                # silently desynchronises both ends' idea of the window.
                var bad = h2_setting_error(id, v)
                if bad != 0:
                    return self._conn_error(bad)

                if id == 0x4:  # SETTINGS_INITIAL_WINDOW_SIZE
                    # sec 6.9.2: the change is a delta applied to every
                    # existing stream's send window, and the result may
                    # legitimately go negative (the peer over-sent
                    # against the older, larger window).
                    var delta = v - self.peer_initial_window_size
                    self.peer_initial_window_size = v
                    if delta != 0:
                        var ids = List[Int]()
                        for entry in self.streams.items():
                            ids.append(entry[0])
                        for k in range(len(ids)):
                            var st2 = self.streams[ids[k]].copy()
                            # A closed stream has no window to adjust; its
                            # stale one could otherwise trip
                            # FLOW_CONTROL_ERROR on a healthy connection.
                            if st2.state.value == StreamState.CLOSED().value:
                                continue
                            if st2.send_window + delta > _MAX_WINDOW:
                                return self._conn_error(
                                    Http2ErrorCode.FLOW_CONTROL_ERROR().value
                                )
                            st2.send_window += delta
                            self._put_stream(st2^)
                elif id == 0x5:  # SETTINGS_MAX_FRAME_SIZE
                    self.max_frame_size = v
                elif id == 0x1:  # SETTINGS_HEADER_TABLE_SIZE
                    # The *peer's* decoder limit: it bounds what our
                    # encoder may index (RFC 9113 sec 6.5.2), never our
                    # decoder, whose size only an in-band update changes.
                    self.peer_header_table_size = v
                elif id == 0x8:  # SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 8441)
                    # Peer is advertising whether Extended CONNECT
                    # is allowed. RFC 8441 §3: on the server side
                    # only the client's value is significant (server
                    # MUST NOT send 0 after sending 1). We just
                    # latch whatever the peer sent so the
                    # client-side facade can read it.
                    self.peer_enable_connect_protocol = v != 0
                i += 6
            out.append(self._make_settings(True))
            return out^

        if ft == FrameType.PING().value:
            if f.header.flags.has(FrameFlags.ACK()):
                return out^
            var ack = Frame()
            ack.header.type = FrameType.PING()
            ack.header.flags = FrameFlags(FrameFlags.ACK())
            ack.header.stream_id = 0
            ack.payload = f.payload.copy()
            out.append(ack^)
            return out^

        if ft == FrameType.WINDOW_UPDATE().value:
            var inc = (
                (Int(f.payload[0]) << 24)
                | (Int(f.payload[1]) << 16)
                | (Int(f.payload[2]) << 8)
                | Int(f.payload[3])
            ) & 0x7FFFFFFF
            if inc == 0:
                # sec 6.9: zero is a connection error on stream 0 and a
                # stream error otherwise.
                if sid == 0:
                    return self._conn_error(
                        Http2ErrorCode.PROTOCOL_ERROR().value
                    )
                # sec 5.1: no RST_STREAM on an idle stream (H2-16).
                if sid not in self.streams and self._idle_id(sid):
                    return self._conn_error(
                        Http2ErrorCode.PROTOCOL_ERROR().value
                    )
                out.append(
                    self._rst_stream_frame(
                        sid, Http2ErrorCode.PROTOCOL_ERROR().value
                    )
                )
                # A reset stream is closed (sec 5.1). Leaving it open let
                # the handler run and keep sending on it.
                self._close_if_known(sid)
                return out^
            if sid == 0:
                # sec 6.9.1: a window may not grow past 2^31-1.
                if self.send_window + inc > _MAX_WINDOW:
                    return self._conn_error(
                        Http2ErrorCode.FLOW_CONTROL_ERROR().value
                    )
                self.send_window += inc
            else:
                if sid not in self.streams:
                    # sec 5.1: WINDOW_UPDATE on an idle stream.
                    if self._idle_id(sid):
                        return self._conn_error(
                            Http2ErrorCode.PROTOCOL_ERROR().value
                        )
                    return out^
                var s = self.streams[sid].copy()
                if s.send_window + inc > _MAX_WINDOW:
                    out.append(
                        self._rst_stream_frame(
                            sid, Http2ErrorCode.FLOW_CONTROL_ERROR().value
                        )
                    )
                    s.state = StreamState.CLOSED()
                    self._put_stream(s^)
                    return out^
                s.send_window += inc
                self._put_stream(s^)
            return out^

        if ft == FrameType.HEADERS().value:
            if f.header.stream_id == 0:
                # sec 6.2: HEADERS on stream 0 is a connection error. A
                # raise would leave the connection without a GOAWAY.
                return self._conn_error(Http2ErrorCode.PROTOCOL_ERROR().value)
            # sec 5.1.1: a client opens every stream it uses, and with
            # push disabled the server never opens one, so a response
            # HEADERS on an id the client has no stream for (idle, or
            # even) is an unexpected stream identifier.
            if self.is_client and f.header.stream_id not in self.streams:
                return self._conn_error(Http2ErrorCode.PROTOCOL_ERROR().value)
            # sec 5.1: a stream the peer already ended, or one it has
            # closed, must not carry another HEADERS. A second HEADERS
            # on an open stream is trailers and must end the stream.
            # Refusals below record a code rather than returning at
            # once: the block must still be decoded (sec 4.3), or its
            # dynamic-table inserts are lost and every later block on the
            # connection decodes against the wrong table.
            var refuse = 0
            if f.header.stream_id in self.streams:
                var st = self.streams[f.header.stream_id].state.value
                var prev_complete = self.streams[
                    f.header.stream_id
                ].headers_complete
                if st == StreamState.CLOSED().value:
                    return self._conn_error(
                        Http2ErrorCode.STREAM_CLOSED().value
                    )
                if st == StreamState.HALF_CLOSED_REMOTE().value:
                    # sec 5.1: the peer already sent END_STREAM, in either
                    # role (a server's response, a client's request).
                    return self._conn_error(
                        Http2ErrorCode.STREAM_CLOSED().value
                    )
                if (
                    not self.is_client
                    and prev_complete
                    and not f.header.flags.has(FrameFlags.END_STREAM())
                ):
                    # sec 8.1: trailers must carry END_STREAM.
                    refuse = Http2ErrorCode.PROTOCOL_ERROR().value
            # sec 5.1.2: refuse a stream past the concurrency limit we
            # advertised instead of serving it.
            # A limit of 0 is not special (sec 6.5.2): it admits no stream,
            # which is how an operator drains a server.
            if (
                refuse == 0
                and not self.is_client
                and f.header.stream_id not in self.streams
                and self._active_stream_count() >= self.max_concurrent_streams
            ):
                refuse = Http2ErrorCode.REFUSED_STREAM().value
            # sec 5.3.1: the priority prefix must not name this stream.
            if f.header.flags.has(FrameFlags.PRIORITY()):
                var off = 1 if f.header.flags.has(FrameFlags.PADDED()) else 0
                if len(f.payload) >= off + 4:
                    var hdep = (
                        (Int(f.payload[off]) << 24)
                        | (Int(f.payload[off + 1]) << 16)
                        | (Int(f.payload[off + 2]) << 8)
                        | Int(f.payload[off + 3])
                    ) & 0x7FFFFFFF
                    if hdep == f.header.stream_id:
                        return self._conn_error(
                            Http2ErrorCode.PROTOCOL_ERROR().value
                        )
            var frag: List[UInt8]
            try:
                frag = self._strip_pad_and_priority(f, True)
            except:
                return self._conn_error(Http2ErrorCode.PROTOCOL_ERROR().value)
            self.header_block = frag^
            self.header_block_end_stream = f.header.flags.has(
                FrameFlags.END_STREAM()
            )
            self.header_block_refuse = refuse
            self.header_block_continuations = 0
            if refuse == 0:
                var s = self._ensure_stream(f.header.stream_id)
                s.continuation_count = 0
                self._put_stream(s^)
            if not f.header.flags.has(FrameFlags.END_HEADERS()):
                # Block stays open; only CONTINUATION on this stream may
                # follow (sec 6.10).
                self.continuing_stream = f.header.stream_id
                return out^
            return self._commit_header_block(f.header.stream_id)

        if ft == FrameType.CONTINUATION().value:
            # Reaching here means no block is open: a CONTINUATION that
            # matched ``continuing_stream`` was handled above.
            return self._conn_error(Http2ErrorCode.PROTOCOL_ERROR().value)

        if ft == FrameType.DATA().value:
            # RFC 9113 sec 6.9.1: DATA that does not fit the connection
            # window we granted is a connection error, whether or not the
            # frame is then processed. Until this check existed the
            # connection window was never enforced, so the 64 MiB
            # buffered-request cap below only stopped a peer that chose to
            # obey the credit it withheld (H2-01).
            if plen > self.recv_window:
                return self._conn_error(
                    Http2ErrorCode.FLOW_CONTROL_ERROR().value
                )
            self.recv_window -= plen
            if sid in self.reset_by_us:
                # In flight before our RST_STREAM reached the peer:
                # ignore it, but hand back the connection-level credit it
                # used, or the connection window drains away.
                if plen > 0:
                    out.append(self._conn_window_update(plen))
                return out^
            if sid not in self.streams:
                # sec 5.1: DATA on a stream that was never opened is
                # PROTOCOL_ERROR; on one already gone, STREAM_CLOSED.
                if self._idle_id(sid):
                    return self._conn_error(
                        Http2ErrorCode.PROTOCOL_ERROR().value
                    )
                return self._conn_error(Http2ErrorCode.STREAM_CLOSED().value)
            var s = self.streams.pop(sid)
            var st = s.state.value
            if (
                st == StreamState.CLOSED().value
                or st == StreamState.HALF_CLOSED_REMOTE().value
            ):
                # The peer already ended its half; more DATA is not
                # allowed to arrive on it. Tested before the "no response
                # head yet" case below: a stream the server reset before
                # answering is closed, so its DATA is STREAM_CLOSED, not
                # PROTOCOL_ERROR (RFC 9113 sec 5.1, H2-20).
                self._put_stream(s^)
                return self._conn_error(Http2ErrorCode.STREAM_CLOSED().value)
            if self.is_client and not s.headers_complete:
                # RFC 9113 sec 8.1 / 8.1.1: a response that starts with DATA
                # is malformed, and a malformed response is a stream error
                # (sec 5.4.2), so one bad stream cannot take its siblings
                # down. Reset it, and return the frame's connection credit
                # as the 204-body branch below does (DOC-03).
                out.append(
                    self._rst_stream_frame(
                        sid, Http2ErrorCode.PROTOCOL_ERROR().value
                    )
                )
                s.state = StreamState.CLOSED()
                s.data = List[UInt8]()
                s.headers = List[HpackHeader]()
                self._put_stream(s^)
                if plen > 0:
                    out.append(self._conn_window_update(plen))
                return out^
            var body: List[UInt8]
            try:
                body = self._strip_pad_and_priority(f, False)
            except:
                self._put_stream(s^)
                return self._conn_error(Http2ErrorCode.PROTOCOL_ERROR().value)
            # Flow control is accounted on the whole frame payload,
            # padding included (sec 6.9.1).
            s.recv_window -= len(f.payload)
            if s.recv_window < 0:
                out.append(
                    self._rst_stream_frame(
                        sid, Http2ErrorCode.FLOW_CONTROL_ERROR().value
                    )
                )
                s.state = StreamState.CLOSED()
                self._put_stream(s^)
                # The discarded DATA still counted against the connection
                # window (RFC 9113 sec 6.9): give its credit back or the
                # peer's window shrinks for good (H2-09).
                if len(f.payload) > 0:
                    out.append(self._conn_window_update(len(f.payload)))
                return out^
            if self.is_client and not s.response_body_allowed and len(body) > 0:
                # Stream error, for the same reason as the response-head
                # checks above: one peer sending DATA on its own 204 must
                # not close every other stream on the connection.
                out.append(
                    self._rst_stream_frame(
                        sid, Http2ErrorCode.PROTOCOL_ERROR().value
                    )
                )
                s.state = StreamState.CLOSED()
                s.data = List[UInt8]()
                s.headers = List[HpackHeader]()
                self._put_stream(s^)
                if len(f.payload) > 0:
                    out.append(self._conn_window_update(len(f.payload)))
                return out^
            if not self.is_client and len(body) > (
                self.max_request_body_size - len(s.data)
            ):
                out.append(
                    self._rst_stream_frame(
                        sid, Http2ErrorCode.ENHANCE_YOUR_CALM().value
                    )
                )
                s.data = List[UInt8]()
                # Drop the header list too. Nothing in the tree removes a
                # CLOSED stream from Connection.streams, and
                # _active_stream_count skips closed streams, so the peer
                # is not throttled by the concurrency limit either. It
                # could otherwise open stream after stream, each with a
                # header list up to the cap and one oversized DATA frame,
                # and keep every one of those lists alive for the life of
                # the connection -- trading a bounded body buffer for
                # unbounded header retention. Safe here:
                # take_completed_streams skips CLOSED streams and
                # take_request is never reached for one.
                s.headers = List[HpackHeader]()
                s.state = StreamState.CLOSED()
                self._put_stream(s^)
                if len(f.payload) > 0:
                    out.append(self._conn_window_update(len(f.payload)))
                return out^
            s.data.extend(Span[UInt8, _](body))
            s.received_body_bytes += len(body)
            # sec 8.1.1: more DATA than content-length declared is
            # malformed on the frame that goes over, not only at
            # END_STREAM -- waiting let a peer buffer past its own claim.
            if (
                not self.is_client
                and s.content_length >= 0
                and s.received_body_bytes > s.content_length
            ):
                out.append(
                    self._rst_stream_frame(
                        sid, Http2ErrorCode.PROTOCOL_ERROR().value
                    )
                )
                s.data = List[UInt8]()
                s.state = StreamState.CLOSED()
                self._put_stream(s^)
                if len(f.payload) > 0:
                    out.append(self._conn_window_update(len(f.payload)))
                return out^
            if not self.is_client:
                self.buffered_request_bytes += len(body)
            # Padding is immediately consumed. Streaming DATA credit is
            # returned by drain_body, not merely by pumping the socket.
            var credit = len(f.payload)
            if s.defer_body_credit:
                credit -= len(body)
                s.pending_body_credit += len(body)
            s.recv_window += credit
            if f.header.flags.has(FrameFlags.END_STREAM()):
                # sec 8.1.2.6: content-length must match what arrived.
                if (
                    s.content_length >= 0
                    and s.received_body_bytes != s.content_length
                ):
                    out.append(
                        self._rst_stream_frame(
                            sid, Http2ErrorCode.PROTOCOL_ERROR().value
                        )
                    )
                    s.state = StreamState.CLOSED()
                    self._put_stream(s^)
                    # Credit for the discarded DATA goes back too (H2-09).
                    if len(f.payload) > 0:
                        out.append(self._conn_window_update(len(f.payload)))
                    return out^
                s.data_complete = True
                # Client-side: a stream we've already half-closed
                # locally that the peer ends fully closes.
                if (
                    self.is_client
                    and s.state.value == StreamState.HALF_CLOSED_LOCAL().value
                ):
                    s.state = StreamState.CLOSED()
                else:
                    s.state = StreamState.HALF_CLOSED_REMOTE()
            # sec 5.1: nothing but PRIORITY may be sent on a closed
            # stream (H2-19), and once the peer has ended its side
            # (END_STREAM, closed or half-closed remote) it sends no more
            # DATA, so stream credit is useless to it. No stream-level
            # WINDOW_UPDATE for a frame that ends the stream; the
            # connection-level credit below still goes.
            var end_stream = f.header.flags.has(FrameFlags.END_STREAM())
            self._put_stream(s^)
            # Connection credit lets unrelated streams progress; each
            # streaming response remains bounded by its own receive window.
            #
            # Server side, the frame's connection credit is held in
            # withheld_conn_credit, and Http2Connection.feed returns it
            # in one WINDOW_UPDATE(0) once the read's frames are handled
            # (release_request_credit). Request bodies are buffered until
            # END_STREAM, so past _MAX_BUFFERED_REQUEST_BYTES that
            # release keeps the credit back, which stalls the peer, until
            # handlers take their bodies. The running counter is recounted
            # here because resets and pruning drop bodies without
            # lowering it.
            if len(f.payload) > 0:
                if credit > 0 and not end_stream:
                    out.append(Self._window_update_frame(sid, credit))
                if not self.is_client:
                    if (
                        self.buffered_request_bytes
                        > _MAX_BUFFERED_REQUEST_BYTES
                    ):
                        _ = self._recount_buffered_request_bytes()
                    self.withheld_conn_credit += len(f.payload)
                else:
                    out.append(
                        self._conn_window_update(
                            len(f.payload) + self.withheld_conn_credit
                        )
                    )
                    self.withheld_conn_credit = 0
            return out^

        if ft == FrameType.GOAWAY().value:
            self.goaway_received = True
            return out^

        if ft == FrameType.RST_STREAM().value:
            if f.header.stream_id in self.streams:
                var s = self.streams[f.header.stream_id].copy()
                s.state = StreamState.CLOSED()
                self._put_stream(s^)
                self.reset_streams.append(f.header.stream_id)
            # Rapid-reset mitigation (CVE-2023-44487): a flood of
            # RST_STREAMs forces stream churn without tripping the
            # concurrency limit. Past the lifetime threshold, GOAWAY
            # the connection with ENHANCE_YOUR_CALM (once).
            self.rst_stream_count += 1
            if (
                self.rst_stream_count > _RST_FLOOD_THRESHOLD
                and not self.goaway_sent
            ):
                self.goaway_sent = True
                out.append(
                    self._goaway_frame(
                        f.header.stream_id,
                        Http2ErrorCode.ENHANCE_YOUR_CALM().value,
                    )
                )
            return out^

        if ft == FrameType.PRIORITY().value:
            # Accept and ignore (RFC 9113 §5.3.2 deprecated).
            return out^

        # Unknown frame types MUST be ignored (RFC 9113 §4.1).
        return out^

    def make_response(
        mut self,
        sid: StreamId,
        status: Int,
        headers: Span[HpackHeader, _],
        body: Span[UInt8, _],
    ) -> List[Frame]:
        """Produce ``HEADERS [+ DATA]`` frames for ``sid``."""
        var frames = List[Frame]()
        # Build pseudo-header :status, then real headers.
        var hh = List[HpackHeader]()
        hh.append(HpackHeader(":status", String(status)))
        for i in range(len(headers)):
            hh.append(headers[i].copy())
        var enc = self.hpack_encoder.encode(Span[HpackHeader, _](hh))
        var hf = Frame()
        hf.header.type = FrameType.HEADERS()
        hf.header.stream_id = sid
        var flags = FrameFlags.END_HEADERS()
        if len(body) == 0:
            flags |= FrameFlags.END_STREAM()
        hf.header.flags = FrameFlags(flags)
        hf.payload = enc^
        frames.append(hf^)
        if len(body) > 0:
            var df = Frame()
            df.header.type = FrameType.DATA()
            df.header.stream_id = sid
            df.header.flags = FrameFlags(FrameFlags.END_STREAM())
            var pl = List[UInt8](capacity=len(body))
            pl.extend(body)
            df.payload = pl^
            frames.append(df^)
        return frames^

    def make_response_with_trailers(
        mut self,
        sid: StreamId,
        status: Int,
        headers: Span[HpackHeader, _],
        body: Span[UInt8, _],
        trailers: Span[HpackHeader, _],
    ) -> List[Frame]:
        """Produce ``HEADERS [+ DATA] + trailing-HEADERS`` frames for ``sid``.

        Unlike :meth:`make_response`, END_STREAM rides on the trailing
        HEADERS block (RFC 9113 6.10), not on the initial HEADERS or the
        DATA frame. This is the gRPC-over-HTTP/2 response shape: the
        ``grpc-status`` (and optional ``grpc-message``) live in trailers
        that close the stream. The trailing block carries only regular
        fields -- pseudo-headers are forbidden after the leading block,
        so the caller must pass non-colon names only.

        If ``trailers`` is empty this degrades to plain
        :meth:`make_response` semantics so callers can route every
        response through one path.
        """
        if len(trailers) == 0:
            return self.make_response(sid, status, headers, body)
        var frames = List[Frame]()
        # Leading HEADERS: :status + real headers, never END_STREAM
        # (a body and/or the trailers still follow).
        var hh = List[HpackHeader]()
        hh.append(HpackHeader(":status", String(status)))
        for i in range(len(headers)):
            hh.append(headers[i].copy())
        var enc = self.hpack_encoder.encode(Span[HpackHeader, _](hh))
        var hf = Frame()
        hf.header.type = FrameType.HEADERS()
        hf.header.stream_id = sid
        hf.header.flags = FrameFlags(FrameFlags.END_HEADERS())
        hf.payload = enc^
        frames.append(hf^)
        if len(body) > 0:
            var df = Frame()
            df.header.type = FrameType.DATA()
            df.header.stream_id = sid
            # No END_STREAM: the trailing HEADERS below closes the stream.
            df.header.flags = FrameFlags()
            var pl = List[UInt8](capacity=len(body))
            pl.extend(body)
            df.payload = pl^
            frames.append(df^)
        var tl = List[HpackHeader]()
        for i in range(len(trailers)):
            tl.append(trailers[i].copy())
        var tenc = self.hpack_encoder.encode(Span[HpackHeader, _](tl))
        var tf = Frame()
        tf.header.type = FrameType.HEADERS()
        tf.header.stream_id = sid
        tf.header.flags = FrameFlags(
            FrameFlags.END_HEADERS() | FrameFlags.END_STREAM()
        )
        tf.payload = tenc^
        frames.append(tf^)
        return frames^

    def make_stream_headers(
        mut self,
        sid: StreamId,
        status: Int,
        headers: Span[HpackHeader, _],
    ) -> Frame:
        """Leading HEADERS for an incremental streaming response.

        Carries ``:status`` + real headers with END_HEADERS but never
        END_STREAM -- DATA frames (and possibly trailing HEADERS) follow
        on later writable edges. Companion to :meth:`make_response` for
        the h2 server-streaming path (K1).
        """
        var hh = List[HpackHeader]()
        hh.append(HpackHeader(":status", String(status)))
        for i in range(len(headers)):
            hh.append(headers[i].copy())
        var enc = self.hpack_encoder.encode(Span[HpackHeader, _](hh))
        var hf = Frame()
        hf.header.type = FrameType.HEADERS()
        hf.header.stream_id = sid
        hf.header.flags = FrameFlags(FrameFlags.END_HEADERS())
        hf.payload = enc^
        return hf^

    def make_stream_trailers(
        mut self,
        sid: StreamId,
        trailers: Span[HpackHeader, _],
    ) -> Frame:
        """Trailing HEADERS closing a streaming response (RFC 9113 6.10).

        END_HEADERS | END_STREAM ride on this block; only regular field
        names are legal after the leading block.
        """
        var tl = List[HpackHeader]()
        for i in range(len(trailers)):
            tl.append(trailers[i].copy())
        var tenc = self.hpack_encoder.encode(Span[HpackHeader, _](tl))
        var tf = Frame()
        tf.header.type = FrameType.HEADERS()
        tf.header.stream_id = sid
        tf.header.flags = FrameFlags(
            FrameFlags.END_HEADERS() | FrameFlags.END_STREAM()
        )
        tf.payload = tenc^
        return tf^


def validate_request_fields(
    hdrs: List[HpackHeader],
    is_trailers: Bool,
    allow_extended_connect: Bool,
    mut method_at: Int,
    mut path_at: Int,
) -> Bool:
    """Return ``True`` when ``hdrs`` is a well-formed request header
    list: HTTP/2 (RFC 9113 sec 8.1.2 and sec 8.3), and HTTP/3, whose
    rules are the same (RFC 9114 sec 4.2 and sec 4.3.1).

    A ``False`` return is a malformed request: the caller answers
    with RST_STREAM(PROTOCOL_ERROR) rather than serving it. On
    ``True``, ``method_at`` and ``path_at`` index the last ``:method``
    and ``:path`` fields of ``hdrs`` (``-1`` when absent), so the caller
    need not scan for them again. Names and values are borrowed, never
    copied."""
    var seen_regular = False
    var n_method = 0
    var n_scheme = 0
    var n_path = 0
    var n_authority = 0
    method_at = -1
    path_at = -1
    var authority_at = -1
    var host_at = -1
    var is_connect = False
    var has_protocol = False
    for i in range(len(hdrs)):
        ref name = hdrs[i].name
        if name.byte_length() == 0:
            return False
        # sec 8.2.1: field names are lowercase on the wire, and no
        # name or value may hold NUL, CR or LF; a name holds no
        # whitespace, controls or octets >= 0x7f, and no colon except as
        # the pseudo-header prefix (a name like ``a:b`` is a header
        # injection once re-serialised as HTTP/1.1; H2-10). A value has no
        # leading or trailing whitespace. CR / LF in a value used to reach
        # take_request, where HeaderMap raised and took the whole
        # connection down.
        var np = name.unsafe_ptr()
        var is_pseudo = np[unsafe_offset=0] == UInt8(ord(":"))
        for k in range(1 if is_pseudo else 0, name.byte_length()):
            if not (_field_class(np[unsafe_offset=k]) & _F_NAME):
                return False
        if not _is_valid_field_value(hdrs[i].value):
            return False
        if is_pseudo:
            # sec 8.3: pseudo-headers never appear in trailers, and
            # sec 8.1.2.1 puts them all before the regular fields.
            if is_trailers or seen_regular:
                return False
            if not Connection._is_request_pseudo(name):
                return False
            if name == ":method":
                n_method += 1
                method_at = i
                is_connect = hdrs[i].value == "CONNECT"
            elif name == ":scheme":
                n_scheme += 1
            elif name == ":path":
                n_path += 1
                path_at = i
            elif name == ":authority":
                n_authority += 1
                authority_at = i
            elif name == ":protocol":
                has_protocol = True
        else:
            seen_regular = True
            if name == "host":
                host_at = i
            if Connection._is_connection_specific(name):
                return False
            # sec 8.2.2: TE is allowed, but only as "trailers".
            if name == "te" and hdrs[i].value != "trailers":
                return False
    if is_trailers:
        return True
    if n_method != 1:
        return False
    # RFC 8441 sec 4: :protocol only on CONNECT, and only once we
    # have advertised SETTINGS_ENABLE_CONNECT_PROTOCOL.
    if has_protocol and (not is_connect or not allow_extended_connect):
        return False
    # sec 8.3.1: a host field that disagrees with :authority is
    # malformed. Routing on one while a proxy checked the other is
    # the usual confusion.
    if (
        authority_at >= 0
        and host_at >= 0
        and hdrs[authority_at].value.byte_length() > 0
        and hdrs[host_at].value.byte_length() > 0
        and hdrs[host_at].value != hdrs[authority_at].value
    ):
        return False
    if n_scheme > 1 or n_path > 1 or n_authority > 1:
        return False
    if is_connect and not has_protocol:
        # sec 8.5: a classic CONNECT carries :authority only, and
        # omitting :scheme / :path is required rather than a fault.
        return n_scheme == 0 and n_path == 0 and n_authority == 1
    # Extended CONNECT (RFC 8441) and every other method need the
    # full request triple.
    if n_scheme != 1 or n_path != 1:
        return False
    ref path = hdrs[path_at].value
    if path.byte_length() == 0:
        return False
    # sec 8.3.1: origin-form, or "*" for OPTIONS.
    if not path.startswith("/") and not (
        path == "*" and hdrs[method_at].value == "OPTIONS"
    ):
        return False
    return True
