"""``flare.http3.server`` -- HTTP/3 server connection driver."""

from std.collections import Dict, List, Optional
from std.memory import ArcPointer
from std.collections.span import Span

from flare.http3.frame import (
    H3_FRAME_TYPE_DATA,
    H3_FRAME_TYPE_GOAWAY,
    H3_FRAME_TYPE_H2_CONTINUATION,
    H3_FRAME_TYPE_H2_PING,
    H3_FRAME_TYPE_H2_PRIORITY,
    H3_FRAME_TYPE_H2_WINDOW_UPDATE,
    H3_FRAME_TYPE_HEADERS,
    H3_FRAME_TYPE_PUSH_PROMISE,
    H3_FRAME_TYPE_SETTINGS,
    H3_SETTINGS_ENABLE_CONNECT_PROTOCOL,
    H3_SETTINGS_H3_DATAGRAM,
    H3_SETTINGS_MAX_FIELD_SECTION_SIZE,
    H3_SETTINGS_QPACK_BLOCKED_STREAMS,
    H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY,
    Http3Setting,
    decode_http3_settings,
    encode_http3_frame,
    encode_http3_settings,
)
from flare.http3.request_reader import (
    H3_REQUEST_STATE_DONE,
    Http3RequestEventHandler,
    Http3RequestReader,
    feed_into,
)
from flare.http3.response_writer import (
    encode_response_data_header,
    encode_response_head,
    encode_response_trailers,
)
from flare.http.wire import (
    BodyPipe,
    Request,
    Response,
    trailer_field_allowed,
)
from flare.qpack import QpackHeader
from flare.http2.state import validate_request_fields
from flare.qpack.dynamic import (
    QpackDynamicTable,
    apply_encoder_instructions_partial,
    encode_insert_count_increment,
)
from flare.quic.varint import Varint, decode_varint, encode_varint


# ── Unidirectional stream type codepoints (RFC 9114 §6.2) ───────────────


comptime _MAX_CONTROL_FRAME_BYTES: Int = 16384
"""Largest frame accepted on the peer's control stream."""


comptime H3_SERVER_CONTROL_STREAM_ID: Int = 3
"""QUIC stream id of the server's control stream: the first server-initiated unidirectional stream (RFC 9000 section 2.1, ``0b11``)."""

comptime H3_GENERAL_PROTOCOL_ERROR: UInt64 = 0x101
"""RFC 9114 section 8.1: the default code for an error with no more specific H3 code."""
comptime H3_STREAM_CREATION_ERROR: UInt64 = 0x103
comptime H3_CLOSED_CRITICAL_STREAM: UInt64 = 0x104
comptime H3_FRAME_UNEXPECTED: UInt64 = 0x105
comptime H3_FRAME_ERROR: UInt64 = 0x106
comptime H3_EXCESSIVE_LOAD: UInt64 = 0x107
comptime H3_SETTINGS_ERROR: UInt64 = 0x109
comptime H3_MISSING_SETTINGS: UInt64 = 0x10A
comptime H3_DATAGRAM_ERROR: UInt64 = 0x33
"""RFC 9297 sec 2.1: a malformed HTTP Datagram."""
comptime QPACK_DECOMPRESSION_FAILED: UInt64 = 0x200
"""RFC 9204 section 6."""
comptime QPACK_ENCODER_STREAM_ERROR: UInt64 = 0x201
comptime QPACK_DECODER_STREAM_ERROR: UInt64 = 0x202


def h3_error_code(message: String) -> UInt64:
    """The HTTP/3 / QPACK error code (RFC 9114 section 8.1, RFC 9204 section 6) named by an error ``message``, or
    """
    if "QPACK_DECOMPRESSION_FAILED" in message:
        return QPACK_DECOMPRESSION_FAILED
    if "QPACK_ENCODER_STREAM_ERROR" in message:
        return QPACK_ENCODER_STREAM_ERROR
    if "QPACK_DECODER_STREAM_ERROR" in message:
        return QPACK_DECODER_STREAM_ERROR
    if "H3_STREAM_CREATION_ERROR" in message:
        return H3_STREAM_CREATION_ERROR
    if "H3_CLOSED_CRITICAL_STREAM" in message:
        return H3_CLOSED_CRITICAL_STREAM
    if "H3_FRAME_UNEXPECTED" in message:
        return H3_FRAME_UNEXPECTED
    if "H3_FRAME_ERROR" in message:
        return H3_FRAME_ERROR
    if "H3_EXCESSIVE_LOAD" in message:
        return H3_EXCESSIVE_LOAD
    if "H3_SETTINGS_ERROR" in message:
        return H3_SETTINGS_ERROR
    if "H3_MISSING_SETTINGS" in message:
        return H3_MISSING_SETTINGS
    if "H3_DATAGRAM_ERROR" in message:
        return H3_DATAGRAM_ERROR
    return H3_GENERAL_PROTOCOL_ERROR


struct Http3StreamType:
    """RFC 9114 §6.2 unidirectional stream types."""

    comptime CONTROL: Int = 0x00
    """RFC 9114 §6.2.1 -- control stream."""

    comptime PUSH: Int = 0x01
    """RFC 9114 §6.2.2 -- push stream."""

    comptime QPACK_ENCODER: Int = 0x02
    """RFC 9204 §4.2 -- QPACK encoder stream. Carries dynamic- table insert instructions."""

    comptime QPACK_DECODER: Int = 0x03
    """RFC 9204 §4.2 -- QPACK decoder stream."""


# ── Configuration carrier ──────────────────────────────────────────────


struct Http3Config(Copyable, Defaultable):
    """Per-connection HTTP/3 settings."""

    var max_field_section_size: UInt64
    """RFC 9114 §7.2.4.2 -- maximum total size (in bytes) the server will accept for a single field section."""

    var qpack_max_table_capacity: UInt64
    """RFC 9204 §3.2.2 -- maximum bytes the server is willing to spend on the QPACK dynamic table."""

    var qpack_blocked_streams: UInt64
    """RFC 9204 §3.2.3 -- maximum streams the server is willing to leave blocked on QPACK dynamic-table insertions."""

    var enable_connect_protocol: Bool
    """RFC 9220 §3 -- whether to advertise SETTINGS_ENABLE_CONNECT_PROTOCOL and accept extended CONNECT (``:protocol``) requests."""

    var max_body_size: UInt64
    """Largest request body buffered for a handler."""

    var stream_request_bodies: Bool
    """Hand a request with a body to the handler on its HEADERS, the body to follow through ``Request.body_stream()`` as it arrives, instead of"""

    var h3_datagram: Bool
    """RFC 9297 -- advertise SETTINGS_H3_DATAGRAM and carry HTTP Datagrams on extended CONNECT tunnels."""

    var goaway_threshold_streams: UInt64
    """Local soft cap on the stream count above which the server emits GOAWAY and refuses new request streams."""

    def __init__(out self):
        self.max_field_section_size = UInt64(65536)
        self.qpack_max_table_capacity = UInt64(0)
        self.qpack_blocked_streams = UInt64(0)
        self.enable_connect_protocol = False
        self.h3_datagram = False
        self.stream_request_bodies = False
        self.max_body_size = UInt64(10 * 1024 * 1024)
        self.goaway_threshold_streams = UInt64((1 << 63) - 1)


# ── Per-stream accumulator + event collector ──────────────────────────


struct _Http3StreamState(Copyable, Defaultable):
    """Per-bidirectional-stream H3 server state."""

    var reader: Http3RequestReader
    """Sans-I/O frame reader. ``feed_stream_chunk`` advances this one frame at a time."""

    var inbox: List[UInt8]
    """Inbound bytes accumulated across stream-chunk arrivals."""

    var headers: List[QpackHeader]
    """Decoded request HEADERS. Populated by the first ``on_headers`` callback."""

    var body: List[UInt8]
    """Reassembled request body across one or more ``on_data`` callbacks."""

    var trailers: List[QpackHeader]
    """Decoded trailing HEADERS (empty if the client didn't send trailers)."""

    var headers_complete: Bool
    """Set after the first ``on_headers`` callback fires."""

    var fin_received: Bool
    """Set when the QUIC stream signals end-of-stream (the FIN bit on the last STREAM frame)."""

    var protocol_error: String
    """Empty when the reader hasn't hit a protocol error; the error message on ``on_protocol_error``."""

    var unknown_frames: List[UInt64]
    """List of unknown frame-type identifiers the reader saw (RFC 9114 §7.2.8 says receivers MUST ignore unknown frames;"""

    var outbox: List[UInt8]
    """Pending outbound response bytes produced by :meth:`Http3Connection.emit_response`. Drained by"""

    var response_emitted: Bool
    """Set when ``emit_response`` has been called for this stream."""

    var request_taken: Bool
    """Set when the reactor has called :meth:`take_request`."""

    var too_large: Bool
    """The body went over ``Http3Config.max_body_size``: the request is answered 413 instead of being served."""

    var streaming: Bool
    """``Http3Config.stream_request_bodies``: the request is handed over on its HEADERS and its body flows through :attr:`pipe`."""
    var pipe: Optional[ArcPointer[BodyPipe]]

    var tunnel: Bool
    """The HEADERS carry ``:protocol`` and extended CONNECT is enabled (RFC 9220): the request is ready without a FIN, and the body that"""

    def __init__(out self):
        self.reader = Http3RequestReader.new()
        self.inbox = List[UInt8]()
        self.headers = List[QpackHeader]()
        self.body = List[UInt8]()
        self.trailers = List[QpackHeader]()
        self.headers_complete = False
        self.fin_received = False
        self.protocol_error = String("")
        self.unknown_frames = List[UInt64]()
        self.outbox = List[UInt8]()
        self.response_emitted = False
        self.request_taken = False
        self.too_large = False
        self.streaming = False
        self.pipe = None
        self.tunnel = False

    @staticmethod
    def with_limits(max_field_section_bytes: UInt64) -> Self:
        var out = Self()
        out.reader = Http3RequestReader.new(max_field_section_bytes)
        return out^


@fieldwise_init
struct _Http3EventCollector(Http3RequestEventHandler, Movable):
    """Internal handler the H3 server passes to ``feed_into``."""

    var headers: List[QpackHeader]
    """Buffered headers from the most-recent ``on_headers`` callback."""

    var headers_fired: Bool
    """True iff the current ``feed_into`` fired ``on_headers``."""

    var data: List[UInt8]
    """Buffered body bytes from the most-recent ``on_data`` callback."""

    var data_fired: Bool
    """True iff the current ``feed_into`` fired ``on_data``."""

    var trailers: List[QpackHeader]
    """Buffered trailers from the most-recent ``on_trailers`` callback."""

    var trailers_fired: Bool
    """True iff the current ``feed_into`` fired ``on_trailers``."""

    var unknown_frame_type: UInt64
    """Most-recent unknown-frame type id from ``on_unknown_frame``."""

    var unknown_fired: Bool
    """True iff the current ``feed_into`` fired ``on_unknown_frame``."""

    var error_message: String
    """Protocol-error message from ``on_protocol_error``."""

    var error_fired: Bool
    """True iff the current ``feed_into`` fired ``on_protocol_error``."""

    @staticmethod
    def new() -> Self:
        return Self(
            headers=List[QpackHeader](),
            headers_fired=False,
            data=List[UInt8](),
            data_fired=False,
            trailers=List[QpackHeader](),
            trailers_fired=False,
            unknown_frame_type=UInt64(0),
            unknown_fired=False,
            error_message=String(""),
            error_fired=False,
        )

    def on_headers(mut self, headers: List[QpackHeader]) raises:
        self.headers = headers.copy()
        self.headers_fired = True

    def on_data(mut self, data: List[UInt8]) raises:
        self.data = data.copy()
        self.data_fired = True

    def on_trailers(mut self, trailers: List[QpackHeader]) raises:
        self.trailers = trailers.copy()
        self.trailers_fired = True

    def on_unknown_frame(mut self, type_id: UInt64) raises:
        self.unknown_frame_type = type_id
        self.unknown_fired = True

    def on_protocol_error(mut self, message: String) raises:
        self.error_message = message
        self.error_fired = True


# ── Per-connection driver ──────────────────────────────────────────────


comptime _MAX_OUT_OF_ORDER_BYTES: Int = 1 << 24
"""Most stream bytes held ahead of a gap, per stream (16 MiB): the largest receive window the QUIC server grants a stream, so a peer within"""


struct _StreamReassembly(Copyable, Defaultable):
    """Offset-ordered reassembly for one peer stream."""

    var next_offset: UInt64
    var pending: Dict[UInt64, List[UInt8]]
    var pending_bytes: Int
    var fin_offset: Optional[UInt64]
    var fin_signaled: Bool

    def __init__(out self):
        self.next_offset = 0
        self.pending = Dict[UInt64, List[UInt8]]()
        self.pending_bytes = 0
        self.fin_offset = None
        self.fin_signaled = False

    def push(
        mut self, offset: UInt64, data: Span[UInt8, _], fin: Bool
    ) raises -> List[UInt8]:
        """Take one STREAM frame; return the bytes that are now contiguous, in order.
        """
        var end = offset + UInt64(len(data))
        if fin:
            if (
                self.fin_offset and end != self.fin_offset.value()
            ) or end < self.next_offset:
                raise Error("h3: inconsistent QUIC final size")
            self.fin_offset = Optional(end)
        if self.fin_offset and end > self.fin_offset.value():
            raise Error("h3: stream bytes beyond the final size")
        var out = List[UInt8]()
        if end <= self.next_offset:
            return out^  # wholly a duplicate
        if offset > self.next_offset:
            if offset not in self.pending:
                if self.pending_bytes + len(data) > _MAX_OUT_OF_ORDER_BYTES:
                    raise Error("h3: too many out-of-order stream bytes")
                var held = List[UInt8](capacity=len(data))
                held.extend(data)
                self.pending[offset] = held^
                self.pending_bytes += len(data)
            return out^
        out.extend(data[Int(self.next_offset - offset) :])
        self.next_offset = end
        var progressed = True
        while progressed:
            progressed = False
            var chosen = Optional[UInt64](None)
            for entry in self.pending.items():
                if entry.key <= self.next_offset:
                    chosen = Optional(entry.key)
                    break
            if chosen:
                var key = chosen.value()
                var chunk = self.pending.pop(key)
                self.pending_bytes -= len(chunk)
                var cend = key + UInt64(len(chunk))
                if cend > self.next_offset:
                    out.extend(
                        Span[UInt8, _](chunk)[Int(self.next_offset - key) :]
                    )
                    self.next_offset = cend
                progressed = True
        return out^

    def take_fin(mut self) -> Bool:
        """``True`` exactly once, when every byte up to the final size has been delivered.
        """
        if self.fin_signaled or not self.fin_offset:
            return False
        if self.next_offset < self.fin_offset.value():
            return False
        self.fin_signaled = True
        return True


struct Http3Connection(Copyable, Defaultable):
    """Per-connection HTTP/3 server driver."""

    var config: Http3Config
    """Local configuration -- the values the server advertises via SETTINGS."""

    var peer_settings_received: Bool
    """Whether the peer's SETTINGS frame has arrived on the control stream yet."""

    var goaway_emitted: Bool
    """Whether the server has emitted GOAWAY."""
    var goaway_id: UInt64
    """The stream id the GOAWAY named: requests below it are still served (RFC 9114 sec 5.2), so one reordered behind the GOAWAY is not"""

    var streams: Dict[Int, _Http3StreamState]
    """Per-stream state carriers."""

    var control_stream_id: Int
    """QUIC stream ID of the locally-opened control stream."""

    var qpack_encoder_stream_id: Int
    """QUIC stream ID of the locally-opened QPACK encoder stream. -1 in static-only mode."""

    var qpack_decoder_stream_id: Int
    """QUIC stream ID of the locally-opened QPACK decoder stream. -1 in static-only mode."""

    var peer_control_stream_id: Int
    """QUIC stream ID of the peer's control stream once observed."""

    var peer_qpack_encoder_stream_id: Int
    """RFC 9204 §4.2 -- peer's QPACK encoder uni-stream. -1 until the type prefix (0x02) arrives."""

    var peer_qpack_decoder_stream_id: Int
    """RFC 9204 §4.2 -- peer's QPACK decoder uni-stream. -1 until the type prefix (0x03) arrives."""

    var peer_settings_max_field_section_size: UInt64
    """RFC 9114 §7.2.4.2 -- peer-advertised maximum field section size."""

    var peer_settings_qpack_max_table_capacity: UInt64
    """RFC 9204 §3.2.2 -- peer-advertised QPACK dynamic-table capacity."""

    var peer_settings_qpack_blocked_streams: UInt64
    """RFC 9204 §3.2.3 -- peer-advertised blocked-streams budget."""

    var peer_settings_enable_connect_protocol: Bool
    """RFC 9220 §3 -- whether the peer advertises CONNECT- Protocol support."""
    var peer_settings_h3_datagram: Bool
    """RFC 9297 -- the peer sent SETTINGS_H3_DATAGRAM = 1."""
    var peer_quic_datagram: Bool
    """Set by the QUIC layer: the peer advertised a non-zero ``max_datagram_frame_size``."""

    var peer_goaway_max_stream_id: UInt64
    """RFC 9114 §5.2 -- peer-emitted GOAWAY identifier."""

    var reassembly: Dict[Int, _StreamReassembly]
    """Per-stream offset reassembly in front of the readers; see :meth:`feed_stream_frame`."""

    var closed_request_streams: Dict[Int, Bool]
    """Client request streams answered and closed above :attr:`closed_request_floor`."""

    var closed_request_floor: Int
    """Every client bidi stream id below this is closed."""

    var peer_uni_buffers: Dict[Int, List[UInt8]]
    """Per-uni-stream inbound buffer."""

    var peer_uni_kinds: Dict[Int, Int]
    """Per-uni-stream resolved type: 0 (control), 1 (push), 2 (qpack-enc), 3 (qpack-dec), -1 (unknown grease /"""

    var qpack_table: ArcPointer[QpackDynamicTable]
    """RFC 9204 QPACK dynamic table mirroring the peer encoder's insert log."""

    var pending_qpack_increment: Int
    """Count of peer inserts applied since the last Insert Count Increment we emitted on our QPACK decoder stream (RFC 9204"""

    var control_stream_sent: Bool
    """Whether :meth:`take_control_stream_start` has handed the reactor the server's control-stream prefix (H3-07)."""

    var connection_error_code: UInt64
    """Non-zero once the driver has hit an error that RFC 9114 / 9204 make a *connection* error (so far an undecodable field section,"""

    var connection_error_reason: String
    """Human-readable cause of :attr:`connection_error_code`."""

    def __init__(out self):
        self.config = Http3Config()
        self.peer_settings_received = False
        self.goaway_emitted = False
        self.goaway_id = UInt64.MAX
        self.streams = Dict[Int, _Http3StreamState]()
        self.control_stream_id = -1
        self.qpack_encoder_stream_id = -1
        self.qpack_decoder_stream_id = -1
        self.peer_control_stream_id = -1
        self.peer_qpack_encoder_stream_id = -1
        self.peer_qpack_decoder_stream_id = -1
        self.peer_settings_max_field_section_size = UInt64((1 << 63) - 1)
        self.peer_settings_qpack_max_table_capacity = UInt64(0)
        self.peer_settings_qpack_blocked_streams = UInt64(0)
        self.peer_settings_enable_connect_protocol = False
        self.peer_settings_h3_datagram = False
        self.peer_quic_datagram = False
        self.peer_goaway_max_stream_id = UInt64((1 << 63) - 1)
        self.reassembly = Dict[Int, _StreamReassembly]()
        self.closed_request_streams = Dict[Int, Bool]()
        self.closed_request_floor = 0
        self.peer_uni_buffers = Dict[Int, List[UInt8]]()
        self.peer_uni_kinds = Dict[Int, Int]()
        self.qpack_table = ArcPointer[QpackDynamicTable](
            QpackDynamicTable(UInt64(0))
        )
        self.pending_qpack_increment = 0
        self.control_stream_sent = False
        self.connection_error_code = 0
        self.connection_error_reason = String("")

    @staticmethod
    def with_config(config: Http3Config) -> Self:
        """Construct with a non-default config carrier."""
        var out = Self()
        out.config = config.copy()
        out.qpack_table = ArcPointer[QpackDynamicTable](
            QpackDynamicTable(config.qpack_max_table_capacity)
        )
        return out^

    def open_request_stream(mut self, stream_id: Int) raises:
        """Allocate a per-stream carrier for an inbound bidirectional QUIC stream.
        """
        if stream_id in self.streams:
            return
        if self.goaway_emitted and UInt64(stream_id) >= self.goaway_id:
            raise Error(
                "Http3Connection.open_request_stream: GOAWAY emitted;"
                " new request streams are rejected"
            )
        var state = _Http3StreamState.with_limits(
            self.config.max_field_section_size
        )
        state.reader.max_body_bytes = self.config.max_body_size
        state.reader.qpack_table = self.qpack_table
        self.streams[stream_id] = state^

    def close_request_stream(mut self, stream_id: Int) raises:
        """Drop the per-stream carrier."""
        if stream_id in self.streams:
            var st = self.streams.pop(stream_id)
            if st.pipe and not st.pipe.value()[].done:
                st.pipe.value()[].failed = True
        if stream_id in self.reassembly:
            _ = self.reassembly.pop(stream_id)
        if (stream_id & 0x3) == 0 and stream_id >= self.closed_request_floor:
            self.closed_request_streams[stream_id] = True
            while self.closed_request_floor in self.closed_request_streams:
                _ = self.closed_request_streams.pop(self.closed_request_floor)
                self.closed_request_floor += 4

    def is_closed_request_stream(self, stream_id: Int) -> Bool:
        """Whether ``stream_id`` is a client request stream the server has already answered and closed.
        """
        if (stream_id & 0x3) != 0:
            return False
        return (
            stream_id < self.closed_request_floor
            or stream_id in self.closed_request_streams
        )

    def feed_stream_frame(
        mut self,
        stream_id: Int,
        offset: UInt64,
        data: Span[UInt8, _],
        fin: Bool,
    ) raises:
        """Feed one QUIC STREAM frame, by offset."""
        var is_uni = (stream_id & 0x2) != 0
        if not is_uni and self.is_closed_request_stream(stream_id):
            return
        if stream_id not in self.reassembly:
            self.reassembly[stream_id] = _StreamReassembly()
        var ready: List[UInt8]
        var fin_now: Bool
        ref r = self.reassembly[stream_id]
        ready = r.push(offset, data, fin)
        fin_now = r.take_fin()
        if len(ready) > 0:
            if is_uni:
                self.feed_uni_stream_chunk(stream_id, ready^)
            else:
                self.feed_stream_chunk(stream_id, ready^)
        if fin_now and not is_uni:
            self.signal_end_of_stream(stream_id)

    def delivered_offset(self, stream_id: Int) -> UInt64:
        """Bytes of ``stream_id`` delivered in order so far (0 for a stream not seen).
        """
        try:
            return self.reassembly[stream_id].next_offset
        except:
            return UInt64(0)

    def has_stream(self, stream_id: Int) -> Bool:
        """Whether the driver currently tracks a carrier for this stream ID."""
        return stream_id in self.streams

    def active_request_count(self) -> Int:
        """Number of active per-stream carriers. The reactor uses this to decide when to emit GOAWAY (above
        """
        return len(self.streams)

    def stream_has_headers(self, stream_id: Int) raises -> Bool:
        """Whether the first HEADERS frame has been fully parsed on ``stream_id``.
        """
        if stream_id not in self.streams:
            return False
        return self.streams[stream_id].headers_complete

    def stream_fin_received(self, stream_id: Int) raises -> Bool:
        """Whether the QUIC layer has signalled FIN on ``stream_id``. Set via :meth:`signal_end_of_stream`.
        """
        if stream_id not in self.streams:
            return False
        return self.streams[stream_id].fin_received

    def stream_protocol_error(self, stream_id: Int) raises -> String:
        """Per-stream protocol-error message; empty when the reader has not hit a protocol error.
        """
        if stream_id not in self.streams:
            return String("")
        return String(self.streams[stream_id].protocol_error)

    def feed_stream_chunk(
        mut self, stream_id: Int, var chunk: List[UInt8]
    ) raises:
        """Feed a reassembled stream-data chunk into the per- stream reader."""
        if stream_id not in self.streams:
            self.open_request_stream(stream_id)
        # Mutate the stream state in place; deep-copying the whole
        # _Http3StreamState (inbox + headers + body) on every inbound
        # chunk is the dominant per-request cost under concurrency.
        ref state = self.streams[stream_id]
        if state.reader.state == H3_REQUEST_STATE_DONE:
            return  # nothing more is read; it used to pile up in the inbox
        if len(state.inbox) == 0:
            state.inbox = chunk^
        else:
            state.inbox.extend(Span[UInt8, _](chunk))
        var cursor = 0
        while cursor < len(state.inbox):
            var collector = _Http3EventCollector.new()
            # A span, not a slice: slicing the List copied the rest of
            # the inbox for every frame, quadratic in frames per chunk.
            var consumed = feed_into(
                state.reader, Span[UInt8, _](state.inbox)[cursor:], collector
            )
            if consumed == 0:
                break
            cursor += consumed
            if collector.headers_fired:
                if state.headers_complete:
                    # A second HEADERS frame is the trailers
                    # frame; the reader fires on_trailers for
                    # that path. Anything else means we somehow
                    # got two on_headers callbacks; treat as a
                    # protocol error so the reactor can clean
                    # the stream up.
                    state.protocol_error = String(
                        "h3 server: unexpected duplicate HEADERS"
                    )
                else:
                    state.headers = collector.headers.copy()
                    state.headers_complete = True
                    if self.config.enable_connect_protocol:
                        for i in range(len(state.headers)):
                            if state.headers[i].name == ":protocol":
                                state.tunnel = True
                    if self.config.stream_request_bodies and not state.tunnel:
                        state.streaming = True
                        state.reader.max_body_bytes = UInt64.MAX
            if collector.data_fired:
                state.body.extend(Span[UInt8, _](collector.data))
            if collector.trailers_fired:
                state.trailers = collector.trailers.copy()
            if collector.unknown_fired:
                state.unknown_frames.append(collector.unknown_frame_type)
            if collector.error_fired:
                state.protocol_error = String(collector.error_message)
                state.too_large = "body above limit" in state.protocol_error
                # The server advertises no blocked streams, so a field
                # section that cannot be decoded now is a connection
                # error, not a stream-local one that left the request
                # unanswered (QPACK-05, RFC 9204 sec 2.1.2, 2.2.3).
                if (
                    "QPACK_DECOMPRESSION_FAILED" in state.protocol_error
                    and self.connection_error_code == 0
                ):
                    self.connection_error_code = QPACK_DECOMPRESSION_FAILED
                    self.connection_error_reason = String(state.protocol_error)
                # An HTTP/2-reserved frame type is a connection error of
                # type H3_FRAME_UNEXPECTED (RFC 9114 sec 7.2.8, 11.2.1;
                # H3-02).
                elif (
                    "H3_FRAME_UNEXPECTED" in state.protocol_error
                    and self.connection_error_code == 0
                ):
                    self.connection_error_code = H3_FRAME_UNEXPECTED
                    self.connection_error_reason = String(state.protocol_error)
                break
            if state.reader.state == H3_REQUEST_STATE_DONE:
                break
        # Drop the consumed prefix from the inbox so the next
        # chunk doesn't re-parse old bytes.
        if cursor > 0:
            var rest = List[UInt8](capacity=len(state.inbox) - cursor)
            rest.extend(Span[UInt8, _](state.inbox)[cursor:])
            state.inbox = rest^
        if state.pipe:
            ref p = state.pipe.value()[]
            p.data.extend(Span[UInt8, _](state.body))
            state.body.clear()
            if state.protocol_error.byte_length() > 0:
                p.failed = True

    def signal_end_of_stream(mut self, stream_id: Int) raises:
        """Signal that the QUIC layer observed FIN on ``stream_id``. The reader's sans-I/O frame state has
        """
        if stream_id not in self.streams:
            return
        ref state = self.streams[stream_id]
        state.fin_received = True
        if state.pipe:
            state.pipe.value()[].done = True

    def take_completed_streams(self) raises -> List[Int]:
        """Return the IDs of streams that have a request ready for handler dispatch.
        """
        var ready = List[Int]()
        for entry in self.streams.items():
            # Read fields through the dict ref; copying each
            # _Http3StreamState here just to test four flags would be
            # O(open streams) deep copies every tick.
            if entry.value.request_taken:
                continue
            if not entry.value.headers_complete:
                continue
            if (
                entry.value.protocol_error.byte_length() != 0
                and not entry.value.too_large
            ):
                continue
            var done = (
                entry.value.too_large
                or entry.value.streaming
                or entry.value.fin_received
                or entry.value.tunnel
                or entry.value.reader.state == H3_REQUEST_STATE_DONE
            )
            if not done:
                continue
            ready.append(entry.key)
        return ready^

    def take_request(mut self, stream_id: Int) raises -> Request:
        """Assemble + return the :class:`Request` for ``stream_id``."""
        if stream_id not in self.streams:
            raise Error(
                "Http3Connection.take_request: stream not tracked: "
                + String(stream_id)
            )
        ref state = self.streams[stream_id]
        if state.request_taken:
            raise Error(
                "Http3Connection.take_request: request already taken on stream "
                + String(stream_id)
            )
        if state.too_large:
            state.request_taken = True
            raise Error("Http3Connection.take_request: request body too large")
        if not state.headers_complete:
            raise Error(
                "Http3Connection.take_request: HEADERS frame not yet parsed on"
                " stream "
                + String(stream_id)
            )
        # RFC 9114 sec 4.3.1: exactly one :method, :scheme and :path
        # (CONNECT aside), pseudo-headers first, no connection-specific
        # fields, clean values -- the rules h2 applies, shared through
        # validate_request_fields. A request with no pseudo-headers used
        # to be served as GET /. Malformed raises; the dispatcher
        # answers 400.
        var method_at = -1
        var path_at = -1
        var trailer_method_at = -1
        var trailer_path_at = -1
        if not validate_request_fields(
            state.headers,
            False,
            self.config.enable_connect_protocol,
            method_at,
            path_at,
        ) or not validate_request_fields(
            state.trailers, True, False, trailer_method_at, trailer_path_at
        ):
            state.request_taken = True
            raise Error(
                "Http3Connection.take_request: malformed request on stream "
                + String(stream_id)
            )
        # A classic CONNECT has no :path; its target stays empty.
        var req = Request(
            method=state.headers[method_at].value,
            url=state.headers[path_at].value if path_at >= 0 else String(""),
        )
        swap(req.body, state.body)
        if state.streaming and not state.fin_received:
            var body = List[UInt8]()
            swap(body, req.body)
            req.body_pipe = ArcPointer(BodyPipe(body^, False))
            state.pipe = req.body_pipe
        # Same rules as h2's take_request: repeated fields are appended,
        # cookie crumbs are joined (RFC 9114 sec 4.2.1), and :authority
        # becomes Host -- it used to be dropped, leaving Host-based
        # routing blind on h3.
        var cookie = String("")
        for i in range(len(state.headers)):
            ref name = state.headers[i].name
            if name == ":authority":
                req.headers.set("Host", String(state.headers[i].value))
                continue
            if name == ":method" or name == ":path" or name == ":scheme":
                continue
            if name == "cookie":
                if cookie.byte_length() > 0:
                    cookie += "; "
                cookie += String(state.headers[i].value)
                continue
            if name == "host" and req.headers.contains("Host"):
                continue
            req.headers.append(state.headers[i].name, state.headers[i].value)
        if cookie.byte_length() > 0:
            req.headers.append("cookie", cookie)
        for i in range(len(state.trailers)):
            if trailer_field_allowed(state.trailers[i].name):
                req.trailers.append(
                    state.trailers[i].name, state.trailers[i].value
                )
        state.request_taken = True
        return req^

    def is_tunnel(self, stream_id: Int) -> Bool:
        """Whether ``stream_id`` carries an extended CONNECT request."""
        try:
            return self.streams[stream_id].tunnel
        except:
            return False

    def body_backlog(self, stream_id: Int) -> Int:
        """Body bytes of a streamed request received and not yet read by its handler; -1 when the stream has no body being streamed.
        """
        try:
            ref st = self.streams[stream_id]
            if st.pipe:
                return len(st.pipe.value()[].data)
        except:
            pass
        return -1

    def take_stream_body(mut self, stream_id: Int) -> List[UInt8]:
        """The DATA payload bytes received on ``stream_id`` since the request (or the last call) took them: an extended CONNECT
        """
        var out = List[UInt8]()
        if stream_id in self.streams:
            try:
                swap(out, self.streams[stream_id].body)
            except:
                pass
        return out^

    def emit_response(mut self, stream_id: Int, var response: Response) raises:
        """Encode ``response`` into the per-stream outbox so the reactor can drain it via :meth:`take_response_frames`.
        """
        var rest = self.emit_response_split(stream_id, response^)
        if len(rest) > 0:
            self.streams[stream_id].outbox.extend(Span[UInt8, _](rest))

    def emit_response_split(
        mut self, stream_id: Int, var response: Response
    ) raises -> List[UInt8]:
        """:meth:`emit_response` without copying the body: the outbox gets HEADERS and the DATA frame's type and length, and the bytes
        """
        if stream_id not in self.streams:
            raise Error(
                "Http3Connection.emit_response: stream not tracked: "
                + String(stream_id)
            )
        ref state = self.streams[stream_id]
        if state.response_emitted:
            raise Error(
                "Http3Connection.emit_response: response already emitted on"
                " stream "
                + String(stream_id)
            )
        # Trailers follow the body as a final HEADERS frame (RFC 9114
        # sec 4.1); a buffered response used to drop them, which breaks
        # gRPC status over h3. Encoded first so a bad one raises before
        # anything is queued.
        var trailers = List[UInt8]()
        if len(response.trailers._keys) > 0:
            var tr = List[QpackHeader]()
            for i in range(len(response.trailers._keys)):
                tr.append(
                    QpackHeader(
                        response.trailers._keys[i], response.trailers._values[i]
                    )
                )
            encode_response_trailers(tr, trailers)
        encode_response_head(response.status, response.headers, state.outbox)
        var rest = List[UInt8]()
        swap(rest, response.body)
        if len(rest) != 0:
            encode_response_data_header(len(rest), state.outbox)
        if len(trailers) > 0:
            rest.extend(Span[UInt8, _](trailers))
        state.response_emitted = True
        return rest^

    # -- Unidirectional stream type dispatch (RFC 9114 §6.2) ----------

    def feed_uni_stream_chunk(
        mut self, stream_id: Int, var chunk: List[UInt8]
    ) raises:
        """Feed reassembled bytes from a peer-initiated unidirectional QUIC stream into the H3 driver.
        """
        var buf = List[UInt8]()
        if stream_id in self.peer_uni_buffers:
            buf = self.peer_uni_buffers.pop(stream_id)
        for i in range(len(chunk)):
            buf.append(chunk[i])

        var kind: Int
        if stream_id in self.peer_uni_kinds:
            kind = self.peer_uni_kinds[stream_id]
        else:
            # Try to decode the type varint. NEEDS_MORE buffers
            # for the next chunk; structural errors (duplicate
            # control stream) propagate to the reactor.
            var type_consumed: Int
            var type_value: UInt64
            try:
                var v = decode_varint(Span[UInt8, _](buf))
                type_consumed = v.consumed
                type_value = v.value
            except _:
                self.peer_uni_buffers[stream_id] = buf^
                return
            kind = self._classify_uni_kind(type_value, stream_id)
            self.peer_uni_kinds[stream_id] = kind
            var rest = List[UInt8](capacity=len(buf) - type_consumed)
            for k in range(type_consumed, len(buf)):
                rest.append(buf[k])
            buf = rest^

        if kind == Http3StreamType.CONTROL:
            self._feed_peer_control_stream(buf^)
        elif kind == Http3StreamType.QPACK_ENCODER:
            self._feed_peer_qpack_encoder_stream(stream_id, buf^)
        elif kind == Http3StreamType.QPACK_DECODER:
            pass
        elif kind == Http3StreamType.PUSH:
            pass
        else:
            pass

    @always_inline
    def _classify_uni_kind(
        mut self, type_code: UInt64, stream_id: Int
    ) raises -> Int:
        """Map a varint stream-type code to the kind id stored in :attr:`peer_uni_kinds`.
        """
        if type_code == UInt64(Http3StreamType.CONTROL):
            if self.peer_control_stream_id >= 0:
                raise Error(
                    "h3 server: peer opened a second control stream "
                    "(RFC 9114 6.2.1 H3_STREAM_CREATION_ERROR)"
                )
            self.peer_control_stream_id = stream_id
            return Http3StreamType.CONTROL
        if type_code == UInt64(Http3StreamType.PUSH):
            # Only a server pushes (RFC 9114 sec 6.2.2): a client-initiated
            # push stream is a connection error. It was recorded and its
            # bytes dropped (H3-05).
            raise Error(
                "h3 server: client opened a push stream "
                "(RFC 9114 6.2.2 H3_STREAM_CREATION_ERROR)"
            )
        if type_code == UInt64(Http3StreamType.QPACK_ENCODER):
            if self.peer_qpack_encoder_stream_id >= 0:
                raise Error(
                    "h3 server: peer opened a second QPACK encoder stream "
                    "(RFC 9204 4.2 H3_STREAM_CREATION_ERROR)"
                )
            self.peer_qpack_encoder_stream_id = stream_id
            return Http3StreamType.QPACK_ENCODER
        if type_code == UInt64(Http3StreamType.QPACK_DECODER):
            if self.peer_qpack_decoder_stream_id >= 0:
                raise Error(
                    "h3 server: peer opened a second QPACK decoder stream "
                    "(RFC 9204 4.2 H3_STREAM_CREATION_ERROR)"
                )
            self.peer_qpack_decoder_stream_id = stream_id
            return Http3StreamType.QPACK_DECODER
        return -1

    def _feed_peer_control_stream(mut self, var bytes: List[UInt8]) raises:
        """Parse one or more SETTINGS / GOAWAY / MAX_PUSH_ID frames from the peer's control stream.
        """
        var cursor = 0
        while cursor < len(bytes):
            var view = Span[UInt8, _](bytes[cursor:])
            # A varint split across chunks is "need more", not an
            # error. decode_varint raises on a short buffer, which
            # propagated out and tore the connection down whenever a
            # frame header straddled two QUIC packets.
            var type_var: Varint
            try:
                type_var = decode_varint(view)
            except:
                break
            if type_var.consumed >= len(view):
                break
            var rest = view[type_var.consumed :]
            var len_var: Varint
            try:
                len_var = decode_varint(rest)
            except:
                break
            var header_size = type_var.consumed + len_var.consumed
            var payload_size = Int(len_var.value)
            # Checked from the header, before any payload is held: the
            # carry below grew for as long as the peer kept a declared
            # frame length unmet.
            if len_var.value > UInt64(_MAX_CONTROL_FRAME_BYTES):
                raise Error(
                    "H3_EXCESSIVE_LOAD: control frame of "
                    + String(len_var.value)
                    + " bytes"
                )
            if header_size + payload_size > len(view):
                break
            var payload_start = cursor + header_size
            var payload_end = payload_start + payload_size
            var payload = Span[UInt8, _](bytes[payload_start:payload_end])
            self._dispatch_control_frame(type_var.value, payload)
            cursor = payload_end
        if cursor < len(bytes):
            var carry = List[UInt8](capacity=len(bytes) - cursor)
            for k in range(cursor, len(bytes)):
                carry.append(bytes[k])
            self.peer_uni_buffers[self.peer_control_stream_id] = carry^

    def _feed_peer_qpack_encoder_stream(
        mut self, stream_id: Int, var bytes: List[UInt8]
    ) raises:
        """Replay peer QPACK encoder-stream inserts into the connection's dynamic table (RFC 9204 section 4.3).
        """
        var result = apply_encoder_instructions_partial(
            self.qpack_table[], Span[UInt8, _](bytes)
        )
        self.pending_qpack_increment += result[0]
        var consumed = result[1]
        # An unfinished instruction is at most one insert, which cannot
        # exceed the table capacity. More than that waiting is not a
        # partial instruction.
        if len(bytes) - consumed > Int(self.qpack_table[].max_capacity) + 64:
            raise Error(
                "QPACK_ENCODER_STREAM_ERROR: unparsed encoder-stream bytes"
                " past the table capacity"
            )
        if consumed < len(bytes):
            var carry = List[UInt8](capacity=len(bytes) - consumed)
            for k in range(consumed, len(bytes)):
                carry.append(bytes[k])
            self.peer_uni_buffers[stream_id] = carry^

    def take_qpack_decoder_frames(mut self) -> List[UInt8]:
        """Drain the QPACK decoder-stream bytes the connection owes the peer: an Insert Count Increment covering every encoder-stream
        """
        var out = List[UInt8]()
        if self.pending_qpack_increment > 0:
            encode_insert_count_increment(out, self.pending_qpack_increment)
            self.pending_qpack_increment = 0
        return out^

    def _dispatch_control_frame(
        mut self, frame_type: UInt64, payload: Span[UInt8, _]
    ) raises:
        """Apply one parsed control-stream frame to the driver state. RFC 9114 enforces:
        """
        if frame_type == H3_FRAME_TYPE_SETTINGS:
            if self.peer_settings_received:
                raise Error(
                    "h3 server: peer sent SETTINGS twice "
                    "(RFC 9114 7.2.4 H3_FRAME_UNEXPECTED)"
                )
            var settings = decode_http3_settings(payload)
            self._apply_peer_settings(settings^)
            self.peer_settings_received = True
            return
        if not self.peer_settings_received:
            raise Error(
                "h3 server: control-stream frame "
                + String(frame_type)
                + " before SETTINGS (RFC 9114 7.2.4 H3_MISSING_SETTINGS)"
            )
        if frame_type == H3_FRAME_TYPE_GOAWAY:
            if len(payload) == 0:
                raise Error(
                    "h3 server: empty GOAWAY payload "
                    "(RFC 9114 7.2.6 H3_FRAME_ERROR)"
                )
            var goaway_id: Varint
            try:
                goaway_id = decode_varint(payload)
            except:
                raise Error(
                    "h3 server: truncated GOAWAY stream id "
                    "(RFC 9114 7.2.6 H3_FRAME_ERROR)"
                )
            # The payload is exactly one varint (RFC 9114 sec 7.2.6);
            # bytes after it are H3_FRAME_ERROR (sec 7.1). They were
            # ignored (H3-06).
            if goaway_id.consumed != len(payload):
                raise Error(
                    "h3 server: GOAWAY payload has bytes after the stream "
                    "id (RFC 9114 7.1 H3_FRAME_ERROR)"
                )
            if (
                self.peer_goaway_max_stream_id != UInt64((1 << 63) - 1)
                and goaway_id.value > self.peer_goaway_max_stream_id
            ):
                raise Error(
                    "h3 server: peer GOAWAY id increased "
                    "(RFC 9114 5.2 forbids monotonic increase)"
                )
            self.peer_goaway_max_stream_id = goaway_id.value
            return
        # DATA, HEADERS and PUSH_PROMISE are request-stream frames, and
        # the HTTP/2 PRIORITY / PING / WINDOW_UPDATE / CONTINUATION types
        # are reserved: each is a connection error of type
        # H3_FRAME_UNEXPECTED on a control stream (RFC 9114 sec 7.2.1,
        # 7.2.2, 7.2.5, 7.2.8, 11.2.1). They were silently dropped (H3-03).
        # CANCEL_PUSH, MAX_PUSH_ID and unknown types stay accepted.
        if (
            frame_type == H3_FRAME_TYPE_DATA
            or frame_type == H3_FRAME_TYPE_HEADERS
            or frame_type == H3_FRAME_TYPE_PUSH_PROMISE
            or frame_type == H3_FRAME_TYPE_H2_PRIORITY
            or frame_type == H3_FRAME_TYPE_H2_PING
            or frame_type == H3_FRAME_TYPE_H2_WINDOW_UPDATE
            or frame_type == H3_FRAME_TYPE_H2_CONTINUATION
        ):
            raise Error(
                "h3 server: frame type "
                + String(frame_type)
                + " is not allowed on the control stream"
                " (RFC 9114 7.2 H3_FRAME_UNEXPECTED)"
            )

    def _apply_peer_settings(mut self, var settings: List[Http3Setting]) raises:
        """Update the connection's view of the peer's announced SETTINGS."""
        for i in range(len(settings)):
            var reserved = settings[i].identifier
            if reserved >= UInt64(0x02) and reserved <= UInt64(0x05):
                raise Error(
                    "h3 server: peer sent HTTP/2-reserved SETTINGS identifier "
                    + String(reserved)
                    + " (RFC 9114 7.2.4.1 H3_SETTINGS_ERROR)"
                )
        for i in range(len(settings)):
            var id_ = settings[i].identifier
            var v = settings[i].value
            if id_ == H3_SETTINGS_MAX_FIELD_SECTION_SIZE:
                self.peer_settings_max_field_section_size = v
            elif id_ == H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY:
                self.peer_settings_qpack_max_table_capacity = v
            elif id_ == H3_SETTINGS_QPACK_BLOCKED_STREAMS:
                self.peer_settings_qpack_blocked_streams = v
            elif id_ == H3_SETTINGS_ENABLE_CONNECT_PROTOCOL:
                self.peer_settings_enable_connect_protocol = v != UInt64(0)
            elif id_ == H3_SETTINGS_H3_DATAGRAM:
                if v > 1 or (v == 1 and not self.peer_quic_datagram):
                    raise Error(
                        "h3 server: bad SETTINGS_H3_DATAGRAM (RFC 9297"
                        " 2.1.1 H3_SETTINGS_ERROR)"
                    )
                self.peer_settings_h3_datagram = v == 1

    def emit_initial_settings(self) raises -> List[UInt8]:
        """Build the server's outbound control-stream prefix: the stream-type varint (0x00) followed by a SETTINGS
        """
        var out = List[UInt8]()
        var type_var = encode_varint(UInt64(Http3StreamType.CONTROL))
        for i in range(len(type_var)):
            out.append(type_var[i])
        var settings = List[Http3Setting]()
        settings.append(
            Http3Setting(
                identifier=H3_SETTINGS_MAX_FIELD_SECTION_SIZE,
                value=self.config.max_field_section_size,
            )
        )
        settings.append(
            Http3Setting(
                identifier=H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY,
                value=self.config.qpack_max_table_capacity,
            )
        )
        settings.append(
            Http3Setting(
                identifier=H3_SETTINGS_QPACK_BLOCKED_STREAMS,
                value=self.config.qpack_blocked_streams,
            )
        )
        if self.config.enable_connect_protocol:
            settings.append(
                Http3Setting(
                    identifier=H3_SETTINGS_ENABLE_CONNECT_PROTOCOL,
                    value=UInt64(1),
                )
            )
        if self.config.h3_datagram:
            settings.append(
                Http3Setting(identifier=H3_SETTINGS_H3_DATAGRAM, value=1)
            )
        var payload = List[UInt8]()
        encode_http3_settings(settings, payload)
        encode_http3_frame(H3_FRAME_TYPE_SETTINGS, Span[UInt8, _](payload), out)
        return out^

    def take_control_stream_start(mut self) raises -> List[UInt8]:
        """The bytes to send at offset 0 of the server's control stream (:data:`H3_SERVER_CONTROL_STREAM_ID`): stream type 0x00 and the
        """
        if self.control_stream_sent:
            return List[UInt8]()
        self.control_stream_sent = True
        self.control_stream_id = H3_SERVER_CONTROL_STREAM_ID
        return self.emit_initial_settings()

    def emit_goaway(mut self, max_stream_id: UInt64) raises -> List[UInt8]:
        """Build a GOAWAY frame announcing ``max_stream_id`` (RFC 9114 §5.2)."""
        if self.goaway_emitted:
            raise Error("h3 server: GOAWAY already emitted")
        var out = List[UInt8]()
        var payload = encode_varint(max_stream_id)
        encode_http3_frame(H3_FRAME_TYPE_GOAWAY, Span[UInt8, _](payload), out)
        self.goaway_emitted = True
        self.goaway_id = max_stream_id
        return out^

    def take_response_frames(mut self, stream_id: Int) raises -> List[UInt8]:
        """Drain pending outbound bytes for ``stream_id`` and return them to the reactor for emission as QUIC stream-
        """
        if stream_id not in self.streams:
            raise Error(
                "Http3Connection.take_response_frames: stream not tracked: "
                + String(stream_id)
            )
        ref state = self.streams[stream_id]
        # Swap the outbox out through the ref (a transfer-move out of
        # a ref-bound field isn't allowed); leaves an empty list in
        # the stream state and hands the bytes to the caller.
        var drained = List[UInt8]()
        swap(drained, state.outbox)
        return drained^
