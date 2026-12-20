"""``flare.http3.server`` -- HTTP/3 server connection driver."""

from std.collections import Dict, List, Optional
from std.memory import ArcPointer
from std.collections.span import Span

from flare.http3.frame import (
    H3_FRAME_TYPE_CANCEL_PUSH,
    H3_FRAME_TYPE_DATA,
    H3_FRAME_TYPE_GOAWAY,
    H3_FRAME_TYPE_H2_CONTINUATION,
    H3_FRAME_TYPE_H2_PING,
    H3_FRAME_TYPE_H2_PRIORITY,
    H3_FRAME_TYPE_H2_WINDOW_UPDATE,
    H3_FRAME_TYPE_HEADERS,
    H3_FRAME_TYPE_MAX_PUSH_ID,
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
    feed_into_direct,
)
from flare.http3.response_writer import (
    encode_response_data_header,
    encode_response_head,
    encode_response_trailers,
)
from flare.http.wire import (
    BodyPipe,
    HeaderMap,
    Request,
    Response,
    trailer_field_allowed,
)
from flare.qpack import QpackHeader
from flare.http2.state import validate_request_fields
from flare.qpack.dynamic import (
    QpackDynamicTable,
    apply_decoder_instructions_partial,
    apply_encoder_instructions_partial,
    encode_insert_count_increment,
)
from flare.quic.varint import Varint, decode_varint, encode_varint


comptime _MAX_CONTROL_FRAME_BYTES: Int = 16384


comptime H3_SERVER_CONTROL_STREAM_ID: Int = 3

comptime H3_GENERAL_PROTOCOL_ERROR: UInt64 = 0x101
comptime H3_STREAM_CREATION_ERROR: UInt64 = 0x103
comptime H3_CLOSED_CRITICAL_STREAM: UInt64 = 0x104
comptime H3_FRAME_UNEXPECTED: UInt64 = 0x105
comptime H3_FRAME_ERROR: UInt64 = 0x106
comptime H3_EXCESSIVE_LOAD: UInt64 = 0x107
comptime H3_ID_ERROR: UInt64 = 0x108
comptime H3_SETTINGS_ERROR: UInt64 = 0x109
comptime H3_MISSING_SETTINGS: UInt64 = 0x10A
comptime H3_MESSAGE_ERROR: UInt64 = 0x10E
comptime H3_DATAGRAM_ERROR: UInt64 = 0x33
comptime QPACK_DECOMPRESSION_FAILED: UInt64 = 0x200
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
    if "H3_ID_ERROR" in message:
        return H3_ID_ERROR
    if "H3_SETTINGS_ERROR" in message:
        return H3_SETTINGS_ERROR
    if "H3_MISSING_SETTINGS" in message:
        return H3_MISSING_SETTINGS
    if "H3_MESSAGE_ERROR" in message:
        return H3_MESSAGE_ERROR
    if "H3_DATAGRAM_ERROR" in message:
        return H3_DATAGRAM_ERROR
    return H3_GENERAL_PROTOCOL_ERROR


struct Http3StreamType:
    """RFC 9114 §6.2 unidirectional stream types."""

    comptime CONTROL: Int = 0x00

    comptime PUSH: Int = 0x01

    comptime QPACK_ENCODER: Int = 0x02

    comptime QPACK_DECODER: Int = 0x03


struct Http3Config(Copyable, Defaultable):
    """Per-connection HTTP/3 settings."""

    var max_field_section_size: UInt64

    var qpack_max_table_capacity: UInt64

    var qpack_blocked_streams: UInt64

    var enable_connect_protocol: Bool

    var max_body_size: UInt64

    var stream_request_bodies: Bool

    var h3_datagram: Bool

    var goaway_threshold_streams: UInt64

    def __init__(out self):
        self.max_field_section_size = UInt64(65536)
        self.qpack_max_table_capacity = UInt64(0)
        self.qpack_blocked_streams = UInt64(0)
        self.enable_connect_protocol = False
        self.h3_datagram = False
        self.stream_request_bodies = False
        self.max_body_size = UInt64(10 * 1024 * 1024)
        self.goaway_threshold_streams = UInt64((1 << 63) - 1)


struct _Http3StreamState(Copyable, Defaultable):
    """Per-bidirectional-stream H3 server state."""

    var reader: Http3RequestReader

    var inbox: List[UInt8]

    var headers: List[QpackHeader]

    var body: List[UInt8]

    var trailers: List[QpackHeader]

    var headers_complete: Bool

    var fin_received: Bool

    var protocol_error: String

    var unknown_frames: List[UInt64]

    var outbox: List[UInt8]

    var response_emitted: Bool

    var request_taken: Bool

    var too_large: Bool

    var streaming: Bool
    var pipe: Optional[ArcPointer[BodyPipe]]

    var tunnel: Bool

    var delivered_fast: UInt64

    var ready_queued: Bool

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
        self.delivered_fast = UInt64(0)
        self.ready_queued = False

    @staticmethod
    def with_limits(max_field_section_bytes: UInt64) -> Self:
        var out = Self()
        out.reader = Http3RequestReader.new(max_field_section_bytes)
        return out^

    def __init__(
        out self,
        max_field_section_bytes: UInt64,
        max_body_bytes: UInt64,
        qpack_table: ArcPointer[QpackDynamicTable],
    ):
        self.reader = Http3RequestReader.with_table(
            max_field_section_bytes, max_body_bytes, qpack_table
        )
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
        self.delivered_fast = UInt64(0)
        self.ready_queued = False

    @staticmethod
    def with_table(
        max_field_section_bytes: UInt64,
        max_body_bytes: UInt64,
        qpack_table: ArcPointer[QpackDynamicTable],
    ) -> Self:
        return Self(max_field_section_bytes, max_body_bytes, qpack_table)


@fieldwise_init
struct _Http3EventCollector(Http3RequestEventHandler, Movable):
    """Internal handler the H3 server passes to ``feed_into``."""

    var headers: List[QpackHeader]

    var headers_fired: Bool

    var data: List[UInt8]

    var data_fired: Bool

    var trailers: List[QpackHeader]

    var trailers_fired: Bool

    var unknown_frame_type: UInt64

    var unknown_fired: Bool

    var error_message: String

    var error_fired: Bool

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


comptime _MAX_OUT_OF_ORDER_BYTES: Int = 1 << 24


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

    var peer_settings_received: Bool

    var goaway_emitted: Bool
    var goaway_id: UInt64

    var streams: Dict[Int, _Http3StreamState]

    var control_stream_id: Int

    var qpack_encoder_stream_id: Int

    var qpack_decoder_stream_id: Int

    var peer_control_stream_id: Int

    var peer_qpack_encoder_stream_id: Int

    var peer_qpack_decoder_stream_id: Int

    var peer_settings_max_field_section_size: UInt64

    var peer_settings_qpack_max_table_capacity: UInt64

    var peer_settings_qpack_blocked_streams: UInt64

    var peer_settings_enable_connect_protocol: Bool
    var peer_settings_h3_datagram: Bool
    var peer_quic_datagram: Bool

    var peer_goaway_max_stream_id: UInt64

    var peer_max_push_id: Optional[UInt64]

    var peer_control_skip: UInt64

    var pending_stream_resets: List[Tuple[Int, Int]]

    var reassembly: Dict[Int, _StreamReassembly]

    var closed_request_streams: Dict[Int, Bool]

    var closed_request_floor: Int

    var peer_uni_buffers: Dict[Int, List[UInt8]]

    var peer_uni_kinds: Dict[Int, Int]

    var qpack_table: ArcPointer[QpackDynamicTable]

    var pending_qpack_increment: Int

    var control_stream_sent: Bool

    var connection_error_code: UInt64

    var connection_error_reason: String

    var _ready_queue: List[Int]

    def __init__(out self):
        self.config = Http3Config()
        self.peer_settings_received = False
        self.goaway_emitted = False
        self.goaway_id = UInt64.max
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
        self.peer_max_push_id = None
        self.peer_control_skip = UInt64(0)
        self.pending_stream_resets = List[Tuple[Int, Int]]()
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
        self._ready_queue = List[Int]()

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
        var state = _Http3StreamState.with_table(
            self.config.max_field_section_size,
            self.config.max_body_size,
            self.qpack_table,
        )
        self.streams[stream_id] = state^

    def _remove_from_ready(mut self, stream_id: Int):
        var n = len(self._ready_queue)
        for i in range(n):
            if self._ready_queue[i] == stream_id:
                for j in range(i, n - 1):
                    self._ready_queue[j] = self._ready_queue[j + 1]
                _ = self._ready_queue.pop()
                return

    def _maybe_queue_ready(mut self, stream_id: Int) raises:
        ref state = self.streams[stream_id]
        if (
            state.ready_queued
            or state.request_taken
            or not state.headers_complete
        ):
            return
        if state.protocol_error.byte_length() != 0 and not state.too_large:
            return
        var done = (
            state.too_large
            or state.streaming
            or state.fin_received
            or state.tunnel
            or state.reader.state == H3_REQUEST_STATE_DONE
        )
        if done:
            state.ready_queued = True
            self._ready_queue.append(stream_id)

    def close_request_stream(mut self, stream_id: Int) raises:
        """Drop the per-stream carrier."""
        if stream_id in self.streams:
            var st = self.streams.pop(stream_id)
            if st.ready_queued:
                self._remove_from_ready(stream_id)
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
        if not is_uni:
            if self.is_closed_request_stream(stream_id):
                return
            if stream_id not in self.reassembly:
                if (
                    stream_id in self.streams
                    and self.streams[stream_id].fin_received
                ):
                    var fsize = self.streams[stream_id].delivered_fast
                    var end = offset + UInt64(len(data))
                    if (fin and end != fsize) or end > fsize:
                        raise Error("h3: inconsistent QUIC final size")
                    return
                if offset == 0:
                    if fin:
                        if len(data) > 0:
                            self._feed_stream_span(stream_id, data)
                        elif stream_id not in self.streams:
                            self.open_request_stream(stream_id)
                        self.streams[stream_id].delivered_fast = UInt64(
                            len(data)
                        )
                        self.signal_end_of_stream(stream_id)
                        return
                    var r0 = _StreamReassembly()
                    r0.next_offset = UInt64(len(data))
                    self.reassembly[stream_id] = r0^
                    if len(data) > 0:
                        self._feed_stream_span(stream_id, data)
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
        if fin_now:
            if is_uni:
                var kind = self.peer_uni_kinds.get(stream_id, -99)
                if (
                    kind == Http3StreamType.CONTROL
                    or kind == Http3StreamType.QPACK_ENCODER
                    or kind == Http3StreamType.QPACK_DECODER
                ):
                    raise Error(
                        "h3 server: peer closed critical unidirectional stream "
                        + String(stream_id)
                        + " (RFC 9114 6.2.1 H3_CLOSED_CRITICAL_STREAM)"
                    )
            else:
                self.signal_end_of_stream(stream_id)

    def on_stream_reset(mut self, stream_id: Int) raises:
        """Notify H3 that the peer sent RESET_STREAM on ``stream_id``."""
        if (
            stream_id == self.peer_control_stream_id
            or stream_id == self.peer_qpack_encoder_stream_id
            or stream_id == self.peer_qpack_decoder_stream_id
        ):
            raise Error(
                "h3 server: peer reset critical unidirectional stream "
                + String(stream_id)
                + " (RFC 9114 6.2.1 H3_CLOSED_CRITICAL_STREAM)"
            )

    def delivered_offset(self, stream_id: Int) -> UInt64:
        """Bytes of ``stream_id`` delivered in order so far (0 for a stream not seen).
        """
        try:
            if stream_id in self.reassembly:
                return self.reassembly[stream_id].next_offset
            if stream_id in self.streams:
                return self.streams[stream_id].delivered_fast
        except:
            pass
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

    def _drain_stream_buf(
        mut self, stream_id: Int, buf: Span[UInt8, _]
    ) raises -> Int:
        ref state = self.streams[stream_id]
        var cursor = 0
        var hdrs = List[QpackHeader]()
        var trls = List[QpackHeader]()
        var err_msg = String("")
        while cursor < len(buf):
            var h_fired = False
            var t_fired = False
            var e_fired = False
            var consumed = feed_into_direct(
                state.reader,
                buf[cursor:],
                hdrs,
                h_fired,
                state.body,
                trls,
                t_fired,
                state.unknown_frames,
                err_msg,
                e_fired,
            )
            if consumed == 0:
                break
            cursor += consumed
            if h_fired:
                if state.headers_complete:
                    state.protocol_error = String(
                        "h3 server: H3_FRAME_UNEXPECTED: unexpected duplicate"
                        " HEADERS"
                    )
                    if self.connection_error_code == 0:
                        self.connection_error_code = H3_FRAME_UNEXPECTED
                        self.connection_error_reason = String(
                            state.protocol_error
                        )
                    state.reader.state = H3_REQUEST_STATE_DONE
                    break
                else:
                    swap(state.headers, hdrs)
                    state.headers_complete = True
                    var m_at = -1
                    var p_at = -1
                    if not validate_request_fields(
                        state.headers,
                        False,
                        self.config.enable_connect_protocol,
                        m_at,
                        p_at,
                        require_authority_or_host=True,
                    ):
                        state.protocol_error = String(
                            "h3 server: H3_MESSAGE_ERROR: malformed request"
                            " headers"
                        )
                        state.reader.state = H3_REQUEST_STATE_DONE
                        self.pending_stream_resets.append(
                            Tuple[Int, Int](stream_id, Int(H3_MESSAGE_ERROR))
                        )
                        break
                    if self.config.enable_connect_protocol:
                        for i in range(len(state.headers)):
                            if state.headers[i].name == ":protocol":
                                state.tunnel = True
                    if self.config.stream_request_bodies and not state.tunnel:
                        state.streaming = True
                        state.reader.max_body_bytes = UInt64.max
            if t_fired:
                swap(state.trailers, trls)
                var tm_at = -1
                var tp_at = -1
                if not validate_request_fields(
                    state.trailers, True, False, tm_at, tp_at
                ):
                    state.protocol_error = String(
                        "h3 server: H3_MESSAGE_ERROR: malformed request"
                        " trailers"
                    )
                    state.reader.state = H3_REQUEST_STATE_DONE
                    self.pending_stream_resets.append(
                        Tuple[Int, Int](stream_id, Int(H3_MESSAGE_ERROR))
                    )
                    break
            if e_fired:
                state.protocol_error = err_msg
                state.too_large = "body above limit" in state.protocol_error
                if (
                    "QPACK_DECOMPRESSION_FAILED" in state.protocol_error
                    and self.connection_error_code == 0
                ):
                    self.connection_error_code = QPACK_DECOMPRESSION_FAILED
                    self.connection_error_reason = String(state.protocol_error)
                elif (
                    "H3_FRAME_UNEXPECTED" in state.protocol_error
                    and self.connection_error_code == 0
                ):
                    self.connection_error_code = H3_FRAME_UNEXPECTED
                    self.connection_error_reason = String(state.protocol_error)
                break
            if state.reader.state == H3_REQUEST_STATE_DONE:
                break
        return cursor

    def _finish_stream_feed(mut self, stream_id: Int) raises:
        ref state = self.streams[stream_id]
        if state.pipe:
            ref p = state.pipe.value()[]
            p.data.extend(Span[UInt8, _](state.body))
            state.body.clear()
            if state.protocol_error.byte_length() > 0:
                p.failed = True
        self._maybe_queue_ready(stream_id)

    def _feed_stream_span(
        mut self, stream_id: Int, data: Span[UInt8, _]
    ) raises:
        if stream_id not in self.streams:
            self.open_request_stream(stream_id)
        if self.streams[stream_id].reader.state == H3_REQUEST_STATE_DONE:
            return
        if len(self.streams[stream_id].inbox) == 0:
            var cursor = self._drain_stream_buf(stream_id, data)
            if cursor < len(data):
                self.streams[stream_id].inbox.extend(data[cursor:])
            self._finish_stream_feed(stream_id)
            return
        self.streams[stream_id].inbox.extend(data)
        var inbox_span = Span[UInt8, ImmAnyOrigin](
            unsafe_ptr=self.streams[stream_id]
            .inbox.unsafe_ptr()
            .unsafe_mut_cast[False]()
            .unsafe_origin_cast[ImmAnyOrigin](),
            length=len(self.streams[stream_id].inbox),
        )
        var cursor = self._drain_stream_buf(stream_id, inbox_span)
        if cursor > 0:
            ref ib = self.streams[stream_id].inbox
            var rem = len(ib) - cursor
            if rem == 0:
                ib.clear()
            else:
                for k in range(rem):
                    ib[k] = ib[cursor + k]
                ib.shrink(rem)
        self._finish_stream_feed(stream_id)

    def feed_stream_chunk(
        mut self, stream_id: Int, var chunk: List[UInt8]
    ) raises:
        """Feed a reassembled stream-data chunk into the per- stream reader."""
        if stream_id not in self.streams:
            self.open_request_stream(stream_id)
        if self.streams[stream_id].reader.state == H3_REQUEST_STATE_DONE:
            return
        if len(self.streams[stream_id].inbox) == 0:
            var cursor = self._drain_stream_buf(
                stream_id, Span[UInt8, _](chunk)
            )
            if cursor == 0:
                self.streams[stream_id].inbox = chunk^
            elif cursor < len(chunk):
                self.streams[stream_id].inbox.extend(
                    Span[UInt8, _](chunk)[cursor:]
                )
            self._finish_stream_feed(stream_id)
            return
        self._feed_stream_span(stream_id, Span[UInt8, _](chunk))

    @staticmethod
    def _parse_content_length_decimal(val: String) -> Int:
        """Parse a strict non-negative ASCII decimal Content-Length; returns -1 if invalid.
        """
        var b = val.as_bytes()
        if len(b) == 0:
            return -1
        var acc: Int = 0
        for i in range(len(b)):
            var c = Int(b[i])
            if c < 48 or c > 57:
                return -1
            if acc > (1 << 58):
                return -1
            acc = acc * 10 + (c - 48)
        return acc

    def signal_end_of_stream(mut self, stream_id: Int) raises:
        """Signal that the QUIC layer observed FIN on ``stream_id``. The reader's sans-I/O frame state has
        """
        if stream_id not in self.streams:
            return
        ref state = self.streams[stream_id]
        state.fin_received = True
        if state.pipe:
            state.pipe.value()[].done = True
        if state.protocol_error.byte_length() == 0:
            if state.reader.skip_remaining > UInt64(0) or len(state.inbox) > 0:
                state.protocol_error = String(
                    "h3 server: H3_FRAME_ERROR: truncated frame at stream FIN"
                )
                state.reader.state = H3_REQUEST_STATE_DONE
                if self.connection_error_code == 0:
                    self.connection_error_code = H3_FRAME_ERROR
                    self.connection_error_reason = String(state.protocol_error)
                return
            if not state.headers_complete:
                state.protocol_error = String(
                    "h3 server: H3_MESSAGE_ERROR: stream closed without HEADERS"
                )
                state.reader.state = H3_REQUEST_STATE_DONE
                self.pending_stream_resets.append(
                    Tuple[Int, Int](stream_id, Int(H3_MESSAGE_ERROR))
                )
                return
            if not state.streaming and not state.tunnel:
                var declared_cl = -2
                for i in range(len(state.headers)):
                    if state.headers[i].name == "content-length":
                        var parsed = Self._parse_content_length_decimal(
                            state.headers[i].value
                        )
                        if parsed < 0 or (
                            declared_cl >= 0 and parsed != declared_cl
                        ):
                            declared_cl = -1
                            break
                        declared_cl = parsed
                if declared_cl == -1 or (
                    declared_cl >= 0 and declared_cl != len(state.body)
                ):
                    state.protocol_error = String(
                        "h3 server: H3_MESSAGE_ERROR: content-length mismatch"
                    )
                    state.reader.state = H3_REQUEST_STATE_DONE
                    self.pending_stream_resets.append(
                        Tuple[Int, Int](stream_id, Int(H3_MESSAGE_ERROR))
                    )
                    return
        self._maybe_queue_ready(stream_id)

    def take_completed_streams_into(self, mut out: List[Int]) raises:
        """Populate ``out`` with IDs of streams ready for handler dispatch."""
        out.clear()
        for i in range(len(self._ready_queue)):
            var sid = self._ready_queue[i]
            if sid not in self.streams:
                continue
            ref st = self.streams[sid]
            if st.request_taken:
                continue
            if st.protocol_error.byte_length() != 0 and not st.too_large:
                continue
            out.append(sid)

    def take_completed_streams(self) raises -> List[Int]:
        """Return the IDs of streams that have a request ready for handler dispatch.
        """
        var ready = List[Int](capacity=len(self._ready_queue))
        self.take_completed_streams_into(ready)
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
            if state.ready_queued:
                state.ready_queued = False
                self._remove_from_ready(stream_id)
            raise Error("Http3Connection.take_request: request body too large")
        if not state.headers_complete:
            raise Error(
                "Http3Connection.take_request: HEADERS frame not yet parsed on"
                " stream "
                + String(stream_id)
            )
        # RFC 9114 sec 4.3.1: exactly one :method, :scheme and :path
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
            if state.ready_queued:
                state.ready_queued = False
                self._remove_from_ready(stream_id)
            raise Error(
                "Http3Connection.take_request: malformed request on stream "
                + String(stream_id)
            )
        # A classic CONNECT has no :path; its target stays empty.
        var req_method = String()
        var req_url = String()
        swap(req_method, state.headers[method_at].value)
        if path_at >= 0:
            swap(req_url, state.headers[path_at].value)
        var req = Request(method=req_method^, url=req_url^)
        swap(req.body, state.body)
        if state.streaming and not state.fin_received:
            var body = List[UInt8]()
            swap(body, req.body)
            req.body_pipe = ArcPointer(BodyPipe(body^, False))
            state.pipe = req.body_pipe
        # cookie crumbs are joined (RFC 9114 sec 4.2.1), and :authority
        var n_hdrs = len(state.headers)
        if n_hdrs > 3:
            req.headers.reserve(n_hdrs - 3)
        var cookie = String("")
        for i in range(n_hdrs):
            if i == method_at or i == path_at:
                continue
            ref name = state.headers[i].name
            if name == ":scheme":
                continue
            if name == ":authority":
                var v = String()
                swap(v, state.headers[i].value)
                req.headers.set("Host", v^)
                continue
            if name == "cookie":
                if cookie.byte_length() > 0:
                    cookie += "; "
                cookie += state.headers[i].value
                continue
            if name == "host" and req.headers.contains("Host"):
                continue
            var k = String()
            var v = String()
            swap(k, state.headers[i].name)
            swap(v, state.headers[i].value)
            req.headers.append(k^, v^)
        if cookie.byte_length() > 0:
            req.headers.append("cookie", cookie^)
        for i in range(len(state.trailers)):
            if trailer_field_allowed(state.trailers[i].name):
                var tk = String()
                var tv = String()
                swap(tk, state.trailers[i].name)
                swap(tv, state.trailers[i].value)
                req.trailers.append(tk^, tv^)
        state.request_taken = True
        if state.ready_queued:
            state.ready_queued = False
            self._remove_from_ready(stream_id)
        return req^

    def take_request_into(mut self, stream_id: Int, mut req: Request) raises:
        """Materialize ``stream_id`` into a caller-recycled :class:`Request`."""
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
            if state.ready_queued:
                state.ready_queued = False
                self._remove_from_ready(stream_id)
            raise Error("Http3Connection.take_request: request body too large")
        if not state.headers_complete:
            raise Error(
                "Http3Connection.take_request: HEADERS frame not yet parsed on"
                " stream "
                + String(stream_id)
            )
        var method_at = -1
        var path_at = -1
        var trailer_method_at = -1
        var trailer_path_at = -1
        var ok = validate_request_fields(
            state.headers,
            False,
            self.config.enable_connect_protocol,
            method_at,
            path_at,
        )
        if ok and len(state.trailers) > 0:
            ok = validate_request_fields(
                state.trailers, True, False, trailer_method_at, trailer_path_at
            )
        if not ok:
            state.request_taken = True
            if state.ready_queued:
                state.ready_queued = False
                self._remove_from_ready(stream_id)
            raise Error(
                "Http3Connection.take_request: malformed request on stream "
                + String(stream_id)
            )
        req._reset_keepalive_fast(False)
        swap(req.method, state.headers[method_at].value)
        if path_at >= 0:
            swap(req.url, state.headers[path_at].value)
        else:
            req.url = String("")
        swap(req.body, state.body)
        if state.streaming and not state.fin_received:
            var body = List[UInt8]()
            swap(body, req.body)
            req.body_pipe = ArcPointer(BodyPipe(body^, False))
            state.pipe = req.body_pipe
        var n_hdrs = len(state.headers)
        if n_hdrs > 3:
            req.headers.reserve(n_hdrs - 3)
        var cookie = String("")
        var has_authority = False
        for i in range(n_hdrs):
            if i == method_at or i == path_at:
                continue
            ref name = state.headers[i].name
            var nlen = name.byte_length()
            if nlen > 0 and name.unsafe_ptr()[unsafe_offset=0] == UInt8(58):
                if name == ":scheme":
                    continue
                if name == ":authority":
                    var v = String()
                    swap(v, state.headers[i].value)
                    req.headers.set("Host", v^)
                    has_authority = True
                    continue
            if nlen == 6 and name == "cookie":
                if cookie.byte_length() > 0:
                    cookie += "; "
                cookie += state.headers[i].value
                continue
            if nlen == 4 and has_authority and name == "host":
                continue
            var k = String()
            var v = String()
            swap(k, state.headers[i].name)
            swap(v, state.headers[i].value)
            req.headers._append_validated(k^, v^)
        if cookie.byte_length() > 0:
            req.headers._append_validated("cookie", cookie^)
        for i in range(len(state.trailers)):
            if trailer_field_allowed(state.trailers[i].name):
                var tk = String()
                var tv = String()
                swap(tk, state.trailers[i].name)
                swap(tv, state.trailers[i].value)
                req.trailers._append_validated(tk^, tv^)
        state.request_taken = True
        if state.ready_queued:
            state.ready_queued = False
            self._remove_from_ready(stream_id)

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
        var trailers = List[UInt8]()
        if response.trailers.len() > 0:
            var tr = List[QpackHeader]()
            for i in range(response.trailers.len()):
                tr.append(
                    QpackHeader(
                        response.trailers._key_ref(i),
                        response.trailers._val_ref(i),
                    )
                )
            encode_response_trailers(tr, trailers)
        var body_len = response._body_len()
        state.outbox.reserve(len(state.outbox) + 64 + body_len + len(trailers))
        encode_response_head(response.status, response.headers, state.outbox)
        if body_len != 0:
            encode_response_data_header(body_len, state.outbox)
            state.outbox.extend(response._body_span())
        if len(trailers) > 0:
            state.outbox.extend(Span[UInt8, _](trailers))
        state.response_emitted = True

    def emit_response_head_only(
        mut self, stream_id: Int, status: Int, headers: HeaderMap, body_len: Int
    ) raises:
        """Encode HEADERS (+ DATA frame type/length when ``body_len > 0``) into
        the stream outbox without copying the body (for refcounted shared bodies).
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
        encode_response_head(status, headers, state.outbox)
        if body_len > 0:
            encode_response_data_header(body_len, state.outbox)
        state.response_emitted = True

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
        var trailers = List[UInt8]()
        if response.trailers.len() > 0:
            var tr = List[QpackHeader]()
            for i in range(response.trailers.len()):
                tr.append(
                    QpackHeader(
                        response.trailers._key_ref(i),
                        response.trailers._val_ref(i),
                    )
                )
            encode_response_trailers(tr, trailers)
        encode_response_head(response.status, response.headers, state.outbox)
        if response._inline_len > 0 and len(response.body) == 0:
            encode_response_data_header(response._inline_len, state.outbox)
            state.outbox.extend(response._body_span())
            if len(trailers) > 0:
                state.outbox.extend(Span[UInt8, _](trailers))
            state.response_emitted = True
            return List[UInt8]()
        var rest = response._take_body_into_list()
        if len(rest) != 0:
            encode_response_data_header(len(rest), state.outbox)
        if len(trailers) > 0:
            rest.extend(Span[UInt8, _](trailers))
        state.response_emitted = True
        return rest^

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
            self._feed_peer_qpack_decoder_stream(stream_id, buf^)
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

    @staticmethod
    def _is_known_control_frame(ftype: UInt64) -> Bool:
        return (
            ftype == H3_FRAME_TYPE_SETTINGS
            or ftype == H3_FRAME_TYPE_GOAWAY
            or ftype == H3_FRAME_TYPE_CANCEL_PUSH
            or ftype == H3_FRAME_TYPE_MAX_PUSH_ID
        )

    @staticmethod
    def _is_disallowed_control_frame(ftype: UInt64) -> Bool:
        return (
            ftype == H3_FRAME_TYPE_DATA
            or ftype == H3_FRAME_TYPE_HEADERS
            or ftype == H3_FRAME_TYPE_PUSH_PROMISE
            or ftype == H3_FRAME_TYPE_H2_PRIORITY
            or ftype == H3_FRAME_TYPE_H2_PING
            or ftype == H3_FRAME_TYPE_H2_WINDOW_UPDATE
            or ftype == H3_FRAME_TYPE_H2_CONTINUATION
        )

    def _feed_peer_control_stream(mut self, var bytes: List[UInt8]) raises:
        """Parse one or more SETTINGS / GOAWAY / CANCEL_PUSH / MAX_PUSH_ID frames from the peer's control stream, streaming-skipping unknown/GREASE frames.
        """
        var cursor = 0
        while cursor < len(bytes):
            if self.peer_control_skip > UInt64(0):
                var avail = UInt64(len(bytes) - cursor)
                var take = Int(
                    self.peer_control_skip if self.peer_control_skip
                    < avail else avail
                )
                self.peer_control_skip -= UInt64(take)
                cursor += take
                continue
            var view = Span[UInt8, _](bytes[cursor:])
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
            var ftype = type_var.value
            if Self._is_disallowed_control_frame(ftype):
                if not self.peer_settings_received:
                    raise Error(
                        "h3 server: control-stream frame "
                        + String(ftype)
                        + " before SETTINGS (RFC 9114 7.2.4"
                        " H3_MISSING_SETTINGS)"
                    )
                raise Error(
                    "h3 server: frame type "
                    + String(ftype)
                    + " is not allowed on the control stream"
                    " (RFC 9114 7.2 H3_FRAME_UNEXPECTED)"
                )
            if not Self._is_known_control_frame(ftype):
                # Unknown / GREASE frame on control stream (RFC 9114 §7.2.8):
                # SETTINGS must still be the first frame (RFC 9114 §6.2.1).
                if not self.peer_settings_received:
                    raise Error(
                        "h3 server: control-stream frame "
                        + String(ftype)
                        + " before SETTINGS (RFC 9114 7.2.4"
                        " H3_MISSING_SETTINGS)"
                    )
                var avail = UInt64(len(view) - header_size)
                if len_var.value <= avail:
                    cursor += header_size + Int(len_var.value)
                else:
                    self.peer_control_skip = len_var.value - avail
                    cursor = len(bytes)
                continue
            if len_var.value > UInt64(_MAX_CONTROL_FRAME_BYTES):
                raise Error(
                    "H3_EXCESSIVE_LOAD: control frame of "
                    + String(len_var.value)
                    + " bytes"
                )
            var payload_size = Int(len_var.value)
            if header_size + payload_size > len(view):
                break
            var payload_start = cursor + header_size
            var payload_end = payload_start + payload_size
            var payload = Span[UInt8, _](bytes[payload_start:payload_end])
            self._dispatch_control_frame(ftype, payload)
            cursor = payload_end
        if cursor < len(bytes):
            var carry = List[UInt8](capacity=len(bytes) - cursor)
            for k in range(cursor, len(bytes)):
                carry.append(bytes[k])
            self.peer_uni_buffers[self.peer_control_stream_id] = carry^

    def _feed_peer_qpack_decoder_stream(
        mut self, stream_id: Int, var bytes: List[UInt8]
    ) raises:
        """Validate peer QPACK decoder-stream instructions (RFC 9204 §4.4)."""
        var consumed = apply_decoder_instructions_partial(
            Span[UInt8, _](bytes), UInt64(0)
        )
        if consumed < len(bytes):
            var carry = List[UInt8](capacity=len(bytes) - consumed)
            for k in range(consumed, len(bytes)):
                carry.append(bytes[k])
            self.peer_uni_buffers[stream_id] = carry^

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
            var settings: List[Http3Setting]
            try:
                settings = decode_http3_settings(payload)
            except:
                raise Error(
                    "h3 server: malformed SETTINGS payload "
                    "(RFC 9114 7.2.4 H3_FRAME_ERROR)"
                )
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
                    "(RFC 9114 5.2 H3_ID_ERROR)"
                )
            self.peer_goaway_max_stream_id = goaway_id.value
            return
        if frame_type == H3_FRAME_TYPE_CANCEL_PUSH:
            if len(payload) == 0:
                raise Error(
                    "h3 server: empty CANCEL_PUSH payload "
                    "(RFC 9114 7.2.3 H3_FRAME_ERROR)"
                )
            var push_id: Varint
            try:
                push_id = decode_varint(payload)
            except:
                raise Error(
                    "h3 server: truncated CANCEL_PUSH id "
                    "(RFC 9114 7.2.3 H3_FRAME_ERROR)"
                )
            if push_id.consumed != len(payload):
                raise Error(
                    "h3 server: CANCEL_PUSH payload has trailing bytes "
                    "(RFC 9114 7.2.3 H3_FRAME_ERROR)"
                )
            if (
                not self.peer_max_push_id
                or push_id.value > self.peer_max_push_id.value()
            ):
                raise Error(
                    "h3 server: CANCEL_PUSH exceeds MAX_PUSH_ID "
                    "(RFC 9114 7.2.3 H3_ID_ERROR)"
                )
            return
        if frame_type == H3_FRAME_TYPE_MAX_PUSH_ID:
            if len(payload) == 0:
                raise Error(
                    "h3 server: empty MAX_PUSH_ID payload "
                    "(RFC 9114 7.2.7 H3_FRAME_ERROR)"
                )
            var max_id: Varint
            try:
                max_id = decode_varint(payload)
            except:
                raise Error(
                    "h3 server: truncated MAX_PUSH_ID "
                    "(RFC 9114 7.2.7 H3_FRAME_ERROR)"
                )
            if max_id.consumed != len(payload):
                raise Error(
                    "h3 server: MAX_PUSH_ID payload has trailing bytes "
                    "(RFC 9114 7.2.7 H3_FRAME_ERROR)"
                )
            if (
                self.peer_max_push_id
                and max_id.value < self.peer_max_push_id.value()
            ):
                raise Error(
                    "h3 server: MAX_PUSH_ID reduced "
                    "(RFC 9114 7.2.7 H3_ID_ERROR)"
                )
            self.peer_max_push_id = Optional[UInt64](max_id.value)
            return
        # H3_FRAME_UNEXPECTED on a control stream (RFC 9114 sec 7.2.1,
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
        var seen = List[UInt64](capacity=len(settings))
        for i in range(len(settings)):
            var reserved = settings[i].identifier
            if reserved >= UInt64(0x02) and reserved <= UInt64(0x05):
                raise Error(
                    "h3 server: peer sent HTTP/2-reserved SETTINGS identifier "
                    + String(reserved)
                    + " (RFC 9114 7.2.4.1 H3_SETTINGS_ERROR)"
                )
            for j in range(len(seen)):
                if seen[j] == reserved:
                    raise Error(
                        "h3 server: duplicate SETTINGS identifier "
                        + String(reserved)
                        + " (RFC 9114 7.2.4 H3_SETTINGS_ERROR)"
                    )
            seen.append(reserved)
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
                if v > UInt64(1):
                    raise Error(
                        "h3 server: bad SETTINGS_ENABLE_CONNECT_PROTOCOL "
                        "(RFC 9220 H3_SETTINGS_ERROR)"
                    )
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
        var drained = List[UInt8]()
        swap(drained, state.outbox)
        return drained^
