"""HTTP/2 state machines (RFC 9113 §5)."""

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


comptime _MAX_BUFFERED_REQUEST_BYTES: Int = 64 * 1024 * 1024

comptime _RESET_BY_US_REMEMBERED: Int = 1024


comptime _F_NAME: UInt8 = 1
comptime _F_VALUE: UInt8 = 2


def _make_field_class_table() -> Array[UInt8, 256]:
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


@always_inline
def _field_class(c: UInt8) -> UInt8:
    """The ``_FIELD_CLASS`` bits of ``c``: one load from the read-only global.
    """
    return global_constant[_FIELD_CLASS]()[Int(c)]


def _is_valid_field_value(v: String) -> Bool:
    """RFC 9113 sec 8.2.1: no NUL / CR / LF, no leading or trailing SP or HTAB.
    """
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
    """The RFC 9113 sec 6.5.2 error code for SETTINGS pair ``(id, v)``, or 0 when it is valid.
    """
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


comptime _CONTINUATION_FRAME_CAP: Int = 64
comptime _DEFAULT_HARD_HEADER_CAP: Int = 1 << 20
comptime _MAX_WINDOW: Int = 2147483647
comptime _RST_FLOOD_THRESHOLD: Int = 500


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
    var pending_body_credit: Int
    var send_window: Int
    var recv_window: Int
    var headers_complete: Bool
    var data_complete: Bool
    var header_list_bytes: Int
    var continuation_count: Int
    var content_length: Int
    var response_started: Bool

    var extended_connect_protocol: String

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
        """A request fully buffered and not yet dispatched; see ``Http2Connection.take_completed_streams``.
        """
        return (
            self.headers_complete
            and self.data_complete
            and not self.response_started
            and self.state.value != StreamState.CLOSED().value
        )


struct Connection(Copyable, Defaultable):
    """Per-connection HTTP/2 state."""

    var streams: StreamSlab[Stream]
    var hpack_decoder: HpackDecoder
    var hpack_encoder: HpackEncoder
    var max_frame_size: Int
    var max_concurrent_streams: Int
    var max_request_body_size: Int
    var initial_window_size: Int
    var peer_initial_window_size: Int
    var max_header_list_size: Int

    var send_window: Int
    var recv_window: Int
    var goaway_received: Bool
    var preface_seen: Bool
    var settings_acked: Bool
    var is_client: Bool
    var enable_connect_protocol: Bool
    var peer_header_table_size: Int

    var peer_enable_connect_protocol: Bool
    var rst_stream_count: Int
    var goaway_sent: Bool
    var last_peer_stream_id: Int
    var max_local_stream_id: Int
    var local_max_frame_size: Int
    var continuing_stream: Int
    var header_block: List[UInt8]
    var header_block_end_stream: Bool
    var buffered_request_bytes: Int
    var withheld_conn_credit: Int
    var reset_by_us: List[Int]
    var header_block_refuse: Int
    var header_block_continuations: Int
    var reset_streams: List[Int]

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
        var f = Frame()
        f.header.type = FrameType.SETTINGS()
        f.header.stream_id = 0
        if ack:
            f.header.flags = FrameFlags(FrameFlags.ACK())
            return f^
        var p = List[UInt8]()

        # SETTINGS_HEADER_TABLE_SIZE = 0x1 — only when != RFC 7541 default.
        if self.hpack_decoder.settings_max_size != 4096:
            self._append_setting(p, 0x1, self.hpack_decoder.settings_max_size)

        # advertises its bound (RFC 9113 §6.5.2 has no protocol
        self._append_setting(p, 0x3, self.max_concurrent_streams)

        # SETTINGS_INITIAL_WINDOW_SIZE = 0x4 — only when != RFC default.
        if self.initial_window_size != 65535:
            self._append_setting(p, 0x4, self.initial_window_size)

        # SETTINGS_MAX_FRAME_SIZE = 0x5 — only when != RFC default.
        if self.local_max_frame_size != H2_DEFAULT_FRAME_SIZE:
            self._append_setting(p, 0x5, self.local_max_frame_size)

        # (``0`` = unset, RFC default is "unlimited").
        if self.max_header_list_size > 0:
            self._append_setting(p, 0x6, self.max_header_list_size)

        # SETTINGS_ENABLE_CONNECT_PROTOCOL = 0x8 (RFC 8441) --
        if self.enable_connect_protocol:
            self._append_setting(p, 0x8, 1)

        f.payload = p^
        return f^

    def _append_setting(self, mut buf: List[UInt8], id: Int, value: Int):
        """Append one 6-byte SETTINGS pair (RFC 9113 §6.5.1): big-endian 2-byte id then big-endian 4-byte value.
        """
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
        """Whether a stream id that is absent from the table names an *idle* stream (RFC 9113 sec 5.1), as opposed to one already closed and
        """
        if self.is_client:
            return sid > self.max_local_stream_id or (sid % 2) == 0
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
        """Effective header-list byte ceiling: the negotiated ``max_header_list_size`` when set, else the hard fallback.
        """
        if self.max_header_list_size > 0:
            return self.max_header_list_size
        return _DEFAULT_HARD_HEADER_CAP

    def _header_block_ceiling(self) -> Int:
        """Hard ceiling on a header block, both as raw bytes accumulated across CONTINUATION frames and as decoded list size.
        """
        var c = self._header_list_cap() * 4
        return c if c > 262144 else 262144

    def _rst_stream_frame(mut self, sid: Int, error_code: Int) -> Frame:
        """Build a RST_STREAM frame (RFC 9113 6.4), and remember that we reset ``sid``: frames the peer sent before our RST arrived must
        """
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
        var n = 0
        for entry in self.streams.items():
            if entry[1].state.value != StreamState.CLOSED().value:
                n += len(entry[1].data)
        self.buffered_request_bytes = n
        return n

    def release_request_credit(mut self, released: Int) -> List[Frame]:
        """Account ``released`` body bytes as handed to a handler, and return the withheld connection credit once buffering is back
        """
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
        """WINDOW_UPDATE(0, credit), adding ``credit`` back to ``recv_window``.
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
        """Queue a GOAWAY carrying ``code`` and return it as the frame list for a connection error.
        """
        var out = List[Frame]()
        if not self.goaway_sent:
            self.goaway_sent = True
            out.append(self._goaway_frame(self.last_peer_stream_id, code))
        return out^

    def _strip_pad_and_priority(
        self, f: Frame, has_priority_field: Bool
    ) raises -> List[UInt8]:
        """Return the frame's real payload with the RFC 9113 sec 6.1 / sec 6.2 padding and priority prefixes removed.
        """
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
        """RFC 9113 sec 8.2.2: fields that carry HTTP/1.1 connection semantics and are malformed in HTTP/2.
        """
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
        var method_at = -1
        var path_at = -1
        return validate_request_fields(
            hdrs, is_trailers, self.enable_connect_protocol, method_at, path_at
        )

    @staticmethod
    def _declared_content_length(hdrs: List[HpackHeader]) -> Int:
        """The request's ``content-length``: ``-1`` when absent, ``-2`` when malformed, otherwise the number every field denotes.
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
        """Streams that count against SETTINGS_MAX_CONCURRENT_STREAMS (RFC 9113 sec 5.1.2: open plus either half-closed state).
        """
        return self.streams.active_count()

    def _commit_header_block(mut self, sid: StreamId) raises -> List[Frame]:
        """Decode the accumulated header block for ``sid``, validate it, and apply the resulting stream-state transition.
        """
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
            if HPACK_BUDGET_ERROR in String(e):
                return self._conn_error(
                    Http2ErrorCode.ENHANCE_YOUR_CALM().value
                )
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
        ref s = self.streams.edit(sid)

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
            # that disagree) makes the request malformed (RFC 9113 sec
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
        var plen = len(f.payload)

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

        if ft == FrameType.PING().value:
            if sid != 0:
                return self._conn_error(Http2ErrorCode.PROTOCOL_ERROR().value)
            if plen != 8:
                return self._conn_error(Http2ErrorCode.FRAME_SIZE_ERROR().value)
        elif ft == FrameType.GOAWAY().value:
            if sid != 0:
                return self._conn_error(Http2ErrorCode.PROTOCOL_ERROR().value)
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
            return self._conn_error(Http2ErrorCode.PROTOCOL_ERROR().value)

        # sec 4.2: any frame larger than the size we advertised.
        if plen > self.local_max_frame_size:
            return self._conn_error(Http2ErrorCode.FRAME_SIZE_ERROR().value)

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
                var bad = h2_setting_error(id, v)
                if bad != 0:
                    return self._conn_error(bad)

                if id == 0x4:  # SETTINGS_INITIAL_WINDOW_SIZE
                    var delta = v - self.peer_initial_window_size
                    self.peer_initial_window_size = v
                    if delta != 0:
                        var ids = List[Int]()
                        for entry in self.streams.items():
                            ids.append(entry[0])
                        for k in range(len(ids)):
                            var st2 = self.streams[ids[k]].copy()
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
                    self.peer_header_table_size = v
                elif id == 0x8:  # SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 8441)
                    # is allowed. RFC 8441 §3: on the server side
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
                return self._conn_error(Http2ErrorCode.PROTOCOL_ERROR().value)
            if self.is_client and f.header.stream_id not in self.streams:
                return self._conn_error(Http2ErrorCode.PROTOCOL_ERROR().value)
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
            # A limit of 0 is not special (sec 6.5.2): it admits no stream,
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
                self.continuing_stream = f.header.stream_id
                return out^
            return self._commit_header_block(f.header.stream_id)

        if ft == FrameType.CONTINUATION().value:
            return self._conn_error(Http2ErrorCode.PROTOCOL_ERROR().value)

        if ft == FrameType.DATA().value:
            # RFC 9113 sec 6.9.1: DATA that does not fit the connection
            if plen > self.recv_window:
                return self._conn_error(
                    Http2ErrorCode.FLOW_CONTROL_ERROR().value
                )
            self.recv_window -= plen
            if sid in self.reset_by_us:
                if plen > 0:
                    out.append(self._conn_window_update(plen))
                return out^
            if sid not in self.streams:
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
                # PROTOCOL_ERROR (RFC 9113 sec 5.1, H2-20).
                self._put_stream(s^)
                return self._conn_error(Http2ErrorCode.STREAM_CLOSED().value)
            if self.is_client and not s.headers_complete:
                # RFC 9113 sec 8.1 / 8.1.1: a response that starts with DATA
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
            s.recv_window -= len(f.payload)
            if s.recv_window < 0:
                out.append(
                    self._rst_stream_frame(
                        sid, Http2ErrorCode.FLOW_CONTROL_ERROR().value
                    )
                )
                s.state = StreamState.CLOSED()
                self._put_stream(s^)
                # window (RFC 9113 sec 6.9): give its credit back or the
                if len(f.payload) > 0:
                    out.append(self._conn_window_update(len(f.payload)))
                return out^
            if self.is_client and not s.response_body_allowed and len(body) > 0:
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
                # is not throttled by the concurrency limit either. It
                s.headers = List[HpackHeader]()
                s.state = StreamState.CLOSED()
                self._put_stream(s^)
                if len(f.payload) > 0:
                    out.append(self._conn_window_update(len(f.payload)))
                return out^
            s.data.extend(Span[UInt8, _](body))
            s.received_body_bytes += len(body)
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
                if (
                    self.is_client
                    and s.state.value == StreamState.HALF_CLOSED_LOCAL().value
                ):
                    s.state = StreamState.CLOSED()
                else:
                    s.state = StreamState.HALF_CLOSED_REMOTE()
            var end_stream = f.header.flags.has(FrameFlags.END_STREAM())
            self._put_stream(s^)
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
            # concurrency limit. Past the lifetime threshold, GOAWAY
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
        """
        if len(trailers) == 0:
            return self.make_response(sid, status, headers, body)
        var frames = List[Frame]()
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
        """Leading HEADERS for an incremental streaming response."""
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
        """Trailing HEADERS closing a streaming response (RFC 9113 6.10)."""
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
    """Return ``True`` when ``hdrs`` is a well-formed request header list: HTTP/2 (RFC 9113 sec 8.1.2 and sec 8.3), and HTTP/3, whose
    """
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
        var np = name.unsafe_ptr()
        var is_pseudo = np[unsafe_offset=0] == UInt8(ord(":"))
        for k in range(1 if is_pseudo else 0, name.byte_length()):
            if not (_field_class(np[unsafe_offset=k]) & _F_NAME):
                return False
        if not _is_valid_field_value(hdrs[i].value):
            return False
        if is_pseudo:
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
    if has_protocol and (not is_connect or not allow_extended_connect):
        return False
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
        # omitting :scheme / :path is required rather than a fault.
        return n_scheme == 0 and n_path == 0 and n_authority == 1
    # Extended CONNECT (RFC 8441) and every other method need the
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
