"""HTTP/2 server glue (RFC 9113)."""

from std.collections import Dict, Optional
from std.memory import unsafe_memcpy

from flare.http.wire import (
    HeaderMap,
    Method,
    Request,
    Response,
    trailer_field_allowed,
)

from .frame import (
    Frame,
    FrameFlags,
    FrameHeader,
    FrameType,
    H2_DEFAULT_FRAME_SIZE,
    H2_PREFACE,
    encode_frame,
    encode_frame_header_into,
    encode_frame_into,
    parse_frame,
    parse_frame_header,
    patch_frame_length,
)
from ._hpack_tags import (
    copy_bytes_fast,
    fast_static_response_header_idx as _fast_static_response_header_idx,
    is_hop_by_hop_lower as _is_hop_by_hop,
)
from .hpack import HpackHeader
from flare.http.proto.h2_config import (
    Http2Config,
    _H2_DEFAULT_HEADER_TABLE_SIZE,
    _H2_DEFAULT_INITIAL_WINDOW_SIZE,
    _H2_DEFAULT_MAX_CONCURRENT_STREAMS,
    _H2_DEFAULT_MAX_FRAME_SIZE,
    _H2_DEFAULT_MAX_HEADER_LIST_SIZE,
)
from .state import (
    Connection,
    Http2ErrorCode,
    Stream,
    StreamState,
    h2_setting_error,
)


def is_h2_alpn(alpn: String) -> Bool:
    """Return True when the negotiated ALPN protocol is HTTP/2."""
    return alpn == "h2"


def detect_h2c_upgrade(headers: HeaderMap) -> Bool:
    """RFC 7540 §3.2 — detect inbound ``Upgrade: h2c`` request."""
    from flare.http.proto.h2c_upgrade import (
        detect_h2c_upgrade as _proto_detect_h2c_upgrade,
    )

    return _proto_detect_h2c_upgrade(headers)


comptime _GRPC_OK_TRAILER_HPACK: StaticString = "\x00\x0bgrpc-status\x010"


struct Http2Connection(Defaultable, Movable):
    """Synchronous HTTP/2 driver with separate I/O sides."""

    var conn: Connection
    var inbox: List[UInt8]
    var outbox: List[UInt8]
    var greeted: Bool
    var peer_settings_seen: Bool
    var config: Http2Config
    var pending_body: Dict[Int, List[UInt8]]
    var pending_pos: Dict[Int, Int]
    var pending_trailers_k: Dict[Int, List[String]]
    var pending_trailers_v: Dict[Int, List[String]]
    var _hdr_scratch: List[UInt8]

    def __init__(out self):
        """Default-construct with :class:`Http2Config` defaults."""
        self.conn = Connection()
        self.inbox = List[UInt8]()
        self.outbox = List[UInt8]()
        self.greeted = False
        self.peer_settings_seen = False
        self.config = Http2Config()
        self.pending_body = Dict[Int, List[UInt8]]()
        self.pending_pos = Dict[Int, Int]()
        self.pending_trailers_k = Dict[Int, List[String]]()
        self.pending_trailers_v = Dict[Int, List[String]]()
        self._hdr_scratch = List[UInt8]()

    @staticmethod
    def with_config(var config: Http2Config) raises -> Http2Connection:
        """Construct an :class:`Http2Connection` whose underlying :class:`Connection` SETTINGS are populated from ``config``.
        """
        config.validate()
        var out = Http2Connection()
        out.config = config^
        out.conn.max_concurrent_streams = out.config.max_concurrent_streams
        out.conn.max_request_body_size = out.config.max_body_size
        out.conn.initial_window_size = out.config.initial_window_size
        # RFC 9113 sec 6.9.2: the connection-level windows start at
        out.conn.send_window = 65535
        out.conn.recv_window = 65535
        # send is the peer's to set (RFC 9113 sec 4.2): it stays at 16384
        out.conn.local_max_frame_size = out.config.max_frame_size
        out.conn.max_header_list_size = out.config.max_header_list_size
        # (RFC 7541 sec 6.3). The decoder's *current* size stays at the
        out.conn.hpack_decoder.settings_max_size = out.config.header_table_size
        out.conn.hpack_decoder.allow_huffman = out.config.allow_huffman_decode
        out.conn.hpack_encoder.allow_huffman = out.config.allow_huffman_encode
        out.conn.enable_connect_protocol = out.config.enable_connect_protocol
        # (always Literal-without-Indexing per RFC 7541 §6.2.2);
        return out^

    def _emit_initial_settings(mut self):
        if self.greeted:
            return
        var f = self.conn.initial_settings()
        encode_frame_into(f, self.outbox)
        self.greeted = True

    @staticmethod
    def from_h2c_upgrade(
        var config: Http2Config,
        req: Request,
        settings_payload: List[UInt8],
    ) raises -> Http2Connection:
        """Build a server-side :class:`Http2Connection` seeded for an h2c upgrade.
        """
        var out = Http2Connection.with_config(config^)
        # subsequent ``handle_frame`` loop doesn't auto-emit a
        # SETTINGS_ACK for these (RFC 7540 §3.2.1: the client expects
        if (len(settings_payload) % 6) != 0:
            raise Error("h2c upgrade: HTTP2-Settings payload not multiple of 6")
        var i = 0
        while i + 6 <= len(settings_payload):
            var id = (Int(settings_payload[i]) << 8) | Int(
                settings_payload[i + 1]
            )
            var v = (
                (Int(settings_payload[i + 2]) << 24)
                | (Int(settings_payload[i + 3]) << 16)
                | (Int(settings_payload[i + 4]) << 8)
                | Int(settings_payload[i + 5])
            )
            # every response body loop forever emitting empty DATA
            if h2_setting_error(id, v) != 0:
                raise Error(
                    "h2c upgrade: invalid HTTP2-Settings value for setting "
                    + String(id)
                )
            if id == 0x1:
                out.conn.peer_header_table_size = v
            elif id == 0x4:
                out.conn.peer_initial_window_size = v
            elif id == 0x5:
                out.conn.max_frame_size = v
            elif id == 0x8:
                out.conn.peer_enable_connect_protocol = v != 0
            i += 6

        # from the client side (RFC 7540 §3.2: the upgrade request is
        var s = Stream()
        s.id = 1
        s.state = StreamState.HALF_CLOSED_REMOTE()
        s.send_window = out.conn.peer_initial_window_size
        s.recv_window = out.conn.initial_window_size
        s.headers.append(HpackHeader(":method", req.method))
        s.headers.append(HpackHeader(":scheme", "http"))
        var path = req.url
        s.headers.append(HpackHeader(":path", path))
        var host = req.headers.get("host")
        if host.byte_length() == 0:
            host = req.headers.get("Host")
        if host.byte_length() > 0:
            s.headers.append(HpackHeader(":authority", host))
        # ones that don't apply on h2 (RFC 9113 §8.2.2).
        for j in range(req.headers.len()):
            var k = req.headers._key_ref(j)
            var lk = String("")
            for c in range(k.byte_length()):
                var ch = Int(k.unsafe_ptr()[unsafe_offset=c])
                if ch >= 65 and ch <= 90:
                    lk += chr(ch + 32)
                else:
                    lk += chr(ch)
            if (
                lk == "host"
                or lk == "connection"
                or lk == "upgrade"
                or lk == "http2-settings"
                or lk == "transfer-encoding"
                or lk == "keep-alive"
                or lk == "proxy-connection"
            ):
                continue
            s.headers.append(HpackHeader(lk, req.headers._val_ref(j)))
        s.data.extend(Span(req.body))
        s.initial_header_count = len(s.headers)
        s.headers_complete = True
        s.data_complete = True
        out.conn.streams[1] = s^

        # Emit the server's initial SETTINGS frame as the server
        # means a subsequent ``feed`` won't double-emit.
        out._emit_initial_settings()

        return out^

    def _feed_frames(mut self, buf: Span[UInt8, _]) raises -> Int:
        var n = len(buf)
        var off = 0
        var bp = buf.unsafe_ptr()
        var max_fs = self.conn.local_max_frame_size
        while True:
            if self.conn.goaway_sent:
                return n
            var avail = n - off
            if avail < 9:
                break
            var p = bp.unsafe_offset(off)
            var declared = (
                (Int(p[unsafe_offset=0]) << 16)
                | (Int(p[unsafe_offset=1]) << 8)
                | Int(p[unsafe_offset=2])
            )
            if declared > max_fs:
                var gerr = self.conn._conn_error(
                    Http2ErrorCode.FRAME_SIZE_ERROR().value
                )
                for gi in range(len(gerr)):
                    encode_frame_into(gerr[gi], self.outbox)
                return n
            if avail < 9 + declared:
                break
            var ft = p[unsafe_offset=3]
            var fl = p[unsafe_offset=4]
            var sid = (
                ((Int(p[unsafe_offset=5]) & 0x7F) << 24)
                | (Int(p[unsafe_offset=6]) << 16)
                | (Int(p[unsafe_offset=7]) << 8)
                | Int(p[unsafe_offset=8])
            )
            var hdr = FrameHeader()
            hdr.length = declared
            hdr.type = FrameType(ft)
            hdr.flags = FrameFlags(fl)
            hdr.stream_id = sid
            var payload = buf[off + 9 : off + 9 + declared]
            off += 9 + declared
            if self.peer_settings_seen:
                self.conn.handle_frame_span_into(hdr, payload, self.outbox)
            elif (
                ft == FrameType.SETTINGS().value
                and (fl & FrameFlags.ACK()) == 0
            ):
                self.peer_settings_seen = True
                self.conn.handle_frame_span_into(hdr, payload, self.outbox)
                max_fs = self.conn.local_max_frame_size
            else:
                var reply = self.conn._conn_error(
                    Http2ErrorCode.PROTOCOL_ERROR().value
                )
                for i in range(len(reply)):
                    encode_frame_into(reply[i], self.outbox)
            if len(self.pending_body) > 0:
                self.pump_pending()
        return off

    def feed(mut self, data: Span[UInt8, _]) raises:
        """Push ``data`` (bytes from the socket) into the driver."""
        if len(self.inbox) == 0 and self.conn.preface_seen:
            var consumed = self._feed_frames(data)
            if consumed < len(data) and not self.conn.goaway_sent:
                self.inbox.extend(data[consumed:])
            if self.conn.withheld_conn_credit > 0 and not self.conn.goaway_sent:
                var credit = self.conn.release_request_credit(0)
                for i in range(len(credit)):
                    encode_frame_into(credit[i], self.outbox)
            return

        self.inbox.extend(data)

        if not self.conn.preface_seen:
            if len(self.inbox) < 24:
                return
            var pp = H2_PREFACE.unsafe_ptr()
            for i in range(24):
                if self.inbox[i] != pp[unsafe_offset=i]:
                    if not self.conn.goaway_sent:
                        self.conn.goaway_sent = True
                        var ga = self.conn._goaway_frame(
                            0, Http2ErrorCode.PROTOCOL_ERROR().value
                        )
                        encode_frame_into(ga, self.outbox)
                    self.inbox.clear()
                    return
            var rem0 = len(self.inbox) - 24
            for idx in range(rem0):
                self.inbox[idx] = self.inbox[24 + idx]
            self.inbox.shrink(rem0)
            self.conn.preface_seen = True
            self._emit_initial_settings()

        var inbox_span = Span[UInt8, ImmutAnyOrigin](
            unsafe_ptr=self.inbox.unsafe_ptr()
            .unsafe_mut_cast[False]()
            .unsafe_origin_cast[ImmutAnyOrigin](),
            length=len(self.inbox),
        )
        var off = self._feed_frames(inbox_span)
        if self.conn.goaway_sent:
            self.inbox.clear()
            return
        if off > 0:
            var rem = len(self.inbox) - off
            if rem == 0:
                self.inbox.clear()
            else:
                for idx in range(rem):
                    self.inbox[idx] = self.inbox[off + idx]
                self.inbox.shrink(rem)
        if self.conn.withheld_conn_credit > 0 and not self.conn.goaway_sent:
            var credit = self.conn.release_request_credit(0)
            for i in range(len(credit)):
                encode_frame_into(credit[i], self.outbox)

    def drain(mut self) -> List[UInt8]:
        """Return all queued outbound bytes and clear the buffer."""
        var out = self.outbox^
        self.outbox = List[UInt8]()
        return out^

    def _mark_response_started(mut self, sid: Int) raises:
        if sid not in self.conn.streams:
            return
        self.conn.streams.edit(sid).response_started = True

    def take_completed_streams(self) -> List[Int]:
        """Return stream ids whose request is fully buffered."""
        return self.conn.streams.ready_ids()

    def take_completed_streams_into(self, mut out: List[Int]):
        """Populate ``out`` with stream ids whose request is fully buffered."""
        self.conn.streams.ready_ids_into(out)

    def take_reset_streams(mut self) -> List[Int]:
        """Pop the list of stream ids reset by the peer since the last call."""
        var out = self.conn.reset_streams^
        self.conn.reset_streams = List[Int]()
        return out^

    def goaway_received_flag(self) -> Bool:
        """Return ``True`` once the peer has sent a GOAWAY frame (RFC 9113 §6.8).
        """
        return self.conn.goaway_received

    def take_request(mut self, sid: Int) raises -> Request:
        """Convert stream ``sid`` into a :class:`flare.http.Request`."""
        var req = Request(method="GET", url="/", version="HTTP/2")
        self.take_request_into(sid, req)
        return req^

    def take_request_into(mut self, sid: Int, mut req: Request) raises:
        """Populate an existing :class:`flare.http.Request` from stream ``sid``.
        """
        var fields = List[HpackHeader]()
        req.version = "HTTP/2"
        req.method = "GET"
        req.url = "/"
        ref s = self.conn.streams.edit(sid)
        swap(fields, s.headers)
        swap(req.body, s.data)
        var initial = s.initial_header_count
        var nfields = len(fields)
        if initial > 7:
            req.headers.reserve(initial - 3)
        if initial < nfields:
            for i in range(initial, nfields):
                if trailer_field_allowed(fields[i].name):
                    var n = String()
                    var v = String()
                    swap(n, fields[i].name)
                    swap(v, fields[i].value)
                    req.trailers._append_validated(n^, v^)
        var cookie = String("")
        var saw_authority = False
        var saw_host = False
        for i in range(initial):
            ref fn_ = fields[i].name
            var nlen = fn_.byte_length()
            var np = fn_.unsafe_ptr()
            var b0 = np[unsafe_offset=0] if nlen > 0 else UInt8(0)
            if b0 == UInt8(
                58
            ):  # ':' (validated in _commit_server_header_span_into)
                if nlen == 5:  # :path
                    swap(req.url, fields[i].value)
                elif nlen == 7:
                    if np[unsafe_offset=1] == UInt8(109):  # :method
                        swap(req.method, fields[i].value)
                elif nlen == 10:  # :authority
                    var v = String()
                    swap(v, fields[i].value)
                    saw_authority = True
                    if saw_host:
                        req.headers.set("Host", v^)
                    else:
                        req.headers._append_validated("Host", v^)
                elif nlen == 9:  # :protocol
                    var n = String()
                    var v = String()
                    swap(n, fields[i].name)
                    swap(v, fields[i].value)
                    req.headers._append_validated(n^, v^)
            elif nlen == 6 and b0 == UInt8(99) and fn_ == "cookie":
                if cookie.byte_length() > 0:
                    cookie += "; "
                cookie += fields[i].value
            elif nlen == 4 and b0 == UInt8(104) and fn_ == "host":
                if not saw_authority:
                    saw_host = True
                    var n = String()
                    var v = String()
                    swap(n, fields[i].name)
                    swap(v, fields[i].value)
                    req.headers._append_validated(n^, v^)
            else:
                var n = String()
                var v = String()
                swap(n, fields[i].name)
                swap(v, fields[i].value)
                req.headers._append_validated(n^, v^)
        if cookie.byte_length() > 0:
            req.headers._append_validated("cookie", cookie^)
        self.conn.recycle_header_list(fields^)
        if len(req.body) > 0 or self.conn.withheld_conn_credit > 0:
            self.conn.release_request_credit_into(len(req.body), self.outbox)

    def emit_response_fast(mut self, sid: Int, var resp: Response) raises:
        """Single-slab-lookup fast path for common 200 OK buffered responses.

        Handles up to 6 static-indexed response headers plus optional gRPC OK
        ``grpc-status: 0`` trailing HEADERS in one contiguous ``outbox`` write.
        """
        var body_len = resp._body_len()
        var hdr_n = resp.headers.len()
        var trl_n = resp.trailers.len()
        if resp.status != 200 or hdr_n > 6 or trl_n > 1:
            self.emit_response(sid, resp^)
            return
        var has_grpc_ok_trailer = False
        if trl_n == 1:
            if (
                resp.trailers._key_ref(0) == "grpc-status"
                and resp.trailers._val_ref(0) == "0"
            ):
                has_grpc_ok_trailer = True
            else:
                self.emit_response(sid, resp^)
                return
        var h_idx = Array[Int, 6](uninitialized=True)
        var hdr_plen = 1  # 0x88 (:status 200)
        if hdr_n == 1:
            var idx0 = _fast_static_response_header_idx(
                resp.headers._key_ref(0).as_bytes()
            )
            var vl0 = resp.headers._val_ref(0).byte_length()
            if idx0 == 0 or vl0 >= 127:
                self.emit_response(sid, resp^)
                return
            h_idx[0] = idx0
            hdr_plen += 3 + vl0
        else:
            for i in range(hdr_n):
                var idx = _fast_static_response_header_idx(
                    resp.headers._key_ref(i).as_bytes()
                )
                var vl = resp.headers._val_ref(i).byte_length()
                if idx == 0 or vl >= 127:
                    self.emit_response(sid, resp^)
                    return
                h_idx[i] = idx
                hdr_plen += 3 + vl
        var mfs = self.conn.max_frame_size
        if hdr_plen > mfs:
            self.emit_response(sid, resp^)
            return
        ref s = self.conn.streams.edit(sid)
        var budget = (
            self.conn.send_window if self.conn.send_window
            < s.send_window else s.send_window
        )
        if body_len > budget:
            self.emit_response(sid, resp^)
            return
        s.response_started = True
        var data_bytes = 0
        if body_len > 0:
            var nframes = (body_len + mfs - 1) // mfs
            data_bytes = body_len + nframes * 9
        var trl_bytes = 24 if has_grpc_ok_trailer else 0
        var base = len(self.outbox)
        self.outbox.resize(
            unsafe_uninit_length=base + 9 + hdr_plen + data_bytes + trl_bytes
        )
        var p = self.outbox.unsafe_ptr().unsafe_offset(base)
        var s0 = UInt8((sid >> 24) & 0x7F)
        var s1 = UInt8((sid >> 16) & 0xFF)
        var s2 = UInt8((sid >> 8) & 0xFF)
        var s3 = UInt8(sid & 0xFF)
        # HEADERS frame header (9 bytes)
        p[unsafe_offset=0] = UInt8((hdr_plen >> 16) & 0xFF)
        p[unsafe_offset=1] = UInt8((hdr_plen >> 8) & 0xFF)
        p[unsafe_offset=2] = UInt8(hdr_plen & 0xFF)
        p[unsafe_offset=3] = UInt8(1)  # FrameType.HEADERS
        p[unsafe_offset=4] = UInt8(
            0x04 if (body_len > 0 or has_grpc_ok_trailer) else 0x05
        )
        p[unsafe_offset=5] = s0
        p[unsafe_offset=6] = s1
        p[unsafe_offset=7] = s2
        p[unsafe_offset=8] = s3
        p[unsafe_offset=9] = UInt8(0x88)  # :status 200
        var pos = 10
        if hdr_n == 1:
            ref val0 = resp.headers._val_ref(0)
            var vl0 = val0.byte_length()
            p[unsafe_offset=10] = UInt8(0x0F)
            p[unsafe_offset=11] = UInt8(h_idx[0] - 15)
            p[unsafe_offset=12] = UInt8(vl0)
            pos = 13
            if vl0 > 0:
                copy_bytes_fast(p.unsafe_offset(13), val0.unsafe_ptr(), vl0)
                pos += vl0
        else:
            for i in range(hdr_n):
                ref val = resp.headers._val_ref(i)
                var vl = val.byte_length()
                p[unsafe_offset=pos] = UInt8(0x0F)
                p[unsafe_offset=pos + 1] = UInt8(h_idx[i] - 15)
                p[unsafe_offset=pos + 2] = UInt8(vl)
                pos += 3
                if vl > 0:
                    copy_bytes_fast(p.unsafe_offset(pos), val.unsafe_ptr(), vl)
                    pos += vl
        if body_len > 0:
            var body_ptr = resp._body_ptr()
            if body_len <= mfs:
                p[unsafe_offset=pos] = UInt8((body_len >> 16) & 0xFF)
                p[unsafe_offset=pos + 1] = UInt8((body_len >> 8) & 0xFF)
                p[unsafe_offset=pos + 2] = UInt8(body_len & 0xFF)
                p[unsafe_offset=pos + 3] = UInt8(0)  # FrameType.DATA
                p[unsafe_offset=pos + 4] = UInt8(
                    0x00 if has_grpc_ok_trailer else 0x01
                )
                p[unsafe_offset=pos + 5] = s0
                p[unsafe_offset=pos + 6] = s1
                p[unsafe_offset=pos + 7] = s2
                p[unsafe_offset=pos + 8] = s3
                pos += 9
                copy_bytes_fast(p.unsafe_offset(pos), body_ptr, body_len)
                pos += body_len
            else:
                var off = 0
                while off < body_len:
                    var rem = body_len - off
                    var chunk = rem if rem <= mfs else mfs
                    var is_last = (off + chunk) == body_len
                    p[unsafe_offset=pos] = UInt8((chunk >> 16) & 0xFF)
                    p[unsafe_offset=pos + 1] = UInt8((chunk >> 8) & 0xFF)
                    p[unsafe_offset=pos + 2] = UInt8(chunk & 0xFF)
                    p[unsafe_offset=pos + 3] = UInt8(0)  # FrameType.DATA
                    p[unsafe_offset=pos + 4] = UInt8(
                        0x01 if (is_last and not has_grpc_ok_trailer) else 0x00
                    )
                    p[unsafe_offset=pos + 5] = s0
                    p[unsafe_offset=pos + 6] = s1
                    p[unsafe_offset=pos + 7] = s2
                    p[unsafe_offset=pos + 8] = s3
                    pos += 9
                    unsafe_memcpy(
                        dest=p.unsafe_offset(pos),
                        src=body_ptr.unsafe_offset(off),
                        count=chunk,
                    )
                    pos += chunk
                    off += chunk
        if has_grpc_ok_trailer:
            p[unsafe_offset=pos] = UInt8(0)
            p[unsafe_offset=pos + 1] = UInt8(0)
            p[unsafe_offset=pos + 2] = UInt8(15)
            p[unsafe_offset=pos + 3] = UInt8(1)  # FrameType.HEADERS
            p[unsafe_offset=pos + 4] = UInt8(0x05)  # END_STREAM | END_HEADERS
            p[unsafe_offset=pos + 5] = s0
            p[unsafe_offset=pos + 6] = s1
            p[unsafe_offset=pos + 7] = s2
            p[unsafe_offset=pos + 8] = s3
            copy_bytes_fast(
                p.unsafe_offset(pos + 9),
                _GRPC_OK_TRAILER_HPACK.unsafe_ptr(),
                15,
            )
        self.conn.send_window -= body_len
        s.state = StreamState.CLOSED()
        s.send_window -= body_len

    def emit_response(mut self, sid: Int, var resp: Response) raises:
        """Encode + queue the response for ``sid``."""
        if sid not in self.conn.streams:
            raise Error("h2: emit_response on unknown stream")
        self._mark_response_started(sid)
        # Window-aware buffered response (RFC 9113 sec 6.9 / sec 4.2): a
        var body_len = resp._body_len()
        if body_len > 0:
            ref st = self.conn.streams[sid]
            var budget = (
                self.conn.send_window if self.conn.send_window
                < st.send_window else st.send_window
            )
            if body_len > budget:
                var body = resp._take_body_into_list()
                var tk = List[String](capacity=resp.trailers.len())
                var tv = List[String](capacity=resp.trailers.len())
                for ti in range(resp.trailers.len()):
                    tk.append(resp.trailers._key_ref(ti).copy())
                    tv.append(resp.trailers._val_ref(ti).copy())
                self.begin_stream_response(sid, resp^)
                var n = self.queue_stream_data(sid, Span[UInt8, _](body))
                if n < len(body):
                    self.pending_body[sid] = body^
                    self.pending_pos[sid] = n
                    if len(tk) > 0:
                        self.pending_trailers_k[sid] = tk^
                        self.pending_trailers_v[sid] = tv^
                    return  # open until the remainder drains
                self.end_stream_response(sid, tk, tv)
                return
        var has_trailers = resp.trailers.len() > 0
        self._queue_header_map(
            sid,
            resp.status,
            resp.headers,
            drop_hop_by_hop=True,
            end_stream=body_len == 0 and not has_trailers,
        )
        if body_len > 0:
            var mfs = self.conn.max_frame_size
            var frames = (body_len + mfs - 1) // mfs
            self.outbox.reserve(len(self.outbox) + body_len + frames * 9)
            var body_ptr = resp._body_ptr()
            var off = 0
            while off < body_len:
                var rem = body_len - off
                var chunk = rem if rem <= mfs else mfs
                var is_last = (off + chunk) == body_len
                var df = FrameFlags(FrameFlags.END_STREAM()) if (
                    is_last and not has_trailers
                ) else FrameFlags()
                encode_frame_header_into(
                    FrameType.DATA(), df, sid, chunk, self.outbox
                )
                var base = len(self.outbox)
                self.outbox.resize(unsafe_uninit_length=base + chunk)
                unsafe_memcpy(
                    dest=self.outbox.unsafe_ptr().unsafe_offset(base),
                    src=body_ptr.unsafe_offset(off),
                    count=chunk,
                )
                off += chunk
        if has_trailers:
            self._queue_header_map(
                sid,
                -1,
                resp.trailers,
                drop_hop_by_hop=False,
                end_stream=True,
            )
        self.conn.send_window -= body_len
        ref s = self.conn.streams.edit(sid)
        s.state = StreamState.CLOSED()
        s.send_window -= body_len

    def _stream_still_sendable(self, sid: Int) raises -> Bool:
        """``sid`` exists and is not CLOSED, so response frames for it can still go out.
        """
        if sid not in self.conn.streams:
            return False
        return self.conn.streams[sid].state.value != StreamState.CLOSED().value

    def pump_pending(mut self) raises:
        """Flush response bytes parked by a closed send window."""
        if len(self.pending_body) == 0:
            return
        var sids = List[Int]()
        for entry in self.pending_body.items():
            sids.append(entry.key)
        for i in range(len(sids)):
            var sid = sids[i]
            if not self._stream_still_sendable(sid):
                # concurrency limit, so a client could pile them up.
                _ = self.pending_body.pop(sid)
                _ = self.pending_pos.pop(sid)
                if sid in self.pending_trailers_k:
                    _ = self.pending_trailers_k.pop(sid)
                    _ = self.pending_trailers_v.pop(sid)
                continue
            var pos = self.pending_pos[sid]
            var body = self.pending_body.pop(sid)
            var total = len(body)
            var n = self.queue_parked_body(sid, Span(body), pos)
            if pos + n >= total:
                _ = self.pending_pos.pop(sid)
                var tk = List[String]()
                var tv = List[String]()
                if sid in self.pending_trailers_k:
                    tk = self.pending_trailers_k.pop(sid)
                    tv = self.pending_trailers_v.pop(sid)
                self.end_stream_response(sid, tk, tv)
            else:
                self.pending_body[sid] = body^
                self.pending_pos[sid] = pos + n

    def take_extended_connect_streams(self) raises -> List[Int]:
        """Return stream ids of open Extended CONNECT tunnels awaiting acceptance: ``:method=CONNECT`` + ``:protocol=websocket``, headers
        """
        var ids = List[Int]()
        for sid in self.conn.streams.ids():
            ref s = self.conn.streams[sid]
            if (
                s.headers_complete
                and not s.data_complete
                and s.extended_connect_protocol == "websocket"
                and s.state.value == StreamState.OPEN().value
            ):
                ids.append(sid)
        return ids^

    def accept_ws_over_h2(mut self, sid: Int) raises:
        """Accept a WebSocket Extended CONNECT tunnel on ``sid``: emit a ``:status=200`` HEADERS block WITHOUT END_STREAM (RFC 8441 5.2)
        """
        if sid not in self.conn.streams:
            raise Error("h2: accept_ws_over_h2 on unknown stream")
        self.begin_stream_response(sid, Response(200))
        self.conn.streams.edit(sid).extended_connect_protocol = String("")

    def stream_is_open(self, sid: Int) raises -> Bool:
        """True while ``sid`` exists and is still OPEN (bidirectional)."""
        if sid not in self.conn.streams:
            return False
        return self.conn.streams[sid].state.value == StreamState.OPEN().value

    def drain_stream_data(mut self, sid: Int) raises -> List[UInt8]:
        """Move any inbound DATA accumulated for ``sid`` out of the stream record.
        """
        if sid not in self.conn.streams:
            return List[UInt8]()
        var out = List[UInt8]()
        swap(out, self.conn.streams.edit(sid).data)
        return out^

    def begin_stream_response(mut self, sid: Int, var resp: Response) raises:
        """Queue the leading HEADERS of an incremental streaming response."""
        if sid not in self.conn.streams:
            raise Error("h2: begin_stream_response on unknown stream")
        self._mark_response_started(sid)
        self._queue_header_map(
            sid,
            resp.status,
            resp.headers,
            drop_hop_by_hop=True,
            end_stream=False,
        )

    def _queue_header_map(
        mut self,
        sid: Int,
        status: Int,
        headers: HeaderMap,
        drop_hop_by_hop: Bool,
        end_stream: Bool,
    ) raises:
        var start = len(self.outbox)
        var flags = FrameFlags.END_HEADERS()
        if end_stream:
            flags |= FrameFlags.END_STREAM()
        encode_frame_header_into(
            FrameType.HEADERS(), FrameFlags(flags), sid, 0, self.outbox
        )
        ref enc = self.conn.hpack_encoder
        if status >= 0:
            enc.encode_status_into(status, self.outbox)
        for i in range(headers.len()):
            var kb = headers._key_ref(i).as_bytes()
            var fast_idx = _fast_static_response_header_idx(kb)
            if fast_idx > 0:
                self.outbox.append(UInt8(0x0F))
                self.outbox.append(UInt8(fast_idx - 15))
                enc._encode_string(self.outbox, headers._val_ref(i).as_bytes())
                continue
            var has_upper = False
            var kp = kb.unsafe_ptr()
            var kn = len(kb)
            for j in range(kn):
                var c = kp[unsafe_offset=j]
                if c >= 65 and c <= 90:
                    has_upper = True
                    break
            if not has_upper:
                if drop_hop_by_hop and _is_hop_by_hop(kb):
                    continue
                enc.encode_field_into(
                    kb, headers._val_ref(i).as_bytes(), self.outbox
                )
            else:
                self._hdr_scratch.clear()
                self._hdr_scratch.resize(unsafe_uninit_length=kn)
                var dp = self._hdr_scratch.unsafe_ptr()
                for j in range(kn):
                    var c = kp[unsafe_offset=j]
                    dp[unsafe_offset=j] = (
                        c | 0x20 if (c >= 65 and c <= 90) else c
                    )
                var low = Span[UInt8, _](self._hdr_scratch)
                if drop_hop_by_hop and _is_hop_by_hop(low):
                    continue
                enc.encode_field_into(
                    low, headers._val_ref(i).as_bytes(), self.outbox
                )
        try:
            patch_frame_length(self.outbox, start, len(self.outbox) - start - 9)
        except e:
            self.outbox.shrink(start)
            raise e^

    def _queue_header_block(
        mut self,
        sid: Int,
        status: Int,
        keys: List[String],
        values: List[String],
        drop_hop_by_hop: Bool,
        end_stream: Bool,
    ) raises:
        var start = len(self.outbox)
        var flags = FrameFlags.END_HEADERS()
        if end_stream:
            flags |= FrameFlags.END_STREAM()
        encode_frame_header_into(
            FrameType.HEADERS(), FrameFlags(flags), sid, 0, self.outbox
        )
        ref enc = self.conn.hpack_encoder
        if status >= 0:
            enc.encode_status_into(status, self.outbox)
        for i in range(len(keys)):
            var kb = keys[i].as_bytes()
            var has_upper = False
            var kp = kb.unsafe_ptr()
            var kn = len(kb)
            for j in range(kn):
                var c = kp[unsafe_offset=j]
                if c >= 65 and c <= 90:
                    has_upper = True
                    break
            if not has_upper:
                if drop_hop_by_hop and _is_hop_by_hop(kb):
                    continue
                enc.encode_field_into(kb, values[i].as_bytes(), self.outbox)
            else:
                self._hdr_scratch.clear()
                self._hdr_scratch.resize(unsafe_uninit_length=kn)
                var dp = self._hdr_scratch.unsafe_ptr()
                for j in range(kn):
                    var c = kp[unsafe_offset=j]
                    dp[unsafe_offset=j] = (
                        c | 0x20 if (c >= 65 and c <= 90) else c
                    )
                var low = Span[UInt8, _](self._hdr_scratch)
                if drop_hop_by_hop and _is_hop_by_hop(low):
                    continue
                enc.encode_field_into(low, values[i].as_bytes(), self.outbox)
        try:
            patch_frame_length(self.outbox, start, len(self.outbox) - start - 9)
        except e:
            self.outbox.shrink(start)
            raise e^

    def _send_budget(self, sid: Int) raises -> Int:
        if sid not in self.conn.streams:
            return 0
        ref s = self.conn.streams[sid]
        return (
            self.conn.send_window if self.conn.send_window
            < s.send_window else s.send_window
        )

    def queue_parked_body(
        mut self, sid: Int, body: Span[UInt8, _], pos: Int
    ) raises -> Int:
        """Frame as much of `body[pos:]` as the send windows will take."""
        var budget = self._send_budget(sid)
        if budget <= 0:
            return 0
        var take = len(body) - pos
        if take > budget:
            take = budget
        if take <= 0:
            return 0
        return self.queue_stream_data(sid, body[pos : pos + take])

    def queue_stream_data(
        mut self, sid: Int, data: Span[UInt8, _]
    ) raises -> Int:
        """Frame as much of ``data`` as the send windows allow."""
        if sid not in self.conn.streams:
            return 0
        var budget = self._send_budget(sid)
        if budget <= 0:
            return 0
        var mfs = self.conn.max_frame_size
        if mfs < H2_DEFAULT_FRAME_SIZE:
            mfs = H2_DEFAULT_FRAME_SIZE
        var total = len(data)
        var sent = 0
        while sent < total and budget > 0:
            var take = total - sent
            if take > mfs:
                take = mfs
            if take > budget:
                take = budget
            # The payload is copied once, straight into the outbox.
            encode_frame_header_into(
                FrameType.DATA(), FrameFlags(), sid, take, self.outbox
            )
            self.outbox.extend(data[sent : sent + take])
            sent += take
            budget -= take
        self.conn.send_window -= sent
        self.conn.streams.edit(sid).send_window -= sent
        return sent

    def end_stream_response(
        mut self,
        sid: Int,
        trailers_k: List[String],
        trailers_v: List[String],
    ) raises:
        """Close a streaming response."""
        if sid not in self.conn.streams:
            return
        if len(trailers_k) > 0:
            self._queue_header_block(
                sid,
                -1,
                trailers_k,
                trailers_v,
                drop_hop_by_hop=False,
                end_stream=True,
            )
        else:
            encode_frame_header_into(
                FrameType.DATA(),
                FrameFlags(FrameFlags.END_STREAM()),
                sid,
                0,
                self.outbox,
            )
        self.conn.streams.edit(sid).state = StreamState.CLOSED()
