"""Server-side RFC 9113 header classification tags for single-pass HPACK validation."""

from std.builtin.globals import global_constant
from std.memory import unsafe_memcpy


@fieldwise_init
struct ServerHeaderMeta(Copyable, Defaultable):
    """Result of single-pass server-side HPACK decode + RFC 9113 validation."""

    var header_list_bytes: Int
    var over_cap: Bool
    var valid: Bool
    var declared_cl: Int
    var cl_bad: Bool
    var protocol_at: Int

    def __init__(out self):
        self.header_list_bytes = 0
        self.over_cap = False
        self.valid = True
        self.declared_cl = -1
        self.cl_bad = False
        self.protocol_at = -1


struct ServerHeaderValidator:
    """Register-resident RFC 9113 single-pass validator fed during HPACK decode.
    """

    var list_bytes: Int
    var cap: Int
    var is_trailers: Bool
    var enable_connect_protocol: Bool
    var over_cap: Bool
    var seen_regular: Bool
    var n_method: Int
    var n_scheme: Int
    var n_path: Int
    var n_authority: Int
    var method_at: Int
    var path_at: Int
    var path_starts_slash: Bool
    var authority_at: Int
    var host_at: Int
    var is_connect: Bool
    var has_protocol: Bool
    var protocol_at: Int
    var valid: Bool
    var declared_cl: Int
    var cl_bad: Bool

    @always_inline
    def __init__(
        out self,
        init_list_bytes: Int,
        cap: Int,
        is_trailers: Bool,
        enable_connect_protocol: Bool,
    ):
        self.list_bytes = init_list_bytes
        self.cap = cap
        self.is_trailers = is_trailers
        self.enable_connect_protocol = enable_connect_protocol
        self.over_cap = False
        self.seen_regular = False
        self.n_method = 0
        self.n_scheme = 0
        self.n_path = 0
        self.n_authority = 0
        self.method_at = -1
        self.path_at = -1
        self.path_starts_slash = False
        self.authority_at = -1
        self.host_at = -1
        self.is_connect = False
        self.has_protocol = False
        self.protocol_at = -1
        self.valid = True
        self.declared_cl = -1
        self.cl_bad = False

    @always_inline
    def feed_content_length(mut self, val: String):
        if not self.is_trailers and not self.cl_bad:
            var vlen = val.byte_length()
            if vlen == 0:
                self.cl_bad = True
            else:
                var acc = 0
                var vp = val.unsafe_ptr()
                for k in range(vlen):
                    var c = Int(vp[unsafe_offset=k])
                    if c < 48 or c > 57 or acc > (Int.max - (c - 48)) // 10:
                        self.cl_bad = True
                        break
                    acc = acc * 10 + (c - 48)
                if not self.cl_bad:
                    if self.declared_cl >= 0 and acc != self.declared_cl:
                        self.cl_bad = True
                    else:
                        self.declared_cl = acc

    @always_inline
    def feed_tag(mut self, j: Int, tag: UInt8, entry_sz: Int):
        self.list_bytes += entry_sz
        if self.list_bytes > self.cap:
            self.over_cap = True
        elif (
            tag == HPACK_TAG_REGULAR_CLEAN
            or tag == HPACK_TAG_COOKIE
            or tag == HPACK_TAG_TE_TRAILERS
        ):
            self.seen_regular = True
        elif tag <= HPACK_TAG_PROTOCOL:
            if self.is_trailers or self.seen_regular:
                self.valid = False
            elif (
                tag == HPACK_TAG_METHOD_GET
                or tag == HPACK_TAG_METHOD_POST
                or tag == HPACK_TAG_METHOD_OTHER
            ):
                self.n_method += 1
                self.method_at = j
            elif tag == HPACK_TAG_PATH_SLASH:
                self.n_path += 1
                self.path_at = j
                self.path_starts_slash = True
            elif tag == HPACK_TAG_SCHEME:
                self.n_scheme += 1
            elif tag == HPACK_TAG_AUTHORITY:
                self.n_authority += 1
                self.authority_at = j
            elif tag == HPACK_TAG_PATH_OTHER:
                self.n_path += 1
                self.path_at = j
                self.path_starts_slash = False
            elif tag == HPACK_TAG_METHOD_CONNECT:
                self.n_method += 1
                self.method_at = j
                self.is_connect = True
            elif tag == HPACK_TAG_PROTOCOL:
                self.has_protocol = True
                self.protocol_at = j
            else:
                self.valid = False
        elif tag == HPACK_TAG_HOST:
            self.seen_regular = True
            self.host_at = j
        elif tag == HPACK_TAG_CONTENT_LENGTH:
            self.seen_regular = True
        else:
            self.seen_regular = True
            self.valid = False

    @always_inline
    def finish(
        mut self,
        auth_val: String,
        host_val: String,
        path_val: String,
        method_val: String,
    ) -> ServerHeaderMeta:
        if not self.over_cap and self.valid and not self.is_trailers:
            if self.n_method != 1:
                self.valid = False
            elif self.has_protocol and (
                not self.is_connect or not self.enable_connect_protocol
            ):
                self.valid = False
            elif (
                self.authority_at >= 0
                and self.host_at >= 0
                and auth_val.byte_length() > 0
                and host_val.byte_length() > 0
                and host_val != auth_val
            ):
                self.valid = False
            elif self.n_scheme > 1 or self.n_path > 1 or self.n_authority > 1:
                self.valid = False
            elif self.is_connect and not self.has_protocol:
                self.valid = (
                    self.n_scheme == 0
                    and self.n_path == 0
                    and self.n_authority == 1
                )
            elif self.n_scheme != 1 or self.n_path != 1:
                self.valid = False
            elif not self.path_starts_slash:
                if not (
                    path_val.byte_length() == 1
                    and path_val.unsafe_ptr()[unsafe_offset=0] == UInt8(42)
                    and method_val == "OPTIONS"
                ):
                    self.valid = False
        return ServerHeaderMeta(
            header_list_bytes=self.list_bytes,
            over_cap=self.over_cap,
            valid=self.valid,
            declared_cl=self.declared_cl,
            cl_bad=self.cl_bad,
            protocol_at=self.protocol_at,
        )


comptime _ENC_DYN_SLOTS: Int = 8
comptime _ENC_DYN_GRPC_OK_SIDX: Int = -1


@always_inline
def _is_indexable_response_sidx(sidx: Int) -> Bool:
    return (
        sidx == 31  # content-type
        or sidx == 24  # cache-control
        or sidx == 26  # content-encoding
        or sidx == 54  # server
        or sidx == 59  # vary
    )


@always_inline
def _static_name_len(sidx: Int) -> Int:
    if sidx == 31:
        return 12  # content-type
    if sidx == 24:
        return 13  # cache-control
    if sidx == 26:
        return 16  # content-encoding
    if sidx == 54:
        return 6  # server
    if sidx == 59:
        return 4  # vary
    return 11  # grpc-status


struct HpackFastDynEncoder(Defaultable, Movable):
    """RFC 7541 bounded 8-entry dynamic-table encoder for hot response headers.
    """

    var _sidx: Array[Int, _ENC_DYN_SLOTS]
    var _val: Array[String, _ENC_DYN_SLOTS]
    var _sz: Array[Int, _ENC_DYN_SLOTS]
    var count: Int
    var bytes: Int
    var limit: Int
    var pending_min: Int
    var pending_final: Int

    def __init__(out self):
        self._sidx = Array[Int, _ENC_DYN_SLOTS](fill=0)
        self._val = Array[String, _ENC_DYN_SLOTS](fill=String(""))
        self._sz = Array[Int, _ENC_DYN_SLOTS](fill=0)
        self.count = 0
        self.bytes = 0
        self.limit = 4096
        self.pending_min = -1
        self.pending_final = -1

    @always_inline
    def has_pending_update(self) -> Bool:
        return self.pending_min >= 0

    def on_peer_cap(mut self, cap: Int):
        var c = cap if cap >= 0 else 0
        if c < self.limit:
            var drop = 0
            while drop < self.count and self.bytes > c:
                self.bytes -= self._sz.unsafe_ptr()[unsafe_offset=drop]
                drop += 1
            if drop > 0:
                var rem = self.count - drop
                var sp = self._sidx.unsafe_ptr()
                var vp = self._val.unsafe_ptr()
                var zp = self._sz.unsafe_ptr()
                for k in range(rem):
                    sp[unsafe_offset=k] = sp[unsafe_offset=k + drop]
                    vp[unsafe_offset=k] = vp[unsafe_offset=k + drop]
                    zp[unsafe_offset=k] = zp[unsafe_offset=k + drop]
                for k in range(rem, self.count):
                    sp[unsafe_offset=k] = 0
                    vp[unsafe_offset=k] = String("")
                    zp[unsafe_offset=k] = 0
                self.count = rem
            if self.pending_min < 0 or c < self.pending_min:
                self.pending_min = c
            self.pending_final = c
            self.limit = c
        else:
            if self.pending_min >= 0:
                self.pending_final = c
            self.limit = c

    @staticmethod
    def _emit_size_update(mut out: List[UInt8], sz: Int):
        if sz < 31:
            out.append(UInt8(0x20 | sz))
            return
        out.append(UInt8(0x3F))
        var rem = sz - 31
        while rem >= 128:
            out.append(UInt8((rem & 0x7F) | 0x80))
            rem >>= 7
        out.append(UInt8(rem))

    def emit_pending_updates(mut self, mut out: List[UInt8]):
        if self.pending_min < 0:
            return
        Self._emit_size_update(out, self.pending_min)
        if self.pending_final > self.pending_min:
            Self._emit_size_update(out, self.pending_final)
        self.pending_min = -1
        self.pending_final = -1

    @always_inline
    def lookup(self, sidx: Int, val: String) -> Int:
        var n = self.count
        var sp = self._sidx.unsafe_ptr()
        var vp = self._val.unsafe_ptr()
        for k in range(n):
            if sp[unsafe_offset=k] == sidx and vp.unsafe_offset(k)[] == val:
                return 62 + (n - 1 - k)
        return 0

    @always_inline
    def lookup_grpc_ok(self) -> Int:
        var n = self.count
        var sp = self._sidx.unsafe_ptr()
        for k in range(n):
            if sp[unsafe_offset=k] == _ENC_DYN_GRPC_OK_SIDX:
                return 62 + (n - 1 - k)
        return 0

    @always_inline
    def try_index(mut self, sidx: Int, val: String, peer_ready: Bool) -> Int:
        """Return ``>= 62`` (HPACK dynamic index), ``-1`` (emit incremental indexing),
        or ``0`` (emit literal without indexing)."""
        var hit = self.lookup(sidx, val)
        if hit > 0:
            return hit
        if (
            not peer_ready
            or self.count >= _ENC_DYN_SLOTS
            or not _is_indexable_response_sidx(sidx)
        ):
            return 0
        var vl = val.byte_length()
        if vl > 64:
            return 0
        var sz = _static_name_len(sidx) + vl + 32
        if self.bytes + sz > self.limit:
            return 0
        var k = self.count
        self._sidx.unsafe_ptr()[unsafe_offset=k] = sidx
        self._val.unsafe_ptr().unsafe_offset(k)[] = val
        self._sz.unsafe_ptr()[unsafe_offset=k] = sz
        self.count = k + 1
        self.bytes += sz
        return -1

    @always_inline
    def try_index_grpc_ok(mut self, peer_ready: Bool) -> Int:
        var hit = self.lookup_grpc_ok()
        if hit > 0:
            return hit
        if not peer_ready or self.count >= _ENC_DYN_SLOTS:
            return 0
        comptime sz = 11 + 1 + 32
        if self.bytes + sz > self.limit:
            return 0
        var k = self.count
        self._sidx.unsafe_ptr()[unsafe_offset=k] = _ENC_DYN_GRPC_OK_SIDX
        self._val.unsafe_ptr().unsafe_offset(k)[] = String("0")
        self._sz.unsafe_ptr()[unsafe_offset=k] = sz
        self.count = k + 1
        self.bytes += sz
        return -1


@always_inline
def write_h2_frame_hdr[
    dst_o: MutOrigin
](
    p: Pointer[UInt8, dst_o],
    pos: Int,
    length: Int,
    ftype: UInt8,
    flags: UInt8,
    s0: UInt8,
    s1: UInt8,
    s2: UInt8,
    s3: UInt8,
):
    p[unsafe_offset=pos] = UInt8((length >> 16) & 0xFF)
    p[unsafe_offset=pos + 1] = UInt8((length >> 8) & 0xFF)
    p[unsafe_offset=pos + 2] = UInt8(length & 0xFF)
    p[unsafe_offset=pos + 3] = ftype
    p[unsafe_offset=pos + 4] = flags
    p[unsafe_offset=pos + 5] = s0
    p[unsafe_offset=pos + 6] = s1
    p[unsafe_offset=pos + 7] = s2
    p[unsafe_offset=pos + 8] = s3


@always_inline
def write_fast_header_entry[
    dst_o: MutOrigin
](
    p: Pointer[UInt8, dst_o],
    pos: Int,
    mode: Int,
    sidx: Int,
    val: String,
) -> Int:
    if mode > 0:
        p[unsafe_offset=pos] = UInt8(0x80 | mode)
        return pos + 1
    var vl = val.byte_length()
    var cur = pos
    if mode < 0:
        p[unsafe_offset=cur] = UInt8(0x40 | sidx)
        p[unsafe_offset=cur + 1] = UInt8(vl)
        cur += 2
    else:
        p[unsafe_offset=cur] = UInt8(0x0F)
        p[unsafe_offset=cur + 1] = UInt8(sidx - 15)
        p[unsafe_offset=cur + 2] = UInt8(vl)
        cur += 3
    if vl > 0:
        copy_bytes_fast(p.unsafe_offset(cur), val.unsafe_ptr(), vl)
        cur += vl
    return cur


@always_inline
def write_fast_data_frames[
    dst_o: MutOrigin
](
    p: Pointer[UInt8, dst_o],
    start_pos: Int,
    body_ptr: Pointer[UInt8, _],
    body_len: Int,
    mfs: Int,
    has_trailer: Bool,
    s0: UInt8,
    s1: UInt8,
    s2: UInt8,
    s3: UInt8,
) -> Int:
    var pos = start_pos
    if body_len <= mfs:
        write_h2_frame_hdr(
            p,
            pos,
            body_len,
            UInt8(0),
            UInt8(0x00 if has_trailer else 0x01),
            s0,
            s1,
            s2,
            s3,
        )
        pos += 9
        copy_bytes_fast(p.unsafe_offset(pos), body_ptr, body_len)
        return pos + body_len
    var off = 0
    while off < body_len:
        var rem = body_len - off
        var chunk = rem if rem <= mfs else mfs
        var is_last = (off + chunk) == body_len
        write_h2_frame_hdr(
            p,
            pos,
            chunk,
            UInt8(0),
            UInt8(0x01 if (is_last and not has_trailer) else 0x00),
            s0,
            s1,
            s2,
            s3,
        )
        pos += 9
        unsafe_memcpy(
            dest=p.unsafe_offset(pos),
            src=body_ptr.unsafe_offset(off),
            count=chunk,
        )
        pos += chunk
        off += chunk
    return pos


@always_inline
def copy_bytes_fast[
    dst_o: MutOrigin
](dst: Pointer[UInt8, dst_o], src: Pointer[UInt8, _], n: Int):
    """Word-width copy for short buffers (avoids byte-loop fallback for <32 B).
    """
    if n <= 0:
        return
    if n >= 32:
        unsafe_memcpy(dest=dst, src=src, count=n)
        return
    if n >= 16:
        var a0 = src.unsafe_bitcast[UInt64]().unsafe_load[alignment=1]()
        var a1 = (
            src.unsafe_offset(8)
            .unsafe_bitcast[UInt64]()
            .unsafe_load[alignment=1]()
        )
        var b0 = (
            src.unsafe_offset(n - 16)
            .unsafe_bitcast[UInt64]()
            .unsafe_load[alignment=1]()
        )
        var b1 = (
            src.unsafe_offset(n - 8)
            .unsafe_bitcast[UInt64]()
            .unsafe_load[alignment=1]()
        )
        dst.unsafe_bitcast[UInt64]().unsafe_store[alignment=1](a0)
        dst.unsafe_offset(8).unsafe_bitcast[UInt64]().unsafe_store[alignment=1](
            a1
        )
        dst.unsafe_offset(n - 16).unsafe_bitcast[UInt64]().unsafe_store[
            alignment=1
        ](b0)
        dst.unsafe_offset(n - 8).unsafe_bitcast[UInt64]().unsafe_store[
            alignment=1
        ](b1)
        return
    if n >= 8:
        var a0 = src.unsafe_bitcast[UInt64]().unsafe_load[alignment=1]()
        var b0 = (
            src.unsafe_offset(n - 8)
            .unsafe_bitcast[UInt64]()
            .unsafe_load[alignment=1]()
        )
        dst.unsafe_bitcast[UInt64]().unsafe_store[alignment=1](a0)
        dst.unsafe_offset(n - 8).unsafe_bitcast[UInt64]().unsafe_store[
            alignment=1
        ](b0)
        return
    if n >= 4:
        var a0 = src.unsafe_bitcast[UInt32]().unsafe_load[alignment=1]()
        var b0 = (
            src.unsafe_offset(n - 4)
            .unsafe_bitcast[UInt32]()
            .unsafe_load[alignment=1]()
        )
        dst.unsafe_bitcast[UInt32]().unsafe_store[alignment=1](a0)
        dst.unsafe_offset(n - 4).unsafe_bitcast[UInt32]().unsafe_store[
            alignment=1
        ](b0)
        return
    if n >= 2:
        var a0 = src.unsafe_bitcast[UInt16]().unsafe_load[alignment=1]()
        var b0 = (
            src.unsafe_offset(n - 2)
            .unsafe_bitcast[UInt16]()
            .unsafe_load[alignment=1]()
        )
        dst.unsafe_bitcast[UInt16]().unsafe_store[alignment=1](a0)
        dst.unsafe_offset(n - 2).unsafe_bitcast[UInt16]().unsafe_store[
            alignment=1
        ](b0)
        return
    dst[unsafe_offset=0] = src[unsafe_offset=0]


comptime HPACK_TAG_UNCHECKED: UInt8 = 0
comptime HPACK_TAG_METHOD_GET: UInt8 = 1
comptime HPACK_TAG_METHOD_POST: UInt8 = 2
comptime HPACK_TAG_METHOD_OTHER: UInt8 = 3
comptime HPACK_TAG_METHOD_CONNECT: UInt8 = 4
comptime HPACK_TAG_SCHEME: UInt8 = 5
comptime HPACK_TAG_PATH_SLASH: UInt8 = 6
comptime HPACK_TAG_PATH_OTHER: UInt8 = 7
comptime HPACK_TAG_AUTHORITY: UInt8 = 8
comptime HPACK_TAG_PROTOCOL: UInt8 = 9
comptime HPACK_TAG_REGULAR_CLEAN: UInt8 = 10
comptime HPACK_TAG_COOKIE: UInt8 = 11
comptime HPACK_TAG_HOST: UInt8 = 12
comptime HPACK_TAG_TE_TRAILERS: UInt8 = 13
comptime HPACK_TAG_CONTENT_LENGTH: UInt8 = 14
comptime HPACK_TAG_INVALID: UInt8 = 15


def _build_static_indexed_tags() -> Array[UInt8, 62]:
    """Precomputed server-request tags for RFC 7541 static table indices 1..61.
    """
    var t = Array[UInt8, 62](fill=HPACK_TAG_REGULAR_CLEAN)
    t[0] = HPACK_TAG_INVALID
    t[1] = HPACK_TAG_AUTHORITY
    t[2] = HPACK_TAG_METHOD_GET
    t[3] = HPACK_TAG_METHOD_POST
    t[4] = HPACK_TAG_PATH_SLASH
    t[5] = HPACK_TAG_PATH_SLASH
    t[6] = HPACK_TAG_SCHEME
    t[7] = HPACK_TAG_SCHEME
    # Indices 8..14 are :status (invalid in HTTP/2 requests).
    for i in range(8, 15):
        t[i] = HPACK_TAG_INVALID
    t[28] = HPACK_TAG_CONTENT_LENGTH
    t[32] = HPACK_TAG_COOKIE
    t[38] = HPACK_TAG_HOST
    t[57] = HPACK_TAG_INVALID  # transfer-encoding is forbidden in HTTP/2
    return t^


comptime _STATIC_INDEXED_TAGS: Array[UInt8, 62] = _build_static_indexed_tags()


@always_inline
def _hpack_valid_field_value(v: String) -> Bool:
    """SIMD-16 RFC 9113 §8.2.1 field value check."""
    var n = v.byte_length()
    if n == 0:
        return True
    var p = v.unsafe_ptr()
    var first = p[unsafe_offset=0]
    var last = p[unsafe_offset=n - 1]
    if first == 32 or first == 9 or last == 32 or last == 9:
        return False
    var i = 0
    while i + 16 <= n:
        var chunk = p.unsafe_load[width=16](i)
        var bad = chunk.eq(UInt8(0)) | chunk.eq(UInt8(10)) | chunk.eq(UInt8(13))
        if bad.reduce_or():
            return False
        i += 16
    while i < n:
        var c = p[unsafe_offset=i]
        if c == 0 or c == 10 or c == 13:
            return False
        i += 1
    return True


@always_inline
def _hpack_valid_regular_name(name: String) -> Bool:
    """SIMD-16 RFC 9113 §8.2.1 lowercase regular field-name check."""
    var p = name.unsafe_ptr()
    var n = name.byte_length()
    var i = 0
    while i + 16 <= n:
        var chunk = p.unsafe_load[width=16](i)
        var bad = (
            chunk.lt(UInt8(0x21))
            | chunk.gt(UInt8(0x7E))
            | (chunk.ge(UInt8(65)) & chunk.le(UInt8(90)))
            | chunk.eq(UInt8(58))
        )
        if bad.reduce_or():
            return False
        i += 16
    while i < n:
        var c = p[unsafe_offset=i]
        if c < 0x21 or c > 0x7E or (c >= 65 and c <= 90) or c == 58:
            return False
        i += 1
    return True


@always_inline
def static_indexed_tag(idx: Int) -> UInt8:
    """Return the precomputed server tag for static table index ``idx``."""
    return global_constant[_STATIC_INDEXED_TAGS]()[idx]


def classify_server_header(name: String, val: String) -> UInt8:
    """Validate and classify a decoded HTTP/2 request header pair once."""
    var nlen = name.byte_length()
    if nlen == 0 or not _hpack_valid_field_value(val):
        return HPACK_TAG_INVALID
    var np = name.unsafe_ptr()
    var b0 = np[unsafe_offset=0]
    if b0 == UInt8(58):  # ':'
        if nlen == 5 and name == ":path":
            var vlen = val.byte_length()
            if vlen == 0:
                return HPACK_TAG_INVALID
            if val.unsafe_ptr()[unsafe_offset=0] == UInt8(47):  # '/'
                return HPACK_TAG_PATH_SLASH
            return HPACK_TAG_PATH_OTHER
        if (
            nlen == 7
            and np[unsafe_offset=1] == UInt8(109)
            and name == ":method"
        ):
            if val.byte_length() == 7 and val == "CONNECT":
                return HPACK_TAG_METHOD_CONNECT
            if val.byte_length() == 3 and val == "GET":
                return HPACK_TAG_METHOD_GET
            if val.byte_length() == 4 and val == "POST":
                return HPACK_TAG_METHOD_POST
            return HPACK_TAG_METHOD_OTHER
        if (
            nlen == 7
            and np[unsafe_offset=1] == UInt8(115)
            and name == ":scheme"
        ):
            return HPACK_TAG_SCHEME
        if nlen == 10 and name == ":authority":
            return HPACK_TAG_AUTHORITY
        if nlen == 9 and name == ":protocol":
            return HPACK_TAG_PROTOCOL
        return HPACK_TAG_INVALID

    if not _hpack_valid_regular_name(name):
        return HPACK_TAG_INVALID
    if b0 == UInt8(99):  # 'c'
        if nlen == 10 and name == "connection":
            return HPACK_TAG_INVALID
        if nlen == 14 and name == "content-length":
            return HPACK_TAG_CONTENT_LENGTH
        if nlen == 6 and name == "cookie":
            return HPACK_TAG_COOKIE
    elif b0 == UInt8(104):  # 'h'
        if nlen == 4 and name == "host":
            return HPACK_TAG_HOST
    elif b0 == UInt8(116):  # 't'
        if nlen == 2 and name == "te":
            if val != "trailers":
                return HPACK_TAG_INVALID
            return HPACK_TAG_TE_TRAILERS
        if nlen == 17 and name == "transfer-encoding":
            return HPACK_TAG_INVALID
    elif b0 == UInt8(107):  # 'k'
        if nlen == 10 and name == "keep-alive":
            return HPACK_TAG_INVALID
    elif b0 == UInt8(112):  # 'p'
        if nlen == 16 and name == "proxy-connection":
            return HPACK_TAG_INVALID
    elif b0 == UInt8(117):  # 'u'
        if nlen == 7 and name == "upgrade":
            return HPACK_TAG_INVALID
    return HPACK_TAG_REGULAR_CLEAN


@always_inline
def classify_static_name_header(idx: Int, name: String, val: String) -> UInt8:
    """Fast-path classification when the header name came from static index ``idx``.
    """
    if not _hpack_valid_field_value(val):
        return HPACK_TAG_INVALID
    if idx == 4 or idx == 5:  # :path
        var vlen = val.byte_length()
        if vlen == 0:
            return HPACK_TAG_INVALID
        if val.unsafe_ptr()[unsafe_offset=0] == UInt8(47):  # '/'
            return HPACK_TAG_PATH_SLASH
        return HPACK_TAG_PATH_OTHER
    if idx == 1:  # :authority
        return HPACK_TAG_AUTHORITY
    if idx == 2 or idx == 3:  # :method
        if val.byte_length() == 7 and val == "CONNECT":
            return HPACK_TAG_METHOD_CONNECT
        if val.byte_length() == 3 and val == "GET":
            return HPACK_TAG_METHOD_GET
        if val.byte_length() == 4 and val == "POST":
            return HPACK_TAG_METHOD_POST
        return HPACK_TAG_METHOD_OTHER
    if idx == 6 or idx == 7:  # :scheme
        return HPACK_TAG_SCHEME
    if idx >= 8 and idx <= 14:  # :status
        return HPACK_TAG_INVALID
    if idx == 28:
        return HPACK_TAG_CONTENT_LENGTH
    if idx == 32:
        return HPACK_TAG_COOKIE
    if idx == 38:
        return HPACK_TAG_HOST
    if idx == 57:  # transfer-encoding
        return HPACK_TAG_INVALID
    return HPACK_TAG_REGULAR_CLEAN


@always_inline
def _eq_ascii_lower(a: Span[UInt8, _], b: StaticString) -> Bool:
    var bb = b.as_bytes()
    var n = len(bb)
    if len(a) != n:
        return False
    var ap = a.unsafe_ptr()
    var bp = bb.unsafe_ptr()
    for i in range(n):
        var c = ap[unsafe_offset=i]
        if c >= 65 and c <= 90:
            c += 32
        if c != bp[unsafe_offset=i]:
            return False
    return True


@always_inline
def _bytes_eq_static(a: Span[UInt8, _], b: StaticString) -> Bool:
    var bb = b.as_bytes()
    var n = len(bb)
    if len(a) != n:
        return False
    var ap = a.unsafe_ptr()
    var bp = bb.unsafe_ptr()
    for i in range(n):
        if ap[unsafe_offset=i] != bp[unsafe_offset=i]:
            return False
    return True


def is_hop_by_hop_lower(name: Span[UInt8, _]) -> Bool:
    """A connection-specific field HTTP/2 forbids (RFC 9113 sec 8.2.2); ``name`` is already lowercase.
    """
    return (
        _bytes_eq_static(name, "connection")
        or _bytes_eq_static(name, "transfer-encoding")
        or _bytes_eq_static(name, "keep-alive")
        or _bytes_eq_static(name, "proxy-connection")
        or _bytes_eq_static(name, "upgrade")
    )


@always_inline
def fast_static_response_header_idx(kb: Span[UInt8, _]) -> Int:
    """Case-insensitive word-width match for hot RFC 7541 Appendix A response
    headers whose static-table entries have empty values (never hop-by-hop)."""
    var n = len(kb)
    var p = kb.unsafe_ptr()
    if n == 12:
        var w0 = p.unsafe_bitcast[UInt64]().unsafe_load[alignment=1]()
        var w1 = (
            p.unsafe_offset(8)
            .unsafe_bitcast[UInt32]()
            .unsafe_load[alignment=1]()
        )
        if (w0 | UInt64(0x0020202020202020)) == UInt64(0x2D746E65746E6F63) and (
            w1 | UInt32(0x20202020)
        ) == UInt32(0x65707974):
            return 31  # content-type
        return 0
    if n == 14:
        var w0 = p.unsafe_bitcast[UInt64]().unsafe_load[alignment=1]()
        var w1 = (
            p.unsafe_offset(8)
            .unsafe_bitcast[UInt32]()
            .unsafe_load[alignment=1]()
        )
        var w2 = (
            p.unsafe_offset(12)
            .unsafe_bitcast[UInt16]()
            .unsafe_load[alignment=1]()
        )
        if (
            (w0 | UInt64(0x0020202020202020)) == UInt64(0x2D746E65746E6F63)
            and (w1 | UInt32(0x20202020)) == UInt32(0x676E656C)
            and (w2 | UInt16(0x2020)) == UInt16(0x6874)
        ):
            return 28  # content-length
        return 0
    if n == 13:
        var w0 = p.unsafe_bitcast[UInt64]().unsafe_load[alignment=1]()
        var w1 = (
            p.unsafe_offset(8)
            .unsafe_bitcast[UInt32]()
            .unsafe_load[alignment=1]()
        )
        var b12 = p[unsafe_offset=12] | UInt8(0x20)
        if (
            (w0 | UInt64(0x2020200020202020)) == UInt64(0x646F6D2D7473616C)
            and (w1 | UInt32(0x20202020)) == UInt32(0x65696669)
            and b12 == UInt8(0x64)
        ):
            return 44  # last-modified
        if (
            (w0 | UInt64(0x2000202020202020)) == UInt64(0x722D747065636361)
            and (w1 | UInt32(0x20202020)) == UInt32(0x65676E61)
            and b12 == UInt8(0x73)
        ):
            return 18  # accept-ranges
        if (
            (w0 | UInt64(0x2020002020202020)) == UInt64(0x6F632D6568636163)
            and (w1 | UInt32(0x20202020)) == UInt32(0x6F72746E)
            and b12 == UInt8(0x6C)
        ):
            return 24  # cache-control
        if (
            (w0 | UInt64(0x0020202020202020)) == UInt64(0x2D746E65746E6F63)
            and (w1 | UInt32(0x20202020)) == UInt32(0x676E6172)
            and b12 == UInt8(0x65)
        ):
            return 30  # content-range
        return 0
    if n == 16:
        var w0 = p.unsafe_bitcast[UInt64]().unsafe_load[alignment=1]()
        var w1 = (
            p.unsafe_offset(8)
            .unsafe_bitcast[UInt64]()
            .unsafe_load[alignment=1]()
        )
        if (w0 | UInt64(0x0020202020202020)) == UInt64(0x2D746E65746E6F63) and (
            w1 | UInt64(0x2020202020202020)
        ) == UInt64(0x676E69646F636E65):
            return 26  # content-encoding
        return 0
    if n == 4:
        var w0 = p.unsafe_bitcast[UInt32]().unsafe_load[alignment=1]() | UInt32(
            0x20202020
        )
        if w0 == UInt32(0x67617465):
            return 34  # etag
        if w0 == UInt32(0x79726176):
            return 59  # vary
        if w0 == UInt32(0x65746164):
            return 33  # date
        return 0
    if n == 6:
        var w0 = p.unsafe_bitcast[UInt32]().unsafe_load[alignment=1]() | UInt32(
            0x20202020
        )
        var w1 = p.unsafe_offset(4).unsafe_bitcast[UInt16]().unsafe_load[
            alignment=1
        ]() | UInt16(0x2020)
        if w0 == UInt32(0x76726573) and w1 == UInt16(0x7265):
            return 54  # server
    return 0
