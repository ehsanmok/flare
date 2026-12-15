"""HPACK header compression (RFC 7541)."""

from std.builtin.globals import global_constant
from std.collections import Optional
from std.memory import unsafe_memcpy

from flare.http.hpack_huffman_simd import (
    huffman_decode_fast,
    huffman_decode_fast_to_string,
)
from flare.http.hpack_huffman import (
    huffman_decode,
    huffman_encode,
    huffman_encoded_length,
)
from ._hpack_tags import (
    HPACK_TAG_CONTENT_LENGTH,
    HPACK_TAG_UNCHECKED,
    ServerHeaderMeta,
    ServerHeaderValidator,
    classify_server_header,
    classify_static_name_header,
    static_indexed_tag,
)


@always_inline
def _octets_to_string(b: Span[UInt8, _]) -> String:
    var n = len(b)
    if n == 0:
        return String("")
    var s = String(unsafe_uninit_length=n)
    unsafe_memcpy(dest=s.unsafe_ptr_mut(), src=b.unsafe_ptr(), count=n)
    return s^


@always_inline
def _bytes_eq(a: Span[UInt8, _], b: Span[UInt8, _]) -> Bool:
    var n = len(a)
    if n != len(b):
        return False
    var pa = a.unsafe_ptr()
    var pb = b.unsafe_ptr()
    for i in range(n):
        if pa[unsafe_offset=i] != pb[unsafe_offset=i]:
            return False
    return True


comptime HPACK_BUDGET_ERROR: String = (
    "hpack: header block exceeds decode budget"
)


struct StringPair(Copyable, Defaultable):
    """Tuple of (string, new_offset)."""

    var value: String
    var offset: Int

    def __init__(out self):
        self.value = ""
        self.offset = 0

    def __init__(out self, var value: String, offset: Int):
        self.value = value^
        self.offset = offset


struct IntPair(Copyable, Defaultable):
    """Tuple of (value, new_offset) used by :func:`decode_integer`."""

    var value: Int
    var offset: Int

    def __init__(out self):
        self.value = 0
        self.offset = 0

    def __init__(out self, value: Int, offset: Int):
        self.value = value
        self.offset = offset


def decode_integer(
    buf: Span[UInt8, _], offset: Int, prefix_bits: Int
) raises -> IntPair:
    """Decode an integer with ``prefix_bits``-bit prefix at ``offset``."""
    if offset >= len(buf):
        raise Error("hpack: integer truncated")
    var max_prefix = (1 << prefix_bits) - 1
    var b0 = Int(buf[offset]) & max_prefix
    var off = offset + 1
    if b0 < max_prefix:
        return IntPair(b0, off)
    var value = b0
    var m = 0
    while True:
        if off >= len(buf):
            raise Error("hpack: integer continuation truncated")
        var b = Int(buf[off])
        off += 1
        value += (b & 0x7F) << m
        if value > (1 << 31):
            raise Error("hpack: integer overflow")
        if (b & 0x80) == 0:
            return IntPair(value, off)
        m += 7
        if m >= 35:
            raise Error("hpack: integer prefix too long")


def encode_integer(
    mut out_buf: List[UInt8],
    value: Int,
    prefix_bits: Int,
    prefix_byte: UInt8,
):
    """Append ``value`` to ``out_buf`` using ``prefix_bits`` prefix."""
    var max_prefix = (1 << prefix_bits) - 1
    if value < max_prefix:
        out_buf.append((prefix_byte & UInt8(0xFF - max_prefix)) | UInt8(value))
        return
    out_buf.append((prefix_byte & UInt8(0xFF - max_prefix)) | UInt8(max_prefix))
    var v = value - max_prefix
    while v >= 128:
        out_buf.append(UInt8(0x80 | (v & 0x7F)))
        v >>= 7
    out_buf.append(UInt8(v))


struct HpackHeader(Copyable, Defaultable):
    """A decoded ``(name, value)`` header pair."""

    var name: String
    var value: String

    def __init__(out self):
        self.name = ""
        self.value = ""

    def __init__(out self, var name: String, var value: String):
        self.name = name^
        self.value = value^


comptime STATIC_TABLE_LEN = 61

comptime _STATIC_NAMES: Array[StaticString, 62] = [
    "",
    ":authority",
    ":method",
    ":method",
    ":path",
    ":path",
    ":scheme",
    ":scheme",
    ":status",
    ":status",
    ":status",
    ":status",
    ":status",
    ":status",
    ":status",
    "accept-charset",
    "accept-encoding",
    "accept-language",
    "accept-ranges",
    "accept",
    "access-control-allow-origin",
    "age",
    "allow",
    "authorization",
    "cache-control",
    "content-disposition",
    "content-encoding",
    "content-language",
    "content-length",
    "content-location",
    "content-range",
    "content-type",
    "cookie",
    "date",
    "etag",
    "expect",
    "expires",
    "from",
    "host",
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-range",
    "if-unmodified-since",
    "last-modified",
    "link",
    "location",
    "max-forwards",
    "proxy-authenticate",
    "proxy-authorization",
    "range",
    "referer",
    "refresh",
    "retry-after",
    "server",
    "set-cookie",
    "strict-transport-security",
    "transfer-encoding",
    "user-agent",
    "vary",
    "via",
    "www-authenticate",
]

comptime _STATIC_VALUES: Array[StaticString, 62] = [
    "",
    "",
    "GET",
    "POST",
    "/",
    "/index.html",
    "http",
    "https",
    "200",
    "204",
    "206",
    "304",
    "400",
    "404",
    "500",
    "",
    "gzip, deflate",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
]

comptime _MAX_STATIC_NAME_LEN: Int = 27


def _build_enc_len_start() -> Array[UInt8, 29]:
    var names = materialize[_STATIC_NAMES]()
    var starts = Array[UInt8, 29](fill=0)
    var cur = 0
    for n in range(_MAX_STATIC_NAME_LEN + 1):
        starts[n] = UInt8(cur)
        for j in range(1, STATIC_TABLE_LEN + 1):
            if names[j].byte_length() == n and names[j] != names[j - 1]:
                cur += 1
    starts[_MAX_STATIC_NAME_LEN + 1] = UInt8(cur)
    return starts^


def _build_enc_by_len() -> Array[UInt8, 52]:
    var names = materialize[_STATIC_NAMES]()
    var out = Array[UInt8, 52](fill=0)
    var cur = 0
    for n in range(_MAX_STATIC_NAME_LEN + 1):
        for j in range(1, STATIC_TABLE_LEN + 1):
            if names[j].byte_length() == n and names[j] != names[j - 1]:
                out[cur] = UInt8(j)
                cur += 1
    return out^


comptime _ENC_LEN_START: Array[UInt8, 29] = _build_enc_len_start()
comptime _ENC_BY_LEN: Array[UInt8, 52] = _build_enc_by_len()


struct HpackStaticTable(Copyable, Defaultable, Sized):
    """Zero-allocation .rodata view of RFC 7541 Appendix A (indices 1..61)."""

    def __init__(out self):
        pass

    @always_inline
    def __len__(self) -> Int:
        return STATIC_TABLE_LEN + 1

    @always_inline
    def __getitem__(self, idx: Int) -> HpackHeader:
        return HpackHeader(
            String(global_constant[_STATIC_NAMES]()[idx]),
            String(global_constant[_STATIC_VALUES]()[idx]),
        )


struct HpackDynamicRing(Copyable, Defaultable, Sized):
    """O(1) circular ring buffer for the HPACK dynamic table (newest at logical index 0).
    """

    var _buf: List[HpackHeader]
    var _flags: List[UInt8]
    var _head: Int
    var _count: Int

    def __init__(out self):
        self._buf = List[HpackHeader]()
        self._flags = List[UInt8]()
        self._head = 0
        self._count = 0

    @always_inline
    def __len__(self) -> Int:
        return self._count

    @always_inline
    def _slot(self, idx: Int) -> Int:
        var cap = len(self._buf)
        var s = self._head + idx
        return s - cap if s >= cap else s

    @always_inline
    def __getitem__(self, idx: Int) -> ref[self] HpackHeader:
        var slot = self._slot(idx)
        return (
            self._buf.unsafe_ptr()
            .unsafe_offset(slot)
            .unsafe_origin_cast[origin_of(self)]()[]
        )

    @always_inline
    def get_flag(self, idx: Int) -> UInt8:
        return self._flags.unsafe_ptr()[unsafe_offset=self._slot(idx)]

    @always_inline
    def set_flag(mut self, idx: Int, flag: UInt8):
        self._flags.unsafe_ptr()[unsafe_offset=self._slot(idx)] = flag

    def clear(mut self):
        self._count = 0
        self._head = 0

    def pop_oldest(mut self) -> Int:
        var tail = self._slot(self._count - 1)
        var bp = self._buf.unsafe_ptr().unsafe_offset(tail)
        var sz = bp[].name.byte_length() + bp[].value.byte_length() + 32
        bp[] = HpackHeader()
        self._flags.unsafe_ptr()[unsafe_offset=tail] = HPACK_TAG_UNCHECKED
        self._count -= 1
        return sz

    def push_front(mut self, var h: HpackHeader):
        self.push_front_tagged(h^, HPACK_TAG_UNCHECKED)

    def push_front_tagged(mut self, var h: HpackHeader, tag: UInt8):
        var cap = len(self._buf)
        if self._count == cap:
            var new_cap = 16 if cap == 0 else cap * 2
            var nb = List[HpackHeader](capacity=new_cap)
            var nf = List[UInt8](capacity=new_cap)
            for i in range(self._count):
                var slot = self._slot(i)
                var tmp = HpackHeader()
                swap(tmp, self._buf.unsafe_ptr().unsafe_offset(slot)[])
                nb.append(tmp^)
                nf.append(self._flags.unsafe_ptr()[unsafe_offset=slot])
            for _ in range(self._count, new_cap):
                nb.append(HpackHeader())
                nf.append(HPACK_TAG_UNCHECKED)
            self._buf = nb^
            self._flags = nf^
            self._head = 0
            cap = new_cap
        self._head = cap - 1 if self._head == 0 else self._head - 1
        self._buf.unsafe_ptr().unsafe_offset(self._head)[] = h^
        self._flags.unsafe_ptr()[unsafe_offset=self._head] = tag
        self._count += 1


struct HpackDecoder(Copyable, Defaultable):
    """Stateful HPACK decoder with O(1) ring dynamic table and .rodata static table.
    """

    var dynamic: HpackDynamicRing
    var dynamic_size: Int
    var max_size: Int
    var settings_max_size: Int
    var allow_huffman: Bool
    var static: HpackStaticTable
    var _huff_scratch: List[UInt8]

    def __init__(out self):
        self.dynamic = HpackDynamicRing()
        self.dynamic_size = 0
        self.max_size = 4096
        self.settings_max_size = 4096
        self.allow_huffman = True
        self.static = HpackStaticTable()
        self._huff_scratch = List[UInt8]()

    @always_inline
    def _entry_size(self, h: HpackHeader) -> Int:
        return h.name.byte_length() + h.value.byte_length() + 32

    def _evict_to_fit(mut self, room: Int):
        while (
            self.dynamic_size + room > self.max_size and len(self.dynamic) > 0
        ):
            self.dynamic_size -= self.dynamic.pop_oldest()

    def _insert(mut self, h: HpackHeader):
        var sz = self._entry_size(h)
        if sz > self.max_size:
            self.dynamic.clear()
            self.dynamic_size = 0
            return
        self._evict_to_fit(sz)
        self.dynamic.push_front(h.copy())
        self.dynamic_size += sz

    def _insert_tagged(mut self, h: HpackHeader, sz: Int, tag: UInt8):
        if sz > self.max_size:
            self.dynamic.clear()
            self.dynamic_size = 0
            return
        self._evict_to_fit(sz)
        self.dynamic.push_front_tagged(h.copy(), tag)
        self.dynamic_size += sz

    def _lookup(self, idx: Int) raises -> HpackHeader:
        if idx <= 0:
            raise Error("hpack: index 0")
        if idx <= STATIC_TABLE_LEN:
            return HpackHeader(
                String(global_constant[_STATIC_NAMES]()[idx]),
                String(global_constant[_STATIC_VALUES]()[idx]),
            )
        var d = idx - STATIC_TABLE_LEN - 1
        if d >= len(self.dynamic):
            raise Error("hpack: dynamic index out of range")
        return self.dynamic[d].copy()

    def _lookup_name(self, idx: Int) raises -> String:
        if idx <= 0:
            raise Error("hpack: index 0")
        if idx <= STATIC_TABLE_LEN:
            return String(global_constant[_STATIC_NAMES]()[idx])
        var d = idx - STATIC_TABLE_LEN - 1
        if d >= len(self.dynamic):
            raise Error("hpack: dynamic index out of range")
        return self.dynamic[d].name.copy()

    @always_inline
    def _decode_str(
        mut self, buf: Span[UInt8, _], mut off: Int
    ) raises -> String:
        var n = len(buf)
        if off >= n:
            raise Error("hpack: string header byte missing")
        var b0 = Int(buf[off])
        var huffman = (b0 & 0x80) != 0
        var low7 = b0 & 0x7F
        var slen: Int
        var start: Int
        if low7 < 127:
            slen = low7
            start = off + 1
        else:
            var lenpair = decode_integer(buf, off, 7)
            slen = lenpair.value
            start = lenpair.offset
        if start + slen > n:
            raise Error("hpack: literal string truncated")
        off = start + slen
        if huffman:
            if not self.allow_huffman:
                raise Error("hpack: Huffman-coded string not supported")
            try:
                return huffman_decode_fast_to_string(
                    buf[start:off], self._huff_scratch
                )
            except e:
                raise Error("hpack: Huffman decode failed: " + String(e))
        return _octets_to_string(buf[start:off])

    def _decode_string(
        mut self, buf: Span[UInt8, _], offset: Int
    ) raises -> StringPair:
        var off = offset
        var s = self._decode_str(buf, off)
        return StringPair(s^, off)

    def decode(
        mut self, buf: Span[UInt8, _], budget: Int = 0
    ) raises -> List[HpackHeader]:
        """Decode a HEADERS / CONTINUATION block into header pairs."""
        var headers = List[HpackHeader](capacity=16)
        self.decode_into(buf, headers, budget)
        return headers^

    def decode_into(
        mut self,
        buf: Span[UInt8, _],
        mut headers: List[HpackHeader],
        budget: Int = 0,
    ) raises:
        """Decode a HEADERS / CONTINUATION block into a caller-owned ``headers`` list.
        """
        headers.clear()
        var n = len(buf)
        var off = 0
        var decoded = 0
        while off < n:
            var b0 = Int(buf[off])
            if (b0 & 0x80) != 0:
                var idx = b0 & 0x7F
                if idx < 127:
                    off += 1
                else:
                    var pair = decode_integer(buf, off, 7)
                    off = pair.offset
                    idx = pair.value
                var h: HpackHeader
                if idx <= 0:
                    raise Error("hpack: index 0")
                elif idx <= STATIC_TABLE_LEN:
                    h = HpackHeader(
                        String(global_constant[_STATIC_NAMES]()[idx]),
                        String(global_constant[_STATIC_VALUES]()[idx]),
                    )
                else:
                    var d = idx - STATIC_TABLE_LEN - 1
                    if d >= len(self.dynamic):
                        raise Error("hpack: dynamic index out of range")
                    h = self.dynamic[d].copy()
                if budget > 0:
                    decoded += h.name.byte_length() + h.value.byte_length() + 32
                    if decoded > budget:
                        raise Error(HPACK_BUDGET_ERROR)
                headers.append(h^)
            elif (b0 & 0x40) != 0:
                var idx = b0 & 0x3F
                if idx < 63:
                    off += 1
                else:
                    var pair = decode_integer(buf, off, 6)
                    off = pair.offset
                    idx = pair.value
                var name: String
                if idx == 0:
                    name = self._decode_str(buf, off)
                elif idx <= STATIC_TABLE_LEN:
                    name = String(global_constant[_STATIC_NAMES]()[idx])
                else:
                    var d = idx - STATIC_TABLE_LEN - 1
                    if d >= len(self.dynamic):
                        raise Error("hpack: dynamic index out of range")
                    name = self.dynamic[d].name.copy()
                var val = self._decode_str(buf, off)
                if budget > 0:
                    decoded += name.byte_length() + val.byte_length() + 32
                    if decoded > budget:
                        raise Error(HPACK_BUDGET_ERROR)
                var h = HpackHeader(name^, val^)
                self._insert(h)
                headers.append(h^)
            elif (b0 & 0x20) != 0:
                var val_sz = b0 & 0x1F
                if val_sz < 31:
                    off += 1
                else:
                    var pair = decode_integer(buf, off, 5)
                    off = pair.offset
                    val_sz = pair.value
                if val_sz > self.settings_max_size:
                    raise Error("hpack: size update exceeds settings cap")
                if len(headers) > 0:
                    raise Error("hpack: size update after a header field")
                self.max_size = val_sz
                self._evict_to_fit(0)
            else:
                var idx = b0 & 0x0F
                if idx < 15:
                    off += 1
                else:
                    var pair = decode_integer(buf, off, 4)
                    off = pair.offset
                    idx = pair.value
                var name: String
                if idx == 0:
                    name = self._decode_str(buf, off)
                elif idx <= STATIC_TABLE_LEN:
                    name = String(global_constant[_STATIC_NAMES]()[idx])
                else:
                    var d = idx - STATIC_TABLE_LEN - 1
                    if d >= len(self.dynamic):
                        raise Error("hpack: dynamic index out of range")
                    name = self.dynamic[d].name.copy()
                var val = self._decode_str(buf, off)
                if budget > 0:
                    decoded += name.byte_length() + val.byte_length() + 32
                    if decoded > budget:
                        raise Error(HPACK_BUDGET_ERROR)
                headers.append(HpackHeader(name^, val^))

    def decode_server_headers_into(
        mut self,
        buf: Span[UInt8, _],
        mut headers: List[HpackHeader],
        budget: Int,
        cap: Int,
        init_list_bytes: Int,
        is_trailers: Bool,
        enable_connect_protocol: Bool,
    ) raises -> ServerHeaderMeta:
        """Single-pass HPACK decode + RFC 9113 server header validation.

        Dynamic entries are validated once on insert (or first lookup) and cached
        in ``self.dynamic._flags``; static indexed headers use O(1) lookup.
        """
        headers.clear()
        if headers.capacity() < 8:
            headers.reserve(8)
        var n = len(buf)
        var bp = buf.unsafe_ptr()
        var off = 0
        var decoded = 0
        var v = ServerHeaderValidator(
            init_list_bytes, cap, is_trailers, enable_connect_protocol
        )

        while off < n:
            var b0 = Int(bp[unsafe_offset=off])
            var tag: UInt8
            var entry_sz: Int
            var j = len(headers)
            if (b0 & 0x80) != 0:
                var idx = b0 & 0x7F
                if idx < 127:
                    off += 1
                else:
                    var pair = decode_integer(buf, off, 7)
                    off = pair.offset
                    idx = pair.value
                var h: HpackHeader
                if idx <= 0:
                    raise Error("hpack: index 0")
                elif idx <= STATIC_TABLE_LEN:
                    var sn = global_constant[_STATIC_NAMES]().unsafe_ptr()[
                        unsafe_offset=idx
                    ]
                    var sv = global_constant[_STATIC_VALUES]().unsafe_ptr()[
                        unsafe_offset=idx
                    ]
                    h = HpackHeader(String(sn), String(sv))
                    tag = static_indexed_tag(idx)
                else:
                    var d = idx - STATIC_TABLE_LEN - 1
                    if d >= self.dynamic._count:
                        raise Error("hpack: dynamic index out of range")
                    var slot = self.dynamic._slot(d)
                    ref entry = self.dynamic._buf.unsafe_ptr().unsafe_offset(
                        slot
                    )[]
                    tag = self.dynamic._flags.unsafe_ptr()[unsafe_offset=slot]
                    if tag == HPACK_TAG_UNCHECKED:
                        tag = classify_server_header(entry.name, entry.value)
                        self.dynamic._flags.unsafe_ptr()[
                            unsafe_offset=slot
                        ] = tag
                    h = entry.copy()
                entry_sz = h.name.byte_length() + h.value.byte_length() + 32
                if budget > 0:
                    decoded += entry_sz
                    if decoded > budget:
                        raise Error(HPACK_BUDGET_ERROR)
                headers.append(h^)
            elif (b0 & 0x40) != 0:
                var idx = b0 & 0x3F
                if idx < 63:
                    off += 1
                else:
                    var pair = decode_integer(buf, off, 6)
                    off = pair.offset
                    idx = pair.value
                var name: String
                if idx == 0:
                    name = self._decode_str(buf, off)
                elif idx <= STATIC_TABLE_LEN:
                    name = String(
                        global_constant[_STATIC_NAMES]().unsafe_ptr()[
                            unsafe_offset=idx
                        ]
                    )
                else:
                    var d = idx - STATIC_TABLE_LEN - 1
                    if d >= self.dynamic._count:
                        raise Error("hpack: dynamic index out of range")
                    var slot = self.dynamic._slot(d)
                    name = (
                        self.dynamic._buf.unsafe_ptr()
                        .unsafe_offset(slot)[]
                        .name.copy()
                    )
                var val = self._decode_str(buf, off)
                entry_sz = name.byte_length() + val.byte_length() + 32
                if budget > 0:
                    decoded += entry_sz
                    if decoded > budget:
                        raise Error(HPACK_BUDGET_ERROR)
                if idx > 0 and idx <= STATIC_TABLE_LEN:
                    tag = classify_static_name_header(idx, name, val)
                else:
                    tag = classify_server_header(name, val)
                var h = HpackHeader(name^, val^)
                self._insert_tagged(h, entry_sz, tag)
                headers.append(h^)
            elif (b0 & 0x20) != 0:
                var val_sz = b0 & 0x1F
                if val_sz < 31:
                    off += 1
                else:
                    var pair = decode_integer(buf, off, 5)
                    off = pair.offset
                    val_sz = pair.value
                if val_sz > self.settings_max_size:
                    raise Error("hpack: size update exceeds settings cap")
                if len(headers) > 0:
                    raise Error("hpack: size update after a header field")
                self.max_size = val_sz
                self._evict_to_fit(0)
                continue
            else:
                var idx = b0 & 0x0F
                if idx < 15:
                    off += 1
                else:
                    var pair = decode_integer(buf, off, 4)
                    off = pair.offset
                    idx = pair.value
                var name: String
                if idx == 0:
                    name = self._decode_str(buf, off)
                elif idx <= STATIC_TABLE_LEN:
                    name = String(
                        global_constant[_STATIC_NAMES]().unsafe_ptr()[
                            unsafe_offset=idx
                        ]
                    )
                else:
                    var d = idx - STATIC_TABLE_LEN - 1
                    if d >= self.dynamic._count:
                        raise Error("hpack: dynamic index out of range")
                    var slot = self.dynamic._slot(d)
                    name = (
                        self.dynamic._buf.unsafe_ptr()
                        .unsafe_offset(slot)[]
                        .name.copy()
                    )
                var val = self._decode_str(buf, off)
                entry_sz = name.byte_length() + val.byte_length() + 32
                if budget > 0:
                    decoded += entry_sz
                    if decoded > budget:
                        raise Error(HPACK_BUDGET_ERROR)
                if idx > 0 and idx <= STATIC_TABLE_LEN:
                    tag = classify_static_name_header(idx, name, val)
                else:
                    tag = classify_server_header(name, val)
                headers.append(HpackHeader(name^, val^))

            v.feed_tag(j, tag, entry_sz)
            if tag == HPACK_TAG_CONTENT_LENGTH:
                v.feed_content_length(
                    headers.unsafe_ptr().unsafe_offset(j)[].value
                )

        var hp = headers.unsafe_ptr()
        var empty = String("")
        var auth_val = hp.unsafe_offset(v.authority_at)[].value if (
            v.authority_at >= 0 and v.host_at >= 0
        ) else empty
        var host_val = hp.unsafe_offset(v.host_at)[].value if (
            v.authority_at >= 0 and v.host_at >= 0
        ) else empty
        var path_val = hp.unsafe_offset(v.path_at)[].value if (
            v.path_at >= 0 and not v.path_starts_slash
        ) else empty
        var method_val = hp.unsafe_offset(v.method_at)[].value if (
            v.method_at >= 0 and not v.path_starts_slash
        ) else empty
        return v.finish(auth_val, host_val, path_val, method_val)


struct HpackEncoder(Copyable, Defaultable):
    """Stateless HPACK encoder backed by .rodata static tables."""

    var allow_huffman: Bool
    var static: HpackStaticTable

    def __init__(out self):
        self.allow_huffman = False
        self.static = HpackStaticTable()

    def _encode_string(self, mut out_buf: List[UInt8], s: Span[UInt8, _]):
        var n = len(s)
        if self.allow_huffman and n > 0:
            var hlen = huffman_encoded_length(s)
            if hlen < n:
                encode_integer(out_buf, hlen, 7, UInt8(0x80))
                huffman_encode(s, out_buf)
                return
        encode_integer(out_buf, n, 7, UInt8(0))
        if n > 0:
            var old = len(out_buf)
            out_buf.resize(unsafe_uninit_length=old + n)
            unsafe_memcpy(
                dest=out_buf.unsafe_ptr().unsafe_offset(old),
                src=s.unsafe_ptr(),
                count=n,
            )

    @always_inline
    def _name_index(self, name: Span[UInt8, _]) -> Int:
        var n = len(name)
        if n == 0 or n > _MAX_STATIC_NAME_LEN:
            return 0
        var start = Int(global_constant[_ENC_LEN_START]()[n])
        var end = Int(global_constant[_ENC_LEN_START]()[n + 1])
        var b0 = name.unsafe_ptr()[unsafe_offset=0]
        for p in range(start, end):
            var j = Int(global_constant[_ENC_BY_LEN]()[p])
            var cand = global_constant[_STATIC_NAMES]()[j].as_bytes()
            if cand.unsafe_ptr()[unsafe_offset=0] == b0 and _bytes_eq(
                cand, name
            ):
                return j
        return 0

    @always_inline
    def encode_status_into(self, status: Int, mut out: List[UInt8]):
        """Fast-path encode ``:status`` using RFC 7541 Appendix A indices 8..14.
        """
        if status == 200:
            out.append(UInt8(0x88))
            return
        if status == 204:
            out.append(UInt8(0x89))
            return
        if status == 206:
            out.append(UInt8(0x8A))
            return
        if status == 304:
            out.append(UInt8(0x8B))
            return
        if status == 400:
            out.append(UInt8(0x8C))
            return
        if status == 404:
            out.append(UInt8(0x8D))
            return
        if status == 500:
            out.append(UInt8(0x8E))
            return
        var st = String(status)
        self.encode_field_into(
            StaticString(":status").as_bytes(), st.as_bytes(), out
        )

    def encode_field_into(
        self,
        name: Span[UInt8, _],
        value: Span[UInt8, _],
        mut out: List[UInt8],
    ):
        """Append one field to ``out``. ``name`` must already be lowercase."""
        var j = self._name_index(name)
        if j > 0:
            var k = j
            while k <= STATIC_TABLE_LEN and _bytes_eq(
                global_constant[_STATIC_NAMES]()[k].as_bytes(), name
            ):
                if _bytes_eq(
                    global_constant[_STATIC_VALUES]()[k].as_bytes(), value
                ):
                    encode_integer(out, k, 7, UInt8(0x80))
                    return
                k += 1
        encode_integer(out, j, 4, UInt8(0))
        if j == 0:
            self._encode_string(out, name)
        self._encode_string(out, value)

    def encode_into(self, headers: Span[HpackHeader, _], mut out: List[UInt8]):
        """Append the header block for ``headers`` to ``out``."""
        for i in range(len(headers)):
            self.encode_field_into(
                headers[i].name.as_bytes(), headers[i].value.as_bytes(), out
            )

    def encode(self, headers: Span[HpackHeader, _]) -> List[UInt8]:
        """Encode ``headers`` into an HPACK header block."""
        var out = List[UInt8](capacity=len(headers) * 16)
        self.encode_into(headers, out)
        return out^
