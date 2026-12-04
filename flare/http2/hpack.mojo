"""HPACK header compression (RFC 7541).

This is a complete-but-pragmatic decoder + encoder:

- Static table from RFC 7541 Appendix A.
- Dynamic table with size-eviction (RFC 7541 §4).
- Integer codec (RFC 7541 §5.1) — 7-bit / 6-bit / 5-bit / 4-bit
  prefixes are all handled by :func:`decode_integer` /
  :func:`encode_integer`.
- String literal codec (RFC 7541 §5.2) with optional Huffman.
  ``HpackDecoder`` accepts ``H=1`` literals iff
  ``allow_huffman`` is set. The decoder uses the canonical
  RFC 7541 Appendix B codec from ``flare.http.hpack_huffman``.
  ``HpackEncoder`` emits raw ``H=0`` literals by default;
  flipping ``allow_huffman`` makes it pick the shorter of raw vs
  Huffman per literal.

  This struct defaults to ``False`` because it is a low-level
  primitive built by hand. The server-facing knob,
  ``Http2Config.allow_huffman_decode``, defaults to **True**, and
  that is the one that matters for interop: RFC 7541 sec 5.2
  makes Huffman the *encoder's* choice, so a decoder that rejects
  ``H=1`` cannot talk to curl, browsers, or h2load.
- ``Indexed Header Field`` (§6.1), ``Literal Header Field with
  Incremental Indexing`` (§6.2.1), ``Literal Header Field without
  Indexing`` (§6.2.2), ``Literal Header Field Never Indexed``
  (§6.2.3), and ``Dynamic Table Size Update`` (§6.3).

The dynamic table eviction policy follows §4.2: a header that
exceeds the current ``max_size`` triggers full eviction; smaller
inserts evict the oldest entry until ``size <= max_size``.
"""

from std.collections import Optional

from flare.http.hpack_huffman_simd import huffman_decode_simd
from std.memory import unsafe_memcpy
from flare.http.hpack_huffman import (
    huffman_decode,
    huffman_encode,
    huffman_encoded_length,
)


# ── Integer codec (§5.1) ─────────────────────────────────────────────────


def _octets_to_string(b: Span[UInt8, _]) -> String:
    """A header string's octets as a ``String``, byte for byte.

    The octets are stored unchanged. RFC 7541 sec 4.1 sizes a dynamic table
    entry as ``name + value + 32`` *octets*, and the encoder and decoder
    must evict in lockstep, so the decoder must not change a field's
    length. Two earlier versions did: ``s += chr(byte)`` turned every byte
    >= 0x80 into a two-byte code point, and the lossy-UTF-8 version
    replaced each malformed byte by U+FFFD (3 octets). Either way the
    stored entry was larger than the peer's, the decoder evicted entries
    the peer still indexed, and a legal block failed with
    COMPRESSION_ERROR (HPACK-01).

    The result is therefore an octet string that is not necessarily valid
    UTF-8: RFC 9113 sec 8.2.1 allows any octet in a field value except NUL,
    CR and LF. Consumers that need text must validate or convert it
    themselves.
    """
    var s = String(unsafe_uninit_length=len(b))
    if len(b) > 0:
        unsafe_memcpy(dest=s.unsafe_ptr_mut(), src=b.unsafe_ptr(), count=len(b))
    return s^


def _bytes_eq(a: Span[UInt8, _], b: Span[UInt8, _]) -> Bool:
    if len(a) != len(b):
        return False
    for i in range(len(a)):
        if a[i] != b[i]:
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
    """Decode an integer with ``prefix_bits``-bit prefix at ``offset``.

    Returns an :class:`IntPair` of ``(value, new_offset)``.
    ``prefix_bits`` is one of 4, 5, 6, 7. Raises on truncated input
    or pathologically large values (we cap at 2**31 to stop
    allocation amplification).
    """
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
    """Append ``value`` to ``out_buf`` using ``prefix_bits`` prefix.

    The high bits of ``prefix_byte`` (above ``prefix_bits``) are
    preserved; the prefix-bit slot is overwritten.
    """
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


# ── HpackHeader ─────────────────────────────────────────────────────────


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


# ── Static table (RFC 7541 Appendix A) ──────────────────────────────────


def _static_table() -> List[HpackHeader]:
    var t = List[HpackHeader](capacity=62)
    t.append(HpackHeader("", ""))  # 0 — unused; HPACK indices are 1-based
    t.append(HpackHeader(":authority", ""))
    t.append(HpackHeader(":method", "GET"))
    t.append(HpackHeader(":method", "POST"))
    t.append(HpackHeader(":path", "/"))
    t.append(HpackHeader(":path", "/index.html"))
    t.append(HpackHeader(":scheme", "http"))
    t.append(HpackHeader(":scheme", "https"))
    t.append(HpackHeader(":status", "200"))
    t.append(HpackHeader(":status", "204"))
    t.append(HpackHeader(":status", "206"))
    t.append(HpackHeader(":status", "304"))
    t.append(HpackHeader(":status", "400"))
    t.append(HpackHeader(":status", "404"))
    t.append(HpackHeader(":status", "500"))
    t.append(HpackHeader("accept-charset", ""))
    t.append(HpackHeader("accept-encoding", "gzip, deflate"))
    t.append(HpackHeader("accept-language", ""))
    t.append(HpackHeader("accept-ranges", ""))
    t.append(HpackHeader("accept", ""))
    t.append(HpackHeader("access-control-allow-origin", ""))
    t.append(HpackHeader("age", ""))
    t.append(HpackHeader("allow", ""))
    t.append(HpackHeader("authorization", ""))
    t.append(HpackHeader("cache-control", ""))
    t.append(HpackHeader("content-disposition", ""))
    t.append(HpackHeader("content-encoding", ""))
    t.append(HpackHeader("content-language", ""))
    t.append(HpackHeader("content-length", ""))
    t.append(HpackHeader("content-location", ""))
    t.append(HpackHeader("content-range", ""))
    t.append(HpackHeader("content-type", ""))
    t.append(HpackHeader("cookie", ""))
    t.append(HpackHeader("date", ""))
    t.append(HpackHeader("etag", ""))
    t.append(HpackHeader("expect", ""))
    t.append(HpackHeader("expires", ""))
    t.append(HpackHeader("from", ""))
    t.append(HpackHeader("host", ""))
    t.append(HpackHeader("if-match", ""))
    t.append(HpackHeader("if-modified-since", ""))
    t.append(HpackHeader("if-none-match", ""))
    t.append(HpackHeader("if-range", ""))
    t.append(HpackHeader("if-unmodified-since", ""))
    t.append(HpackHeader("last-modified", ""))
    t.append(HpackHeader("link", ""))
    t.append(HpackHeader("location", ""))
    t.append(HpackHeader("max-forwards", ""))
    t.append(HpackHeader("proxy-authenticate", ""))
    t.append(HpackHeader("proxy-authorization", ""))
    t.append(HpackHeader("range", ""))
    t.append(HpackHeader("referer", ""))
    t.append(HpackHeader("refresh", ""))
    t.append(HpackHeader("retry-after", ""))
    t.append(HpackHeader("server", ""))
    t.append(HpackHeader("set-cookie", ""))
    t.append(HpackHeader("strict-transport-security", ""))
    t.append(HpackHeader("transfer-encoding", ""))
    t.append(HpackHeader("user-agent", ""))
    t.append(HpackHeader("vary", ""))
    t.append(HpackHeader("via", ""))
    t.append(HpackHeader("www-authenticate", ""))
    return t^


comptime STATIC_TABLE_LEN = 61


# ── HpackDecoder ─────────────────────────────────────────────────────────


struct HpackDecoder(Copyable, Defaultable):
    """Stateful HPACK decoder.

    A decoder must be reused across all HEADERS frames on a single
    connection so the dynamic table tracks the peer's encoder.

    ``allow_huffman`` gates ``H=1`` literal decoding. It defaults to
    ``True``: RFC 7541 sec 5.2 lets any encoder Huffman-code any
    literal, and real peers (curl, browsers, every CDN front end) do,
    so a decoder that refuses them cannot talk to them. It used to
    default to ``False``, which left every ``HpackDecoder()`` -- the
    HTTP client's among them -- answering a real server's first
    response with COMPRESSION_ERROR. Setting it ``False`` still makes
    the decoder raise on ``H=1`` strings, for tests.
    """

    var dynamic: List[HpackHeader]
    var dynamic_size: Int
    var max_size: Int
    var settings_max_size: Int
    """Ceiling a peer's size update may raise ``max_size`` back to.

    RFC 7541 sec 6.3 bounds an update by the value the decoder
    advertised in SETTINGS_HEADER_TABLE_SIZE, not by the current
    ``max_size``. Comparing against ``max_size`` alone would reject the
    legal shrink-then-restore pair (``0`` followed by ``4096``).

    A connection sets this to the SETTINGS_HEADER_TABLE_SIZE it
    advertises but leaves ``max_size`` at 4096: the peer's encoder keeps
    that table until it has received the SETTINGS and sent a size update
    (RFC 7541 sec 4.2, RFC 9113 sec 6.5.3), and only that update lowers
    ``max_size``."""
    var allow_huffman: Bool
    var static: List[HpackHeader]
    """RFC 7541 Appendix A, built once per decoder rather than per block."""

    def __init__(out self):
        self.dynamic = List[HpackHeader]()
        self.dynamic_size = 0
        self.max_size = 4096
        self.settings_max_size = 4096
        self.allow_huffman = True
        self.static = _static_table()

    def _entry_size(self, h: HpackHeader) -> Int:
        return h.name.byte_length() + h.value.byte_length() + 32

    def _evict_to_fit(mut self, room: Int):
        while self.dynamic_size + room > self.max_size and (
            len(self.dynamic) > 0
        ):
            var last = self.dynamic[len(self.dynamic) - 1].copy()
            var sz = self._entry_size(last)
            self.dynamic_size -= sz
            self.dynamic.resize(len(self.dynamic) - 1, HpackHeader())

    def _insert(mut self, h: HpackHeader):
        var sz = self._entry_size(h)
        if sz > self.max_size:
            self.dynamic = List[HpackHeader]()
            self.dynamic_size = 0
            return
        self._evict_to_fit(sz)
        # HPACK §2.3.3: index 1 is the most recent entry, so we
        # prepend.
        var ins = h.copy()
        var n = len(self.dynamic)
        self.dynamic.append(HpackHeader())
        var i = n
        while i > 0:
            self.dynamic[i] = self.dynamic[i - 1].copy()
            i -= 1
        self.dynamic[0] = ins^
        self.dynamic_size += sz

    def _lookup(self, idx: Int) raises -> HpackHeader:
        if idx <= 0:
            raise Error("hpack: index 0")
        if idx <= STATIC_TABLE_LEN:
            return self.static[idx].copy()
        var d = idx - STATIC_TABLE_LEN - 1
        if d >= len(self.dynamic):
            raise Error("hpack: dynamic index out of range")
        return self.dynamic[d].copy()

    def _decode_string(
        self, buf: Span[UInt8, _], offset: Int
    ) raises -> StringPair:
        if offset >= len(buf):
            raise Error("hpack: string header byte missing")
        var b0 = Int(buf[offset])
        var huffman = (b0 & 0x80) != 0
        var lenpair = decode_integer(buf, offset, 7)
        var slen = lenpair.value
        var off = lenpair.offset
        if off + slen > len(buf):
            raise Error("hpack: literal string truncated")
        if huffman:
            if not self.allow_huffman:
                raise Error("hpack: Huffman-coded string not supported")
            var encoded = buf[off : off + slen]
            var decoded = List[UInt8]()
            try:
                huffman_decode_simd(encoded, decoded)
            except e:
                raise Error("hpack: Huffman decode failed: " + String(e))
            return StringPair(
                _octets_to_string(Span[UInt8, _](decoded)), off + slen
            )
        return StringPair(_octets_to_string(buf[off : off + slen]), off + slen)

    def decode(
        mut self, buf: Span[UInt8, _], budget: Int = 0
    ) raises -> List[HpackHeader]:
        """Decode a HEADERS / CONTINUATION block into header pairs.

        Args:
            buf: The complete header block.
            budget: When positive, the most decoded bytes (RFC 7541
                entry size: name + value + 32, summed) the block may
                expand to. Past it decoding stops with
                ``HPACK_BUDGET_ERROR``. A one-byte indexed field can name
                a 4 KiB table entry, so 16 KiB of block is 64 MiB of
                headers; checking the size only after a full decode let
                that be allocated first. Stopping midway leaves the
                dynamic table out of step with the peer, so the caller
                must end the connection.
        """
        var headers = List[HpackHeader](capacity=16)
        var off = 0
        var decoded = 0
        # Fields [0, charged) are already counted against the budget. A
        # field is charged before the next one is decoded and, for the
        # last one, after the loop; it used to be charged only at the top
        # of the next iteration, so a block's last field was never
        # counted (HPACK-02).
        var charged = 0
        while off < len(buf):
            if budget > 0:
                while charged < len(headers):
                    decoded += (
                        headers[charged].name.byte_length()
                        + headers[charged].value.byte_length()
                        + 32
                    )
                    charged += 1
                    if decoded > budget:
                        raise Error(HPACK_BUDGET_ERROR)
            var b0 = Int(buf[off])
            if (b0 & 0x80) != 0:
                # 6.1 Indexed Header Field
                var pair = decode_integer(buf, off, 7)
                off = pair.offset
                var h = self._lookup(pair.value)
                headers.append(h^)
            elif (b0 & 0x40) != 0:
                # 6.2.1 Literal w/ Incremental Indexing
                var pair = decode_integer(buf, off, 6)
                off = pair.offset
                var idx = pair.value
                var name: String
                if idx == 0:
                    var p = self._decode_string(buf, off)
                    name = p.value.copy()
                    off = p.offset
                else:
                    name = self._lookup(idx).name.copy()
                var v = self._decode_string(buf, off)
                off = v.offset
                var h = HpackHeader(name, v.value.copy())
                self._insert(h)
                headers.append(h^)
            elif (b0 & 0x20) != 0:
                # 6.3 Dynamic Table Size Update
                var pair = decode_integer(buf, off, 5)
                off = pair.offset
                if pair.value > self.settings_max_size:
                    raise Error("hpack: size update exceeds settings cap")
                # sec 4.2: an update is only legal at the very start of
                # a header block, before any field.
                if len(headers) > 0:
                    raise Error("hpack: size update after a header field")
                self.max_size = pair.value
                self._evict_to_fit(0)
            else:
                # 6.2.2 / 6.2.3 Literal w/o or Never Indexing
                var pair = decode_integer(buf, off, 4)
                off = pair.offset
                var idx = pair.value
                var name: String
                if idx == 0:
                    var p = self._decode_string(buf, off)
                    name = p.value.copy()
                    off = p.offset
                else:
                    name = self._lookup(idx).name.copy()
                var v = self._decode_string(buf, off)
                off = v.offset
                headers.append(HpackHeader(name, v.value.copy()))
        if budget > 0:
            while charged < len(headers):
                decoded += (
                    headers[charged].name.byte_length()
                    + headers[charged].value.byte_length()
                    + 32
                )
                charged += 1
                if decoded > budget:
                    raise Error(HPACK_BUDGET_ERROR)
        return headers^


# ── HpackEncoder ─────────────────────────────────────────────────────────


struct HpackEncoder(Copyable, Defaultable):
    """Stateless HPACK encoder.

    A field equal to an RFC 7541 Appendix A entry (``:status: 200``,
    ``:method: GET``) is emitted as an Indexed Header Field (§6.1);
    every other field is a Literal-without-Indexing field (§6.2.2),
    with the name indexed when it is in the static table. The dynamic
    table on the encoder side is always empty, which is RFC-legal:
    HPACK explicitly allows the encoder to choose not to use the
    dynamic table at all (RFC 7541 §2.3.3 / §4.1). This trades a
    little wire bandwidth for a much simpler encoder + zero risk of
    CRIME-class information leaks across requests: a static index
    only says a field equals a public table entry, and no state
    carries from one field or request to the next.

    ``allow_huffman`` gates ``H=1`` literal emission. When
    ``False`` (default) the encoder emits raw ``H=0`` literals,
    matching the legacy wire output byte-for-byte. When ``True``
    each literal is emitted as the shorter of raw vs Huffman
    (the Huffman length is computed first; the raw form wins
    on tie). Since the dynamic table is empty either way, no
    cross-request information can leak through compressed-length
    side channels: every literal is encoded against the static
    Appendix B Huffman table, independent of any prior request's
    bytes. Callers that worry about a *per-request* compression-
    side channel against secret tokens should leave the flag off.
    """

    var allow_huffman: Bool
    var static: List[HpackHeader]
    """RFC 7541 Appendix A, built once per encoder rather than per block."""
    var _by_len: List[UInt8]
    """The static index where each distinct name first occurs, grouped by
    name length, ascending within a group."""
    var _len_start: List[UInt8]
    """``_by_len[_len_start[n] : _len_start[n + 1]]`` are the names of
    length ``n``."""

    def __init__(out self):
        self.allow_huffman = False
        self.static = _static_table()
        var longest = 0
        for j in range(1, STATIC_TABLE_LEN + 1):
            longest = max(longest, self.static[j].name.byte_length())
        self._by_len = List[UInt8]()
        self._len_start = List[UInt8](capacity=longest + 2)
        for n in range(longest + 1):
            self._len_start.append(UInt8(len(self._by_len)))
            for j in range(1, STATIC_TABLE_LEN + 1):
                ref name = self.static[j].name
                if name.byte_length() == n and name != self.static[j - 1].name:
                    self._by_len.append(UInt8(j))
        self._len_start.append(UInt8(len(self._by_len)))

    def _encode_string(self, mut out_buf: List[UInt8], s: Span[UInt8, _]):
        var n = len(s)
        if self.allow_huffman and n > 0:
            var hlen = huffman_encoded_length(s)
            if hlen < n:
                encode_integer(out_buf, hlen, 7, UInt8(0x80))  # H=1
                huffman_encode(s, out_buf)
                return
        encode_integer(out_buf, n, 7, UInt8(0))  # H=0
        out_buf.extend(s)

    def _name_index(self, name: Span[UInt8, _]) -> Int:
        """First static index whose name is ``name``, or 0.

        Only names of the same length are compared, at most six of them.
        """
        var n = len(name)
        if n == 0 or n + 1 >= len(self._len_start):
            return 0
        for p in range(Int(self._len_start[n]), Int(self._len_start[n + 1])):
            var j = Int(self._by_len[p])
            var cand = self.static[j].name.as_bytes()
            if cand[0] == name[0] and _bytes_eq(cand, name):
                return j
        return 0

    def encode_field_into(
        self,
        name: Span[UInt8, _],
        value: Span[UInt8, _],
        mut out: List[UInt8],
    ):
        """Append one field to ``out``. ``name`` must already be lowercase.

        A field equal to a static entry (``:status: 200``) is one indexed
        byte (sec 6.1); any other is a literal without indexing (sec
        6.2.2), naming a static entry when the name is in the table.
        """
        ref static = self.static
        var j = self._name_index(name)
        if j > 0:
            # Same-name entries are adjacent in Appendix A.
            var k = j
            while k <= STATIC_TABLE_LEN and _bytes_eq(
                static[k].name.as_bytes(), name
            ):
                if _bytes_eq(static[k].value.as_bytes(), value):
                    encode_integer(out, k, 7, UInt8(0x80))
                    return
                k += 1
        # 6.2.2: ``0000 xxxx`` prefix (4-bit prefix, top bit 0).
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
        var need = 0
        for i in range(len(headers)):
            need += (
                headers[i].name.byte_length()
                + headers[i].value.byte_length()
                + 4
            )
        var out = List[UInt8](capacity=need)
        self.encode_into(headers, out)
        return out^
