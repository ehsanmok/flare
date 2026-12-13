"""Borrowed header storage."""

from .headers import HeaderMap, _eq_icase
from .proto.ascii import ascii_unchecked_string


# ── Helpers ─────────────────────────────────────────────────────────────────

comptime _CR: UInt8 = 13
comptime _LF: UInt8 = 10
comptime _COLON: UInt8 = 58
comptime _SPACE: UInt8 = 32
comptime _HTAB: UInt8 = 9


@always_inline
def _is_ascii_space(c: UInt8) -> Bool:
    """Return True for SP / HTAB. RFC 7230 OWS."""
    return c == _SPACE or c == _HTAB


@always_inline
def _is_token_char(c: UInt8) -> Bool:
    """RFC 7230 §3.2.6 token chars (header field-name)."""
    if c >= 65 and c <= 90:
        return True
    if c >= 97 and c <= 122:
        return True
    if c >= 48 and c <= 57:
        return True
    if c == 33 or c == 35 or c == 36 or c == 37 or c == 38:
        return True
    if c == 39 or c == 42 or c == 43 or c == 45 or c == 46:
        return True
    if c == 94 or c == 95 or c == 96 or c == 124 or c == 126:
        return True
    return False


@always_inline
def _eq_icase_bytes(
    a: Span[UInt8, _], b_start: Int, b_len: Int, buf: Span[UInt8, _]
) -> Bool:
    """Case-insensitive ASCII compare of ``a`` against ``buf[b_start:b_start+b_len]``.
    """
    if len(a) != b_len:
        return False
    var ap = a.unsafe_ptr()
    var bp = buf.unsafe_ptr().unsafe_offset(b_start)
    for i in range(b_len):
        var ac = ap[unsafe_offset=i]
        var bc = bp[unsafe_offset=i]
        if ac >= 65 and ac <= 90:
            ac = ac + 32
        if bc >= 65 and bc <= 90:
            bc = bc + 32
        if ac != bc:
            return False
    return True


# ── HeaderMapView ───────────────────────────────────────────────────────────


struct HeaderMapView[origin: Origin](Movable):
    """Borrowed header collection."""

    var buf: Span[UInt8, Self.origin]
    """The byte buffer the view borrows from."""

    var _offsets: List[Int]
    """Flat 4*N list: for header ``i``, ``[i*4]`` = name_start, ``[i*4+1]`` = name_len,"""

    @always_inline
    def __init__(out self, buf: Span[UInt8, Self.origin]):
        """Empty view bound to ``buf``. Use ``parse_header_view`` to populate from raw header bytes.
        """
        self.buf = buf
        self._offsets = List[Int]()

    @always_inline
    def __init__(
        out self, buf: Span[UInt8, Self.origin], var offsets: List[Int]
    ):
        """Populated view. ``len(offsets)`` must be a multiple of 4."""
        self.buf = buf
        self._offsets = offsets^

    @always_inline
    def len(self) -> Int:
        """Number of headers in the view."""
        return len(self._offsets) // 4

    def get(self, name: String) -> StringSlice[Self.origin]:
        """Return the value of the first header named ``name``, case-insensitive.
        """
        var name_bytes = name.as_bytes()
        var n = self.len()
        for i in range(n):
            var nstart = self._offsets[i * 4]
            var nlen = self._offsets[i * 4 + 1]
            if _eq_icase_bytes(name_bytes, nstart, nlen, self.buf):
                var vstart = self._offsets[i * 4 + 2]
                var vlen = self._offsets[i * 4 + 3]
                return StringSlice[Self.origin](
                    unsafe_from_utf8=self.buf[vstart : vstart + vlen]
                )
        return StringSlice[Self.origin](unsafe_from_utf8=self.buf[0:0])

    def count(self, name: String) -> Int:
        """Number of header lines named ``name``, case-insensitive."""
        var name_bytes = name.as_bytes()
        var c = 0
        for i in range(self.len()):
            if _eq_icase_bytes(
                name_bytes,
                self._offsets[i * 4],
                self._offsets[i * 4 + 1],
                self.buf,
            ):
                c += 1
        return c

    def contains(self, name: String) -> Bool:
        """True if a header named ``name`` is present (case-insensitive)."""
        var name_bytes = name.as_bytes()
        var n = self.len()
        for i in range(n):
            var nstart = self._offsets[i * 4]
            var nlen = self._offsets[i * 4 + 1]
            if _eq_icase_bytes(name_bytes, nstart, nlen, self.buf):
                return True
        return False

    def into_owned(self) raises -> HeaderMap:
        """Materialise an owned ``HeaderMap`` by copying each header's bytes out of the borrowed buffer into ``String``s.
        """
        var out = HeaderMap()
        var n = self.len()
        for i in range(n):
            var nstart = self._offsets[i * 4]
            var nlen = self._offsets[i * 4 + 1]
            var vstart = self._offsets[i * 4 + 2]
            var vlen = self._offsets[i * 4 + 3]
            var k = ascii_unchecked_string(self.buf[nstart : nstart + nlen])
            var v = ascii_unchecked_string(self.buf[vstart : vstart + vlen])
            out.set(k, v)
        return out^


# ── Parser ──────────────────────────────────────────────────────────────────


def parse_header_view[
    origin: Origin
](data: Span[UInt8, origin]) raises -> HeaderMapView[origin]:
    """Parse CRLF-separated header lines into a ``HeaderMapView``."""
    var offsets = List[Int]()
    var n = len(data)
    var p = data.unsafe_ptr()
    var i = 0

    while i < n:
        # Find end of line (LF). RFC 7230 mandates CRLF but some
        # tooling sends bare LF; we accept either.
        var line_end = i
        while line_end < n and p[unsafe_offset=line_end] != _LF:
            line_end += 1

        # RFC 9112 sec 2.2: every line, including the empty one that
        # ends the block, is terminated by CRLF. A bare LF is where a
        # parser and a proxy stop agreeing on where the headers end.
        if line_end < n and (
            line_end == i or p[unsafe_offset=line_end - 1] != _CR
        ):
            raise Error("bare LF line terminator")

        # Empty line marks end of headers.
        var stripped_end = line_end
        if stripped_end > i and p[unsafe_offset=stripped_end - 1] == _CR:
            stripped_end -= 1
        if stripped_end == i:
            break

        # Find colon.
        var colon = -1
        var j = i
        while j < stripped_end:
            if p[unsafe_offset=j] == _COLON:
                colon = j
                break
            j += 1
        if colon < 0:
            raise Error("header line missing colon")

        var nstart = i
        var nlen = colon - i
        if nlen == 0:
            raise Error("empty header name")

        # RFC 7230 §3.2.6 — the field-name is a token; reject any
        # non-token byte (CTLs, separators, high-bit, etc.). Catches
        # smuggling attempts that chain a malformed header into the
        # next request boundary.
        for k in range(nstart, nstart + nlen):
            if not _is_token_char(p[unsafe_offset=k]):
                raise Error("invalid character in header name")

        # Trim OWS on the value side.
        var vstart = colon + 1
        while vstart < stripped_end and _is_ascii_space(
            p[unsafe_offset=vstart]
        ):
            vstart += 1
        var vend = stripped_end
        while vend > vstart and _is_ascii_space(p[unsafe_offset=vend - 1]):
            vend -= 1
        var vlen = vend - vstart

        # RFC 7230 §3.2.4 — the field-value must NOT contain bare
        # CR / LF / NUL. CR / LF embedded in the value is the classic
        # response-splitting / header-injection vector. NUL is an
        # implementation-defined-behaviour foot-gun.
        # The other control bytes and obs-text are refused as well, the
        # same default the owning parser applies (RFC 9110 sec 5.5).
        for k in range(vstart, vend):
            var vc = p[unsafe_offset=k]
            if vc == 0 or vc == _LF or vc == _CR:
                raise Error("invalid byte in header value")
            if (vc < 32 and vc != 9) or vc >= 127:
                raise Error("invalid byte in header value")

        offsets.append(nstart)
        offsets.append(nlen)
        offsets.append(vstart)
        offsets.append(vlen)

        # Move past LF.
        i = line_end + 1

    return HeaderMapView[origin](buf=data, offsets=offsets^)
