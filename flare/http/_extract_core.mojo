"""``flare.http._extract_core`` -- extractor trait + scalar parsers."""

from .request import Request


@always_inline
def _parse_int_param(s: String) raises -> Int:
    """Parse an HTTP path / query / header value into an ``Int``."""
    var n = s.byte_length()
    if n == 0:
        raise Error("expected integer, got empty string")
    var p = s.unsafe_ptr()
    var i = 0
    var neg = False
    if p[unsafe_offset=0] == 45:  # '-'
        neg = True
        i = 1
    if i == n:
        raise Error("expected integer, got '" + s + "'")
    var acc = 0
    while i < n:
        var c = Int(p[unsafe_offset=i])
        if c < 48 or c > 57:
            raise Error("expected integer, got '" + s + "'")
        acc = acc * 10 + (c - 48)
        i += 1
    return -acc if neg else acc


@always_inline
def _parse_float64_param(s: String) raises -> Float64:
    """Parse an HTTP path / query / header value into a ``Float64``."""
    if s.byte_length() == 0:
        raise Error("expected float, got empty string")
    try:
        return Float64(s)
    except:
        raise Error("expected float, got '" + s + "'")


@always_inline
def _parse_bool_param(s: String) raises -> Bool:
    """Parse an HTTP path / query / header value into a ``Bool``."""
    var n = s.byte_length()
    if n == 0:
        raise Error("expected bool, got empty string")
    var lower = String(capacity_bytes=n)
    var p = s.unsafe_ptr()
    for i in range(n):
        var c = p[unsafe_offset=i]
        if c >= 65 and c <= 90:
            c = c + 32
        lower += chr(Int(c))
    if lower == "true" or lower == "1" or lower == "yes":
        return True
    if lower == "false" or lower == "0" or lower == "no":
        return False
    raise Error("expected bool, got '" + s + "'")


# ── Extractor trait ─────────────────────────────────────────────────────────


trait Extractor(Copyable, Defaultable, Deinitable):
    """Anything that can extract itself from a ``Request`` in place."""

    def apply(mut self, req: Request) raises:
        ...
