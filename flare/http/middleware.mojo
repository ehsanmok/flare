"""Generic middleware library for ."""

from std.os import getenv
from std.time import perf_counter_ns

from .encoding import (
    Encoding,
    compress_brotli,
    compress_gzip,
    compress_gzip_in_place,
)
from .handler import Handler
from .headers import _eq_icase
from .request import Request
from .response import Response
from ..utils.dylib import pinned_flare_lib


# ── Logger ─────────────────────────────────────────────────────────────────


struct Logger[Inner: Handler & Copyable](Copyable, Handler):
    """Log method, url, status, and latency around the inner handler."""

    var inner: Self.Inner

    var prefix: String

    def __init__(out self, var inner: Self.Inner, prefix: String = "[flare]"):
        self.inner = inner^
        self.prefix = prefix

    def serve(self, req: Request) raises -> Response:
        var start = perf_counter_ns()
        var resp: Response
        try:
            resp = self.inner.serve(req).lower()
        except e:
            var latency_ms = (perf_counter_ns() - start) // 1_000_000
            var msg = String(e)
            print(
                self.prefix,
                req.method,
                req.url,
                "raised",
                msg,
                String(latency_ms) + "ms",
            )
            raise Error(msg)
        var latency_ms = (perf_counter_ns() - start) // 1_000_000
        print(
            self.prefix,
            req.method,
            req.url,
            String(resp.status),
            String(latency_ms) + "ms",
        )
        return resp^


struct RequestId[Inner: Handler & Copyable](Copyable, Handler):
    """Echo the inbound ``X-Request-Id`` header back on the response."""

    var inner: Self.Inner

    def __init__(out self, var inner: Self.Inner):
        self.inner = inner^

    def serve(self, req: Request) raises -> Response:
        var id = req.headers.get("x-request-id")
        if id.byte_length() == 0:
            id = String("req-") + String(perf_counter_ns())
        var resp = self.inner.serve(req).lower()
        resp.headers.set("X-Request-Id", id)
        return resp^


struct AltSvc[Inner: Handler & Copyable](Copyable, Handler):
    """Advertise an HTTP/3 endpoint with ``Alt-Svc`` (RFC 7838, RFC 9114 sec 3.1.1) on every response, so a browser that reached the server
    """

    var inner: Self.Inner
    var value: String

    def __init__(
        out self, var inner: Self.Inner, h3_port: Int, max_age_s: Int = 86400
    ):
        self.inner = inner^
        self.value = (
            String('h3=":') + String(h3_port) + '"; ma=' + String(max_age_s)
        )

    def serve(self, req: Request) raises -> Response:
        var resp = self.inner.serve(req).lower()
        if not resp.headers.contains("alt-svc"):
            resp.headers.set("Alt-Svc", self.value)
        return resp^


struct _AcceptEncodingPick(Copyable, Defaultable):
    """Result of parsing an ``Accept-Encoding`` header."""

    var encoding: String

    var quality: Int

    def __init__(out self):
        self.encoding = "identity"
        self.quality = 1000


def _parse_q(src: Span[UInt8, _], start: Int, end: Int) -> Int:
    """Parse the ``q=`` value ``src[start:end]`` into a 0-1000 integer (3-decimal scaled).
    """
    var n = end
    var i = start
    while i < n and (src[i] == 32 or src[i] == 9):
        i += 1
    if i >= n:
        return 1000
    if src[i] == 49:  # '1'
        return 1000
    if src[i] != 48:  # '0'
        return 1000
    i += 1
    if i >= n or src[i] != 46:  # '.'
        return 0
    i += 1
    var places = 0
    var q = 0
    while i < n and places < 3:
        var c = src[i]
        if c < 48 or c > 57:
            break
        q = q * 10 + (Int(c) - 48)
        places += 1
        i += 1
    while places < 3:
        q *= 10
        places += 1
    return q


@always_inline
def _bytes_eq_lit(src: Span[UInt8, _], lit: StaticString) -> Bool:
    var b = lit.as_bytes()
    var n = len(b)
    if len(src) != n:
        return False
    var p = src.unsafe_ptr()
    var q = b.unsafe_ptr()
    var i = 0
    while i + 8 <= n:
        if (
            p.unsafe_offset(i).unsafe_bitcast[UInt64]()[]
            != q.unsafe_offset(i).unsafe_bitcast[UInt64]()[]
        ):
            return False
        i += 8
    while i < n:
        if p[unsafe_offset=i] != q[unsafe_offset=i]:
            return False
        i += 1
    return True


@always_inline
def _fast_ae_pref_bytes(src: Span[UInt8, _]) -> Int:
    """Fast-path Accept-Encoding preference for precompressed files.

    Returns:
        0 = identity only
        1 = gzip then identity
        2 = br then identity
        3 = br then gzip then identity
    """
    var n = len(src)
    if n == 0:
        return 0
    if n == 4 and _bytes_eq_lit(src, "gzip"):
        return 1
    if n == 2 and _bytes_eq_lit(src, "br"):
        return 2
    if n == 17 and _bytes_eq_lit(src, "gzip, deflate, br"):
        return 3
    if n == 8 and (
        _bytes_eq_lit(src, "gzip, br") or _bytes_eq_lit(src, "br, gzip")
    ):
        return 3
    if n == 13 and _bytes_eq_lit(src, "gzip, deflate"):
        return 1
    if n == 23 and _bytes_eq_lit(src, "gzip, deflate, br, zstd"):
        return 3
    if n == 8 and _bytes_eq_lit(src, "identity"):
        return 0
    var w_br = -1
    var w_gzip = -1
    var w_id = -1
    var w_star = -1
    var p = src.unsafe_ptr()
    var pos = 0
    while pos < n:
        var end = pos
        while end < n and p[unsafe_offset=end] != 44:  # ','
            end += 1
        var a = pos
        var b = end
        pos = end + 1
        while a < b and _is_strip_ws(p[unsafe_offset=a]):
            a += 1
        while b > a and _is_strip_ws(p[unsafe_offset=b - 1]):
            b -= 1
        if a == b:
            continue
        var semi = a
        while semi < b and p[unsafe_offset=semi] != 59:  # ';'
            semi += 1
        var ne = semi
        while ne > a and _is_strip_ws(p[unsafe_offset=ne - 1]):
            ne -= 1
        var q = 1000
        var qi = semi + 1
        while qi + 1 < b:
            var qc = p[unsafe_offset=qi]
            if (qc == 113 or qc == 81) and p[unsafe_offset=qi + 1] == 61:
                q = _parse_q(src, qi + 2, b)
                break
            qi += 1
        var clen = ne - a
        if clen == 1 and p[unsafe_offset=a] == 42:  # '*'
            if q > w_star:
                w_star = q
        elif clen == 2:
            var c0 = p[unsafe_offset=a] | 32
            var c1 = p[unsafe_offset=a + 1] | 32
            if c0 == 98 and c1 == 114:  # "br"
                if q > w_br:
                    w_br = q
        elif clen == 4:
            if (
                (p[unsafe_offset=a] | 32) == 103
                and (p[unsafe_offset=a + 1] | 32) == 122
                and (p[unsafe_offset=a + 2] | 32) == 105
                and (p[unsafe_offset=a + 3] | 32) == 112
            ):  # "gzip"
                if q > w_gzip:
                    w_gzip = q
        elif clen == 8 and _is_coding(src, a, ne, "identity"):
            if q > w_id:
                w_id = q
    var star_w = w_star if w_star > 0 else 0
    var eff_br = w_br if w_br >= 0 else star_w
    var eff_gz = w_gzip if w_gzip >= 0 else star_w
    var eff_id = w_id if w_id >= 0 else star_w
    var best_q = max(eff_br, max(eff_gz, eff_id))
    if best_q == 0:
        return 0
    if eff_br == best_q:
        var best2 = max(eff_gz, eff_id)
        if best2 > 0 and eff_gz == best2:
            return 3
        return 2
    if eff_gz == best_q:
        return 1
    return 0


def _fast_ae_pref(accept: String) -> Int:
    """Fast-path Accept-Encoding preference for precompressed files."""
    return _fast_ae_pref_bytes(accept.as_bytes())


def negotiate_encoding(accept: String, brotli_ok: Bool) -> _AcceptEncodingPick:
    """Pick the best ``Content-Encoding`` for an ``Accept-Encoding``."""
    var n = accept.byte_length()
    if n == 0:
        return _AcceptEncodingPick()
    var src = accept.as_bytes()
    var pick = _AcceptEncodingPick()
    if n == 4 and _bytes_eq_lit(src, "gzip"):
        pick.encoding = "gzip"
        return pick^
    if n == 2 and _bytes_eq_lit(src, "br"):
        if brotli_ok:
            pick.encoding = "br"
        else:
            pick.encoding = "identity"
            pick.quality = 0
        return pick^
    if (
        (n == 17 and _bytes_eq_lit(src, "gzip, deflate, br"))
        or (
            n == 8
            and (
                _bytes_eq_lit(src, "gzip, br") or _bytes_eq_lit(src, "br, gzip")
            )
        )
        or (n == 23 and _bytes_eq_lit(src, "gzip, deflate, br, zstd"))
    ):
        pick.encoding = "br" if brotli_ok else "gzip"
        return pick^
    if n == 13 and _bytes_eq_lit(src, "gzip, deflate"):
        pick.encoding = "gzip"
        return pick^
    return _pick_encoding(_accept_encoding_weights(accept), brotli_ok)


@fieldwise_init
struct _AcceptWeights(Copyable):
    """Largest weight (0-1000) of an ``Accept-Encoding`` entry naming each coding; -1 when no entry names it.
    """

    var br: Int
    var gzip: Int
    var identity: Int
    var star: Int


@always_inline
def _is_strip_ws(c: UInt8) -> Bool:
    """The octets ``String.strip`` removes: SP, HTAB, LF, VT, FF, CR and 0x1C-0x1E.
    """
    return c == 32 or (c >= 9 and c <= 13) or (c >= 28 and c <= 30)


def _is_coding(
    src: Span[UInt8, _], a: Int, b: Int, coding: StaticString
) -> Bool:
    var t = coding.as_bytes()
    if b - a != len(t):
        return False
    for k in range(len(t)):
        var c = src[a + k]
        if c >= 65 and c <= 90:
            c += 32
        if c != t[k]:
            return False
    return True


def _accept_encoding_weights(accept: String) -> _AcceptWeights:
    var w = _AcceptWeights(br=-1, gzip=-1, identity=-1, star=-1)
    var src = accept.as_bytes()
    var n = len(src)
    var pos = 0
    while pos < n:
        var end = n
        for i in range(pos, n):
            if src[i] == 44:  # ','
                end = i
                break
        var a = pos
        var b = end
        pos = end + 1
        while a < b and _is_strip_ws(src[a]):
            a += 1
        while b > a and _is_strip_ws(src[b - 1]):
            b -= 1
        if a == b:
            continue
        var semi = b
        for i in range(a, b):
            if src[i] == 59:  # ';'
                semi = i
                break
        var ne = semi
        while ne > a and _is_strip_ws(src[ne - 1]):
            ne -= 1
        var q = 1000
        for i in range(semi + 1, b):
            if (
                (src[i] == 113 or src[i] == 81)
                and i + 1 < b
                and src[i + 1] == 61
            ):  # 'q' / 'Q' then '='
                q = _parse_q(src, i + 2, b)
                break
        if ne - a == 1 and src[a] == 42:  # '*'
            w.star = max(w.star, q)
        elif _is_coding(src, a, ne, "br"):
            w.br = max(w.br, q)
        elif _is_coding(src, a, ne, "gzip"):
            w.gzip = max(w.gzip, q)
        elif _is_coding(src, a, ne, "identity"):
            w.identity = max(w.identity, q)
    return w^


def _pick_encoding(w: _AcceptWeights, brotli_ok: Bool) -> _AcceptEncodingPick:
    var pick = _AcceptEncodingPick()
    var star_w = max(w.star, 0)
    var w_br = 0
    if brotli_ok:
        w_br = w.br if w.br >= 0 else star_w
    var w_gzip = w.gzip if w.gzip >= 0 else star_w
    var w_id = w.identity if w.identity >= 0 else star_w
    var best_q = max(w_br, max(w_gzip, w_id))
    if best_q == 0:
        # No acceptable encoding found.
        pick.encoding = "identity"
        pick.quality = 0
        return pick^
    if w_br == best_q:
        pick.encoding = "br"
    elif w_gzip == best_q:
        pick.encoding = "gzip"
    else:
        pick.encoding = "identity"
    pick.quality = best_q
    return pick^


def _brotli_available() -> Bool:
    try:
        _ = pinned_flare_lib["brotli"]()
        return True
    except:
        return False


comptime _ENC_NONE: Int = 0
comptime _ENC_GZIP: Int = 1
comptime _ENC_BR: Int = 2


@always_inline
def _negotiate_encoding_fast(accept: String, brotli_ok: Bool) -> Int:
    """Zero-allocation encoding pick: 0=identity/none, 1=gzip, 2=br."""
    var n = accept.byte_length()
    if n == 0:
        return _ENC_NONE
    var src = accept.as_bytes()
    if n == 4 and _bytes_eq_lit(src, "gzip"):
        return _ENC_GZIP
    if n == 2 and _bytes_eq_lit(src, "br"):
        return _ENC_BR if brotli_ok else _ENC_NONE
    if (
        (
            n == 8
            and (
                _bytes_eq_lit(src, "gzip, br") or _bytes_eq_lit(src, "br, gzip")
            )
        )
        or (n == 17 and _bytes_eq_lit(src, "gzip, deflate, br"))
        or (n == 23 and _bytes_eq_lit(src, "gzip, deflate, br, zstd"))
    ):
        return _ENC_BR if brotli_ok else _ENC_GZIP
    if n == 13 and _bytes_eq_lit(src, "gzip, deflate"):
        return _ENC_GZIP
    var pick = _pick_encoding(_accept_encoding_weights(accept), brotli_ok)
    if pick.quality == 0:
        return _ENC_NONE
    if pick.encoding == "br" and brotli_ok:
        return _ENC_BR
    if pick.encoding == "gzip":
        return _ENC_GZIP
    return _ENC_NONE


struct Compress[Inner: Handler & Copyable](Copyable, Handler):
    """Negotiate ``Content-Encoding`` per RFC 9110 paragraph 12.5.3."""

    var inner: Self.Inner
    var min_size_bytes: Int
    var brotli_quality: Int
    var gzip_level: Int
    var _brotli_ok: Bool

    def __init__(
        out self,
        var inner: Self.Inner,
        min_size_bytes: Int = 1024,
        brotli_quality: Int = 5,
        gzip_level: Int = 1,
        enable_brotli: Bool = False,
    ):
        self.inner = inner^
        self.min_size_bytes = min_size_bytes
        self.brotli_quality = brotli_quality
        self.gzip_level = gzip_level
        self._brotli_ok = enable_brotli and _brotli_available()

    def serve(self, req: Request) raises -> Response:
        var resp = self.inner.serve(req).lower()
        if resp._body_len() < self.min_size_bytes:
            return resp^
        if resp.status == 206:
            return resp^
        # Single-pass scan over response headers (typically 1-2 entries).
        var h_total = resp.headers.len()
        var cl_idx = -1
        for i in range(h_total):
            ref k = resp.headers._key_ref(i)
            var kl = k.byte_length()
            if kl == 16 and _eq_icase(k, "content-encoding"):
                return resp^
            if kl == 13 and _eq_icase(k, "content-range"):
                return resp^
            if kl == 14 and _eq_icase(k, "content-length"):
                cl_idx = i
        # Lookup Accept-Encoding without allocating a copy of the value.
        var enc = _ENC_NONE
        var req_h_total = req.headers.len()
        for i in range(req_h_total):
            ref rk = req.headers._key_ref(i)
            if rk.byte_length() == 15 and _eq_icase(rk, "accept-encoding"):
                enc = _negotiate_encoding_fast(
                    req.headers._val_ref(i), self._brotli_ok
                )
                break
        # RFC 9110 §12.5.5: every negotiated outcome carries Vary: Accept-Encoding.
        resp.headers._push("Vary", "Accept-Encoding")
        if enc == _ENC_NONE:
            return resp^
        if enc == _ENC_GZIP:
            if resp._shared_body.length == 0 and resp._inline_len == 0:
                compress_gzip_in_place(resp.body, self.gzip_level)
            else:
                var encoded = compress_gzip(resp._body_span(), self.gzip_level)
                resp._clear_shared_body()
                resp._inline_len = 0
                resp.body = encoded^
            resp.headers._push("Content-Encoding", "gzip")
        elif enc == _ENC_BR:
            var encoded = compress_brotli(
                resp._body_span(), self.brotli_quality
            )
            resp._clear_shared_body()
            resp._inline_len = 0
            resp.body = encoded^
            resp.headers._push("Content-Encoding", "br")
        else:
            return resp^
        var cl_str = String(len(resp.body))
        if cl_idx >= 0:
            resp.headers._set_at(cl_idx, "Content-Length", cl_str^)
        else:
            resp.headers._push("Content-Length", cl_str^)
        return resp^


struct CatchPanic[Inner: Handler & Copyable](Copyable, Handler):
    """Convert any ``raise`` from the inner handler into a 500."""

    var inner: Self.Inner
    var body: String

    def __init__(
        out self, var inner: Self.Inner, body: String = "Internal Server Error"
    ):
        self.inner = inner^
        self.body = body

    def serve(self, req: Request) raises -> Response:
        try:
            return self.inner.serve(req).lower()
        except:
            var resp = Response(status=500)
            resp.body = List[UInt8](self.body.as_bytes())
            resp.headers.set("Content-Type", "text/plain; charset=utf-8")
            return resp^
