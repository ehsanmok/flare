"""Generic middleware library for .

The ``Handler`` trait is already a perfectly good middleware
abstraction: a middleware is a handler that wraps another handler.
This module bundles the middlewares every flare app eventually
needs:

- ``Logger[Inner]`` — log method / url / status / latency.
- ``RequestId[Inner]`` — attach an opaque request id (read on
  inbound, echo on outbound).
- ``Compress[Inner]`` — content-encoding negotiation
  (``Accept-Encoding`` q-values per RFC 9110 paragraph 12.5.3),
  encoding the response body in gzip or brotli.
- ``CatchPanic[Inner]`` — turn any ``raise`` from the inner
  handler into a sanitised 500 response so the connection is not
  torn down (the ``HttpServer`` already does this; ``CatchPanic``
  is for inner-only middleware stacks where the server isn't
  reached).

Each middleware is generic over its inner ``Handler`` so the chain
stays monomorphised — no virtual dispatch, no allocation per
request.
"""

from std.os import getenv
from std.time import perf_counter_ns

from .encoding import (
    Encoding,
    compress_brotli,
    compress_gzip,
)
from .handler import Handler
from .request import Request
from .response import Response
from ..utils.dylib import pinned_flare_lib


# ── Logger ─────────────────────────────────────────────────────────────────


struct Logger[Inner: Handler & Copyable](Copyable, Handler):
    """Log method, url, status, and latency around the inner handler.

    Output goes to stdout via ``print``. The format is intentionally
    machine-grep-friendly so you can pipe it through ``jq`` /
    ``awk`` without a structured-logging dep.
    """

    var inner: Self.Inner
    """The wrapped handler."""

    var prefix: String
    """Prefix prepended to every log line; defaults to ``"[flare]"``."""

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


# ── RequestId ──────────────────────────────────────────────────────────────


struct RequestId[Inner: Handler & Copyable](Copyable, Handler):
    """Echo the inbound ``X-Request-Id`` header back on the response.

    If absent on the inbound side, a deterministic id derived from
    ``perf_counter_ns`` is generated. Useful for request tracing
    when paired with the upstream gateway / load balancer.
    """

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
    """Advertise an HTTP/3 endpoint with ``Alt-Svc`` (RFC 7838, RFC 9114
    sec 3.1.1) on every response, so a browser that reached the server
    over HTTP/1.1 or HTTP/2 moves to HTTP/3 for later requests. Wrap the
    handler served on the TCP listener of a server bound with
    ``bind_with_http3``. A handler's own ``Alt-Svc`` is kept.
    """

    var inner: Self.Inner
    var value: String
    """``h3=":<port>"; ma=<max_age>``, built once."""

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


# ── Compress ───────────────────────────────────────────────────────────────


struct _AcceptEncodingPick(Copyable, Defaultable):
    """Result of parsing an ``Accept-Encoding`` header."""

    var encoding: String
    """Selected encoding token: ``"gzip"``, ``"br"``, or ``"identity"``."""

    var quality: Int
    """Quality value of the chosen entry (out of 1000)."""

    def __init__(out self):
        self.encoding = "identity"
        self.quality = 1000


def _parse_q(src: Span[UInt8, _], start: Int, end: Int) -> Int:
    """Parse the ``q=`` value ``src[start:end]`` into a 0-1000 integer
    (3-decimal scaled).

    Accepts ``q=0``, ``q=0.5``, ``q=0.999``, ``q=1.0``. Out-of-range
    or malformed values fall back to 1000 (max).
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


def negotiate_encoding(accept: String, brotli_ok: Bool) -> _AcceptEncodingPick:
    """Pick the best ``Content-Encoding`` for an ``Accept-Encoding``.

    Walks every comma-separated entry, parses ``;q=<weight>`` per
    RFC 9110 paragraph 12.5.3, and returns the highest-q coding from
    {``br``, ``gzip``, ``identity``} that the client accepts. Ties
    break on brotli > gzip > identity (matches nginx default).

    A coding's weight is the largest weight of an entry naming it; a
    coding with no entry of its own takes the weight of ``*`` ("any
    content coding not explicitly listed"), so the result does not
    depend on entry order and ``identity;q=0, *`` never selects the
    refused identity (APP-20). When every weight is 0 the pick is
    ``identity`` with quality 0. The header is parsed in place, with
    no allocation per entry.

    Args:
        accept: Raw ``Accept-Encoding`` header value.
        brotli_ok: Whether brotli is linkable on this build.

    Returns:
        ``_AcceptEncodingPick`` with the chosen encoding (defaults
        to ``identity`` / q=1000 when the header is absent).
    """
    if accept.byte_length() == 0:
        return _AcceptEncodingPick()
    return _pick_encoding(_accept_encoding_weights(accept), brotli_ok)


@fieldwise_init
struct _AcceptWeights(Copyable):
    """Largest weight (0-1000) of an ``Accept-Encoding`` entry naming
    each coding; -1 when no entry names it."""

    var br: Int
    var gzip: Int
    var identity: Int
    var star: Int


@always_inline
def _is_strip_ws(c: UInt8) -> Bool:
    """The octets ``String.strip`` removes: SP, HTAB, LF, VT, FF, CR and
    0x1C-0x1E."""
    return c == 32 or (c >= 9 and c <= 13) or (c >= 28 and c <= 30)


def _is_coding(
    src: Span[UInt8, _], a: Int, b: Int, coding: StaticString
) -> Bool:
    """Whether ``src[a:b]`` is the lowercase ``coding``, ignoring ASCII
    case."""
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
    """Parse ``accept`` once, in place, into the per-coding weights.

    Entries split on ``,``; each is trimmed, its name (before ``;``)
    trimmed again and matched against ``*``, ``br``, ``gzip`` and
    ``identity`` ignoring ASCII case; the first ``q=`` / ``Q=`` in its
    parameters gives the weight (default 1000). Builds no ``String``.
    """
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
    """The coding ``w`` prefers. A coding with no entry of its own takes
    the weight of ``*`` (none = 0); brotli counts only when
    ``brotli_ok``."""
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
    """Whether ``libflare_brotli.so`` loads.

    The answer comes from the pinned process-wide handle, so after the
    first call it costs a global-table lookup, not a syscall. It also
    finds the library wherever the loader would, where the old
    ``access(2)`` probe of the resolved path missed a library found on
    the loader's search path.
    """
    try:
        _ = pinned_flare_lib["brotli"]()
        return True
    except:
        return False


struct Compress[Inner: Handler & Copyable](Copyable, Handler):
    """Negotiate ``Content-Encoding`` per RFC 9110 paragraph 12.5.3.

    Inspects the inbound ``Accept-Encoding`` header, picks the
    highest-q entry from {``br``, ``gzip``, ``identity``}, and
    encodes the inner response body accordingly. Sets
    ``Content-Encoding`` on the response. ``Vary: Accept-Encoding``
    is set on every response whose representation depends on the
    request (body at least ``min_size_bytes``, not already encoded,
    not partial), including those left as identity, so shared caches
    never serve the identity variant to a client that accepts gzip.

    Bodies smaller than ``min_size_bytes`` (default 1024) are passed
    through untouched — the per-request encoder overhead beats the
    transfer-time savings on small bodies. Partial-content responses
    (status 206, or any response carrying ``Content-Range``, such as
    ``FileServer`` answering a ``Range:`` request) are passed through
    unencoded so ``Content-Range`` keeps matching the body.

    Whether the brotli library is loadable is checked once at
    construction, not per request.
    """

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
        gzip_level: Int = 6,
    ):
        self.inner = inner^
        self.min_size_bytes = min_size_bytes
        self.brotli_quality = brotli_quality
        self.gzip_level = gzip_level
        self._brotli_ok = _brotli_available()

    def serve(self, req: Request) raises -> Response:
        var accept = req.headers.get("accept-encoding")
        var brotli_ok = self._brotli_ok
        var pick = negotiate_encoding(accept, brotli_ok)
        var resp = self.inner.serve(req).lower()
        if len(resp.body) < self.min_size_bytes:
            return resp^
        if resp.headers.contains("content-encoding"):
            # Already encoded upstream; don't double-compress.
            return resp^
        if resp.status == 206 or resp.headers.contains("content-range"):
            # Partial content: the offsets in Content-Range refer to the
            # selected representation (RFC 9110 §14.4, §8.4). Encoding the
            # already-cut range would leave a Content-Range that no longer
            # matches the body, so pass it through untouched.
            return resp^
        # From here the representation depends on Accept-Encoding, whether
        # we encode it or send it as identity (no header, identity
        # preferred, every coding refused): RFC 9110 §12.5.5 says to name
        # the field so a shared cache keeps the variants apart.
        resp.headers.append("Vary", "Accept-Encoding")
        if pick.quality == 0:
            return resp^
        if pick.encoding == "br" and brotli_ok:
            var encoded = compress_brotli(
                Span[UInt8, _](resp.body), self.brotli_quality
            )
            resp.body = encoded^
            resp.headers.set("Content-Encoding", "br")
        elif pick.encoding == "gzip":
            var encoded = compress_gzip(
                Span[UInt8, _](resp.body), self.gzip_level
            )
            resp.body = encoded^
            resp.headers.set("Content-Encoding", "gzip")
        else:
            return resp^
        resp.headers.set("Content-Length", String(len(resp.body)))
        return resp^


# ── CatchPanic ─────────────────────────────────────────────────────────────


struct CatchPanic[Inner: Handler & Copyable](Copyable, Handler):
    """Convert any ``raise`` from the inner handler into a 500.

    Useful when stacking middleware below the server's own
    error-sanitisation layer (e.g. inside a router branch). The
    server's ``HttpServer.serve`` path already wraps the top-level
    handler this way; this is for inner stacks.
    """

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
