"""Comptime-compiled route table and ``ComptimeRouter``."""

from std.collections import Dict

from .handler import Handler
from .headers import HeaderMap
from .proto.ascii import ascii_unchecked_string
from .request import Request, Method, _child_request
from .response import Response, Status


# ── Public comptime route metadata ──────────────────────────────────────────


@fieldwise_init
struct ComptimeRoute(Copyable):
    """A comptime-known ``(method, pattern, handler)`` triple."""

    var method: StaticString
    var pattern: StaticString
    var handler: def(Request) raises thin -> Response


# ── Segment classification (pure comptime) ──────────────────────────────────


comptime _SLASH: UInt8 = 47
comptime _QMARK: UInt8 = 63
comptime _COLON: UInt8 = 58
comptime _STAR: UInt8 = 42


@always_inline
def _split_static(path: StaticString) -> List[String]:
    """Split a ``StaticString`` path on ``/``, dropping empty segments."""
    var s = String(path)
    var out = List[String]()
    var n = s.byte_length()
    if n == 0:
        return out^
    var p = s.unsafe_ptr()
    var start = 0
    if p[unsafe_offset=0] == _SLASH:
        start = 1
    var i = start
    while i < n:
        if p[unsafe_offset=i] == _SLASH:
            if i > start:
                out.append(ascii_unchecked_string(s.as_bytes()[start:i]))
            start = i + 1
        i += 1
    if start < n:
        out.append(ascii_unchecked_string(s.as_bytes()[start:n]))
    return out^


@always_inline
def _path_only(url: String) -> String:
    """Return the path portion of ``url`` (strip query string)."""
    var n = url.byte_length()
    var p = url.unsafe_ptr()
    for i in range(n):
        if p[unsafe_offset=i] == _QMARK:
            return ascii_unchecked_string(url.as_bytes()[0:i])
    return url


@always_inline
def _split_path(path: String) -> List[String]:
    """Split a runtime request path on ``/``, dropping empty segments."""
    var out = List[String]()
    var n = path.byte_length()
    if n == 0:
        return out^
    var p = path.unsafe_ptr()
    var start = 0
    if p[unsafe_offset=0] == _SLASH:
        start = 1
    var i = start
    while i < n:
        if p[unsafe_offset=i] == _SLASH:
            if i > start:
                out.append(ascii_unchecked_string(path.as_bytes()[start:i]))
            start = i + 1
        i += 1
    if start < n:
        out.append(ascii_unchecked_string(path.as_bytes()[start:n]))
    return out^


# ── Per-segment match primitives ────────────────────────────────────────────


@always_inline
def _seg_is_param(seg: String) -> Bool:
    """Return True if ``seg`` is a ``:name`` capture."""
    return (
        seg.byte_length() >= 2 and seg.unsafe_ptr()[unsafe_offset=0] == _COLON
    )


@always_inline
def _seg_is_wildcard(seg: String) -> Bool:
    """Return True if ``seg`` is a bare ``*`` wildcard tail."""
    return seg.byte_length() == 1 and seg.unsafe_ptr()[unsafe_offset=0] == _STAR


@always_inline
def _param_name(seg: String) -> String:
    """Strip the leading ``:`` from a param segment."""
    return ascii_unchecked_string(seg.as_bytes()[1 : seg.byte_length()])


# ── ComptimeRouter ──────────────────────────────────────────────────────────


struct ComptimeRouter[routes: List[ComptimeRoute]](Copyable, Handler):
    """A ``Handler`` whose route table is comptime-parametric."""

    def __init__(out self):
        pass

    def serve(self, req: Request) raises -> Response:
        """Dispatch ``req`` by walking the comptime routes table."""
        var url_path = _path_only(req.url)
        var seg_in = _split_path(url_path)

        var allowed = List[String]()

        # Walk the comptime route table. ``comptime for`` unrolls the
        # loop: each iteration's pattern segments, method, and handler
        # are comptime values the compiler can inline directly.
        comptime n_routes = len(Self.routes)
        comptime for i in range(n_routes):
            comptime r = Self.routes[i]
            comptime pat_segs = _split_static(r.pattern)
            var rt_pat = materialize[pat_segs]()
            var params = Dict[String, String]()
            if _match_one(seg_in, rt_pat, params):
                if r.method == req.method:
                    if len(params) == 0 and not req.has_params():
                        return r.handler(req)
                    var child = _child_request(req, req.url)
                    if len(params) > 0:
                        for kv in params.items():
                            child.params_mut()[kv.key] = kv.value
                    return r.handler(child)
                else:
                    var m = String(r.method)
                    if not _contains(allowed, m):
                        allowed.append(m)

        if len(allowed) > 0:
            return _method_not_allowed(allowed)
        return _not_found(req.url)


# ── Match primitive ─────────────────────────────────────────────────────────


def _match_one(
    url_segs: List[String],
    pat_segs: List[String],
    mut params: Dict[String, String],
) raises -> Bool:
    """Attempt to match one request against one comptime-compiled pattern."""
    var i = 0
    var j = 0
    while j < len(pat_segs):
        var seg = pat_segs[j]
        if _seg_is_wildcard(seg):
            # ``*`` captures the rest of the path, so it is only valid as
            # the final pattern segment (the runtime ``Router`` rejects
            # anything else at registration). A pattern with a non-final
            # ``*`` is invalid and matches nothing (APP-10).
            if j != len(pat_segs) - 1:
                return False
            if i >= len(url_segs):
                return False
            var tail = String("")
            while i < len(url_segs):
                if tail.byte_length() > 0:
                    tail += "/"
                tail += url_segs[i]
                i += 1
            params["*"] = tail
            return True
        if i >= len(url_segs):
            return False
        if _seg_is_param(seg):
            params[_param_name(seg)] = url_segs[i]
        else:
            if url_segs[i] != seg:
                return False
        i += 1
        j += 1
    return i == len(url_segs)


# ── Response helpers ────────────────────────────────────────────────────────


def _not_found(url: String) raises -> Response:
    var msg = "Not Found"
    if url.byte_length() > 0:
        msg = "Not Found: " + url
    var body = List[UInt8](capacity=msg.byte_length())
    for b in msg.as_bytes():
        body.append(b)
    var resp = Response(status=Status.NOT_FOUND, reason="Not Found", body=body^)
    resp.headers.set("Content-Type", "text/plain")
    return resp^


def _method_not_allowed(allowed: List[String]) raises -> Response:
    var allow_value = String("")
    for i in range(len(allowed)):
        if i > 0:
            allow_value += ", "
        allow_value += allowed[i]
    var body = List[UInt8]()
    var msg = "Method Not Allowed"
    for b in msg.as_bytes():
        body.append(b)
    var resp = Response(
        status=Status.METHOD_NOT_ALLOWED,
        reason="Method Not Allowed",
        body=body^,
    )
    resp.headers.set("Content-Type", "text/plain; charset=utf-8")
    resp.headers.set("Allow", allow_value)
    return resp^


@always_inline
def _contains(xs: List[String], x: String) -> Bool:
    for i in range(len(xs)):
        if xs[i] == x:
            return True
    return False
