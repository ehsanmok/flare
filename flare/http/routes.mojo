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


comptime _SLASH: UInt8 = 47
comptime _QMARK: UInt8 = 63
comptime _COLON: UInt8 = 58
comptime _STAR: UInt8 = 42


@always_inline
def _split_static(path: StaticString) -> List[String]:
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
    var n = url.byte_length()
    var p = url.unsafe_ptr()
    for i in range(n):
        if p[unsafe_offset=i] == _QMARK:
            return ascii_unchecked_string(url.as_bytes()[0:i])
    return url


@always_inline
def _split_path(path: String) -> List[String]:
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


@always_inline
def _seg_is_param(seg: String) -> Bool:
    return (
        seg.byte_length() >= 2 and seg.unsafe_ptr()[unsafe_offset=0] == _COLON
    )


@always_inline
def _seg_is_wildcard(seg: String) -> Bool:
    return seg.byte_length() == 1 and seg.unsafe_ptr()[unsafe_offset=0] == _STAR


@always_inline
def _param_name(seg: String) -> String:
    return ascii_unchecked_string(seg.as_bytes()[1 : seg.byte_length()])


@always_inline
def _is_literal_pattern(pat: StaticString) -> Bool:
    var p = pat.unsafe_ptr()
    var n = pat.byte_length()
    for i in range(n):
        var c = p[unsafe_offset=i]
        if c == _COLON or c == _STAR:
            return False
        if i > 0 and c == _SLASH and p[unsafe_offset=i - 1] == _SLASH:
            return False
    return True


@always_inline
def _url_path_end(url: String) -> Int:
    var n = url.byte_length()
    var p = url.unsafe_ptr()
    for i in range(n):
        if p[unsafe_offset=i] == _QMARK:
            return i
    return n


@always_inline
def _eq_static_slice(url: String, path_end: Int, pat: StaticString) -> Bool:
    var pn = pat.byte_length()
    if path_end != pn:
        return False
    var up = url.unsafe_ptr()
    var pp = pat.unsafe_ptr()
    for i in range(pn):
        if up[unsafe_offset=i] != pp[unsafe_offset=i]:
            return False
    return True


@always_inline
def _all_literal_routes[routes: List[ComptimeRoute]]() -> Bool:
    comptime for i in range(len(routes)):
        comptime if not _is_literal_pattern(routes[i].pattern):
            return False
    return True


struct ComptimeRouter[routes: List[ComptimeRoute]](Copyable, Handler):
    """A ``Handler`` whose route table is comptime-parametric."""

    def __init__(out self):
        pass

    def serve(self, req: Request) raises -> Response:
        """Dispatch ``req`` by walking the comptime routes table."""
        comptime n_routes = len(Self.routes)
        var path_end = _url_path_end(req.url)

        # Zero-allocation fast path for exact literal routes when no
        # preceding route has dynamic captures.
        if not req.has_params():
            comptime for i in range(n_routes):
                comptime r = Self.routes[i]
                comptime if _is_literal_pattern(r.pattern):
                    if r.method == req.method and _eq_static_slice(
                        req.url, path_end, r.pattern
                    ):
                        return r.handler(req)
                else:
                    break

        var url_path = _path_only(req.url)
        var seg_in = _split_path(url_path)

        var allowed = List[String]()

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

        if req.method == "HEAD" and _contains(allowed, "GET"):
            comptime for i in range(n_routes):
                comptime r = Self.routes[i]
                comptime if r.method == "GET":
                    comptime pat_segs = _split_static(r.pattern)
                    var rt_pat = materialize[pat_segs]()
                    var params = Dict[String, String]()
                    if _match_one(seg_in, rt_pat, params):
                        if len(params) == 0 and not req.has_params():
                            return r.handler(req)
                        var child = _child_request(req, req.url)
                        if len(params) > 0:
                            for kv in params.items():
                                child.params_mut()[kv.key] = kv.value
                        return r.handler(child)

        if len(allowed) > 0:
            return _method_not_allowed(allowed)
        return _not_found(req.url)


def _match_one(
    url_segs: List[String],
    pat_segs: List[String],
    mut params: Dict[String, String],
) raises -> Bool:
    var i = 0
    var j = 0
    while j < len(pat_segs):
        var seg = pat_segs[j]
        if _seg_is_wildcard(seg):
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
