"""HTTP request router with method dispatch + path parameters."""

from std.collections import Dict, Optional
from std.memory import ArcPointer

from ..runtime import Pool
from .handler import Handler, FnHandler
from .headers import HeaderMap
from .proto.ascii import ascii_unchecked_string
from .request import Request, Method, _child_request
from .response import Response, Status
from .server import not_found


# ── Internal path compilation ────────────────────────────────────────────────


struct _Segment(Copyable):
    """A single compiled path segment."""

    var kind: Int
    var text: String

    def __init__(out self, kind: Int, text: String):
        self.kind = kind
        self.text = text


comptime _SLASH: UInt8 = 47
comptime _QMARK: UInt8 = 63
comptime _COLON: UInt8 = 58
comptime _STAR: UInt8 = 42


@always_inline
def _segs_to_openapi_template(segs: List[_Segment]) -> String:
    if len(segs) == 0:
        return "/"
    var out = String("")
    for i in range(len(segs)):
        out += "/"
        if segs[i].kind == 0:
            out += segs[i].text
        elif segs[i].kind == 1:
            out += "{" + segs[i].text + "}"
        else:
            out += "{path}"
    return out^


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


def _compile_segments(path: String) raises -> List[_Segment]:
    """Turn a route pattern like ``"/users/:id/posts"`` into a list of ``_Segment`` values the matcher can consume one at a time.
    """
    var raw = _split_path(path)
    var segs = List[_Segment]()
    for i in range(len(raw)):
        var s = raw[i]
        var sn = s.byte_length()
        if sn == 0:
            continue
        var sp = s.unsafe_ptr()
        if sn == 1 and sp[unsafe_offset=0] == _STAR:
            if i != len(raw) - 1:
                raise Error("wildcard '*' must be the last segment in a route")
            segs.append(_Segment(2, "*"))
        elif sn >= 2 and sp[unsafe_offset=0] == _COLON:
            segs.append(_Segment(1, ascii_unchecked_string(s.as_bytes()[1:sn])))
        else:
            segs.append(_Segment(0, s))
    return segs^


comptime _ROUTE_KIND_FN: Int = 0

comptime _ROUTE_KIND_STRUCT: Int = 1


struct _Route(Copyable):
    """Compiled pattern + method + handler index into the router's handler storage.
    """

    var method: String
    var segs: List[_Segment]
    var handler_kind: Int
    var handler_idx: Int

    def __init__(
        out self,
        method: String,
        var segs: List[_Segment],
        handler_kind: Int,
        handler_idx: Int,
    ):
        self.method = method
        self.segs = segs^
        self.handler_kind = handler_kind
        self.handler_idx = handler_idx


struct _Mount(Copyable):
    """A mounted sub-router: a literal path prefix plus an index into the shared struct-handler registry where the boxed
    """

    var segs: List[_Segment]
    var handler_idx: Int

    def __init__(out self, var segs: List[_Segment], handler_idx: Int):
        self.segs = segs^
        self.handler_idx = handler_idx


def _struct_serve_thunk[
    H: Handler & Copyable
](addr: Int, req: Request) raises -> Response:
    """Thunk that materialises the boxed ``H`` from its address and forwards to ``H.serve``.
    """
    var ptr = Pool[H].get_ptr(addr)
    return ptr[].serve(req).lower()


def _struct_destroy_thunk[H: Handler & Copyable](addr: Int) -> None:
    Pool[H].free(addr)


struct _StructHandlerRegistry(Movable):
    """Shared registry of boxed Handler-struct addresses + thunks."""

    var addrs: List[Int]
    var serve_thunks: List[def(Int, Request) raises thin -> Response]
    var destroy_thunks: List[def(Int) thin -> None]

    def __init__(out self):
        self.addrs = List[Int]()
        self.serve_thunks = List[def(Int, Request) raises thin -> Response]()
        self.destroy_thunks = List[def(Int) thin -> None]()

    def __deinit__(deinit self):
        """Run every destroy thunk and free the boxed handlers."""
        for i in range(len(self.addrs)):
            var addr = self.addrs[i]
            if addr != 0:
                self.destroy_thunks[i](addr)


@always_inline
def _fnv1a_route(method: String, url: String, path_end: Int) -> UInt64:
    var h: UInt64 = UInt64(14695981039346656037) ^ UInt64(path_end)
    var mp = method.unsafe_ptr()
    var mn = method.byte_length()
    if mn >= 4:
        var m4 = UInt64(mp.unsafe_bitcast[UInt32]().unsafe_load[alignment=1]())
        h = (h ^ m4) * UInt64(1099511628211)
        for i in range(4, mn):
            h = (h ^ UInt64(mp[unsafe_offset=i])) * UInt64(1099511628211)
    else:
        for i in range(mn):
            h = (h ^ UInt64(mp[unsafe_offset=i])) * UInt64(1099511628211)
    var up = url.unsafe_ptr()
    var i = 0
    while i + 8 <= path_end:
        var w = (
            up.unsafe_offset(i)
            .unsafe_bitcast[UInt64]()
            .unsafe_load[alignment=1]()
        )
        h = (h ^ w) * UInt64(1099511628211)
        i += 8
    if i + 4 <= path_end:
        var w4 = UInt64(
            up.unsafe_offset(i)
            .unsafe_bitcast[UInt32]()
            .unsafe_load[alignment=1]()
        )
        h = (h ^ w4) * UInt64(1099511628211)
        i += 4
    while i < path_end:
        h = (h ^ UInt64(up[unsafe_offset=i])) * UInt64(1099511628211)
        i += 1
    return h ^ (h >> UInt64(33))


@always_inline
def _bytes_eq(
    a: Pointer[UInt8, _], an: Int, b: Pointer[UInt8, _], bn: Int
) -> Bool:
    if an != bn:
        return False
    var i = 0
    while i + 8 <= an:
        if (
            a.unsafe_offset(i)
            .unsafe_bitcast[UInt64]()
            .unsafe_load[alignment=1]()
            != b.unsafe_offset(i)
            .unsafe_bitcast[UInt64]()
            .unsafe_load[alignment=1]()
        ):
            return False
        i += 8
    if i + 4 <= an:
        if (
            a.unsafe_offset(i)
            .unsafe_bitcast[UInt32]()
            .unsafe_load[alignment=1]()
            != b.unsafe_offset(i)
            .unsafe_bitcast[UInt32]()
            .unsafe_load[alignment=1]()
        ):
            return False
        i += 4
    while i < an:
        if a[unsafe_offset=i] != b[unsafe_offset=i]:
            return False
        i += 1
    return True


struct Router(Copyable, Defaultable, Handler):
    """HTTP router with method dispatch, path parameters, and nesting."""

    var _routes: List[_Route]
    var _handlers: List[FnHandler]
    var _mounts: List[_Mount]
    var _struct_registry: ArcPointer[_StructHandlerRegistry]
    var _fallback: Optional[FnHandler]
    var _fallback_struct_idx: Int
    var _lit_methods: List[String]
    var _lit_paths: List[String]
    var _lit_idx: List[Int]
    var _lit_count: Int

    def __init__(out self):
        """Create an empty router (no routes)."""
        self._routes = List[_Route]()
        self._handlers = List[FnHandler]()
        self._mounts = List[_Mount]()
        self._struct_registry = ArcPointer[_StructHandlerRegistry](
            _StructHandlerRegistry()
        )
        self._fallback = Optional[FnHandler]()
        self._fallback_struct_idx = -1
        self._lit_methods = List[String]()
        self._lit_paths = List[String]()
        self._lit_idx = List[Int]()
        self._lit_count = 0

    def _index_literal(mut self, route_idx: Int):
        ref r = self._routes[route_idx]
        if _has_captures(r.segs):
            return
        var lit = _segs_to_openapi_template(r.segs)
        # Preserve registration-order precedence: skip if an earlier route
        # already matches this literal path (same or different method).
        var lit_len = lit.byte_length()
        for j in range(route_idx):
            if _match(lit, lit_len, self._routes[j].segs):
                if self._routes[j].method == r.method:
                    return
        var cap = len(self._lit_idx)
        if cap == 0 or (self._lit_count + 1) * 2 > cap:
            var new_cap = 16 if cap == 0 else cap * 2
            var old_m = self._lit_methods^
            var old_p = self._lit_paths^
            var old_i = self._lit_idx^
            self._lit_methods = List[String](capacity=new_cap)
            self._lit_paths = List[String](capacity=new_cap)
            self._lit_idx = List[Int](capacity=new_cap)
            for _ in range(new_cap):
                self._lit_methods.append("")
                self._lit_paths.append("")
                self._lit_idx.append(-1)
            var mask = new_cap - 1
            for k in range(len(old_i)):
                if old_i[k] >= 0:
                    var slot = (
                        Int(
                            _fnv1a_route(
                                old_m[k], old_p[k], old_p[k].byte_length()
                            )
                        )
                        & mask
                    )
                    while self._lit_idx[slot] >= 0:
                        slot = (slot + 1) & mask
                    self._lit_methods[slot] = old_m[k]
                    self._lit_paths[slot] = old_p[k]
                    self._lit_idx[slot] = old_i[k]
        var mask = len(self._lit_idx) - 1
        var slot = Int(_fnv1a_route(r.method, lit, lit_len)) & mask
        while self._lit_idx[slot] >= 0:
            slot = (slot + 1) & mask
        self._lit_methods[slot] = r.method
        self._lit_paths[slot] = lit^
        self._lit_idx[slot] = route_idx
        self._lit_count += 1

    def get(
        mut self,
        path: String,
        handler: def(Request) raises thin -> Response,
    ) raises:
        """Register ``handler`` for ``GET path``."""
        self._add_fn(Method.GET, path, handler)

    def post(
        mut self,
        path: String,
        handler: def(Request) raises thin -> Response,
    ) raises:
        """Register ``handler`` for ``POST path``."""
        self._add_fn(Method.POST, path, handler)

    def put(
        mut self,
        path: String,
        handler: def(Request) raises thin -> Response,
    ) raises:
        """Register ``handler`` for ``PUT path``."""
        self._add_fn(Method.PUT, path, handler)

    def patch(
        mut self,
        path: String,
        handler: def(Request) raises thin -> Response,
    ) raises:
        """Register ``handler`` for ``PATCH path``."""
        self._add_fn(Method.PATCH, path, handler)

    def delete(
        mut self,
        path: String,
        handler: def(Request) raises thin -> Response,
    ) raises:
        """Register ``handler`` for ``DELETE path``."""
        self._add_fn(Method.DELETE, path, handler)

    def head(
        mut self,
        path: String,
        handler: def(Request) raises thin -> Response,
    ) raises:
        """Register ``handler`` for ``HEAD path``."""
        self._add_fn(Method.HEAD, path, handler)

    def options(
        mut self,
        path: String,
        handler: def(Request) raises thin -> Response,
    ) raises:
        """Register ``handler`` for ``OPTIONS path``."""
        self._add_fn(Method.OPTIONS, path, handler)

    def trace(
        mut self,
        path: String,
        handler: def(Request) raises thin -> Response,
    ) raises:
        """Register ``handler`` for ``TRACE path``."""
        self._add_fn(Method.TRACE, path, handler)

    def connect(
        mut self,
        path: String,
        handler: def(Request) raises thin -> Response,
    ) raises:
        """Register ``handler`` for ``CONNECT path``."""
        self._add_fn(Method.CONNECT, path, handler)

    def fallback(
        mut self,
        handler: def(Request) raises thin -> Response,
    ):
        """Set a custom fallback handler."""
        self._fallback = Optional[FnHandler](FnHandler(handler))
        self._fallback_struct_idx = -1

    def fallback[H: Handler & Copyable](mut self, var handler: H) raises:
        """Set a custom fallback ``Handler`` struct."""
        var addr = Pool[H].alloc_move(handler^)
        ref reg = self._struct_registry[]
        reg.addrs.append(addr)
        reg.serve_thunks.append(_struct_serve_thunk[H])
        reg.destroy_thunks.append(_struct_destroy_thunk[H])
        self._fallback = Optional[FnHandler]()
        self._fallback_struct_idx = len(reg.addrs) - 1

    def route(
        mut self,
        method: String,
        path: String,
        handler: def(Request) raises thin -> Response,
    ) raises:
        """Register ``handler`` for an explicit ``method`` and ``path``."""
        self._add_fn(method, path, handler)

    def route[
        H: Handler & Copyable
    ](mut self, method: String, path: String, var handler: H) raises:
        """Register ``handler`` (a Handler struct) for an explicit ``method`` and ``path``.
        """
        self._add_struct[H](method, path, handler^)

    def any(
        mut self,
        path: String,
        handler: def(Request) raises thin -> Response,
    ) raises:
        """Register ``handler`` for any HTTP method matching ``path``."""
        self._add_fn(String("*"), path, handler)

    def any[
        H: Handler & Copyable
    ](mut self, path: String, var handler: H) raises:
        """Register ``handler`` (a Handler struct) for any HTTP method matching ``path``.
        """
        self._add_struct[H](String("*"), path, handler^)

    def _add_fn(
        mut self,
        method: String,
        path: String,
        handler: def(Request) raises thin -> Response,
    ) raises:
        var segs = _compile_segments(path)
        self._handlers.append(FnHandler(handler))
        self._routes.append(
            _Route(method, segs^, _ROUTE_KIND_FN, len(self._handlers) - 1)
        )
        self._index_literal(len(self._routes) - 1)

    def get[
        H: Handler & Copyable
    ](mut self, path: String, var handler: H) raises:
        """Register ``handler`` (a Handler struct) for ``GET path``."""
        self._add_struct[H](Method.GET, path, handler^)

    def post[
        H: Handler & Copyable
    ](mut self, path: String, var handler: H) raises:
        """Register ``handler`` (a Handler struct) for ``POST path``."""
        self._add_struct[H](Method.POST, path, handler^)

    def put[
        H: Handler & Copyable
    ](mut self, path: String, var handler: H) raises:
        """Register ``handler`` (a Handler struct) for ``PUT path``."""
        self._add_struct[H](Method.PUT, path, handler^)

    def patch[
        H: Handler & Copyable
    ](mut self, path: String, var handler: H) raises:
        """Register ``handler`` (a Handler struct) for ``PATCH path``."""
        self._add_struct[H](Method.PATCH, path, handler^)

    def delete[
        H: Handler & Copyable
    ](mut self, path: String, var handler: H) raises:
        """Register ``handler`` (a Handler struct) for ``DELETE path``."""
        self._add_struct[H](Method.DELETE, path, handler^)

    def head[
        H: Handler & Copyable
    ](mut self, path: String, var handler: H) raises:
        """Register ``handler`` (a Handler struct) for ``HEAD path``."""
        self._add_struct[H](Method.HEAD, path, handler^)

    def options[
        H: Handler & Copyable
    ](mut self, path: String, var handler: H) raises:
        """Register ``handler`` (a Handler struct) for ``OPTIONS path``."""
        self._add_struct[H](Method.OPTIONS, path, handler^)

    def trace[
        H: Handler & Copyable
    ](mut self, path: String, var handler: H) raises:
        """Register ``handler`` (a Handler struct) for ``TRACE path``."""
        self._add_struct[H](Method.TRACE, path, handler^)

    def connect[
        H: Handler & Copyable
    ](mut self, path: String, var handler: H) raises:
        """Register ``handler`` (a Handler struct) for ``CONNECT path``."""
        self._add_struct[H](Method.CONNECT, path, handler^)

    def _add_struct[
        H: Handler & Copyable
    ](mut self, method: String, path: String, var handler: H) raises:
        """Heap-allocate ``handler`` via ``Pool[H]`` (which gates on ``size_of[H]() > 0`` internally for ZST handlers like
        """
        var segs = _compile_segments(path)
        var addr = Pool[H].alloc_move(handler^)
        ref reg = self._struct_registry[]
        reg.addrs.append(addr)
        reg.serve_thunks.append(_struct_serve_thunk[H])
        reg.destroy_thunks.append(_struct_destroy_thunk[H])
        self._routes.append(
            _Route(
                method,
                segs^,
                _ROUTE_KIND_STRUCT,
                len(reg.addrs) - 1,
            )
        )
        self._index_literal(len(self._routes) - 1)

    def mount_handler[
        H: Handler & Copyable
    ](
        mut self,
        prefix: String,
        var handler: H,
        strip_prefix: Bool = True,
    ) raises:
        """Mount any ``Handler`` struct under the literal path ``prefix``.

        When ``strip_prefix=True`` (the default, ideal for ``FileServer``), the
        matched prefix segments are stripped from ``req.url`` before forwarding.
        When ``strip_prefix=False`` (ideal for ``GrpcService`` or middleware
        such as ``Compress``), ``req`` is forwarded without copying its URL.
        """
        var psegs = _compile_segments(prefix)
        for i in range(len(psegs)):
            if psegs[i].kind != 0:
                raise Error(
                    "mount_handler prefix must be literal segments only (no"
                    " ':param' or '*')"
                )
        if len(psegs) == 0:
            raise Error("mount_handler prefix must have at least one segment")
        var wrapper = _MountedHandler[H](handler^, len(psegs), strip_prefix)
        var addr = Pool[_MountedHandler[H]].alloc_move(wrapper^)
        ref reg = self._struct_registry[]
        reg.addrs.append(addr)
        reg.serve_thunks.append(_struct_serve_thunk[_MountedHandler[H]])
        reg.destroy_thunks.append(_struct_destroy_thunk[_MountedHandler[H]])
        self._mounts.append(_Mount(psegs^, len(reg.addrs) - 1))

    def mount(mut self, prefix: String, var sub: Router) raises:
        """Mount ``sub`` under the literal path ``prefix``."""
        var psegs = _compile_segments(prefix)
        for i in range(len(psegs)):
            if psegs[i].kind != 0:
                raise Error(
                    "mount prefix must be literal segments only (no ':param'"
                    " or '*')"
                )
        if len(psegs) == 0:
            raise Error("mount prefix must have at least one segment")
        var wrapper = _MountedRouter(sub^, len(psegs))
        var addr = Pool[_MountedRouter].alloc_move(wrapper^)
        ref reg = self._struct_registry[]
        reg.addrs.append(addr)
        reg.serve_thunks.append(_struct_serve_thunk[_MountedRouter])
        reg.destroy_thunks.append(_struct_destroy_thunk[_MountedRouter])
        self._mounts.append(_Mount(psegs^, len(reg.addrs) - 1))

    def route_count(self) -> Int:
        """Number of registered top-level routes (excludes mounts)."""
        return len(self._routes)

    def route_method(self, i: Int) -> String:
        """HTTP method of route ``i`` (uppercase, e.g. ``GET``)."""
        return self._routes[i].method

    def route_openapi_template(self, i: Int) -> String:
        """Route ``i``'s path as an OpenAPI template: ``:id`` -> ``{id}``, wildcard ``*`` -> ``{path}`` (``/`` for the empty root).
        """
        return _segs_to_openapi_template(self._routes[i].segs)

    def route_path_params(self, i: Int) -> List[String]:
        """Names of route ``i``'s path parameters (``:name`` segments)."""
        var out = List[String]()
        for j in range(len(self._routes[i].segs)):
            if self._routes[i].segs[j].kind == 1:
                out.append(self._routes[i].segs[j].text)
        return out^

    def _call_route(self, i: Int, req: Request) raises -> Response:
        """Run route ``i``'s handler: a ``_ROUTE_KIND_FN`` handler directly, a struct handler through the serve thunk captured at registration.
        """
        if self._routes[i].handler_kind == _ROUTE_KIND_FN:
            return self._handlers[self._routes[i].handler_idx].serve(req)
        var sh_idx = self._routes[i].handler_idx
        ref reg = self._struct_registry[]
        return reg.serve_thunks[sh_idx](reg.addrs[sh_idx], req)

    def serve(self, req: Request) raises -> Response:
        """Dispatch ``req`` to the matching handler."""
        var end = _path_end(req.url)
        if self._lit_count > 0 and not req.has_params():
            var mask = len(self._lit_idx) - 1
            var slot = Int(_fnv1a_route(req.method, req.url, end)) & mask
            while True:
                var ridx = self._lit_idx[slot]
                if ridx < 0:
                    break
                if self._lit_methods[slot] == req.method and _bytes_eq(
                    self._lit_paths[slot].unsafe_ptr(),
                    self._lit_paths[slot].byte_length(),
                    req.url.unsafe_ptr(),
                    end,
                ):
                    return self._call_route(ridx, req)
                slot = (slot + 1) & mask
        var allowed = List[String]()
        var head_get_idx = -1
        for i in range(len(self._routes)):
            ref segs = self._routes[i].segs
            if not _match(req.url, end, segs):
                continue
            if (
                self._routes[i].method != req.method
                and self._routes[i].method != "*"
            ):
                if (
                    req.method == "HEAD"
                    and self._routes[i].method == "GET"
                    and head_get_idx < 0
                ):
                    head_get_idx = i
                if not _contains(allowed, self._routes[i].method):
                    allowed.append(self._routes[i].method)
                continue
            # Match: a route with no params to add gets ``req`` itself.
            var captures = _has_captures(segs)
            if not captures and not req.has_params():
                return self._call_route(i, req)
            var child = _child_request(req, req.url)
            if captures:
                _capture(req.url, end, segs, child)
            return self._call_route(i, child)

        # RFC 9110 §9.3.2: HEAD automatically falls back to GET when no
        # explicit HEAD route is registered; the wire writer suppresses body
        # bytes while preserving the GET Content-Length.
        if head_get_idx >= 0:
            ref segs = self._routes[head_get_idx].segs
            var captures = _has_captures(segs)
            if not captures and not req.has_params():
                return self._call_route(head_get_idx, req)
            var child = _child_request(req, req.url)
            if captures:
                _capture(req.url, end, segs, child)
            return self._call_route(head_get_idx, child)

        if len(self._mounts) > 0:
            var segs_in = _split_path(_path_only(req.url))
            for i in range(len(self._mounts)):
                if _prefix_match(segs_in, self._mounts[i].segs):
                    var sh_idx = self._mounts[i].handler_idx
                    ref reg = self._struct_registry[]
                    var addr = reg.addrs[sh_idx]
                    var thunk = reg.serve_thunks[sh_idx]
                    if not req.has_params():
                        return thunk(addr, req)
                    var child = _child_request(req, req.url)
                    return thunk(addr, child)

        if len(allowed) > 0:
            return _method_not_allowed(allowed)
        if self._fallback_struct_idx >= 0:
            ref reg = self._struct_registry[]
            var idx = self._fallback_struct_idx
            if not req.has_params():
                return reg.serve_thunks[idx](reg.addrs[idx], req)
            var child = _child_request(req, req.url)
            return reg.serve_thunks[idx](reg.addrs[idx], child)
        if self._fallback:
            if not req.has_params():
                return self._fallback.value().serve(req)
            var child = _child_request(req, req.url)
            return self._fallback.value().serve(child)
        return not_found(req.url)


struct _MountedHandler[H: Handler & Copyable](Copyable, Handler):
    """Boxed wrapper that forwards a mounted prefix to any ``Handler`` struct.
    """

    var inner: Self.H
    var prefix_segs: Int
    var strip_prefix: Bool

    def __init__(
        out self, var inner: Self.H, prefix_segs: Int, strip_prefix: Bool
    ):
        self.inner = inner^
        self.prefix_segs = prefix_segs
        self.strip_prefix = strip_prefix

    def serve(self, req: Request) raises -> Response:
        if not self.strip_prefix:
            return self.inner.serve(req).lower()
        var segs = _split_path(_path_only(req.url))
        var rebuilt = String("/")
        for i in range(self.prefix_segs, len(segs)):
            if i > self.prefix_segs:
                rebuilt += "/"
            rebuilt += segs[i]
        var q = _query_of(req.url)
        if q.byte_length() > 0:
            rebuilt += "?"
            rebuilt += q
        var child = _child_request(req, rebuilt)
        return self.inner.serve(child).lower()


struct _MountedRouter(Copyable, Handler):
    """Boxed wrapper that strips a mount prefix and forwards to a nested ``Router``.
    """

    var sub: Router
    var prefix_segs: Int

    def __init__(out self, var sub: Router, prefix_segs: Int):
        self.sub = sub^
        self.prefix_segs = prefix_segs

    def serve(self, req: Request) raises -> Response:
        var segs = _split_path(_path_only(req.url))
        var rebuilt = String("/")
        for i in range(self.prefix_segs, len(segs)):
            if i > self.prefix_segs:
                rebuilt += "/"
            rebuilt += segs[i]
        var q = _query_of(req.url)
        if q.byte_length() > 0:
            rebuilt += "?"
            rebuilt += q
        var child = _child_request(req, rebuilt)
        return self.sub.serve(child)


@always_inline
def _seg_start(p: Pointer[UInt8, _], pos: Int, end: Int) -> Int:
    """First byte of the next path segment at or after ``pos`` (skipping ``/``), or ``end`` when none is left.
    """
    var i = pos
    while i < end and p[unsafe_offset=i] == _SLASH:
        i += 1
    return i


@always_inline
def _seg_end(p: Pointer[UInt8, _], pos: Int, end: Int) -> Int:
    var i = pos
    while i < end and p[unsafe_offset=i] != _SLASH:
        i += 1
    return i


def _match(url: String, end: Int, pattern: List[_Segment]) -> Bool:
    var p = url.unsafe_ptr()
    var pos = 0
    for j in range(len(pattern)):
        var s = _seg_start(p, pos, end)
        if s == end:
            return False
        var kind = pattern[j].kind
        if kind == 2:
            return True
        var e = _seg_end(p, s, end)
        if kind == 0:
            ref text = pattern[j].text
            if e - s != text.byte_length():
                return False
            var t = text.unsafe_ptr()
            for k in range(e - s):
                if p[unsafe_offset=s + k] != t[unsafe_offset=k]:
                    return False
        pos = e
    return _seg_start(p, pos, end) == end


def _capture(url: String, end: Int, pattern: List[_Segment], mut req: Request):
    """Write the captures of ``pattern`` on ``url[0:end]`` into ``req``'s params.
    """
    var p = url.unsafe_ptr()
    var pos = 0
    for j in range(len(pattern)):
        var s = _seg_start(p, pos, end)
        var kind = pattern[j].kind
        if kind == 2:
            var tail = String("")
            while s < end:
                var e = _seg_end(p, s, end)
                if tail.byte_length() > 0:
                    tail += "/"
                tail += ascii_unchecked_string(url.as_bytes()[s:e])
                s = _seg_start(p, e, end)
            req.params_mut()["*"] = tail^
            return
        var e = _seg_end(p, s, end)
        if kind == 1:
            req.params_mut()[pattern[j].text] = ascii_unchecked_string(
                url.as_bytes()[s:e]
            )
        pos = e


@always_inline
def _has_captures(pattern: List[_Segment]) -> Bool:
    for j in range(len(pattern)):
        if pattern[j].kind != 0:
            return True
    return False


def _method_not_allowed(allowed: List[String]) raises -> Response:
    """Synthesise a 405 Method Not Allowed response with an ``Allow`` header listing the supported methods.
    """
    var allow_value = String("")
    for i in range(len(allowed)):
        if i > 0:
            allow_value += ", "
        allow_value += allowed[i]
    var body_bytes = List[UInt8]()
    var msg = "Method Not Allowed"
    for b in msg.as_bytes():
        body_bytes.append(b)
    var resp = Response(
        status=Status.METHOD_NOT_ALLOWED,
        reason="Method Not Allowed",
        body=body_bytes^,
    )
    resp.headers.set("Content-Type", "text/plain; charset=utf-8")
    resp.headers.set("Allow", allow_value)
    return resp^


def _prefix_match(url_segs: List[String], prefix: List[_Segment]) -> Bool:
    """True if ``url_segs`` starts with every literal segment in ``prefix`` (the bare prefix itself counts as a match).
    """
    if len(url_segs) < len(prefix):
        return False
    for i in range(len(prefix)):
        if url_segs[i] != prefix[i].text:
            return False
    return True


@always_inline
def _query_of(url: String) -> String:
    var n = url.byte_length()
    var p = url.unsafe_ptr()
    for i in range(n):
        if p[unsafe_offset=i] == _QMARK:
            return ascii_unchecked_string(url.as_bytes()[i + 1 : n])
    return String("")


@always_inline
def _path_end(url: String) -> Int:
    """Index of the first ``?`` in ``url`` (end of the path), else its length.
    """
    var n = url.byte_length()
    var p = url.unsafe_ptr()
    for i in range(n):
        if p[unsafe_offset=i] == _QMARK:
            return i
    return n


@always_inline
def _path_only(url: String) -> String:
    var n = url.byte_length()
    var p = url.unsafe_ptr()
    for i in range(n):
        if p[unsafe_offset=i] == _QMARK:
            return ascii_unchecked_string(url.as_bytes()[0:i])
    return url


@always_inline
def _contains(xs: List[String], x: String) -> Bool:
    for i in range(len(xs)):
        if xs[i] == x:
            return True
    return False
