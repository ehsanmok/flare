"""HTTP cache middleware (RFC 9111)."""

from std.collections import List, Optional
from std.memory import Pointer
from std.time import perf_counter_ns

from .control import (
    CacheControl,
    is_fresh,
    parse_cache_control,
    parse_vary_header,
)
from .key import CacheKey, derive_cache_key
from .store import CacheEntry, CacheStore, InMemoryCacheStore
from ..handler import Handler
from ..headers import HeaderMap
from ..request import Request
from ..response import Response
from ...runtime.pool import Pool


@always_inline
def _now_ms() -> UInt64:
    """Wall-clock ``ms`` since an arbitrary monotonic epoch."""
    return UInt64(perf_counter_ns() // 1_000_000)


@always_inline
def _is_cacheable_method(method: String) -> Bool:
    """RFC 9111 §3: ``GET`` and ``HEAD`` are the only methods flare caches on the read path.
    """
    return method == String("GET") or method == String("HEAD")


@always_inline
def _is_invalidating_method(method: String) -> Bool:
    """RFC 9111 §4.4: unsafe methods invalidate stored responses for the same URI on success.
    """
    if method == String("POST"):
        return True
    if method == String("PUT"):
        return True
    if method == String("DELETE"):
        return True
    if method == String("PATCH"):
        return True
    return False


@always_inline
def _is_cacheable_status(status: Int) -> Bool:
    """The status codes that are heuristically cacheable per RFC 9110 §15.1 + RFC 9111 §3.
    """
    if status == 200:
        return True
    if status == 203:
        return True
    if status == 204:
        return True
    if status == 300:
        return True
    if status == 301:
        return True
    if status == 410:
        return True
    return False


def _response_cache_control(headers: HeaderMap) -> CacheControl:
    var raw = headers.get(String("Cache-Control"))
    if raw.byte_length() == 0:
        return CacheControl()
    return parse_cache_control(raw)


def _response_vary(headers: HeaderMap) -> String:
    return headers.get(String("Vary"))


def _has_set_cookie(headers: HeaderMap) -> Bool:
    return headers.contains(String("Set-Cookie"))


def _extract_vary_pairs(
    request_headers: HeaderMap, vary_value: String
) raises -> List[Tuple[String, String]]:
    """Resolve a response's ``Vary`` header against the current request's headers, producing the ``(field-name, field-value)``
    """
    var out = List[Tuple[String, String]]()
    var fields = parse_vary_header(vary_value)
    for i in range(len(fields)):
        var name = fields[i]
        if name == String("*"):
            continue
        var value = request_headers.get(name)
        out.append((name, value))
    return out^


def _request_authority(req: Request) -> String:
    """Best-effort authority extraction."""
    var host = req.headers.get(String("Host"))
    if host.byte_length() > 0:
        return host
    return String("_")


def _request_path(req: Request) -> String:
    """The cache key uses the full request-target including the query string (RFC 9111 §2: "Whether or not the query string
    """
    return req.url


def _alloc_store_or_zero[
    S: CacheStore & Deinitable,
]() -> Int:
    """Heap-allocate a fresh ``S`` and return its address, or 0 on allocator failure.
    """
    try:
        return Pool[S].alloc_move(S())
    except:
        return 0


def _alloc_store_or_zero_move[
    S: CacheStore & Deinitable,
](var store: S) -> Int:
    """Same as :func:`_alloc_store_or_zero` but moves an already-built ``S`` value into the heap cell.
    """
    try:
        return Pool[S].alloc_move(store^)
    except:
        return 0


struct Cache[
    Inner: Handler & Copyable,
    S: CacheStore & Deinitable,
](Copyable, Handler):
    """RFC 9111 HTTP cache middleware."""

    var inner: Self.Inner
    """The wrapped handler."""

    var store_addr: Int
    """Heap address of the shared :class:`CacheStore` cell."""

    def __init__(out self, var inner: Self.Inner, var store: Self.S):
        self.inner = inner^
        self.store_addr = _alloc_store_or_zero_move[Self.S](store^)

    def _store_ptr(self) -> Pointer[Self.S, MutUntrackedOrigin]:
        return Pool[Self.S].get_ptr(self.store_addr)

    def _build_key(self, req: Request) raises -> CacheKey:
        """Compute the primary cache key for ``req``."""
        return derive_cache_key(
            req.method,
            String("http"),
            _request_authority(req),
            _request_path(req),
        )

    def _build_full_key(
        self, req: Request, vary_value: String
    ) raises -> CacheKey:
        """Extend the base key with the request's resolved ``Vary``-selected header values.
        """
        var pairs = _extract_vary_pairs(req.headers, vary_value)
        return derive_cache_key(
            req.method,
            String("http"),
            _request_authority(req),
            _request_path(req),
            pairs,
        )

    def _store_response(
        self, req: Request, var response: Response
    ) raises -> Response:
        """Persist a fresh response into the cache, returning the original ``Response`` value untouched.
        """
        if not _is_cacheable_method(req.method):
            return response^
        if not _is_cacheable_status(response.status):
            return response^
        var cc = _response_cache_control(response.headers)
        if cc.no_store:
            return response^
        if _has_set_cookie(response.headers):
            return response^
        # This store is shared by every client of the process, so the
        # shared-cache rules of RFC 9111 apply. Before them, Alice's
        # ``GET /me`` (Authorization, ``private, max-age=60``) was stored
        # under ``GET host/me`` and served to Bob as a HIT.
        if cc.private:
            return response^
        var vary_value = _response_vary(response.headers)
        # sec 3.5: a response to a request with Authorization is stored
        # only when the response explicitly allows a shared cache to.
        if req.headers.contains("authorization") and not (
            cc.public or Bool(cc.s_maxage) or cc.must_revalidate
        ):
            return response^
        # A Cookie-bearing request is personalised unless the response
        # says otherwise: ``public``, or a ``Vary`` that keys on Cookie.
        if (
            req.headers.contains("cookie")
            and not cc.public
            and "cookie" not in vary_value.lower()
        ):
            return response^
        var headers_copy = List[Tuple[String, String]]()
        var names_to_keep = self._user_visible_header_names(response.headers)
        for i in range(len(names_to_keep)):
            var name = names_to_keep[i]
            var v = response.headers.get(name)
            headers_copy.append((name, v))
        var body_copy = response.body.copy()
        var base_key = self._build_key(req)
        if vary_value.byte_length() == 0:
            var entry = CacheEntry(
                status=response.status,
                headers=headers_copy^,
                body=body_copy^,
                inserted_at_ms=Int64(_now_ms()),
                cache_control=cc^,
                vary=vary_value,
                date_ms=Optional[Int64](),
            )
            self._store_ptr()[].put(base_key, entry)
        else:
            var marker = CacheEntry(
                status=response.status,
                headers=List[Tuple[String, String]](),
                body=List[UInt8](),
                inserted_at_ms=Int64(_now_ms()),
                cache_control=cc.copy(),
                vary=vary_value,
                date_ms=Optional[Int64](),
            )
            self._store_ptr()[].put(base_key, marker)
            var full_key = self._build_full_key(req, vary_value)
            var entry = CacheEntry(
                status=response.status,
                headers=headers_copy^,
                body=body_copy^,
                inserted_at_ms=Int64(_now_ms()),
                cache_control=cc^,
                vary=vary_value,
                date_ms=Optional[Int64](),
            )
            self._store_ptr()[].put(full_key, entry)
        return response^

    def _user_visible_header_names(self, headers: HeaderMap) -> List[String]:
        """Return the list of header names worth snapshotting for a cached response.
        """
        var candidates = List[String]()
        candidates.append(String("Content-Type"))
        candidates.append(String("Cache-Control"))
        candidates.append(String("Vary"))
        candidates.append(String("ETag"))
        candidates.append(String("Last-Modified"))
        candidates.append(String("Content-Encoding"))
        var keep = List[String]()
        for i in range(len(candidates)):
            if headers.contains(candidates[i]):
                keep.append(candidates[i])
        return keep^

    def _build_hit_response(self, entry: CacheEntry) raises -> Response:
        """Materialise a :class:`Response` from a cached entry."""
        var resp = Response(entry.status)
        for i in range(len(entry.headers)):
            var pair = entry.headers[i]
            resp.headers.set(pair[0], pair[1])
        resp.headers.set(String("X-Cache"), String("HIT"))
        resp.body = entry.body.copy()
        return resp^

    def serve(self, req: Request) raises -> Response:
        if _is_invalidating_method(req.method):
            var resp = self.inner.serve(req).lower()
            if resp.status >= 200 and resp.status < 400:
                # RFC 9111 §4.4: invalidate the URI's cached entry
                # on a successful unsafe response. Cache keys are
                # method-qualified (§2 primary key), but
                # invalidation targets the URI regardless of
                # method, so we rebuild keys for the cacheable
                # methods (GET / HEAD) and remove each.
                var get_key = derive_cache_key(
                    String("GET"),
                    String("http"),
                    _request_authority(req),
                    _request_path(req),
                )
                var head_key = derive_cache_key(
                    String("HEAD"),
                    String("http"),
                    _request_authority(req),
                    _request_path(req),
                )
                self._store_ptr()[].remove(get_key)
                self._store_ptr()[].remove(head_key)
            return resp^
        if not _is_cacheable_method(req.method):
            return self.inner.serve(req).lower()
        var base_key = self._build_key(req)
        var base_hit = self._store_ptr()[].get(base_key)
        if base_hit:
            var base_entry = base_hit.value().copy()
            if base_entry.vary.byte_length() == 0:
                # No-Vary entry: the base entry is the cached
                # response. Check freshness and return.
                if is_fresh(
                    base_entry.cache_control,
                    base_entry.inserted_at_ms,
                    base_entry.date_ms,
                    req.headers,
                    _now_ms(),
                ):
                    return self._build_hit_response(base_entry)
            else:
                # Vary marker: re-derive the full key from the
                # stored Vary, then look up the bucket-specific
                # entry. ``Vary: *`` always misses.
                var fields = parse_vary_header(base_entry.vary)
                var has_star = False
                for i in range(len(fields)):
                    if fields[i] == String("*"):
                        has_star = True
                        break
                if not has_star:
                    var full_key = self._build_full_key(req, base_entry.vary)
                    var full_hit = self._store_ptr()[].get(full_key)
                    if full_hit:
                        var entry = full_hit.value().copy()
                        if is_fresh(
                            entry.cache_control,
                            entry.inserted_at_ms,
                            entry.date_ms,
                            req.headers,
                            _now_ms(),
                        ):
                            return self._build_hit_response(entry)
        var fresh = self.inner.serve(req).lower()
        return self._store_response(req, fresh^)
