"""HTTP request type."""

from std.collections import Dict, Optional
from std.memory import Layout, Pointer, alloc
from json import loads, Value
from std.memory import ArcPointer

from .headers import HeaderMap
from .request_body import BodyPipe, BodyPipeSource
from .response_stream import ChunkSourceBox
from .cookie import Cookie, CookieJar, parse_cookie_header
from .proto.ascii import ascii_unchecked_string
from .proto.utf8 import utf8_lossy_string
from ._scan import parse_content_length
from ..net import IpAddr, SocketAddr


struct Method:
    """HTTP request method string constants (RFC 7231 §4)."""

    comptime GET: String = "GET"
    comptime POST: String = "POST"
    comptime PUT: String = "PUT"
    comptime PATCH: String = "PATCH"
    comptime DELETE: String = "DELETE"
    comptime HEAD: String = "HEAD"
    comptime OPTIONS: String = "OPTIONS"
    comptime CONNECT: String = "CONNECT"
    comptime TRACE: String = "TRACE"


struct Request(Movable):
    """An HTTP/1.1 request.

    Fields:
        method: HTTP method string (use ``Method.*`` constants).
        url: Request target (path + query), e.g. ``"/items?page=1"``.
        headers: Request headers (owned ``HeaderMap``).
        body: Request body bytes (empty for GET/HEAD).
        version: HTTP version string (default ``"HTTP/1.1"``).
        peer: Kernel-reported peer address. Populated by
                 the reactor at accept time from ``TcpStream.peer_addr()``.
                 Direct ``Request`` constructions (tests, the client side)
                 default to ``SocketAddr.localhost(0)`` so the field is
                 always observable without having to special-case "did the
                 reactor populate it." Note: this is the *kernel's* view
                 of the peer; flare does not interpret ``X-Forwarded-For``,
                 ``Forwarded:``, or PROXY-protocol metadata.
        expose_errors: When ``True``, 4xx / 5xx responses generated from
                 a raised ``Error`` may include the verbatim message in
                 their body — useful in local dev. **Default ``False``**
                 so production servers send a fixed status reason and
                 log the message (with any user-controlled bytes) to
                 stderr rather than echoing it back. Carried on the
                 request because flare is shared-nothing thread-per-core
                 and the policy is set per-server (per-``ServerConfig``);
                 the reactor copies ``ServerConfig.expose_error_messages``
                 onto every parsed ``Request`` and ``_bad_request_from_error``
                 reads it.

    Path parameters extracted by ``Router`` live on a private field that
    is lazily allocated on the first ``Router`` match. Handlers that
    never go through a ``Router`` (the plaintext bench, pure static
    handlers) therefore pay zero allocation cost per request. Access
    params via ``req.params()`` or the convenience ``req.param(name)``
    / ``req.has_param(name)`` helpers.

    This type is ``Movable`` (owns the header map and body) but not
    ``Copyable`` to avoid accidental deep copies.

    Example:
        ```mojo
        var req = Request(method=Method.POST, url="http://api.example.com/items")
        req.headers.set("Content-Type", "application/json")
        req.body = '{"name":"flare"}'.as_bytes()
        ```
    """

    var method: String
    var url: String
    var headers: HeaderMap
    var body: List[UInt8]
    var trailers: HeaderMap
    """Trailer fields sent after the body (RFC 9110 sec 6.5); fields that
    may not appear in a trailer are dropped."""
    var body_pipe: Optional[ArcPointer[BodyPipe]]
    """Set when the body is still arriving (HTTP/3 with
    ``Http3Config.stream_request_bodies``): read it with
    :meth:`body_stream`; :attr:`body` holds nothing then."""
    var version: String
    var peer: SocketAddr
    """Kernel-reported peer ``SocketAddr``. See struct docstring."""
    var expose_errors: Bool
    """Whether 4xx / 5xx responses may echo raised ``Error`` messages.
    Default False; the reactor copies
    ``ServerConfig.expose_error_messages`` onto every parsed request.
    See struct docstring."""
    var _params: Optional[Pointer[Dict[String, String], MutUntrackedOrigin]]
    """Lazily-allocated path-params table. ``None`` by default; ``Router``
    allocates the underlying ``Dict`` on the first path-parameter
    extraction via ``params_mut()``. The plaintext-bench fast path
    therefore pays zero ``Dict`` allocation / move cost per request,
    which closes the ~3% gap to the baseline (``Dict()`` was
    measured to cost that much per request on TFB plaintext).

    Owned by this ``Request`` — the destructor frees the ``Dict`` and
    the allocation if present. Users should access params via
    ``params()`` / ``param()`` / ``has_param()``, never through the
    raw pointer.

    Modeled as ``Optional[Pointer[...]]`` (pointers are non-null
    by design; nullable storage uses ``Optional`` with the null
    address as the niche value)."""
    var _h1_no_connection: Bool
    """Set by the HTTP/1.1 parser when it stored no ``Connection``
    field, so the reactor can skip that lookup. ``False`` means unknown."""
    var _h1_no_upgrade: Bool
    """As ``_h1_no_connection``, for ``Upgrade``."""

    def __init__(
        out self,
        var method: String,
        var url: String,
        var body: List[UInt8] = List[UInt8](),
        var version: String = "HTTP/1.1",
        peer: SocketAddr = SocketAddr(IpAddr("127.0.0.1", False), UInt16(0)),
        expose_errors: Bool = False,
    ):
        """Create a new HTTP request.

        Args:
            method: HTTP method string.
            url: Full URL or request target.
            body: Request body bytes; empty by default. Pass an owned
                list with ``^`` to move it in without a copy.
            version: HTTP version; ``"HTTP/1.1"`` by default.
            peer: Peer ``SocketAddr``; defaults to ``127.0.0.1:0``
                           for direct constructions. The reactor passes
                           the kernel-reported peer captured at accept
                           time.
            expose_errors: Whether handler / extractor error messages
                           may flow into the response body. Default
                           ``False`` (production-safe). The reactor
                           copies this from
                           ``ServerConfig.expose_error_messages``.
        """
        self.method = method^
        self.url = url^
        self.headers = HeaderMap()
        self.body = body^
        self.trailers = HeaderMap()
        self.body_pipe = None
        self.version = version^
        self.peer = peer
        self.expose_errors = expose_errors
        self._params = None
        self._h1_no_connection = False
        self._h1_no_upgrade = False

    def __deinit__(deinit self):
        if self._params:
            var p = self._params.value()
            p.unsafe_deinit_pointee()
            p.unsafe_free()

    @staticmethod
    def test_get(url: String) -> Request:
        """Construct a GET request for cookbook examples and unit tests.

        Equivalent to ``Request(method=Method.GET, url=url)`` but
        spells the intent without re-stating the keyword arg trio.
        Defaults: empty body, ``HTTP/1.1``, ``127.0.0.1:0`` peer,
        ``expose_errors=False``, no TLS info.

        Args:
            url: Request target (path + optional query string).

        Returns:
            A ready-to-route GET request.
        """
        return Request(method=Method.GET, url=url)

    @staticmethod
    def test_post(
        url: String,
        body: String,
        content_type: String = "application/octet-stream",
    ) raises -> Request:
        """Construct a POST request with a string body.

        Convenience factory for cookbook examples and unit tests
        that want to drive an extractor / handler with a synthetic
        body without writing the
        ``Request(method="POST", url=url, version="HTTP/1.1")`` +
        per-byte ``body.append(...)`` loop the synthetic-request
        shape used to require.

        Args:
            url: Request target (path + optional query string).
            body: Body bytes as a UTF-8 ``String``. Empty string
                is fine.
            content_type: Value for the ``Content-Type`` header.
                Defaults to ``"application/octet-stream"``; pass
                ``"application/json"`` for JSON bodies and
                ``"application/x-www-form-urlencoded"`` for form
                bodies.

        Returns:
            A ready-to-route POST request with the body bytes
            and a ``Content-Type`` header.
        """
        var body_bytes = List[UInt8]()
        var bb = body.as_bytes()
        for i in range(len(bb)):
            body_bytes.append(bb[i])
        var req = Request(method=Method.POST, url=url, body=body_bytes^)
        req.headers.set("Content-Type", content_type)
        return req^

    def has_params(self) -> Bool:
        """Return True if a ``Router`` populated this request's path params."""
        return Bool(self._params)

    def params_mut(mut self) -> ref[self._params] Dict[String, String]:
        """Lazily allocate and return a mutable reference to the path-params dict.

        ``Router`` calls this when it captures path parameters on a
        matched route. Tests and examples can call it to construct a
        ``Request`` with synthetic path params without going through a
        Router (e.g. when unit-testing a handler that reads
        ``req.param("id")``). The underlying ``Dict`` is allocated on
        first call, so requests that never see a Router pay zero
        allocation cost.

        Production handlers should not call this — Router owns
        param-population on the request path, and writing through this
        accessor mid-request would be surprising. It's public only so
        the test surface doesn't have to reach for an underscored
        name.
        """
        if not self._params:
            # Use Mojo's native allocator (``std.memory.alloc`` returns a
            # ``MutUntrackedOrigin``-tagged pointer) rather than libc
            # ``malloc``/``free`` via FFI: ``external_call["free", ...]``
            # conflicts with the stdlib's own ``free`` declaration at
            # MLIR legalization time when this module is pulled into a
            # fuzz-environment compile (mozz harness).
            var ptr = alloc(Layout[Dict[String, String]](count=1)).unsafe_leak()
            ptr.unsafe_write(Dict[String, String]())
            self._params = ptr
        return self._params.value()[]

    def param(self, name: String) raises -> String:
        """Return path param ``name``. Raises ``Error`` if missing.

        Equivalent to ``req.params()[name]`` but does not allocate an
        empty ``Dict`` when no params are present (raises immediately
        instead).
        """
        if not self._params:
            raise Error("path param not found: " + name)
        return self._params.value()[][name]

    def has_param(self, name: String) -> Bool:
        """Return True if path param ``name`` is set (no allocation)."""
        if not self._params:
            return False
        return name in self._params.value()[]

    def param_opt(self, name: String) raises -> Optional[String]:
        """Return path param ``name`` as ``Optional[String]`` (``None`` on
        miss).

        Uniform miss-behavior matrix -- every request-value source
        (path param / query param / cookie) offers the same three
        accessors:

        - base (``param`` / ``query_param`` / ``cookie``): the
          domain-appropriate default. ``param`` **raises** because a
          missing path param is a routing/programming error, not client
          input; ``query_param`` / ``cookie`` return ``""`` because
          those are genuinely optional client input.
        - ``*_opt`` -> ``Optional[String]``: ``None`` on absent,
          ``Optional("")`` on present-empty (distinguishes the two).
        - ``*_or(name, default)`` -> ``String``: ``default`` on absent.

        Pick ``*_opt`` for uniform absence handling regardless of source.
        """
        if not self.has_param(name):
            return Optional[String]()
        return Optional[String](self.param(name))

    def param_or(self, name: String, default: String = "") raises -> String:
        """Return path param ``name``, or ``default`` when absent.

        The non-raising convenience form of ``param`` (see ``param_opt``
        for the full uniform-accessor matrix)."""
        var v = self.param_opt(name)
        return v.value() if v else default

    def query_param(self, name: String) -> String:
        """Return the first query-string value for ``name``, or ``""``.

        Scans the URL's query string (the substring after ``?``, stopping
        at ``#``) for ``name=value`` pairs separated by ``&``. Case-sensitive
        key match. Does not percent-decode; callers should decode if they
        expect encoded bytes. Allocation-free on requests that have no
        query string (fast path checks for ``?`` in the URL first).

        Args:
            name: Query parameter name.

        Returns:
            The first value for ``name``, or an empty string if absent.
        """
        var n = self.url.byte_length()
        var p = self.url.unsafe_ptr()
        var q = -1
        for i in range(n):
            if p[unsafe_offset=i] == 63:  # '?'
                q = i + 1
                break
        if q < 0:
            return ""
        # Strip fragment.
        var end = n
        for i in range(q, n):
            if p[unsafe_offset=i] == 35:  # '#'
                end = i
                break
        var key_n = name.byte_length()
        var kp = name.unsafe_ptr()
        var cursor = q
        while cursor < end:
            # Find end of this pair.
            var pair_end = end
            for i in range(cursor, end):
                if p[unsafe_offset=i] == 38:  # '&'
                    pair_end = i
                    break
            # Find '=' within the pair.
            var eq = pair_end
            for i in range(cursor, pair_end):
                if p[unsafe_offset=i] == 61:  # '='
                    eq = i
                    break
            var this_key_n = eq - cursor
            if this_key_n == key_n:
                var matched = True
                for j in range(key_n):
                    if p[unsafe_offset=cursor + j] != kp[unsafe_offset=j]:
                        matched = False
                        break
                if matched:
                    if eq < pair_end:
                        return ascii_unchecked_string(
                            self.url.as_bytes()[eq + 1 : pair_end]
                        )
                    return ""
            cursor = pair_end + 1
        return ""

    def has_query_param(self, name: String) -> Bool:
        """Return True if query parameter ``name`` is present (even if empty).

        Args:
            name: Query parameter name.

        Returns:
            True if the key is present in the URL's query string.
        """
        var n = self.url.byte_length()
        var p = self.url.unsafe_ptr()
        var q = -1
        for i in range(n):
            if p[unsafe_offset=i] == 63:  # '?'
                q = i + 1
                break
        if q < 0:
            return False
        var end = n
        for i in range(q, n):
            if p[unsafe_offset=i] == 35:  # '#'
                end = i
                break
        var key_n = name.byte_length()
        var kp = name.unsafe_ptr()
        var cursor = q
        while cursor < end:
            var pair_end = end
            for i in range(cursor, end):
                if p[unsafe_offset=i] == 38:
                    pair_end = i
                    break
            var eq = pair_end
            for i in range(cursor, pair_end):
                if p[unsafe_offset=i] == 61:
                    eq = i
                    break
            var this_key_n = eq - cursor
            if this_key_n == key_n:
                var matched = True
                for j in range(key_n):
                    if p[unsafe_offset=cursor + j] != kp[unsafe_offset=j]:
                        matched = False
                        break
                if matched:
                    return True
            cursor = pair_end + 1
        return False

    def query_param_opt(self, name: String) -> Optional[String]:
        """Return query param ``name`` as ``Optional[String]`` (``None`` when
        the key is absent; ``Optional("")`` for a present-empty value).

        Companion to ``param_opt`` / ``cookie_opt`` for uniform miss
        semantics.
        """
        if not self.has_query_param(name):
            return Optional[String]()
        return Optional[String](self.query_param(name))

    def query_param_or(self, name: String, default: String) -> String:
        """Return query param ``name``, or ``default`` when the key is
        absent (unlike ``query_param``'s bare ``""``, which cannot tell
        absent from present-empty). Uniform with ``param_or`` /
        ``cookie_or``."""
        if not self.has_query_param(name):
            return default
        return self.query_param(name)

    def body_stream(self) raises -> Optional[ChunkSourceBox]:
        """The body as a source that yields it as it arrives, or ``None``
        when the body is already whole in :attr:`body`. Set it as a
        response's ``body_stream`` to stream the upload back out."""
        if not self.body_pipe:
            return None
        return ChunkSourceBox.create(BodyPipeSource(self.body_pipe.value()))

    def text(self) -> String:
        """Decode the request body as a UTF-8 string.

        Invalid UTF-8 sequences are replaced with the Unicode
        replacement character; the body comes from the client, so this
        never raises on malformed input.

        Returns:
            The body decoded as a ``String``. Empty string if body is empty.
        """
        if len(self.body) == 0:
            return ""
        return utf8_lossy_string(Span[UInt8, _](self.body))

    def json(self) raises -> Value:
        """Parse the request body as JSON.

        Returns:
            A ``json.Value`` representing the parsed JSON document.

        Raises:
            Error: If the body is not valid JSON.
        """
        return loads[target="cpu-simdjson"](self.text())

    def content_length(self) -> Int:
        """Return the Content-Length header value, or 0 if absent or not
        a plain decimal of at most 18 digits."""
        var cl = self.headers.get("content-length")
        if cl.byte_length() == 0:
            return 0
        var n = parse_content_length(cl)
        return n if n > 0 else 0

    def cookies(self) -> CookieJar:
        """Parse the ``Cookie`` request header(s) into a ``CookieJar``.

        Walks every ``Cookie`` header value (multiple headers are
        legal under RFC 7230 paragraph 3.2.2) and feeds each to
        ``parse_cookie_header``. Returns an empty jar if no
        ``Cookie`` header is present.
        """
        var jar = CookieJar()
        var values = self.headers.get_all("cookie")
        if len(values) == 0:
            return jar^
        for v in values:
            var parsed = parse_cookie_header(v)
            for c in parsed:
                jar.set(c.copy())
        return jar^

    def cookie(self, name: String) -> String:
        """Return the value of cookie ``name`` from the ``Cookie`` header."""
        var values = self.headers.get_all("cookie")
        for v in values:
            var parsed = parse_cookie_header(v)
            for c in parsed:
                if c.name == name:
                    return c.value
        return ""

    def cookie_opt(self, name: String) -> Optional[String]:
        """Return cookie ``name`` as ``Optional[String]`` (``None`` on miss).

        Companion to ``param_opt`` / ``query_param_opt`` for uniform miss
        semantics across path params, query params, and cookies.
        """
        var values = self.headers.get_all("cookie")
        for v in values:
            var parsed = parse_cookie_header(v)
            for c in parsed:
                if c.name == name:
                    return Optional[String](c.value)
        return Optional[String]()

    def cookie_or(self, name: String, default: String) -> String:
        """Return cookie ``name``, or ``default`` when absent. Uniform
        with ``param_or`` / ``query_param_or``."""
        var v = self.cookie_opt(name)
        return v.value() if v else default

    def has_cookie(self, name: String) -> Bool:
        """Return ``True`` if cookie ``name`` is set on this request."""
        var values = self.headers.get_all("cookie")
        for v in values:
            var parsed = parse_cookie_header(v)
            for c in parsed:
                if c.name == name:
                    return True
        return False

    def connection_close(self) -> Bool:
        """Return True if ``Connection: close`` is set."""
        var conn = self.headers.get("connection")
        if conn.byte_length() == 0:
            return False
        var lower = String(capacity_bytes=conn.byte_length())
        for i in range(conn.byte_length()):
            var c = conn.unsafe_ptr()[unsafe_offset=i]
            if c >= 65 and c <= 90:
                lower += chr(Int(c) + 32)
            else:
                lower += chr(Int(c))
        return lower == "close"


def _child_request(req: Request, url: String) -> Request:
    """A copy of ``req`` addressed to ``url``, carrying its path params,
    for a handler that gets params added to them."""
    var child = Request(
        method=req.method,
        url=url,
        body=req.body.copy(),
        version=req.version,
        peer=req.peer,
        expose_errors=req.expose_errors,
    )
    child.headers = req.headers.copy()
    child.trailers = req.trailers.copy()
    child.body_pipe = req.body_pipe
    if req.has_params():
        for kv in req._params.value()[].items():
            child.params_mut()[kv.key] = kv.value
    return child^
