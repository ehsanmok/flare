"""HTTP request type."""

from std.collections import Dict, Optional
from std.collections.span import Span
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


def _parse_strict_int(b: Span[UInt8, _]) -> Optional[Int]:
    """Parse an optional leading ``-`` + 1..18 ASCII digits, or ``None``."""
    var n = len(b)
    if n == 0:
        return Optional[Int]()
    var start = 0
    var neg = False
    if b[0] == UInt8(45):  # '-'
        neg = True
        start = 1
    var digits = n - start
    if digits <= 0 or digits > 18:
        return Optional[Int]()
    var acc: Int = 0
    for i in range(start, n):
        var c = Int(b[i])
        if c < 48 or c > 57:
            return Optional[Int]()
        acc = acc * 10 + (c - 48)
    return Optional[Int](-acc if neg else acc)


def _is_valid_utf8(b: Span[UInt8, _]) -> Bool:
    """Validate strict RFC 3629 UTF-8 (rejects overlongs, surrogates, > U+10FFFF).
    """
    var n = len(b)
    var i = 0
    while i < n:
        var c = Int(b[i])
        if c < 0x80:
            i += 1
        elif c >= 0xC2 and c <= 0xDF:
            if i + 1 >= n or (Int(b[i + 1]) & 0xC0) != 0x80:
                return False
            i += 2
        elif c == 0xE0:
            if (
                i + 2 >= n
                or Int(b[i + 1]) < 0xA0
                or Int(b[i + 1]) > 0xBF
                or (Int(b[i + 2]) & 0xC0) != 0x80
            ):
                return False
            i += 3
        elif (c >= 0xE1 and c <= 0xEC) or (c >= 0xEE and c <= 0xEF):
            if (
                i + 2 >= n
                or (Int(b[i + 1]) & 0xC0) != 0x80
                or (Int(b[i + 2]) & 0xC0) != 0x80
            ):
                return False
            i += 3
        elif c == 0xED:
            if (
                i + 2 >= n
                or Int(b[i + 1]) < 0x80
                or Int(b[i + 1]) > 0x9F
                or (Int(b[i + 2]) & 0xC0) != 0x80
            ):
                return False
            i += 3
        elif c == 0xF0:
            if (
                i + 3 >= n
                or Int(b[i + 1]) < 0x90
                or Int(b[i + 1]) > 0xBF
                or (Int(b[i + 2]) & 0xC0) != 0x80
                or (Int(b[i + 3]) & 0xC0) != 0x80
            ):
                return False
            i += 4
        elif c >= 0xF1 and c <= 0xF3:
            if (
                i + 3 >= n
                or (Int(b[i + 1]) & 0xC0) != 0x80
                or (Int(b[i + 2]) & 0xC0) != 0x80
                or (Int(b[i + 3]) & 0xC0) != 0x80
            ):
                return False
            i += 4
        elif c == 0xF4:
            if (
                i + 3 >= n
                or Int(b[i + 1]) < 0x80
                or Int(b[i + 1]) > 0x8F
                or (Int(b[i + 2]) & 0xC0) != 0x80
                or (Int(b[i + 3]) & 0xC0) != 0x80
            ):
                return False
            i += 4
        else:
            return False
    return True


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
    """An HTTP/1.1 request."""

    var method: String
    var url: String
    var headers: HeaderMap
    var body: List[UInt8]
    var trailers: HeaderMap
    var body_pipe: Optional[ArcPointer[BodyPipe]]
    var version: String
    var peer: SocketAddr
    var expose_errors: Bool
    var _params: Optional[Pointer[Dict[String, String], MutUntrackedOrigin]]
    var _h1_no_connection: Bool
    var _h1_no_upgrade: Bool

    def __init__(
        out self,
        var method: String,
        var url: String,
        var body: List[UInt8] = List[UInt8](),
        var version: String = "HTTP/1.1",
        peer: SocketAddr = SocketAddr(IpAddr("127.0.0.1", False), UInt16(0)),
        expose_errors: Bool = False,
    ):
        """Create a new HTTP request."""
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

    @always_inline
    def reset(mut self, peer: SocketAddr, expose_errors: Bool):
        """Recycle this ``Request`` in place for the next keep-alive request."""
        self.headers.clear()
        if self.body.capacity() > 16384:
            self.body = List[UInt8]()
        else:
            self.body.clear()
        self.trailers.clear()
        self.body_pipe = None
        if self._params:
            self._params.value()[].clear()
        self.peer = peer
        self.expose_errors = expose_errors
        self._h1_no_connection = False
        self._h1_no_upgrade = False

    @always_inline
    def _reset_keepalive_fast(mut self, expose_errors: Bool):
        """Recycle ``self`` inside a connection batch without re-copying ``peer``.
        """
        self.headers.clear()
        if len(self.body) > 0:
            if self.body.capacity() > 16384:
                self.body = List[UInt8]()
            else:
                self.body.clear()
        if self.trailers.len() > 0:
            self.trailers.clear()
        if self.body_pipe:
            self.body_pipe = None
        if self._params:
            self._params.value()[].clear()
        self.expose_errors = expose_errors
        self._h1_no_connection = False
        self._h1_no_upgrade = False

    @staticmethod
    def test_get(url: String) -> Request:
        """Construct a GET request for cookbook examples and unit tests."""
        return Request(method=Method.GET, url=url)

    @staticmethod
    def test_post(
        url: String,
        body: String,
        content_type: String = "application/octet-stream",
    ) raises -> Request:
        """Construct a POST request with a string body."""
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
        """
        if not self._params:
            var ptr = alloc(
                Layout[Dict[String, String]](length=1)
            ).unsafe_leak()
            ptr.unsafe_write(Dict[String, String]())
            self._params = ptr
        return self._params.value()[]

    def param(self, name: String) raises -> String:
        """Return path param ``name``. Raises ``Error`` if missing."""
        if not self._params:
            raise Error("path param not found: " + name)
        return self._params.value()[][name]

    def has_param(self, name: String) -> Bool:
        """Return True if path param ``name`` is set (no allocation)."""
        if not self._params:
            return False
        return name in self._params.value()[]

    def param_opt(self, name: String) -> Optional[String]:
        """Return path param ``name`` as ``Optional[String]`` (``None`` on miss).
        """
        if not self.has_param(name):
            return Optional[String]()
        try:
            return Optional[String](self._params.value()[][name])
        except:
            return Optional[String]()

    def param_or(self, name: String, default: String = "") -> String:
        """Return path param ``name``, or ``default`` when absent."""
        var v = self.param_opt(name)
        return v.value() if v else default

    def param_int(self, name: String) -> Optional[Int]:
        """Parse path param ``name`` as a base-10 integer, or ``None`` if absent or invalid.
        """
        var v = self.param_opt(name)
        if not v:
            return Optional[Int]()
        return _parse_strict_int(v.value().as_bytes())

    def path(self) -> StringSpan[origin_of(self.url)]:
        """Zero-copy path component of ``self.url`` (before ``?`` or ``#``)."""
        var b = self.url.as_bytes()
        var end = len(b)
        for i in range(end):
            var c = b[i]
            if c == UInt8(63) or c == UInt8(35):  # '?' or '#'
                end = i
                break
        return StringSpan(
            unsafe_from_utf8=b[0:end].unsafe_origin_cast[origin_of(self.url)]()
        )

    def query_string(self) -> StringSpan[origin_of(self.url)]:
        """Zero-copy raw query string (between ``?`` and ``#``), or empty if absent.
        """
        var b = self.url.as_bytes()
        var n = len(b)
        var start = -1
        for i in range(n):
            if b[i] == UInt8(63):  # '?'
                start = i + 1
                break
        if start < 0:
            return StringSpan(
                unsafe_from_utf8=b[0:0].unsafe_origin_cast[
                    origin_of(self.url)
                ]()
            )
        var end = n
        for i in range(start, n):
            if b[i] == UInt8(35):  # '#'
                end = i
                break
        return StringSpan(
            unsafe_from_utf8=b[start:end].unsafe_origin_cast[
                origin_of(self.url)
            ]()
        )

    def query_param(self, name: String) -> String:
        """Return the first query-string value for ``name``, or ``""``."""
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
        """Return query param ``name`` as ``Optional[String]`` (``None`` when the key is absent; ``Optional("")`` for a present-empty value).
        """
        if not self.has_query_param(name):
            return Optional[String]()
        return Optional[String](self.query_param(name))

    def query_param_or(self, name: String, default: String) -> String:
        """Return query param ``name``, or ``default`` when the key is absent (unlike ``query_param``'s bare ``""``, which cannot tell
        """
        if not self.has_query_param(name):
            return default
        return self.query_param(name)

    def query_int(self, name: String) -> Optional[Int]:
        """Parse query param ``name`` as a base-10 integer, or ``None`` if absent or invalid.
        """
        if not self.has_query_param(name):
            return Optional[Int]()
        var val = self.query_param(name)
        return _parse_strict_int(val.as_bytes())

    def query_int_or(self, name: String, default: Int) -> Int:
        """Parse query param ``name`` as a base-10 integer, or return ``default``.
        """
        var v = self.query_int(name)
        return v.value() if v else default

    def body_span(self) -> Span[UInt8, origin_of(self.body)]:
        """Zero-copy read-only byte span over ``self.body``."""
        return Span(self.body).unsafe_origin_cast[origin_of(self.body)]()

    def body_utf8(self) raises -> StringSpan[origin_of(self.body)]:
        """Zero-copy strictly validated RFC 3629 UTF-8 view over ``self.body``.
        Raises ``Error`` if the body contains any invalid UTF-8 byte sequence.
        """
        var sp = self.body_span()
        if not _is_valid_utf8(sp):
            raise Error("Request.body_utf8: invalid UTF-8 sequence")
        return StringSpan(unsafe_from_utf8=sp)

    def text_strict(self) raises -> String:
        """Decode ``self.body`` as strictly valid RFC 3629 UTF-8, raising on invalid bytes.
        """
        return String(self.body_utf8())

    def body_stream(self) raises -> Optional[ChunkSourceBox]:
        """The body as a source that yields it as it arrives, or ``None`` when the body is already whole in :attr:`body`.
        """
        if not self.body_pipe:
            return None
        return ChunkSourceBox.create(BodyPipeSource(self.body_pipe.value()))

    def text(self) -> String:
        """Decode the request body as a UTF-8 string."""
        if len(self.body) == 0:
            return ""
        return utf8_lossy_string(Span[UInt8, _](self.body))

    def json(self) raises -> Value:
        """Parse the request body as JSON."""
        return loads[target="cpu-simdjson"](self.text())

    def content_length(self) -> Int:
        """Return the Content-Length header value, or 0 if absent or not a plain decimal of at most 18 digits.
        """
        var cl = self.headers.get("content-length")
        if cl.byte_length() == 0:
            return 0
        var n = parse_content_length(cl)
        return n if n > 0 else 0

    def cookies(self) -> CookieJar:
        """Parse the ``Cookie`` request header(s) into a ``CookieJar``."""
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
        """Return cookie ``name`` as ``Optional[String]`` (``None`` on miss)."""
        var values = self.headers.get_all("cookie")
        for v in values:
            var parsed = parse_cookie_header(v)
            for c in parsed:
                if c.name == name:
                    return Optional[String](c.value)
        return Optional[String]()

    def cookie_or(self, name: String, default: String) -> String:
        """Return cookie ``name``, or ``default`` when absent."""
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
    """A copy of ``req`` addressed to ``url``, carrying its path params, for a handler that gets params added to them.
    """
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
