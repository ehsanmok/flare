"""HTTP response type."""

from std.collections import Optional
from std.memory import Pointer, unsafe_memcpy

from json import loads, Value
from .body import Body, ChunkSource, InlineBody
from .cancel import Cancel
from .headers import HeaderMap
from .cookie import Cookie, CookieJar, parse_set_cookie_header
from .error import HttpError
from ._pending_box import PendingBox
from .proto.utf8 import utf8_lossy_string
from .response_stream import ChunkSourceBox


def _default_reason(status: Int) -> String:
    """Standard HTTP reason phrase for common status codes."""
    if status == 200:
        return String("OK")
    if status == 201:
        return String("Created")
    if status == 202:
        return String("Accepted")
    if status == 204:
        return String("No Content")
    if status == 206:
        return String("Partial Content")
    if status == 301:
        return String("Moved Permanently")
    if status == 302:
        return String("Found")
    if status == 304:
        return String("Not Modified")
    if status == 307:
        return String("Temporary Redirect")
    if status == 308:
        return String("Permanent Redirect")
    if status == 400:
        return String("Bad Request")
    if status == 401:
        return String("Unauthorized")
    if status == 403:
        return String("Forbidden")
    if status == 404:
        return String("Not Found")
    if status == 405:
        return String("Method Not Allowed")
    if status == 409:
        return String("Conflict")
    if status == 413:
        return String("Content Too Large")
    if status == 415:
        return String("Unsupported Media Type")
    if status == 422:
        return String("Unprocessable Content")
    if status == 429:
        return String("Too Many Requests")
    if status == 500:
        return String("Internal Server Error")
    if status == 502:
        return String("Bad Gateway")
    if status == 503:
        return String("Service Unavailable")
    if status == 504:
        return String("Gateway Timeout")
    return String("")


struct Status:
    """Common HTTP status code constants (RFC 7231 §6)."""

    comptime OK: Int = 200
    comptime CREATED: Int = 201
    comptime ACCEPTED: Int = 202
    comptime NO_CONTENT: Int = 204

    comptime MOVED_PERMANENTLY: Int = 301
    comptime FOUND: Int = 302
    comptime NOT_MODIFIED: Int = 304
    comptime TEMPORARY_REDIRECT: Int = 307
    comptime PERMANENT_REDIRECT: Int = 308

    comptime BAD_REQUEST: Int = 400
    comptime UNAUTHORIZED: Int = 401
    comptime FORBIDDEN: Int = 403
    comptime NOT_FOUND: Int = 404
    comptime METHOD_NOT_ALLOWED: Int = 405
    comptime REQUEST_TIMEOUT: Int = 408
    comptime CONTENT_TOO_LARGE: Int = 413
    comptime URI_TOO_LONG: Int = 414
    comptime HEADER_FIELDS_TOO_LARGE: Int = 431

    comptime INTERNAL_SERVER_ERROR: Int = 500
    comptime BAD_GATEWAY: Int = 502
    comptime SERVICE_UNAVAILABLE: Int = 503
    comptime GATEWAY_TIMEOUT: Int = 504


comptime _SharedBodyDropFn = def(Int) thin abi("C") -> None


struct _SharedBody(Movable):
    """Internal refcounted read-only body slice (e.g. cached static file)."""

    var ptr: Int
    var length: Int
    var blob: Int
    var drop_fn: Optional[_SharedBodyDropFn]

    @always_inline
    def __init__(out self):
        self.ptr = 0
        self.length = 0
        self.blob = 0
        self.drop_fn = None

    @always_inline
    def __init__(
        out self,
        ptr: Int,
        length: Int,
        blob: Int,
        drop_fn: _SharedBodyDropFn,
    ):
        self.ptr = ptr
        self.length = length
        self.blob = blob
        self.drop_fn = drop_fn

    @always_inline
    def clear(mut self):
        if self.blob != 0:
            if self.drop_fn:
                self.drop_fn.value()(self.blob)
            self.blob = 0
        self.ptr = 0
        self.length = 0

    @always_inline
    def __deinit__(deinit self):
        if self.blob != 0:
            if self.drop_fn:
                self.drop_fn.value()(self.blob)


comptime _RESPONSE_INLINE_CAP: Int = 64


struct ResponseImpl[B: Body = InlineBody](Movable):
    """An HTTP/1.1 response, parameterised by its authoring body type ``B``."""

    var status: Int
    var reason: String
    var headers: HeaderMap
    var body: List[UInt8]
    var version: String
    var trailers: HeaderMap
    var body_stream: Optional[ChunkSourceBox]
    var deferred: PendingBox
    var _shared_body: _SharedBody
    var _inline_body: Array[UInt8, _RESPONSE_INLINE_CAP]
    var _inline_len: Int

    def __init__(
        out self,
        status: Int,
        var reason: String = "",
        var body: List[UInt8] = List[UInt8](),
        var version: String = "HTTP/1.1",
    ):
        self.status = status
        self.reason = reason^
        self.headers = HeaderMap()
        self.body = body^
        self.version = version^
        self.trailers = HeaderMap()
        self.body_stream = Optional[ChunkSourceBox]()
        self.deferred = PendingBox()
        self._shared_body = _SharedBody()
        self._inline_body = Array[UInt8, _RESPONSE_INLINE_CAP](
            uninitialized=True
        )
        self._inline_len = 0

    def reset(mut self, status: Int = 200, var reason: String = ""):
        """Recycle this ``Response`` in place for the next request on a keep-alive connection.
        """
        self.status = status
        self.reason = reason^
        self.body.clear()
        self._shared_body.clear()
        self._inline_len = 0
        self.body_stream = Optional[ChunkSourceBox]()
        self.deferred = PendingBox()
        self.headers.clear()
        self.trailers.clear()

    @always_inline
    def _set_shared_body(
        mut self,
        ptr: Int,
        length: Int,
        blob: Int,
        drop_fn: _SharedBodyDropFn,
    ):
        """Attach a refcounted read-only body slice (clears any prior shared slice).
        """
        self._shared_body.clear()
        self._inline_len = 0
        self.body.clear()
        self._shared_body = _SharedBody(ptr, length, blob, drop_fn)

    @always_inline
    def _clear_shared_body(mut self):
        """Release any attached refcounted shared body slice."""
        self._shared_body.clear()

    @always_inline
    def _set_inline_bytes(mut self, data: Span[UInt8, _]):
        """Store up to 64 body bytes inline on the stack (zero heap alloc)."""
        var n = len(data)
        self._shared_body.clear()
        if n <= _RESPONSE_INLINE_CAP:
            self.body.clear()
            if n > 0:
                unsafe_memcpy(
                    dest=self._inline_body.unsafe_ptr(),
                    src=data.unsafe_ptr(),
                    count=n,
                )
            self._inline_len = n
        else:
            self._inline_len = 0
            self.body = List[UInt8](capacity=n)
            self.body.resize(unsafe_uninit_length=n)
            unsafe_memcpy(
                dest=self.body.unsafe_ptr(),
                src=data.unsafe_ptr(),
                count=n,
            )

    @staticmethod
    def empty(status: Int) -> ResponseImpl[InlineBody]:
        """Empty response with ``status`` and standard HTTP reason phrase."""
        return ResponseImpl[InlineBody](status, _default_reason(status))

    @staticmethod
    def no_content() -> ResponseImpl[InlineBody]:
        """204 No Content response with empty body."""
        return ResponseImpl[InlineBody](204, "No Content")

    @staticmethod
    def text(body: String, status: Int = 200) -> ResponseImpl[InlineBody]:
        """``text/plain; charset=utf-8`` response with ``body``."""
        var r = ResponseImpl[InlineBody](status, _default_reason(status))
        r.headers._append_validated("Content-Type", "text/plain; charset=utf-8")
        r._set_inline_bytes(body.as_bytes())
        return r^

    @staticmethod
    def html(body: String, status: Int = 200) -> ResponseImpl[InlineBody]:
        """``text/html; charset=utf-8`` response with ``body``."""
        var r = ResponseImpl[InlineBody](status, _default_reason(status))
        r.headers._append_validated("Content-Type", "text/html; charset=utf-8")
        r._set_inline_bytes(body.as_bytes())
        return r^

    @staticmethod
    def html_bytes(
        var body: List[UInt8], status: Int = 200
    ) -> ResponseImpl[InlineBody]:
        """``text/html; charset=utf-8`` response taking ownership of ``body``.
        """
        var r = ResponseImpl[InlineBody](
            status, _default_reason(status), body=body^
        )
        r.headers._append_validated("Content-Type", "text/html; charset=utf-8")
        return r^

    @staticmethod
    def json_bytes(
        var body: List[UInt8], status: Int = 200
    ) -> ResponseImpl[InlineBody]:
        """``application/json`` response taking ownership of ``body``."""
        var r = ResponseImpl[InlineBody](
            status, _default_reason(status), body=body^
        )
        r.headers._append_validated("Content-Type", "application/json")
        return r^

    @staticmethod
    def bytes(
        var body: List[UInt8],
        content_type: String = "application/octet-stream",
        status: Int = 200,
    ) -> ResponseImpl[InlineBody]:
        """Response taking ownership of ``body`` with an explicit ``Content-Type``.
        """
        var r = ResponseImpl[InlineBody](
            status, _default_reason(status), body=body^
        )
        try:
            r.headers.set("Content-Type", content_type)
        except:
            pass
        return r^

    @staticmethod
    @always_inline
    def ok_inline_bytes(
        content_type: StaticString, data: Span[UInt8, _]
    ) -> ResponseImpl[InlineBody]:
        """200 OK with ``content_type`` and body stored inline when ``<= 64`` B.
        """
        var r = ResponseImpl[InlineBody](200, "OK")
        r.headers._append_validated("Content-Type", String(content_type))
        r._set_inline_bytes(data)
        return r^

    @staticmethod
    @always_inline
    def ok_inline_int(value: Int) -> ResponseImpl[InlineBody]:
        """200 OK ``text/plain`` formatting ``value`` directly into the inline body (0 heap allocs).
        """
        var r = ResponseImpl[InlineBody](200, "OK")
        r.headers._append_validated("Content-Type", "text/plain; charset=utf-8")
        var dst = r._inline_body.unsafe_ptr()
        if value == 0:
            dst[unsafe_offset=0] = UInt8(48)
            r._inline_len = 1
            return r^
        var neg = value < 0
        var v = UInt64(-value) if neg else UInt64(value)
        var tmp = Array[UInt8, 24](uninitialized=True)
        var n = 0
        while v > 0:
            tmp[n] = UInt8(48 + Int(v % 10))
            v //= 10
            n += 1
        var out_i = 0
        if neg:
            dst[unsafe_offset=0] = UInt8(45)
            out_i = 1
        for k in range(n):
            dst[unsafe_offset=out_i + k] = tmp[n - 1 - k]
        r._inline_len = out_i + n
        return r^

    @always_inline
    def _body_len(self) -> Int:
        """Byte length of the buffered body (owned ``body``, inline, or shared slice).
        """
        var n = len(self.body)
        if n > 0:
            return n
        if self._inline_len > 0:
            return self._inline_len
        return self._shared_body.length

    @always_inline
    def _body_ptr(self) -> Pointer[UInt8, ImmAnyOrigin]:
        """Immutable byte pointer to the buffered body."""
        if len(self.body) > 0:
            return (
                self.body.unsafe_ptr()
                .unsafe_mut_cast[False]()
                .unsafe_origin_cast[ImmAnyOrigin]()
            )
        if self._inline_len > 0:
            return (
                self._inline_body.unsafe_ptr()
                .unsafe_mut_cast[False]()
                .unsafe_origin_cast[ImmAnyOrigin]()
            )
        return Pointer[UInt8, ImmAnyOrigin](
            unsafe_from_address=self._shared_body.ptr
        )

    @always_inline
    def _body_span(self) -> Span[UInt8, ImmAnyOrigin]:
        """Read-only byte span over the buffered body."""
        return Span[UInt8, ImmAnyOrigin](
            unsafe_ptr=self._body_ptr(), length=self._body_len()
        )

    def _take_body_into_list(mut self) -> List[UInt8]:
        """Take ownership of the body as a ``List[UInt8]`` (copying only if inline/shared).
        """
        if len(self.body) > 0:
            var out = List[UInt8]()
            swap(out, self.body)
            return out^
        var n = self._body_len()
        if n == 0:
            return List[UInt8]()
        var out = List[UInt8](capacity=n)
        out.resize(unsafe_uninit_length=n)
        unsafe_memcpy(
            dest=out.unsafe_ptr(),
            src=self._body_ptr(),
            count=n,
        )
        self._inline_len = 0
        self._shared_body.clear()
        return out^

    def ok(self) -> Bool:
        """Return True if the status code is 2xx."""
        return self.status >= 200 and self.status < 300

    @always_inline
    def is_deferred(self) -> Bool:
        """True for the placeholder a handler returned from ``defer(...)``: status 0, empty body, the final response still to come.
        """
        return self.deferred.addr != 0

    def is_redirect(self) -> Bool:
        """Return True if the status code is a redirect (3xx)."""
        return self.status >= 300 and self.status < 400

    def text(self) -> String:
        """Decode the body as a UTF-8 string."""
        if self._body_len() == 0:
            return ""
        return utf8_lossy_string(self._body_span())

    def json(self) raises -> Value:
        """Parse the body as JSON and return a ``json.Value``."""
        return loads[target="cpu-simdjson"](self.text())

    def raise_for_status(self) raises:
        """Raise ``HttpError`` if the status code is not 2xx."""
        if self.status < 200 or self.status >= 300:
            raise HttpError(self.status, self.reason)

    def set_cookie(mut self, var cookie: Cookie) raises:
        """Append a ``Set-Cookie`` response header for ``cookie``."""
        var serialized = cookie.to_set_cookie_header()
        self.headers.append("Set-Cookie", serialized)

    def cookies(self) -> CookieJar:
        """Parse all ``Set-Cookie`` headers into a ``CookieJar``."""
        var jar = CookieJar()
        var values = self.headers.get_all("set-cookie")
        for v in values:
            jar.set(parse_set_cookie_header(v))
        return jar^

    def iter_bytes(self, chunk_size: Int = 8192) -> _BytesIter:
        """Return an iterator that yields the body in chunks."""
        return _BytesIter(self.body, chunk_size)

    @always_inline
    def __init__(
        out self,
        *,
        _move_status: Int,
        var _reason: String,
        var _headers: HeaderMap,
        var _body: List[UInt8],
        var _version: String,
        var _trailers: HeaderMap,
        var _body_stream: Optional[ChunkSourceBox],
        var _deferred: PendingBox,
        var _shared_body: _SharedBody,
        var _inline_body: Array[UInt8, _RESPONSE_INLINE_CAP],
        _inline_len: Int,
    ):
        self.status = _move_status
        self.reason = _reason^
        self.headers = _headers^
        self.body = _body^
        self.version = _version^
        self.trailers = _trailers^
        self.body_stream = _body_stream^
        self.deferred = _deferred^
        self._shared_body = _shared_body^
        self._inline_body = _inline_body^
        self._inline_len = _inline_len

    @always_inline
    def lower(deinit self) -> ResponseImpl[InlineBody]:
        """Erase the phantom body type, yielding the concrete ``Response`` (``ResponseImpl[InlineBody]``) that every wire driver consumes.
        """
        return ResponseImpl[InlineBody](
            _move_status=self.status,
            _reason=self.reason^,
            _headers=self.headers^,
            _body=self.body^,
            _version=self.version^,
            _trailers=self.trailers^,
            _body_stream=self.body_stream^,
            _deferred=self.deferred^,
            _shared_body=self._shared_body^,
            _inline_body=self._inline_body^,
            _inline_len=self._inline_len,
        )


comptime Response = ResponseImpl[InlineBody]


def stream_response[
    S: ChunkSource
](var source: S, status: Int = 200) raises -> Response:
    """Build a streaming ``Response`` backed by ``source`` (K1)."""
    var resp = Response(status=status)
    resp.body_stream = Optional[ChunkSourceBox](
        ChunkSourceBox.create[S](source^)
    )
    return resp^


struct _BodyChunkSource[B: Body](ChunkSource, Movable):
    """Adapts a ``Body`` to the ``ChunkSource`` box so an open-ended body can ride the existing ``Response.body_stream`` streaming path.
    """

    var body: Self.B

    def __init__(out self, var body: Self.B):
        self.body = body^

    def next(mut self, cancel: Cancel) raises -> Optional[List[UInt8]]:
        return self.body.next_chunk(cancel)


def response_from_body[
    B: Body
](var body: B, status: Int = 200, var reason: String = "") raises -> Response:
    """Build a concrete ``Response`` from any ``Body`` impl (opt-in ``Response[B]`` ergonomics).
    """
    if body.content_length():
        var cancel = Cancel.never()
        var bytes = List[UInt8]()
        while True:
            var c = body.next_chunk(cancel)
            if not c:
                break
            var cb = c.value().copy()
            for i in range(len(cb)):
                bytes.append(cb[i])
        return Response(status=status, reason=reason^, body=bytes^)
    var resp = stream_response[_BodyChunkSource[B]](
        _BodyChunkSource[B](body^), status
    )
    resp.reason = reason^
    return resp^


struct _BytesIter(Iterator, Movable):
    """Iterator that yields body bytes in fixed-size chunks."""

    comptime Element = List[UInt8]

    var _body: List[UInt8]
    var _chunk_size: Int
    var _pos: Int

    def __init__(out self, body: List[UInt8], chunk_size: Int):
        self._body = body.copy()
        self._chunk_size = chunk_size if chunk_size > 0 else 8192
        self._pos = 0

    def __iter__(var self) -> _BytesIter:
        """Return ``self`` as the iterator (consumed)."""
        return self^

    def __next__(mut self) raises StopIteration -> List[UInt8]:
        """Return the next chunk of up to ``chunk_size`` bytes."""
        var n = len(self._body)
        if self._pos >= n:
            raise StopIteration()
        var end = self._pos + self._chunk_size
        if end > n:
            end = n
        var chunk = List[UInt8](capacity=end - self._pos)
        for i in range(self._pos, end):
            chunk.append(self._body[i])
        self._pos = end
        return chunk^

    def __has_next__(self) -> Bool:
        """Return ``True`` while there are unread bytes."""
        return self._pos < len(self._body)
