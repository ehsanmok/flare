"""Response constructors extracted from ``flare.http.server``."""

from std.memory import unsafe_memcpy

from json import JsonWriter, Value as JsonValue
from json.reflection import serialize_json_into
from json.value.value import write_value

from ..response import Response, Status

from .write import _status_reason


@always_inline
def _string_to_bytes(s: String) -> List[UInt8]:
    """Bulk-copy a ``String``'s bytes into a freshly-allocated ``List[UInt8]``.
    """
    var n = s.byte_length()
    var body_bytes = List[UInt8]()
    if n == 0:
        return body_bytes^
    body_bytes.resize(unsafe_uninit_length=n)
    var src = s.as_bytes()
    unsafe_memcpy(dest=body_bytes.unsafe_ptr(), src=src.unsafe_ptr(), count=n)
    return body_bytes^


def ok(body: String = "") -> Response:
    """Create a 200 OK response with optional text body."""
    var resp = Response(
        status=Status.OK, reason="OK", body=_string_to_bytes(body)
    )
    if body.byte_length() > 0:
        resp.headers._append_validated(
            "Content-Type", "text/plain; charset=utf-8"
        )
    return resp^


def ok_html(body: String) -> Response:
    """Create a 200 OK response with an HTML body."""
    var resp = Response(
        status=Status.OK, reason="OK", body=_string_to_bytes(body)
    )
    resp.headers._append_validated("Content-Type", "text/html; charset=utf-8")
    return resp^


def ok_json(body: String) -> Response:
    """Create a 200 OK response with a JSON body."""
    var resp = Response(
        status=Status.OK, reason="OK", body=_string_to_bytes(body)
    )
    # New empty map, constant CR/LF-free field: see ``ok``.
    resp.headers._append_validated("Content-Type", "application/json")
    return resp^


def ok_json_value(value: JsonValue, capacity: Int = 256) raises -> Response:
    """Create a 200 OK response from a typed :class:`json.Value`."""
    var w = JsonWriter(capacity=capacity)
    write_value(w, value)
    return _json_response(w^.finish())


def ok_json_of[T: AnyType](value: T, capacity: Int = 256) raises -> Response:
    """Create a 200 OK response by serialising ``value`` by reflection."""
    var w = JsonWriter(capacity=capacity)
    serialize_json_into(w, value)
    return _json_response(w^.finish())


def _json_response(var body: List[UInt8]) -> Response:
    var resp = Response(status=Status.OK, reason="OK", body=body^)
    resp.headers._append_validated("Content-Type", "application/json")
    return resp^


def bad_request(msg: String = "Bad Request") -> Response:
    """Create a 400 Bad Request response."""
    var resp = Response(
        status=Status.BAD_REQUEST,
        reason="Bad Request",
        body=_string_to_bytes(msg),
    )
    try:
        resp.headers.set("Content-Type", "text/plain")
    except:
        pass
    return resp^


def not_found(path: String = "") -> Response:
    """Create a 404 Not Found response."""
    var msg = "Not Found"
    if path.byte_length() > 0:
        msg = "Not Found: " + path
    var resp = Response(
        status=Status.NOT_FOUND,
        reason="Not Found",
        body=_string_to_bytes(msg),
    )
    try:
        resp.headers.set("Content-Type", "text/plain")
    except:
        pass
    return resp^


def unauthorized(
    msg: String = "Unauthorized", challenge: String = "Bearer"
) -> Response:
    """Create a 401 Unauthorized response."""
    var resp = Response(
        status=Status.UNAUTHORIZED,
        reason="Unauthorized",
        body=_string_to_bytes(msg),
    )
    try:
        resp.headers.set("Content-Type", "text/plain")
        if challenge.byte_length() > 0:
            resp.headers.set("WWW-Authenticate", challenge)
    except:
        pass
    return resp^


def forbidden(msg: String = "Forbidden") -> Response:
    """Create a 403 Forbidden response."""
    var resp = Response(
        status=Status.FORBIDDEN,
        reason="Forbidden",
        body=_string_to_bytes(msg),
    )
    try:
        resp.headers.set("Content-Type", "text/plain")
    except:
        pass
    return resp^


def internal_error(msg: String = "Internal Server Error") -> Response:
    """Create a 500 Internal Server Error response."""
    var resp = Response(
        status=Status.INTERNAL_SERVER_ERROR,
        reason="Internal Server Error",
        body=_string_to_bytes(msg),
    )
    try:
        resp.headers.set("Content-Type", "text/plain")
    except:
        pass
    return resp^


def redirect(url: String, status: Int = 302) -> Response:
    """Create a redirect response (302 Found by default)."""
    var resp = Response(status=status, reason=_status_reason(status))
    try:
        resp.headers.set("Location", url)
    except:
        pass
    return resp^
