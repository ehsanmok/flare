"""Cross-module typed-error vocabulary for flare."""

from std.collections import Optional
from std.format import Writable, Writer
from std.io.file_descriptor import RawFileDescriptor


comptime HTTP_STATUS_ERROR_PREFIX: String = "HttpStatusError("
"""Shared prefix for the :struct:`HttpStatusError` wire format, used by both the renderer (:meth:`HttpStatusError.write_to`) and the parser"""


# ── ValidationError ────────────────────────────────────────────────────────


@fieldwise_init
struct ValidationError(Copyable, Writable):
    """Generic input / argument-validation failure."""

    var field: String
    var reason: String

    def write_to[W: Writer](self, mut writer: W):
        """Write ``ValidationError(field): reason`` to ``writer``."""
        writer.write("ValidationError(", self.field, "): ", self.reason)


# ── HttpStatusError ─────────────────────────────────────────────────────────


def http_reason_phrase(status: Int) -> String:
    """Canonical RFC 9110 reason phrase for the common status codes."""
    if status == 400:
        return "Bad Request"
    if status == 401:
        return "Unauthorized"
    if status == 403:
        return "Forbidden"
    if status == 404:
        return "Not Found"
    if status == 405:
        return "Method Not Allowed"
    if status == 406:
        return "Not Acceptable"
    if status == 409:
        return "Conflict"
    if status == 410:
        return "Gone"
    if status == 412:
        return "Precondition Failed"
    if status == 413:
        return "Payload Too Large"
    if status == 415:
        return "Unsupported Media Type"
    if status == 422:
        return "Unprocessable Entity"
    if status == 429:
        return "Too Many Requests"
    if status == 500:
        return "Internal Server Error"
    if status == 501:
        return "Not Implemented"
    if status == 502:
        return "Bad Gateway"
    if status == 503:
        return "Service Unavailable"
    if status == 504:
        return "Gateway Timeout"
    if status >= 500:
        return "Server Error"
    return "Client Error"


@fieldwise_init
struct HttpStatusError(Copyable, Writable):
    """An error that names the exact HTTP status a handler wants returned."""

    var status: Int
    var message: String

    def __init__(out self, status: Int):
        """Construct with the canonical reason phrase for ``status``."""
        self.status = status
        self.message = http_reason_phrase(status)

    def write_to[W: Writer](self, mut writer: W):
        """Render the defined status-error wire format ``HttpStatusError(<status>): <message>``.
        """
        writer.write(HTTP_STATUS_ERROR_PREFIX, self.status, "): ", self.message)


@fieldwise_init
struct MappedHandlerError(Copyable):
    """The (status, reason) an uncaught handler error maps to."""

    var status: Int
    var reason: String


def parse_status_error(error_str: String) -> Optional[MappedHandlerError]:
    """Decode the :struct:`HttpStatusError` wire format."""
    if not error_str.startswith(HTTP_STATUS_ERROR_PREFIX):
        return Optional[MappedHandlerError]()
    var lp = HTTP_STATUS_ERROR_PREFIX.byte_length() - 1  # index of the '('
    var rp = error_str.find(")", lp)
    if rp <= lp + 1:
        return Optional[MappedHandlerError]()
    try:
        var status = Int(String(error_str[byte = lp + 1 : rp]))
        if status < 100 or status > 599:
            return Optional[MappedHandlerError]()
        var marker = error_str.find("): ", lp)
        var message = http_reason_phrase(status)
        if marker != -1:
            message = String(error_str[byte = marker + 3 :])
        return Optional[MappedHandlerError](MappedHandlerError(status, message))
    except:
        return Optional[MappedHandlerError]()


def map_handler_error(error_str: String, expose: Bool) -> MappedHandlerError:
    """Map an uncaught handler error's rendered string to (status, reason)."""
    var mapped = parse_status_error(error_str)
    if mapped:
        return mapped.value().copy()
    if error_str.startswith("ValidationError("):
        if expose:
            return MappedHandlerError(400, error_str)
        return MappedHandlerError(400, "Bad Request")
    if expose:
        return MappedHandlerError(500, error_str)
    return MappedHandlerError(500, "Internal Server Error")


def _escape_log_bytes(s: String) -> String:
    """Replace ASCII control bytes with ``\\xNN`` so a message or request id built from request bytes cannot forge or split a log line.
    """
    var out = List[UInt8](capacity=s.byte_length())
    for b in s.as_bytes():
        if b < 0x20 or b == 0x7F:
            var hexd = "0123456789abcdef".as_bytes()
            out.append(UInt8(ord("\\")))
            out.append(UInt8(ord("x")))
            out.append(hexd[Int(b >> 4)])
            out.append(hexd[Int(b & 0x0F)])
        else:
            out.append(b)
    return String(unsafe_from_utf8=out)


def format_error_log(
    kind: String, request_id: String, message: String
) -> String:
    """Render the log line for a sanitised error response."""
    var rid = _escape_log_bytes(
        request_id
    ) if request_id.byte_length() > 0 else String("-")
    return String(
        "[flare:", kind, "] rid=", rid, " ", _escape_log_bytes(message)
    )


def log_error_response(kind: String, request_id: String, message: String):
    """Log the full message of an error whose response body is sanitised."""
    print(
        format_error_log(kind, request_id, message), file=RawFileDescriptor(2)
    )


def log_handler_error(request_id: String, error_str: String):
    """Log an uncaught handler error, as ``[flare:handler-error]``."""
    if parse_status_error(error_str):
        return
    log_error_response("handler-error", request_id, error_str)


# ── IoError ─────────────────────────────────────────────────────────────────


@fieldwise_init
struct IoError(Copyable, Writable):
    """Generic I/O failure not covered by the more specific :class:`flare.net.NetworkError` family.
    """

    var op: String
    var code: Int
    var detail: String

    def write_to[W: Writer](self, mut writer: W):
        """Write ``IoError(op): detail (errno=N)`` to ``writer``."""
        writer.write("IoError(", self.op, "): ", self.detail)
        if self.code != 0:
            writer.write(" (errno=", self.code, ")")
