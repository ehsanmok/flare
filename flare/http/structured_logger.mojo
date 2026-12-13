"""Structured (JSON-shaped) request logger middleware."""

from std.time import perf_counter_ns

from .handler import Handler
from .request import Request
from .response import Response
from ..runtime.date_cache import unix_seconds_to_civil


# ── JSON escaper ────────────────────────────────────────────────────────────


def _json_escape(s: String) -> String:
    """Escape ``s`` for inclusion inside a JSON string literal."""
    var n = s.byte_length()
    if n == 0:
        return String("")
    var out = String(capacity_bytes=n + 8)
    var p = s.unsafe_ptr()
    var hex_chars = String("0123456789abcdef")
    var hp = hex_chars.unsafe_ptr()
    for i in range(n):
        var b = Int(p[unsafe_offset=i])
        if b == ord('"'):
            out += '\\"'
        elif b == ord("\\"):
            out += "\\\\"
        elif b == 0x08:
            out += "\\b"
        elif b == 0x09:
            out += "\\t"
        elif b == 0x0A:
            out += "\\n"
        elif b == 0x0C:
            out += "\\f"
        elif b == 0x0D:
            out += "\\r"
        elif b < 0x20:
            out += "\\u00"
            out += chr(Int(hp[unsafe_offset=(b >> 4) & 0xF]))
            out += chr(Int(hp[unsafe_offset=b & 0xF]))
        else:
            out += chr(b)
    return out^


# ── Timestamp formatter ─────────────────────────────────────────────────────


def _format_iso8601_utc(unix_ns: Int) -> String:
    """Format ``unix_ns`` (Unix epoch nanoseconds) as ``YYYY-MM-DDTHH:MM:SS.mmmZ`` UTC.
    """
    var unix_ms_total = unix_ns // 1_000_000
    var ms_in_sec = Int(unix_ms_total % 1000)
    var unix_secs = Int(unix_ms_total // 1000)
    var ct = unix_seconds_to_civil(unix_secs)

    var out = String(capacity_bytes=24)
    out += _pad(ct.year, 4)
    out += "-"
    out += _pad(ct.month, 2)
    out += "-"
    out += _pad(ct.day, 2)
    out += "T"
    out += _pad(ct.hour, 2)
    out += ":"
    out += _pad(ct.minute, 2)
    out += ":"
    out += _pad(ct.second, 2)
    out += "."
    out += _pad(ms_in_sec, 3)
    out += "Z"
    return out^


def _pad(n: Int, width: Int) -> String:
    """Zero-pad ``n`` to ``width`` digits."""
    var s = String(n)
    if s.byte_length() >= width:
        return s
    var out = String(capacity_bytes=width + 1)
    for _ in range(width - s.byte_length()):
        out += "0"
    out += s
    return out^


# ── StructuredLogger ────────────────────────────────────────────────────────


struct StructuredLogger[Inner: Handler & Copyable](Copyable, Handler):
    """JSON-per-line request logger around the inner handler."""

    var inner: Self.Inner
    var _epoch_offset_ns: Int
    """Cached delta between ``perf_counter_ns()`` and the wall clock at construction time."""

    def __init__(out self, var inner: Self.Inner):
        self.inner = inner^
        self._epoch_offset_ns = 0

    def serve(self, req: Request) raises -> Response:
        var start = perf_counter_ns()
        var resp: Response
        try:
            resp = self.inner.serve(req).lower()
        except e:
            var latency_ms = Int((perf_counter_ns() - start) // 1_000_000)
            var line = self._build_error_line(
                req, String(e), latency_ms, Int(start)
            )
            print(line)
            raise Error(String(e))
        var latency_ms = Int((perf_counter_ns() - start) // 1_000_000)
        var line = self._build_success_line(req, resp, latency_ms, Int(start))
        print(line)
        return resp^

    def _build_success_line(
        self,
        req: Request,
        resp: Response,
        latency_ms: Int,
        start_ns: Int,
    ) -> String:
        var line = String(capacity_bytes=192)
        line += '{"ts":"'
        line += _format_iso8601_utc(start_ns + self._epoch_offset_ns)
        line += '","method":"'
        line += _json_escape(req.method)
        line += '","url":"'
        line += _json_escape(req.url)
        line += '","status":'
        line += String(resp.status)
        line += ',"latency_ms":'
        line += String(latency_ms)
        var rid = resp.headers.get("x-request-id")
        if rid.byte_length() > 0:
            line += ',"request_id":"'
            line += _json_escape(rid)
            line += '"'
        var peer = self._format_peer(req)
        if peer.byte_length() > 0:
            line += ',"peer":"'
            line += _json_escape(peer)
            line += '"'
        line += "}"
        return line^

    def _build_error_line(
        self,
        req: Request,
        err_msg: String,
        latency_ms: Int,
        start_ns: Int,
    ) -> String:
        var line = String(capacity_bytes=192)
        line += '{"ts":"'
        line += _format_iso8601_utc(start_ns + self._epoch_offset_ns)
        line += '","method":"'
        line += _json_escape(req.method)
        line += '","url":"'
        line += _json_escape(req.url)
        line += '","error":"'
        line += _json_escape(err_msg)
        line += '","latency_ms":'
        line += String(latency_ms)
        var peer = self._format_peer(req)
        if peer.byte_length() > 0:
            line += ',"peer":"'
            line += _json_escape(peer)
            line += '"'
        line += "}"
        return line^

    def _format_peer(self, req: Request) -> String:
        """Render Request.peer as ``host:port``, or ``""`` when the parser couldn't fill it in (e.g.
        """
        return String(req.peer)
