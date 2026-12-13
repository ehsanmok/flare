"""Server-Sent Events (W3C SSE / RFC 9110 ``text/event-stream``)."""

from std.collections import Optional

from ._reactor.keepalive_scan import _monotonic_ms
from .body import Body, ChunkSource, ChunkedBody, InlineBody
from .cancel import Cancel
from .response import Response, stream_response

comptime SSE_HEARTBEAT_MS: Int = 15_000


# ── SseEvent ────────────────────────────────────────────────────────────────


@fieldwise_init
struct SseEvent(Copyable):
    """A single Server-Sent Event."""

    var data: String
    var event_type: String
    var id: String
    var retry_ms: Int

    @staticmethod
    def message(payload: String) -> SseEvent:
        """Construct an event with just a ``data`` payload (no explicit event-type — the client default ``"message"``
        """
        return SseEvent(payload, String(""), String(""), -1)

    @staticmethod
    def named(event_type: String, payload: String) -> SseEvent:
        """Construct an event with a named ``event:`` type."""
        return SseEvent(payload, event_type, String(""), -1)


def _single_line(s: String, drop_nul: Bool) -> String:
    var bytes = List[UInt8](capacity=s.byte_length())
    var p = s.unsafe_ptr()
    for i in range(s.byte_length()):
        var c = p[unsafe_offset=i]
        if c == 13 or c == 10 or (drop_nul and c == 0):
            continue
        bytes.append(c)
    return String(unsafe_from_utf8=Span[UInt8, _](bytes))


def format_sse_event(event: SseEvent) -> List[UInt8]:
    """Serialise ``event`` to its on-wire byte representation."""
    var out = String(capacity_bytes=event.data.byte_length() + 64)

    var id = _single_line(event.id, True)
    if id.byte_length() > 0:
        out += "id: "
        out += id
        out += "\n"

    var event_type = _single_line(event.event_type, False)
    if event_type.byte_length() > 0:
        out += "event: "
        out += event_type
        out += "\n"

    if event.retry_ms >= 0:
        out += "retry: "
        out += String(event.retry_ms)
        out += "\n"

    var n = event.data.byte_length()
    var p = event.data.unsafe_ptr()
    var line_start = 0
    var i = 0
    while i <= n:
        var c = Int(p[unsafe_offset=i]) if i < n else -1
        if i == n or c == ord("\n") or c == ord("\r"):
            out += "data: "
            out += String(unsafe_from_utf8=event.data.as_bytes()[line_start:i])
            out += "\n"
            if (
                c == ord("\r")
                and i + 1 < n
                and Int(p[unsafe_offset=i + 1]) == ord("\n")
            ):
                i += 1
            line_start = i + 1
        i += 1

    out += "\n"  # event terminator

    var bytes = List[UInt8](capacity=out.byte_length())
    var op = out.unsafe_ptr()
    for k in range(out.byte_length()):
        bytes.append(op[unsafe_offset=k])
    return bytes^


struct SseChannel(ChunkSource, Copyable):
    """An in-memory FIFO of :class:`SseEvent` values + a closed flag."""

    var _events: List[SseEvent]
    var _next_idx: Int

    var _closed: Bool

    var _last_beat_ms: Int

    def __init__(out self):
        self._events = List[SseEvent]()
        self._next_idx = 0
        self._closed = False
        self._last_beat_ms = -1

    def push(mut self, var event: SseEvent):
        """Append an event to the FIFO."""
        self._events.append(event^)

    def close(mut self):
        """Mark the channel closed."""
        self._closed = True

    def is_closed(self) -> Bool:
        return self._closed

    def pending(self) -> Int:
        """Return the count of events buffered but not yet yielded."""
        return len(self._events) - self._next_idx

    def next(mut self, cancel: Cancel) raises -> Optional[List[UInt8]]:
        """Yield the next event's wire bytes, an empty chunk when the channel is open but idle, or ``None`` to signal end-of-stream.
        """
        if cancel.cancelled():
            return Optional[List[UInt8]]()
        if self._next_idx >= len(self._events):
            if self._closed:
                return Optional[List[UInt8]]()
            var now = _monotonic_ms()
            if (
                self._last_beat_ms >= 0
                and now - self._last_beat_ms < SSE_HEARTBEAT_MS
            ):
                return Optional[List[UInt8]](List[UInt8]())
            self._last_beat_ms = now
            var heartbeat = String(": keep-alive\n\n")
            var bytes = List[UInt8](capacity=heartbeat.byte_length())
            var p = heartbeat.unsafe_ptr()
            for k in range(heartbeat.byte_length()):
                bytes.append(p[unsafe_offset=k])
            return Optional[List[UInt8]](bytes^)

        var event = self._events[self._next_idx].copy()
        self._next_idx += 1
        if self._next_idx == len(self._events):
            self._events.clear()
            self._next_idx = 0
        elif self._next_idx >= 256:
            var rest = List[SseEvent](
                capacity=len(self._events) - self._next_idx
            )
            for k in range(self._next_idx, len(self._events)):
                rest.append(self._events[k].copy())
            self._events = rest^
            self._next_idx = 0
        return Optional[List[UInt8]](format_sse_event(event))


def _set_sse_headers(mut resp: Response) raises:
    resp.headers.set("Content-Type", "text/event-stream")
    resp.headers.set("Cache-Control", "no-cache")
    resp.headers.set("Connection", "keep-alive")
    resp.headers.set("X-Accel-Buffering", "no")


def sse_response(channel: SseChannel) raises -> Response:
    """Build a :class:`Response` whose body is a one-shot snapshot of every event currently buffered in ``channel``.
    """
    var resp = Response(status=200)
    _set_sse_headers(resp)
    var snapshot = channel.copy()
    var body = List[UInt8]()
    var sentinel = Cancel.never()
    while True:
        var maybe = snapshot.next(sentinel)
        if not maybe:
            break
        var chunk = maybe.value().copy()
        for i in range(len(chunk)):
            body.append(chunk[i])
        if not snapshot.is_closed() and snapshot.pending() == 0:
            raise Error(
                "sse_response: open-ended SseChannel; close the channel"
                " before calling sse_response, or use SseStreamingResponse"
                " for a streaming-body variant."
            )
    resp.body = body^
    resp.headers.set("Content-Length", String(len(resp.body)))
    return resp^


def stream_sse_response(
    var channel: SseChannel, status: Int = 200
) raises -> Response:
    """Build a streaming (K1) SSE :class:`Response` from ``channel``."""
    var resp = stream_response[SseChannel](channel^, status)
    _set_sse_headers(resp)
    return resp^


@fieldwise_init
struct SseStreamingResponse(Movable):
    """A streaming-body :class:`Response` analogue for an open-ended SSE channel.
    """

    var response: Response
    var body: ChunkedBody[SseChannel]

    @staticmethod
    def of(channel: SseChannel) raises -> SseStreamingResponse:
        """Construct a :class:`SseStreamingResponse` carrying ``channel`` as its ChunkedBody source.
        """
        var resp = Response(status=200)
        _set_sse_headers(resp)
        return SseStreamingResponse(
            response=resp^,
            body=ChunkedBody[SseChannel](source=channel.copy()),
        )
