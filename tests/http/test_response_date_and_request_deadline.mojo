"""HTTP/1.1 ``Date`` header freshness and the per-request read deadline.

Drives a real forked server over loopback with raw sockets, on the
single-worker ``serve`` loop (default backend, the io_uring buffer-ring
handler path and the non-io_uring loop), the ``serve_cancellable`` loop
and the multi-worker ``serve(num_workers=2)`` loop.

``Date`` (RFC 9110 sec 6.6.1):

- every response carries exactly one ``Date`` field, a valid
  IMF-fixdate whose weekday matches its date; a handler's own ``Date``
  is replaced;
- it is current: never more than one second behind the moment the
  response is written. This holds after a slow handler, behind a slow
  pipelined request, after the server sat idle, for error responses,
  for a streamed (chunked) response and for a deferred response that
  resumes seconds after the request arrived;
- within one connection the dates never go backwards;
- the rest of the response bytes are pinned exactly, with only the 29
  ``Date`` bytes masked.

Request deadline (``request_timeout_ms``):

- a head or body trickled in past the deadline is answered
  ``408 Request Timeout`` with ``Connection: close``, then EOF;
- the deadline starts at the request's first byte: not at accept, and
  not at the end of the previous keep-alive request;
- partial requests behind complete pipelined ones, and requests split
  at random points, are served in order when they finish in time;
- ``request_timeout_ms=0`` disables the deadline.

Timing assertions are one-sided and loose: a request that must succeed
finishes well inside its deadline, and a ``Date`` check allows one second
of staleness plus truncation to whole seconds.
"""

from std.collections import Optional
from std.ffi import c_int, c_size_t, external_call
from std.memory import stack_allocation
from std.os import setenv
from std.testing import assert_equal, assert_true, assert_false, TestSuite

from flare.http import (
    FnHandler,
    HttpServer,
    Request,
    Response,
    ServerConfig,
    WithCancel,
    ok,
    stream_response,
)
from flare.http.body import ChunkSource
from flare.http.cancel import Cancel
from flare.http.deferred import Park, Pending, Poll, defer
from flare.net import SocketAddr
from flare.net._libc import (
    AF_INET,
    MSG_NOSIGNAL,
    SOCK_STREAM,
    SOL_SOCKET,
    SO_NOSIGPIPE,
    SO_RCVTIMEO,
    TIMEVAL_SIZE,
    _close,
    _connect,
    _fill_sockaddr_in,
    _recv,
    _setsockopt,
    _send,
    _socket,
    _strerror,
    get_errno,
)
from flare.utils import SIGKILL, exit, fork, kill, usleep, waitpid


comptime SERVE = 0
comptime SERVE_CANCELLABLE = 1
comptime SERVE_TWO_WORKERS = 2
comptime SERVE_BUFFER_RING = 3
"""``serve`` with ``FLARE_BUFRING_HANDLER=1``: the io_uring buffer-ring
ingest path where the kernel has io_uring, plain ``serve`` otherwise."""
comptime SERVE_NO_IO_URING = 4
"""``serve`` with ``FLARE_DISABLE_IO_URING=1``: the epoll (or kqueue)
loop."""

comptime STAMPED_DATE = "Mon, 01 Jan 2001 00:00:00 GMT"


# ── Wall clock and IMF-fixdate parsing ───────────────────────────────────────


def _now_s() -> Int:
    """Unix seconds from ``clock_gettime(CLOCK_REALTIME)``. Not
    ``time(NULL)``: glibc serves that from the coarse clock, which can
    still read the previous second when the server's clock has moved
    on."""
    var ts = stack_allocation[2, Int64]()
    ts[unsafe_offset=0] = 0
    ts[unsafe_offset=1] = 0
    _ = external_call["clock_gettime", c_int](c_int(0), ts)
    return Int(ts[unsafe_offset=0])


def _digits(s: String, start: Int, n: Int) -> Int:
    """Decimal value of ``s[start:start+n]``, or -1 if not all digits."""
    var b = s.as_bytes()
    var v = 0
    for i in range(start, start + n):
        if i >= len(b) or b[i] < 48 or b[i] > 57:
            return -1
        v = v * 10 + Int(b[i]) - 48
    return v


def _days_from_civil(y0: Int, m: Int, d: Int) -> Int:
    """Days since 1970-01-01 for a proleptic Gregorian date."""
    var y = y0 - 1 if m <= 2 else y0
    var era = (y if y >= 0 else y - 399) // 400
    var yoe = y - era * 400
    var mp = m - 3 if m > 2 else m + 9
    var doy = (153 * mp + 2) // 5 + d - 1
    var doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def _parse_imf_fixdate(s: String) -> Int:
    """Unix seconds for an exact 29-byte IMF-fixdate, or -1 if ``s`` is
    not one (wrong shape, out-of-range field, or a weekday that does not
    match the date)."""
    if s.byte_length() != 29:
        return -1
    var days = List[String]()
    for w in ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"]:
        days.append(w)
    var months = List[String]()
    for m in [
        "Jan",
        "Feb",
        "Mar",
        "Apr",
        "May",
        "Jun",
        "Jul",
        "Aug",
        "Sep",
        "Oct",
        "Nov",
        "Dec",
    ]:
        months.append(m)
    var wk = -1
    for i in range(7):
        if String(s[byte=0:3]) == days[i]:
            wk = i
    var mon = -1
    for i in range(12):
        if String(s[byte=8:11]) == months[i]:
            mon = i + 1
    if wk < 0 or mon < 0:
        return -1
    if (
        String(s[byte=3:5]) != ", "
        or String(s[byte=7:8]) != " "
        or String(s[byte=11:12]) != " "
        or String(s[byte=16:17]) != " "
        or String(s[byte=19:20]) != ":"
        or String(s[byte=22:23]) != ":"
        or String(s[byte=25:29]) != " GMT"
    ):
        return -1
    var day = _digits(s, 5, 2)
    var year = _digits(s, 12, 4)
    var hh = _digits(s, 17, 2)
    var mm = _digits(s, 20, 2)
    var ss = _digits(s, 23, 2)
    if day < 1 or day > 31 or year < 0 or hh < 0 or hh > 23:
        return -1
    if mm < 0 or mm > 59 or ss < 0 or ss > 60:
        return -1
    var dn = _days_from_civil(year, mon, day)
    # 1970-01-01 was a Thursday (index 4 with Sunday = 0).
    if ((dn % 7) + 7 + 4) % 7 != wk:
        return -1
    return dn * 86400 + hh * 3600 + mm * 60 + ss


def _lower(s: String) -> String:
    var out = String("")
    for c in s.as_bytes():
        if c >= 65 and c <= 90:
            out += chr(Int(c) + 32)
        else:
            out += chr(Int(c))
    return out^


def _count(hay: String, needle: String) -> Int:
    var n = 0
    var i = hay.find(needle).or_else(-1)
    while i >= 0:
        n += 1
        i = hay.find(needle, i + needle.byte_length()).or_else(-1)
    return n


def _dates(wire: String) raises -> List[Int]:
    """Every ``Date`` value in ``wire``, in order, as Unix seconds.

    Fails the test if a ``Date`` line is not ``Date: <IMF-fixdate>\\r\\n``,
    or if any other casing of the field name appears.
    """
    var out = List[Int]()
    var marker = "\r\nDate: "
    var i = wire.find(marker).or_else(-1)
    while i >= 0:
        var start = i + marker.byte_length()
        var value = String(
            wire[byte = start : min(start + 29, wire.byte_length())]
        )
        var t = _parse_imf_fixdate(value)
        assert_true(t >= 0, "not an IMF-fixdate: '" + value + "'")
        assert_equal(String(wire[byte = start + 29 : start + 31]), "\r\n")
        out.append(t)
        i = wire.find(marker, start).or_else(-1)
    assert_equal(
        _count(_lower(wire), "\r\ndate:"), len(out), "stray Date field casing"
    )
    return out^


def _one_date(wire: String) raises -> Int:
    var ds = _dates(wire)
    assert_equal(len(ds), 1, "want exactly one Date in: " + wire)
    return ds[0]


def _assert_current(d: Int, sent_s: Int, done_s: Int, ctx: String) raises:
    """``d`` lies in ``[sent_s - 1, done_s]``: written no earlier than
    one second before the request went out, and not in the future."""
    assert_true(
        d >= sent_s - 1,
        ctx
        + ": Date "
        + String(d)
        + " is stale (request sent at "
        + String(sent_s)
        + ")",
    )
    assert_true(
        d <= done_s,
        ctx + ": Date " + String(d) + " is after " + String(done_s),
    )


def _mask_dates(wire: String) -> String:
    """``wire`` with every 29-byte ``Date`` value replaced by ``D``s."""
    var out = String("")
    var marker = "\r\nDate: "
    var pos = 0
    var i = wire.find(marker).or_else(-1)
    while i >= 0:
        var start = i + marker.byte_length()
        out += String(wire[byte=pos:start])
        out += "D" * 29
        pos = min(start + 29, wire.byte_length())
        i = wire.find(marker, pos).or_else(-1)
    out += String(wire[byte=pos:])
    return out^


# ── The application ──────────────────────────────────────────────────────────


@fieldwise_init
struct _ThreeChunks(ChunkSource, Copyable):
    """Three ``x`` chunks, then end of stream."""

    var left: Int

    def next(mut self, cancel: Cancel) raises -> Optional[List[UInt8]]:
        if cancel.cancelled() or self.left <= 0:
            return None
        self.left -= 1
        var b = List[UInt8]()
        b.append(UInt8(ord("x")))
        return b^


struct _Later(Pending):
    """Waits for one byte on a pipe that a helper process writes 2.5 s
    after the request was parked, then answers ``deferred``."""

    var rfd: Int
    var armed: Bool

    def __init__(out self, rfd: Int):
        self.rfd = rfd
        self.armed = False

    def poll(mut self, mut park: Park) raises -> Poll:
        if not self.armed:
            self.armed = True
            return Poll.readable(c_int(self.rfd))
        var buf = stack_allocation[1, UInt8]()
        _ = external_call["read", Int](c_int(self.rfd), buf, UInt(1))
        return Poll.ready(ok("deferred"))

    def release(mut self, reason: Int):
        if self.rfd >= 0:
            _ = external_call["close", c_int](c_int(self.rfd))
            self.rfd = -1


def _deferred() raises -> Response:
    var fds = List[c_int](length=2, fill=0)
    if external_call["pipe", c_int](fds.unsafe_ptr()) != 0:
        raise Error("pipe() failed")
    var rfd = Int(fds[0])
    var wfd = Int(fds[1])
    var pid = fork()
    if pid == 0:
        # The helper owns only the pipe's write end: drop every other
        # inherited descriptor (listener, connections, read end).
        for fd in range(3, 4096):
            if fd != wfd:
                _ = external_call["close", c_int](c_int(fd))
        usleep(2500000)
        var one = stack_allocation[1, UInt8]()
        one[unsafe_offset=0] = UInt8(ord("!"))
        _ = external_call["write", Int](c_int(wfd), one, UInt(1))
        exit()
    _ = external_call["close", c_int](c_int(wfd))
    return defer(_Later(rfd))


def _app(req: Request) raises -> Response:
    if req.url == "/slow":
        usleep(2500000)
        return ok("slow")
    if req.url == "/stamped":
        var r = ok("stamped")
        r.headers.set("Date", STAMPED_DATE)
        return r^
    if req.url == "/stream":
        return stream_response(_ThreeChunks(3))
    if req.url == "/empty":
        return Response(status=204, reason="No Content")
    if req.url == "/notmod":
        return Response(status=304, reason="Not Modified")
    if req.url == "/missing":
        return Response(status=404, reason="Not Found")
    if req.url == "/deferred":
        return _deferred()
    if req.url == "/upload":
        return ok("got " + String(len(req.body)))
    return ok("hi " + req.url)


# ── Server and socket helpers ────────────────────────────────────────────────


def _spawn(
    var config: ServerConfig, mode: Int = SERVE
) raises -> Tuple[Int, UInt16]:
    var srv = HttpServer.bind(SocketAddr.localhost(0), config^)
    var port = UInt16(srv.local_addr().port)
    var pid = fork()
    if pid == 0:
        # Backend switches are set in the child only, so the test
        # process's own environment is never changed.
        if mode == SERVE_BUFFER_RING:
            _ = setenv("FLARE_BUFRING_HANDLER", "1", True)
        elif mode == SERVE_NO_IO_URING:
            _ = setenv("FLARE_DISABLE_IO_URING", "1", True)
        try:
            if mode == SERVE_CANCELLABLE:
                srv.serve_cancellable(WithCancel(FnHandler(_app)))
            elif mode == SERVE_TWO_WORKERS:
                srv.serve(_app, num_workers=2, pin_cores=False)
            else:
                srv.serve(_app)
        except:
            pass
        exit()
    usleep(400000 if mode == SERVE_TWO_WORKERS else 250000)
    return (Int(pid), port)


def _stop(pid: Int):
    _ = kill(pid, SIGKILL)
    waitpid(pid)


def _mode_name(mode: Int) -> String:
    if mode == SERVE_CANCELLABLE:
        return "serve_cancellable"
    if mode == SERVE_TWO_WORKERS:
        return "serve(num_workers=2)"
    if mode == SERVE_BUFFER_RING:
        return "serve on the io_uring buffer ring"
    if mode == SERVE_NO_IO_URING:
        return "serve without io_uring"
    return "serve"


def _date_config(mode: Int = SERVE) -> ServerConfig:
    """Long idle timeout so a keep-alive connection survives the pauses
    the ``Date`` tests take. The buffer-ring loop arms no timers and a
    config with any timeout is served by the reactor loop instead, so
    for that mode every timeout is off."""
    if mode == SERVE_BUFFER_RING:
        return ServerConfig(
            idle_timeout_ms=0,
            write_timeout_ms=0,
            read_body_timeout_ms=0,
            request_timeout_ms=0,
            handler_timeout_ms=0,
        )
    return ServerConfig(idle_timeout_ms=10_000)


def _deadline_config(
    request_timeout_ms: Int, idle_timeout_ms: Int
) -> ServerConfig:
    return ServerConfig(
        idle_timeout_ms=idle_timeout_ms,
        request_timeout_ms=request_timeout_ms,
        handler_timeout_ms=0,
        read_body_timeout_ms=0,
    )


def _connect_loopback(port: UInt16) raises -> c_int:
    var c = _socket(AF_INET, SOCK_STREAM, c_int(0))
    if c < c_int(0):
        raise Error("socket() failed: " + _strerror(get_errno().value))
    var sa = stack_allocation[16, UInt8]()
    for i in range(16):
        (sa.unsafe_offset(i)).unsafe_write(UInt8(0))
    var ip = stack_allocation[4, UInt8]()
    (ip.unsafe_offset(0)).unsafe_write(UInt8(127))
    (ip.unsafe_offset(1)).unsafe_write(UInt8(0))
    (ip.unsafe_offset(2)).unsafe_write(UInt8(0))
    (ip.unsafe_offset(3)).unsafe_write(UInt8(1))
    _fill_sockaddr_in(sa, port, ip)
    if _connect(c, sa, c_int(16).cast[DType.uint32]()) < c_int(0):
        var msg = _strerror(get_errno().value)
        _ = _close(c)
        raise Error("connect failed: " + msg)
    # 5 s receive timeout: longer than the slowest handler here (2.5 s),
    # short enough that a server that never answers fails the test.
    var tv = stack_allocation[16, UInt8]()
    for i in range(16):
        (tv.unsafe_offset(i)).unsafe_write(UInt8(0))
    (tv.unsafe_offset(0)).unsafe_write(UInt8(5))
    _ = _setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, tv, TIMEVAL_SIZE)
    if SO_NOSIGPIPE != c_int(0):
        var one = stack_allocation[4, UInt8]()
        (one.unsafe_offset(0)).unsafe_write(UInt8(1))
        for i in range(1, 4):
            (one.unsafe_offset(i)).unsafe_write(UInt8(0))
        _ = _setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, one, 4)
    return c


def _send_str(fd: c_int, s: String):
    var b = List[UInt8](capacity=s.byte_length())
    for c in s.as_bytes():
        b.append(c)
    _ = _send(fd, b.unsafe_ptr(), c_size_t(len(b)), c_int(MSG_NOSIGNAL))


def _read_until_close(fd: c_int) -> String:
    var got = String("")
    var buf = stack_allocation[65536, UInt8]()
    while True:
        var n = _recv(fd, buf, c_size_t(65536), c_int(0))
        if Int(n) <= 0:
            break
        for i in range(Int(n)):
            got += chr(Int(buf[unsafe_offset=i]))
    return got


def _content_length(head: String) -> Int:
    var lo = _lower(head)
    var i = lo.find("\r\ncontent-length: ").or_else(-1)
    if i < 0:
        return -1
    var start = i + "\r\ncontent-length: ".byte_length()
    var end = lo.find("\r\n", start).or_else(-1)
    var v = 0
    for c in lo[byte=start:end].as_bytes():
        v = v * 10 + Int(c) - 48
    return v


def _read_one(fd: c_int, head_only: Bool = False) -> String:
    """Read exactly one response off a keep-alive connection: the head,
    then its ``Content-Length`` body or its chunked body up to the last
    chunk. ``head_only`` for HEAD, 204 and 304."""
    var got = String("")
    var buf = stack_allocation[1, UInt8]()
    while True:
        var n = _recv(fd, buf, c_size_t(1), c_int(0))
        if Int(n) <= 0:
            return got
        got += chr(Int(buf[unsafe_offset=0]))
        var he = got.find("\r\n\r\n").or_else(-1)
        if he < 0:
            continue
        if head_only:
            return got
        var cl = _content_length(String(got[byte = 0 : he + 2]))
        if cl >= 0:
            if got.byte_length() >= he + 4 + cl:
                return got
        elif got.endswith("\r\n0\r\n\r\n"):
            return got


def _get(path: String, close: Bool = False, method: String = "GET") -> String:
    var s = method + " " + path + " HTTP/1.1\r\nHost: x\r\n"
    if close:
        s += "Connection: close\r\n"
    return s + "\r\n"


# ── Date: shape and exact bytes ──────────────────────────────────────────────


def _exchange(port: UInt16, raw: String) raises -> String:
    var c = _connect_loopback(port)
    _send_str(c, raw)
    var got = _read_until_close(c)
    _ = _close(c)
    return got^


def test_responses_are_byte_exact_apart_from_date() raises:
    """Every response kind is pinned byte for byte with the 29 ``Date``
    bytes masked, and its one ``Date`` is valid and current."""
    var srv = _spawn(_date_config())
    var cases = List[String]()
    var want = List[String]()
    cases.append(_get("/a", close=True))
    want.append(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain;"
        " charset=utf-8\r\nContent-Length: 5\r\nDate: "
        + "D" * 29
        + "\r\nConnection: close\r\n\r\nhi /a"
    )
    cases.append(_get("/missing", close=True))
    want.append(
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nDate: "
        + "D" * 29
        + "\r\nConnection: close\r\n\r\n"
    )
    cases.append(_get("/a", close=True, method="HEAD"))
    want.append(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain;"
        " charset=utf-8\r\nContent-Length: 5\r\nDate: "
        + "D" * 29
        + "\r\nConnection: close\r\n\r\n"
    )
    cases.append(_get("/empty", close=True))
    want.append(
        "HTTP/1.1 204 No Content\r\nDate: "
        + "D" * 29
        + "\r\nConnection: close\r\n\r\n"
    )
    cases.append(_get("/notmod", close=True))
    want.append(
        "HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\nDate: "
        + "D" * 29
        + "\r\nConnection: close\r\n\r\n"
    )
    cases.append(_get("/stamped", close=True))
    want.append(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain;"
        " charset=utf-8\r\nContent-Length: 7\r\nDate: "
        + "D" * 29
        + "\r\nConnection: close\r\n\r\nstamped"
    )
    cases.append(_get("/stream", close=True))
    want.append(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nDate: "
        + "D" * 29
        + "\r\nConnection: close\r\n\r\n1\r\nx\r\n1\r\nx\r\n1\r\nx\r\n0\r\n\r\n"
    )
    cases.append(_get("/a"))
    want.append(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain;"
        " charset=utf-8\r\nContent-Length: 5\r\nDate: "
        + "D" * 29
        + "\r\nConnection: keep-alive\r\n\r\nhi /a"
    )
    var got = List[String]()
    var sent = List[Int]()
    var done = List[Int]()
    try:
        for i in range(len(cases)):
            sent.append(_now_s())
            if i == len(cases) - 1:
                var c = _connect_loopback(srv[1])
                _send_str(c, cases[i])
                got.append(_read_one(c))
                _ = _close(c)
            else:
                got.append(_exchange(srv[1], cases[i]))
            done.append(_now_s())
    except:
        pass
    _stop(srv[0])
    assert_equal(len(got), len(cases), "an exchange failed")
    for i in range(len(cases)):
        assert_equal(_mask_dates(got[i]), want[i], "request: " + cases[i])
        _assert_current(_one_date(got[i]), sent[i], done[i], cases[i])
    assert_false(STAMPED_DATE in got[5], "the handler's Date leaked")


def test_error_responses_carry_one_current_date() raises:
    """400, 431 and 413 sent after the server sat idle for 2.5 s each
    carry one valid, current ``Date``."""
    var cfg = _date_config()
    cfg.max_header_size = 1024
    cfg.max_body_size = 1024
    var srv = _spawn(cfg^)
    var raws = List[String]()
    raws.append("GARBAGE\r\n\r\n")
    # No end of head yet, and already past max_header_size.
    raws.append("GET / HTTP/1.1\r\nHost: x\r\nX-Big: " + "a" * 2000)
    raws.append("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4096\r\n\r\n")
    var statuses = List[String]()
    statuses.append("HTTP/1.1 400 ")
    statuses.append("HTTP/1.1 431 ")
    statuses.append("HTTP/1.1 413 ")
    var got = List[String]()
    var sent = List[Int]()
    var done = List[Int]()
    try:
        for i in range(len(raws)):
            usleep(2500000)
            sent.append(_now_s())
            got.append(_exchange(srv[1], raws[i]))
            done.append(_now_s())
    except:
        pass
    _stop(srv[0])
    assert_equal(len(got), len(raws), "an exchange failed")
    for i in range(len(raws)):
        assert_true(got[i].startswith(statuses[i]), "got: " + got[i])
        assert_true("\r\nConnection: close\r\n" in got[i], got[i])
        _assert_current(_one_date(got[i]), sent[i], done[i], statuses[i])


# ── Date: current after a wait ───────────────────────────────────────────────


def _check_date_after_slow_handler(mode: Int) raises:
    var srv = _spawn(_date_config(mode), mode)
    var got = String("")
    var sent = 0
    var done = 0
    try:
        sent = _now_s()
        got = _exchange(srv[1], _get("/slow", close=True))
        done = _now_s()
    except:
        pass
    _stop(srv[0])
    assert_true(got.startswith("HTTP/1.1 200 OK\r\n"), "got: " + got)
    assert_true(got.endswith("slow"), got)
    var d = _one_date(got)
    # The handler ran for 2.5 s, so a Date at most 1 s stale is at least
    # one whole second past the second the request went out.
    assert_true(
        d >= sent + 1,
        _mode_name(mode)
        + ": Date predates the response: "
        + String(d)
        + " < "
        + String(sent + 1),
    )
    assert_true(d <= done)


def test_date_is_taken_after_a_slow_handler() raises:
    _check_date_after_slow_handler(SERVE)


def test_date_is_taken_after_a_slow_handler_on_the_cancellable_loop() raises:
    _check_date_after_slow_handler(SERVE_CANCELLABLE)


def test_date_is_taken_after_a_slow_handler_on_two_workers() raises:
    _check_date_after_slow_handler(SERVE_TWO_WORKERS)


def test_pipelined_response_behind_a_slow_one_has_a_current_date() raises:
    """Two requests in one segment, the first slow: both answered in
    order, the dates do not go backwards, and the second ``Date`` is at
    least one second past the send."""
    var srv = _spawn(_date_config())
    var got = String("")
    var sent = 0
    var done = 0
    try:
        sent = _now_s()
        got = _exchange(srv[1], _get("/slow") + _get("/after", close=True))
        done = _now_s()
    except:
        pass
    _stop(srv[0])
    var a = got.find("\r\n\r\nslow").or_else(-1)
    var b = got.find("\r\n\r\nhi /after").or_else(-1)
    assert_true(a >= 0 and b > a, "responses missing or out of order: " + got)
    var ds = _dates(got)
    assert_equal(len(ds), 2)
    assert_true(ds[0] <= ds[1], "Date went backwards")
    assert_true(ds[0] >= sent + 1 and ds[1] >= sent + 1, "stale Date: " + got)
    assert_true(ds[1] <= done)


def _check_date_after_idle(mode: Int) raises:
    var srv = _spawn(_date_config(mode), mode)
    var first = String("")
    var second = String("")
    var fresh = String("")
    var sent1 = 0
    var sent2 = 0
    var sent3 = 0
    var done = 0
    try:
        var c = _connect_loopback(srv[1])
        sent1 = _now_s()
        _send_str(c, _get("/one"))
        first = _read_one(c)
        # Nothing reaches the server for 3 s.
        usleep(3000000)
        sent2 = _now_s()
        _send_str(c, _get("/two"))
        second = _read_one(c)
        sent3 = _now_s()
        fresh = _exchange(srv[1], _get("/three", close=True))
        done = _now_s()
        _ = _close(c)
    except:
        pass
    _stop(srv[0])
    var ctx = _mode_name(mode)
    assert_true(first.endswith("hi /one"), ctx + ": " + first)
    assert_true(second.endswith("hi /two"), ctx + ": " + second)
    assert_true(fresh.endswith("hi /three"), ctx + ": " + fresh)
    var d1 = _one_date(first)
    var d2 = _one_date(second)
    var d3 = _one_date(fresh)
    _assert_current(d1, sent1, sent2, ctx + " first")
    _assert_current(d2, sent2, done, ctx + " keep-alive after idle")
    _assert_current(d3, sent3, done, ctx + " new connection after idle")
    assert_true(d2 >= d1 + 2, ctx + ": Date did not advance over 3 s idle")


def test_date_is_current_after_the_server_sat_idle() raises:
    _check_date_after_idle(SERVE)


def test_date_is_current_after_idle_on_the_cancellable_loop() raises:
    _check_date_after_idle(SERVE_CANCELLABLE)


def test_date_is_current_after_idle_on_two_workers() raises:
    _check_date_after_idle(SERVE_TWO_WORKERS)


def test_streamed_response_after_idle_has_a_current_date() raises:
    var srv = _spawn(_date_config())
    var got = String("")
    var sent = 0
    var done = 0
    try:
        _ = _exchange(srv[1], _get("/warm", close=True))
        usleep(2500000)
        sent = _now_s()
        got = _exchange(srv[1], _get("/stream", close=True))
        done = _now_s()
    except:
        pass
    _stop(srv[0])
    assert_true(got.startswith("HTTP/1.1 200 OK\r\n"), got)
    assert_true("\r\nTransfer-Encoding: chunked\r\n" in got, got)
    assert_true(
        got.endswith("\r\n\r\n1\r\nx\r\n1\r\nx\r\n1\r\nx\r\n0\r\n\r\n"), got
    )
    _assert_current(_one_date(got), sent, done, "streamed response")


def test_deferred_response_resumed_later_has_a_current_date() raises:
    """A parked request finished 2.5 s later by a pipe event (not a read
    or write on the connection) still gets a current ``Date``."""
    var srv = _spawn(_date_config())
    var got = String("")
    var sent = 0
    var done = 0
    try:
        sent = _now_s()
        got = _exchange(srv[1], _get("/deferred", close=True))
        done = _now_s()
    except:
        pass
    _stop(srv[0])
    assert_true(got.startswith("HTTP/1.1 200 OK\r\n"), "got: " + got)
    assert_true(got.endswith("deferred"), got)
    var d = _one_date(got)
    assert_true(d >= sent + 1, "deferred response has a stale Date: " + got)
    assert_true(d <= done)


def test_pipelined_burst_dates_are_valid_and_in_order() raises:
    """32 requests in one segment: 32 responses in request order, each
    with one valid, current ``Date``, never going backwards."""
    var srv = _spawn(_date_config())
    var raw = String("")
    for i in range(31):
        raw += _get("/p" + String(i))
    raw += _get("/p31", close=True)
    var got = String("")
    var sent = 0
    var done = 0
    try:
        sent = _now_s()
        got = _exchange(srv[1], raw)
        done = _now_s()
    except:
        pass
    _stop(srv[0])
    assert_equal(_count(got, "HTTP/1.1 200 OK\r\n"), 32, got)
    var at = 0
    for i in range(32):
        var body = "\r\n\r\nhi /p" + String(i)
        var j = got.find(body, at).or_else(-1)
        assert_true(j >= at, "response " + String(i) + " out of order")
        at = j + body.byte_length()
    var ds = _dates(got)
    assert_equal(len(ds), 32)
    for i in range(32):
        _assert_current(ds[i], sent, done, "pipelined " + String(i))
        if i > 0:
            assert_true(ds[i - 1] <= ds[i], "Date went backwards")


# ── Request deadline ─────────────────────────────────────────────────────────


def _check_trickled_head_408(mode: Int, method: String) raises:
    var srv = _spawn(_deadline_config(1200, 1000), mode)
    var got = String("")
    var t0 = _now_s()
    var t1 = 0
    try:
        var c = _connect_loopback(srv[1])
        _send_str(c, method + " /slow HTTP/1.1\r\n")
        # One header line every 300 ms: inside the idle timeout every
        # time, but the head never completes.
        for i in range(8):
            usleep(300000)
            _send_str(c, "X-" + String(i) + ": v\r\n")
        got = _read_until_close(c)
        t1 = _now_s()
        _ = _close(c)
    except:
        pass
    _stop(srv[0])
    var ctx = _mode_name(mode) + " " + method
    assert_true(
        got.startswith("HTTP/1.1 408 Request Timeout\r\n"), ctx + ": " + got
    )
    assert_true("\r\nConnection: close\r\n" in got, ctx + ": " + got)
    _ = _one_date(got)
    var he = got.find("\r\n\r\n").or_else(-1)
    if method == "HEAD":
        assert_equal(he + 4, got.byte_length(), ctx + ": HEAD 408 has a body")
    assert_true(t1 > 0 and t1 - t0 <= 6, ctx + ": 408 arrived too late")


def test_trickled_head_is_answered_408_and_closed() raises:
    _check_trickled_head_408(SERVE, "GET")


def test_trickled_head_request_is_answered_408_without_a_body() raises:
    _check_trickled_head_408(SERVE, "HEAD")


def test_trickled_head_is_answered_408_on_the_cancellable_loop() raises:
    _check_trickled_head_408(SERVE_CANCELLABLE, "GET")


def test_trickled_body_is_answered_408_and_closed() raises:
    var srv = _spawn(_deadline_config(1200, 1000))
    var got = String("")
    try:
        var c = _connect_loopback(srv[1])
        _send_str(
            c, "POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 20\r\n\r\n"
        )
        for _ in range(10):
            usleep(300000)
            _send_str(c, "b")
        got = _read_until_close(c)
        _ = _close(c)
    except:
        pass
    _stop(srv[0])
    assert_true(got.startswith("HTTP/1.1 408 Request Timeout\r\n"), got)
    assert_true("\r\nConnection: close\r\n" in got, got)
    assert_false("got " in got, "a trickled body reached the handler")


def test_split_head_past_the_deadline_is_answered_408() raises:
    """First line, then nothing for 1.5 s (inside the idle timeout but
    past the 1 s deadline), then the rest: 408."""
    var srv = _spawn(_deadline_config(1000, 5000))
    var got = String("")
    try:
        var c = _connect_loopback(srv[1])
        _send_str(c, "GET /late HTTP/1.1\r\n")
        usleep(1500000)
        _send_str(c, "Host: x\r\n\r\n")
        got = _read_until_close(c)
        _ = _close(c)
    except:
        pass
    _stop(srv[0])
    assert_true(got.startswith("HTTP/1.1 408 Request Timeout\r\n"), got)
    assert_false("hi /late" in got, got)


def test_deadline_starts_at_the_first_byte_not_at_accept() raises:
    var srv = _spawn(_deadline_config(1000, 5000))
    var got = String("")
    try:
        var c = _connect_loopback(srv[1])
        # Connected but silent for longer than the request deadline.
        usleep(1500000)
        _send_str(c, "GET /quiet HTTP/1.1\r\n")
        usleep(200000)
        _send_str(c, "Host: x\r\nConnection: close\r\n\r\n")
        got = _read_until_close(c)
        _ = _close(c)
    except:
        pass
    _stop(srv[0])
    assert_true(got.startswith("HTTP/1.1 200 OK\r\n"), "got: " + got)
    assert_true(got.endswith("hi /quiet"), got)


def _check_keepalive_gap(mode: Int) raises:
    var srv = _spawn(_deadline_config(1000, 5000), mode)
    var first = String("")
    var second = String("")
    try:
        var c = _connect_loopback(srv[1])
        _send_str(c, _get("/one"))
        first = _read_one(c)
        # Longer than the request deadline between two requests.
        usleep(1500000)
        _send_str(c, "GET /two HTTP/1.1\r\n")
        usleep(200000)
        _send_str(c, "Host: x\r\nConnection: close\r\n\r\n")
        second = _read_until_close(c)
        _ = _close(c)
    except:
        pass
    _stop(srv[0])
    var ctx = _mode_name(mode)
    assert_true(first.endswith("hi /one"), ctx + ": " + first)
    assert_true(second.startswith("HTTP/1.1 200 OK\r\n"), ctx + ": " + second)
    assert_true(second.endswith("hi /two"), ctx + ": " + second)


def test_keepalive_gap_longer_than_the_deadline_is_not_a_timeout() raises:
    _check_keepalive_gap(SERVE)


def test_keepalive_gap_is_not_a_timeout_on_the_cancellable_loop() raises:
    _check_keepalive_gap(SERVE_CANCELLABLE)


def test_date_on_the_io_uring_buffer_ring() raises:
    _check_date_after_slow_handler(SERVE_BUFFER_RING)
    _check_date_after_idle(SERVE_BUFFER_RING)


def test_deadline_is_kept_when_the_buffer_ring_is_requested() raises:
    """A request deadline makes ``FLARE_BUFRING_HANDLER=1`` fall back to
    the reactor loop, so the deadline is still enforced."""
    _check_trickled_head_408(SERVE_BUFFER_RING, "GET")
    _check_keepalive_gap(SERVE_BUFFER_RING)


def test_date_and_deadline_without_io_uring() raises:
    _check_date_after_slow_handler(SERVE_NO_IO_URING)
    _check_date_after_idle(SERVE_NO_IO_URING)
    _check_trickled_head_408(SERVE_NO_IO_URING, "GET")
    _check_keepalive_gap(SERVE_NO_IO_URING)


def test_partial_request_behind_pipelined_ones_is_served() raises:
    var srv = _spawn(_deadline_config(1000, 5000))
    var got = String("")
    try:
        var c = _connect_loopback(srv[1])
        _send_str(c, _get("/1") + _get("/2") + "GET /3 HTTP/1.1\r\nHo")
        usleep(300000)
        _send_str(c, "st: x\r\nConnection: close\r\n\r\n")
        got = _read_until_close(c)
        _ = _close(c)
    except:
        pass
    _stop(srv[0])
    assert_equal(_count(got, "HTTP/1.1 200 OK\r\n"), 3, got)
    var a = got.find("hi /1").or_else(-1)
    var b = got.find("hi /2").or_else(-1)
    var d = got.find("hi /3").or_else(-1)
    assert_true(a >= 0 and b > a and d > b, "out of order: " + got)
    assert_equal(len(_dates(got)), 3)


def test_disabled_deadline_allows_a_long_trickle() raises:
    var srv = _spawn(_deadline_config(0, 1000))
    var got = String("")
    try:
        var c = _connect_loopback(srv[1])
        _send_str(c, "GET /trickle HTTP/1.1\r\n")
        for i in range(8):
            usleep(300000)
            _send_str(c, "X-" + String(i) + ": v\r\n")
        _send_str(c, "Host: x\r\nConnection: close\r\n\r\n")
        got = _read_until_close(c)
        _ = _close(c)
    except:
        pass
    _stop(srv[0])
    assert_true(got.startswith("HTTP/1.1 200 OK\r\n"), "got: " + got)
    assert_true(got.endswith("hi /trickle"), got)


def _next_rand(s: UInt64) -> UInt64:
    """One step of a 64-bit linear congruential generator (Knuth MMIX)."""
    return s * 6364136223846793005 + 1442695040888963407


def test_random_splits_of_a_pipelined_stream_are_served_in_order() raises:
    """Property: eight requests (GETs and a POST with a body) cut at
    seeded random points and sent with short gaps are all answered, in
    order, each with one valid ``Date``, under a 1 s request deadline."""
    # A local generator, so the process-wide RNG is left alone.
    var state: UInt64 = 20261203
    for round in range(4):
        var raw = String("")
        for i in range(7):
            if i == 3:
                raw += (
                    "POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length:"
                    " 11\r\n\r\nhello world"
                )
            else:
                raw += _get("/r" + String(i))
        raw += _get("/r7", close=True)
        var srv = _spawn(_deadline_config(1000, 5000))
        var got = String("")
        var sent = 0
        var done = 0
        try:
            var c = _connect_loopback(srv[1])
            sent = _now_s()
            var pos = 0
            var n = raw.byte_length()
            while pos < n:
                state = _next_rand(state)
                var step = 1 + Int((state >> 33) % 41)
                var end = min(pos + step, n)
                _send_str(c, String(raw[byte=pos:end]))
                pos = end
                state = _next_rand(state)
                usleep(Int((state >> 33) % 4) * 1000)
            got = _read_until_close(c)
            done = _now_s()
            _ = _close(c)
        except:
            pass
        _stop(srv[0])
        var ctx = "round " + String(round)
        assert_equal(_count(got, "HTTP/1.1 200 OK\r\n"), 8, ctx + ": " + got)
        var at = 0
        for i in range(8):
            var body = "got 11" if i == 3 else "hi /r" + String(i)
            var j = got.find("\r\n\r\n" + body, at).or_else(-1)
            assert_true(j >= at, ctx + ": response " + String(i) + " missing")
            at = j + 4
        var ds = _dates(got)
        assert_equal(len(ds), 8)
        for i in range(8):
            _assert_current(ds[i], sent, done, ctx)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
