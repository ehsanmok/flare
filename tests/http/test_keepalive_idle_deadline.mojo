"""Idle deadline of keep-alive connections, measured on the wire.

A connection is closed once it has been idle for ``idle_timeout_ms``:
never while requests keep arriving inside the timeout, never much later
than the timeout after its last activity, and never by a timer left
over from an earlier connection on the same fd. The same holds when the
timer switches to another value while a response is being written
(``write_timeout_ms``) or is cleared while a handler runs.

Each check runs against a forked server on loopback: the single-worker
``serve`` loop, the HTTP/1.1 ``serve_cancellable`` loop and, for the
core keep-alive checks, the multi-worker ``serve``. The idle timeout is
1 s and every timing bound keeps at least 300 ms of margin.
"""

from std.ffi import c_int, c_size_t, get_errno
from std.memory import stack_allocation
from std.testing import assert_equal, assert_true, TestSuite
from std.time import perf_counter_ns

from flare.http import (
    FnHandler,
    HttpServer,
    Request,
    Response,
    ServerConfig,
    WithCancel,
    ok,
)
from flare.net import SocketAddr
from flare.net._libc import (
    AF_INET,
    MSG_DONTWAIT,
    MSG_NOSIGNAL,
    MSG_PEEK,
    SOCK_STREAM,
    SOL_SOCKET,
    SO_NOSIGPIPE,
    SO_RCVTIMEO,
    TIMEVAL_SIZE,
    _close,
    _connect,
    _fill_sockaddr_in,
    _recv,
    _send,
    _setsockopt,
    _socket,
    _strerror,
)
from flare.testing import fork_server, kill_forked_server
from flare.utils import exit, fork, usleep


comptime IDLE_MS = 1000
comptime _HUGE_MB = 32

comptime LOOP_SERVE = 0
comptime LOOP_CANCELLABLE = 1
comptime LOOP_MULTICORE = 2


# ── Server ──────────────────────────────────────────────────────────────────


def _app(req: Request) raises -> Response:
    if req.url == "/stall":
        # Longer than the idle timeout: the connection is busy, not idle.
        usleep(1_500_000)
        return ok("stall")
    if req.url == "/huge":
        # Far larger than the loopback socket buffers, so a client that
        # stops reading leaves the server stuck in a partial write.
        var body = String(capacity_bytes=_HUGE_MB * 1024 * 1024)
        var kb = "x" * 1024
        for _ in range(_HUGE_MB * 1024):
            body += kb
        return ok(body)
    return ok("hi " + req.url)


def _spawn(loop: Int, var config: ServerConfig) raises -> Tuple[Int, UInt16]:
    var srv = HttpServer.bind(SocketAddr.localhost(0), config^)
    var port = UInt16(srv.local_addr().port)
    if loop == LOOP_SERVE:
        return (fork_server(srv^, _app, startup_us=250_000), port)
    var pid = fork()
    if pid < 0:
        raise Error("fork failed")
    if pid == 0:
        try:
            if loop == LOOP_CANCELLABLE:
                srv.serve_cancellable(WithCancel(FnHandler(_app)))
            else:
                srv.serve(FnHandler(_app), num_workers=2, pin_cores=False)
        except:
            pass
        exit()
    usleep(400_000)
    return (Int(pid), port)


def _idle_config(idle_ms: Int = IDLE_MS) -> ServerConfig:
    return ServerConfig(idle_timeout_ms=idle_ms)


# ── Client helpers ──────────────────────────────────────────────────────────


def _now_ms() -> Int:
    return Int(perf_counter_ns() // 1_000_000)


def _set_recv_timeout(fd: c_int, ms: Int):
    var tv = stack_allocation[16, UInt8]()
    for i in range(16):
        tv[unsafe_offset=i] = UInt8(0)
    var sec = ms // 1000
    var usec = (ms % 1000) * 1000
    for i in range(8):
        tv[unsafe_offset=i] = UInt8((sec >> (8 * i)) & 0xFF)
        tv[unsafe_offset=8 + i] = UInt8((usec >> (8 * i)) & 0xFF)
    _ = _setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, tv, TIMEVAL_SIZE)


def _connect_loopback(port: UInt16) raises -> c_int:
    var c = _socket(AF_INET, SOCK_STREAM, c_int(0))
    if c < c_int(0):
        raise Error("socket() failed: " + _strerror(get_errno().value))
    var sa = stack_allocation[16, UInt8]()
    for i in range(16):
        sa[unsafe_offset=i] = UInt8(0)
    var ip = stack_allocation[4, UInt8]()
    ip[unsafe_offset=0] = UInt8(127)
    ip[unsafe_offset=1] = UInt8(0)
    ip[unsafe_offset=2] = UInt8(0)
    ip[unsafe_offset=3] = UInt8(1)
    _fill_sockaddr_in(sa, port, ip)
    if _connect(c, sa, c_int(16).cast[DType.uint32]()) < c_int(0):
        var msg = _strerror(get_errno().value)
        _ = _close(c)
        raise Error("connect failed: " + msg)
    _set_recv_timeout(c, 3000)
    if SO_NOSIGPIPE != c_int(0):
        var one = stack_allocation[4, UInt8]()
        one[unsafe_offset=0] = UInt8(1)
        for i in range(1, 4):
            one[unsafe_offset=i] = UInt8(0)
        _ = _setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, one, 4)
    return c


def _send_str(fd: c_int, s: String) -> Bool:
    var b = s.as_bytes()
    var n = _send(fd, b.unsafe_ptr(), c_size_t(len(b)), c_int(MSG_NOSIGNAL))
    return Int(n) == len(b)


def _content_length(head: String) -> Int:
    var lower = head.lower()
    var i = lower.find("content-length:").or_else(-1)
    if i < 0:
        return -1
    var j = i + 15
    var n = 0
    var seen = False
    while j < head.byte_length():
        var c = Int(head.as_bytes()[j])
        if c >= 48 and c <= 57:
            n = n * 10 + (c - 48)
            seen = True
        elif seen or (c != 32 and c != 9):
            break
        j += 1
    return n if seen else -1


def _read_response(fd: c_int) -> String:
    """One whole response (head plus ``Content-Length`` body), or whatever
    arrived before the connection closed or the receive timed out."""
    var got = String("")
    var buf = stack_allocation[4096, UInt8]()
    while True:
        var end = got.find("\r\n\r\n").or_else(-1)
        if end >= 0:
            var cl = _content_length(String(got[byte=0:end]))
            if cl >= 0 and got.byte_length() >= end + 4 + cl:
                return got
        var n = _recv(fd, buf, c_size_t(4096), c_int(0))
        if Int(n) <= 0:
            return got
        for i in range(Int(n)):
            got += chr(Int(buf[unsafe_offset=i]))


def _errno_is_again(e: Int) -> Bool:
    return e == 11 or e == 35


def _is_open(fd: c_int) -> Bool:
    """Whether the server still holds the connection open (no FIN or RST
    has arrived), without consuming anything."""
    var b = stack_allocation[1, UInt8]()
    var n = _recv(fd, b, c_size_t(1), MSG_PEEK | MSG_DONTWAIT)
    if Int(n) > 0:
        return True
    if Int(n) == 0:
        return False
    return _errno_is_again(Int(get_errno().value))


def _ms_until_closed(fd: c_int, limit_ms: Int) -> Int:
    """Block until the server closes ``fd``; return the elapsed ms, or -1
    if it was still open after ``limit_ms``."""
    _set_recv_timeout(fd, limit_ms)
    var t0 = _now_ms()
    var buf = stack_allocation[256, UInt8]()
    while True:
        var n = _recv(fd, buf, c_size_t(256), c_int(0))
        if Int(n) == 0:
            return _now_ms() - t0
        if Int(n) < 0:
            if _errno_is_again(Int(get_errno().value)):
                return -1
            return _now_ms() - t0
        if _now_ms() - t0 > limit_ms:
            return -1


def _get(path: String) -> String:
    return "GET " + path + " HTTP/1.1\r\nHost: x\r\n\r\n"


# ── Requests inside the timeout keep the connection open ───────────────────


def _check_paced_requests_keep_connection_open(loop: Int) raises:
    """One request every 400 ms for 4.4 s, four times the idle timeout,
    all on one connection: each one is answered."""
    var srv = _spawn(loop, _idle_config())
    var answered = 0
    comptime N = 12
    try:
        var c = _connect_loopback(srv[1])
        for i in range(N):
            if not _send_str(c, _get("/k" + String(i))):
                break
            var r = _read_response(c)
            if not ("200 OK" in r and ("hi /k" + String(i)) in r):
                break
            answered += 1
            usleep(400_000)
        _ = _close(c)
    except:
        pass
    kill_forked_server(srv[0])
    assert_equal(answered, N, "a keep-alive connection closed while in use")


def test_paced_requests_keep_connection_open() raises:
    _check_paced_requests_keep_connection_open(LOOP_SERVE)


def test_paced_requests_keep_connection_open_cancellable() raises:
    _check_paced_requests_keep_connection_open(LOOP_CANCELLABLE)


def test_paced_requests_keep_connection_open_multicore() raises:
    _check_paced_requests_keep_connection_open(LOOP_MULTICORE)


# ── The connection closes one idle timeout after its last request ──────────


def _check_close_one_timeout_after_last_request(
    loop: Int, gap_before_request_us: Int
) raises:
    """Accept, wait ``gap_before_request_us``, send one request, go quiet.

    The connection is still open 700 ms after the response and closed
    by 1500 ms after it, whether the request came early in the timeout
    armed at accept (the deadline moves past that first expiry) or late
    in it (the expiry is close to the new deadline).
    """
    var srv = _spawn(loop, _idle_config())
    var answered = False
    var open_at_700 = False
    var closed_after = -1
    try:
        var c = _connect_loopback(srv[1])
        usleep(gap_before_request_us)
        _ = _send_str(c, _get("/once"))
        answered = "hi /once" in _read_response(c)
        var t0 = _now_ms()
        usleep(700_000)
        open_at_700 = _is_open(c)
        var waited = _ms_until_closed(c, 1500)
        if waited >= 0:
            closed_after = _now_ms() - t0
        _ = _close(c)
    except:
        pass
    kill_forked_server(srv[0])
    assert_true(answered, "setup: the request was not answered")
    assert_true(open_at_700, "closed before the idle timeout ran out")
    assert_true(
        closed_after >= 0 and closed_after <= 1500,
        "not closed within 1.5 s of the last response: " + String(closed_after),
    )


def test_request_early_in_timeout_closes_one_timeout_later() raises:
    _check_close_one_timeout_after_last_request(LOOP_SERVE, 100_000)


def test_request_late_in_timeout_closes_one_timeout_later() raises:
    _check_close_one_timeout_after_last_request(LOOP_SERVE, 800_000)


def test_request_early_in_timeout_closes_one_timeout_later_cancellable() raises:
    _check_close_one_timeout_after_last_request(LOOP_CANCELLABLE, 100_000)


def test_request_late_in_timeout_closes_one_timeout_later_cancellable() raises:
    _check_close_one_timeout_after_last_request(LOOP_CANCELLABLE, 800_000)


def test_request_early_in_timeout_closes_one_timeout_later_multicore() raises:
    _check_close_one_timeout_after_last_request(LOOP_MULTICORE, 100_000)


def _check_many_requests_then_quiet(loop: Int) raises:
    """Five quick requests, each moving the deadline, then quiet: the
    close still lands one timeout after the last response."""
    var srv = _spawn(loop, _idle_config())
    var answered = 0
    var open_at_700 = False
    var closed_after = -1
    try:
        var c = _connect_loopback(srv[1])
        for i in range(5):
            _ = _send_str(c, _get("/m" + String(i)))
            if ("hi /m" + String(i)) in _read_response(c):
                answered += 1
            usleep(150_000)
        var t0 = _now_ms() - 150
        usleep(550_000)
        open_at_700 = _is_open(c)
        if _ms_until_closed(c, 1500) >= 0:
            closed_after = _now_ms() - t0
        _ = _close(c)
    except:
        pass
    kill_forked_server(srv[0])
    assert_equal(answered, 5, "setup: not every request was answered")
    assert_true(open_at_700, "closed before the idle timeout ran out")
    assert_true(
        closed_after >= 0 and closed_after <= 1500,
        "not closed within 1.5 s of the last response: " + String(closed_after),
    )


def test_many_requests_then_quiet_closes_one_timeout_later() raises:
    _check_many_requests_then_quiet(LOOP_SERVE)


def test_many_requests_then_quiet_closes_one_timeout_later_cancellable() raises:
    _check_many_requests_then_quiet(LOOP_CANCELLABLE)


# ── Partial heads: every read counts as activity ───────────────────────────


def _check_partial_head_reads_extend_the_deadline(loop: Int) raises:
    """After one request, the next head arrives in pieces 600 ms apart
    (1.8 s in all, longer than the idle timeout): it is answered."""
    var srv = _spawn(loop, _idle_config())
    var first = String("")
    var second = String("")
    try:
        var c = _connect_loopback(srv[1])
        _ = _send_str(c, _get("/a"))
        first = _read_response(c)
        usleep(600_000)
        _ = _send_str(c, "GET /b HTTP/1.1\r\n")
        usleep(600_000)
        _ = _send_str(c, "Host: x\r\n")
        usleep(600_000)
        _ = _send_str(c, "X-Last: 1\r\n\r\n")
        second = _read_response(c)
        _ = _close(c)
    except:
        pass
    kill_forked_server(srv[0])
    assert_true("hi /a" in first, "setup: first request failed: " + first)
    assert_true("hi /b" in second, "trickled head was cut off: " + second)


def test_partial_head_reads_extend_the_deadline() raises:
    _check_partial_head_reads_extend_the_deadline(LOOP_SERVE)


def test_partial_head_reads_extend_the_deadline_cancellable() raises:
    _check_partial_head_reads_extend_the_deadline(LOOP_CANCELLABLE)


def _check_stalled_partial_head_is_closed(loop: Int) raises:
    """After one request, half a head arrives 300 ms later and then
    nothing: the connection closes one timeout after that last byte."""
    var srv = _spawn(loop, _idle_config())
    var first = String("")
    var open_at_700 = False
    var closed_after = -1
    try:
        var c = _connect_loopback(srv[1])
        _ = _send_str(c, _get("/a"))
        first = _read_response(c)
        usleep(300_000)
        _ = _send_str(c, "GET /b HTTP/1.1\r\nHost:")
        var t0 = _now_ms()
        usleep(700_000)
        open_at_700 = _is_open(c)
        if _ms_until_closed(c, 1500) >= 0:
            closed_after = _now_ms() - t0
        _ = _close(c)
    except:
        pass
    kill_forked_server(srv[0])
    assert_true("hi /a" in first, "setup: first request failed: " + first)
    assert_true(open_at_700, "closed before the idle timeout ran out")
    assert_true(
        closed_after >= 0 and closed_after <= 1500,
        "a stalled partial head was not closed within 1.5 s: "
        + String(closed_after),
    )


def test_stalled_partial_head_is_closed() raises:
    _check_stalled_partial_head_is_closed(LOOP_SERVE)


def test_stalled_partial_head_is_closed_cancellable() raises:
    _check_stalled_partial_head_is_closed(LOOP_CANCELLABLE)


# ── A connection that never sends is closed one timeout after accept ───────


def _check_silent_connection_closes_on_time(loop: Int) raises:
    var srv = _spawn(loop, _idle_config())
    var open_at_700 = False
    var closed_after = -1
    try:
        var c = _connect_loopback(srv[1])
        var t0 = _now_ms()
        usleep(700_000)
        open_at_700 = _is_open(c)
        if _ms_until_closed(c, 1500) >= 0:
            closed_after = _now_ms() - t0
        _ = _close(c)
    except:
        pass
    kill_forked_server(srv[0])
    assert_true(open_at_700, "a silent connection closed too early")
    assert_true(
        closed_after >= 0 and closed_after <= 1500,
        "a silent connection was not closed within 1.5 s: "
        + String(closed_after),
    )


def test_silent_connection_closes_on_time() raises:
    _check_silent_connection_closes_on_time(LOOP_SERVE)


def test_silent_connection_closes_on_time_cancellable() raises:
    _check_silent_connection_closes_on_time(LOOP_CANCELLABLE)


# ── A handler longer than the idle timeout is not an idle connection ───────


def _check_slow_handler_is_not_idle(loop: Int) raises:
    """A 1.5 s handler on a connection whose idle timer was armed by the
    previous request: the idle timer passing mid-handler does not drop the
    response."""
    var srv = _spawn(loop, _idle_config())
    var first = String("")
    var stall = String("")
    try:
        var c = _connect_loopback(srv[1])
        _ = _send_str(c, _get("/a"))
        first = _read_response(c)
        usleep(200_000)
        _ = _send_str(c, _get("/stall"))
        stall = _read_response(c)
        _ = _close(c)
    except:
        pass
    kill_forked_server(srv[0])
    assert_true("hi /a" in first, "setup: first request failed: " + first)
    assert_true(
        "200 OK" in stall and "stall" in stall,
        "a slow handler's response was dropped: " + stall,
    )


def test_slow_handler_is_not_idle() raises:
    _check_slow_handler_is_not_idle(LOOP_SERVE)


def test_slow_handler_is_not_idle_cancellable() raises:
    _check_slow_handler_is_not_idle(LOOP_CANCELLABLE)


def test_body_gap_longer_than_idle_timeout_is_tolerated_cancellable() raises:
    """Mid-body the timer is the body timeout (30 s), not the idle one."""
    var srv = _spawn(LOOP_CANCELLABLE, _idle_config())
    var got = String("")
    try:
        var c = _connect_loopback(srv[1])
        _ = _send_str(
            c,
            (
                "POST /slow-body HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n"
                "\r\nhello"
            ),
        )
        usleep(1_500_000)
        _ = _send_str(c, "world")
        got = _read_response(c)
        _ = _close(c)
    except:
        pass
    kill_forked_server(srv[0])
    assert_true("hi /slow-body" in got, "slow body was cut off: " + got)


# ── Write timeout: the deadline moves both ways while writing ──────────────


def _drain_count(fd: c_int, recv_timeout_ms: Int) -> Int:
    """Read until close or ``recv_timeout_ms`` of silence; return the byte
    count."""
    _set_recv_timeout(fd, recv_timeout_ms)
    var total = 0
    var buf = stack_allocation[65536, UInt8]()
    while True:
        var n = _recv(fd, buf, c_size_t(65536), c_int(0))
        if Int(n) <= 0:
            return total
        total += Int(n)


def _huge_response_len() -> Int:
    return _HUGE_MB * 1024 * 1024


def _check_stalled_reader_hits_write_timeout(loop: Int) raises:
    """Idle timeout 5 s, write timeout 400 ms: a client that stops reading
    a 32 MiB response is cut off by the shorter write timeout, well before
    the idle timeout, so it never receives the whole body."""
    var srv = _spawn(
        loop, ServerConfig(idle_timeout_ms=5000, write_timeout_ms=400)
    )
    var head = String("")
    var total = 0
    try:
        var c = _connect_loopback(srv[1])
        _ = _send_str(c, _get("/huge"))
        usleep(2_000_000)
        var buf = stack_allocation[64, UInt8]()
        var n = _recv(c, buf, c_size_t(64), c_int(0))
        for i in range(Int(n) if Int(n) > 0 else 0):
            head += chr(Int(buf[unsafe_offset=i]))
        total = (Int(n) if Int(n) > 0 else 0) + _drain_count(c, 1500)
        _ = _close(c)
    except:
        pass
    kill_forked_server(srv[0])
    assert_true(head.startswith("HTTP/1.1 200"), "setup: no response: " + head)
    assert_true(
        total < _huge_response_len(),
        "a stalled reader was not cut off by the write timeout",
    )


def test_stalled_reader_hits_write_timeout() raises:
    _check_stalled_reader_hits_write_timeout(LOOP_SERVE)


def test_stalled_reader_hits_write_timeout_cancellable() raises:
    _check_stalled_reader_hits_write_timeout(LOOP_CANCELLABLE)


def _check_reader_pause_inside_write_timeout(loop: Int) raises:
    """Idle timeout 1 s, write timeout 10 s: a client that pauses 1.5 s
    before reading a 32 MiB response still receives all of it, and the
    connection then serves another request."""
    var srv = _spawn(
        loop, ServerConfig(idle_timeout_ms=IDLE_MS, write_timeout_ms=10_000)
    )
    var total = 0
    var after = String("")
    try:
        var c = _connect_loopback(srv[1])
        _ = _send_str(c, _get("/huge"))
        usleep(1_500_000)
        # Read exactly the head and the body, nothing more.
        var buf = stack_allocation[65536, UInt8]()
        var head = String("")
        while not Bool(head.find("\r\n\r\n")):
            var n = _recv(c, buf, c_size_t(1), c_int(0))
            if Int(n) <= 0:
                break
            head += chr(Int(buf[unsafe_offset=0]))
        var want = _content_length(head)
        _set_recv_timeout(c, 3000)
        while want > 0 and total < want:
            var room = want - total
            var n = _recv(
                c, buf, c_size_t(room if room < 65536 else 65536), c_int(0)
            )
            if Int(n) <= 0:
                break
            total += Int(n)
        _ = _send_str(c, _get("/after"))
        after = _read_response(c)
        _ = _close(c)
    except:
        pass
    kill_forked_server(srv[0])
    assert_equal(
        total, _huge_response_len(), "a paused reader lost its response"
    )
    assert_true("hi /after" in after, "connection lost after a long write")


def test_reader_pause_inside_write_timeout() raises:
    _check_reader_pause_inside_write_timeout(LOOP_SERVE)


def test_reader_pause_inside_write_timeout_cancellable() raises:
    _check_reader_pause_inside_write_timeout(LOOP_CANCELLABLE)


# ── idle_timeout_ms = 0 disables the timer ─────────────────────────────────


def _check_disabled_idle_timeout(loop: Int) raises:
    var srv = _spawn(loop, _idle_config(0))
    var first = String("")
    var second = String("")
    try:
        var c = _connect_loopback(srv[1])
        _ = _send_str(c, _get("/a"))
        first = _read_response(c)
        usleep(1_500_000)
        _ = _send_str(c, _get("/b"))
        second = _read_response(c)
        _ = _close(c)
    except:
        pass
    kill_forked_server(srv[0])
    assert_true("hi /a" in first, "setup: first request failed: " + first)
    assert_true("hi /b" in second, "closed with the idle timeout off")


def test_disabled_idle_timeout_keeps_connection() raises:
    _check_disabled_idle_timeout(LOOP_SERVE)


def test_disabled_idle_timeout_keeps_connection_cancellable() raises:
    _check_disabled_idle_timeout(LOOP_CANCELLABLE)


# ── A closed connection's timer never reaches its fd's next owner ──────────


def _check_successor_survives_predecessor_deadline(loop: Int) raises:
    """A makes requests at 0, 300 and 600 ms (each moving its deadline)
    and closes. B, opened right after on what is usually the same fd,
    makes requests across the moments A's timer was first due (1 s) and
    last due (1.6 s): every one is answered on the same connection."""
    var srv = _spawn(loop, _idle_config())
    var a_answered = 0
    var b_answered = 0
    try:
        var t0 = _now_ms()
        var a = _connect_loopback(srv[1])
        for i in range(3):
            _ = _send_str(a, _get("/a" + String(i)))
            if ("hi /a" + String(i)) in _read_response(a):
                a_answered += 1
            if i < 2:
                usleep(300_000)
        _ = _close(a)
        usleep(20_000)
        var b = _connect_loopback(srv[1])
        # Requests at about 0.7, 1.15, 1.6, 2.05 and 2.5 s after A opened.
        for i in range(5):
            var due = 700 + 450 * i
            var wait = due - (_now_ms() - t0)
            if wait > 0:
                usleep(wait * 1000)
            _ = _send_str(b, _get("/b" + String(i)))
            if ("hi /b" + String(i)) in _read_response(b):
                b_answered += 1
            else:
                break
        _ = _close(b)
    except:
        pass
    kill_forked_server(srv[0])
    assert_equal(a_answered, 3, "setup: A's requests were not answered")
    assert_equal(b_answered, 5, "B was closed by A's timer")


def test_successor_survives_predecessor_deadline() raises:
    _check_successor_survives_predecessor_deadline(LOOP_SERVE)


def test_successor_survives_predecessor_deadline_cancellable() raises:
    _check_successor_survives_predecessor_deadline(LOOP_CANCELLABLE)


# ── Many keep-alive connections at once ─────────────────────────────────────


def _check_many_paced_connections(loop: Int) raises:
    """40 connections each send a request every 300 ms for 3 s (three
    idle timeouts): every request on every connection is answered, and
    after they all go quiet each one is closed within 1.5 s."""
    comptime C = 40
    comptime ROUNDS = 10
    var srv = _spawn(loop, _idle_config())
    var answered = 0
    var closed = 0
    try:
        var cs = List[c_int]()
        for _ in range(C):
            cs.append(_connect_loopback(srv[1]))
        for r in range(ROUNDS):
            for i in range(C):
                _ = _send_str(cs[i], _get("/r" + String(r)))
            for i in range(C):
                if ("hi /r" + String(r)) in _read_response(cs[i]):
                    answered += 1
            usleep(300_000)
        var t0 = _now_ms()
        for i in range(C):
            var left = 1500 - (_now_ms() - t0)
            if left > 0 and _ms_until_closed(cs[i], left) >= 0:
                closed += 1
            _ = _close(cs[i])
    except:
        pass
    kill_forked_server(srv[0])
    assert_equal(answered, C * ROUNDS, "a busy keep-alive connection closed")
    assert_equal(closed, C, "idle connections were not all closed on time")


def test_many_paced_connections() raises:
    _check_many_paced_connections(LOOP_SERVE)


def test_many_paced_connections_cancellable() raises:
    _check_many_paced_connections(LOOP_CANCELLABLE)


def main() raises:
    print("=" * 60)
    print("test_keepalive_idle_deadline.mojo - keep-alive idle deadline")
    print("=" * 60)
    TestSuite.discover_tests[__functions_in_module()]().run()
