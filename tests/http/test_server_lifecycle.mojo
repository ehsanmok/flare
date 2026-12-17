"""Reactor connection lifecycle: timers, pipelining, half-close.

These drive a real forked reactor over loopback with raw sockets, so
the timings are generous: the default idle timeout is 500 ms and each
test stays well clear of it where it has to.
"""

from std.testing import assert_equal, assert_true, assert_false, TestSuite
from std.ffi import c_int, c_size_t
from std.memory import stack_allocation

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
    _shutdown,
    _send,
    _socket,
    _strerror,
    get_errno,
)
from flare.utils import SIGKILL, exit, fork, kill, usleep, waitpid


def _b(s: String) -> List[UInt8]:
    var out = List[UInt8](capacity=s.byte_length())
    for c in s.as_bytes():
        out.append(c)
    return out^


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
    # 2 s receive timeout: a server that wrongly keeps the connection
    # open makes the test fail on its assertion instead of hanging.
    var tv = stack_allocation[16, UInt8]()
    for i in range(16):
        (tv.unsafe_offset(i)).unsafe_write(UInt8(0))
    (tv.unsafe_offset(0)).unsafe_write(UInt8(2))
    _ = _setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, tv, TIMEVAL_SIZE)
    # A server that closes early must fail the assertion, not SIGPIPE
    # the test process (macOS has no MSG_NOSIGNAL; Linux passes it).
    if SO_NOSIGPIPE != c_int(0):
        var one = stack_allocation[4, UInt8]()
        (one.unsafe_offset(0)).unsafe_write(UInt8(1))
        for i in range(1, 4):
            (one.unsafe_offset(i)).unsafe_write(UInt8(0))
        _ = _setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, one, 4)
    return c


def _hello(req: Request) raises -> Response:
    if req.url == "/slow":
        # Longer than the gap between a peer's next request and its idle
        # deadline, so the loop is still inside this handler when that
        # deadline passes.
        usleep(300000)
        return ok("slow")
    if req.url == "/stall":
        # Longer than the whole 500 ms idle timeout.
        usleep(700000)
        return ok("stall")
    if req.url == "/big":
        # Big enough to overflow the socket send buffer, so the write
        # goes partial and completes on later writable edges.
        var body = String(capacity_bytes=4 * 1024 * 1024)
        for _ in range(4 * 1024):
            body += "x" * 1024
        return ok(body)
    return ok("hi " + req.url)


def _spawn(var config: ServerConfig) raises -> Tuple[Int, UInt16]:
    var srv = HttpServer.bind(SocketAddr.localhost(0), config^)
    var port = UInt16(srv.local_addr().port)
    var pid = fork()
    if pid == 0:
        try:
            srv.serve(_hello)
        except:
            pass
        exit()
    usleep(250000)
    return (Int(pid), port)


def _stop(pid: Int):
    _ = kill(pid, SIGKILL)
    waitpid(pid)


def _send_str(fd: c_int, s: String):
    var b = _b(s)
    _ = _send(fd, b.unsafe_ptr(), c_size_t(len(b)), c_int(MSG_NOSIGNAL))


def _read_until_close(fd: c_int) -> String:
    # Bounded by the socket's 2 s receive timeout, not a read count:
    # some responses here are megabytes.
    var got = String("")
    var buf = stack_allocation[65536, UInt8]()
    while True:
        var n = _recv(fd, buf, c_size_t(65536), c_int(0))
        if Int(n) <= 0:
            break
        for i in range(Int(n)):
            got += chr(Int(buf[unsafe_offset=i]))
    return got


def _read_some(fd: c_int) -> String:
    var got = String("")
    var buf = stack_allocation[4096, UInt8]()
    var n = _recv(fd, buf, c_size_t(4096), c_int(0))
    for i in range(Int(n) if Int(n) > 0 else 0):
        got += chr(Int(buf[unsafe_offset=i]))
    return got


# ── A closed connection's timer must not fire on its fd's next owner ────────


def test_stale_idle_timer_does_not_kill_the_next_connection() raises:
    var srv = _spawn(ServerConfig())
    var pid = srv[0]
    var port = srv[1]
    var got = String("")
    try:
        # A: one keep-alive request, which arms a 500 ms idle timer on
        # the server, then close. The server frees the fd at EOF.
        var a = _connect_loopback(port)
        _send_str(a, "GET /a HTTP/1.1\r\nHost: x\r\n\r\n")
        _ = _read_some(a)
        _ = _close(a)
        usleep(20000)
        # B reuses the fd number. It trickles its head every 150 ms, so
        # its own idle timer keeps being re-armed, until well past the
        # moment A's timer was due.
        var b = _connect_loopback(port)
        var parts = List[String]()
        parts.append("GET /b HTTP/1.1\r\n")
        parts.append("Host: x\r\n")
        parts.append("X-1: 1\r\n")
        parts.append("X-2: 2\r\n")
        parts.append("X-3: 3\r\n")
        parts.append("Connection: close\r\n\r\n")
        for i in range(len(parts)):
            _send_str(b, parts[i])
            usleep(150000)
        got = _read_until_close(b)
        _ = _close(b)
    except:
        pass
    _stop(pid)
    assert_true("hi /b" in got, "B was closed by A's stale timer: " + got)


# ── The idle timer must not beat a request that is already waiting ─────────


def _spawn_cancellable() raises -> Tuple[Int, UInt16]:
    """Same as ``_spawn`` but on the HTTP/1.1-only ``serve_cancellable``
    loop, which has its own copy of the timer handling."""
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var port = UInt16(srv.local_addr().port)
    var pid = fork()
    if pid == 0:
        try:
            srv.serve_cancellable(WithCancel(FnHandler(_hello)))
        except:
            pass
        exit()
    usleep(250000)
    return (Int(pid), port)


def _check_waiting_request_is_served(srv: Tuple[Int, UInt16]) raises:
    """B was idle 350 ms (under the 500 ms limit) when it sent its second
    request, but the loop was inside A's 300 ms handler, so by the time it
    polled again B's deadline had passed. The loop expired B before it
    looked at B's request, closing the connection without an answer."""
    var first = String("")
    var second = String("")
    var slow = String("")
    try:
        var b = _connect_loopback(srv[1])
        _send_str(b, "GET /fast HTTP/1.1\r\nHost: x\r\n\r\n")
        first = _read_some(b)
        # B's 500 ms idle timer starts when its response went out.
        usleep(300000)
        var a = _connect_loopback(srv[1])
        _send_str(a, "GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
        usleep(50000)
        # B sends at about 350 ms idle; the loop is busy until ~600 ms.
        _send_str(b, "GET /fast HTTP/1.1\r\nHost: x\r\n\r\n")
        second = _read_some(b)
        slow = _read_some(a)
        _ = _close(a)
        _ = _close(b)
    except:
        pass
    _stop(srv[0])
    assert_true("200 OK" in first, "setup: first request failed: " + first)
    assert_true("slow" in slow, "setup: the slow handler did not run: " + slow)
    assert_true(
        "200 OK" in second,
        "the waiting request was dropped by the idle timer: [" + second + "]",
    )


def test_waiting_request_is_served_even_if_its_idle_timer_expired_meanwhile() raises:
    _check_waiting_request_is_served(_spawn(ServerConfig()))


def test_waiting_request_is_served_on_the_cancellable_loop() raises:
    _check_waiting_request_is_served(_spawn_cancellable())


def _check_requests_behind_a_full_poll_are_served(
    srv: Tuple[Int, UInt16]
) raises:
    """More connections had a request waiting than one poll returns (64),
    and the loop was inside a handler past their idle deadline. The ones
    whose events did not fit in the next poll were reaped with the request
    unread, so their clients got a reset instead of a response."""
    comptime N = 100
    var answered = 0
    var stall = String("")
    try:
        var cs = List[c_int]()
        for _ in range(N):
            cs.append(_connect_loopback(srv[1]))
        # Accepted now: each gets its 500 ms idle timer.
        usleep(100000)
        var a = _connect_loopback(srv[1])
        _send_str(a, "GET /stall HTTP/1.1\r\nHost: x\r\n\r\n")
        usleep(100000)
        # About 200 ms into the idle timeout, while the loop is busy
        # until about 800 ms.
        for i in range(N):
            _send_str(cs[i], "GET /q HTTP/1.1\r\nHost: x\r\n\r\n")
        stall = _read_some(a)
        for i in range(N):
            if "200 OK" in _read_some(cs[i]):
                answered += 1
            _ = _close(cs[i])
        _ = _close(a)
    except:
        pass
    _stop(srv[0])
    assert_true("stall" in stall, "setup: the stall handler did not run")
    assert_equal(answered, N, "requests waiting behind a full poll were reset")


def test_requests_behind_a_full_poll_are_served() raises:
    _check_requests_behind_a_full_poll_are_served(_spawn(ServerConfig()))


def test_requests_behind_a_full_poll_are_served_on_the_cancellable_loop() raises:
    _check_requests_behind_a_full_poll_are_served(_spawn_cancellable())


def test_idle_keepalive_connection_is_still_closed_after_the_timeout() raises:
    """Serving waiting requests first must not weaken the timeout: a
    keep-alive connection that really goes quiet is still closed."""
    var srv = _spawn(ServerConfig())
    var answered = False
    var closed = False
    try:
        var c = _connect_loopback(srv[1])
        _send_str(c, "GET /a HTTP/1.1\r\nHost: x\r\n\r\n")
        answered = "200 OK" in _read_some(c)
        # Quiet from here: the 500 ms timer closes it inside the client's
        # 2 s receive timeout, so recv sees EOF (0), not a timeout (-1).
        var buf = stack_allocation[64, UInt8]()
        closed = Int(_recv(c, buf, c_size_t(64), c_int(0))) == 0
        _ = _close(c)
    except:
        pass
    _stop(srv[0])
    assert_true(answered, "setup: first request failed")
    assert_true(closed, "an idle keep-alive connection stayed open")


# ── Connections that send nothing, or almost nothing ───────────────────────


def test_silent_connection_is_closed_by_the_idle_timer() raises:
    var srv = _spawn(ServerConfig())
    var closed = False
    try:
        var c = _connect_loopback(srv[1])
        # Send nothing. The 500 ms idle timer is armed at accept, so the
        # server closes well inside the client's 2 s receive timeout:
        # recv returns 0 (EOF) rather than -1 (timed out).
        var buf = stack_allocation[64, UInt8]()
        var n = _recv(c, buf, c_size_t(64), c_int(0))
        closed = Int(n) == 0
        _ = _close(c)
    except:
        pass
    _stop(srv[0])
    assert_true(closed, "a connection that never sent a byte stayed open")


def test_trickled_head_hits_the_request_deadline() raises:
    var srv = _spawn(
        ServerConfig(
            idle_timeout_ms=500,
            request_timeout_ms=1200,
            handler_timeout_ms=0,
            read_body_timeout_ms=0,
        )
    )
    var got = String("")
    try:
        var c = _connect_loopback(srv[1])
        _send_str(c, "GET /slow HTTP/1.1\r\n")
        # One header line every 300 ms: inside the idle timeout every
        # time, but the whole head never completes.
        for i in range(8):
            usleep(300000)
            _send_str(c, "X-" + String(i) + ": v\r\n")
        got = _read_until_close(c)
        _ = _close(c)
    except:
        pass
    _stop(srv[0])
    assert_true("HTTP/1.1 408" in got, "trickled head was not cut off: " + got)


# ── Pipelined requests already in the buffer are served ────────────────────


def _count(hay: String, needle: String) -> Int:
    var n = 0
    var i = hay.find(needle).or_else(-1)
    while i >= 0:
        n += 1
        i = hay.find(needle, i + needle.byte_length()).or_else(-1)
    return n


def test_six_pipelined_requests_in_one_segment() raises:
    var srv = _spawn(ServerConfig())
    var got = String("")
    try:
        var c = _connect_loopback(srv[1])
        var raw = String("")
        for i in range(5):
            raw += "GET /p" + String(i) + " HTTP/1.1\r\nHost: x\r\n\r\n"
        raw += "GET /last HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
        _send_str(c, raw)
        got = _read_until_close(c)
        _ = _close(c)
    except:
        pass
    _stop(srv[0])
    assert_equal(_count(got, "HTTP/1.1 200"), 6, "got: " + got)
    assert_true("hi /last" in got, "last pipelined request lost")


def test_request_pipelined_behind_a_partial_write() raises:
    var srv = _spawn(ServerConfig(idle_timeout_ms=2000))
    var got = String("")
    try:
        var c = _connect_loopback(srv[1])
        _send_str(
            c,
            (
                "GET /big HTTP/1.1\r\nHost: x\r\n\r\n"
                "GET /after HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
            ),
        )
        # Do not read yet: the 4 MB response fills the socket buffers
        # and the server's write goes partial.
        usleep(200000)
        got = _read_until_close(c)
        _ = _close(c)
    except:
        pass
    _stop(srv[0])
    assert_equal(_count(got, "HTTP/1.1 200"), 2)
    assert_true("hi /after" in got, "request behind the big response lost")


# ── A half-close after a complete request still gets its response ──────────


def test_half_close_after_a_request_still_gets_a_response() raises:
    var srv = _spawn(ServerConfig())
    var got = String("")
    try:
        var c = _connect_loopback(srv[1])
        # What ``printf 'GET ...' | nc -N host port`` does: send the
        # request, then shutdown(SHUT_WR). Request and FIN can land in
        # the same drain.
        _send_str(c, "GET /hc HTTP/1.1\r\nHost: x\r\n\r\n")
        _ = _shutdown(c, c_int(1))
        got = _read_until_close(c)
        _ = _close(c)
    except:
        pass
    _stop(srv[0])
    assert_true("hi /hc" in got, "half-closed request was dropped: " + got)
    assert_true("Connection: close" in got, "should announce close: " + got)


# ── Upgrade: h2c only where the connection can actually migrate ────────────


comptime _H2C_UPGRADE = (
    "GET /u HTTP/1.1\r\nHost: x\r\nConnection: Upgrade, HTTP2-Settings,"
    " close\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n"
)


def test_h2c_upgrade_on_a_loop_that_cannot_migrate_is_served_as_h1() raises:
    """The HTTP/1.1-only loop (``serve_cancellable``) cannot migrate to h2c.

    It used to send the 101 and then spin on the write-armed fd forever.
    """
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var port = UInt16(srv.local_addr().port)
    var pid = fork()
    if pid == 0:
        try:
            srv.serve_cancellable(WithCancel(FnHandler(_hello)))
        except:
            pass
        exit()
    usleep(250000)
    var got = String("")
    try:
        var c = _connect_loopback(port)
        _send_str(c, _H2C_UPGRADE)
        got = _read_until_close(c)
        _ = _close(c)
    except:
        pass
    _stop(Int(pid))
    assert_false("101" in got, "offered an upgrade it cannot carry out: " + got)
    assert_true("hi /u" in got, "request not served as HTTP/1.1: " + got)


def test_h2c_upgrade_still_switches_on_the_unified_loop() raises:
    var srv = _spawn(ServerConfig())
    var got = String("")
    try:
        var c = _connect_loopback(srv[1])
        _send_str(c, _H2C_UPGRADE)
        got = _read_some(c)
        _ = _close(c)
    except:
        pass
    _stop(srv[0])
    assert_true(
        got.startswith("HTTP/1.1 101"), "upgrade no longer offered: " + got
    )


# ── Uploads: 100-continue, and bodies slower than the idle timeout ─────────


def test_expect_continue_gets_an_interim_response() raises:
    var srv = _spawn(ServerConfig())
    var first = String("")
    var rest = String("")
    try:
        var c = _connect_loopback(srv[1])
        _send_str(
            c,
            (
                "POST /up HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\n"
                "Content-Length: 5\r\nConnection: close\r\n\r\n"
            ),
        )
        # curl waits for this before it sends the body.
        first = _read_some(c)
        _send_str(c, "hello")
        rest = _read_until_close(c)
        _ = _close(c)
    except:
        pass
    _stop(srv[0])
    assert_true(
        first.startswith("HTTP/1.1 100 Continue\r\n\r\n"),
        "no interim response: " + first,
    )
    assert_true("hi /up" in (first + rest), "upload not served: " + rest)


def test_body_gap_longer_than_idle_timeout_is_tolerated() raises:
    # Default config: idle 500 ms, body 30 s. A pause mid-body is a body
    # timeout matter, not an idle one.
    var srv = _spawn(ServerConfig())
    var got = String("")
    try:
        var c = _connect_loopback(srv[1])
        _send_str(
            c,
            (
                "POST /slow-body HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n"
                "Connection: close\r\n\r\nhello"
            ),
        )
        usleep(900000)
        _send_str(c, "world")
        got = _read_until_close(c)
        _ = _close(c)
    except:
        pass
    _stop(srv[0])
    assert_true("hi /slow-body" in got, "slow body was cut off: " + got)


def main() raises:
    print("=" * 60)
    print("test_server_lifecycle.mojo — reactor connection lifecycle")
    print("=" * 60)
    print()
    TestSuite.discover_tests[__functions_in_module()]().run()
