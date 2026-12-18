"""Deferred responses: behaviour ``test_deferred_response_server.mojo`` does not pin.

- a pipelined batch whose later request parks still flushes the earlier
  responses at once, and the request behind the parked one waits;
- a request read together with its FIN (half-close) that parks is still
  answered, then the connection closes;
- more than ``max_header_size`` pipelined bytes behind a parked request
  are held back (read interest dropped) and served, in order, afterwards;
- ``Poll.writable``; a ``poll`` that returns another deferral is a 500;
- a placeholder dropped by ``Response.reset`` / kept by ``lower``;
- ``H2cTestClient`` answers a deferral 500 (no loop to park on).

The server runs in-process on an OS thread so the test can read the
``Pending``'s own release counters.
"""

from std.atomic import Atomic
from std.ffi import c_int, external_call
from std.memory import Layout, Pointer, alloc
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.http import HttpServer, Request, Response, ServerConfig, ok
from flare.http.cancel import CancelReason
from flare.http._park import park_deadline_ms
from flare.http.deferred import (
    Park,
    Pending,
    Poll,
    defer,
    pending_deadline_ms,
)
from flare.http.handler import Handler
from flare.net import SocketAddr
from flare.runtime._libc_time import libc_nanosleep_ms
from flare.runtime._thread import ThreadHandle
from flare.tcp import TcpStream
from flare.testing import H2cTestClient

comptime _I64P = Pointer[Scalar[DType.int64], MutUntrackedOrigin]
comptime _Opaque = Pointer[UInt8, MutUntrackedOrigin]

comptime C_POLLS = 0
comptime C_REL = 1
comptime C_REASON = 2  # last release reason + 1
comptime C_FD = 3  # pipe read end handed to the next /d request
comptime C_GATE = 4  # pipe read end /gate blocks on
comptime C_IN = 5  # 1 once /gate is inside the handler


def _cells() -> Int:
    var p = alloc(Layout[Int64](length=8)).unsafe_leak()
    for i in range(8):
        p[unsafe_offset=i] = Int64(0)
    return Int(p)


def _cell(base: Int, i: Int) -> _I64P:
    return _I64P(unsafe_from_address=base + i * 8)


def _ld(base: Int, i: Int) -> Int:
    return Int(Atomic[Int64].load(_cell(base, i)))


def _st(base: Int, i: Int, v: Int):
    Atomic[Int64].store(_cell(base, i), Int64(v))


def _pipe() raises -> List[Int]:
    var fds = List[c_int](length=2, fill=0)
    if external_call["pipe", c_int](fds.unsafe_ptr()) != 0:
        raise Error("pipe() failed")
    return [Int(fds[0]), Int(fds[1])]


def _close(fd: Int):
    _ = external_call["close", c_int](c_int(fd))


def _write(fd: Int, s: String):
    var b = s.as_bytes()
    _ = external_call["write", Int](c_int(fd), b.unsafe_ptr(), UInt(len(b)))


comptime K_READ = 0  # park readable on the pipe; body = bytes until EOF
comptime K_WRITE = 1  # park writable on the pipe's write end, then answer
comptime K_NEST = 2  # first poll returns Poll.ready(defer(...))


struct _P(Pending):
    var ctr: Int
    var kind: Int
    var fd: Int
    var body: List[UInt8]
    var armed: Bool

    def __init__(out self, ctr: Int, kind: Int, fd: Int):
        self.ctr = ctr
        self.kind = kind
        self.fd = fd
        self.body = List[UInt8]()
        self.armed = False

    def poll(mut self, mut park: Park) raises -> Poll:
        _ = Atomic[Int64].fetch_add(_cell(self.ctr, C_POLLS), Int64(1))
        if self.kind == K_NEST:
            return Poll.ready(defer(_P(self.ctr, K_READ, -1)))
        if not self.armed:
            self.armed = True
            if self.kind == K_WRITE:
                return Poll.writable(c_int(self.fd))
            return Poll.readable(c_int(self.fd))
        if self.kind == K_WRITE:
            return Poll.ready(ok("writable"))
        var buf = List[UInt8](length=4096, fill=0)
        var n = external_call["read", Int](
            c_int(self.fd), buf.unsafe_ptr(), UInt(4096)
        )
        if n == 0:
            return Poll.ready(
                ok(String(unsafe_from_utf8=Span[UInt8, _](self.body)))
            )
        for i in range(n):
            self.body.append(buf[i])
        return Poll.readable(c_int(self.fd))

    def release(mut self, reason: Int):
        _ = Atomic[Int64].fetch_add(_cell(self.ctr, C_REL), Int64(1))
        _st(self.ctr, C_REASON, reason + 1)


@fieldwise_init
struct _App(Copyable, Handler):
    var ctr: Int

    def serve(self, req: Request) raises -> Response:
        if req.url == "/d":
            return defer(_P(self.ctr, K_READ, _ld(self.ctr, C_FD)))
        if req.url == "/w":
            return defer(_P(self.ctr, K_WRITE, _ld(self.ctr, C_FD)))
        if req.url == "/nest":
            return defer(_P(self.ctr, K_NEST, -1))
        if req.url == "/gate":
            # Holds the worker until the test writes the gate pipe.
            _st(self.ctr, C_IN, 1)
            var b = List[UInt8](length=1, fill=0)
            _ = external_call["read", Int](
                c_int(_ld(self.ctr, C_GATE)), b.unsafe_ptr(), UInt(1)
            )
        return ok("plain")


struct _Run(Movable):
    var srv: Int
    var app: _App
    var started: Int

    def __init__(out self, srv: Int, var app: _App):
        self.srv = srv
        self.app = app^
        self.started = _cells()


def _null() -> _Opaque:
    return _Opaque(unsafe_from_address=1)


def _serve_entry(arg: _Opaque) -> _Opaque:
    var run = arg.unsafe_bitcast[_Run]()
    var srv = Pointer[HttpServer, MutUntrackedOrigin](
        unsafe_from_address=run[].srv
    )
    var app = run[].app.copy()
    _st(run[].started, 0, 1)
    try:
        srv[].serve(app^)
    except e:
        print("deferred test: serve raised:", e)
    return _null()


def _start(mut run: _Run) raises -> ThreadHandle:
    var th = ThreadHandle.spawn_os[_serve_entry](
        _Opaque(unsafe_from_address=Int(Pointer[_Run, _](to=run)))
    )
    for _ in range(5_000):
        if _ld(run.started, 0) == 1:
            break
        _ = libc_nanosleep_ms(1)
    _ = libc_nanosleep_ms(50)
    return th^


def _wait(base: Int, i: Int, target: Int) -> Bool:
    for _ in range(10_000):
        if _ld(base, i) >= target:
            return True
        _ = libc_nanosleep_ms(1)
    return False


def _wait_parked(srv: HttpServer, n: Int) -> Bool:
    for _ in range(10_000):
        if srv.park_stats().parked == n:
            return True
        _ = libc_nanosleep_ms(1)
    return False


def _req(path: String) -> String:
    return String("GET ") + path + " HTTP/1.1\r\nHost: x\r\n\r\n"


def _count(hay: String, needle: String) -> Int:
    var n = 0
    var left = hay
    var at = left.find(needle).or_else(-1)
    while at >= 0:
        n += 1
        var rest = String(left[byte = at + needle.byte_length() :])
        left = rest^
        at = left.find(needle).or_else(-1)
    return n


def _read_some(mut c: TcpStream, mut acc: String) -> Bool:
    var buf = List[UInt8](length=65536, fill=0)
    var n: Int
    try:
        n = c.read(buf.unsafe_ptr(), 65536)
    except:
        return False
    if n <= 0:
        return False
    acc += String(unsafe_from_utf8=Span[UInt8, _](buf)[0:n])
    return True


def test_pipelined_batch_flushes_before_a_later_request_parks() raises:
    """[plain, deferred, plain] in one segment: the first answer goes out
    while the second is parked; the third waits for the second."""
    var ctr = _cells()
    var p = _pipe()
    _st(ctr, C_FD, p[0])
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _App(ctr))
    var th = _start(run)
    var c = TcpStream.connect(srv.local_addr())
    c.set_recv_timeout(400)
    c.write_all((_req("/plain") + _req("/d") + _req("/plain")).as_bytes())
    var parked = _wait_parked(srv, 1)
    var early = String("")
    while _read_some(c, early):
        pass
    c.set_recv_timeout(10_000)
    _write(p[1], "second")
    _close(p[1])
    var all = early
    while _count(all, "HTTP/1.1 200") < 3:
        if not _read_some(c, all):
            break
    c.close()
    _ = srv.drain(timeout_ms=0)
    th.join()
    _close(p[0])
    assert_true(parked)
    assert_equal(
        _count(early, "HTTP/1.1 200"),
        1,
        "the response before the parked request was held back",
    )
    assert_true(early.endswith("plain"))
    assert_equal(_count(all, "HTTP/1.1 200"), 3)
    var second = all.find("second").or_else(-1)
    assert_true(second > 0 and all.endswith("plain"))
    assert_equal(_ld(ctr, C_REL), 1)
    assert_equal(_ld(ctr, C_REASON) - 1, CancelReason.NONE)


def test_request_read_with_its_fin_parks_and_is_answered() raises:
    """``nc -N``: request, then shutdown(SHUT_WR). When the FIN is read in
    the same drain as the request and the handler defers, the response is
    still written (with ``Connection: close``) and the connection closed,
    as on the synchronous path."""
    var ctr = _cells()
    var p = _pipe()
    var g = _pipe()
    _st(ctr, C_FD, p[0])
    _st(ctr, C_GATE, g[0])
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _App(ctr))
    var th = _start(run)
    # Hold the worker inside /gate so the request and the FIN of the
    # second connection are both queued before the worker reads them.
    var a = TcpStream.connect(srv.local_addr())
    a.set_recv_timeout(10_000)
    a.write_all(_req("/gate").as_bytes())
    var gated = _wait(ctr, C_IN, 1)
    var c = TcpStream.connect(srv.local_addr())
    c.set_recv_timeout(10_000)
    c.write_all(_req("/d").as_bytes())
    c.shutdown_write()
    _ = libc_nanosleep_ms(50)
    _write(g[1], "x")
    var first = String("")
    _ = _read_some(a, first)
    var parked = _wait_parked(srv, 1)
    # The FIN is level-triggered: a release for it would land here.
    _ = libc_nanosleep_ms(100)
    var still_parked = srv.park_stats().parked == 1
    _write(p[1], "late")
    _close(p[1])
    var all = String("")
    while _read_some(c, all):
        pass
    var buf = List[UInt8](length=1, fill=0)
    var eof = False
    try:
        eof = c.read(buf.unsafe_ptr(), 1) == 0
    except:
        pass
    c.close()
    a.close()
    _ = srv.drain(timeout_ms=0)
    th.join()
    _close(p[0])
    _close(g[0])
    _close(g[1])
    assert_true(gated and parked)
    assert_true(first.endswith("plain"))
    assert_true(still_parked, "the FIN read with the request ended the park")
    assert_true(
        all.startswith("HTTP/1.1 200") and all.endswith("late"),
        "request that arrived with its FIN was dropped: '" + all + "'",
    )
    assert_true("connection: close" in all.lower())
    assert_true(eof, "the connection was not closed after the response")
    assert_equal(_ld(ctr, C_REL), 1)
    assert_equal(_ld(ctr, C_REASON) - 1, CancelReason.NONE)
    assert_equal(srv.park_stats().released_peer, 0)


def test_parked_read_cap_holds_pipelined_bytes_then_serves_them() raises:
    """More than ``max_header_size`` bytes pipelined behind a parked
    request: reading stops at the cap, nothing is dispatched early, and
    every request is answered in order once the parked one completes."""
    comptime N = 600  # ~18 KB of pipelined requests, cap is 8 KB
    var ctr = _cells()
    var p = _pipe()
    _st(ctr, C_FD, p[0])
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _App(ctr))
    var th = _start(run)
    var c = TcpStream.connect(srv.local_addr())
    c.set_recv_timeout(300)
    c.write_all(_req("/d").as_bytes())
    var parked = _wait_parked(srv, 1)
    # The pipelined requests arrive while the first one is parked.
    var burst = String("")
    for _ in range(N):
        burst += _req("/plain")
    c.write_all(burst.as_bytes())
    var early = String("")
    var got_early = _read_some(c, early)
    c.set_recv_timeout(10_000)
    _write(p[1], "first")
    _close(p[1])
    var all = String("")
    while _count(all, "HTTP/1.1 200") < N + 1:
        if not _read_some(c, all):
            break
    c.close()
    _ = srv.drain(timeout_ms=0)
    th.join()
    _close(p[0])
    assert_true(parked)
    assert_false(got_early, "a pipelined request was served while parked")
    assert_equal(_count(all, "HTTP/1.1 200"), N + 1)
    # The parked request's answer is the first one on the wire.
    var head_end = all.find("\r\n\r\n").or_else(-1)
    assert_true(String(all[byte = head_end + 4 :]).startswith("first"))
    assert_true(all.endswith("plain"))
    assert_equal(_ld(ctr, C_REL), 1)
    assert_equal(srv.park_stats().completed, 1)


def test_poll_writable_parks_until_the_fd_is_writable() raises:
    var ctr = _cells()
    var p = _pipe()
    _st(ctr, C_FD, p[1])  # an empty pipe's write end is writable
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _App(ctr))
    var th = _start(run)
    var c = TcpStream.connect(srv.local_addr())
    c.set_recv_timeout(10_000)
    c.write_all(_req("/w").as_bytes())
    var all = String("")
    _ = _read_some(c, all)
    c.close()
    _ = _wait(ctr, C_REL, 1)
    _ = srv.drain(timeout_ms=0)
    th.join()
    _close(p[0])
    _close(p[1])
    assert_true(all.startswith("HTTP/1.1 200"))
    assert_true(all.endswith("writable"))
    assert_equal(_ld(ctr, C_POLLS), 2)
    assert_equal(_ld(ctr, C_REASON) - 1, CancelReason.NONE)


def test_poll_returning_another_deferral_is_500() raises:
    """``Poll.ready`` must carry a final response: a nested placeholder
    is answered 500, and both ``Pending``s are released, never parked
    again."""
    var ctr = _cells()
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _App(ctr))
    var th = _start(run)
    var c = TcpStream.connect(srv.local_addr())
    c.set_recv_timeout(10_000)
    c.write_all(_req("/nest").as_bytes())
    var all = String("")
    _ = _read_some(c, all)
    c.close()
    _ = _wait(ctr, C_REL, 2)
    _ = srv.drain(timeout_ms=0)
    th.join()
    var st = srv.park_stats()
    assert_true(all.startswith("HTTP/1.1 500"), all)
    assert_equal(_ld(ctr, C_POLLS), 1, "the nested Pending was polled")
    assert_equal(_ld(ctr, C_REL), 2)
    assert_equal(st.released_error, 1)
    assert_equal(st.parked, 0)
    assert_equal(st.admitted, 1)


def test_response_reset_releases_a_placeholder() raises:
    var ctr = _cells()
    var resp = defer(_P(ctr, K_READ, -1))
    assert_true(resp.is_deferred())
    resp.reset()
    assert_false(resp.is_deferred())
    assert_equal(resp.status, 200)
    assert_equal(_ld(ctr, C_REL), 1)
    assert_equal(_ld(ctr, C_REASON) - 1, CancelReason.REJECTED)
    assert_equal(_ld(ctr, C_POLLS), 0)


def test_lower_keeps_the_placeholder() raises:
    var ctr = _cells()
    var resp = defer(_P(ctr, K_READ, -1)).lower()
    assert_true(resp.is_deferred())
    assert_equal(_ld(ctr, C_REL), 0)
    _ = resp^
    assert_equal(_ld(ctr, C_REL), 1)


struct _Wide(Pending):
    """A ``Pending`` with a different size and a wider alignment than
    ``_P``, to check the erased head reads the deadline of either."""

    var wide: SIMD[DType.uint64, 4]
    var ctr: Int

    def __init__(out self, ctr: Int):
        self.wide = SIMD[DType.uint64, 4](7)
        self.ctr = ctr

    def poll(mut self, mut park: Park) raises -> Poll:
        return Poll.woken()

    def release(mut self, reason: Int):
        _ = Atomic[Int64].fetch_add(_cell(self.ctr, C_REL), Int64(1))
        _st(self.ctr, C_REASON, reason + 1)


def test_park_deadline_ms_only_shortens_the_server_bound() raises:
    var big = Int.max
    assert_equal(park_deadline_ms(0, 30_000), 30_000)
    assert_equal(park_deadline_ms(-1, 30_000), 30_000)
    assert_equal(park_deadline_ms(-big, 30_000), 30_000)
    assert_equal(park_deadline_ms(1, 30_000), 1)
    assert_equal(park_deadline_ms(29_999, 30_000), 29_999)
    assert_equal(park_deadline_ms(30_000, 30_000), 30_000)
    assert_equal(park_deadline_ms(30_001, 30_000), 30_000)
    assert_equal(park_deadline_ms(big, 30_000), 30_000)


def test_defer_stores_the_deadline_in_the_box() raises:
    var ctr = _cells()
    var a = defer(_P(ctr, K_READ, -1))
    var b = defer(_P(ctr, K_READ, -1), deadline_ms=200)
    var c = defer(_Wide(ctr))
    var d = defer(_Wide(ctr), deadline_ms=Int.max)
    assert_equal(pending_deadline_ms(a.deferred.addr), 0)
    assert_equal(pending_deadline_ms(b.deferred.addr), 200)
    assert_equal(pending_deadline_ms(c.deferred.addr), 0)
    assert_equal(pending_deadline_ms(d.deferred.addr), Int.max)
    # The deadline travels with the box through ``lower``.
    var e = defer(_Wide(ctr), deadline_ms=-5).lower()
    assert_equal(pending_deadline_ms(e.deferred.addr), -5)
    _ = a^
    _ = b^
    _ = c^
    _ = d^
    _ = e^
    # Dropping an unparked placeholder still releases each once.
    assert_equal(_ld(ctr, C_REL), 5)
    assert_equal(_ld(ctr, C_REASON) - 1, CancelReason.REJECTED)
    assert_equal(_ld(ctr, C_POLLS), 0)


def test_h2c_test_client_answers_a_deferral_500() raises:
    var ctr = _cells()
    var tc = H2cTestClient(_App(ctr))
    var resp = tc.get("/d")
    assert_equal(resp.status, 500)
    assert_false(resp.is_deferred())
    assert_equal(_ld(ctr, C_REL), 1)
    assert_equal(_ld(ctr, C_REASON) - 1, CancelReason.REJECTED)
    assert_equal(_ld(ctr, C_POLLS), 0)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
