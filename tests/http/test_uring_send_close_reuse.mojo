"""Regression: retiring a connection while ``IORING_OP_SEND`` is still in flight
must NOT close its fd or release its pooled ``write_buf`` before the kernel
posts the ``URING_OP_SEND`` CQE.

Previously ``_uring_cleanup_unified`` and ``_cleanup_conn_uring_br`` called
``close(fd)`` and ``buf_pool_release(write_buf)`` synchronously on peer EOF /
error even when ``send_in_flight == True`` (and only cancelled
``URING_OP_RECV``, not ``URING_OP_SEND``). Under keepalive / disconnect churn,
``accept()`` could reuse the closed ``fd`` before ``io_uring_enter()`` flushed
the queued ``IORING_OP_SEND`` SQE, causing the kernel to transmit the dead
connection's response bytes onto the newly accepted connection (duplicate
``Content-Length`` / response smuggling) and reading a ``buf_pool``-recycled
buffer mid-send.

This test forces ``FLARE_SUBMIT_SEND=1`` and ``FLARE_URING_INLINE_SEND_BATCH=0``
so every response uses ``IORING_OP_SEND``. Across 24 rounds it opens batches of
victim connections requesting a 128 KiB body, closes them abruptly with
``SO_LINGER(1, 0)`` (TCP RST) while sends are in flight, and immediately opens
probe connections (reusing the freed server fds) asserting every probe receives
its exact unique response with zero cross-connection bytes. Linux + io_uring
only; skips cleanly elsewhere.
"""

from std.ffi import c_int, c_size_t, c_uint, external_call
from std.memory import stack_allocation
from std.sys.info import CompilationTarget
from std.testing import assert_equal, assert_true, TestSuite

from flare.http import (
    FnHandlerCT,
    HttpServer,
    Request,
    Response,
    ServerConfig,
    ok,
)
from flare.net import SocketAddr
from flare.net._libc import (
    AF_INET,
    MSG_NOSIGNAL,
    SOCK_STREAM,
    SOL_SOCKET,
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
    get_errno,
)
from flare.runtime.uring_reactor import (
    UringCompletion,
    UringReactor,
    use_uring_backend,
)
from flare.utils import SIGKILL, exit, fork, kill, usleep, waitpid


comptime _SO_LINGER_LINUX: c_int = c_int(13)
comptime _ROUNDS: Int = 24
comptime _BATCH: Int = 16
comptime _BIG_BODY_LEN: Int = 131072


@always_inline
def _setenv(name: String, value: String, overwrite: c_int = c_int(1)) -> c_int:
    return external_call["setenv", c_int](
        name.unsafe_ptr(), value.unsafe_ptr(), overwrite
    )


def _server_config() -> ServerConfig:
    return ServerConfig(
        idle_timeout_ms=0,
        write_timeout_ms=0,
        read_body_timeout_ms=0,
        request_timeout_ms=0,
    )


def _handler(req: Request) raises -> Response:
    var target = req.url
    if target.startswith("/big/"):
        var tag = String("ID=") + String(target[byte=5:]) + String(":")
        var body = List[UInt8](capacity=_BIG_BODY_LEN)
        var tb = tag.as_bytes()
        for i in range(len(tb)):
            body.append(tb[i])
        while len(body) < _BIG_BODY_LEN:
            body.append(UInt8(ord("X")))
        return Response(status=200, body=body^)
    if target.startswith("/echo/"):
        return ok(String("ECHO:") + String(target[byte=6:]))
    return ok("ok")


def _connect_loopback(port: UInt16) raises -> c_int:
    var sa = stack_allocation[16, UInt8]()
    for i in range(16):
        sa.unsafe_offset(i).unsafe_write(UInt8(0))
    var ip = stack_allocation[4, UInt8]()
    ip.unsafe_offset(0).unsafe_write(UInt8(127))
    ip.unsafe_offset(1).unsafe_write(UInt8(0))
    ip.unsafe_offset(2).unsafe_write(UInt8(0))
    ip.unsafe_offset(3).unsafe_write(UInt8(1))
    _fill_sockaddr_in(sa, port, ip)
    for _ in range(100):
        var c = _socket(AF_INET, SOCK_STREAM, c_int(0))
        if c < c_int(0):
            raise Error("socket() failed: " + _strerror(get_errno().value))
        if _connect(c, sa, c_uint(16)) >= c_int(0):
            var tv = stack_allocation[16, UInt8]()
            for i in range(16):
                tv.unsafe_offset(i).unsafe_write(UInt8(0))
            tv.unsafe_offset(0).unsafe_write(UInt8(3))
            _ = _setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, tv, TIMEVAL_SIZE)
            return c
        _ = _close(c)
        usleep(20000)
    return c_int(-1)


def _rst_close(fd: c_int):
    """Force TCP RST on close so the server observes ECONNRESET/EOF immediately.
    """
    var linger = stack_allocation[8, UInt8]()
    for i in range(8):
        linger.unsafe_offset(i).unsafe_write(UInt8(0))
    linger.unsafe_offset(0).unsafe_write(UInt8(1))  # l_onoff = 1, l_linger = 0
    _ = _setsockopt(fd, SOL_SOCKET, _SO_LINGER_LINUX, linger, c_uint(8))
    _ = _close(fd)


def _send_all(fd: c_int, s: String):
    var b = s.as_bytes()
    var pos = 0
    while pos < len(b):
        var n = Int(
            _send(
                fd,
                b.unsafe_ptr().unsafe_offset(pos),
                c_size_t(len(b) - pos),
                c_int(MSG_NOSIGNAL),
            )
        )
        if n <= 0:
            return
        pos += n


def _recv_all(fd: c_int) -> String:
    var out = String("")
    var buf = stack_allocation[4096, UInt8]()
    while True:
        var n = Int(_recv(fd, buf, c_size_t(4096), c_int(0)))
        if n <= 0:
            break
        for i in range(n):
            out += chr(Int(buf[unsafe_offset=i]))
    return out^


def test_uring_cancel_send_unit() raises:
    comptime if not CompilationTarget.is_linux():
        return
    if not use_uring_backend():
        return
    var ureactor = UringReactor(64, enable_wakeup=False)
    ureactor.cancel_send(UInt64(0x1234))
    var comps = List[UringCompletion](capacity=16)
    _ = ureactor.poll(0, comps, 16, 10)


def test_uring_send_close_fd_reuse_no_corruption() raises:
    comptime if not CompilationTarget.is_linux():
        return
    if not use_uring_backend():
        return

    var srv = HttpServer.bind(SocketAddr.localhost(0), _server_config())
    var port = UInt16(srv.local_addr().port)

    var pid = fork()
    if pid == 0:
        _ = _setenv("FLARE_SUBMIT_SEND", "1")
        _ = _setenv("FLARE_URING_INLINE_SEND_BATCH", "0")
        try:
            srv.serve(FnHandlerCT[_handler]())
        except:
            pass
        exit()

    var ready = _connect_loopback(port)
    if ready < c_int(0):
        _ = kill(pid, SIGKILL)
        waitpid(pid)
        return
    _ = _close(ready)

    var failure = String("")
    try:
        for r in range(_ROUNDS):
            var victims = List[c_int](capacity=_BATCH)
            for i in range(_BATCH):
                var vfd = _connect_loopback(port)
                if vfd < c_int(0):
                    failure = "victim connect failed"
                    break
                victims.append(vfd)
                var req = (
                    String("GET /big/V")
                    + String(r)
                    + String("_")
                    + String(i)
                    + String(" HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                )
                _send_all(vfd, req)
            if failure.byte_length() > 0:
                for i in range(len(victims)):
                    _ = _close(victims[i])
                break

            # Brief yield so the server queues IORING_OP_SEND for the 128 KiB
            # victim responses, then RST-close all victims simultaneously.
            usleep(500)
            for i in range(len(victims)):
                _rst_close(victims[i])

            # Immediately open probe connections to reuse the server fds.
            var probes = List[c_int](capacity=_BATCH)
            for i in range(_BATCH):
                var pfd = _connect_loopback(port)
                if pfd < c_int(0):
                    failure = "probe connect failed"
                    break
                probes.append(pfd)
                var req = (
                    String("GET /echo/P")
                    + String(r)
                    + String("_")
                    + String(i)
                    + String(
                        " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection:"
                        " close\r\n\r\n"
                    )
                )
                _send_all(pfd, req)
            if failure.byte_length() > 0:
                for i in range(len(probes)):
                    _ = _close(probes[i])
                break

            for i in range(len(probes)):
                var resp = _recv_all(probes[i])
                _ = _close(probes[i])
                var expected_body = (
                    String("ECHO:P") + String(r) + String("_") + String(i)
                )
                var expected_cl = (
                    String("Content-Length: ")
                    + String(expected_body.byte_length())
                    + String("\r\n")
                )
                if not resp.startswith("HTTP/1.1 200 OK\r\n"):
                    failure = (
                        String("round ")
                        + String(r)
                        + String(" probe ")
                        + String(i)
                        + String(" bad status prefix: ")
                        + String(resp[byte=:80])
                    )
                    break
                if "ID=V" in resp:
                    failure = (
                        String("round ")
                        + String(r)
                        + String(" probe ")
                        + String(i)
                        + String(" smuggled victim bytes!")
                    )
                    break
                if expected_cl not in resp:
                    failure = (
                        String("round ")
                        + String(r)
                        + String(" probe ")
                        + String(i)
                        + String(" missing Content-Length: ")
                        + resp
                    )
                    break
                var sep = resp.find("\r\n\r\n")
                if not sep:
                    failure = "missing header/body separator"
                    break
                var body = String(resp[byte = sep.value() + 4 :])
                if body != expected_body:
                    failure = (
                        String("round ")
                        + String(r)
                        + String(" probe ")
                        + String(i)
                        + String(" body mismatch: expected '")
                        + expected_body
                        + String("' got len=")
                        + String(body.byte_length())
                    )
                    break
            if failure.byte_length() > 0:
                break
    except e:
        failure = String(e)

    _ = kill(pid, SIGKILL)
    waitpid(pid)
    assert_equal(failure, "")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
