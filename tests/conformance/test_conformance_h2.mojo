"""HTTP/2 conformance tests for h2c prior-knowledge (`http2/3.5/2`) and HEAD body suppression."""

from std.ffi import c_int, c_size_t
from std.memory import stack_allocation
from std.testing import TestSuite, assert_equal, assert_true

from flare.http import HttpServer, Request, Response, ServerConfig, ok
from flare.http2.frame import FrameType
from flare.net import SocketAddr
from flare.net._libc import (
    AF_INET,
    MSG_NOSIGNAL,
    SOCK_STREAM,
    _close,
    _connect,
    _fill_sockaddr_in,
    _recv,
    _send,
    _socket,
    _strerror,
    get_errno,
)
from flare.utils import SIGKILL, exit, fork, kill, usleep, waitpid


def _handler(req: Request) raises -> Response:
    return ok("flare-spec")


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
    return c


def _exchange_bytes(cfg: ServerConfig, send_raw: String) raises -> List[UInt8]:
    var srv = HttpServer.bind(SocketAddr.localhost(0), cfg.copy())
    var port = UInt16(srv.local_addr().port)
    var pid = fork()
    if pid == 0:
        try:
            srv.serve(_handler)
        except:
            pass
        exit()
    usleep(250_000)
    var got = List[UInt8]()
    try:
        var fd = _connect_loopback(port)
        var b = send_raw.as_bytes()
        _ = _send(fd, b.unsafe_ptr(), c_size_t(len(b)), c_int(MSG_NOSIGNAL))
        var buf = stack_allocation[4096, UInt8]()
        var tries = 0
        while tries < 50:
            tries += 1
            var n = _recv(fd, buf, c_size_t(4096), c_int(0))
            if Int(n) <= 0:
                break
            for i in range(Int(n)):
                got.append(buf[unsafe_offset=i])
        _ = _close(fd)
    except:
        pass
    _ = kill(pid, SIGKILL)
    waitpid(pid)
    return got^


def _assert_goaway_protocol_error(got: List[UInt8]) raises:
    assert_true(
        len(got) >= 17,
        "expected GOAWAY frame, got " + String(len(got)) + " bytes",
    )
    var length = (Int(got[0]) << 16) | (Int(got[1]) << 8) | Int(got[2])
    var ftype = got[3]
    assert_equal(ftype, FrameType.GOAWAY().value)
    assert_equal(length, 8)
    var err_code = (
        (Int(got[13]) << 24)
        | (Int(got[14]) << 16)
        | (Int(got[15]) << 8)
        | Int(got[16])
    )
    assert_equal(err_code, 1)  # PROTOCOL_ERROR


def test_h2c_only_invalid_preface_returns_goaway_epoll() raises:
    """RFC 9113 http2/3.5/2 on epoll/kqueue unified reactor with h2c_only=True.
    """
    var cfg = ServerConfig(h2c_only=True, use_uring_unified=False)
    var got = _exchange_bytes(cfg, "INVALID CONNECTION PREFACE\r\n\r\n")
    _assert_goaway_protocol_error(got)


def test_h2c_only_invalid_preface_returns_goaway_uring() raises:
    """RFC 9113 http2/3.5/2 on io_uring unified reactor with h2c_only=True."""
    var cfg = ServerConfig(h2c_only=True, use_uring_unified=True)
    var got = _exchange_bytes(cfg, "INVALID CONNECTION PREFACE\r\n\r\n")
    _assert_goaway_protocol_error(got)


def test_mixed_cleartext_keeps_h1_fallback() raises:
    """Default h2c_only=False continues to serve H/1.1 400 on malformed cleartext.
    """
    var cfg = ServerConfig(h2c_only=False, use_uring_unified=True)
    var got = _exchange_bytes(cfg, "INVALID CONNECTION PREFACE\r\n\r\n")
    var s = String(StringSpan(unsafe_from_utf8=Span(got)))
    assert_true(s.startswith("HTTP/1.1 400"), s)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
