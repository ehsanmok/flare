"""TLS receive drain returns to the reactor after a short read.

A readable event that finds one short TLS record and no plaintext
buffered inside OpenSSL ends the drain there: the next record stays in
the socket for the next level-triggered event. Before this, the drain
issued one more ``SSL_read`` that found the next record (or, once the
socket was empty, paid a ``recv(2)`` that returned ``EAGAIN``).

The client writes two requests before the server reads, so one event
genuinely has two records available. The handler's reply names the
request, so the queued responses show how many requests an event served.
"""

from std.testing import assert_true, TestSuite

from flare.http import Request, Response, ServerConfig, ok
from flare.http._reactor.tls_transport import TlsTransport
from flare.http._server_reactor_impl import ConnHandle, STATE_WRITING
from flare.http.handler import FnHandler
from flare.net import IpAddr, SocketAddr
from flare.tcp import TcpListener
from flare.tls import TlsConfig, TlsStream
from flare.tls._server_ffi import ServerCtx
from flare.utils import exit, fork, usleep, waitpid


comptime _SERVER_CRT: String = "tests/certs/server.crt"
comptime _SERVER_KEY: String = "tests/certs/server.key"
comptime _CA_CRT: String = "tests/certs/ca.crt"


def _describe(req: Request) raises -> Response:
    return ok(req.method + " " + req.url + " " + String(len(req.body)) + "\n")


def _bytes(s: String) -> List[UInt8]:
    var out = List[UInt8](capacity=s.byte_length())
    for b in s.as_bytes():
        out.append(b)
    return out^


def _run_client(port: Int) -> None:
    """Child: handshake, two requests in two TLS records, then stay open
    so both records are queued before the server's first read."""
    usleep(60000)
    try:
        var s = TlsStream.connect(
            "localhost", UInt16(port), TlsConfig(ca_bundle=_CA_CRT)
        )
        s.write_all(
            Span[UInt8, _](_bytes("GET /aa HTTP/1.1\r\nHost: h\r\n\r\n"))
        )
        s.write_all(
            Span[UInt8, _](_bytes("GET /bb HTTP/1.1\r\nHost: h\r\n\r\n"))
        )
        usleep(500000)
        s.close()
    except:
        pass
    exit()


def test_one_event_serves_only_the_record_it_read() raises:
    """With two records queued, one readable event serves the first and
    leaves the second for the next event."""
    var ctx = ServerCtx.new(_SERVER_CRT, _SERVER_KEY)
    var listener = TcpListener.bind(
        SocketAddr(IpAddr.parse("127.0.0.1"), UInt16(0))
    )
    var port = listener.local_addr().port

    var pid = fork()
    if pid == 0:
        listener.close()
        _run_client(Int(port))
        return  # unreachable; _run_client calls exit()

    var server = listener.accept()
    server._socket.set_nonblocking(True)
    var transport = TlsTransport(ctx, Int(server._socket.fd))
    for _ in range(20000):
        if transport.established() or transport.closed():
            break
        _ = transport.do_handshake()
        usleep(200)
    assert_true(transport.established(), "handshake did not complete")
    # Both records are queued before the server's first read.
    usleep(300000)

    var ch = ConnHandle(server^)
    ch.attach_tls(transport^)
    var cfg = ServerConfig()
    var h = FnHandler(_describe)

    # First event: the short record ends the drain, so the second record
    # is still unread.
    ch.short_read_ok = True
    _ = ch.on_readable(h, cfg)
    var first = String(unsafe_from_utf8=Span[UInt8, _](ch.write_buf))
    assert_true("GET /aa" in first, "the first record was not served")
    assert_true(
        "GET /bb" not in first,
        "one event drained a second record instead of returning to the reactor",
    )

    # Flush, then the next event serves the record left in the socket.
    while ch.state == STATE_WRITING:
        var step = ch.on_writable(cfg)
        if step.done or not step.want_write:
            break
    ch.short_read_ok = True
    _ = ch.on_readable(h, cfg)
    var second = String(unsafe_from_utf8=Span[UInt8, _](ch.write_buf))
    assert_true(
        "GET /bb" in second, "the record left in the socket was not served"
    )

    _ = ch^
    listener.close()
    waitpid(pid)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
