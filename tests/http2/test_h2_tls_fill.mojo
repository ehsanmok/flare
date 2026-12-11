"""HTTP/2 over TLS: a fill that crosses the SSL_read chunk size.

The TLS fill returns to the reactor after a short read only when
``SSL_has_pending`` reports nothing buffered. Requests already decrypted
inside OpenSSL therefore must still be served even when one event's
plaintext spans more than one ``SSL_read`` chunk, and the connection must
stay usable afterwards.

A real TLS server is forked and driven with a real ``TlsStream`` client.
"""

from std.memory import stack_allocation
from std.testing import assert_equal, assert_true, TestSuite

from flare.http import HttpServer, Request, Response, ServerConfig, ok
from flare.http._h2_conn_handle import Http2ConnHandle, TLS_FILL_DRAINED
from flare.http._reactor.tls_transport import TlsTransport
from flare.http2 import HpackHeader, Http2ClientConnection, Http2Config
from flare.net import IpAddr, SocketAddr
from flare.tcp import TcpListener
from flare.testing import fork_server, kill_forked_server
from flare.tls import TlsConfig, TlsStream
from flare.tls._server_ffi import ServerCtx
from flare.utils import exit, fork, usleep, waitpid


comptime _SERVER_CRT: String = "tests/certs/server.crt"
comptime _SERVER_KEY: String = "tests/certs/server.key"
comptime _CA_CRT: String = "tests/certs/ca.crt"

comptime _RECV_TIMEOUT_MS: Int = 8000

# Enough requests, each carrying a header, that the plaintext crosses the
# fill's 8 KiB ``SSL_read`` chunk at least once.
comptime _BATCH: Int = 50
"""Stay under the server's advertised SETTINGS_MAX_CONCURRENT_STREAMS."""
comptime _BATCHES: Int = 4
comptime _REQUESTS: Int = _BATCH * _BATCHES


def _describe(req: Request) raises -> Response:
    var s = req.method + " " + req.url + " " + String(len(req.body)) + "\n"
    for i in range(req.headers.len()):
        s += req.headers.name_at(i) + ": " + req.headers.value_at(i) + "\n"
    if len(req.body) > 0:
        s += String(unsafe_from_utf8=Span[UInt8, _](req.body))
    return ok(s)


def _alpn_h2() -> List[String]:
    var a = List[String]()
    a.append("h2")
    return a^


def _client(port: UInt16) raises -> TlsStream:
    var cfg = TlsConfig(ca_bundle=_CA_CRT)
    cfg.alpn = _alpn_h2()
    var s = TlsStream.connect("localhost", port, cfg)
    assert_equal(s.alpn_selected(), "h2")
    s.set_recv_timeout(_RECV_TIMEOUT_MS)
    return s^


def _pump_until_ready(
    mut s: TlsStream, mut hc: Http2ClientConnection, sids: List[Int]
) raises:
    """Read server frames until every stream in ``sids`` has a complete
    response, writing back any client frames. A stalled read raises."""
    var buf = stack_allocation[16384, UInt8]()
    while True:
        var all_ready = True
        for i in range(len(sids)):
            if not hc.response_ready(sids[i]):
                all_ready = False
                break
        if all_ready:
            break
        var n = s.read(buf, 16384)
        if n <= 0:
            break
        var chunk = List[UInt8](capacity=n)
        for i in range(n):
            chunk.append(buf[unsafe_offset=i])
        hc.feed(Span[UInt8, _](chunk))
        var back = hc.drain()
        if len(back) > 0:
            s.write_all(Span[UInt8, _](back))
    for i in range(len(sids)):
        assert_true(hc.response_ready(sids[i]), "a response was not delivered")


def test_h2_requests_spanning_read_chunks_are_all_answered() raises:
    """Many requests in one TLS write whose plaintext exceeds one
    ``SSL_read`` are all answered, in order, and the session still
    serves a later request."""
    var srv = HttpServer.bind_tls(
        SocketAddr.localhost(0),
        _SERVER_CRT,
        _SERVER_KEY,
        alpn=_alpn_h2(),
        config=ServerConfig(),
    )
    var port = srv.local_addr().port
    var pid = fork_server(srv^, _describe)
    try:
        var s = _client(port)
        try:
            var hc = Http2ClientConnection()
            var empty = List[UInt8]()
            var filler = String("")
            for _ in range(200):
                filler += "f"
            var done = 0
            for _ in range(_BATCHES):
                var sids = List[Int](capacity=_BATCH)
                for i in range(_BATCH):
                    var sid = hc.next_stream_id()
                    var headers = List[HpackHeader]()
                    headers.append(HpackHeader("x-fill", filler))
                    hc.send_request(
                        sid,
                        "GET",
                        "https",
                        "localhost",
                        "/fill" + String(done + i),
                        headers,
                        Span[UInt8, _](empty),
                    )
                    sids.append(sid)
                # One write per batch; its plaintext crosses one
                # SSL_read chunk (>8 KiB of HEADERS frames).
                s.write_all(Span[UInt8, _](hc.drain()))
                _pump_until_ready(s, hc, sids)
                for i in range(_BATCH):
                    var resp = hc.take_response(sids[i])
                    assert_equal(resp.status, 200)
                    assert_true(
                        String(
                            unsafe_from_utf8=Span[UInt8, _](resp.body)
                        ).startswith("GET /fill" + String(done + i) + " 0"),
                        "response out of order or truncated",
                    )
                done += _BATCH

            var sid = hc.next_stream_id()
            var none = List[HpackHeader]()
            hc.send_request(
                sid,
                "GET",
                "https",
                "localhost",
                "/after",
                none,
                Span[UInt8, _](empty),
            )
            s.write_all(Span[UInt8, _](hc.drain()))
            var tail = List[Int]()
            tail.append(sid)
            _pump_until_ready(s, hc, tail)
            var last = hc.take_response(sid)
            assert_equal(last.status, 200)
            assert_true(
                String(unsafe_from_utf8=Span[UInt8, _](last.body)).startswith(
                    "GET /after 0"
                )
            )
        finally:
            s.close()
    finally:
        kill_forked_server(pid)


def _run_client(port: Int) -> None:
    """Child: handshake, then two HEADERS frames in two TLS records with
    no pause, then stay open so the server's read sees both records."""
    usleep(60000)
    try:
        var cfg = TlsConfig(ca_bundle=_CA_CRT)
        cfg.alpn = _alpn_h2()
        var s = TlsStream.connect("localhost", UInt16(port), cfg)
        var hc = Http2ClientConnection()
        var empty = List[UInt8]()
        var none = List[HpackHeader]()
        var sid = hc.next_stream_id()
        hc.send_request(
            sid, "GET", "https", "localhost", "/aa", none, Span[UInt8, _](empty)
        )
        s.write_all(Span[UInt8, _](hc.drain()))
        sid = hc.next_stream_id()
        hc.send_request(
            sid, "GET", "https", "localhost", "/bb", none, Span[UInt8, _](empty)
        )
        s.write_all(Span[UInt8, _](hc.drain()))
        usleep(500000)
        s.close()
    except:
        pass
    exit()


def test_h2_one_fill_reads_one_short_record() raises:
    """With two records queued, one TLS fill returns after the first
    short record and leaves the second in the socket for the next
    event."""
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

    # Accept and complete the handshake without the reactor.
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

    var handle = Http2ConnHandle(server^, Http2Config())
    handle.attach_tls(transport^)

    # First event: the short record ends the fill, so only the first
    # stream's HEADERS frame is in ``inbound``.
    var inbound = List[UInt8]()
    assert_equal(handle._tls_fill_inbound(inbound), TLS_FILL_DRAINED)
    handle.h2.feed(Span[UInt8, _](inbound))
    var ids = handle.h2.take_completed_streams()
    assert_equal(len(ids), 1)
    var first_sid = ids[0]
    assert_equal(handle.h2.take_request(first_sid).url, "/aa")

    # Second event: the record left in the socket is read and served.
    # The first stream can still be listed until its response is queued,
    # so look only at the stream this fill newly completed.
    inbound.clear()
    assert_equal(handle._tls_fill_inbound(inbound), TLS_FILL_DRAINED)
    handle.h2.feed(Span[UInt8, _](inbound))
    var ids2 = handle.h2.take_completed_streams()
    var served = List[String]()
    for i in range(len(ids2)):
        if ids2[i] != first_sid:
            served.append(handle.h2.take_request(ids2[i]).url)
    assert_equal(len(served), 1)
    assert_equal(served[0], "/bb")

    _ = handle^
    listener.close()
    waitpid(pid)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
