"""Many concurrent requests over one QUIC connection.

Drives the multiplexed :class:`flare.http3.client.Http3ClientConnection`
API (:meth:`request` / :meth:`poll_responses` / :meth:`take_if_complete`)
against the real :class:`flare.quic.server.QuicListener` over loopback
UDP, pumped in lockstep on one thread (same harness as
``test_h3_client_e2e.mojo``).

Two requests are opened back-to-back on the one connection (two
distinct bidi streams) before any response is pumped, then a single
poll loop fans server bursts out across both in-flight streams. Each
response body must match its own request body, proving the demux keys
chunks to the right reader.
"""

from std.collections import List
from std.pathlib import Path
from std.testing import assert_equal, assert_true, assert_raises

from flare.http3 import (
    Http3ClientConnection,
    Http3Response,
    encode_response_headers,
    encode_response_data,
)
from flare.http.handler import Handler
from flare.http.request import Request
from flare.http.response import Response
from flare.http.server import ok
from flare.qpack import QpackHeader
from flare.quic.client import QuicClientConnection
from flare.quic.frame import (
    ResetStreamFrame,
    StreamFrame,
    encode_reset_stream,
    encode_stream,
)
from flare.quic.server import QuicListener, QuicServerConfig
from flare.quic.state import CONN_STATE_DRAINING
from flare.net import IpAddr, SocketAddr
from flare.tls import RustlsQuicConnector
from flare.udp import UdpSocket


comptime _FIXDIR: String = "tests/tls/fixtures/rustls-quic-client/"


def _read_file(path: String) raises -> String:
    return Path(path).read_text()


def _h3_alpn() -> List[String]:
    var a = List[String]()
    a.append(String("h3"))
    return a^


def _make_connector() raises -> RustlsQuicConnector:
    var ca = _read_file(_FIXDIR + "ca.pem")
    return RustlsQuicConnector(ca, _h3_alpn())


def _bind_server() raises -> QuicListener:
    var cert = _read_file(_FIXDIR + "cert.pem")
    var key = _read_file(_FIXDIR + "key.pem")
    var cfg = QuicServerConfig()
    cfg.host = String("127.0.0.1")
    cfg.port = UInt16(0)
    cfg.rustls_config.cert_chain_pem = cert^
    cfg.rustls_config.private_key_pem = key^
    cfg.rustls_config.alpn_protocols = _h3_alpn()
    return QuicListener.bind(cfg)


@fieldwise_init
struct _EchoBody(Copyable, Handler):
    """200 handler that echoes the request body verbatim."""

    def serve(self, req: Request) raises -> Response:
        var resp = ok(String(""))
        resp.body = req.body.copy()
        return resp^


def _server_dispatch(mut server: QuicListener) raises:
    var handler = _EchoBody()
    for slot in range(server.connection_count()):
        var ready = server.take_http3_completed_streams(slot)
        for i in range(len(ready)):
            var sid = ready[i]
            var req = server.take_http3_request(slot, sid)
            var resp = handler.serve(req)
            server.emit_http3_response(slot, sid, resp^)


def _drive_handshake(mut server: QuicListener) raises -> QuicClientConnection:
    var connector = _make_connector()
    var client = QuicClientConnection.start(
        server.local_addr(), connector, String("localhost")
    )
    for _ in range(40):
        _ = server.tick(timeout_ms=50)
        _ = client.poll(timeout_ms=50)
        if client.is_established():
            break
    assert_true(client.is_established(), "handshake must complete first")
    return client^


def _body(s: String) -> List[UInt8]:
    var out = List[UInt8]()
    for b in s.as_bytes():
        out.append(b)
    return out^


def test_two_concurrent_requests() raises:
    """Two POSTs in flight on one connection get independent bodies."""
    var server = _bind_server()
    var client = _drive_handshake(server)
    var h3 = Http3ClientConnection(client^)

    var body_a = _body(String("alpha-request-body"))
    var body_b = _body(String("bravo-request-body"))

    # Open both requests before pumping any response so they are
    # genuinely concurrent on the wire.
    var sid_a = h3.request(
        String("POST"),
        String("https"),
        String("example.com"),
        String("/a"),
        List[QpackHeader](),
        body_a,
    )
    var sid_b = h3.request(
        String("POST"),
        String("https"),
        String("example.com"),
        String("/b"),
        List[QpackHeader](),
        body_b,
    )
    assert_true(sid_a != sid_b, "each request gets its own stream")

    var got_a = False
    var got_b = False
    var status_a = 0
    var status_b = 0
    var body_out_a = List[UInt8]()
    var body_out_b = List[UInt8]()
    for _ in range(60):
        _ = server.tick(timeout_ms=50)
        _server_dispatch(server)
        _ = server.tick(timeout_ms=50)
        _ = h3.poll_responses(timeout_ms=50)
        if not got_a:
            var ra = h3.take_if_complete(sid_a)
            if ra:
                status_a = ra.value().status
                body_out_a = ra.value().body.copy()
                got_a = True
        if not got_b:
            var rb = h3.take_if_complete(sid_b)
            if rb:
                status_b = rb.value().status
                body_out_b = rb.value().body.copy()
                got_b = True
        if got_a and got_b:
            break

    assert_true(got_a, "request A must complete")
    assert_true(got_b, "request B must complete")
    assert_equal(status_a, 200)
    assert_equal(status_b, 200)
    assert_equal(
        String(unsafe_from_utf8=Span[UInt8, _](body_out_a)),
        String("alpha-request-body"),
    )
    assert_equal(
        String(unsafe_from_utf8=Span[UInt8, _](body_out_b)),
        String("bravo-request-body"),
    )
    server.close()
    h3.close()


def test_stream_error_preserves_other_responses_in_same_packet() raises:
    for reset in [False, True]:
        var server = _bind_server()
        var client = _drive_handshake(server)
        var h3 = Http3ClientConnection(client^)
        var a = h3.request(
            "GET",
            "https",
            "example.com",
            "/a",
            List[QpackHeader](),
            List[UInt8](),
        )
        var b = h3.request(
            "GET",
            "https",
            "example.com",
            "/b",
            List[QpackHeader](),
            List[UInt8](),
        )
        _ = server.tick(timeout_ms=50)
        var frames = List[UInt8]()
        if reset:
            encode_reset_stream(ResetStreamFrame(a, UInt64(0x10C), 0), frames)
        else:
            # A valid QUIC stream carrying an invalid HTTP/3 response:
            # DATA before final HEADERS, in the same packet as response B.
            var bad: List[UInt8] = [0, 1, 97]
            encode_stream(StreamFrame(a, 0, bad^, True), frames)
        var response = List[UInt8]()
        encode_response_headers(200, List[QpackHeader](), response)
        var body = _body("bravo")
        encode_response_data(Span(body), response)
        encode_stream(StreamFrame(b, 0, response^, True), frames)
        while len(frames) < 16:
            frames.append(0)
        var packet = server._build_1rtt_response(0, frames^)
        assert_true(len(packet) > 0)
        var peer = server.peer_addrs[0]
        _ = server.send_to(Span(packet), peer)

        assert_true(h3.poll_responses(timeout_ms=100))
        var message = String("peer reset") if reset else String("DATA outside")
        with assert_raises(contains=message):
            _ = h3.head_ready(a)
        with assert_raises(contains=message):
            _ = h3.stream_status(a)
        with assert_raises(contains=message):
            _ = h3.stream_headers(a)
        with assert_raises(contains=message):
            _ = h3.poll_body(a)
        # A second poll must retain both the failed request and B's bytes.
        _ = h3.poll_responses(timeout_ms=10)
        assert_true(h3.head_ready(b))
        var got = h3.take_if_complete(b)
        assert_true(Bool(got))
        assert_equal(got.value().status, 200)
        assert_equal(String(unsafe_from_utf8=Span(got.value().body)), "bravo")
        with assert_raises(contains=message):
            _ = h3.take_if_complete(a)
        server.close()
        h3.close()


def _bravo_frames(sid: UInt64) raises -> List[UInt8]:
    var response = List[UInt8]()
    encode_response_headers(200, List[QpackHeader](), response)
    var body = _body("bravo")
    encode_response_data(Span(body), response)
    var frames = List[UInt8]()
    encode_stream(StreamFrame(sid, 0, response^, True), frames)
    return frames^


def test_1rtt_packet_built_in_place_after_existing_bytes() raises:
    """A packet sealed at the tail of a buffer leaves the bytes before it
    alone, reports exactly what it appended, and decrypts on the peer."""
    var server = _bind_server()
    var client = _drive_handshake(server)
    var h3 = Http3ClientConnection(client^)
    var sid = h3.request(
        "GET", "https", "example.com", "/", List[QpackHeader](), List[UInt8]()
    )
    _ = server.tick(timeout_ms=50)
    var out: List[UInt8] = [0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE]
    var pn = server.connections[0].tx_1rtt_pn
    var n = server._seal_1rtt_into(0, _bravo_frames(sid), out)
    assert_true(n > 0)
    assert_equal(len(out), 7 + n)
    for i in range(7):
        assert_equal(out[i], UInt8(0xEE))
    assert_equal(server.connections[0].tx_1rtt_pn, pn + 1)
    var peer = server.peer_addrs[0]
    _ = server.send_to(Span(out)[7:], peer)
    for _ in range(20):
        _ = h3.poll_responses(timeout_ms=50)
        if h3.head_ready(sid):
            break
    var got = h3.take_if_complete(sid)
    assert_true(Bool(got), "the peer decrypted the packet")
    assert_equal(got.value().status, 200)
    assert_equal(String(unsafe_from_utf8=Span(got.value().body)), "bravo")
    server.close()
    h3.close()


def test_1rtt_packet_failure_leaves_buffer_and_state_alone() raises:
    """A payload too short for the header-protection sample raises before
    anything is written, consumes no packet number and records nothing;
    a draining connection appends nothing."""
    var server = _bind_server()
    var client = _drive_handshake(server)
    var out: List[UInt8] = [1, 2, 3]
    var pn = server.connections[0].tx_1rtt_pn
    var outstanding = server.loss[0].outstanding()
    var in_flight = server.loss[0].bytes_in_flight
    var one: List[UInt8] = [0x01]
    with assert_raises(contains="too short"):
        _ = server._seal_1rtt_into(0, one^, out, ack_eliciting=True)
    assert_equal(len(out), 3)
    assert_equal(out[2], UInt8(3))
    assert_equal(server.connections[0].tx_1rtt_pn, pn)
    assert_equal(server.loss[0].outstanding(), outstanding)
    assert_equal(server.loss[0].bytes_in_flight, in_flight)

    server.connections[0].conn.state = CONN_STATE_DRAINING
    var ping: List[UInt8] = [0x01, 0, 0, 0, 0, 0, 0, 0]
    var n = server._seal_1rtt_into(0, ping^, out, ack_eliciting=True)
    assert_equal(n, 0)
    assert_equal(len(out), 3)
    assert_equal(server.connections[0].tx_1rtt_pn, pn)
    server.close()
    client.close()


def test_failed_build_leaves_the_send_batch_intact() raises:
    """A datagram that fails to build leaves the datagrams already
    queued for one send as they were, and they still go out sealed."""
    var server = _bind_server()
    var client = _drive_handshake(server)
    var h3 = Http3ClientConnection(client^)
    var sid = h3.request(
        "GET", "https", "example.com", "/", List[QpackHeader](), List[UInt8]()
    )
    _ = server.tick(timeout_ms=50)
    var peer = server.peer_addrs[0]
    server._gso_active = True
    assert_true(server._emit_1rtt(0, _bravo_frames(sid), peer))
    assert_equal(server._gso_count, 1)
    var queued = len(server._gso_buf)
    var pn = server.connections[0].tx_1rtt_pn
    var one: List[UInt8] = [0x01]
    with assert_raises(contains="too short"):
        _ = server._emit_1rtt(0, one^, peer)
    assert_equal(server._gso_count, 1)
    assert_equal(len(server._gso_buf), queued)
    assert_equal(server.connections[0].tx_1rtt_pn, pn)
    server._flush_gso()
    server._gso_active = False
    assert_equal(server._gso_count, 0)
    assert_equal(len(server._gso_buf), 0)
    for _ in range(20):
        _ = h3.poll_responses(timeout_ms=50)
        if h3.head_ready(sid):
            break
    var got = h3.take_if_complete(sid)
    assert_true(Bool(got), "the queued datagram reached the peer")
    assert_equal(String(unsafe_from_utf8=Span(got.value().body)), "bravo")
    server.close()
    h3.close()


def test_batched_drain_counts_exactly_the_bytes_sent() raises:
    """A response large enough to go out as a batched send (and, with
    GSO off, one datagram at a time): the bytes counted in flight equal
    the bytes of the datagrams that reached the peer, and the peer
    decrypts every one into the exact body."""
    _drain_and_count(gso=True)
    _drain_and_count(gso=False)


def _drain_and_count(gso: Bool) raises:
    var server = _bind_server()
    if not gso:
        server._gso_ok = False
    var client = _drive_handshake(server)
    var client_addr = client.local_addr()
    var h3 = Http3ClientConnection(client^)
    var sid = h3.request(
        "GET", "https", "example.com", "/", List[QpackHeader](), List[UInt8]()
    )
    var ready = List[Int]()
    for _ in range(40):
        _ = server.tick(timeout_ms=20)
        ready = server.take_http3_completed_streams(0)
        if len(ready) > 0:
            break
    assert_equal(len(ready), 1)
    _ = server.take_http3_request(0, ready[0])
    # Point the server at a tap socket for one drain, forwarding what it
    # receives to the client.
    var tap = UdpSocket.bind(SocketAddr(IpAddr.localhost(), UInt16(0)))
    tap.set_recv_buffer(8 << 20)
    var real_peer = server.peer_addrs[0]
    server.peer_addrs[0] = tap.local_addr()
    var size = 100_000
    var resp = ok("")
    resp.body = List[UInt8](capacity=size)
    for i in range(size):
        resp.body.append(UInt8(i % 251))
    var before = server.loss[0].bytes_in_flight
    server.emit_http3_response(0, ready[0], resp^)
    _ = server.drain_all_egress()
    var counted = Int(server.loss[0].bytes_in_flight - before)
    server.peer_addrs[0] = real_peer
    assert_equal(server._gso_count, 0)
    assert_equal(len(server._gso_buf), 0)
    assert_true(server._gso_buf.capacity() > 0, "the send buffer is kept")
    # PMTU probes are larger than the current path MTU and are kept out
    # of the congestion window on purpose (RFC 9002 sec 14.4).
    var mtu = server.connections[0].pmtu.current
    var buf = List[UInt8](length=65536, fill=0)
    var received = 0
    var count = 0
    for _ in range(4096):
        try:
            var r = tap.try_recv_from(Span[UInt8, _](buf))
            if r[0] <= mtu:
                received += r[0]
                count += 1
            _ = tap.send_to(Span[UInt8, _](buf)[: r[0]], client_addr)
        except:
            break
    assert_true(count >= 2, "several datagrams in one drain")
    assert_equal(counted, received)
    var got = Optional[Http3Response]()
    for _ in range(400):
        _ = h3.poll_responses(timeout_ms=5)
        _ = server.tick(timeout_ms=1)
        _ = server.drain_all_egress()
        got = h3.take_if_complete(sid)
        if got:
            break
    assert_true(Bool(got), "the response completed")
    assert_equal(len(got.value().body), size)
    for i in range(size):
        if got.value().body[i] != UInt8(i % 251):
            raise Error("body differs at byte " + String(i))
    server.close()
    h3.close()


def main() raises:
    test_two_concurrent_requests()
    test_stream_error_preserves_other_responses_in_same_packet()
    test_1rtt_packet_built_in_place_after_existing_bytes()
    test_1rtt_packet_failure_leaves_buffer_and_state_alone()
    test_failed_build_leaves_the_send_batch_intact()
    test_batched_drain_counts_exactly_the_bytes_sent()
    print("test_h3_client_mux: 6 passed")
