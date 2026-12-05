"""What the QUIC server puts on the wire for 1-RTT responses.

A relay between the real HTTP/3 client and the real ``QuicListener``
sees every datagram the server sends. Each response body is built from
32-byte blocks that start with a 16-byte marker, so the relay can tell
if a single body byte leaves unsealed. Every short-header datagram must:

- have the long-header bit clear, the fixed bit set and the spin bit
  clear;
- carry the client's connection ID as its destination CID;
- fit the configured ``max_udp_payload_size`` and be long enough for
  the header-protection sample (RFC 9001 sec 5.4.2);
- never contain the body marker.

Every body must arrive byte for byte, across sizes on both sides of the
datagram budget and of the batched-send threshold, many streams at once,
two connections at once, lost datagrams (retransmits and probe
timeouts), key updates, and a congestion window that holds the server
back until ACKs return. A closed connection sends nothing more.
"""

from std.pathlib import Path
from std.testing import TestSuite, assert_equal, assert_true

from flare.http.handler import Handler
from flare.http.request import Request
from flare.http.response import Response
from flare.http.server import ok
from flare.http3 import Http3ClientConnection
from flare.net import IpAddr, SocketAddr
from flare.qpack import QpackHeader
from flare.quic.client import QuicClientConnection
from flare.quic.server import QuicListener, QuicServerConfig
from flare.quic._server_support import _monotonic_ms
from flare.tls import RustlsQuicConnector
from flare.udp import UdpSocket


comptime _FIXDIR: String = "tests/tls/fixtures/rustls-quic-client/"
comptime _MARKER: String = "FLARE-PLAINTEXT!"
comptime _MAX_UDP: Int = 1452


def _alpn() -> List[String]:
    var a = List[String]()
    a.append(String("h3"))
    return a^


def _body_byte(n: Int, i: Int) -> UInt8:
    """Byte ``i`` of response ``n``: 32-byte blocks of the 16-byte marker,
    the block index (8 bytes, big-endian) and 8 bytes mixing ``n``."""
    var k = i // 32
    var j = i % 32
    if j < 16:
        return _MARKER.as_bytes()[j]
    if j < 24:
        return UInt8((k >> ((23 - j) * 8)) & 0xFF)
    return UInt8((n * 31 + k * 7 + j) & 0xFF)


def _body(n: Int, size: Int) -> List[UInt8]:
    var out = List[UInt8](capacity=size)
    for i in range(size):
        out.append(_body_byte(n, i))
    return out^


def _check_body(n: Int, size: Int, got: List[UInt8]) raises:
    assert_equal(len(got), size, "body length for response " + String(n))
    for i in range(size):
        if got[i] != _body_byte(n, i):
            raise Error(
                "response "
                + String(n)
                + " differs at byte "
                + String(i)
                + " of "
                + String(size)
            )


@fieldwise_init
struct _Sized(Copyable, Handler):
    """``/<n>/<size>``: ``size`` bytes of body ``n``."""

    def serve(self, req: Request) raises -> Response:
        var parts = req.url.split("/")
        if len(parts) != 3:
            return ok("ready")
        var n = Int(String(parts[1]))
        var size = Int(String(parts[2]))
        var r = ok("")
        r.body = _body(n, size)
        return r^


struct _Relay(Movable):
    """Client <-> front | back <-> server. Inspects every datagram the
    server sends, can drop chosen short-header server datagrams, and can
    hold client datagrams back."""

    var front: UdpSocket
    var back: UdpSocket
    var server: SocketAddr
    var client: SocketAddr
    var client_scid: List[UInt8]
    var short_seen: Int
    var short_bytes: Int
    var drop_every: Int
    var drop_phase: Int
    var dropped: Int
    var hold_client: Bool
    var held: List[List[UInt8]]
    var c2s: Int
    var violations: List[String]

    def __init__(out self, server: SocketAddr) raises:
        self.front = UdpSocket.bind(SocketAddr(IpAddr.localhost(), UInt16(0)))
        self.back = UdpSocket.bind(SocketAddr(IpAddr.localhost(), UInt16(0)))
        self.front.set_recv_buffer(8 << 20)
        self.back.set_recv_buffer(8 << 20)
        self.server = server
        self.client = server
        self.client_scid = List[UInt8]()
        self.short_seen = 0
        self.short_bytes = 0
        self.drop_every = 0
        self.drop_phase = 0
        self.dropped = 0
        self.hold_client = False
        self.held = List[List[UInt8]]()
        self.c2s = 0
        self.violations = List[String]()

    def _note(mut self, what: String):
        if len(self.violations) < 8:
            self.violations.append(what)

    def _inspect_server(mut self, d: Span[UInt8, _]):
        var n = len(d)
        var m = _MARKER.as_bytes()
        if n >= 16:
            for p in range(n - 15):
                var hit = True
                for j in range(16):
                    if d[p + j] != m[j]:
                        hit = False
                        break
                if hit:
                    self._note("body bytes on the wire unsealed")
                    break
        if n == 0 or (d[0] & 0x80) != 0:
            return
        self.short_seen += 1
        self.short_bytes += n
        if (d[0] & 0x40) == 0:
            self._note("short header without the fixed bit")
        if (d[0] & 0x20) != 0:
            self._note("short header with the spin bit set")
        if n > _MAX_UDP:
            self._note("datagram of " + String(n) + " bytes")
        var cid = len(self.client_scid)
        if n < 1 + cid + 4 + 16:
            self._note("datagram too short for the HP sample: " + String(n))
            return
        for i in range(cid):
            if d[1 + i] != self.client_scid[i]:
                self._note("destination CID is not the client's")
                return

    def _from_client(mut self, var d: List[UInt8]) raises:
        if (
            len(self.client_scid) == 0
            and len(d) > 7
            and (d[0] & 0xB0) == 0x80  # long header, Initial
        ):
            var dl = Int(d[5])
            var at = 6 + dl
            if at < len(d):
                var sl = Int(d[at])
                if at + 1 + sl <= len(d):
                    self.client_scid = List[UInt8](
                        Span[UInt8, _](d)[at + 1 : at + 1 + sl]
                    )
        self.c2s += 1
        if self.hold_client:
            self.held.append(d^)
            return
        _ = self.back.send_to(Span[UInt8, _](d), self.server)

    def _from_server(mut self, d: List[UInt8]) raises:
        self._inspect_server(Span[UInt8, _](d))
        if len(d) > 0 and (d[0] & 0x80) == 0 and self.drop_every > 0:
            self.drop_phase += 1
            if self.drop_phase % self.drop_every == 0:
                self.dropped += 1
                return
        _ = self.front.send_to(Span[UInt8, _](d), self.client)

    def release(mut self) raises:
        self.hold_client = False
        for i in range(len(self.held)):
            _ = self.back.send_to(Span[UInt8, _](self.held[i]), self.server)
        self.held.clear()

    def pump(mut self) raises:
        var buf = List[UInt8](length=65536, fill=0)
        for _ in range(4096):
            var moved = False
            try:
                var r = self.front.try_recv_from(Span[UInt8, _](buf))
                self.client = r[1]
                self._from_client(List[UInt8](Span[UInt8, _](buf)[: r[0]]))
                moved = True
            except:
                pass
            try:
                var r = self.back.try_recv_from(Span[UInt8, _](buf))
                self._from_server(List[UInt8](Span[UInt8, _](buf)[: r[0]]))
                moved = True
            except:
                pass
            if not moved:
                break

    def assert_clean(self) raises:
        if len(self.violations) > 0:
            raise Error("server wire: " + self.violations[0])
        assert_true(len(self.client_scid) > 0, "the client's Initial was seen")
        assert_true(self.short_seen > 0, "short-header datagrams were seen")


def _config() raises -> QuicServerConfig:
    var cfg = QuicServerConfig()
    cfg.host = String("127.0.0.1")
    cfg.port = UInt16(0)
    cfg.rustls_config.cert_chain_pem = Path(_FIXDIR + "cert.pem").read_text()
    cfg.rustls_config.private_key_pem = Path(_FIXDIR + "key.pem").read_text()
    cfg.rustls_config.alpn_protocols = _alpn()
    return cfg^


def _serve_once(mut server: QuicListener) raises:
    _ = server.tick(timeout_ms=1)
    var handler = _Sized()
    for slot in range(server.connection_count()):
        var ready = server.take_http3_completed_streams(slot)
        for i in range(len(ready)):
            var req = server.take_http3_request(slot, ready[i])
            server.emit_http3_response(slot, ready[i], handler.serve(req))
    _ = server.drain_all_egress()
    _ = server.advance_timers(_monotonic_ms())


def _connect(
    mut server: QuicListener, mut relay: _Relay
) raises -> Http3ClientConnection:
    var connector = RustlsQuicConnector(
        Path(_FIXDIR + "ca.pem").read_text(), _alpn()
    )
    var quic = QuicClientConnection.start(
        relay.front.local_addr(), connector, String("localhost")
    )
    var deadline = _monotonic_ms() + 10_000
    while not quic.is_established() and _monotonic_ms() < deadline:
        relay.pump()
        _serve_once(server)
        relay.pump()
        _ = quic.poll(timeout_ms=2)
    assert_true(quic.is_established(), "handshake through the relay")
    return Http3ClientConnection(quic^)


def _get(mut h3: Http3ClientConnection, n: Int, size: Int) raises -> UInt64:
    return h3.request(
        "GET",
        "https",
        "localhost",
        "/" + String(n) + "/" + String(size),
        List[QpackHeader](),
        List[UInt8](),
    )


def _fetch_all(
    mut server: QuicListener,
    mut relay: _Relay,
    mut h3: Http3ClientConnection,
    ns: List[Int],
    sizes: List[Int],
    timeout_ms: Int = 60_000,
) raises:
    """Send every request at once, then drive until all have answered
    and check each body."""
    var sids = List[UInt64]()
    for i in range(len(ns)):
        sids.append(_get(h3, ns[i], sizes[i]))
    var done = List[Bool](length=len(ns), fill=False)
    var left = len(ns)
    var deadline = _monotonic_ms() + UInt64(timeout_ms)
    while left > 0 and _monotonic_ms() < deadline:
        relay.pump()
        _serve_once(server)
        relay.pump()
        _ = h3.poll_responses(1)
        for i in range(len(ns)):
            if done[i]:
                continue
            var r = h3.take_if_complete(sids[i])
            if r:
                var resp = r.value().copy()
                assert_equal(resp.status, 200)
                _check_body(ns[i], sizes[i], resp.body)
                done[i] = True
                left -= 1
    assert_equal(left, 0, "every response completed")


def _one(
    mut server: QuicListener,
    mut relay: _Relay,
    mut h3: Http3ClientConnection,
    n: Int,
    size: Int,
) raises:
    var ns = List[Int]()
    ns.append(n)
    var sizes = List[Int]()
    sizes.append(size)
    _fetch_all(server, relay, h3, ns, sizes)


def test_the_wire_check_spots_unsealed_body_bytes() raises:
    """The relay's scan flags a datagram carrying body bytes in the
    clear, and passes one where a single marker byte differs."""
    var relay = _Relay(SocketAddr(IpAddr.localhost(), UInt16(9)))
    var clear = List[UInt8]()
    clear.append(UInt8(0x40))
    clear.extend(_body(1, 64))
    relay._inspect_server(Span[UInt8, _](clear))
    assert_equal(len(relay.violations), 1)
    assert_equal(relay.violations[0], String("body bytes on the wire unsealed"))
    var other = _Relay(SocketAddr(IpAddr.localhost(), UInt16(9)))
    clear[1 + 5] = UInt8(0x00)
    clear[1 + 32 + 5] = UInt8(0x00)
    other._inspect_server(Span[UInt8, _](clear))
    assert_equal(len(other.violations), 0)


def test_bodies_of_every_size_arrive_exact_and_sealed() raises:
    """One at a time on one connection: empty, tiny, both sides of the
    per-datagram budget (1200 - 64 bytes of frames), both sides of the
    batched-send threshold (8 datagrams), past the 16-segment batch cap,
    and a tiny body right after a large one."""
    var server = QuicListener.bind(_config())
    var relay = _Relay(server.local_addr())
    var h3 = _connect(server, relay)
    var sizes: List[Int] = [
        0,
        1,
        15,
        16,
        17,
        1000,
        1100,
        1110,
        1120,
        1136,
        1137,
        1200,
        2272,
        8 * 1136 - 1,
        8 * 1136,
        8 * 1136 + 1,
        17 * 1136,
        65536,
        3,
        262145,
        31,
        1 << 20,
        2,
    ]
    for i in range(len(sizes)):
        _one(server, relay, h3, i + 1, sizes[i])
    relay.assert_clean()
    server.close()
    h3.close()


def test_many_streams_of_mixed_sizes_at_once() raises:
    """32 requests in flight on one connection, sizes mixed so small
    and large responses share datagrams and batches."""
    var server = QuicListener.bind(_config())
    var relay = _Relay(server.local_addr())
    var h3 = _connect(server, relay)
    var ns = List[Int]()
    var sizes = List[Int]()
    for i in range(32):
        ns.append(100 + i)
        sizes.append((i * 7919) % 70000 + i)
    _fetch_all(server, relay, h3, ns, sizes)
    relay.assert_clean()
    server.close()
    h3.close()


def test_two_connections_interleaved() raises:
    """Two clients through two relays, driven in the same loop: each
    connection's datagrams carry its own client's CID and its own
    bodies."""
    var server = QuicListener.bind(_config())
    var ra = _Relay(server.local_addr())
    var rb = _Relay(server.local_addr())
    var a = _connect(server, ra)
    var b = _connect(server, rb)
    var sa = List[UInt64]()
    var sb = List[UInt64]()
    for i in range(6):
        sa.append(_get(a, 200 + i, 30000 + i * 977))
        sb.append(_get(b, 300 + i, 30000 + i * 1013))
    var left = 12
    var da = List[Bool](length=6, fill=False)
    var db = List[Bool](length=6, fill=False)
    var deadline = _monotonic_ms() + 60_000
    while left > 0 and _monotonic_ms() < deadline:
        ra.pump()
        rb.pump()
        _serve_once(server)
        ra.pump()
        rb.pump()
        _ = a.poll_responses(1)
        _ = b.poll_responses(1)
        for i in range(6):
            if not da[i]:
                var r = a.take_if_complete(sa[i])
                if r:
                    _check_body(200 + i, 30000 + i * 977, r.value().body)
                    da[i] = True
                    left -= 1
            if not db[i]:
                var r = b.take_if_complete(sb[i])
                if r:
                    _check_body(300 + i, 30000 + i * 1013, r.value().body)
                    db[i] = True
                    left -= 1
    assert_equal(left, 0, "both connections' responses completed")
    ra.assert_clean()
    rb.assert_clean()
    var same = len(ra.client_scid) == len(rb.client_scid)
    if same:
        for i in range(len(ra.client_scid)):
            if ra.client_scid[i] != rb.client_scid[i]:
                same = False
    assert_true(not same, "the two clients use different CIDs")
    server.close()
    a.close()
    b.close()


def test_lost_datagrams_are_resent_sealed_and_exact() raises:
    """Every 7th short-header server datagram is dropped: lost STREAM
    data comes back in later packets (and on probe timeouts, when the
    tail of a response is lost), each sealed under a fresh packet
    number, and every body still arrives exact."""
    var server = QuicListener.bind(_config())
    var relay = _Relay(server.local_addr())
    var h3 = _connect(server, relay)
    relay.drop_every = 7
    var ns = List[Int]()
    var sizes = List[Int]()
    for i in range(6):
        ns.append(400 + i)
        sizes.append(20000 + i * 3001)
    _fetch_all(server, relay, h3, ns, sizes)
    _one(server, relay, h3, 410, 300_000)
    for i in range(4):
        _one(server, relay, h3, 420 + i, 1 + i * 600)
    assert_true(relay.dropped > 10, "the relay dropped datagrams")
    relay.assert_clean()
    server.close()
    h3.close()


def test_key_updates_during_large_responses() raises:
    """A key update every 64 packets: a 1 MiB body and several smaller
    ones cross many key phases and still arrive exact."""
    var cfg = _config()
    cfg.key_update_interval = UInt64(64)
    var server = QuicListener.bind(cfg)
    var relay = _Relay(server.local_addr())
    var h3 = _connect(server, relay)
    _one(server, relay, h3, 500, 1 << 20)
    var ns = List[Int]()
    var sizes = List[Int]()
    for i in range(8):
        ns.append(510 + i)
        sizes.append(40000 + i * 1777)
    _fetch_all(server, relay, h3, ns, sizes)
    relay.assert_clean()
    server.close()
    h3.close()


def test_congestion_window_holds_the_server_back() raises:
    """With every client datagram held back after the request, no ACK
    returns, so the server stops near its initial congestion window,
    well short of a 512 KiB body. Once the
    held datagrams go through, the body completes exact."""
    var server = QuicListener.bind(_config())
    var relay = _Relay(server.local_addr())
    var h3 = _connect(server, relay)
    # Let the handshake's tail settle before holding the client back.
    var settle = _monotonic_ms() + 200
    while _monotonic_ms() < settle:
        relay.pump()
        _serve_once(server)
        relay.pump()
        _ = h3.poll_responses(1)
    comptime SIZE = 512 * 1024
    var before = relay.short_bytes
    var sid = _get(h3, 600, SIZE)
    # Deliver the request, then hold every later client datagram.
    relay.pump()
    relay.hold_client = True
    var hold_until = _monotonic_ms() + 300
    while _monotonic_ms() < hold_until:
        _serve_once(server)
        relay.pump()
        _ = h3.poll_responses(1)
        relay.pump()
    var sent = relay.short_bytes - before
    assert_true(sent >= 1200, "the server started the response")
    # The initial window is 12000 bytes (RFC 9002 sec 7.2); the rest of
    # the bound leaves room for probe packets.
    assert_true(
        sent < 32 * 1024,
        "server sent " + String(sent) + " bytes without any ACK",
    )
    relay.release()
    var body = List[UInt8]()
    var deadline = _monotonic_ms() + 60_000
    var done = False
    while not done and _monotonic_ms() < deadline:
        relay.pump()
        _serve_once(server)
        relay.pump()
        _ = h3.poll_responses(1)
        var r = h3.take_if_complete(sid)
        if r:
            body = r.value().body.copy()
            done = True
    assert_true(done, "the held-back response completed")
    _check_body(600, SIZE, body)
    relay.assert_clean()
    server.close()
    h3.close()


def test_a_closed_connection_sends_nothing_more() raises:
    """The client closes while a 4 MiB response is still flowing. Once
    its CONNECTION_CLOSE reaches the server, further ticks send no
    datagram to that client, though the response is unfinished
    (RFC 9000 sec 10.2.2)."""
    var server = QuicListener.bind(_config())
    var relay = _Relay(server.local_addr())
    var h3 = _connect(server, relay)
    var start = relay.short_bytes
    _ = _get(h3, 700, 4 << 20)
    var deadline = _monotonic_ms() + 30_000
    while relay.short_bytes - start < 64 * 1024 and _monotonic_ms() < deadline:
        relay.pump()
        _serve_once(server)
        relay.pump()
        _ = h3.poll_responses(1)
    assert_true(
        relay.short_bytes - start >= 64 * 1024, "the response is flowing"
    )
    var c2s = relay.c2s
    h3.close()
    for _ in range(3):
        relay.pump()
        _serve_once(server)
    relay.pump()
    assert_true(relay.c2s > c2s, "the client's close went out")
    var after = relay.short_seen
    var until = _monotonic_ms() + 500
    while _monotonic_ms() < until:
        relay.pump()
        _serve_once(server)
    relay.pump()
    assert_equal(relay.short_seen, after, "no datagram after the close")
    relay.assert_clean()
    server.close()


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
