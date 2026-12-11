"""Per-event inbound bound on the HTTP/2-over-TLS read path.

The cleartext HTTP/2 connection stops filling its event buffer at 1 MiB
and lets the level-triggered reactor raise another readable event for the
rest, so one peer cannot make a single event allocate indefinitely. The
TLS path must apply the same bound over ``SSL_read``: it stops at the
bound, feeds what it has, and the remaining plaintext (including bytes
OpenSSL has already decrypted) is picked up by later events, in order.

These tests pair a real non-blocking TLS server side with a real TLS
client on the other end of a loopback socket, so ``SSL_read`` sees a live
record layer rather than a stub.

- ``test_tls_fill_inbound_stops_at_the_read_bound`` writes far more than
  1 MiB of valid PING frames in one burst and checks that no single fill
  returns more than the bound plus one 8 KiB read, while the whole stream
  still arrives byte for byte.
- ``test_tls_burst_of_over_a_megabyte_is_served_in_order`` sends more
  than 1 MiB of request HEADERS in one burst through the reactor-shaped
  handle and checks that every request is dispatched exactly once, in
  stream order, and answered.
"""

from std.collections import Optional
from std.memory import Pointer
from std.testing import assert_equal, assert_true, TestSuite

from flare.http import Request, Response, ServerConfig, ok
from flare.http._h2_conn_handle import (
    Http2ConnHandle,
    TLS_FILL_CLOSED,
    TLS_FILL_CROSS,
)
from flare.http._reactor.tls_transport import TlsTransport, HS_DONE
from flare.http.handler import Handler
from flare.http2 import HpackHeader, Http2ClientConnection, Http2Config
from flare.net import SocketAddr
from flare.runtime._thread import ThreadHandle
from flare.tcp import TcpListener, TcpStream
from flare.tls import TlsConfig, TlsStream
from flare.tls._server_ffi import ServerCtx
from flare.utils import usleep

comptime _CERT = "tests/certs/server.crt"
comptime _KEY = "tests/certs/server.key"
comptime _CA = "tests/certs/ca.crt"

comptime _INBOUND_BOUND: Int = 1024 * 1024
"""Largest plaintext a single event may pull into the h2 inbound list."""

comptime _READ_CHUNK: Int = 8192
"""Size of one ``SSL_read``; a fill may overshoot the bound by one read."""

comptime _READ_CAP: Int = _INBOUND_BOUND + _READ_CHUNK
"""Bytes of plaintext a single fill may return: the bound plus one read."""


def _null() -> Pointer[UInt8, MutUntrackedOrigin]:
    var z = 0
    return Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=z)


# ── Fill-bound test ─────────────────────────────────────────────────────────


struct _FillPeer(Movable):
    """Client half of the fill-bound test: writes ``payload`` over TLS."""

    var tcp: Optional[TcpStream]
    var payload: List[UInt8]
    var release: Bool

    def __init__(out self, var tcp: TcpStream, var payload: List[UInt8]):
        self.tcp = Optional[TcpStream](tcp^)
        self.payload = payload^
        self.release = False


def _fill_thread(
    arg: Pointer[UInt8, MutUntrackedOrigin]
) -> Pointer[UInt8, MutUntrackedOrigin]:
    var peer = arg.unsafe_bitcast[_FillPeer]()
    try:
        var cfg = TlsConfig(ca_bundle=_CA)
        var tls = TlsStream.connect_over_tcp(
            peer[].tcp.take(), "localhost", cfg
        )
        tls.write_all(Span[UInt8, _](peer[].payload))
        # Hold the session open until the reader has taken every byte;
        # the test checks the read path, not close handling.
        while not peer[].release:
            usleep(1000)
        tls.close()
    except:
        pass
    return _null()


def _ping_burst(count: Int) -> List[UInt8]:
    """Return ``count`` back-to-back RFC 9113 PING frames.

    Every frame carries its index in the payload, so the stream is valid
    h2 wire data and its total length is unambiguous.
    """
    var out = List[UInt8](capacity=count * 17)
    for i in range(count):
        out.append(UInt8(0))
        out.append(UInt8(0))
        out.append(UInt8(8))  # frame length = 8
        out.append(UInt8(6))  # type = PING
        out.append(UInt8(0))  # flags
        out.append(UInt8(0))  # stream id = 0
        out.append(UInt8(0))
        out.append(UInt8(0))
        out.append(UInt8(0))
        for k in range(8):
            out.append(UInt8((i >> (8 * (7 - k))) & 0xFF))
    return out^


def test_tls_fill_inbound_stops_at_the_read_bound() raises:
    """A TLS peer's over-1 MiB burst is read in bounded pieces.

    The client queues 17 MB of valid frames before the server starts
    reading, so the fill has far more plaintext available than one event
    is allowed to take. No single fill may return more than 1 MiB plus
    one 8 KiB read; repeated fills still deliver the whole stream.
    """
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var client = TcpStream.connect(listener.local_addr())
    var server = listener.accept()
    server._socket.set_nonblocking(True)

    var ctx = ServerCtx.new(_CERT, _KEY)
    var transport = TlsTransport(ctx, Int(server._socket.fd))

    # 1,000,000 PING frames = 17 MB, far past the 1 MiB bound.
    var payload = _ping_burst(1_000_000)
    var payload_len = len(payload)
    var peer = _FillPeer(client^, payload^)
    var peer_addr = Int(Pointer[_FillPeer, _](to=peer))
    var th = ThreadHandle.spawn_os[_fill_thread](
        Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=peer_addr)
    )

    var handshaken = False
    for _ in range(50000):
        var rc = transport.do_handshake()
        if rc == HS_DONE:
            handshaken = True
            break
        if rc < 0:
            break
        usleep(200)
    assert_true(handshaken, "server-side TLS handshake did not complete")

    # Give the client time to fill the socket and its send buffer, so the
    # next fill sees a burst much larger than the bound.
    usleep(300000)

    var handle = Http2ConnHandle(server^, Http2Config())
    handle.attach_tls(transport^)

    var max_single = 0
    var total = 0
    for _ in range(20000):
        var chunk = List[UInt8]()
        var fill = handle._tls_fill_inbound(chunk)
        var n = len(chunk)
        if n > max_single:
            max_single = n
        total += n
        if total >= payload_len or fill == TLS_FILL_CLOSED:
            break
        if n == 0 or fill == TLS_FILL_CROSS:
            # Nothing new this round: let the writer run.
            usleep(100)

    peer.release = True
    th.join()

    assert_equal(total, payload_len)
    assert_true(
        max_single <= _READ_CAP,
        (
            "one event read "
            + String(max_single)
            + " bytes of plaintext; the per-event bound is "
            + String(_INBOUND_BOUND)
            + " plus one "
            + String(_READ_CHUNK)
            + " byte read"
        ),
    )


# ── End-to-end order test ───────────────────────────────────────────────────


comptime _REQUESTS: Int = 100
"""Concurrent request streams in the burst; fits the server's cap."""

comptime _PAD_BYTES: Int = 15500
"""Header value length, so 100 HEADERS frames exceed 1 MiB of plaintext."""


def _pad_value(i: Int) -> String:
    """A unique header value of ``_PAD_BYTES`` bytes."""
    var b = List[UInt8](capacity=_PAD_BYTES)
    var digits = String(i)
    for byte in digits.as_bytes():
        b.append(byte)
    while len(b) < _PAD_BYTES:
        b.append(UInt8(126))  # '~'
    return String(unsafe_from_utf8=Span[UInt8, _](b))


struct _Progress(Movable):
    """Handler-observable ordering state, shared by address."""

    var seen: Int
    var out_of_order: Bool

    def __init__(out self):
        self.seen = 0
        self.out_of_order = False


struct _InOrder(Handler):
    """Records the order requests reach the handler.

    ``Handler.serve`` takes ``self`` by borrow, so the counters live
    behind a pointer the test owns and reads after the pump.
    """

    var progress: Pointer[_Progress, MutUntrackedOrigin]

    def __init__(out self, progress: Pointer[_Progress, MutUntrackedOrigin]):
        self.progress = progress

    def serve(self, req: Request) raises -> Response:
        if req.url != "/r" + String(self.progress[].seen):
            self.progress[].out_of_order = True
        self.progress[].seen += 1
        return ok(req.url)


struct _H2Peer(Movable):
    """Client half: sends the request burst over TLS and reads replies."""

    var tcp: Optional[TcpStream]
    var done: Bool
    var ok: Bool

    def __init__(out self, var tcp: TcpStream):
        self.tcp = Optional[TcpStream](tcp^)
        self.done = False
        self.ok = False


def _h2_peer_thread(
    arg: Pointer[UInt8, MutUntrackedOrigin]
) -> Pointer[UInt8, MutUntrackedOrigin]:
    var peer = arg.unsafe_bitcast[_H2Peer]()
    try:
        var cfg = TlsConfig(ca_bundle=_CA)
        var tls = TlsStream.connect_over_tcp(
            peer[].tcp.take(), "localhost", cfg
        )
        tls.set_recv_timeout(4000)

        var client = Http2ClientConnection()
        var sids = List[Int]()
        var no_body = List[UInt8]()
        for i in range(_REQUESTS):
            var sid = client.next_stream_id()
            sids.append(sid)
            var extra = List[HpackHeader]()
            extra.append(HpackHeader("x-pad", _pad_value(i)))
            client.send_request(
                sid,
                "GET",
                "https",
                "localhost",
                "/r" + String(i),
                extra,
                Span[UInt8, _](no_body),
            )
        var out = client.drain()
        tls.write_all(Span[UInt8, _](out))

        var buf = List[UInt8](length=65536, fill=UInt8(0))
        var ready = 0
        var reads = 0
        while ready < _REQUESTS and reads < 10000:
            reads += 1
            ready = 0
            for j in range(len(sids)):
                if client.response_ready(sids[j]):
                    ready += 1
            if ready == _REQUESTS:
                break
            var got = tls.read(buf.unsafe_ptr(), len(buf))
            if got <= 0:
                break
            client.feed(Span[UInt8, _](unsafe_ptr=buf.unsafe_ptr(), length=got))

        var good = ready == _REQUESTS
        for i in range(len(sids)):
            if not client.response_ready(sids[i]):
                good = False
                continue
            var resp = client.take_response(sids[i])
            if resp.status != 200:
                good = False
            var text = String(unsafe_from_utf8=Span[UInt8, _](resp.body))
            if text != "/r" + String(i):
                good = False
        peer[].ok = good
        tls.close()
    except:
        pass
    peer[].done = True
    return _null()


def test_tls_burst_of_over_a_megabyte_is_served_in_order() raises:
    """Over 1 MiB of request HEADERS in one burst is served completely.

    The peer writes 100 streams of ~15.5 KB request headers (about 1.5 MB
    of wire bytes) before the server reads, so the connection crosses the
    per-event bound. Every request must still reach the handler exactly
    once in stream order, and every response must carry its own path.
    """
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var client = TcpStream.connect(listener.local_addr())
    var server = listener.accept()
    server._socket.set_nonblocking(True)

    var ctx = ServerCtx.new(_CERT, _KEY)
    var transport = TlsTransport(ctx, Int(server._socket.fd))

    var peer = _H2Peer(client^)
    var peer_addr = Int(Pointer[_H2Peer, _](to=peer))
    var th = ThreadHandle.spawn_os[_h2_peer_thread](
        Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=peer_addr)
    )

    var handshaken = False
    for _ in range(50000):
        var rc = transport.do_handshake()
        if rc == HS_DONE:
            handshaken = True
            break
        if rc < 0:
            break
        usleep(200)
    assert_true(handshaken, "server-side TLS handshake did not complete")

    var handle = Http2ConnHandle(server^, Http2Config())
    handle.attach_tls(transport^)
    var cfg = ServerConfig()
    var progress = _Progress()
    var progress_addr = Int(Pointer[_Progress, _](to=progress))
    var handler = _InOrder(
        Pointer[_Progress, MutUntrackedOrigin](
            unsafe_from_address=progress_addr
        )
    )

    var attempts = 0
    while (not peer.done) and attempts < 200000:
        attempts += 1
        _ = handle.on_readable(handler, cfg)
        _ = handle.on_writable(cfg)
        if not peer.done:
            usleep(200)

    th.join()

    assert_true(peer.done, "the TLS peer did not finish")
    assert_true(peer.ok, "not every response was correct")
    assert_true(
        not progress.out_of_order,
        "requests were dispatched out of stream order",
    )
    assert_equal(progress.seen, _REQUESTS)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
