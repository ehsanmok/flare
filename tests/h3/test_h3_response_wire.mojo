"""HTTP/3 response bytes as a real QUIC client receives them.

A real :class:`flare.quic.server.QuicListener` serves over loopback UDP
to a real :class:`flare.quic.client.QuicClientConnection`, pumped in
lockstep on one thread. The client reassembles each request stream's
raw bytes by offset (releasing flow-control credit as it reads) and
the test compares them with the frames the response encoders produce:

- a buffered response is exactly HEADERS, one DATA frame carrying the
  whole body, then the trailers HEADERS frame when there are trailers,
  then FIN; an empty body sends no DATA frame;
- body sizes across varint and packet boundaries, up to several MiB
  (beyond the initial flow-control windows, so sending stalls and
  resumes mid-body);
- many concurrent streams of mixed sizes on one connection, and two
  connections at once, with no byte of one response in another;
- a streaming response with an inline body prefix;
- a lossy, reordering path, so retransmissions cover every byte;
- a stream the client cancels mid-body, and a response the encoder
  rejects, leave the connection's other streams intact.

Bodies are position-dependent so a reordered, duplicated or stale byte
fails the comparison.
"""

from std.collections import Dict, List, Optional
from std.pathlib import Path
from std.testing import TestSuite, assert_equal, assert_true

from flare.http.body import ChunkSource
from flare.http.cancel import Cancel
from flare.http.request import Request
from flare.http.response import Response, stream_response
from flare.http.server import ok
from flare.http3.frame import H3_FRAME_TYPE_DATA, H3_FRAME_TYPE_HEADERS
from flare.http3.request_writer import encode_request_headers
from flare.http3.response_writer import (
    encode_response_data,
    encode_response_head,
    encode_response_trailers,
)
from flare.net import IpAddr, SocketAddr
from flare.qpack import QpackHeader, decode_field_section
from flare.quic._server_support import _monotonic_ms
from flare.quic.client import QuicClientConnection
from flare.quic.server import QuicListener, QuicServerConfig
from flare.quic.varint import decode_varint
from flare.tls import RustlsQuicConnector
from flare.udp import UdpSocket


comptime _FIXDIR: String = "tests/tls/fixtures/rustls-quic-client/"


def _alpn() -> List[String]:
    var a = List[String]()
    a.append(String("h3"))
    return a^


def _bind_server() raises -> QuicListener:
    var cfg = QuicServerConfig()
    cfg.host = String("127.0.0.1")
    cfg.port = UInt16(0)
    cfg.rustls_config.cert_chain_pem = Path(_FIXDIR + "cert.pem").read_text()
    cfg.rustls_config.private_key_pem = Path(_FIXDIR + "key.pem").read_text()
    cfg.rustls_config.alpn_protocols = _alpn()
    return QuicListener.bind(cfg)


def _pattern(n: Int, size: Int) -> List[UInt8]:
    var out = List[UInt8](capacity=size)
    for i in range(size):
        out.append(UInt8((i * 7 + n * 13 + i // 251) % 251))
    return out^


# ── Responses by path ──────────────────────────────────────────────────
#
# /<n>/<size>          buffered body of <size> pattern bytes
# /<n>/<size>/t        the same, plus trailers
# /<n>/<size>/s        streamed: inline prefix + 4000-byte chunks
# /bad                 status 1000, which the encoder rejects


@fieldwise_init
struct _ListSource(ChunkSource, Copyable):
    var chunks: List[List[UInt8]]
    var idx: Int

    def next(mut self, cancel: Cancel) raises -> Optional[List[UInt8]]:
        if self.idx >= len(self.chunks):
            return None
        var out = self.chunks[self.idx].copy()
        self.idx += 1
        return out^


struct _Spec(Copyable):
    var n: Int
    var size: Int
    var trailers: Bool
    var streamed: Bool

    def __init__(out self, path: String) raises:
        var parts = path.split("/")
        self.n = Int(String(parts[1]))
        self.size = Int(String(parts[2]))
        var flags = String("")
        if len(parts) > 3:
            flags = String(parts[3])
        self.trailers = "t" in flags
        self.streamed = "s" in flags


def _prefix_len(size: Int) -> Int:
    return min(size, 700)


def _trailer_list(s: _Spec) -> List[QpackHeader]:
    var tr = List[QpackHeader]()
    tr.append(QpackHeader("x-sum", String(s.size)))
    tr.append(QpackHeader("grpc-status", "0"))
    return tr^


def _build_response(path: String) raises -> Response:
    if path == "/bad":
        return Response(status=1000)
    var s = _Spec(path)
    var body = _pattern(s.n, s.size)
    var resp: Response
    if s.streamed:
        var chunks = List[List[UInt8]]()
        var pos = _prefix_len(s.size)
        while pos < s.size:
            var end = min(pos + 4000, s.size)
            chunks.append(List[UInt8](Span[UInt8, _](body)[pos:end]))
            pos = end
        resp = stream_response(_ListSource(chunks^, 0))
        resp.body = List[UInt8](Span[UInt8, _](body)[: _prefix_len(s.size)])
    else:
        resp = ok(String(""))
        resp.body = body^
    resp.headers.set("x-n", String(s.n))
    if s.trailers:
        var tr = _trailer_list(s)
        for i in range(len(tr)):
            resp.trailers.append(tr[i].name, tr[i].value)
    return resp^


def _expected_buffered(path: String) raises -> List[UInt8]:
    """The bytes a buffered response for ``path`` puts on its stream."""
    var r = _build_response(path)
    var s = _Spec(path)
    var out = List[UInt8]()
    encode_response_head(r.status, r.headers, out)
    if len(r.body) > 0:
        encode_response_data(Span[UInt8, _](r.body), out)
    if s.trailers:
        encode_response_trailers(_trailer_list(s), out)
    return out^


def _serve(mut server: QuicListener, mut rejected: Int) raises:
    _ = server.tick(timeout_ms=1)
    for slot in range(server.connection_count()):
        var ready = server.take_http3_completed_streams(slot)
        for i in range(len(ready)):
            var req = server.take_http3_request(slot, ready[i])
            var resp = _build_response(req.url)
            try:
                server.emit_http3_response(slot, ready[i], resp^)
            except:
                rejected += 1
    _ = server.pump_http3_streams(Cancel.never())
    _ = server.drain_all_egress()
    _ = server.advance_timers(_monotonic_ms())


# ── Raw stream receiver ────────────────────────────────────────────────


struct _Rx(Copyable):
    var data: List[UInt8]
    var pending: Dict[UInt64, List[UInt8]]
    var fin_at: Int

    def __init__(out self):
        self.data = List[UInt8]()
        self.pending = Dict[UInt64, List[UInt8]]()
        self.fin_at = -1

    def push(mut self, offset: UInt64, chunk: List[UInt8], fin: Bool) -> Int:
        """Place ``chunk`` at ``offset``; returns the bytes newly made
        contiguous."""
        var before = len(self.data)
        if fin:
            self.fin_at = Int(offset) + len(chunk)
        self.pending[offset] = chunk.copy()
        var progressed = True
        while progressed:
            progressed = False
            var keys = List[UInt64]()
            for k in self.pending.keys():
                keys.append(k)
            for k in keys:
                var off = Int(k)
                if off > len(self.data):
                    continue
                try:
                    var c = self.pending.pop(k)
                    var skip = len(self.data) - off
                    for j in range(skip, len(c)):
                        self.data.append(c[j])
                    progressed = True
                except:
                    pass
        return len(self.data) - before

    def done(self) -> Bool:
        return self.fin_at >= 0 and len(self.data) == self.fin_at


struct _WireClient(Movable):
    var quic: QuicClientConnection
    var rx: Dict[UInt64, _Rx]
    var next_sid: UInt64

    def __init__(out self, var quic: QuicClientConnection):
        self.quic = quic^
        self.rx = Dict[UInt64, _Rx]()
        self.next_sid = UInt64(0)

    def request(mut self, path: String) raises -> UInt64:
        var wire = List[UInt8]()
        encode_request_headers(
            String("GET"),
            String("https"),
            String("localhost"),
            path,
            List[QpackHeader](),
            wire,
        )
        var sid = self.next_sid
        self.next_sid += 4
        self.rx[sid] = _Rx()
        self.quic.send_stream(sid, wire, True)
        return sid

    def poll(mut self, timeout_ms: Int) raises:
        var ev = self.quic.poll(timeout_ms)
        for i in range(len(ev.stream_chunks)):
            var sid = ev.stream_chunks[i].stream_id
            if sid not in self.rx:
                continue
            var r = self.rx.pop(sid)
            var got = r.push(
                ev.stream_chunks[i].offset,
                ev.stream_chunks[i].data,
                ev.stream_chunks[i].fin,
            )
            self.rx[sid] = r^
            if got > 0:
                self.quic.release_stream_credit(sid, UInt64(got))

    def done(self, sid: UInt64) raises -> Bool:
        return self.rx[sid].done()

    def received(self, sid: UInt64) raises -> Int:
        return len(self.rx[sid].data)

    def take(mut self, sid: UInt64) raises -> List[UInt8]:
        var r = self.rx.pop(sid)
        var out = List[UInt8]()
        swap(out, r.data)
        return out^

    def cancel(mut self, sid: UInt64) raises:
        _ = self.rx.pop(sid)
        self.quic.cancel_stream(sid)


def _connect(mut server: QuicListener, addr: SocketAddr) raises -> _WireClient:
    var connector = RustlsQuicConnector(
        Path(_FIXDIR + "ca.pem").read_text(), _alpn()
    )
    var quic = QuicClientConnection.start(addr, connector, String("localhost"))
    var rejected = 0
    var deadline = _monotonic_ms() + 10_000
    while not quic.is_established() and _monotonic_ms() < deadline:
        _serve(server, rejected)
        _ = quic.poll(timeout_ms=5)
    assert_true(quic.is_established(), "handshake must complete")
    return _WireClient(quic^)


def _run_until_done(
    mut server: QuicListener,
    mut client: _WireClient,
    sids: List[UInt64],
    budget_ms: Int = 60_000,
) raises:
    var deadline = _monotonic_ms() + UInt64(budget_ms)
    var rejected = 0
    while _monotonic_ms() < deadline:
        _serve(server, rejected)
        client.poll(2)
        var all_done = True
        for i in range(len(sids)):
            if not client.done(sids[i]):
                all_done = False
                break
        if all_done:
            return
    for i in range(len(sids)):
        assert_true(
            client.done(sids[i]),
            "stream "
            + String(sids[i])
            + " incomplete: "
            + String(client.received(sids[i]))
            + " bytes",
        )


def _assert_bytes(got: List[UInt8], want: List[UInt8], what: String) raises:
    assert_equal(len(got), len(want), what + ": length")
    for i in range(len(want)):
        if got[i] != want[i]:
            raise Error(what + ": first difference at byte " + String(i))


struct _Frame(Copyable):
    var t: UInt64
    var payload: List[UInt8]

    def __init__(out self, t: UInt64, var payload: List[UInt8]):
        self.t = t
        self.payload = payload^


def _frames(buf: List[UInt8]) raises -> List[_Frame]:
    var out = List[_Frame]()
    var pos = 0
    while pos < len(buf):
        var view = Span[UInt8, _](buf)[pos:]
        var t = decode_varint(view)
        var l = decode_varint(view[t.consumed :])
        var start = pos + t.consumed + l.consumed
        var end = start + Int(l.value)
        assert_true(end <= len(buf), "frame overruns the stream")
        out.append(_Frame(t.value, List[UInt8](Span[UInt8, _](buf)[start:end])))
        pos = end
    return out^


def _check_buffered(path: String, got: List[UInt8]) raises:
    """Exact bytes, and the frame layout spelled out."""
    _assert_bytes(got, _expected_buffered(path), path)
    var s = _Spec(path)
    var f = _frames(got)
    var want_frames = 1
    if s.size > 0:
        want_frames += 1
    if s.trailers:
        want_frames += 1
    assert_equal(len(f), want_frames, path + ": frame count")
    assert_equal(f[0].t, UInt64(H3_FRAME_TYPE_HEADERS))
    var head = decode_field_section(Span[UInt8, _](f[0].payload))
    assert_equal(head[0].name, ":status")
    assert_equal(head[0].value, "200")
    var k = 1
    if s.size > 0:
        assert_equal(f[1].t, UInt64(H3_FRAME_TYPE_DATA))
        _assert_bytes(f[1].payload, _pattern(s.n, s.size), path + ": body")
        k = 2
    if s.trailers:
        assert_equal(f[k].t, UInt64(H3_FRAME_TYPE_HEADERS))
        var tr = decode_field_section(Span[UInt8, _](f[k].payload))
        assert_equal(len(tr), 2)
        assert_equal(tr[0].name, "x-sum")
        assert_equal(tr[0].value, String(s.size))


# ── Tests ──────────────────────────────────────────────────────────────


def _sweep_sizes() -> List[Int]:
    var s = List[Int]()
    for v in [0, 1, 2, 63, 64, 65, 16383, 16384, 16385, 70000, 1048577]:
        s.append(v)
    var v = 1000
    while v <= 1500:
        s.append(v)
        v += 23
    return s^


def test_buffered_bodies_one_after_another() raises:
    """Sequential requests on one connection, body sizes across varint
    and packet boundaries: each stream carries exactly HEADERS + one
    DATA frame (none for an empty body) and FIN."""
    var server = _bind_server()
    var client = _connect(server, server.local_addr())
    var sizes = _sweep_sizes()
    for i in range(len(sizes)):
        var path = "/" + String(i) + "/" + String(sizes[i])
        var sid = client.request(path)
        var one = List[UInt64]()
        one.append(sid)
        _run_until_done(server, client, one)
        _check_buffered(path, client.take(sid))
    server.close()


def test_trailers_follow_body_and_empty_body() raises:
    """Trailers come after the DATA frame; with an empty body the
    trailers HEADERS frame directly follows the response HEADERS."""
    var server = _bind_server()
    var client = _connect(server, server.local_addr())
    var paths = List[String]()
    for p in ["/1/0/t", "/2/1/t", "/3/1400/t", "/4/70000/t"]:
        paths.append(String(p))
    for i in range(len(paths)):
        var sid = client.request(paths[i])
        var one = List[UInt64]()
        one.append(sid)
        _run_until_done(server, client, one)
        _check_buffered(paths[i], client.take(sid))
    server.close()


def test_concurrent_mixed_sizes_one_connection() raises:
    """Twenty requests in flight at once, several MiB in total (past
    the initial connection window), mixed sizes with and without
    trailers: every stream gets exactly its own bytes."""
    var server = _bind_server()
    var client = _connect(server, server.local_addr())
    var paths = List[String]()
    var sids = List[UInt64]()
    for i in range(20):
        var size = (i * 7919 * 13) % 350000 + i
        if i == 3:
            size = 0
        var path = "/" + String(100 + i) + "/" + String(size)
        if i % 3 == 0:
            path += "/t"
        paths.append(path)
        sids.append(client.request(path))
    _run_until_done(server, client, sids)
    for i in range(len(sids)):
        _check_buffered(paths[i], client.take(sids[i]))
    server.close()


def test_large_bodies_past_flow_control_windows() raises:
    """A 3 MiB body followed by a 1-byte body and another 3 MiB body with
    trailers: sending stalls on flow control and resumes mid-body, and
    the small response after the large one carries nothing of it."""
    var server = _bind_server()
    var client = _connect(server, server.local_addr())
    var paths = List[String]()
    for p in ["/7/3145728", "/8/1", "/9/3145731/t"]:
        paths.append(String(p))
    for i in range(len(paths)):
        var sid = client.request(paths[i])
        var one = List[UInt64]()
        one.append(sid)
        _run_until_done(server, client, one)
        _check_buffered(paths[i], client.take(sid))
    server.close()


def test_two_connections_interleaved() raises:
    """Two client connections served at once by one listener; each gets
    exactly the bytes for its own requests."""
    var server = _bind_server()
    var a = _connect(server, server.local_addr())
    var b = _connect(server, server.local_addr())
    var pa = List[String]()
    var pb = List[String]()
    var sa = List[UInt64]()
    var sb = List[UInt64]()
    for i in range(6):
        pa.append("/" + String(200 + i) + "/" + String(1000 + i * 40000))
        pb.append("/" + String(300 + i) + "/" + String(39000 - i * 6000) + "/t")
        sa.append(a.request(pa[i]))
        sb.append(b.request(pb[i]))
    var deadline = _monotonic_ms() + 60_000
    var rejected = 0
    while _monotonic_ms() < deadline:
        _serve(server, rejected)
        a.poll(1)
        b.poll(1)
        var done = True
        for i in range(6):
            if not a.done(sa[i]) or not b.done(sb[i]):
                done = False
        if done:
            break
    for i in range(6):
        _check_buffered(pa[i], a.take(sa[i]))
        _check_buffered(pb[i], b.take(sb[i]))
    server.close()


def test_streamed_response_with_inline_prefix() raises:
    """A streaming response whose ``body`` holds an inline prefix: the
    prefix DATA frame comes right after HEADERS, the streamed chunks
    follow in order as DATA frames only, and FIN closes the stream."""
    var server = _bind_server()
    var client = _connect(server, server.local_addr())
    var paths = List[String]()
    for p in ["/11/500/s", "/12/50000/s", "/13/9000/s", "/14/700/s"]:
        paths.append(String(p))
    for i in range(len(paths)):
        var sid = client.request(paths[i])
        var one = List[UInt64]()
        one.append(sid)
        _run_until_done(server, client, one)
        var got = client.take(sid)
        var s = _Spec(paths[i])
        var r = _build_response(paths[i])
        var head = List[UInt8]()
        encode_response_head(r.status, r.headers, head)
        var pre = List[UInt8]()
        encode_response_data(Span[UInt8, _](r.body), pre)
        var f = _frames(got)
        assert_true(len(f) >= 2, paths[i])
        var head_got = List[UInt8](Span[UInt8, _](got)[: len(head)])
        _assert_bytes(head_got, head, paths[i] + ": head")
        var pre_got = List[UInt8](
            Span[UInt8, _](got)[len(head) : len(head) + len(pre)]
        )
        _assert_bytes(pre_got, pre, paths[i] + ": inline prefix")
        var body = List[UInt8]()
        var last_data = 0
        for k in range(1, len(f)):
            if f[k].t == UInt64(H3_FRAME_TYPE_DATA):
                assert_equal(last_data, k - 1, paths[i] + ": frame order")
                last_data = k
                for j in range(len(f[k].payload)):
                    body.append(f[k].payload[j])
        _assert_bytes(body, _pattern(s.n, s.size), paths[i] + ": body")
        assert_equal(last_data, len(f) - 1, paths[i] + ": only DATA follows")
    server.close()


def test_cancelled_stream_leaves_others_intact() raises:
    """The client cancels a 3 MiB response mid-body; responses on the
    same connection before and after it are exact."""
    var server = _bind_server()
    var client = _connect(server, server.local_addr())
    var first = client.request("/20/40000/t")
    var big = client.request("/21/3145728")
    var deadline = _monotonic_ms() + 30_000
    var rejected = 0
    while _monotonic_ms() < deadline and client.received(big) < 200_000:
        _serve(server, rejected)
        client.poll(2)
    assert_true(client.received(big) >= 200_000, "big body must start")
    assert_true(not client.done(big), "big body must still be in flight")
    client.cancel(big)
    var after = List[UInt64]()
    var paths = List[String]()
    for p in ["/22/1", "/23/70000/t", "/24/0"]:
        paths.append(String(p))
        after.append(client.request(String(p)))
    var both = after.copy()
    both.append(first)
    _run_until_done(server, client, both)
    _check_buffered("/20/40000/t", client.take(first))
    for i in range(len(after)):
        _check_buffered(paths[i], client.take(after[i]))
    server.close()


def test_rejected_response_leaves_connection_usable() raises:
    """A response the encoder rejects (status 1000) raises from
    ``emit_http3_response``; later responses on the connection are
    exact."""
    var server = _bind_server()
    var client = _connect(server, server.local_addr())
    _ = client.request("/bad")
    var rejected = 0
    var deadline = _monotonic_ms() + 10_000
    while rejected == 0 and _monotonic_ms() < deadline:
        _serve(server, rejected)
        client.poll(2)
    assert_equal(rejected, 1, "status 1000 must be rejected")
    var paths = List[String]()
    var sids = List[UInt64]()
    for p in ["/30/64/t", "/31/16384"]:
        paths.append(String(p))
        sids.append(client.request(String(p)))
    _run_until_done(server, client, sids)
    for i in range(len(sids)):
        _check_buffered(paths[i], client.take(sids[i]))
    server.close()


# ── Lossy path ─────────────────────────────────────────────────────────


struct _Relay(Movable):
    """Client <-> front | back <-> server; drops every 11th datagram and
    holds every 4th back behind the next one."""

    var front: UdpSocket
    var back: UdpSocket
    var server: SocketAddr
    var client: SocketAddr
    var seen: Int
    var held: List[UInt8]
    var held_to_server: Bool
    var dropped: Int

    def __init__(out self, server: SocketAddr) raises:
        self.front = UdpSocket.bind(SocketAddr(IpAddr.localhost(), UInt16(0)))
        self.back = UdpSocket.bind(SocketAddr(IpAddr.localhost(), UInt16(0)))
        self.server = server
        self.client = server
        self.seen = 0
        self.held = List[UInt8]()
        self.held_to_server = False
        self.dropped = 0

    def _forward(mut self, data: List[UInt8], to_server: Bool) raises:
        self.seen += 1
        if self.seen % 11 == 0:
            self.dropped += 1
            return
        if self.seen % 4 == 0 and len(self.held) == 0:
            self.held = data.copy()
            self.held_to_server = to_server
            return
        self._send(data, to_server)
        if len(self.held) > 0:
            var h = self.held^
            self.held = List[UInt8]()
            self._send(h, self.held_to_server)

    def _send(self, data: List[UInt8], to_server: Bool) raises:
        if to_server:
            _ = self.back.send_to(Span[UInt8, _](data), self.server)
        else:
            _ = self.front.send_to(Span[UInt8, _](data), self.client)

    def pump(mut self) raises:
        var buf = List[UInt8](length=2048, fill=0)
        for _ in range(256):
            var got: Int
            try:
                var r = self.front.try_recv_from(Span[UInt8, _](buf))
                got = r[0]
                self.client = r[1]
            except:
                break
            if got <= 0:
                break
            self._forward(List[UInt8](Span[UInt8, _](buf)[:got]), True)
        for _ in range(256):
            var got: Int
            try:
                got = self.back.try_recv_from(Span[UInt8, _](buf))[0]
            except:
                break
            if got <= 0:
                break
            self._forward(List[UInt8](Span[UInt8, _](buf)[:got]), False)


def test_lossy_path_delivers_every_byte() raises:
    """Over a path that drops and reorders datagrams, buffered responses
    (small, around one packet, and 512 KiB with trailers) arrive byte
    for byte: lost head and body bytes are both retransmitted."""
    var server = _bind_server()
    var relay = _Relay(server.local_addr())
    var connector = RustlsQuicConnector(
        Path(_FIXDIR + "ca.pem").read_text(), _alpn()
    )
    var quic = QuicClientConnection.start(
        relay.front.local_addr(), connector, String("localhost")
    )
    var rejected = 0
    var deadline = _monotonic_ms() + 15_000
    while not quic.is_established() and _monotonic_ms() < deadline:
        relay.pump()
        _serve(server, rejected)
        relay.pump()
        _ = quic.poll(timeout_ms=2)
    assert_true(quic.is_established(), "handshake over the lossy path")
    var client = _WireClient(quic^)
    var paths = List[String]()
    var sids = List[UInt64]()
    for p in ["/40/5", "/41/1200/t", "/42/1350", "/43/524288/t", "/44/0/t"]:
        paths.append(String(p))
        sids.append(client.request(String(p)))
    deadline = _monotonic_ms() + 60_000
    while _monotonic_ms() < deadline:
        relay.pump()
        _serve(server, rejected)
        relay.pump()
        client.poll(1)
        var done = True
        for i in range(len(sids)):
            if not client.done(sids[i]):
                done = False
        if done:
            break
    for i in range(len(sids)):
        assert_true(client.done(sids[i]), paths[i] + " incomplete")
        _check_buffered(paths[i], client.take(sids[i]))
    assert_true(relay.dropped > 5, "the path really dropped datagrams")
    server.close()


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
