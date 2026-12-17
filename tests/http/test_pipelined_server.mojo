"""HTTP/1.1 pipelining through a real forked server.

Seeded random streams of mixed requests (GET, HEAD, Content-Length and
chunked POSTs with distinct body bytes, trailers, HTTP/1.0 keep-alive,
odd header case) are written to one connection in random segments with
pauses between them, so the server sees them across many reads and in
batches above and below its per-pass caps. Every response must come
back in order and carry exactly what its own request sent: a body,
header or trailer from an earlier request never shows up in a later
answer, and no byte is lost or duplicated on the wire.

Segments are cut inside request heads and at request boundaries, and
each stays well under a socket buffer so it arrives whole. A read that
ends between a later request's head and the end of its body is not
exercised here.
"""

from std.ffi import c_size_t
from std.memory import stack_allocation
from std.testing import assert_equal, assert_true, assert_false, TestSuite

from flare.http import HttpServer, Request, Response, ServerConfig, ok
from flare.net import SocketAddr
from flare.net._libc import MSG_DONTWAIT, _recv
from flare.tcp import TcpStream
from flare.testing import fork_server, kill_forked_server
from flare.utils import usleep


def _echo(req: Request) raises -> Response:
    var body = String(unsafe_from_utf8=Span[UInt8](req.body))
    return ok(
        req.method
        + " "
        + req.url
        + " v="
        + req.version
        + " tag="
        + req.headers.get("x-tag")
        + " tr="
        + req.trailers.get("x-trailer")
        + " len="
        + String(len(req.body))
        + " body="
        + body
    )


def _want(
    method: String,
    url: String,
    version: String,
    tag: String,
    tr: String,
    body: String,
) -> String:
    return (
        method
        + " "
        + url
        + " v="
        + version
        + " tag="
        + tag
        + " tr="
        + tr
        + " len="
        + String(body.byte_length())
        + " body="
        + body
    )


@fieldwise_init
struct _Req(Copyable, Movable):
    var wire: String
    var want: String
    var is_head: Bool
    var head_len: Int
    var closes: Bool


struct _Rng:
    var s: UInt64

    def __init__(out self, seed: UInt64):
        self.s = seed * 2862933555777941757 + 3037000493

    def next(mut self, n: Int) -> Int:
        self.s = self.s * 6364136223846793005 + 1442695040888963407
        return Int((self.s >> 33) % UInt64(n))


def _hex(n: Int) -> String:
    var digits = String("0123456789abcdef")
    if n == 0:
        return "0"
    var out = String()
    var v = n
    while v > 0:
        var next_out = String(digits[byte=v % 16]) + out
        out = next_out^
        v //= 16
    return out^


def _make(mut rng: _Rng, i: Int) -> _Req:
    var letter = String(chr(ord("a") + i % 26))
    var kind = rng.next(6)
    var wire: String
    var want: String
    var is_head = False
    if kind == 0:
        var url = "/g" + String(i) + "?" + String("q") * rng.next(40)
        var tag = String("")
        var hdr = String("")
        if rng.next(2) == 0:
            tag = "t" + String(i)
            hdr = "X-Tag: " + tag + "\r\n"
        wire = "GET " + url + " HTTP/1.1\r\nHost: a\r\n" + hdr + "\r\n"
        want = _want("GET", url, "HTTP/1.1", tag, "", "")
    elif kind == 1:
        var url = "/h" + String(i)
        wire = "HEAD " + url + " HTTP/1.1\r\nHost: a\r\nX-Tag: h\r\n\r\n"
        want = _want("HEAD", url, "HTTP/1.1", "h", "", "")
        is_head = True
    elif kind == 2:
        var url = "/p" + String(i)
        var body = letter * rng.next(4001)
        wire = (
            "POST "
            + url
            + " HTTP/1.1\r\nHost: a\r\nContent-Length: "
            + String(body.byte_length())
            + "\r\n\r\n"
            + body
        )
        want = _want("POST", url, "HTTP/1.1", "", "", body)
    elif kind == 3:
        var url = "/c" + String(i)
        var body = String("")
        var framed = String("")
        for _ in range(1 + rng.next(4)):
            var piece = letter * (1 + rng.next(1000))
            body += piece
            framed += _hex(piece.byte_length()) + "\r\n" + piece + "\r\n"
        var tr = String("")
        var trailer = String("")
        if rng.next(2) == 0:
            tr = "tr" + String(i)
            trailer = "X-Trailer: " + tr + "\r\n"
        wire = (
            "POST "
            + url
            + " HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
            + framed
            + "0\r\n"
            + trailer
            + "\r\n"
        )
        want = _want("POST", url, "HTTP/1.1", "", tr, body)
    elif kind == 4:
        var url = "/o" + String(i)
        wire = "GET " + url + " HTTP/1.0\r\nConnection: keep-alive\r\n\r\n"
        want = _want("GET", url, "HTTP/1.0", "", "", "")
    else:
        var url = "/m" + String(i)
        wire = (
            "GET "
            + url
            + " HTTP/1.1\r\nhOsT: a\r\nx-TAG: M"
            + String(i)
            + "\r\nconnection: Keep-Alive\r\n\r\n"
        )
        want = _want("GET", url, "HTTP/1.1", "M" + String(i), "", "")
    var head_len = wire.find("\r\n\r\n").or_else(-1) + 4
    return _Req(wire^, want^, is_head, head_len, False)


def _closing(i: Int) -> _Req:
    var url = "/end" + String(i)
    var wire = (
        "GET " + url + " HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"
    )
    var head_len = wire.byte_length()
    return _Req(
        wire^, _want("GET", url, "HTTP/1.1", "", "", ""), False, head_len, True
    )


struct _Client:
    var s: TcpStream
    var got: List[UInt8]

    def __init__(out self, port: UInt16) raises:
        self.s = TcpStream.connect(SocketAddr.localhost(port))
        self.s.set_recv_timeout(3000)
        self.got = List[UInt8]()

    def send(mut self, data: Span[UInt8, _]) raises:
        self.s.write_all(data)

    def drain(mut self):
        var buf = stack_allocation[65536, UInt8]()
        while True:
            var n = _recv(self.s._socket.fd, buf, c_size_t(65536), MSG_DONTWAIT)
            if Int(n) <= 0:
                return
            for i in range(Int(n)):
                self.got.append(buf[unsafe_offset=i])

    def read_until_close(mut self):
        var buf = stack_allocation[65536, UInt8]()
        while True:
            var n = _recv(self.s._socket.fd, buf, c_size_t(65536), 0)
            if Int(n) <= 0:
                return
            for i in range(Int(n)):
                self.got.append(buf[unsafe_offset=i])


def _find(data: List[UInt8], start: Int, pat: String) -> Int:
    var p = pat.as_bytes()
    var n = len(p)
    var i = start
    while i + n <= len(data):
        var ok_ = True
        for j in range(n):
            if data[i + j] != p[j]:
                ok_ = False
                break
        if ok_:
            return i
        i += 1
    return -1


def _check_responses(got: List[UInt8], reqs: List[_Req], label: String) raises:
    """Parse ``got`` as consecutive responses and match each to its
    request; nothing may follow the last one."""
    var pos = 0
    for k in range(len(reqs)):
        var hdr_end = _find(got, pos, "\r\n\r\n")
        assert_true(
            hdr_end >= 0,
            label
            + ": response "
            + String(k)
            + " of "
            + String(len(reqs))
            + " missing",
        )
        var head = String(unsafe_from_utf8=Span[UInt8](got)[pos : hdr_end + 4])
        assert_true(
            head.startswith("HTTP/1.1 200 OK\r\n"),
            label + ": response " + String(k) + " status: " + head,
        )
        var cl_at = head.find("Content-Length: ").or_else(-1)
        assert_true(cl_at >= 0, label + ": no Content-Length")
        var cl_end = head.find("\r\n", cl_at).or_else(-1)
        var cl = Int(head[byte = cl_at + 16 : cl_end])
        var want = reqs[k].want
        assert_equal(cl, want.byte_length(), label + ": length " + String(k))
        if reqs[k].closes:
            assert_true("Connection: close\r\n" in head, label + ": close")
        else:
            assert_true(
                "Connection: keep-alive\r\n" in head, label + ": keep-alive"
            )
        pos = hdr_end + 4
        if reqs[k].is_head:
            continue
        assert_true(
            pos + cl <= len(got), label + ": body " + String(k) + " short"
        )
        var body = String(unsafe_from_utf8=Span[UInt8](got)[pos : pos + cl])
        assert_equal(body, want, label + ": body " + String(k))
        pos += cl
    assert_equal(
        pos, len(got), label + ": trailing bytes after the last response"
    )


def _run_stream(
    port: UInt16,
    mut rng: _Rng,
    n: Int,
    label: String,
    headers_decoded: Bool = True,
) raises:
    var reqs = List[_Req]()
    for i in range(n):
        var r = _make(rng, i)
        if not headers_decoded:
            # Without a decoded HeaderMap, tags read back empty.
            var tag_at = r.want.find(" tag=").or_else(-1)
            var tr_at = r.want.find(" tr=").or_else(-1)
            r.want = (
                String(r.want[byte=:tag_at])
                + " tag="
                + String(r.want[byte=tr_at:])
            )
        reqs.append(r^)
    reqs.append(_closing(n))

    var stream = List[UInt8]()
    var cuts = List[Int]()
    var seg_bytes = 0
    var threshold = 1 + rng.next(8192)
    for k in range(len(reqs)):
        var start = len(stream)
        if k > 0 and (seg_bytes >= threshold or rng.next(4) == 0):
            cuts.append(start)
            seg_bytes = 0
            threshold = 1 + rng.next(8192)
        if rng.next(3) == 0:
            # Inside this request's head (never between head and body end).
            var at = start + 1 + rng.next(reqs[k].head_len - 1)
            if len(cuts) == 0 or at > cuts[len(cuts) - 1]:
                cuts.append(at)
                seg_bytes = 0
        for c in reqs[k].wire.as_bytes():
            stream.append(c)
        seg_bytes += reqs[k].wire.byte_length()
    cuts.append(len(stream))

    var client = _Client(port)
    var prev = 0
    for c in cuts:
        if c <= prev:
            continue
        client.send(Span[UInt8](stream)[prev:c])
        prev = c
        usleep(rng.next(400))
        client.drain()
    client.read_until_close()
    _check_responses(client.got, reqs, label)


def _serve(var cfg: ServerConfig) raises -> Tuple[Int, UInt16]:
    var srv = HttpServer.bind(SocketAddr.localhost(0), cfg^)
    var port = UInt16(srv.local_addr().port)
    var pid = fork_server(srv^, _echo)
    return (pid, port)


def test_random_pipelined_streams_answer_every_request_in_order() raises:
    """Forty seeded streams of up to 80 mixed requests each."""
    var srv = _serve(ServerConfig(idle_timeout_ms=3000))
    var failure = String("")
    try:
        for seed in range(40):
            var rng = _Rng(UInt64(seed + 1))
            var n = 1 + rng.next(80)
            _run_stream(srv[1], rng, n, "seed " + String(seed))
    except e:
        failure = String(e)
    kill_forked_server(srv[0])
    assert_equal(failure, "")


def test_random_streams_with_minimal_header_parse() raises:
    """The same streams with header decoding skipped: every answer still
    matches its own request (headers then read as absent)."""
    var cfg = ServerConfig(idle_timeout_ms=3000)
    cfg.skip_header_decode_for_short_requests = True
    var srv = _serve(cfg^)
    var failure = String("")
    try:
        for seed in range(20):
            var rng = _Rng(UInt64(seed + 1000))
            var n = 1 + rng.next(80)
            _run_stream(
                srv[1],
                rng,
                n,
                "minimal seed " + String(seed),
                headers_decoded=False,
            )
    except e:
        failure = String(e)
    kill_forked_server(srv[0])
    assert_equal(failure, "")


def test_two_hundred_small_requests_in_one_write() raises:
    """Far above the per-pass request cap, in a single segment."""
    var srv = _serve(ServerConfig(idle_timeout_ms=3000))
    var failure = String("")
    try:
        var reqs = List[_Req]()
        var stream = List[UInt8]()
        for i in range(200):
            var url = "/s" + String(i)
            var wire = "GET " + url + " HTTP/1.1\r\nHost: a\r\n\r\n"
            var head_len = wire.byte_length()
            reqs.append(
                _Req(
                    wire,
                    _want("GET", url, "HTTP/1.1", "", "", ""),
                    False,
                    head_len,
                    False,
                )
            )
        reqs.append(_closing(200))
        for k in range(len(reqs)):
            for c in reqs[k].wire.as_bytes():
                stream.append(c)
        var client = _Client(srv[1])
        client.send(Span[UInt8](stream))
        client.read_until_close()
        _check_responses(client.got, reqs, "200 in one write")
    except e:
        failure = String(e)
    kill_forked_server(srv[0])
    assert_equal(failure, "")


def test_many_keepalive_requests_with_large_bodies_one_by_one() raises:
    """Bodies that span several reads, one request at a time on one
    connection, then a burst: buffer reuse never mixes them up."""
    var srv = _serve(ServerConfig(idle_timeout_ms=3000))
    var failure = String("")
    try:
        var reqs = List[_Req]()
        for i in range(12):
            var url = "/L" + String(i)
            var body = String(chr(ord("A") + i)) * (30000 - i * 2000)
            var wire = (
                "POST "
                + url
                + " HTTP/1.1\r\nHost: a\r\nContent-Length: "
                + String(body.byte_length())
                + "\r\n\r\n"
                + body
            )
            var head_len = wire.find("\r\n\r\n").or_else(-1) + 4
            reqs.append(
                _Req(
                    wire,
                    _want("POST", url, "HTTP/1.1", "", "", body),
                    False,
                    head_len,
                    False,
                )
            )
        reqs.append(_closing(12))
        var client = _Client(srv[1])
        for k in range(len(reqs)):
            var w = reqs[k].wire.as_bytes()
            client.send(w)
            if reqs[k].closes:
                break
            # Wait for this answer before the next request, so a large
            # body is never behind an answered one in the same read.
            for _ in range(300):
                client.drain()
                var text = String(unsafe_from_utf8=Span[UInt8](client.got))
                if text.count("HTTP/1.1 200") == k + 1 and text.endswith(
                    reqs[k].want
                ):
                    break
                usleep(10000)
        client.read_until_close()
        _check_responses(client.got, reqs, "large bodies")
    except e:
        failure = String(e)
    kill_forked_server(srv[0])
    assert_equal(failure, "")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
