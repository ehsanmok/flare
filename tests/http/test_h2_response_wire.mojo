"""HTTP/2 responses over a real socket, h2c and TLS h2.

A forked ``HttpServer`` answers an ``HttpClient`` on one pooled HTTP/2
connection. Bodies of every size class (empty, one frame, just past a
frame, past the initial window, 1 MiB) arrive byte for byte in any
order, response field names arrive lowercased, and hop-by-hop fields
never reach the wire.
"""

from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.http import HttpClient, HttpServer, Request, Response
from flare.net import IpAddr, SocketAddr
from flare.testing import fork_server, kill_forked_server
from flare.tls import TlsConfig


def _pattern(n: Int) -> List[UInt8]:
    var out = List[UInt8](capacity=n)
    for i in range(n):
        out.append(UInt8((i * 7 + n) % 251))
    return out^


def _serve(req: Request) raises -> Response:
    if req.url.endswith("/hdr"):
        var r = Response(status=200, body=List[UInt8]("hello h2".as_bytes()))
        r.headers.set("Content-Type", "text/plain")
        r.headers.set("X-MiXeD-Case", "MiXeD Value")
        r.headers.set("Accept-Encoding", "gzip, deflate")
        r.headers.set("Connection", "keep-alive")
        r.headers.set("Keep-Alive", "timeout=5")
        r.headers.set("Upgrade", "h2c")
        r.headers.set("Proxy-Connection", "close")
        return r^
    if req.url.endswith("/empty"):
        return Response(status=204)
    var at = req.url.find("/size/").or_else(-1)
    if at >= 0:
        var n = Int(req.url[byte = at + 6 :])
        var r = Response(status=200, body=_pattern(n))
        r.headers.set("Content-Type", "application/octet-stream")
        return r^
    return Response(status=404)


def _sizes() -> List[Int]:
    var s = List[Int]()
    s.append(1048576)
    s.append(1)
    s.append(16384)
    s.append(16385)
    s.append(65535)
    s.append(65536)
    s.append(70000)
    s.append(10)
    s.append(262144)
    return s^


def _check(mut client: HttpClient, base: String) raises:
    var h = client.get(base + "/hdr")
    assert_equal(h.status, 200)
    assert_equal(String(unsafe_from_utf8=h.body), "hello h2")
    assert_equal(h.headers.get("x-mixed-case"), "MiXeD Value")
    assert_equal(h.headers.get("accept-encoding"), "gzip, deflate")
    assert_equal(h.headers.get("content-type"), "text/plain")
    assert_false(h.headers.contains("connection"))
    assert_false(h.headers.contains("keep-alive"))
    assert_false(h.headers.contains("upgrade"))
    assert_false(h.headers.contains("proxy-connection"))
    for i in range(h.headers.len()):
        var k = h.headers.name_at(i)
        assert_equal(k, k.lower())
    var e = client.get(base + "/empty")
    assert_equal(e.status, 204)
    assert_equal(len(e.body), 0)
    var sizes = _sizes()
    for i in range(len(sizes)):
        var n = sizes[i]
        var r = client.get(base + "/size/" + String(n))
        assert_equal(r.status, 200)
        var want = _pattern(n)
        assert_equal(len(r.body), n)
        var bad = -1
        for j in range(n):
            if r.body[j] != want[j]:
                bad = j
                break
        assert_equal(bad, -1, "body differs, size " + String(n))


def test_h2c_responses_arrive_intact() raises:
    var srv = HttpServer.bind(SocketAddr(IpAddr.localhost(), UInt16(0)))
    var port = srv.local_addr().port
    var pid = fork_server(srv^, _serve)
    var ok = True
    var why = String("")
    var client = HttpClient(prefer_h2c=True)
    try:
        _check(client, "http://127.0.0.1:" + String(port))
    except e:
        ok = False
        why = String(e)
    kill_forked_server(pid)
    _ = client^
    assert_true(ok, why)


def _alpn_h2() -> List[String]:
    var a = List[String]()
    a.append("h2")
    a.append("http/1.1")
    return a^


def test_h2_over_tls_responses_arrive_intact() raises:
    var srv = HttpServer.bind_tls(
        SocketAddr(IpAddr.parse("127.0.0.1"), UInt16(0)),
        "tests/certs/server.crt",
        "tests/certs/server.key",
        alpn=_alpn_h2(),
    )
    var port = srv.local_addr().port
    var pid = fork_server(srv^, _serve)
    var ok = True
    var why = String("")
    var client = HttpClient(TlsConfig(ca_bundle="tests/certs/ca.crt"))
    try:
        _check(client, "https://localhost:" + String(port))
    except e:
        ok = False
        why = String(e)
    kill_forked_server(pid)
    _ = client^
    assert_true(ok, why)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
