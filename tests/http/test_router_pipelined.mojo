"""A ``Router`` behind a live ``HttpServer``, driven by pipelined
HTTP/1.1 requests on one connection.

Each request in a batch takes a different routing path (literal,
param, wildcard, mount, 404, 405, query, empty segments) and the
responses must come back in order with exactly the status and body a
single request would get. A param request followed by a literal one
shows that captures never carry over from one request to the next on
the same connection. The batch is also sent split mid request line.
"""

from std.testing import assert_equal, assert_true, TestSuite
from std.ffi import c_int, c_size_t
from std.memory import stack_allocation

from flare.http import HttpServer, Method, Request, Response, Router, ok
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
from flare.testing import fork_server, kill_forked_server
from flare.utils import usleep


def _seen(tag: String, req: Request) raises -> Response:
    var names = List[String]()
    names.append("id")
    names.append("uid")
    names.append("p")
    names.append("*")
    var out = tag + " url=" + req.url
    for i in range(len(names)):
        if req.has_param(names[i]):
            out += " " + names[i] + "=" + req.param(names[i])
    if req.has_params():
        out += " has=1"
    else:
        out += " has=0"
    return ok(out)


def h_plain(req: Request) raises -> Response:
    return _seen("plain", req)


def h_json(req: Request) raises -> Response:
    return _seen("json", req)


def h_user(req: Request) raises -> Response:
    return _seen("user", req)


def h_user_posts(req: Request) raises -> Response:
    return _seen("posts", req)


def h_me(req: Request) raises -> Response:
    return _seen("me", req)


def h_files(req: Request) raises -> Response:
    return _seen("files", req)


def h_create(req: Request) raises -> Response:
    return _seen("create", req)


def h_pipe(req: Request) raises -> Response:
    return _seen("pipe", req)


def h_sub(req: Request) raises -> Response:
    return _seen("sub", req)


def _app() raises -> Router:
    var sub = Router()
    sub.get("/items/:p", h_sub)
    var r = Router()
    r.get("/plaintext", h_plain)
    r.get("/json", h_json)
    r.get("/users/:id/posts", h_user_posts)
    r.get("/users/:uid", h_user)
    r.get("/me", h_me)
    r.get("/files/*", h_files)
    r.post("/create", h_create)
    r.get("/pipeline", h_pipe)
    r.mount("/api", sub^)
    return r^


def _b(s: String) -> List[UInt8]:
    var out = List[UInt8](capacity=s.byte_length())
    for c in s.as_bytes():
        out.append(c)
    return out^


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


def _send_all(fd: c_int, s: String) raises:
    var bytes = _b(s)
    var off = 0
    while off < len(bytes):
        var n = _send(
            fd,
            bytes.unsafe_ptr().unsafe_offset(off),
            c_size_t(len(bytes) - off),
            c_int(MSG_NOSIGNAL),
        )
        if Int(n) <= 0:
            raise Error("send failed")
        off += Int(n)


def _exchange(parts: List[String]) raises -> String:
    """Serve ``_app()`` on a fresh port, send ``parts`` one ``send`` at a
    time on one connection, and return everything read until close."""
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var port = UInt16(srv.local_addr().port)
    var pid = fork_server(srv^, _app(), startup_us=250_000)
    var got = String("")
    var fd = c_int(-1)
    try:
        fd = _connect_loopback(port)
        for i in range(len(parts)):
            _send_all(fd, parts[i])
            if len(parts) > 1:
                usleep(50_000)
        var buf = stack_allocation[8192, UInt8]()
        var tries = 0
        while tries < 400:
            tries += 1
            var n = _recv(fd, buf, c_size_t(8192), c_int(0))
            if Int(n) <= 0:
                break
            for i in range(Int(n)):
                got += chr(Int(buf[unsafe_offset=i]))
    except e:
        if fd >= c_int(0):
            _ = _close(fd)
        kill_forked_server(pid)
        raise e^
    _ = _close(fd)
    kill_forked_server(pid)
    return got


def _lower(s: String) -> String:
    var out = String("")
    for b in s.as_bytes():
        if b >= 65 and b <= 90:
            out += chr(Int(b) + 32)
        else:
            out += chr(Int(b))
    return out^


def _responses(raw: String) raises -> List[String]:
    """Split a response stream into ``"<status> <body>"`` entries, with
    ``" allow=<v>"`` appended when an ``Allow`` header is present."""
    var out = List[String]()
    var rest = raw
    while rest.byte_length() > 0:
        var head_end = rest.find("\r\n\r\n").or_else(-1)
        if head_end < 0:
            raise Error("truncated head: " + rest)
        var head = String(rest[byte=0:head_end])
        var lines = head.split("\r\n")
        var status_parts = lines[0].split(" ")
        var status = String(status_parts[1])
        var clen = -1
        var allow = String("")
        for i in range(1, len(lines)):
            var line = String(lines[i])
            var colon = line.find(":").or_else(-1)
            if colon < 0:
                continue
            var name = _lower(String(line[byte=0:colon]))
            var value = String(line[byte = colon + 1 :]).strip()
            if name == "content-length":
                clen = Int(value)
            elif name == "allow":
                allow = String(value)
        if clen < 0:
            raise Error("response without Content-Length: " + head)
        var body_start = head_end + 4
        if rest.byte_length() < body_start + clen:
            raise Error("truncated body")
        var entry = (
            status + " " + String(rest[byte = body_start : body_start + clen])
        )
        if allow.byte_length() > 0:
            entry += " allow=" + allow
        out.append(entry)
        var tail = String(rest[byte = body_start + clen :])
        rest = tail^
    return out^


def _get(target: String) -> String:
    return "GET " + target + " HTTP/1.1\r\nHost: x\r\n\r\n"


def _batch() -> String:
    var s = String("")
    s += _get("/plaintext")
    s += _get("/users/42/posts")
    s += _get("/me")
    s += _get("/users/7?x=/a/b")
    s += _get("/json")
    s += _get("/files//a///b/")
    s += _get("/files/")
    s += "POST /create HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n"
    s += _get("/create")
    s += _get("/users//9/")
    s += _get("/api/items/5?q=1")
    s += _get("/api/x")
    s += _get("/pipelinex")
    s += _get("/pipeline?k=v")
    s += "GET /pipeline HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    return s^


def _expected() -> List[String]:
    var e = List[String]()
    e.append("200 plain url=/plaintext has=0")
    e.append("200 posts url=/users/42/posts id=42 has=1")
    e.append("200 me url=/me has=0")
    e.append("200 user url=/users/7?x=/a/b uid=7 has=1")
    e.append("200 json url=/json has=0")
    e.append("200 files url=/files//a///b/ *=a/b has=1")
    e.append("404 Not Found: /files/")
    e.append("200 create url=/create has=0")
    e.append("405 Method Not Allowed allow=POST")
    e.append("200 user url=/users//9/ uid=9 has=1")
    e.append("200 sub url=/items/5?q=1 p=5 has=1")
    e.append("404 Not Found: /x")
    e.append("404 Not Found: /pipelinex")
    e.append("200 pipe url=/pipeline?k=v has=0")
    e.append("200 pipe url=/pipeline has=0")
    return e^


def _check(got: List[String]) raises:
    var want = _expected()
    assert_equal(len(got), len(want))
    for i in range(len(want)):
        assert_equal(got[i], want[i], "response " + String(i))


def test_pipelined_batch_routes_each_request_in_order() raises:
    """One write carrying every request: each response matches what the
    router gives that request alone, in request order."""
    var parts = List[String]()
    parts.append(_batch())
    _check(_responses(_exchange(parts)))


def test_pipelined_batch_split_mid_request_line() raises:
    """The same batch delivered in pieces cut inside request lines and
    inside a param segment routes the same way."""
    var all = _batch()
    var cut1 = all.find("/users/4").or_else(-1) + 8
    var cut2 = all.find("/files//a").or_else(-1) + 3
    var cut3 = all.find("/api/ite").or_else(-1) + 6
    assert_true(cut1 < cut2 and cut2 < cut3)
    var parts = List[String]()
    parts.append(String(all[byte=0:cut1]))
    parts.append(String(all[byte=cut1:cut2]))
    parts.append(String(all[byte=cut2:cut3]))
    parts.append(String(all[byte=cut3:]))
    _check(_responses(_exchange(parts)))


def test_odd_targets_over_the_wire() raises:
    """Targets with empty segments, ``%2F``, a second ``?``, a near-miss
    mount prefix and wrong case reach the router unchanged and route as
    they do in process."""
    var s = String("")
    var want = List[String]()
    s += _get("/users/5?x=/a/b?c")
    want.append("200 user url=/users/5?x=/a/b?c uid=5 has=1")
    s += _get("/api//items//6/")
    want.append("200 sub url=/items/6 p=6 has=1")
    s += _get("/apix/items/5")
    want.append("404 Not Found: /apix/items/5")
    s += _get("/api/nope")
    want.append("404 Not Found: /nope")
    s += _get("/a%2Fb")
    want.append("404 Not Found: /a%2Fb")
    s += _get("/Me")
    want.append("404 Not Found: /Me")
    s += _get("/pipeline/x")
    want.append("404 Not Found: /pipeline/x")
    s += _get("/json?x=1")
    want.append("200 json url=/json?x=1 has=0")
    s += _get("/files")
    want.append("404 Not Found: /files")
    s += _get("/users")
    want.append("404 Not Found: /users")
    s += _get("/users/1/posts/2")
    want.append("404 Not Found: /users/1/posts/2")
    s += "DELETE /create?z=1 HTTP/1.1\r\nHost: x\r\n\r\n"
    want.append("405 Method Not Allowed allow=POST")
    s += "POST /api/items/5 HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n"
    want.append("405 Method Not Allowed allow=GET")
    s += "GET /me HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    want.append("200 me url=/me has=0")
    var parts = List[String]()
    parts.append(s^)
    var got = _responses(_exchange(parts))
    assert_equal(len(got), len(want))
    for i in range(len(want)):
        assert_equal(got[i], want[i], "response " + String(i))


def test_param_request_then_literal_request_on_one_connection() raises:
    """Alternating param and literal requests many times on one
    connection: no literal request ever sees a params map."""
    var s = String("")
    var want = List[String]()
    for i in range(40):
        s += _get("/users/" + String(i))
        want.append(
            "200 user url=/users/" + String(i) + " uid=" + String(i) + " has=1"
        )
        s += _get("/me")
        want.append("200 me url=/me has=0")
    s += "GET /plaintext HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    want.append("200 plain url=/plaintext has=0")
    var parts = List[String]()
    parts.append(s^)
    var got = _responses(_exchange(parts))
    assert_equal(len(got), len(want))
    for i in range(len(want)):
        assert_equal(got[i], want[i], "response " + String(i))


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
