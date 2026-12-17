"""Exact response bytes from a live ``HttpServer`` for pipelined
HTTP/1.1 requests on one connection.

The handler echoes what the parser gave it (method, target, version,
body) and answers through ``ok``, ``ok_json``, a handler-set reason
phrase, a reason with a CR/LF in it, and a response carrying its own
``Content-Length`` / ``Connection`` / ``Date`` fields. Every response's
bytes, with the ``Date`` value masked, must match exactly and arrive in
request order. The batch ends with an HTTP/1.0 request, which is
answered with ``Connection: close``. The same batch is also sent split
mid request line and mid body.
"""

from std.testing import assert_equal, assert_true, TestSuite
from std.ffi import c_int, c_size_t
from std.memory import stack_allocation

from flare.http import HttpServer, Request, Response, ok, ok_json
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


def _echo(req: Request) -> String:
    return (
        req.method
        + "|"
        + req.url
        + "|"
        + req.version
        + "|"
        + String(len(req.body))
        + "|"
        + String(unsafe_from_utf8=Span[UInt8](req.body))
        + "|"
        + req.headers.get("x-tag")
    )


def _handler(req: Request) raises -> Response:
    if req.url == "/json":
        return ok_json('{"e":"' + _echo(req) + '"}')
    if req.url == "/reason":
        var r = Response(status=202, reason="Taken On")
        r.body = List[UInt8](_echo(req).as_bytes())
        return r^
    if req.url == "/bad-reason":
        var r = Response(status=409, reason="x\r\nX-Evil: 1")
        r.body = List[UInt8](_echo(req).as_bytes())
        return r^
    if req.url == "/fields":
        var r = ok(_echo(req))
        r.headers.set("Content-Type", "text/csv")
        r.headers.append("content-length", "12345")
        r.headers.append("X-One", "1")
        r.headers.append("CONNECTION", "close")
        r.headers.append("date", "never")
        r.headers.append("x-two", "a b")
        return r^
    if req.url == "/inject":
        var r = ok("x")
        r.headers.set("X-Bad", "v\r\nX-Evil: 1")
        return r^
    if req.url == "/empty":
        return ok()
    return ok(_echo(req))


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
    """Serve ``_handler`` on a fresh port, send ``parts`` one ``send`` at
    a time on one connection, and return everything read until close."""
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var port = UInt16(srv.local_addr().port)
    var pid = fork_server(srv^, _handler, startup_us=250_000)
    var got = List[UInt8]()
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
                got.append(buf[unsafe_offset=i])
    except e:
        if fd >= c_int(0):
            _ = _close(fd)
        kill_forked_server(pid)
        raise e^
    _ = _close(fd)
    kill_forked_server(pid)
    return String(unsafe_from_utf8=Span[UInt8](got))


def _mask_dates(s: String) raises -> String:
    """Replace every ``Date`` field value with ``<date>``."""
    var out = String("")
    var pos = 0
    while True:
        var at = s.find("\r\nDate: ", pos).or_else(-1)
        if at < 0:
            out += String(s[byte=pos:])
            return out^
        var start = at + 8
        var end = s.find("\r\n", start).or_else(-1)
        if end < 0:
            raise Error("unterminated Date line")
        out += String(s[byte=pos:start]) + "<date>"
        pos = end


def _resp(
    status_line: String, fields: String, body: String, close: Bool = False
) -> String:
    return (
        status_line
        + "\r\n"
        + fields
        + "Content-Length: "
        + String(body.byte_length())
        + "\r\nDate: <date>\r\nConnection: "
        + ("close" if close else "keep-alive")
        + "\r\n\r\n"
        + body
    )


comptime _TEXT = "Content-Type: text/plain; charset=utf-8\r\n"


def _batch() -> String:
    var s = String("")
    s += "GET /plain?q=1 HTTP/1.1\r\nHost: x\r\nX-Tag: t1\r\n\r\n"
    s += "POST /json HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello"
    s += "PUT /reason HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc"
    s += "DELETE /bad-reason HTTP/1.1\r\nHost: x\r\n\r\n"
    s += "PATCH /fields HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nzz"
    s += "GET /empty HTTP/1.1\r\nHost: x\r\n\r\n"
    s += "PURGE /cache HTTP/1.1\r\nHost: x\r\nX-Tag: t2\r\n\r\n"
    s += "POST /plain HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n"
    s += "GET /last HTTP/1.0\r\nHost: x\r\n\r\n"
    return s^


def _expected() -> String:
    var e = String("")
    e += _resp("HTTP/1.1 200 OK", _TEXT, "GET|/plain?q=1|HTTP/1.1|0||t1")
    e += _resp(
        "HTTP/1.1 200 OK",
        "Content-Type: application/json\r\n",
        '{"e":"POST|/json|HTTP/1.1|5|hello|"}',
    )
    e += _resp("HTTP/1.1 202 Taken On", "", "PUT|/reason|HTTP/1.1|3|abc|")
    e += _resp("HTTP/1.1 409 Conflict", "", "DELETE|/bad-reason|HTTP/1.1|0||")
    e += _resp(
        "HTTP/1.1 200 OK",
        "Content-Type: text/csv\r\nX-One: 1\r\nx-two: a b\r\n",
        "PATCH|/fields|HTTP/1.1|2|zz|",
    )
    e += _resp("HTTP/1.1 200 OK", "", "")
    e += _resp("HTTP/1.1 200 OK", _TEXT, "PURGE|/cache|HTTP/1.1|0||t2")
    e += _resp("HTTP/1.1 200 OK", _TEXT, "POST|/plain|HTTP/1.1|0||")
    e += _resp("HTTP/1.1 200 OK", _TEXT, "GET|/last|HTTP/1.0|0||", close=True)
    return e^


def test_pipelined_batch_exact_bytes() raises:
    var parts = List[String]()
    parts.append(_batch())
    var got = _mask_dates(_exchange(parts))
    assert_equal(got, _expected())


def test_pipelined_batch_split_mid_line_and_body() raises:
    var all = _batch()
    var cut1 = all.find("ELETE /bad").or_else(-1)
    var cut2 = all.find("zz").or_else(-1) + 1
    var cut3 = all.find("PURGE").or_else(-1) + 2
    var parts = List[String]()
    parts.append(String(all[byte=0:cut1]))
    parts.append(String(all[byte=cut1:cut2]))
    parts.append(String(all[byte=cut2:cut3]))
    parts.append(String(all[byte=cut3:]))
    var got = _mask_dates(_exchange(parts))
    assert_equal(got, _expected())


def test_repeated_batches_on_one_connection_stay_identical() raises:
    """The same small batch three times on one connection gives three
    identical answers: nothing of an earlier request or response
    carries into a later one."""
    var one = String("")
    one += "POST /json HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nlong"
    one += "GET /plain HTTP/1.1\r\nHost: x\r\n\r\n"
    one += "PATCH /fields HTTP/1.1\r\nHost: x\r\nX-Tag: q\r\n\r\n"
    var parts = List[String]()
    parts.append(one)
    parts.append(one)
    parts.append(
        one + "GET /bye HTTP/1.1\r\nConnection: close\r\nHost: x\r\n\r\n"
    )
    var exp1 = _resp(
        "HTTP/1.1 200 OK",
        "Content-Type: application/json\r\n",
        '{"e":"POST|/json|HTTP/1.1|4|long|"}',
    )
    exp1 += _resp("HTTP/1.1 200 OK", _TEXT, "GET|/plain|HTTP/1.1|0||")
    exp1 += _resp(
        "HTTP/1.1 200 OK",
        "Content-Type: text/csv\r\nX-One: 1\r\nx-two: a b\r\n",
        "PATCH|/fields|HTTP/1.1|0||q",
    )
    var exp = exp1 + exp1 + exp1
    exp += _resp("HTTP/1.1 200 OK", _TEXT, "GET|/bye|HTTP/1.1|0||", close=True)
    var got = _mask_dates(_exchange(parts))
    assert_equal(got, exp)


def test_handler_header_with_crlf_is_refused_on_the_wire() raises:
    """A handler that sets a field value holding CR/LF on an ``ok``
    response gets a 500; neither the field nor the smuggled line reaches
    the peer."""
    var parts = List[String]()
    parts.append(
        "GET /inject HTTP/1.1\r\nHost: x\r\n\r\n"
        + "GET /plain HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    )
    var got = _mask_dates(_exchange(parts))
    assert_true(got.startswith("HTTP/1.1 500 "), got)
    assert_true("X-Evil" not in got, got)
    assert_true("X-Bad" not in got, got)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
