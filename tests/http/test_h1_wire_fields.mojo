"""HTTP/1.1 request fields and response bytes on the plain handler path.

Pins what the parser puts into a ``Request`` and what the serializer
puts on the wire, so a change to how either is built cannot change the
result:

* ``_parse_http_request_bytes``: method (interned, custom, lenient
  upper-casing), target, version (``HTTP/1.1``, ``HTTP/1.0``, other
  digits, missing), body bytes (binary, exact Content-Length, bytes
  past the body left out), peer and ``expose_errors``; a parsed request
  owns its strings and later parses are never affected by edits to it;
* ``serialize_response_into``: the exact bytes for status line, reason
  phrase (handler-set, empty, unknown status, control bytes, status out
  of range), field order and casing, the skipped ``Content-Length`` /
  ``Connection`` / ``Date`` fields in any casing, keep-alive vs close,
  and a reused buffer never keeping bytes of a longer earlier response;
* ``ok`` / ``ok_json``: their exact fields, and that a field a handler
  sets afterwards still replaces them and still refuses CR/LF;

plus property tests over generated requests and responses.
"""

from std.testing import assert_equal, assert_true, assert_false, TestSuite

from flare.http import ok, ok_json, Response
from flare.http._server.parse import _parse_http_request_bytes
from flare.http._reactor.write_path import (
    serialize_response_into,
    serialize_response_headers_chunked_into,
)
from flare.http.proto import H1LeniencyConfig
from flare.http.request import Request
from flare.net import IpAddr, SocketAddr
from flare.runtime import DateCache


# ── Helpers ─────────────────────────────────────────────────────────────────


def _b(s: String) -> List[UInt8]:
    var out = List[UInt8](capacity=s.byte_length())
    for c in s.as_bytes():
        out.append(c)
    return out^


def _s(b: List[UInt8]) -> String:
    return String(unsafe_from_utf8=Span[UInt8](b))


def _parse(
    raw: List[UInt8],
    leniency: H1LeniencyConfig = H1LeniencyConfig(),
    max_body_size: Int = 10 * 1024 * 1024,
) raises -> Request:
    return _parse_http_request_bytes(
        Span[UInt8, _](raw), max_body_size=max_body_size, leniency=leniency
    )


def _ser(
    resp: Response, keep_alive: Bool = True, head: Bool = False
) raises -> String:
    var out = List[UInt8]()
    var dc = DateCache()
    serialize_response_into(out, dc, resp, keep_alive, head_request=head)
    return _mask_date(_s(out))


def _mask_date(s: String) raises -> String:
    """Replace the value of the one ``Date`` line with ``<date>``."""
    var at = s.find("\r\nDate: ").or_else(-1)
    if at < 0:
        return s
    var start = at + 8
    var end = s.find("\r\n", start).or_else(-1)
    return String(s[byte=0:start]) + "<date>" + String(s[byte=end:])


def _tail(keep_alive: Bool) -> String:
    if keep_alive:
        return "Date: <date>\r\nConnection: keep-alive\r\n\r\n"
    return "Date: <date>\r\nConnection: close\r\n\r\n"


struct _Rng(Movable):
    var s: UInt64

    def __init__(out self, seed: UInt64):
        self.s = seed

    def next(mut self) -> UInt64:
        self.s ^= self.s << 13
        self.s ^= self.s >> 7
        self.s ^= self.s << 17
        return self.s

    def below(mut self, n: Int) -> Int:
        return Int(self.next() % UInt64(n))


comptime _TCHARS = "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


# ── Parser: request fields ──────────────────────────────────────────────────


def test_request_line_fields() raises:
    var req = _parse(_b("GET /a/b?c=d HTTP/1.1\r\nHost: x\r\n\r\n"))
    assert_equal(req.method, "GET")
    assert_equal(req.url, "/a/b?c=d")
    assert_equal(req.version, "HTTP/1.1")
    assert_equal(len(req.body), 0)
    assert_equal(req.headers.len(), 1)


def test_version_strings_kept_exactly() raises:
    var versions = List[String]()
    versions.append("HTTP/1.1")
    versions.append("HTTP/1.0")
    versions.append("HTTP/2.0")
    versions.append("HTTP/0.9")
    versions.append("HTTP/9.9")
    for i in range(len(versions)):
        var req = _parse(_b("GET / " + versions[i] + "\r\nHost: x\r\n\r\n"))
        assert_equal(req.version, versions[i])
        assert_equal(req.version.byte_length(), 8)


def test_missing_version_is_refused() raises:
    var refused = False
    try:
        _ = _parse(_b("GET /only\r\nHost: x\r\n\r\n"))
    except:
        refused = True
    assert_true(refused, "RFC 9112 §3 requires HTTP-version on request-line")


def test_bad_versions_are_refused() raises:
    var bad = List[String]()
    bad.append("http/1.1")
    bad.append("HTTP/1.10")
    bad.append("HTTP/1")
    bad.append("HTTP/a.1")
    bad.append("HTTPS/1.1")
    for i in range(len(bad)):
        var refused = False
        try:
            _ = _parse(_b("GET / " + bad[i] + "\r\nHost: x\r\n\r\n"))
        except:
            refused = True
        assert_true(refused, bad[i])


def test_methods_interned_custom_and_lenient() raises:
    var known = List[String]()
    known.append("GET")
    known.append("HEAD")
    known.append("POST")
    known.append("PUT")
    known.append("DELETE")
    known.append("CONNECT")
    known.append("OPTIONS")
    known.append("TRACE")
    known.append("PATCH")
    known.append("PURGE")
    known.append("M-SEARCH")
    known.append("X_CUSTOM.1")
    for i in range(len(known)):
        var target = "*" if known[i] == "OPTIONS" else "/"
        if known[i] == "CONNECT":
            target = "h:443"
        var req = _parse(
            _b(known[i] + " " + target + " HTTP/1.1\r\nHost: x\r\n\r\n")
        )
        assert_equal(req.method, known[i])
        assert_equal(req.url, target)
    var lenient = H1LeniencyConfig(allow_mixed_case_method=True)
    assert_equal(
        _parse(_b("gEt / HTTP/1.1\r\nHost: x\r\n\r\n"), lenient).method,
        "GET",
    )
    # Not all letters: kept as sent.
    assert_equal(
        _parse(_b("get-x / HTTP/1.1\r\nHost: x\r\n\r\n"), lenient).method,
        "get-x",
    )


def test_body_exact_bytes_and_bytes_past_it_left_out() raises:
    var raw = _b("POST /u HTTP/1.1\r\nHost: x\r\nContent-Length: 6\r\n\r\n")
    raw.append(0)
    raw.append(13)
    raw.append(10)
    raw.append(255)
    raw.append(UInt8(ord("z")))
    raw.append(0)
    for c in "GET /next HTTP/1.1\r\n\r\n".as_bytes():
        raw.append(c)
    var req = _parse(raw)
    assert_equal(len(req.body), 6)
    assert_equal(Int(req.body[0]), 0)
    assert_equal(Int(req.body[1]), 13)
    assert_equal(Int(req.body[2]), 10)
    assert_equal(Int(req.body[3]), 255)
    assert_equal(Int(req.body[4]), ord("z"))
    assert_equal(Int(req.body[5]), 0)
    assert_equal(req.method, "POST")
    assert_equal(req.url, "/u")


def test_body_limit_boundary() raises:
    var head = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 16\r\n\r\n"
    var body = "0123456789abcdef"
    var req = _parse(_b(head + body), max_body_size=16)
    assert_equal(_s(req.body), body)
    var refused = String("")
    try:
        _ = _parse(_b(head + body), max_body_size=15)
    except e:
        refused = String(e)
    assert_true("request body exceeds limit" in refused, refused)
    # Declared longer than framed.
    var short = String("")
    try:
        _ = _parse(_b(head + "0123"))
    except e:
        short = String(e)
    assert_true("shorter than its Content-Length" in short, short)


def test_zero_content_length_gives_empty_body() raises:
    var req = _parse(
        _b("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\nGET")
    )
    assert_equal(len(req.body), 0)
    assert_equal(req.headers.get("content-length"), "0")


def test_peer_and_expose_errors_carried() raises:
    var raw = _b("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    var peer = SocketAddr(IpAddr("10.1.2.3", False), UInt16(4242))
    var req = _parse_http_request_bytes(
        Span[UInt8, _](raw), peer=peer, expose_errors=True
    )
    assert_equal(String(req.peer.ip), "10.1.2.3")
    assert_equal(Int(req.peer.port), 4242)
    assert_true(req.expose_errors)
    var req2 = _parse(raw)
    assert_false(req2.expose_errors)
    assert_equal(String(req2.peer.ip), "127.0.0.1")


def test_editing_a_parsed_request_never_reaches_the_next_parse() raises:
    """Method, version and fields of one parsed request are its own:
    editing them (as a middleware might) changes nothing in a request
    parsed later, nor in the source buffer."""
    var raw = _b("POST /p HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nhi")
    var a = _parse(raw)
    a.method += "X"
    a.version += "Y"
    a.url += "Z"
    a.body[0] = UInt8(ord("H"))
    a.headers.set("Host", "changed")
    var b = _parse(raw)
    assert_equal(b.method, "POST")
    assert_equal(b.version, "HTTP/1.1")
    assert_equal(b.url, "/p")
    assert_equal(_s(b.body), "hi")
    assert_equal(b.headers.get("host"), "x")
    assert_equal(a.method, "POSTX")
    assert_equal(a.version, "HTTP/1.1Y")
    var r10 = _b("GET / HTTP/1.0\r\n\r\n")
    var c = _parse(r10)
    c.version = "HTTP/1.1"
    assert_equal(_parse(r10).version, "HTTP/1.0")
    assert_equal(_s(r10), "GET / HTTP/1.0\r\n\r\n")


def test_source_buffer_overwritten_after_parse() raises:
    var raw = _b("PUT /k HTTP/1.0\r\nX-A: v\r\nContent-Length: 3\r\n\r\nabc")
    var req = _parse(raw)
    for i in range(len(raw)):
        raw[i] = UInt8(ord("#"))
    assert_equal(req.method, "PUT")
    assert_equal(req.url, "/k")
    assert_equal(req.version, "HTTP/1.0")
    assert_equal(req.headers.get("x-a"), "v")
    assert_equal(_s(req.body), "abc")


# ── Serializer: response bytes ──────────────────────────────────────────────


def test_ok_response_bytes() raises:
    assert_equal(
        _ser(ok("hello")),
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain;"
        " charset=utf-8\r\nContent-Length: 5\r\n"
        + _tail(True)
        + "hello",
    )
    assert_equal(
        _ser(ok("hello"), keep_alive=False),
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain;"
        " charset=utf-8\r\nContent-Length: 5\r\n"
        + _tail(False)
        + "hello",
    )
    assert_equal(
        _ser(ok()), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n" + _tail(True)
    )


def test_ok_json_response_bytes() raises:
    assert_equal(
        _ser(ok_json('{"a":1}')),
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        "Content-Length: 7\r\n"
        + _tail(True)
        + '{"a":1}',
    )
    assert_equal(
        _ser(ok_json("")),
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        "Content-Length: 0\r\n"
        + _tail(True),
    )


def test_ok_and_ok_json_fields() raises:
    var a = ok("x")
    assert_equal(a.status, 200)
    assert_equal(a.reason, "OK")
    assert_equal(a.headers.len(), 1)
    assert_equal(a.headers.name_at(0), "Content-Type")
    assert_equal(a.headers.value_at(0), "text/plain; charset=utf-8")
    assert_equal(ok("").headers.len(), 0)
    var j = ok_json("[]")
    assert_equal(j.headers.len(), 1)
    assert_equal(j.headers.name_at(0), "Content-Type")
    assert_equal(j.headers.value_at(0), "application/json")
    assert_equal(ok_json("").headers.len(), 1)


def test_handler_set_after_ok_replaces_and_stays_checked() raises:
    var a = ok("x")
    a.headers.set("content-type", "text/html")
    assert_equal(a.headers.len(), 1)
    assert_equal(a.headers.get("Content-Type"), "text/html")
    a.headers.set("X-B", "1")
    assert_equal(a.headers.len(), 2)
    var j = ok_json("{}")
    j.headers.set("CONTENT-TYPE", "application/problem+json")
    assert_equal(j.headers.len(), 1)
    assert_equal(j.headers.get("content-type"), "application/problem+json")
    assert_equal(
        _ser(j),
        "HTTP/1.1 200 OK\r\nCONTENT-TYPE: application/problem+json\r\n"
        "Content-Length: 2\r\n"
        + _tail(True)
        + "{}",
    )
    # A value or name with CR or LF is refused on these maps too.
    var values = List[String]()
    values.append("a\r\nX-Evil: 1")
    values.append("a\nb")
    values.append("a\rb")
    for i in range(len(values)):
        var r = ok("x")
        var refused = False
        try:
            r.headers.set("Content-Type", values[i])
        except:
            refused = True
        assert_true(refused, "value accepted")
        assert_equal(r.headers.get("content-type"), "text/plain; charset=utf-8")
        var r2 = ok_json("1")
        refused = False
        try:
            r2.headers.append("X-A", values[i])
        except:
            refused = True
        assert_true(refused, "append accepted")
        refused = False
        try:
            r2.headers.set("X-B\r\nX-C", "v")
        except:
            refused = True
        assert_true(refused, "name accepted")
        assert_equal(r2.headers.len(), 1)


def test_reason_phrase_choices() raises:
    # Handler-set reason, kept verbatim, including HTAB and obs-text.
    assert_true(
        _ser(Response(status=200, reason="Fine Thanks")).startswith(
            "HTTP/1.1 200 Fine Thanks\r\n"
        )
    )
    assert_true(
        _ser(Response(status=201, reason="a\tb")).startswith(
            "HTTP/1.1 201 a\tb\r\n"
        )
    )
    assert_true(
        _ser(Response(status=200, reason="Café")).startswith(
            "HTTP/1.1 200 Café\r\n"
        )
    )
    # Empty: the standard phrase; unknown status: "Unknown".
    assert_true(
        _ser(Response(status=404)).startswith("HTTP/1.1 404 Not Found\r\n")
    )
    assert_true(
        _ser(Response(status=299)).startswith("HTTP/1.1 299 Unknown\r\n")
    )
    assert_true(
        _ser(Response(status=418, reason="")).startswith(
            "HTTP/1.1 418 Unknown\r\n"
        )
    )
    # Control bytes: replaced by the standard phrase.
    var bad = List[String]()
    bad.append("OK\r\nX-Evil: 1")
    bad.append("a\nb")
    bad.append("a\rb")
    bad.append("a\x00b")
    bad.append("a\x7fb")
    bad.append("a\x1bb")
    for i in range(len(bad)):
        var s = _ser(Response(status=503, reason=bad[i]))
        assert_true(
            s.startswith("HTTP/1.1 503 Service Unavailable\r\nContent-Length"),
            s,
        )
        assert_false("X-Evil" in s)
    # Status out of range: 500 with its standard phrase, whatever the reason.
    assert_true(
        _ser(Response(status=99, reason="Tiny")).startswith(
            "HTTP/1.1 500 Internal Server Error\r\n"
        )
    )
    assert_true(
        _ser(Response(status=600, reason="Huge")).startswith(
            "HTTP/1.1 500 Internal Server Error\r\n"
        )
    )
    # Every status code a handler can name gets a well formed line.
    for code in range(100, 600):
        var s = _ser(Response(status=code))
        var line_end = s.find("\r\n").or_else(-1)
        var line = String(s[byte=0:line_end])
        assert_true(line.startswith("HTTP/1.1 " + String(code) + " "), line)
        assert_true(line.byte_length() > 13, line)


def test_fields_kept_in_order_and_casing_minus_framing_fields() raises:
    var r = Response(status=200, reason="OK", body=_b("abc"))
    r.headers.append("x-first", "1")
    r.headers.append("CONTENT-LENGTH", "999")
    r.headers.append("Set-Cookie", "a=1")
    r.headers.append("connection", "upgrade")
    r.headers.append("Set-Cookie", "b=2")
    r.headers.append("DaTe", "yesterday")
    r.headers.append("X-Empty", "")
    r.headers.append("X-Last", "v w\tx")
    assert_equal(
        _ser(r),
        "HTTP/1.1 200 OK\r\nx-first: 1\r\nSet-Cookie: a=1\r\n"
        "Set-Cookie: b=2\r\nX-Empty: \r\nX-Last: v w\tx\r\n"
        "Content-Length: 3\r\n"
        + _tail(True)
        + "abc",
    )


def test_bodyless_statuses_and_head() raises:
    var h = ok("hello")
    assert_equal(
        _ser(h, head=True),
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain;"
        " charset=utf-8\r\nContent-Length: 5\r\n"
        + _tail(True),
    )
    var nc = Response(status=204, body=_b("dropped"))
    assert_equal(_ser(nc), "HTTP/1.1 204 No Content\r\n" + _tail(True))
    var nm = Response(status=304, body=_b("1234"))
    assert_equal(
        _ser(nm, keep_alive=False),
        "HTTP/1.1 304 Not Modified\r\nContent-Length: 4\r\n" + _tail(False),
    )


def _chunked_head(resp: Response, keep_alive: Bool = True) raises -> String:
    var out = List[UInt8]()
    var dc = DateCache()
    serialize_response_headers_chunked_into(out, dc, resp, keep_alive)
    return _mask_date(_s(out))


def test_chunked_head_bytes() raises:
    """The streamed-response head: same reason rules and field filtering
    as the fixed-length path, plus ``Transfer-Encoding`` dropped and
    re-emitted as ``chunked``."""
    var tail = "Transfer-Encoding: chunked\r\nDate: <date>\r\n"
    var r = Response(status=200, reason="Streaming Now")
    r.headers.append("X-A", "1")
    r.headers.append("content-LENGTH", "5")
    r.headers.append("dAtE", "x")
    r.headers.append("Connection", "close")
    r.headers.append("transfer-encoding", "gzip")
    r.headers.append("x-b", "two words")
    assert_equal(
        _chunked_head(r),
        "HTTP/1.1 200 Streaming Now\r\nX-A: 1\r\nx-b: two words\r\n"
        + tail
        + "Connection: keep-alive\r\n\r\n",
    )
    assert_equal(
        _chunked_head(Response(status=404), keep_alive=False),
        "HTTP/1.1 404 Not Found\r\n" + tail + "Connection: close\r\n\r\n",
    )
    assert_equal(
        _chunked_head(Response(status=201, reason="a\r\nX-Evil: 1")),
        "HTTP/1.1 201 Created\r\n" + tail + "Connection: keep-alive\r\n\r\n",
    )
    assert_equal(
        _chunked_head(Response(status=700, reason="Odd")),
        "HTTP/1.1 500 Internal Server Error\r\n"
        + tail
        + "Connection: keep-alive\r\n\r\n",
    )
    var o = ok("ignored")
    assert_equal(
        _chunked_head(o),
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n"
        + tail
        + "Connection: keep-alive\r\n\r\n",
    )


def test_reused_buffer_never_keeps_earlier_bytes() raises:
    """A long response then a short one into the same buffer: the
    second write is exactly the short response, with nothing of the
    first past its end."""
    var dc = DateCache()
    var buf = List[UInt8]()
    var big = Response(status=200, reason="A Very Long Reason Phrase")
    big.headers.set("X-Secret", "s3cr3t-value-of-the-first-response")
    var big_body = List[UInt8]()
    for _ in range(4096):
        big_body.append(UInt8(ord("S")))
    big.body = big_body^
    serialize_response_into(buf, dc, big, True)
    var cap = buf.capacity()
    serialize_response_into(buf, dc, ok("y"), False)
    var expect = (
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain;"
        " charset=utf-8\r\nContent-Length: 1\r\n"
        + _tail(False)
        + "y"
    )
    assert_equal(_mask_date(_s(buf)), expect)
    assert_false("s3cr3t" in _s(buf))
    assert_false("Very Long" in _s(buf))
    assert_true(buf.capacity() >= cap)


# ── Properties ──────────────────────────────────────────────────────────────


def _rand_token(mut rng: _Rng, max_len: Int) -> String:
    var out = String("")
    var n = 1 + rng.below(max_len)
    var t = String(_TCHARS).as_bytes()
    for _ in range(n):
        out += chr(Int(t[rng.below(len(t))]))
    return out^


def _rand_value(mut rng: _Rng) -> String:
    var out = String("")
    var n = rng.below(24)
    for _ in range(n):
        var k = rng.below(20)
        if k == 0:
            out += "\t"
        elif k == 1:
            out += " "
        else:
            out += chr(33 + rng.below(94))
    return out^


def _skip_name(mut rng: _Rng) -> String:
    var names = List[String]()
    names.append("Content-Length")
    names.append("content-length")
    names.append("CONNECTION")
    names.append("Connection")
    names.append("date")
    names.append("DATE")
    return names[rng.below(len(names))]


def test_property_serialized_bytes_match_model() raises:
    """Generated responses serialize to exactly the bytes a direct model
    of the wire format gives: status line, kept fields in order, then
    Content-Length, Date, Connection and the body."""
    var rng = _Rng(0x2545F4914F6CDD1D)
    var codes = List[Int]()
    codes.append(200)
    codes.append(201)
    codes.append(301)
    codes.append(404)
    codes.append(418)
    codes.append(500)
    codes.append(503)
    for _ in range(300):
        var code = codes[rng.below(len(codes))]
        var reason = String("")
        if rng.below(2) == 0:
            reason = _rand_value(rng)
            if reason.byte_length() == 0:
                reason = "R"
        var body = List[UInt8]()
        for _ in range(rng.below(64)):
            body.append(UInt8(rng.below(256)))
        var body_copy = body.copy()
        var r = Response(status=code, reason=reason, body=body^)
        var kept = String("")
        for _ in range(rng.below(10)):
            if rng.below(4) == 0:
                r.headers.append(_skip_name(rng), _rand_value(rng))
            else:
                var k = _rand_token(rng, 12)
                var lk = k.lower()
                if lk == "content-length" or lk == "connection" or lk == "date":
                    continue
                var v = _rand_value(rng)
                r.headers.append(k, v)
                kept += k + ": " + v + "\r\n"
        var keep_alive = rng.below(2) == 0
        var dc = DateCache()
        var out = List[UInt8]()
        for _ in range(rng.below(300)):
            out.append(UInt8(ord("!")))
        serialize_response_into(out, dc, r, keep_alive)
        var wire_reason = reason
        if reason.byte_length() == 0:
            wire_reason = _ser_reason(code)
        var expect = _b(
            "HTTP/1.1 "
            + String(code)
            + " "
            + wire_reason
            + "\r\n"
            + kept
            + "Content-Length: "
            + String(len(body_copy))
            + "\r\nDate: "
            + dc.current_string()
            + "\r\nConnection: "
            + ("keep-alive" if keep_alive else "close")
            + "\r\n\r\n"
        )
        for i in range(len(body_copy)):
            expect.append(body_copy[i])
        assert_equal(len(out), len(expect))
        for i in range(len(expect)):
            assert_equal(Int(out[i]), Int(expect[i]), "byte " + String(i))


def _ser_reason(code: Int) -> String:
    if code == 200:
        return "OK"
    if code == 201:
        return "Created"
    if code == 301:
        return "Moved Permanently"
    if code == 404:
        return "Not Found"
    if code == 500:
        return "Internal Server Error"
    if code == 503:
        return "Service Unavailable"
    return "Unknown"


def test_property_request_fields_round_trip() raises:
    """Generated request lines and bodies come back field for field,
    with bytes after the declared body never included."""
    var rng = _Rng(0x9FB21C651E98DF25)
    var methods = List[String]()
    methods.append("GET")
    methods.append("POST")
    methods.append("PUT")
    methods.append("DELETE")
    methods.append("PATCH")
    methods.append("OPTIONS")
    var versions = List[String]()
    versions.append("HTTP/1.1")
    versions.append("HTTP/1.0")
    versions.append("HTTP/1.1")
    for _ in range(300):
        var m: String
        if rng.below(4) == 0:
            m = _rand_token(rng, 10).upper()
        else:
            m = methods[rng.below(len(methods))]
        var path = String("/")
        for _ in range(rng.below(30)):
            path += chr(33 + rng.below(94))
        var v = versions[rng.below(len(versions))]
        var nbody = rng.below(200)
        var raw = _b(
            m
            + " "
            + path
            + " "
            + v
            + "\r\nHost: h\r\nContent-Length: "
            + String(nbody)
            + "\r\n\r\n"
        )
        var body = List[UInt8]()
        for _ in range(nbody):
            var c = UInt8(rng.below(256))
            body.append(c)
            raw.append(c)
        for _ in range(rng.below(40)):
            raw.append(UInt8(rng.below(256)))
        var req: Request
        try:
            req = _parse(raw)
        except e:
            # Only a random method that is not upper-case-only could fail.
            raise Error("refused: " + m + " " + path + " " + String(e))
        assert_equal(req.method, m)
        assert_equal(req.url, path)
        assert_equal(req.version, v)
        assert_equal(len(req.body), nbody)
        for i in range(nbody):
            assert_equal(Int(req.body[i]), Int(body[i]))
        assert_equal(req.headers.len(), 2)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
