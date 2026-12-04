"""Which request field lists HTTP/2 and HTTP/3 servers accept, and the
request HTTP/3 builds from them.

Both protocols share one set of rules (RFC 9113 sec 8.2 and 8.3,
RFC 9114 sec 4.2 and 4.3.1, RFC 8441 / RFC 9220 for extended CONNECT).
Each case is sent twice:

- over h2, as a HEADERS frame to :class:`flare.http2.state.Connection`,
  where a refusal is an RST_STREAM(PROTOCOL_ERROR);
- over h3, as a QPACK field section to :class:`Http3Connection`, where
  a refusal makes ``take_request`` raise (and keep raising).

The cases cover field-name octets and case, value whitespace and
control bytes, pseudo-header order, duplicates and unknown names, the
``:path`` forms (including ``*`` with ``:method`` before or after it),
``host`` against ``:authority`` (one or two ``host`` fields, empty
``:authority``), ``te``, connection-specific fields, classic and
extended CONNECT, and the same checks on trailers.

The accepted request is pinned too: method, target, the exact header
list in order (``Host`` from ``:authority``, cookie crumbs joined last),
filtered trailers, and the same result when the field section arrives
one byte at a time.
"""

from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.http2.frame import Frame, FrameFlags, FrameType
from flare.http2.hpack import HpackEncoder, HpackHeader
from flare.http2.state import Connection
from flare.http3 import (
    H3_FRAME_TYPE_DATA,
    H3_FRAME_TYPE_HEADERS,
    Http3Config,
    Http3Connection,
    encode_http3_frame,
)
from flare.http.request import Request
from flare.qpack import QpackHeader, encode_field_section


# ── field lists ─────────────────────────────────────────────────


def _f(*kv: String) -> List[HpackHeader]:
    """Fields from alternating name, value arguments."""
    var out = List[HpackHeader]()
    var i = 0
    while i + 1 < len(kv):
        out.append(HpackHeader(kv[i], kv[i + 1]))
        i += 2
    return out^


def _base() -> List[HpackHeader]:
    return _f(
        ":method",
        "GET",
        ":scheme",
        "https",
        ":path",
        "/",
        ":authority",
        "example.com",
    )


def _plus(var a: List[HpackHeader], b: List[HpackHeader]) -> List[HpackHeader]:
    for i in range(len(b)):
        a.append(b[i].copy())
    return a^


def _bytes_str(*b: Int) raises -> String:
    var bytes = List[UInt8]()
    for i in range(len(b)):
        bytes.append(UInt8(b[i]))
    return String(from_utf8=Span[UInt8, _](bytes))


# ── h2 driver ───────────────────────────────────────────────────────────


def _h2_refused(frames: List[Frame]) -> Bool:
    for j in range(len(frames)):
        var t = Int(frames[j].header.type.value)
        if t == 0x3 or t == 0x7:  # RST_STREAM or GOAWAY
            return True
    return False


def _h2_accepts(
    hs: List[HpackHeader],
    trailers: List[HpackHeader],
    with_trailers: Bool,
    extended_connect: Bool,
) raises -> Bool:
    var c = Connection()
    c.enable_connect_protocol = extended_connect
    var enc = HpackEncoder()
    var f = Frame()
    f.header.type = FrameType.HEADERS()
    f.header.stream_id = 1
    var flags = FrameFlags.END_HEADERS()
    if not with_trailers:
        flags = flags | FrameFlags.END_STREAM()
    f.header.flags = FrameFlags(flags)
    f.payload = enc.encode(Span[HpackHeader, _](hs))
    if _h2_refused(c.handle_frame(f^)):
        return False
    if not with_trailers:
        return True
    var tf = Frame()
    tf.header.type = FrameType.HEADERS()
    tf.header.stream_id = 1
    tf.header.flags = FrameFlags(
        FrameFlags.END_HEADERS() | FrameFlags.END_STREAM()
    )
    tf.payload = enc.encode(Span[HpackHeader, _](trailers))
    return not _h2_refused(c.handle_frame(tf^))


# ── h3 driver ───────────────────────────────────────────────────────────


def _h3_headers_frame(fields: List[HpackHeader], mut out: List[UInt8]) raises:
    var payload = List[UInt8]()
    encode_field_section(fields, payload)
    encode_http3_frame(H3_FRAME_TYPE_HEADERS, Span[UInt8, _](payload), out)


def _h3_request_bytes(
    hs: List[HpackHeader],
    trailers: List[HpackHeader],
    with_trailers: Bool,
) raises -> List[UInt8]:
    var out = List[UInt8]()
    _h3_headers_frame(hs, out)
    if with_trailers:
        var body = List[UInt8]()
        body.append(UInt8(ord("x")))
        encode_http3_frame(H3_FRAME_TYPE_DATA, Span[UInt8, _](body), out)
        _h3_headers_frame(trailers, out)
    return out^


def _h3_take(
    var wire: List[UInt8], extended_connect: Bool, byte_at_a_time: Bool
) raises -> Request:
    """Feed one request on stream 0 and take it; raises when refused. A
    refused stream must also refuse a second ``take_request``."""
    var cfg = Http3Config()
    cfg.enable_connect_protocol = extended_connect
    var c = Http3Connection.with_config(cfg)
    if byte_at_a_time:
        for i in range(len(wire)):
            var one = List[UInt8]()
            one.append(wire[i])
            c.feed_stream_chunk(0, one^)
    else:
        c.feed_stream_chunk(0, wire^)
    c.signal_end_of_stream(0)
    try:
        return c.take_request(0)
    except e:
        var again = False
        try:
            _ = c.take_request(0)
            again = True
        except:
            pass
        assert_false(again, "a refused h3 request was taken on a retry")
        raise e^


def _h3_accepts(
    hs: List[HpackHeader],
    trailers: List[HpackHeader],
    with_trailers: Bool,
    extended_connect: Bool,
) raises -> Bool:
    try:
        _ = _h3_take(
            _h3_request_bytes(hs, trailers, with_trailers),
            extended_connect,
            False,
        )
        return True
    except:
        return False


def _check(
    label: String,
    hs: List[HpackHeader],
    accept: Bool,
    extended_connect: Bool = False,
) raises:
    var none = List[HpackHeader]()
    assert_equal(
        _h2_accepts(hs, none, False, extended_connect), accept, "h2: " + label
    )
    assert_equal(
        _h3_accepts(hs, none, False, extended_connect), accept, "h3: " + label
    )


def _check_trailers(
    label: String, trailers: List[HpackHeader], accept: Bool
) raises:
    var hs = _base()
    assert_equal(_h2_accepts(hs, trailers, True, False), accept, "h2: " + label)
    assert_equal(_h3_accepts(hs, trailers, True, False), accept, "h3: " + label)


# ── verdicts ────────────────────────────────────────────────────────────


def _msp(method: String, path: String) -> List[HpackHeader]:
    """``:method``, ``:scheme: https`` and ``:path``, no ``:authority``."""
    return _f(":method", method, ":scheme", "https", ":path", path)


def _with(extra: List[HpackHeader]) -> List[HpackHeader]:
    """The base request followed by ``extra``."""
    return _plus(_base(), extra)


def test_well_formed_requests_are_accepted() raises:
    _check("base", _base(), True)
    _check("regular field", _with(_f("user-agent", "x")), True)
    _check("no :authority", _msp("GET", "/"), True)
    _check(
        "pseudo-headers in another order",
        _plus(
            _f(":authority", "a.example", ":path", "/x"),
            _f(":scheme", "http", ":method", "POST"),
        ),
        True,
    )
    _check(
        "path with query",
        _plus(_msp("GET", "/a?b=c"), _f(":authority", "e")),
        True,
    )
    _check("empty value", _plus(_base(), _f("x-empty", "")), True)
    _check("inner HTAB and SP", _plus(_base(), _f("x-v", "a\tb c")), True)
    _check("value with UTF-8", _plus(_base(), _f("x-v", "café")), True)
    _check(
        "value with DEL",
        _plus(_base(), _f("x-v", _bytes_str(97, 127, 98))),
        True,
    )
    _check("te: trailers", _plus(_base(), _f("te", "trailers")), True)
    _check(
        "name with digits and symbols",
        _plus(_base(), _f("x-a_b.c~1!#$%&'*+^`|", "v")),
        True,
    )


def test_field_names_are_checked() raises:
    var bad = List[String]()
    bad.append("User-Agent")
    bad.append("x-A")
    bad.append("Z")
    bad.append("x a")
    bad.append("x\ta")
    bad.append("a:b")
    bad.append("")
    bad.append(_bytes_str(120, 127))
    bad.append(_bytes_str(120, 1))
    bad.append("café")
    for i in range(len(bad)):
        _check("name '" + bad[i] + "'", _plus(_base(), _f(bad[i], "v")), False)
        _check_trailers("trailer name '" + bad[i] + "'", _f(bad[i], "v"), False)


def test_field_values_are_checked() raises:
    var bad = List[String]()
    bad.append(" x")
    bad.append("x ")
    bad.append("\tx")
    bad.append("x\t")
    bad.append(" ")
    bad.append("a\rb")
    bad.append("a\nb")
    bad.append("a\r\nx-b: c")
    bad.append(_bytes_str(97, 0, 98))
    for i in range(len(bad)):
        _check("value " + String(i), _plus(_base(), _f("x-v", bad[i])), False)
        _check_trailers("trailer value " + String(i), _f("x-v", bad[i]), False)
    # A bad value on a pseudo-header is refused too.
    _check(
        "CR in :path",
        _f(":method", "GET", ":scheme", "https", ":path", "/a\rb"),
        False,
    )
    _check(
        "trailing SP in :method",
        _f(":method", "GET ", ":scheme", "https", ":path", "/"),
        False,
    )


def test_pseudo_header_rules() raises:
    _check("empty field list", List[HpackHeader](), False)
    _check("unknown pseudo-header", _plus(_base(), _f(":foo", "x")), False)
    _check("response pseudo-header", _with(_f(":status", "200")), False)
    _check("bare colon", _plus(_base(), _f(":", "x")), False)
    _check(
        "pseudo after regular",
        _f(":method", "GET", ":scheme", "https", "x-a", "1", ":path", "/"),
        False,
    )
    _check(
        "host before pseudo-headers",
        _f("host", "e", ":method", "GET", ":scheme", "https", ":path", "/"),
        False,
    )
    _check("two :method", _plus(_base(), _f(":method", "GET")), False)
    _check("two :scheme", _plus(_base(), _f(":scheme", "https")), False)
    _check("two :path", _plus(_base(), _f(":path", "/")), False)
    _check("two :authority", _with(_f(":authority", "example.com")), False)
    _check("no :method", _f(":scheme", "https", ":path", "/"), False)
    _check("no :scheme", _f(":method", "GET", ":path", "/"), False)
    _check("no :path", _f(":method", "GET", ":scheme", "https"), False)
    _check(
        ":protocol without extended CONNECT",
        _plus(_base(), _f(":protocol", "websocket")),
        False,
    )


def test_path_forms() raises:
    _check("empty :path", _msp("GET", ""), False)
    _check("relative :path", _msp("GET", "x"), False)
    _check("absolute-form :path", _msp("GET", "https://e/x"), False)
    _check("* with GET", _msp("GET", "*"), False)
    _check(
        "* with OPTIONS",
        _f(":method", "OPTIONS", ":scheme", "https", ":path", "*"),
        True,
    )
    _check(
        "* before OPTIONS",
        _f(":path", "*", ":scheme", "https", ":method", "OPTIONS"),
        True,
    )
    _check(
        "* before GET",
        _f(":path", "*", ":scheme", "https", ":method", "GET"),
        False,
    )
    _check(
        "OPTIONS with origin-form",
        _f(":method", "OPTIONS", ":scheme", "https", ":path", "/x"),
        True,
    )
    _check(
        "*x with OPTIONS",
        _f(":method", "OPTIONS", ":scheme", "https", ":path", "*x"),
        False,
    )


def test_host_and_authority() raises:
    _check("host matches", _plus(_base(), _f("host", "example.com")), True)
    _check("host differs", _plus(_base(), _f("host", "other.example")), False)
    _check(
        "host differs in case",
        _plus(_base(), _f("host", "Example.com")),
        False,
    )
    _check(
        "host without :authority",
        _f(":method", "GET", ":scheme", "https", ":path", "/", "host", "h"),
        True,
    )
    _check(
        "empty :authority with a host",
        _plus(_msp("GET", "/"), _f(":authority", "", "host", "h")),
        True,
    )
    # The last host field is the one compared with :authority.
    _check(
        "matching host last",
        _plus(_base(), _f("host", "other.example", "host", "example.com")),
        True,
    )
    _check(
        "matching host first",
        _plus(_base(), _f("host", "example.com", "host", "other.example")),
        False,
    )


def test_te_and_connection_specific_fields() raises:
    _check("te: Trailers", _plus(_base(), _f("te", "Trailers")), False)
    _check("te: empty", _plus(_base(), _f("te", "")), False)
    _check("te: gzip", _plus(_base(), _f("te", "gzip")), False)
    _check("te: trailers, gzip", _with(_f("te", "trailers, gzip")), False)
    var names = List[String]()
    names.append("connection")
    names.append("keep-alive")
    names.append("proxy-connection")
    names.append("transfer-encoding")
    names.append("upgrade")
    for i in range(len(names)):
        _check(names[i], _plus(_base(), _f(names[i], "x")), False)
        _check_trailers("trailer " + names[i], _f(names[i], "x"), False)
    # Names that only start like a connection-specific one are fine.
    _check("connections", _plus(_base(), _f("connections", "x")), True)
    _check(
        "upgrade-insecure-requests",
        _with(_f("upgrade-insecure-requests", "1")),
        True,
    )
    _check("tes", _plus(_base(), _f("tes", "gzip")), True)


def test_connect_forms() raises:
    _check(
        "classic CONNECT", _f(":method", "CONNECT", ":authority", "e:443"), True
    )
    _check(
        "classic CONNECT, :authority first",
        _f(":authority", "e:443", ":method", "CONNECT"),
        True,
    )
    _check(
        "classic CONNECT with :scheme",
        _f(":method", "CONNECT", ":scheme", "https", ":authority", "e:443"),
        False,
    )
    _check(
        "classic CONNECT with :path",
        _f(":method", "CONNECT", ":path", "/", ":authority", "e:443"),
        False,
    )
    _check(
        "classic CONNECT without :authority", _f(":method", "CONNECT"), False
    )
    _check(
        "CONNECT with the full triple and no :protocol",
        _plus(_msp("CONNECT", "/"), _f(":authority", "e")),
        False,
    )
    _check(
        "CONNECT with a different host",
        _f(":method", "CONNECT", ":authority", "e:443", "host", "f:443"),
        False,
    )
    var ext = _f(
        ":method",
        "CONNECT",
        ":protocol",
        "websocket",
        ":scheme",
        "https",
        ":path",
        "/chat",
        ":authority",
        "example.com",
    )
    _check("extended CONNECT, enabled", ext, True, True)
    _check("extended CONNECT, disabled", ext, False, False)
    _check(
        ":protocol before :method",
        _plus(
            _f(":protocol", "websocket"),
            _plus(_msp("CONNECT", "/c"), _f(":authority", "e")),
        ),
        True,
        True,
    )
    _check(
        ":protocol on GET",
        _plus(_base(), _f(":protocol", "websocket")),
        False,
        True,
    )
    _check(
        "extended CONNECT without :path",
        _plus(
            _f(":method", "CONNECT", ":protocol", "websocket"),
            _f(":scheme", "https", ":authority", "e"),
        ),
        False,
        True,
    )
    _check(
        "extended CONNECT with empty :path",
        _plus(
            _f(":method", "CONNECT", ":protocol", "websocket"),
            _f(":scheme", "https", ":path", "", ":authority", "e"),
        ),
        False,
        True,
    )
    _check(
        "lowercase connect is not CONNECT",
        _f(":method", "connect", ":authority", "e:443"),
        False,
    )


def test_trailer_rules() raises:
    _check_trailers("plain trailer", _f("x-checksum", "abc"), True)
    _check_trailers("te: trailers", _f("te", "trailers"), True)
    _check_trailers("te: gzip", _f("te", "gzip"), False)
    _check_trailers("pseudo-header", _f(":path", "/"), False)
    _check_trailers(
        "pseudo after regular", _f("x-a", "1", ":method", "GET"), False
    )
    _check_trailers("unknown pseudo-header", _f(":foo", "1"), False)
    _check_trailers("empty value", _f("x-a", ""), True)


# ── the request h3 builds ───────────────────────────────────────────────


def _names(req: Request) raises -> List[String]:
    var out = List[String]()
    for i in range(req.headers.len()):
        out.append(req.headers.name_at(i) + ": " + req.headers.value_at(i))
    return out^


def _assert_lines(got: List[String], want: List[String], label: String) raises:
    var msg = label + ": got ["
    for i in range(len(got)):
        msg += got[i] + " | "
    msg += "]"
    assert_equal(len(got), len(want), msg)
    for i in range(len(want)):
        assert_equal(got[i], want[i], msg)


def _assembled_request_fields() -> List[HpackHeader]:
    return _f(
        ":method",
        "POST",
        ":scheme",
        "https",
        ":authority",
        "example.com",
        ":path",
        "/p?q=1",
        "accept",
        "a",
        "cookie",
        "c=1",
        "host",
        "example.com",
        "x-dup",
        "1",
        "cookie",
        "d=2",
        "x-dup",
        "2",
        "te",
        "trailers",
        "x-empty",
        "",
    )


def _assert_assembled(req: Request, label: String) raises:
    assert_equal(req.method, "POST", label)
    assert_equal(req.url, "/p?q=1", label)
    var want = List[String]()
    want.append("Host: example.com")
    want.append("accept: a")
    want.append("x-dup: 1")
    want.append("x-dup: 2")
    want.append("te: trailers")
    want.append("x-empty: ")
    want.append("cookie: c=1; d=2")
    _assert_lines(_names(req), want, label)
    assert_equal(len(req.body), 1, label)
    assert_equal(req.body[0], UInt8(ord("x")), label)
    assert_true(req.trailers.contains("x-checksum"), label)
    assert_equal(req.trailers.get("x-checksum"), "abc", label)


def test_h3_request_is_assembled_from_the_fields() raises:
    var trailers = _f("x-checksum", "abc")
    var wire = _h3_request_bytes(_assembled_request_fields(), trailers, True)
    _assert_assembled(_h3_take(wire.copy(), False, False), "whole")
    _assert_assembled(_h3_take(wire^, False, True), "byte at a time")


def test_h3_request_without_authority_keeps_host() raises:
    var hs = _f(
        ":method",
        "GET",
        ":scheme",
        "https",
        ":path",
        "/",
        "host",
        "h.example",
        "host",
        "h.example",
        "x-a",
        "1",
    )
    var req = _h3_take(
        _h3_request_bytes(hs, List[HpackHeader](), False), False, False
    )
    assert_equal(req.method, "GET")
    assert_equal(req.url, "/")
    var want = List[String]()
    want.append("host: h.example")
    want.append("x-a: 1")
    _assert_lines(_names(req), want, "host only")


def test_h3_options_star_and_extended_connect_targets() raises:
    var opt = _h3_take(
        _h3_request_bytes(
            _f(":path", "*", ":scheme", "https", ":method", "OPTIONS"),
            List[HpackHeader](),
            False,
        ),
        False,
        False,
    )
    assert_equal(opt.method, "OPTIONS")
    assert_equal(opt.url, "*")
    assert_equal(opt.headers.len(), 0)
    var ws = _h3_take(
        _h3_request_bytes(
            _f(
                ":protocol",
                "websocket",
                ":method",
                "CONNECT",
                ":scheme",
                "https",
                ":path",
                "/chat",
                ":authority",
                "example.com",
                "sec-websocket-version",
                "13",
            ),
            List[HpackHeader](),
            False,
        ),
        True,
        False,
    )
    assert_equal(ws.method, "CONNECT")
    assert_equal(ws.url, "/chat")
    assert_equal(ws.headers.get("host"), "example.com")
    assert_equal(ws.headers.get("sec-websocket-version"), "13")


def test_h3_requests_on_one_connection_do_not_share_fields() raises:
    """Two requests on one connection: the second sees only its own
    method, target and fields."""
    var c = Http3Connection()
    c.feed_stream_chunk(
        0,
        _h3_request_bytes(
            _plus(_base(), _f("x-first", "1", "cookie", "a=1")),
            List[HpackHeader](),
            False,
        ),
    )
    c.signal_end_of_stream(0)
    var hs = _f(":method", "DELETE", ":scheme", "https", ":path", "/second")
    c.feed_stream_chunk(4, _h3_request_bytes(hs, List[HpackHeader](), False))
    c.signal_end_of_stream(4)
    var first = c.take_request(0)
    var second = c.take_request(4)
    assert_equal(first.method, "GET")
    assert_equal(first.url, "/")
    assert_equal(second.method, "DELETE")
    assert_equal(second.url, "/second")
    assert_equal(second.headers.len(), 0)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
