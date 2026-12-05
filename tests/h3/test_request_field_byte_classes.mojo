"""Request field validation for HTTP/2 and HTTP/3, byte by byte.

``validate_request_fields`` is compared against a reference copy of the
RFC 9113 sec 8.2 / 8.3 and RFC 9114 sec 4.2 / 4.3.1 rules kept in this
file:

- all 256 octet values, alone and at the first, middle and last
  position of a regular field name, a pseudo-header name, a
  regular field value and a pseudo-header value, in headers and in
  trailers;
- the position rules a per-byte class lookup can get wrong: ``:`` only
  as the first octet of a name, SP / HTAB refused only at the ends of
  a value (a one-octet value included), an empty value accepted and an
  empty name refused, upper case refused only in names, 0x7f and
  octets >= 0x80 refused in names and accepted in values;
- a fixed-seed corpus of random field lists built from pseudo-headers,
  ``host``, ``te``, connection-specific fields and odd names / values,
  with and without extended CONNECT, as headers and as trailers.

On an accepted list the reported ``:method`` and ``:path`` positions
must match too. The same octets are then sent through the real
connections (a HEADERS frame to the h2 ``Connection``, a QPACK field
section to ``Http3Connection``) and must get the same verdict; on h3
a literal that is not UTF-8 is refused by the QPACK decoder first.
"""

from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.http2.frame import Frame, FrameFlags, FrameType
from flare.http2.hpack import HpackEncoder, HpackHeader
from flare.http2.state import Connection, validate_request_fields
from flare.http3 import (
    H3_FRAME_TYPE_DATA,
    H3_FRAME_TYPE_HEADERS,
    Http3Config,
    Http3Connection,
    encode_http3_frame,
)
from flare.qpack import encode_field_section


# ── reference rules ─────────────────────────────────────────────────────


def _ref_connection_specific(name: String) -> Bool:
    return (
        name == "connection"
        or name == "keep-alive"
        or name == "proxy-connection"
        or name == "transfer-encoding"
        or name == "upgrade"
    )


def _ref_request_pseudo(name: String) -> Bool:
    return (
        name == ":method"
        or name == ":scheme"
        or name == ":path"
        or name == ":authority"
        or name == ":protocol"
    )


def _ref_value_ok(v: String) -> Bool:
    """No NUL / CR / LF anywhere; no SP / HTAB at either end."""
    var n = v.byte_length()
    if n == 0:
        return True
    var p = v.unsafe_ptr()
    var first = Int(p[unsafe_offset=0])
    var last = Int(p[unsafe_offset=n - 1])
    if first == 32 or first == 9 or last == 32 or last == 9:
        return False
    for k in range(n):
        var c = Int(p[unsafe_offset=k])
        if c == 0 or c == 10 or c == 13:
            return False
    return True


def _ref_name_ok(name: String) -> Bool:
    """Non-empty; no upper case, no octet <= 0x20 or >= 0x7f, and ``:``
    only as the first octet."""
    var n = name.byte_length()
    if n == 0:
        return False
    var p = name.unsafe_ptr()
    for k in range(n):
        var c = Int(p[unsafe_offset=k])
        if c >= 65 and c <= 90:
            return False
        if c <= 32 or c >= 127:
            return False
        if k > 0 and c == 58:
            return False
    return True


def _ref_validate(
    hdrs: List[HpackHeader],
    is_trailers: Bool,
    allow_extended_connect: Bool,
    mut method_at: Int,
    mut path_at: Int,
) -> Bool:
    var seen_regular = False
    var n_method = 0
    var n_scheme = 0
    var n_path = 0
    var n_authority = 0
    method_at = -1
    path_at = -1
    var authority_at = -1
    var host_at = -1
    var is_connect = False
    var has_protocol = False
    for i in range(len(hdrs)):
        ref name = hdrs[i].name
        if not _ref_name_ok(name):
            return False
        if not _ref_value_ok(hdrs[i].value):
            return False
        if name.unsafe_ptr()[unsafe_offset=0] == 58:
            if is_trailers or seen_regular:
                return False
            if not _ref_request_pseudo(name):
                return False
            if name == ":method":
                n_method += 1
                method_at = i
                is_connect = hdrs[i].value == "CONNECT"
            elif name == ":scheme":
                n_scheme += 1
            elif name == ":path":
                n_path += 1
                path_at = i
            elif name == ":authority":
                n_authority += 1
                authority_at = i
            elif name == ":protocol":
                has_protocol = True
        else:
            seen_regular = True
            if name == "host":
                host_at = i
            if _ref_connection_specific(name):
                return False
            if name == "te" and hdrs[i].value != "trailers":
                return False
    if is_trailers:
        return True
    if n_method != 1:
        return False
    if has_protocol and (not is_connect or not allow_extended_connect):
        return False
    if (
        authority_at >= 0
        and host_at >= 0
        and hdrs[authority_at].value.byte_length() > 0
        and hdrs[host_at].value.byte_length() > 0
        and hdrs[host_at].value != hdrs[authority_at].value
    ):
        return False
    if n_scheme > 1 or n_path > 1 or n_authority > 1:
        return False
    if is_connect and not has_protocol:
        return n_scheme == 0 and n_path == 0 and n_authority == 1
    if n_scheme != 1 or n_path != 1:
        return False
    ref path = hdrs[path_at].value
    if path.byte_length() == 0:
        return False
    if not path.startswith("/") and not (
        path == "*" and hdrs[method_at].value == "OPTIONS"
    ):
        return False
    return True


# ── helpers ─────────────────────────────────────────────────────────────


def _s(*b: Int) -> String:
    """A string holding exactly the octets ``b``, built the way the HPACK
    and QPACK decoders build field names and values: any octet, not
    necessarily UTF-8."""
    var s = String(unsafe_uninit_length=len(b))
    var p = s.unsafe_ptr_mut()
    for i in range(len(b)):
        p[unsafe_offset=i] = UInt8(b[i])
    return s^


def _f(*kv: String) -> List[HpackHeader]:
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


def _plus(
    var a: List[HpackHeader], name: String, value: String
) -> List[HpackHeader]:
    a.append(HpackHeader(name, value))
    return a^


def _agree(
    label: String,
    hdrs: List[HpackHeader],
    is_trailers: Bool,
    extended: Bool,
) raises -> Bool:
    """Assert the validator and the reference agree; return the verdict."""
    var m = -7
    var p = -7
    var rm = -7
    var rp = -7
    var got = validate_request_fields(hdrs, is_trailers, extended, m, p)
    var want = _ref_validate(hdrs, is_trailers, extended, rm, rp)
    var tag = (
        label
        + " trailers="
        + String(is_trailers)
        + " extended="
        + String(extended)
    )
    assert_equal(got, want, "verdict: " + tag)
    if want:
        assert_equal(m, rm, ":method index: " + tag)
        assert_equal(p, rp, ":path index: " + tag)
    return want


def _agree_all(label: String, hdrs: List[HpackHeader]) raises:
    for t in [False, True]:
        for x in [False, True]:
            _ = _agree(label, hdrs, t, x)


def _name_forms(b: Int) -> List[String]:
    """Octet ``b`` alone, first, middle and last in a regular name, and
    after the pseudo-header colon."""
    var out = List[String]()
    out.append(_s(b))
    out.append(_s(b, 97))
    out.append(_s(120, b, 97))
    out.append(_s(120, 45, b))
    out.append(_s(58, b))
    out.append(_s(58, 112, b, 116, 104))
    return out^


def _value_forms(b: Int) -> List[String]:
    """Octet ``b`` alone, doubled, first, middle and last in a value."""
    var out = List[String]()
    out.append(_s(b))
    out.append(_s(b, b))
    out.append(_s(b, 97))
    out.append(_s(97, b, 98))
    out.append(_s(97, b))
    return out^


# ── exhaustive octets ──────────────────────────────────────────────────


def test_every_octet_in_field_names_matches_reference() raises:
    for b in range(256):
        var names = _name_forms(b)
        for i in range(len(names)):
            var label = "name octet " + String(b) + " form " + String(i)
            _agree_all(label, _plus(_base(), names[i], "v"))
            _agree_all(label + " alone", _f(names[i], "v"))
            # Before the pseudo-headers, so position rules apply too.
            var first = _f(names[i], "v")
            var rest = _base()
            for k in range(len(rest)):
                first.append(rest[k].copy())
            _agree_all(label + " leading", first)


def test_every_octet_in_field_values_matches_reference() raises:
    for b in range(256):
        var values = _value_forms(b)
        for i in range(len(values)):
            var label = "value octet " + String(b) + " form " + String(i)
            _agree_all(label, _plus(_base(), "x-v", values[i]))
            _agree_all(label + " trailer", _f("x-t", values[i]))
            # Pseudo-header values go through the same check.
            var a = _f(
                ":method",
                "GET",
                ":scheme",
                "https",
                ":path",
                "/",
                ":authority",
                values[i],
            )
            _agree_all(label + " :authority", a)
            var pth = _f(
                ":method",
                "GET",
                ":scheme",
                "https",
                ":path",
                "/" + values[i],
            )
            _agree_all(label + " :path", pth)
            var meth = _f(
                ":method", values[i], ":scheme", "https", ":path", "/"
            )
            _agree_all(label + " :method", meth)


def test_octet_classes_are_what_the_rules_say() raises:
    """The reference itself is pinned: the class of each octet in a
    name and in a value."""
    var m = -1
    var p = -1
    for b in range(256):
        var name_ok = (
            b > 32 and b < 127 and not (b >= 65 and b <= 90) and b != 58
        )
        var mid_name = _plus(_base(), _s(120, b, 97), "v")
        assert_equal(
            validate_request_fields(mid_name, False, False, m, p),
            name_ok,
            "name octet " + String(b),
        )
        var mid_value_ok = b != 0 and b != 10 and b != 13
        var mid_value = _plus(_base(), "x-v", _s(97, b, 98))
        assert_equal(
            validate_request_fields(mid_value, False, False, m, p),
            mid_value_ok,
            "middle value octet " + String(b),
        )
        var end_value_ok = mid_value_ok and b != 32 and b != 9
        var lead = _plus(_base(), "x-v", _s(b, 98))
        assert_equal(
            validate_request_fields(lead, False, False, m, p),
            end_value_ok,
            "leading value octet " + String(b),
        )
        var trail = _plus(_base(), "x-v", _s(97, b))
        assert_equal(
            validate_request_fields(trail, False, False, m, p),
            end_value_ok,
            "trailing value octet " + String(b),
        )
        var one = _plus(_base(), "x-v", _s(b))
        assert_equal(
            validate_request_fields(one, False, False, m, p),
            end_value_ok,
            "one-octet value " + String(b),
        )


def test_position_rules() raises:
    var m = -1
    var p = -1
    # An empty value is fine, an empty name never is.
    assert_true(
        validate_request_fields(_plus(_base(), "x-e", ""), False, False, m, p)
    )
    assert_false(
        validate_request_fields(_plus(_base(), "", "v"), False, False, m, p)
    )
    assert_false(validate_request_fields(_f("", ""), True, False, m, p))
    # ``:`` alone, a colon after the first octet, unknown pseudo-headers.
    assert_false(
        validate_request_fields(_plus(_base(), ":", "v"), False, False, m, p)
    )
    assert_false(
        validate_request_fields(_plus(_base(), "::", "v"), False, False, m, p)
    )
    assert_false(
        validate_request_fields(_plus(_base(), "a:", "v"), False, False, m, p)
    )
    assert_false(
        validate_request_fields(
            _f(":method", "GET", ":scheme", "https", ":path", "/", ":x", "1"),
            False,
            False,
            m,
            p,
        )
    )
    assert_false(
        validate_request_fields(
            _f(":Method", "GET", ":scheme", "https", ":path", "/"),
            False,
            False,
            m,
            p,
        )
    )
    # Inner SP / HTAB are fine; at either end they are not.
    assert_true(
        validate_request_fields(
            _plus(_base(), "x-v", "a \t b"), False, False, m, p
        )
    )
    for v in [" ", "\t", " a", "a ", "\ta", "a\t", "  ", " \t "]:
        assert_false(
            validate_request_fields(
                _plus(_base(), "x-v", String(v)), False, False, m, p
            ),
            "value '" + String(v) + "'",
        )
    # A long name and value of allowed octets.
    var long_name = String("x-")
    var long_value = String("")
    for i in range(4096):
        long_name += String("abcdefghij")[byte=i % 10]
        long_value += String("A~ !")[byte=i % 4]
    long_value += "z"
    assert_true(
        validate_request_fields(
            _plus(_base(), long_name, long_value), False, False, m, p
        )
    )
    # The bad octet at the very end of a long name / value.
    assert_false(
        validate_request_fields(
            _plus(_base(), long_name + "A", "v"), False, False, m, p
        )
    )
    assert_false(
        validate_request_fields(
            _plus(_base(), "x-v", long_value + "\r"), False, False, m, p
        )
    )
    assert_false(
        validate_request_fields(
            _plus(_base(), "x-v", long_value + " "), False, False, m, p
        )
    )


# ── random field lists ──────────────────────────────────────────────────


struct _Rng(Movable):
    var s: UInt64

    def __init__(out self, seed: UInt64):
        self.s = seed

    def next(mut self, n: Int) -> Int:
        self.s = self.s * 6364136223846793005 + 1442695040888963407
        return Int((self.s >> 33) % UInt64(n))


def _pool() -> List[HpackHeader]:
    return _f(
        ":method",
        "GET",
        ":method",
        "CONNECT",
        ":method",
        "OPTIONS",
        ":method",
        "POST",
        ":scheme",
        "https",
        ":scheme",
        "http",
        ":path",
        "/",
        ":path",
        "/a?b",
        ":path",
        "*",
        ":path",
        "",
        ":path",
        "x",
        ":authority",
        "a.example",
        ":authority",
        "b.example",
        ":authority",
        "",
        ":protocol",
        "websocket",
        ":status",
        "200",
        "host",
        "a.example",
        "host",
        "b.example",
        "host",
        "",
        "te",
        "trailers",
        "te",
        "gzip",
        "te",
        "Trailers",
        "connection",
        "close",
        "keep-alive",
        "1",
        "upgrade",
        "h2c",
        "transfer-encoding",
        "chunked",
        "proxy-connection",
        "x",
        "accept-encoding",
        "br;q=1, gzip;q=0.8",
        "x-v",
        "a b",
        "x-v",
        " a",
        "x-v",
        "a\t",
        "x-v",
        _s(97, 0, 98),
        "x-v",
        _s(127),
        "x-v",
        _s(11),
        "x-v",
        _s(0xE9),
        "X-Up",
        "1",
        "x y",
        "1",
        "a:b",
        "1",
        "cookie",
        "a=b",
    )


def test_random_field_lists_match_reference() raises:
    var pool = _pool()
    var rng = _Rng(0x5EED1234)
    var accepted = 0
    for round in range(6000):
        var hs = List[HpackHeader]()
        var n = rng.next(8)
        # Half the lists start from a well-formed request.
        if rng.next(2) == 0:
            hs = _base()
        for _ in range(n):
            var k = rng.next(len(pool))
            var at = rng.next(len(hs) + 1)
            hs.insert(at, pool[k].copy())
        for t in [False, True]:
            for x in [False, True]:
                if _agree("random list " + String(round), hs, t, x):
                    accepted += 1
    # The corpus must exercise both outcomes.
    assert_true(accepted > 1000, "accepted " + String(accepted))
    assert_true(accepted < 20000, "accepted " + String(accepted))


# ── through the real connections ───────────────────────────────────────


def _h2_accepts(hs: List[HpackHeader], trailers: Bool) raises -> Bool:
    """Send ``hs`` on stream 1 (as the trailer section of a request with
    a well-formed head when ``trailers``); refused means RST_STREAM or
    GOAWAY."""
    var c = Connection()
    var enc = HpackEncoder()
    var f = Frame()
    f.header.type = FrameType.HEADERS()
    f.header.stream_id = 1
    var head = _base() if trailers else hs.copy()
    var flags = FrameFlags.END_HEADERS()
    if not trailers:
        flags = flags | FrameFlags.END_STREAM()
    f.header.flags = FrameFlags(flags)
    f.payload = enc.encode(Span[HpackHeader, _](head))
    var out = c.handle_frame(f^)
    if trailers:
        var tf = Frame()
        tf.header.type = FrameType.HEADERS()
        tf.header.stream_id = 1
        tf.header.flags = FrameFlags(
            FrameFlags.END_HEADERS() | FrameFlags.END_STREAM()
        )
        tf.payload = enc.encode(Span[HpackHeader, _](hs))
        var more = c.handle_frame(tf^)
        for j in range(len(more)):
            out.append(more[j].copy())
    for j in range(len(out)):
        var t = Int(out[j].header.type.value)
        if t == 0x3 or t == 0x7:
            return False
    return True


def _h3_accepts(hs: List[HpackHeader], trailers: Bool) raises -> Bool:
    var wire = List[UInt8]()
    var payload = List[UInt8]()
    encode_field_section(_base() if trailers else hs.copy(), payload)
    encode_http3_frame(H3_FRAME_TYPE_HEADERS, Span[UInt8, _](payload), wire)
    if trailers:
        var body = List[UInt8]()
        body.append(UInt8(ord("x")))
        encode_http3_frame(H3_FRAME_TYPE_DATA, Span[UInt8, _](body), wire)
        var tp = List[UInt8]()
        encode_field_section(hs, tp)
        encode_http3_frame(H3_FRAME_TYPE_HEADERS, Span[UInt8, _](tp), wire)
    var c = Http3Connection.with_config(Http3Config())
    c.feed_stream_chunk(0, wire^)
    c.signal_end_of_stream(0)
    # A field section QPACK cannot decode (an octet >= 0x80 that is not
    # UTF-8) is a stream protocol error and a connection error: the
    # connection is closed, so the request is refused even when
    # ``take_request`` hands back the head.
    try:
        _ = c.take_request(0)
    except:
        return False
    return c.stream_protocol_error(0) == "" and c.connection_error_code == 0


def _all_utf8(hs: List[HpackHeader]) -> Bool:
    for i in range(len(hs)):
        try:
            _ = String(from_utf8=hs[i].name.as_bytes())
            _ = String(from_utf8=hs[i].value.as_bytes())
        except:
            return False
    return True


def _wire_agree(label: String, hs: List[HpackHeader], trailers: Bool) raises:
    """h2 gets the validator's verdict. h3 gets it too, except that QPACK
    refuses any literal that is not UTF-8 before validation runs."""
    var m = -1
    var p = -1
    var want = _ref_validate(hs, trailers, False, m, p)
    assert_equal(_h2_accepts(hs, trailers), want, "h2: " + label)
    assert_equal(
        _h3_accepts(hs, trailers), want and _all_utf8(hs), "h3: " + label
    )


def test_every_octet_through_h2_and_h3() raises:
    for b in range(256):
        var tag = " octet " + String(b)
        var name = _s(120, b, 97)
        _wire_agree("name" + tag, _plus(_base(), name, "v"), False)
        _wire_agree("trailer name" + tag, _f(name, "v"), True)
        var values = _value_forms(b)
        for i in range(len(values)):
            var vt = tag + " form " + String(i)
            _wire_agree("value" + vt, _plus(_base(), "x-v", values[i]), False)
            _wire_agree("trailer value" + vt, _f("x-t", values[i]), True)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
