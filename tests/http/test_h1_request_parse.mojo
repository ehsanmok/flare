"""HTTP/1.1 request parser: field list, verdicts, limits and check order.

These tests drive ``_parse_http_request_bytes`` with raw request bytes
and look at the result only through the public ``Request`` and
``HeaderMap`` surface. They pin:

* the exact field list a request produces (order, original name casing,
  repeated fields, OWS trimming, empty values);
* which inputs are refused, and which refusal wins when one request
  breaks several rules (the size limit before per-line checks, a
  malformed line before the Host count, Host before Transfer-Encoding,
  the body cap before a short body);
* the header-size and URI-length boundaries;
* line-ending, obs-fold, Content-Length and Transfer-Encoding handling
  under the strict default and each leniency flag;
* that the parsed request owns its bytes;

plus property tests over generated requests: round-trip of random
field lists, the header-size limit at the exact total, control bytes
always refused, arbitrary bytes never crashing the parser, and
repeated parses from one reused buffer giving the same answer.
"""

from std.testing import assert_equal, assert_true, assert_false, TestSuite

from flare.http._server.parse import _parse_http_request_bytes
from flare.http.headers import HeaderMap
from flare.http.proto import H1LeniencyConfig
from flare.http.request import Request


# ── Helpers ─────────────────────────────────────────────────────────────────


def _b(s: String) -> List[UInt8]:
    var out = List[UInt8](capacity=s.byte_length())
    for c in s.as_bytes():
        out.append(c)
    return out^


def _parse(
    raw: List[UInt8],
    leniency: H1LeniencyConfig = H1LeniencyConfig(),
    max_header_size: Int = 8_192,
    max_body_size: Int = 10 * 1024 * 1024,
    max_uri_length: Int = 8_192,
) raises -> Request:
    return _parse_http_request_bytes(
        Span[UInt8, _](raw),
        max_header_size=max_header_size,
        max_body_size=max_body_size,
        max_uri_length=max_uri_length,
        leniency=leniency,
    )


def _err(
    raw: List[UInt8],
    leniency: H1LeniencyConfig = H1LeniencyConfig(),
    max_header_size: Int = 8_192,
    max_body_size: Int = 10 * 1024 * 1024,
    max_uri_length: Int = 8_192,
) -> String:
    """The parser's error message, or ``""`` when the request parsed."""
    try:
        _ = _parse(
            raw, leniency, max_header_size, max_body_size, max_uri_length
        )
        return ""
    except e:
        var m = String(e)
        if m.byte_length() == 0:
            return "<empty error>"
        return m


def _errs(
    raw: String, leniency: H1LeniencyConfig = H1LeniencyConfig()
) -> String:
    return _err(_b(raw), leniency)


def _fields(req: Request) raises -> String:
    """Every stored field as ``name=value|`` in stored order."""
    var s = String("")
    for i in range(req.headers.len()):
        s += req.headers.name_at(i) + "=" + req.headers.value_at(i) + "|"
    return s^


def _body(req: Request) -> String:
    var s = String("")
    for c in req.body:
        s += chr(Int(c))
    return s^


def _lenient_all() -> H1LeniencyConfig:
    return H1LeniencyConfig(
        allow_lf_only_line_endings=True,
        allow_mixed_case_method=True,
        allow_ows_around_colon=True,
        allow_obs_fold=True,
        allow_oversized_request_uri=True,
        allow_oversized_header_list=True,
        accept_empty_chunk_extensions=True,
        allow_multiple_content_length=True,
        allow_te_chunked_when_cl_present=True,
        accept_obs_text_in_field_value=True,
        accept_invalid_chunk_extension_chars=True,
        allow_leading_whitespace_before_request_line=True,
    )


struct _Rng(Movable):
    """xorshift64: deterministic, so a failure reproduces."""

    var s: UInt64

    def __init__(out self, seed: UInt64):
        self.s = seed

    def next(mut self) -> UInt64:
        var x = self.s
        x ^= x << 13
        x ^= x >> 7
        x ^= x << 17
        self.s = x
        return x

    def below(mut self, n: Int) -> Int:
        return Int(self.next() % UInt64(n))


comptime _TCHARS = (
    "!#$%&'*+-.^_`|~0123456789"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)


def _tchar(i: Int) -> String:
    return chr(Int(String(_TCHARS).as_bytes()[i]))


# ── Field list ──────────────────────────────────────────────────────────────


def test_field_list_keeps_order_casing_and_repeats() raises:
    """Names keep their wire casing, fields keep wire order, repeated
    names stay separate entries, OWS is trimmed on both ends of a value
    and interior bytes are kept as sent."""
    var req = _parse(
        _b(
            "GET /p?q=1 HTTP/1.1\r\n"
            "Host: example.com:8080\r\n"
            "x-LOWER-upper:   padded value  \r\n"
            "Accept: a\r\n"
            "Cookie: a=1\r\n"
            "accept: b\r\n"
            "X-Tabs:\t\tin\tside\t\r\n"
            "X-Empty:\r\n"
            "X-Blank:    \r\n"
            "X-Colons: a:b::c:\r\n"
            "\r\n"
        )
    )
    assert_equal(req.method, "GET")
    assert_equal(req.url, "/p?q=1")
    assert_equal(req.version, "HTTP/1.1")
    assert_equal(
        _fields(req),
        (
            "Host=example.com:8080|x-LOWER-upper=padded value|Accept=a|"
            "Cookie=a=1|accept=b|X-Tabs=in\tside|X-Empty=|X-Blank=|"
            "X-Colons=a:b::c:|"
        ),
    )
    assert_equal(req.headers.len(), 9)
    assert_equal(req.headers.get("ACCEPT"), "a")
    var all = req.headers.get_all("accept")
    assert_equal(len(all), 2)
    assert_equal(all[0], "a")
    assert_equal(all[1], "b")
    assert_true(req.headers.contains("x-empty"))
    assert_equal(req.headers.get("x-empty"), "")
    assert_false(req.headers.contains("x-missing"))
    assert_equal(len(req.body), 0)


def test_request_without_fields() raises:
    # HTTP/1.0 may omit Host; HTTP/1.1 without Host must be rejected (RFC 9112 §3.2).
    var req = _parse(_b("GET / HTTP/1.0\r\n\r\n"))
    assert_equal(req.headers.len(), 0)
    assert_equal(req.url, "/")
    assert_true("missing Host header" in _errs("GET / HTTP/1.1\r\n\r\n"))


def test_many_fields_all_stored() raises:
    var raw = String("GET / HTTP/1.1\r\nHost: h\r\n")
    for i in range(200):
        raw += "X-F" + String(i) + ": v" + String(i) + "\r\n"
    raw += "\r\n"
    var req = _parse(_b(raw), max_header_size=1 << 20)
    assert_equal(req.headers.len(), 201)
    for i in range(200):
        assert_equal(req.headers.name_at(i + 1), "X-F" + String(i))
        assert_equal(req.headers.value_at(i + 1), "v" + String(i))


def test_connection_and_upgrade_fields_are_stored() raises:
    """Connection, Upgrade and X-Request-Id are ordinary fields in the
    map, with repeats and casing kept."""
    var req = _parse(
        _b(
            "GET / HTTP/1.1\r\nHost: h\r\nCONNECTION: Keep-Alive\r\n"
            "connection: close\r\nupgrade: websocket\r\n"
            "X-Request-ID: abc-123\r\n\r\n"
        )
    )
    assert_equal(req.headers.get("connection"), "Keep-Alive")
    assert_equal(len(req.headers.get_all("Connection")), 2)
    assert_equal(req.headers.get("Upgrade"), "websocket")
    assert_equal(req.headers.get("x-request-id"), "abc-123")
    var bare = _parse(_b("GET / HTTP/1.1\r\nHost: h\r\n\r\n"))
    assert_equal(bare.headers.get("connection"), "")
    assert_equal(bare.headers.get("upgrade"), "")
    assert_equal(bare.headers.get("x-request-id"), "")
    var empty = _parse(
        _b("GET / HTTP/1.1\r\nHost: h\r\nUpgrade:\r\nConnection: \r\n\r\n")
    )
    assert_true(empty.headers.contains("upgrade"))
    assert_equal(empty.headers.get("upgrade"), "")
    assert_equal(empty.headers.get("connection"), "")


def test_parsed_request_owns_its_bytes() raises:
    """Overwriting the source buffer after the parse changes nothing in
    the request."""
    var raw = _b(
        "POST /own HTTP/1.1\r\nHost: h\r\nX-A: one\r\nContent-Length: 3\r\n"
        "\r\nabc"
    )
    var req = _parse(raw)
    for i in range(len(raw)):
        raw[i] = UInt8(ord("Z"))
    assert_equal(req.method, "POST")
    assert_equal(req.url, "/own")
    assert_equal(req.version, "HTTP/1.1")
    assert_equal(_fields(req), "Host=h|X-A=one|Content-Length=3|")
    assert_equal(_body(req), "abc")


def test_public_headermap_still_refuses_crlf() raises:
    """``HeaderMap.set`` and ``append`` keep refusing CR / LF in either
    the name or the value."""
    var h = HeaderMap()
    for bad in ["a\rb", "a\nb", "\r\n"]:
        var raised = False
        try:
            h.set("X", bad)
        except:
            raised = True
        assert_true(raised, "set accepted a value with CR/LF")
        raised = False
        try:
            h.append("X", bad)
        except:
            raised = True
        assert_true(raised, "append accepted a value with CR/LF")
        raised = False
        try:
            h.append(bad, "v")
        except:
            raised = True
        assert_true(raised, "append accepted a name with CR/LF")
        raised = False
        try:
            h.set(bad, "v")
        except:
            raised = True
        assert_true(raised, "set accepted a name with CR/LF")
    assert_equal(h.len(), 0)


# ── Header names and values ─────────────────────────────────────────────────


def test_header_name_must_be_a_token() raises:
    for bad in ["X Y", 'X"Y', "X(Y", "X/Y", "X[Y", "X{Y", "X@Y", "X=Y"]:
        var e = _errs("GET / HTTP/1.1\r\nHost: h\r\n" + bad + ": v\r\n\r\n")
        assert_true(
            "invalid character in header name" in e,
            "name " + bad + " gave: " + e,
        )
    assert_equal(
        _errs(
            "GET / HTTP/1.1\r\nHost: h\r\n" + String(_TCHARS) + ": v\r\n\r\n"
        ),
        "",
    )


def test_every_name_byte_verdict() raises:
    """Each byte value in a field name is accepted exactly when it is a
    tchar."""
    for b in range(256):
        if b == 58 or b == 10 or b == 13:
            continue
        var raw = _b("GET / HTTP/1.1\r\nHost: h\r\nX")
        raw.append(UInt8(b))
        for c in "Y: v\r\n\r\n".as_bytes():
            raw.append(c)
        var is_tchar = String(chr(b)) in String(_TCHARS) if b < 128 else False
        var e = _err(raw)
        if is_tchar:
            assert_equal(e, "", "tchar " + String(b) + " refused")
        else:
            assert_true(e != "", "byte " + String(b) + " accepted in a name")


def test_every_value_byte_verdict() raises:
    """Each byte value inside a field value: VCHAR, SP and HTAB pass,
    every other control byte fails, obs-text fails strict and passes
    lenient only as valid UTF-8."""
    for b in range(256):
        if b == 10:
            continue
        var raw = _b("GET / HTTP/1.1\r\nHost: h\r\nX: a")
        raw.append(UInt8(b))
        for c in "b\r\n\r\n".as_bytes():
            raw.append(c)
        var e_strict = _err(raw)
        var e_lenient = _err(
            raw, H1LeniencyConfig(accept_obs_text_in_field_value=True)
        )
        if b == 9 or (b >= 32 and b <= 126):
            assert_equal(e_strict, "", "byte " + String(b) + " refused")
        elif b >= 128:
            assert_true(e_strict != "", "obs-text " + String(b) + " accepted")
            # A lone high byte is never valid UTF-8.
            assert_true(e_lenient != "", "non-UTF-8 " + String(b) + " kept")
        else:
            assert_true(e_strict != "", "control " + String(b) + " accepted")
            assert_true(e_lenient != "", "control " + String(b) + " lenient")


def test_obs_text_utf8_value_is_kept_when_allowed() raises:
    var raw = _b("GET / HTTP/1.1\r\nHost: h\r\nX: caf")
    raw.append(0xC3)
    raw.append(0xA9)
    for c in "\r\n\r\n".as_bytes():
        raw.append(c)
    assert_true(_err(raw) != "")
    var req = _parse(raw, H1LeniencyConfig(accept_obs_text_in_field_value=True))
    assert_equal(req.headers.get("x"), "café")


def test_ows_before_colon() raises:
    assert_true(
        "invalid character in header name"
        in _errs("GET / HTTP/1.1\r\nHost : h\r\n\r\n")
    )
    var req = _parse(
        _b("GET / HTTP/1.1\r\nHost \t : h\r\nX-A\t:  v \r\n\r\n"),
        H1LeniencyConfig(allow_ows_around_colon=True),
    )
    assert_equal(_fields(req), "Host=h|X-A=v|")


def test_line_shapes_refused() raises:
    assert_true(
        "header line without a colon"
        in _errs("GET / HTTP/1.1\r\nHost: h\r\nNoColon\r\n\r\n")
    )
    assert_true(
        "empty header field name"
        in _errs("GET / HTTP/1.1\r\nHost: h\r\n: v\r\n\r\n")
    )
    # A line starting with whitespace is a fold, not an empty name.
    assert_true(
        "obs-fold rejected"
        in _errs(
            "GET / HTTP/1.1\r\nHost: h\r\n  : v\r\n\r\n",
            H1LeniencyConfig(allow_ows_around_colon=True),
        )
    )


# ── Line endings ────────────────────────────────────────────────────────────


def test_bare_lf_strict_and_lenient() raises:
    var lf = "GET / HTTP/1.1\nHost: h\nX-A: b\n\n"
    assert_true("bare LF" in _errs(lf))
    var req = _parse(_b(lf), H1LeniencyConfig(allow_lf_only_line_endings=True))
    assert_equal(_fields(req), "Host=h|X-A=b|")
    # A bare LF on one header line.
    assert_true("bare LF" in _errs("GET / HTTP/1.1\r\nHost: h\nX-A: b\r\n\r\n"))
    # A bare LF as the blank line ending the head.
    assert_true("bare LF" in _errs("GET / HTTP/1.1\r\nHost: h\r\n\n"))


def test_stray_cr_is_refused() raises:
    assert_true(_errs("GET / HTTP/1.1\r\nHost: h\r\nX: a\r\r\n\r\n") != "")
    assert_true(_errs("GET / HTTP/1.1\r\nHost: h\r\nX: a\rb\r\n\r\n") != "")
    assert_true(_errs("GET / HTTP/1.1\r\nHost: h\r\nX\r: a\r\n\r\n") != "")


def test_unterminated_input() raises:
    """The parser runs on what the reactor framed: a head with no blank
    line, or ending in a lone CR, still parses; empty input does not."""
    var a = _parse(_b("GET / HTTP/1.1\r\nHost: h\r\nX: a\r\n"))
    assert_equal(_fields(a), "Host=h|X=a|")
    var b = _parse(_b("GET / HTTP/1.1\r\nHost: h\r\nX: a\r"))
    assert_equal(_fields(b), "Host=h|X=a|")
    var c = _parse(_b("GET / HTTP/1.1\r\nHost: h"))
    assert_equal(_fields(c), "Host=h|")
    assert_true("empty request line" in _err(List[UInt8]()))


# ── Request line ────────────────────────────────────────────────────────────


def test_request_line_shapes() raises:
    assert_true("missing HTTP version" in _errs("GET /x\r\nHost: h\r\n\r\n"))
    assert_true(
        "missing HTTP version" in _errs("GET HTTP/1.1\r\nHost: h\r\n\r\n")
    )
    var v10 = _parse(_b("GET /x HTTP/1.0\r\nHost: h\r\n\r\n"))
    assert_equal(v10.version, "HTTP/1.0")
    var purge = _parse(_b("PURGE /c HTTP/1.1\r\nHost: h\r\n\r\n"))
    assert_equal(purge.method, "PURGE")
    assert_true(_errs("GET  / HTTP/1.1\r\nHost: h\r\n\r\n") != "")
    assert_true(_errs("GET / HTTP/1.1 \r\nHost: h\r\n\r\n") != "")
    assert_true(_errs("GET / HTTX/1.1\r\nHost: h\r\n\r\n") != "")
    assert_true("empty request line" in _errs("\r\nGET / HTTP/1.1\r\n\r\n"))


def test_leading_whitespace_lenient() raises:
    var req = _parse(
        _b("\r\n \tGET /lw HTTP/1.1\r\nHost: h\r\n\r\n"),
        H1LeniencyConfig(allow_leading_whitespace_before_request_line=True),
    )
    assert_equal(req.url, "/lw")


def test_method_case() raises:
    assert_true("lowercase" in _errs("Get / HTTP/1.1\r\nHost: h\r\n\r\n"))
    var lm = H1LeniencyConfig(allow_mixed_case_method=True)
    assert_equal(
        _parse(_b("Get / HTTP/1.1\r\nHost: h\r\n\r\n"), lm).method, "GET"
    )
    assert_equal(
        _parse(_b("m-search * HTTP/1.1\r\nHost: h\r\n\r\n"), lm).method,
        "m-search",
    )


def test_uri_length_boundary() raises:
    var path = String("/")
    while path.byte_length() < 100:
        path += "a"
    var raw = _b("GET " + path + " HTTP/1.1\r\nHost: h\r\n\r\n")
    assert_equal(_err(raw, max_uri_length=100), "")
    assert_true("request URI exceeds limit" in _err(raw, max_uri_length=99))
    assert_equal(
        _err(
            raw,
            H1LeniencyConfig(allow_oversized_request_uri=True),
            max_uri_length=99,
        ),
        "",
    )


def test_long_uri_does_not_count_toward_header_size() raises:
    var path = String("/")
    while path.byte_length() < 500:
        path += "u"
    var raw = _b("GET " + path + " HTTP/1.1\r\nHost: h\r\n\r\n")
    assert_equal(_err(raw, max_header_size=7), "")


# ── Header-size accounting ──────────────────────────────────────────────────


def test_header_size_boundary_excludes_line_endings() raises:
    """The limit is the sum of field-line lengths without CR/LF."""
    var lines = List[String]()
    lines.append("Host: h")
    lines.append("X-One: 1234567890")
    lines.append("X-Two:    padded   ")
    var total = 0
    var raw = String("GET / HTTP/1.1\r\n")
    for i in range(len(lines)):
        total += lines[i].byte_length()
        raw += lines[i] + "\r\n"
    raw += "\r\n"
    var b = _b(raw)
    assert_equal(_err(b, max_header_size=total), "")
    assert_true(
        "request headers exceed limit" in _err(b, max_header_size=total - 1)
    )
    assert_equal(
        _err(
            b,
            H1LeniencyConfig(allow_oversized_header_list=True),
            max_header_size=total - 1,
        ),
        "",
    )
    # Bare-LF endings count the same.
    var lf = String("GET / HTTP/1.1\n")
    for i in range(len(lines)):
        lf += lines[i] + "\n"
    lf += "\n"
    var lenient_lf = H1LeniencyConfig(allow_lf_only_line_endings=True)
    assert_equal(_err(_b(lf), lenient_lf, max_header_size=total), "")
    assert_true(_err(_b(lf), lenient_lf, max_header_size=total - 1) != "")


def test_header_size_counts_fold_lines() raises:
    var raw = _b("GET / HTTP/1.1\r\nHost: h\r\nX: a\r\n  b c\r\n\r\n")
    var total = 7 + 4 + 5
    var fold = H1LeniencyConfig(allow_obs_fold=True)
    assert_equal(_err(raw, fold, max_header_size=total), "")
    assert_true(
        "request headers exceed limit"
        in _err(raw, fold, max_header_size=total - 1)
    )


# ── Check order ─────────────────────────────────────────────────────────────


def test_size_limit_fires_before_line_checks() raises:
    """A line that both overflows the limit and is malformed is refused
    for its size."""
    var fold = H1LeniencyConfig()
    for bad in [" folded", "NoColonHere", "Bad Name: v", "X: a\x01b"]:
        var raw = _b("GET / HTTP/1.1\r\nHost: h\r\n" + bad + "\r\n\r\n")
        var e = _err(raw, fold, max_header_size=8)
        assert_true(
            "request headers exceed limit" in e, "line " + bad + " gave " + e
        )


def test_malformed_line_wins_over_duplicate_host() raises:
    var e = _errs("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\nNoColon\r\n\r\n")
    assert_true("header line without a colon" in e, e)
    var e2 = _errs("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n")
    assert_true("more than one Host header" in e2, e2)


def test_host_checked_before_transfer_encoding() raises:
    var e = _errs(
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n"
        "Host: b\r\n\r\n"
    )
    assert_true("more than one Host header" in e, e)


def test_body_cap_checked_before_short_body() raises:
    var raw = _b("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\nab")
    assert_true(
        "request body exceeds limit" in _err(raw, max_body_size=5), "cap"
    )
    assert_true("shorter than its Content-Length" in _err(raw))


def test_duplicate_content_length_checked_in_line_order() raises:
    """A conflicting Content-Length is refused at its line, before a
    later malformed line is reached."""
    var e = _errs(
        "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\n"
        "Content-Length: 2\r\nNoColon\r\n\r\nab"
    )
    assert_true("conflicting" in e, e)


# ── Host ────────────────────────────────────────────────────────────────────


def test_host_count() raises:
    assert_true("missing Host header" in _errs("GET / HTTP/1.1\r\n\r\n"))
    assert_equal(_errs("GET / HTTP/1.0\r\n\r\n"), "")
    assert_equal(_errs("GET / HTTP/1.1\r\nhOsT: a\r\n\r\n"), "")
    for second in ["Host", "host", "HOST", "hOST"]:
        var e = _errs(
            "GET / HTTP/1.1\r\nHost: a\r\nX: y\r\n" + second + ": a\r\n\r\n"
        )
        assert_true("more than one Host header" in e, second + ": " + e)
    assert_equal(
        _errs("GET / HTTP/1.1\r\nHost: a\r\nX-Host: b\r\nHostx: c\r\n\r\n"),
        "",
    )
    assert_equal(_errs("GET / HTTP/1.1\r\nHost: a\r\nHos: b\r\n\r\n"), "")
    # Leniency flags do not relax the Host count.
    assert_true(
        "more than one Host header"
        in _errs("GET / HTTP/1.1\r\nHost: a\r\nHost: a\r\n\r\n", _lenient_all())
    )


def test_host_through_ows_before_colon_counts() raises:
    var e = _errs(
        "GET / HTTP/1.1\r\nHost: a\r\nHost : b\r\n\r\n",
        H1LeniencyConfig(allow_ows_around_colon=True),
    )
    assert_true("more than one Host header" in e, e)


# ── Obs-fold ────────────────────────────────────────────────────────────────


def test_obs_fold_strict_is_refused() raises:
    assert_true(
        "obs-fold rejected"
        in _errs("GET / HTTP/1.1\r\nHost: h\r\nX: a\r\n b\r\n\r\n")
    )
    assert_true(
        "obs-fold rejected"
        in _errs("GET / HTTP/1.1\r\nHost: h\r\nX: a\r\n\tb\r\n\r\n")
    )


def test_obs_fold_lenient_joins_values() raises:
    var fold = H1LeniencyConfig(allow_obs_fold=True)
    var req = _parse(
        _b(
            "GET / HTTP/1.1\r\nHost: h\r\nX: a\r\n  b \r\n\t c\r\n"
            "Y:\r\n abc\r\nZ: v\r\n   \r\nW: last\r\n\r\n"
        ),
        fold,
    )
    assert_equal(_fields(req), "Host=h|X=a b c|Y= abc|Z=v |W=last|")


def test_obs_fold_as_first_field_line_is_refused() raises:
    var fold = H1LeniencyConfig(allow_obs_fold=True)
    assert_true(
        "obs-fold rejected"
        in _errs("GET / HTTP/1.1\r\n folded\r\nHost: h\r\n\r\n", fold)
    )


def test_obs_fold_continuation_gets_value_checks() raises:
    var fold = H1LeniencyConfig(allow_obs_fold=True)
    assert_true(
        _errs("GET / HTTP/1.1\r\nHost: h\r\nX: a\r\n b\x01\r\n\r\n", fold) != ""
    )
    assert_true(
        _errs("GET / HTTP/1.1\r\nHost: h\r\nX: a\r\n b\x7f\r\n\r\n", fold) != ""
    )


def test_fold_into_content_length_does_not_change_framing() raises:
    """Framing uses the Content-Length line's own value; a folded tail
    is stored in the field but does not re-frame the body."""
    var fold = H1LeniencyConfig(allow_obs_fold=True)
    var req = _parse(
        _b(
            "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n 6\r\n\r\n"
            "helloworld"
        ),
        fold,
    )
    assert_equal(_body(req), "hello")
    assert_equal(req.headers.get("content-length"), "5 6")


def test_fold_into_host_keeps_one_host() raises:
    var fold = H1LeniencyConfig(allow_obs_fold=True)
    var req = _parse(
        _b("GET / HTTP/1.1\r\nHost: a\r\n b\r\nX: y\r\n\r\n"), fold
    )
    assert_equal(_fields(req), "Host=a b|X=y|")


# ── Content-Length and Transfer-Encoding ────────────────────────────────────


def test_content_length_body() raises:
    var req = _parse(
        _b("POST /u HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello")
    )
    assert_equal(_body(req), "hello")
    var extra = _parse(
        _b("POST /u HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nhello")
    )
    assert_equal(_body(extra), "hel")
    var zero = _parse(
        _b("POST /u HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\nhello")
    )
    assert_equal(len(zero.body), 0)
    var none = _parse(_b("POST /u HTTP/1.1\r\nHost: h\r\n\r\nhello"))
    assert_equal(len(none.body), 0)
    for bad in ["-1", "+5", "5 5", "0x5", "", "1,1", "99999999999999999999999"]:
        var e = _errs(
            "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: "
            + bad
            + "\r\n\r\nhello"
        )
        assert_true(e != "", "Content-Length " + bad + " accepted")


def test_duplicate_content_length() raises:
    var same = (
        "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\ncontent-length:"
        " 2\r\n\r\nab"
    )
    var diff = (
        "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\nContent-Length:"
        " 3\r\n\r\nabc"
    )
    assert_true("duplicate Content-Length" in _errs(same))
    assert_true("conflicting" in _errs(diff))
    var lm = H1LeniencyConfig(allow_multiple_content_length=True)
    var req = _parse(_b(same), lm)
    assert_equal(_body(req), "ab")
    assert_equal(len(req.headers.get_all("content-length")), 2)
    assert_true("conflicting" in _errs(diff, lm))


def test_transfer_encoding_joined_across_lines() raises:
    var ok1 = _parse(
        _b(
            "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n"
            "0\r\n\r\n"
        )
    )
    assert_equal(ok1.headers.get("transfer-encoding"), "chunked")
    assert_equal(len(ok1.body), 0)
    # chunked then identity across two lines is not chunked-final.
    assert_true(
        "Transfer-Encoding"
        in _errs(
            "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n"
            "Transfer-Encoding: identity\r\n\r\n"
        )
    )
    assert_true(
        "Transfer-Encoding"
        in _errs(
            "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip\r\n"
            "X: y\r\ntransfer-encoding: chunked\r\n\r\n"
        )
    )
    assert_true(
        "Transfer-Encoding"
        in _errs("POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: x\r\n\r\n")
    )
    assert_true(
        "Transfer-Encoding"
        in _errs("POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding:\r\n\r\n")
    )


def test_transfer_encoding_with_content_length() raises:
    var raw = (
        "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nX-A: 1\r\n"
        "Transfer-Encoding: chunked\r\ncontent-length: 5\r\nX-B: 2\r\n\r\n"
        "hello"
    )
    # The repeated Content-Length is refused at its own line, before the
    # TE + CL check after the loop.
    assert_true("duplicate Content-Length" in _errs(raw))
    var single = (
        "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n"
        "Transfer-Encoding: chunked\r\n\r\nhello"
    )
    assert_true("ambiguous" in _errs(single))
    assert_true(
        "ambiguous"
        in _errs(single, H1LeniencyConfig(allow_multiple_content_length=True))
    )
    var req = _parse(
        _b(raw),
        H1LeniencyConfig(
            allow_te_chunked_when_cl_present=True,
            allow_multiple_content_length=True,
        ),
    )
    assert_equal(len(req.body), 0)
    assert_equal(_fields(req), "Host=h|X-A=1|Transfer-Encoding=chunked|X-B=2|")


# ── Properties ──────────────────────────────────────────────────────────────


struct _Gen(Movable):
    """A generated request: the wire bytes plus what the parser should
    store and the header-size total it should count."""

    var raw: String
    var expect: String
    var total: Int
    var head_start: Int
    var head_end: Int

    def __init__(out self):
        self.raw = String("")
        self.expect = String("")
        self.total = 0
        self.head_start = 0
        self.head_end = 0


def _gen_request(mut rng: _Rng) -> _Gen:
    var g = _Gen()
    g.raw = String("GET /r" + String(rng.below(1000)) + " HTTP/1.1\r\n")
    g.head_start = g.raw.byte_length()
    var host_line = String("Host: h")
    g.total += host_line.byte_length()
    g.raw += host_line + "\r\n"
    g.expect += "Host=h|"
    var nf = 1 + rng.below(20)
    for i in range(nf):
        var name = String("X-")
        var nl = 1 + rng.below(12)
        for _ in range(nl):
            name += _tchar(rng.below(String(_TCHARS).byte_length()))
        name += String(i)
        var value = String("")
        var vl = rng.below(16)
        for j in range(vl):
            var c: Int
            var r = rng.below(10)
            if r == 0 and j > 0 and j < vl - 1:
                c = 32 if rng.below(2) == 0 else 9
            else:
                c = 33 + rng.below(94)
            value += chr(c)
        var pre = String("")
        for _ in range(rng.below(4)):
            pre += " " if rng.below(2) == 0 else "\t"
        var post = String("")
        for _ in range(rng.below(4)):
            post += " " if rng.below(2) == 0 else "\t"
        var line = name + ":" + pre + value + post
        g.total += line.byte_length()
        g.raw += line + "\r\n"
        g.expect += name + "=" + value + "|"
    g.head_end = g.raw.byte_length()
    g.raw += "\r\n"
    return g^


def test_property_round_trip_generated_fields() raises:
    var rng = _Rng(0x9E3779B97F4A7C15)
    for _ in range(200):
        var g = _gen_request(rng)
        var req = _parse(_b(g.raw), max_header_size=1 << 20)
        assert_equal(_fields(req), g.expect, g.raw)
        # The same request with bare LF endings under the leniency flag.
        var lf = g.raw.replace("\r\n", "\n")
        var req_lf = _parse(
            _b(lf),
            H1LeniencyConfig(allow_lf_only_line_endings=True),
            max_header_size=1 << 20,
        )
        assert_equal(_fields(req_lf), g.expect, lf)


def test_property_header_limit_at_exact_total() raises:
    var rng = _Rng(0xD1B54A32D192ED03)
    for _ in range(300):
        var g = _gen_request(rng)
        var b = _b(g.raw)
        assert_equal(_err(b, max_header_size=g.total), "", g.raw)
        assert_true(
            "request headers exceed limit"
            in _err(b, max_header_size=g.total - 1),
            g.raw,
        )


def test_property_control_byte_anywhere_in_head_is_refused() raises:
    """NUL, CR or DEL inserted at any offset of the field lines (up to
    the final LF) is always refused, strict or lenient."""
    var rng = _Rng(0xA0761D6478BD642F)
    var bad = List[UInt8]()
    bad.append(0)
    bad.append(13)
    bad.append(127)
    for _ in range(300):
        var g = _gen_request(rng)
        var b = _b(g.raw)
        # Offsets from the first field line through the blank line's CR.
        var lo = g.head_start
        var hi = len(b) - 1
        var at = lo + rng.below(hi - lo)
        var mutated = List[UInt8](capacity=len(b) + 1)
        for i in range(len(b)):
            if i == at:
                mutated.append(bad[rng.below(3)])
            mutated.append(b[i])
        assert_true(
            _err(mutated) != "", "accepted control byte at " + String(at)
        )
        assert_true(
            _err(mutated, _lenient_all()) != "",
            "lenient accepted control byte at " + String(at),
        )


def test_property_arbitrary_bytes_never_crash() raises:
    """Random bytes and random mutations of valid requests either parse
    or raise; they never abort the process, and every parse that
    succeeds yields only names that are tokens."""
    var rng = _Rng(0xE7037ED1A0B428DB)
    var cfgs = List[H1LeniencyConfig]()
    cfgs.append(H1LeniencyConfig())
    cfgs.append(_lenient_all())
    for it in range(800):
        var b: List[UInt8]
        if it % 3 == 0:
            b = List[UInt8]()
            for _ in range(rng.below(200)):
                b.append(UInt8(rng.below(256)))
        else:
            var g = _gen_request(rng)
            b = _b(g.raw + "Content-Length: 3\r\n\r\nabc")
            for _ in range(1 + rng.below(4)):
                var op = rng.below(3)
                if len(b) == 0:
                    break
                var at = rng.below(len(b))
                if op == 0:
                    b[at] = UInt8(rng.below(256))
                elif op == 1:
                    _ = b.pop(at)
                else:
                    b.insert(at, UInt8(rng.below(256)))
        for c in range(len(cfgs)):
            try:
                var req = _parse(b, cfgs[c], max_header_size=256)
                for i in range(req.headers.len()):
                    var nm = req.headers.name_at(i)
                    assert_true(nm.byte_length() > 0)
                    for ch in nm.as_bytes():
                        assert_true(
                            String(chr(Int(ch)))
                            in String(_TCHARS) if ch
                            < 128 else False,
                            "non-token name stored",
                        )
                    for ch in req.headers.value_at(i).as_bytes():
                        assert_true(
                            ch != 0 and ch != 10 and ch != 13,
                            "CR/LF/NUL stored in a value",
                        )
            except:
                pass


def test_property_reused_buffer_gives_same_result() raises:
    """Parsing A, then a different B, then A again from one reused
    buffer gives identical results for both parses of A and nothing of
    B leaks into the second A."""
    var rng = _Rng(0x8EBC6AF09C88C6E3)
    var buf = List[UInt8](capacity=4096)
    for _ in range(200):
        var a = _gen_request(rng)
        var bq = _gen_request(rng)
        buf.clear()
        for c in a.raw.as_bytes():
            buf.append(c)
        var first = _fields(_parse(buf, max_header_size=1 << 20))
        buf.clear()
        for c in bq.raw.as_bytes():
            buf.append(c)
        var mid = _fields(_parse(buf, max_header_size=1 << 20))
        assert_equal(mid, bq.expect)
        buf.clear()
        for c in a.raw.as_bytes():
            buf.append(c)
        var again = _fields(_parse(buf, max_header_size=1 << 20))
        assert_equal(first, a.expect)
        assert_equal(again, a.expect)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
