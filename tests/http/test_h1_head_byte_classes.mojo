"""HTTP/1.1 request head: the verdict for every byte value in every
position of the head.

These tests drive ``_parse_http_request_bytes`` with raw bytes and
compare its accept/reject decision, and the stored field values, with a
reference predicate written here from RFC 9110 / RFC 9112:

* method bytes are tchars, upper case unless the mixed-case leniency is
  on;
* request-target bytes are visible ASCII (0x21-0x7E);
* field-name bytes are tchars, with trailing SP / HTAB before the colon
  allowed only under ``allow_ows_around_colon``;
* field-value bytes are VCHAR, SP or HTAB; obs-text only under
  ``accept_obs_text_in_field_value`` and only as valid UTF-8; leading and
  trailing SP / HTAB are trimmed from the stored value;
* obs-fold continuation lines get the same value checks;
* the offending byte is found at the first, a middle and the last
  position of names and values of many lengths, including lengths just
  around common vector widths;
* when one line breaks two rules, the name is checked before the value,
  and lines are checked in order.

The property tests generate whole heads from a biased byte alphabet and
check the parser against the reference predicate, field for field.
"""

from std.testing import assert_equal, assert_true, assert_false, TestSuite

from flare.http._server.parse import _parse_http_request_bytes
from flare.http.proto import H1LeniencyConfig
from flare.http.request import Request


# ── Helpers ─────────────────────────────────────────────────────────────────


def _b(s: String) -> List[UInt8]:
    var out = List[UInt8](capacity=s.byte_length())
    for c in s.as_bytes():
        out.append(c)
    return out^


def _add(mut out: List[UInt8], s: String):
    for c in s.as_bytes():
        out.append(c)


def _str(bytes: List[UInt8]) -> String:
    return String(unsafe_from_utf8=Span[UInt8](bytes))


def _parse(
    raw: List[UInt8], leniency: H1LeniencyConfig = H1LeniencyConfig()
) raises -> Request:
    return _parse_http_request_bytes(
        Span[UInt8, _](raw),
        max_header_size=1 << 20,
        max_body_size=1 << 20,
        max_uri_length=1 << 20,
        leniency=leniency,
    )


def _accepts(
    raw: List[UInt8], leniency: H1LeniencyConfig = H1LeniencyConfig()
) -> Bool:
    try:
        _ = _parse(raw, leniency)
        return True
    except:
        return False


def _err(
    raw: List[UInt8], leniency: H1LeniencyConfig = H1LeniencyConfig()
) -> String:
    try:
        _ = _parse(raw, leniency)
        return ""
    except e:
        return String(e)


def _is_tchar(b: Int) -> Bool:
    if b >= 65 and b <= 90:
        return True
    if b >= 97 and b <= 122:
        return True
    if b >= 48 and b <= 57:
        return True
    for c in "!#$%&'*+-.^_`|~".as_bytes():
        if Int(c) == b:
            return True
    return False


def _is_value_byte(b: Int) -> Bool:
    """VCHAR, SP or HTAB: the bytes a strict field value may hold."""
    return b == 9 or b == 32 or (b >= 33 and b <= 126)


def _is_ows(b: UInt8) -> Bool:
    return b == 32 or b == 9


def _strip(bytes: List[UInt8]) -> List[UInt8]:
    var lo = 0
    var hi = len(bytes)
    while lo < hi and _is_ows(bytes[lo]):
        lo += 1
    while hi > lo and _is_ows(bytes[hi - 1]):
        hi -= 1
    var out = List[UInt8](capacity=hi - lo)
    for i in range(lo, hi):
        out.append(bytes[i])
    return out^


def _value_with(length: Int, at: Int, b: Int) -> List[UInt8]:
    """``length`` bytes of varied VCHAR filler with ``b`` at ``at``."""
    var v = List[UInt8](capacity=length)
    for i in range(length):
        if i == at:
            v.append(UInt8(b))
        else:
            v.append(UInt8(97 + (i % 26)))
    return v^


def _request_with_value(value: List[UInt8]) -> List[UInt8]:
    var raw = _b("GET / HTTP/1.1\r\nHost: h\r\nX-V: ")
    for c in value:
        raw.append(c)
    _add(raw, "\r\nX-After: z\r\n\r\n")
    return raw^


def _request_with_name(name: List[UInt8]) -> List[UInt8]:
    var raw = _b("GET / HTTP/1.1\r\nHost: h\r\n")
    for c in name:
        raw.append(c)
    _add(raw, ": v\r\n\r\n")
    return raw^


def _lengths() -> List[Int]:
    """Lengths on both sides of common vector widths."""
    return [1, 2, 3, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 129]


def _bytes3(base: String, at: Int, b: Int) -> List[UInt8]:
    """The bytes of ``base`` with ``b`` written at ``at``."""
    var out = _b(base)
    out[at] = UInt8(b)
    return out^


def _rep(s: String, n: Int) -> String:
    var out = String("")
    for _ in range(n):
        out += s
    return out^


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


# ── Request line ────────────────────────────────────────────────────────────


def test_every_method_byte_verdict() raises:
    """A byte in the method at the first, middle or last position is
    accepted exactly when it is a tchar, and a lowercase letter only
    under the mixed-case leniency."""
    var mixed = H1LeniencyConfig(allow_mixed_case_method=True)
    for b in range(256):
        if b == 10 or b == 13 or b == 32:
            continue
        for at in range(3):
            var raw = _bytes3("GET", at, b)
            _add(raw, " / HTTP/1.1\r\nHost: h\r\n\r\n")
            var lower = b >= 97 and b <= 122
            assert_equal(
                _accepts(raw),
                _is_tchar(b) and not lower,
                "method byte " + String(b) + " at " + String(at),
            )
            assert_equal(
                _accepts(raw, mixed),
                _is_tchar(b),
                "mixed-case method byte " + String(b) + " at " + String(at),
            )


def test_long_method_last_byte_verdict() raises:
    """The method check reaches the last byte of methods of every
    length."""
    for n in _lengths():
        for b in [ord("A"), ord("~"), 0, 9, 34, 40, 58, 127, 128, 255]:
            var raw = List[UInt8]()
            for i in range(n - 1):
                raw.append(UInt8(65 + (i % 26)))
            raw.append(UInt8(b))
            _add(raw, " / HTTP/1.1\r\nHost: h\r\n\r\n")
            assert_equal(
                _accepts(raw),
                _is_tchar(b),
                "method of " + String(n) + " ending in " + String(b),
            )
    var ok = _parse(_b("M-SEARCH * HTTP/1.1\r\nHost: h\r\n\r\n"))
    assert_equal(ok.method, "M-SEARCH")
    assert_equal(ok.url, "*")


def test_every_request_target_byte_verdict() raises:
    """A byte in an origin-form request-target is accepted exactly when it is
    visible ASCII (RFC 9112 §3.2 requires the leading byte to be ``/`` for
    origin-form)."""
    for b in range(256):
        if b == 10 or b == 13:
            continue
        for at in range(3):
            var target = _bytes3("/ab", at, b)
            var raw = _b("GET ")
            for c in target:
                raw.append(c)
            _add(raw, " HTTP/1.1\r\nHost: h\r\n\r\n")
            var want = (b == 47) if at == 0 else (b >= 33 and b <= 126)
            assert_equal(
                _accepts(raw),
                want,
                "target byte " + String(b) + " at " + String(at),
            )
            if want:
                assert_equal(_parse(raw).url, _str(target))


# ── Field names ─────────────────────────────────────────────────────────────


def test_name_byte_at_every_position_and_length() raises:
    """A non-tchar byte anywhere in a name of any length is refused; a
    tchar there is accepted and the name is stored with its casing."""
    var probes = List[Int]()
    for b in [0, 1, 9, 32, 34, 40, 41, 44, 47, 59, 61, 64, 91, 123, 127]:
        probes.append(b)
    for b in [128, 195, 255, ord("Z"), ord("z"), ord("~"), ord("!"), ord("9")]:
        probes.append(b)
    for n in _lengths():
        var positions = List[Int]()
        positions.append(0)
        positions.append(n // 2)
        positions.append(n - 1)
        for p in positions:
            for b in probes:
                var name = List[UInt8]()
                for i in range(n):
                    name.append(UInt8(b) if i == p else UInt8(65 + (i % 26)))
                var raw = _request_with_name(name)
                var want = _is_tchar(b)
                if p == 0 and (b == 32 or b == 9):
                    # A line starting with SP / HTAB is an obs-fold.
                    want = False
                assert_equal(
                    _accepts(raw),
                    want,
                    "name of "
                    + String(n)
                    + " with "
                    + String(b)
                    + " at "
                    + String(p),
                )
                if want:
                    var req = _parse(raw)
                    assert_equal(req.headers.name_at(1), _str(name))
                    assert_equal(req.headers.value_at(1), "v")


def test_name_bytes_under_ows_around_colon() raises:
    """With ``allow_ows_around_colon`` trailing SP / HTAB before the
    colon is dropped from the name; the same bytes inside the name are
    still refused, and every other byte keeps its strict verdict."""
    var ows = H1LeniencyConfig(allow_ows_around_colon=True)
    for b in range(256):
        if b == 10 or b == 13 or b == 58:
            continue
        var inner = _request_with_name(_bytes3("XmY", 1, b))
        assert_equal(
            _accepts(inner, ows), _is_tchar(b), "inner byte " + String(b)
        )
        var trailing = _request_with_name(_bytes3("XYm", 2, b))
        var want = _is_tchar(b) or b == 32 or b == 9
        assert_equal(
            _accepts(trailing, ows), want, "trailing byte " + String(b)
        )
        assert_equal(
            _accepts(trailing),
            _is_tchar(b),
            "strict trailing byte " + String(b),
        )
        if b == 32 or b == 9:
            var req = _parse(trailing, ows)
            assert_equal(req.headers.name_at(1), "XY")
            assert_equal(req.headers.get("xy"), "v")
    var many = _request_with_name(_b("Name \t \t"))
    assert_equal(_parse(many, ows).headers.name_at(1), "Name")
    assert_false(_accepts(_request_with_name(_b(" \t")), ows))


# ── Field values ────────────────────────────────────────────────────────────


def test_value_byte_at_every_position_and_length() raises:
    """Every byte value at the first, middle and last position of values
    of many lengths: VCHAR, SP and HTAB are accepted and the stored
    value is the trimmed bytes; every other byte is refused, strict and
    under the obs-text leniency (a lone high byte is not UTF-8)."""
    var obs = H1LeniencyConfig(accept_obs_text_in_field_value=True)
    for n in _lengths():
        var positions = List[Int]()
        positions.append(0)
        positions.append(n // 2)
        positions.append(n - 1)
        for p in positions:
            for b in range(256):
                if b == 10:
                    continue
                var value = _value_with(n, p, b)
                var raw = _request_with_value(value)
                var want = _is_value_byte(b)
                var ctx = (
                    "value of "
                    + String(n)
                    + " with "
                    + String(b)
                    + " at "
                    + String(p)
                )
                if not want:
                    assert_false(_accepts(raw), ctx)
                    assert_false(_accepts(raw, obs), "obs-text: " + ctx)
                    continue
                var req = _parse(raw)
                assert_equal(req.headers.len(), 3, ctx)
                assert_equal(req.headers.value_at(1), _str(_strip(value)), ctx)
                assert_equal(req.headers.value_at(2), "z", ctx)


def test_utf8_obs_text_at_every_position_and_length() raises:
    """Valid UTF-8 sequences anywhere in a value are refused strict and
    stored byte for byte under the obs-text leniency; broken sequences
    are refused under both."""
    var obs = H1LeniencyConfig(accept_obs_text_in_field_value=True)
    var good = List[List[UInt8]]()
    good.append([UInt8(0xC3), UInt8(0xA9)])
    good.append([UInt8(0xE2), UInt8(0x82), UInt8(0xAC)])
    good.append([UInt8(0xF0), UInt8(0x9F), UInt8(0x98), UInt8(0x80)])
    var bad = List[List[UInt8]]()
    bad.append([UInt8(0xC3)])
    bad.append([UInt8(0xA9)])
    bad.append([UInt8(0xE2), UInt8(0x82)])
    bad.append([UInt8(0xF0), UInt8(0x9F), UInt8(0x98)])
    bad.append([UInt8(0xFF), UInt8(0xFE)])
    bad.append([UInt8(0xC3), UInt8(0x41)])
    for n in _lengths():
        for p in [0, n // 2, n]:
            for g in range(len(good)):
                var value = List[UInt8]()
                for i in range(n):
                    if i == p:
                        for c in good[g]:
                            value.append(c)
                    value.append(UInt8(97 + (i % 26)))
                if p == n:
                    for c in good[g]:
                        value.append(c)
                var raw = _request_with_value(value)
                var ctx = String("seq ") + String(g) + " at " + String(p)
                ctx += " of " + String(n)
                assert_false(_accepts(raw), "strict " + ctx)
                var req = _parse(raw, obs)
                assert_equal(req.headers.value_at(1), _str(value), ctx)
            for k in range(len(bad)):
                var value = List[UInt8]()
                for i in range(n):
                    if i == p:
                        for c in bad[k]:
                            value.append(c)
                    value.append(UInt8(97 + (i % 26)))
                if p == n:
                    for c in bad[k]:
                        value.append(c)
                var raw = _request_with_value(value)
                var ctx = String("broken ") + String(k) + " at " + String(p)
                assert_false(_accepts(raw), "strict " + ctx)
                assert_false(_accepts(raw, obs), "obs-text " + ctx)


def test_value_ows_trimming() raises:
    """Leading and trailing SP / HTAB are trimmed, interior runs are
    kept, and an all-whitespace value is stored empty."""
    var cases = List[String]()
    var want = List[String]()
    cases.append("  a  ")
    want.append("a")
    cases.append("\t\ta b\t c\t\t")
    want.append("a b\t c")
    cases.append(" \t \t ")
    want.append("")
    cases.append("")
    want.append("")
    cases.append("x" + _rep(" ", 40) + "y" + _rep("\t", 40))
    want.append("x" + _rep(" ", 40) + "y")
    for i in range(len(cases)):
        var req = _parse(_request_with_value(_b(cases[i])))
        assert_equal(req.headers.value_at(1), want[i], "case " + String(i))
        assert_equal(req.headers.value_at(2), "z")


def test_every_fold_continuation_byte_verdict() raises:
    """Under ``allow_obs_fold`` each byte of a continuation line gets
    the field-value verdict, and an accepted fold is joined to the
    previous value with one SP."""
    var fold = H1LeniencyConfig(allow_obs_fold=True)
    var fold_obs = H1LeniencyConfig(
        allow_obs_fold=True, accept_obs_text_in_field_value=True
    )
    for b in range(256):
        if b == 10:
            continue
        for at in range(3):
            var cont = _bytes3("pqr", at, b)
            var raw = _b("GET / HTTP/1.1\r\nHost: h\r\nX-F: a\r\n ")
            for c in cont:
                raw.append(c)
            _add(raw, "\r\n\r\n")
            var ctx = "fold byte " + String(b) + " at " + String(at)
            assert_false(_accepts(raw), "strict " + ctx)
            var want = _is_value_byte(b)
            assert_equal(_accepts(raw, fold), want, ctx)
            assert_equal(_accepts(raw, fold_obs), want, "obs-text " + ctx)
            if want:
                assert_equal(
                    _parse(raw, fold).headers.get("x-f"),
                    "a " + _str(_strip(cont)),
                    ctx,
                )


# ── Check order ─────────────────────────────────────────────────────────────


def test_name_checked_before_value_on_one_line() raises:
    var raw = _b("GET / HTTP/1.1\r\nHost: h\r\nX Y: a")
    raw.append(0)
    _add(raw, "b\r\n\r\n")
    assert_true("invalid character in header name" in _err(raw), _err(raw))


def test_lines_checked_in_order() raises:
    var raw = _b("GET / HTTP/1.1\r\nHost: h\r\nX-A: a")
    raw.append(1)
    _add(raw, "\r\nX(B: v\r\n\r\n")
    assert_true("header value" in _err(raw), _err(raw))
    var raw2 = _b("GET / HTTP/1.1\r\nHost: h\r\nX(B: v\r\nX-A: a")
    raw2.append(1)
    _add(raw2, "\r\n\r\n")
    assert_true("invalid character in header name" in _err(raw2), _err(raw2))


def test_obs_text_message_differs_from_control_message() raises:
    """A strict refusal of a high byte says obs-text; a control byte
    says control character."""
    var hi = _request_with_value([UInt8(97), UInt8(0xE9), UInt8(98)])
    assert_true("obs-text" in _err(hi), _err(hi))
    var ctl = _request_with_value([UInt8(97), UInt8(0x7F), UInt8(98)])
    assert_true("control character" in _err(ctl), _err(ctl))


# ── Properties ──────────────────────────────────────────────────────────────


@fieldwise_init
struct _Head(Movable):
    var raw: List[UInt8]
    var strict_ok: Bool
    var obs_ok: Bool
    var expect: String


def _pick_name_byte(mut rng: _Rng) -> UInt8:
    var r = rng.below(20)
    if r == 0:
        # Any byte but CR, LF and the colon (which would move the split).
        while True:
            var b = rng.below(256)
            if b != 10 and b != 13 and b != 58:
                return UInt8(b)
    var tchars = String(
        "!#$%&'*+-.^_`|~0123456789"
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    )
    return tchars.as_bytes()[rng.below(tchars.byte_length())]


def _gen_head(mut rng: _Rng) -> _Head:
    """A head with one Host field and up to eight generated fields.

    Names start with ``x-`` so they never collide with a framing field;
    values are mostly VCHAR / SP / HTAB with an occasional control byte,
    a lone 0xFF or a whole two-byte UTF-8 sequence."""
    var raw = _b("GET /p HTTP/1.1\r\nHost: h\r\n")
    var strict_ok = True
    var obs_ok = True
    var expect = String("Host=h|")
    for _ in range(rng.below(9)):
        var name = _b("x-")
        var name_ok = True
        for _ in range(1 + rng.below(12)):
            var c = _pick_name_byte(rng)
            if not _is_tchar(Int(c)):
                name_ok = False
            name.append(c)
        var value = List[UInt8]()
        var value_strict = True
        var value_obs = True
        for _ in range(rng.below(40)):
            var r = rng.below(60)
            if r == 0:
                var c = rng.below(32)
                if c == 10:
                    c = 0
                value.append(UInt8(c))
                if c != 9:
                    value_strict = False
                    value_obs = False
            elif r == 1:
                value.append(127)
                value_strict = False
                value_obs = False
            elif r == 2:
                value.append(0xFF)
                value_strict = False
                value_obs = False
            elif r == 3:
                value.append(0xC3)
                value.append(0xA9)
                value_strict = False
            elif r < 8:
                value.append(UInt8(32) if r % 2 == 0 else UInt8(9))
            else:
                value.append(UInt8(33 + rng.below(94)))
        for c in name:
            raw.append(c)
        _add(raw, ":")
        if rng.below(2) == 0:
            _add(raw, " ")
        for c in value:
            raw.append(c)
        _add(raw, "\r\n")
        strict_ok = strict_ok and name_ok and value_strict
        obs_ok = obs_ok and name_ok and value_obs
        if name_ok and value_obs:
            expect += _str(name) + "=" + _str(_strip(value)) + "|"
    _add(raw, "\r\n")
    return _Head(raw^, strict_ok, obs_ok, expect^)


def _fields(req: Request) raises -> String:
    var s = String("")
    for i in range(req.headers.len()):
        s += req.headers.name_at(i) + "=" + req.headers.value_at(i) + "|"
    return s^


def test_property_generated_heads_match_reference() raises:
    """Generated heads: the parser accepts exactly when the reference
    predicate does, strict and under the obs-text leniency, and an
    accepted head stores exactly the expected field list."""
    var obs = H1LeniencyConfig(accept_obs_text_in_field_value=True)
    var rng = _Rng(0x2545F4914F6CDD1D)
    for it in range(3000):
        var h = _gen_head(rng)
        var ctx = String("head ") + String(it)
        assert_equal(_accepts(h.raw), h.strict_ok, ctx)
        assert_equal(_accepts(h.raw, obs), h.obs_ok, "obs-text " + ctx)
        if h.obs_ok:
            assert_equal(_fields(_parse(h.raw, obs)), h.expect, ctx)
        if h.strict_ok:
            assert_equal(_fields(_parse(h.raw)), h.expect, ctx)


def test_property_single_byte_mutation_matches_reference() raises:
    """One byte of a valid head's field section replaced by a random
    byte (never CR or LF): the verdict follows the field it landed in."""
    var rng = _Rng(0x9E3779B97F4A7C15)
    var base = _b("GET /p HTTP/1.1\r\nHost: h\r\nX-Name-Long: abcdefghij\r\n")
    _add(base, "Accept: */*\r\nX-Pad: ")
    for i in range(70):
        base.append(UInt8(97 + (i % 26)))
    _add(base, "\r\n\r\n")
    var lines_start = 26  # after "GET /p HTTP/1.1\r\nHost: h\r\n"
    for _ in range(4000):
        var at = lines_start + rng.below(len(base) - lines_start - 2)
        if base[at] == 13 or base[at] == 10:
            continue
        var b = rng.below(256)
        if b == 10 or b == 13:
            continue
        var raw = base.copy()
        raw[at] = UInt8(b)
        # Locate the line, its colon and whether ``at`` is in the name.
        var ls = at
        while ls > 0 and base[ls - 1] != 10:
            ls -= 1
        var colon = ls
        while base[colon] != 58:
            colon += 1
        if at == colon:
            continue
        var want: Bool
        if at < colon:
            if b == 58:
                # The colon moves left; the name is what precedes it.
                want = at > ls
            else:
                want = _is_tchar(b) and not (at == ls and (b == 32 or b == 9))
        else:
            want = _is_value_byte(b)
        assert_equal(
            _accepts(raw),
            want,
            "byte " + String(b) + " at " + String(at),
        )


def test_property_arbitrary_heads_never_crash() raises:
    """Random bytes after a valid request line either parse or raise,
    under strict and every leniency flag; an accepted head never stores
    CR, LF or NUL in a value or a non-token name."""
    var all = H1LeniencyConfig(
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
    var rng = _Rng(0xBF58476D1CE4E5B9)
    for it in range(2000):
        var raw = _b("GET / HTTP/1.1\r\n")
        var alphabet = _b("ab:X- \t\r\n")
        alphabet.append(0)
        alphabet.append(127)
        for _ in range(rng.below(120)):
            if rng.below(3) == 0:
                raw.append(UInt8(rng.below(256)))
            else:
                raw.append(alphabet[rng.below(len(alphabet))])
        if it % 2 == 0:
            _add(raw, "\r\n\r\n")
        for strict in [True, False]:
            try:
                var req = _parse(
                    raw, H1LeniencyConfig() if strict else all.copy()
                )
                for i in range(req.headers.len()):
                    for c in req.headers.name_at(i).as_bytes():
                        assert_true(_is_tchar(Int(c)), "non-token name")
                    for c in req.headers.value_at(i).as_bytes():
                        assert_true(c != 0 and c != 10 and c != 13, "CR/LF/NUL")
            except:
                pass


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
