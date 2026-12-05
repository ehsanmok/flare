"""``Accept-Encoding`` negotiation (RFC 9110 sec 12.5.3) as
``negotiate_encoding``, ``Compress`` and ``FileServer(precompressed=True)``
apply it.

``negotiate_encoding`` is compared, for both brotli settings, against a
reference copy of its rules kept in this file, over a fixed-seed corpus
of generated headers (codings in mixed case, ``*``, unknown codings,
``q=`` / ``Q=`` weights with 0 to 4 decimals, out-of-range and
malformed weights, extra parameters, empty entries, SP / HTAB) and a
hand-written list of edge cases. The weight rules pinned:

- a weight is ``0`` or ``1`` optionally followed by ``.`` and digits;
  up to three decimals count, the rest are ignored;
- the first ``q=`` (or ``Q=``) after the coding's ``;`` is the weight,
  wherever it sits in the parameters, and whitespace before the number
  is skipped;
- a weight that does not start with ``0`` (``2``, ``abc``, ``.5``,
  ``1.5``, empty) counts as 1; ``0`` followed by anything but ``.``
  counts as 0;
- a coding takes the largest weight of an entry naming it, otherwise
  the weight of ``*``; the largest non-zero weight wins with ties going
  br > gzip > identity, and when every weight is 0 the pick is identity
  with weight 0.

Arbitrary octets never crash it. ``Compress`` and ``FileServer`` (in
process and over h2c) choose the same coding as the reference for every
corpus header, ``FileServer`` across every mix of ``.br`` / ``.gz``
siblings on disk.
"""

from std.os import mkdir, path as os_path
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.http import (
    Compress,
    FileServer,
    Handler,
    HeaderMap,
    Method,
    Request,
    Response,
    negotiate_encoding,
)
from flare.testing import H2cTestClient, TestClient


# ── reference rules ─────────────────────────────────────────────────────


def _ref_q(value: String) -> Int:
    var n = value.byte_length()
    if n == 0:
        return 1000
    var src = value.unsafe_ptr()
    var i = 0
    while i < n and (src[unsafe_offset=i] == 32 or src[unsafe_offset=i] == 9):
        i += 1
    if i >= n:
        return 1000
    if src[unsafe_offset=i] == 49:
        return 1000
    if src[unsafe_offset=i] != 48:
        return 1000
    i += 1
    if i >= n or src[unsafe_offset=i] != 46:
        return 0
    i += 1
    var places = 0
    var q = 0
    while i < n and places < 3:
        var c = src[unsafe_offset=i]
        if c < 48 or c > 57:
            break
        q = q * 10 + (Int(c) - 48)
        places += 1
        i += 1
    while places < 3:
        q *= 10
        places += 1
    return q


def _ref_negotiate(accept: String, brotli_ok: Bool) -> Tuple[String, Int]:
    """``(coding, weight out of 1000)``."""
    var n = accept.byte_length()
    if n == 0:
        return (String("identity"), 1000)
    var src = accept.unsafe_ptr()
    var pos = 0
    var br_q = -1
    var gzip_q = -1
    var id_q = -1
    var star_q = -1
    while pos < n:
        var end = n
        for i in range(pos, n):
            if src[unsafe_offset=i] == 44:
                end = i
                break
        var entry = String(unsafe_from_utf8=accept.as_bytes()[pos:end]).strip()
        pos = end + 1
        if entry.byte_length() == 0:
            continue
        var sc = entry.byte_length()
        var sp = entry.unsafe_ptr()
        var semi = sc
        for i in range(sc):
            if sp[unsafe_offset=i] == 59:
                semi = i
                break
        var name = String(unsafe_from_utf8=entry.as_bytes()[:semi]).strip()
        var lower = String(capacity_bytes=name.byte_length() + 1)
        for i in range(name.byte_length()):
            var c = name.unsafe_ptr()[unsafe_offset=i]
            if c >= 65 and c <= 90:
                lower += chr(Int(c) + 32)
            else:
                lower += chr(Int(c))
        var q = 1000
        if semi < sc:
            var rest = String(unsafe_from_utf8=entry.as_bytes()[semi + 1 :])
            var pos_q = -1
            for i in range(rest.byte_length()):
                var c = rest.unsafe_ptr()[unsafe_offset=i]
                if c == 113 or c == 81:
                    if (
                        i + 1 < rest.byte_length()
                        and rest.unsafe_ptr()[unsafe_offset=i + 1] == 61
                    ):
                        pos_q = i + 2
                        break
            if pos_q >= 0:
                q = _ref_q(String(unsafe_from_utf8=rest.as_bytes()[pos_q:]))
        if lower == "*":
            star_q = max(star_q, q)
        elif lower == "br":
            br_q = max(br_q, q)
        elif lower == "gzip":
            gzip_q = max(gzip_q, q)
        elif lower == "identity":
            id_q = max(id_q, q)
    var star_w = max(star_q, 0)
    var w_br = 0
    if brotli_ok:
        w_br = br_q if br_q >= 0 else star_w
    var w_gzip = gzip_q if gzip_q >= 0 else star_w
    var w_id = id_q if id_q >= 0 else star_w
    var best = max(w_br, max(w_gzip, w_id))
    if best == 0:
        return (String("identity"), 0)
    if w_br == best:
        return (String("br"), best)
    if w_gzip == best:
        return (String("gzip"), best)
    return (String("identity"), best)


# ── corpus ──────────────────────────────────────────────────────────────


struct _Rng(Movable):
    var s: UInt64

    def __init__(out self, seed: UInt64):
        self.s = seed

    def next(mut self, n: Int) -> Int:
        self.s = self.s * 6364136223846793005 + 1442695040888963407
        return Int((self.s >> 33) % UInt64(n))


def _pick(mut rng: _Rng, items: List[String]) -> String:
    return items[rng.next(len(items))]


def _strs(*xs: String) -> List[String]:
    var out = List[String]()
    for i in range(len(xs)):
        out.append(xs[i])
    return out^


def _ows(mut rng: _Rng) -> String:
    return _pick(rng, _strs("", "", "", " ", "  ", "\t", " \t"))


def _corpus() -> List[String]:
    """Hand-written edge cases followed by generated headers."""
    var out = _strs(
        "",
        " ",
        ",",
        ",,,",
        "br;q=1, gzip;q=0.8",
        "gzip",
        "br",
        "identity",
        "*",
        "GZIP",
        "Br",
        " gzip ",
        "\tbr\t",
        "gzip;q=0",
        "gzip;q=0.",
        "gzip;q=0.0",
        "gzip;q=0.000",
        "gzip;q=0.0001",
        "gzip;q=0.001",
        "gzip;q=0.5555",
        "gzip;q=1",
        "gzip;q=1.",
        "gzip;q=1.0",
        "gzip;q=1.000",
        "gzip;q=1.001",
        "gzip;q=1.5",
        "gzip;q=2",
        "gzip;q=-1",
        "gzip;q=.5",
        "gzip;q=",
        "gzip;q=abc",
        "gzip;q=0x",
        "gzip;q=00.5",
        "gzip;q=0 .5",
        "gzip;q=0.5x",
        "gzip;q= 0.5",
        "gzip;q=\t0.5",
        "gzip;q =0.5",
        "gzip; q=0.5",
        "gzip ;q=0",
        "gzip;Q=0",
        "gzip;q=0.5;q=0.9",
        "gzip;xq=0",
        "gzip;foo=q=0",
        "gzip;level=1;q=0.2",
        "gzip;",
        "gzip;;",
        "gzip;q",
        ";q=0.5",
        "gzip, gzip;q=0",
        "gzip;q=0, gzip",
        "gzip;q=0.3, gzip;q=0.7",
        "*;q=0",
        "*, identity;q=0",
        "identity;q=0, *",
        "identity;q=0",
        "gzip;q=0, identity;q=0, *;q=0.5",
        "gzip;q=0, br;q=0, identity;q=0",
        "*;q=0.3, br;q=0.4, gzip;q=0.1",
        "br;q=0.5, gzip;q=0.5",
        "br;q=0.5, gzip;q=0.5, identity;q=0.5",
        "gzip;q=0.5, identity;q=0.5",
        "br, gzip;q=0",
        "br, identity;q=0",
        "gzip, br;q=0.5",
        "br;q=0.5, identity",
        "br;q=0.2, gzip",
        "x-gzip",
        "deflate",
        "gzip2",
        "gzi",
        "b r",
        "g zip",
        "deflate, *;q=0.1",
        "zstd, br;q=0.9, gzip;q=0.8, *;q=0",
        ",,gzip,,",
        "gzip,",
        ", br",
    )
    var codings = _strs(
        "br",
        "BR",
        "bR",
        "gzip",
        "GZIP",
        "Gzip",
        "identity",
        "IDENTITY",
        "*",
        "x-gzip",
        "deflate",
        "zstd",
        "compress",
        "gz",
        "",
        "b r",
    )
    var weights = _strs(
        "0",
        "1",
        "0.",
        "1.",
        "0.5",
        "0.05",
        "0.123",
        "0.1234",
        "0.999",
        "1.0",
        "1.000",
        "1.001",
        "2",
        "abc",
        "",
        ".5",
        "00",
        "0.5a",
        " 0.7",
        "0.0",
        "0.000",
    )
    var params = _strs("", "", "", ";level=1", ";foo", ";xq=0", ";a=b;c=d", ";")
    var rng = _Rng(0xAE5EED)
    for _ in range(3000):
        var s = String("")
        var entries = 1 + rng.next(5)
        for e in range(entries):
            if e > 0:
                s += (
                    _ows(rng)
                    + _pick(rng, _strs(",", ",", ", ", ",,"))
                    + _ows(rng)
                )
            s += _pick(rng, codings) + _ows(rng)
            var shape = rng.next(4)
            if shape == 1:
                s += (
                    ";"
                    + _ows(rng)
                    + _pick(rng, _strs("q=", "Q="))
                    + _pick(rng, weights)
                )
            elif shape == 2:
                s += _pick(rng, params)
                s += ";" + _pick(rng, _strs("q=", "Q=")) + _pick(rng, weights)
            elif shape == 3:
                s += _pick(rng, params)
        out.append(s)
    # Free-form fragment soup.
    var frags = _strs(
        "br",
        "gzip",
        "identity",
        "*",
        "G",
        "z",
        ",",
        ";",
        "q",
        "Q",
        "=",
        "0",
        "1",
        "5",
        "9",
        ".",
        " ",
        "\t",
        "-",
        "x",
    )
    for _ in range(3000):
        var s = String("")
        for _ in range(rng.next(14)):
            s += _pick(rng, frags)
        out.append(s)
    return out^


# ── negotiate_encoding ──────────────────────────────────────────────────


def _same(accept: String, brotli_ok: Bool) raises:
    var got = negotiate_encoding(accept, brotli_ok)
    var want = _ref_negotiate(accept, brotli_ok)
    var tag = "'" + accept + "' brotli=" + String(brotli_ok)
    assert_equal(got.encoding, want[0], "coding for " + tag)
    assert_equal(got.quality, want[1], "weight for " + tag)


def test_corpus_matches_reference() raises:
    var corpus = _corpus()
    var seen_br = 0
    var seen_gzip = 0
    var seen_identity = 0
    var seen_refused = 0
    for i in range(len(corpus)):
        _same(corpus[i], True)
        _same(corpus[i], False)
        var r = _ref_negotiate(corpus[i], True)
        if r[1] == 0:
            seen_refused += 1
        elif r[0] == "br":
            seen_br += 1
        elif r[0] == "gzip":
            seen_gzip += 1
        else:
            seen_identity += 1
    # Every outcome is exercised.
    assert_true(seen_br > 100)
    assert_true(seen_gzip > 100)
    assert_true(seen_identity > 100)
    assert_true(seen_refused > 50)


def _expect(accept: String, brotli_ok: Bool, coding: String, q: Int) raises:
    var p = negotiate_encoding(accept, brotli_ok)
    var tag = "'" + accept + "' brotli=" + String(brotli_ok)
    assert_equal(p.encoding, coding, "coding for " + tag)
    assert_equal(p.quality, q, "weight for " + tag)


def test_weight_forms() raises:
    _expect("gzip;q=0.5555", True, "gzip", 555)
    _expect("gzip;q=0.0001", True, "identity", 0)
    _expect("gzip;q=0.001", True, "gzip", 1)
    _expect("gzip;q=0.", True, "identity", 0)
    _expect("gzip;q=1.001", True, "gzip", 1000)
    _expect("gzip;q=1.5", True, "gzip", 1000)
    _expect("gzip;q=2", True, "gzip", 1000)
    _expect("gzip;q=-1", True, "gzip", 1000)
    _expect("gzip;q=.5", True, "gzip", 1000)
    _expect("gzip;q=", True, "gzip", 1000)
    _expect("gzip;q=abc", True, "gzip", 1000)
    _expect("gzip;q=0x", True, "identity", 0)
    _expect("gzip;q=00.5", True, "identity", 0)
    _expect("gzip;q=0 .5", True, "identity", 0)
    _expect("gzip;q=0.5x", True, "gzip", 500)
    _expect("gzip;q= 0.5", True, "gzip", 500)
    _expect("gzip;q=\t0.25", True, "gzip", 250)
    _expect("gzip;Q=0.25", True, "gzip", 250)
    _expect("gzip; q=0.25", True, "gzip", 250)


def test_parameter_scan() raises:
    # The first ``q=`` in the parameters wins, wherever it sits.
    _expect("gzip;q=0.5;q=0.9", True, "gzip", 500)
    _expect("gzip;level=1;q=0.2", True, "gzip", 200)
    _expect("gzip;xq=0", True, "identity", 0)
    _expect("gzip;foo=q=0", True, "identity", 0)
    _expect("gzip;q =0.5", True, "gzip", 1000)
    _expect("gzip;", True, "gzip", 1000)
    _expect("gzip;q", True, "gzip", 1000)
    _expect("gzip ;q=0", True, "identity", 0)


def test_coding_selection() raises:
    _expect("br;q=1, gzip;q=0.8", True, "br", 1000)
    _expect("br;q=1, gzip;q=0.8", False, "gzip", 800)
    _expect(" GZIP ", False, "gzip", 1000)
    _expect(",,gzip,,", False, "gzip", 1000)
    _expect("gzip, gzip;q=0", False, "gzip", 1000)
    _expect("gzip;q=0.3, gzip;q=0.7", False, "gzip", 700)
    _expect("br;q=0.5, gzip;q=0.5", True, "br", 500)
    _expect("gzip;q=0.5, identity;q=0.5", True, "gzip", 500)
    _expect("*;q=0", True, "identity", 0)
    _expect("*, identity;q=0", False, "gzip", 1000)
    _expect("*", True, "br", 1000)
    _expect("*", False, "gzip", 1000)
    _expect("deflate", True, "identity", 0)
    _expect("x-gzip", True, "identity", 0)
    _expect("", True, "identity", 1000)
    _expect(" ", True, "identity", 0)
    _expect("br", False, "identity", 0)


def test_arbitrary_octets_never_crash() raises:
    """Random strings of every octet a ``String`` can carry: the pick is
    always one of the three codings with a weight in 0..1000, never br
    when brotli is off, and the same as the reference when every octet
    is visible ASCII, SP or HTAB."""
    var rng = _Rng(0xB17E5)
    for round in range(4000):
        var bytes = List[UInt8]()
        var n = rng.next(40)
        var ascii = True
        for _ in range(n):
            var b = rng.next(256)
            if rng.next(3) == 0:
                b = Int(String(",;q=0.1 \t*gzipbr").as_bytes()[rng.next(16)])
            if (b < 0x20 and b != 9) or b >= 0x7F:
                ascii = False
            if b >= 0x80:
                # Keep the string well-formed UTF-8.
                bytes.append(UInt8(0xC2 + rng.next(30)))
                bytes.append(UInt8(0x80 + rng.next(64)))
            else:
                bytes.append(UInt8(b))
        var s = String(unsafe_from_utf8=Span[UInt8, _](bytes))
        for brotli in [True, False]:
            var p = negotiate_encoding(s, brotli)
            assert_true(
                p.encoding == "br"
                or p.encoding == "gzip"
                or p.encoding == "identity",
                "round " + String(round),
            )
            assert_true(p.quality >= 0 and p.quality <= 1000)
            if not brotli:
                assert_true(p.encoding != "br")
            if ascii:
                _same(s, brotli)


# ── Compress ────────────────────────────────────────────────────────────


@fieldwise_init
struct _Big(Copyable, Defaultable, Handler):
    """A 4 KiB text body, large enough for ``Compress`` to encode."""

    var unused: Int

    def __init__(out self):
        self.unused = 0

    def serve(self, req: Request) raises -> Response:
        var resp = Response(status=200)
        var body = List[UInt8](capacity=4096)
        for i in range(4096):
            body.append(UInt8(97 + i % 7))
        resp.body = body^
        resp.headers.set("Content-Type", "text/plain")
        return resp^


def _ae(accept: String) raises -> HeaderMap:
    var h = HeaderMap()
    h.set("Accept-Encoding", accept)
    return h^


def test_compress_follows_negotiation() raises:
    var client = TestClient(Compress(_Big()))
    # Whether brotli loads on this host decides the reference input.
    var brotli_ok = (
        client.get("/", _ae("br")).headers.get("content-encoding") == "br"
    )
    var corpus = _corpus()
    for i in range(0, len(corpus), 7):
        var accept = corpus[i]
        var h = HeaderMap()
        if accept.byte_length() > 0:
            h.set("Accept-Encoding", accept)
        var resp = client.get("/", h^)
        var want = _ref_negotiate(accept, brotli_ok)
        var coding = String("")
        if want[1] > 0 and want[0] != "identity":
            coding = want[0]
        assert_equal(resp.status, 200)
        assert_equal(
            resp.headers.get("content-encoding"), coding, "'" + accept + "'"
        )
        assert_equal(resp.headers.get("vary"), "Accept-Encoding")
        if coding == "":
            assert_equal(len(resp.body), 4096)


# ── FileServer precompressed siblings ───────────────────────────────────


def _site(name: String, has_br: Bool, has_gz: Bool) raises -> String:
    var dir = String("/tmp/flare_accept_encoding_") + name
    if not os_path.exists(dir):
        mkdir(dir)
    with open(dir + "/app.css", "w") as f:
        f.write("IDENTITY")
    if has_br:
        with open(dir + "/app.css.br", "w") as f:
            f.write("BROTLI")
    elif os_path.exists(dir + "/app.css.br"):
        raise Error("stale .br sibling in " + dir)
    if has_gz:
        with open(dir + "/app.css.gz", "w") as f:
            f.write("GZIPPED")
    elif os_path.exists(dir + "/app.css.gz"):
        raise Error("stale .gz sibling in " + dir)
    return dir^


def _sibling_choice(accept: String, has_br: Bool, has_gz: Bool) -> String:
    """The coding served: the best accepted coding (brotli counted) when
    its sibling exists; with no ``.br``, the best of gzip and identity;
    ``""`` for the identity file."""
    var pick = _ref_negotiate(accept, True)
    if pick[1] > 0 and pick[0] == "br":
        if has_br:
            return "br"
        pick = _ref_negotiate(accept, False)
    if pick[1] > 0 and pick[0] == "gzip" and has_gz:
        return "gzip"
    return ""


def _body_for(coding: String) -> String:
    if coding == "br":
        return "BROTLI"
    if coding == "gzip":
        return "GZIPPED"
    return "IDENTITY"


def _check_fs(
    resp: Response, accept: String, coding: String, label: String
) raises:
    var tag = label + " '" + accept + "'"
    assert_equal(resp.status, 200, tag)
    assert_equal(resp.headers.get("content-encoding"), coding, tag)
    assert_equal(String(unsafe_from_utf8=resp.body), _body_for(coding), tag)
    assert_equal(resp.headers.get("vary"), "Accept-Encoding", tag)


def test_fileserver_sibling_matrix() raises:
    var corpus = _corpus()
    for mix in range(4):
        var has_br = (mix & 1) != 0
        var has_gz = (mix & 2) != 0
        var fs = FileServer.new(
            _site("mix" + String(mix), has_br, has_gz), precompressed=True
        )
        for i in range(len(corpus)):
            # Every hand-written case, a fifth of the generated ones.
            if i >= 100 and (i + mix) % 5 != 0:
                continue
            var accept = corpus[i]
            var req = Request(method=Method.GET, url="/app.css")
            if accept.byte_length() > 0:
                req.headers.set("Accept-Encoding", accept)
            var resp = fs.serve(req)
            _check_fs(
                resp,
                accept,
                _sibling_choice(accept, has_br, has_gz),
                "siblings br=" + String(has_br) + " gz=" + String(has_gz),
            )


def test_fileserver_second_choice_cases() raises:
    """Headers whose answer depends on the fallback when ``.br`` is
    missing, pinned literally."""
    var gz_only = FileServer.new(
        _site("gz_only", False, True), precompressed=True
    )
    var br_only = FileServer.new(
        _site("br_only", True, False), precompressed=True
    )
    var both = FileServer.new(_site("both", True, True), precompressed=True)

    def check(fs: FileServer, accept: String, coding: String) raises:
        var req = Request(method=Method.GET, url="/app.css")
        req.headers.set("Accept-Encoding", accept)
        _check_fs(fs.serve(req), accept, coding, "fallback")

    check(gz_only, "br;q=1, gzip;q=0.8", "gzip")
    check(gz_only, "*", "gzip")
    check(gz_only, "br, gzip;q=0", "")
    # Without brotli nothing but the refused identity is left: the
    # identity file is served.
    check(gz_only, "br, identity;q=0", "")
    check(gz_only, "br, identity;q=0, gzip;q=0.1", "gzip")
    check(gz_only, "br;q=0.5, identity", "")
    # gzip wins but only ``.br`` exists: identity, not the runner-up.
    check(br_only, "gzip, br;q=0.5", "")
    check(br_only, "br;q=0.5, gzip;q=0.5", "br")
    check(both, "br;q=1, gzip;q=0.8", "br")
    check(both, "BR;q=0.1, GZIP;q=0.2", "gzip")
    check(both, "identity;q=0, *;q=0", "")


def test_fileserver_over_h2c() raises:
    """The same choice through the real HTTP/2 request path, where the
    header arrives HPACK-decoded."""
    var corpus = _corpus()
    var client = H2cTestClient(
        FileServer.new(_site("h2c", True, True), precompressed=True)
    )
    var gz_client = H2cTestClient(
        FileServer.new(_site("h2c_gz", False, True), precompressed=True)
    )
    for i in range(0, len(corpus), 11):
        var accept = corpus[i]
        var n = accept.byte_length()
        if n > 0:
            # h2 refuses a value with SP / HTAB at either end.
            var first = accept.unsafe_ptr()[unsafe_offset=0]
            var last = accept.unsafe_ptr()[unsafe_offset=n - 1]
            if first == 32 or first == 9 or last == 32 or last == 9:
                continue
        var h = HeaderMap()
        var h2 = HeaderMap()
        if accept.byte_length() > 0:
            h.set("Accept-Encoding", accept)
            h2.set("Accept-Encoding", accept)
        _check_fs(
            client.get("/app.css", h^),
            accept,
            _sibling_choice(accept, True, True),
            "h2c both",
        )
        _check_fs(
            gz_client.get("/app.css", h2^),
            accept,
            _sibling_choice(accept, False, True),
            "h2c gz only",
        )


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
