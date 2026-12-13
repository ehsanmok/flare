"""Deterministic property tests for URL, Redirect, Negotiate & RateLimit.

Covers four historical HTTP application-layer defects:
  * APP-25 (4b1c9f56): ``Url.parse`` strips userinfo through the LAST ``@``
    in the authority so no parsed host ever contains ``@``.
  * APP-43 / APP-44 / APP-45 (aefe2b0b / 02ee60d8 / fe624697):
    ``_resolve_location`` resolves network-path references (``//host/path``)
    against the base scheme only, replacing authority; ``_same_origin``
    compares hosts case-insensitively.
  * APP-20 (1f8487cd): ``negotiate_encoding`` applies the ``*`` wildcard
    weight to any coding not explicitly listed, is order-independent, and
    never selects an explicitly refused coding (``identity;q=0, *``).
  * APP-40 (571b6abf): ``RateLimit.serve`` never wraps ``elapsed * rate``
    into a negative refill after arbitrarily long idle periods (9300s .. 2^62 ns).
"""

from std.testing import assert_equal, assert_false, assert_true
from std.time import perf_counter_ns

from flare.http.handler import Handler
from flare.http.middleware import negotiate_encoding
from flare.http.redirect_policy import _resolve_location, _same_origin
from flare.http.reliability import RateLimit, _cell_get, _cell_set
from flare.http.request import Request
from flare.http.response import Response
from flare.http.url import Url


struct _OkHandler(Copyable, Handler):
    def __init__(out self):
        pass

    def serve(self, req: Request) raises -> Response:
        return Response(status=200, reason="OK")


def test_url_userinfo_splits_at_last_at() raises:
    """APP-25: host never contains '@' even with multiple '@' in userinfo."""
    var cases = List[String]()
    cases.append("http://a@evil.com@good.com/path")
    cases.append("https://u:p@a@b@real.example.org:8443/x?q=@ignored")
    cases.append("http://@only.host/")
    cases.append("http://x@y@z@target.local/a/b")

    var expected_hosts = List[String]()
    expected_hosts.append("good.com")
    expected_hosts.append("real.example.org")
    expected_hosts.append("only.host")
    expected_hosts.append("target.local")

    for i in range(len(cases)):
        var u = Url.parse(cases[i])
        assert_equal(
            u.host,
            expected_hosts[i],
            "APP-25: wrong host for " + cases[i],
        )
        assert_false("@" in u.host, "APP-25: '@' leaked into parsed host")


def test_redirect_network_path_and_same_origin() raises:
    """APP-43 / APP-44: '//host/path' inherits scheme only and replaces host."""
    var resolved = _resolve_location(
        "https://api.example.com/v1/item", "//cdn.example.net/img.png"
    )
    assert_equal(
        resolved,
        "https://cdn.example.net/img.png",
        "APP-43: network-path Location must inherit scheme only",
    )
    assert_false(
        _same_origin("https://api.example.com/v1/item", resolved),
        "APP-43: network-path redirect to different host must be cross-origin",
    )

    var resolved_http = _resolve_location(
        "http://origin.test:8080/a/b", "//other.test/c?x=1"
    )
    assert_equal(resolved_http, "http://other.test/c?x=1")

    # APP-44: case-insensitive host comparison in _same_origin.
    assert_true(
        _same_origin("https://API.Example.COM/a", "https://api.example.com/b")
    )


def test_negotiate_encoding_wildcard_invariants() raises:
    """APP-20: '*' applies to unlisted codings, order-independent, respects q=0.
    """
    # identity;q=0, * MUST NOT select identity.
    var p1 = negotiate_encoding("identity;q=0, *", True)
    assert_equal(p1.encoding, "br")
    assert_equal(p1.quality, 1000)

    var p2 = negotiate_encoding("identity;q=0, *", False)
    assert_equal(p2.encoding, "gzip")
    assert_equal(p2.quality, 1000)

    # Order independence: "gzip;q=0.5, *" == "*, gzip;q=0.5".
    var a1 = negotiate_encoding("gzip;q=0.5, *", True)
    var a2 = negotiate_encoding("*, gzip;q=0.5", True)
    assert_equal(a1.encoding, "br")
    assert_equal(a2.encoding, "br")
    assert_equal(a1.quality, a2.quality)

    # Explicit br;q=0, gzip;q=0, identity;q=0, * -> nothing acceptable (q=0).
    var p_none = negotiate_encoding("br;q=0, gzip;q=0, identity;q=0, *", True)
    assert_equal(p_none.encoding, "identity")
    assert_equal(p_none.quality, 0)


def test_ratelimit_refill_never_wraps_after_long_idle() raises:
    """APP-40: arbitrarily long idle period refills cleanly without Int64 wrap.
    """
    var rl = RateLimit(_OkHandler(), rate_per_sec=1_000_000, burst=100)
    var req = Request(method=String("GET"), url=String("/"))

    var idle_gaps = List[Int64]()
    idle_gaps.append(Int64(9_300) * 1_000_000_000)  # > 9223 s wrap threshold
    idle_gaps.append(Int64(100_000) * 1_000_000_000)
    idle_gaps.append(Int64(1) << 62)

    for i in range(len(idle_gaps)):
        _cell_set(rl._cell, 1, Int64(perf_counter_ns()) - idle_gaps[i])
        var resp = rl.serve(req)
        assert_equal(
            resp.status,
            200,
            "APP-40: full bucket after long idle #"
            + String(i)
            + " must admit (200), not wrap to 429",
        )
        assert_true(
            _cell_get(rl._cell, 0) >= 0,
            "APP-40: token bucket wrapped negative",
        )


def main() raises:
    test_url_userinfo_splits_at_last_at()
    test_redirect_network_path_and_same_origin()
    test_negotiate_encoding_wildcard_invariants()
    test_ratelimit_refill_never_wraps_after_long_idle()
    print("PASS: test_http_url_middleware_property")
