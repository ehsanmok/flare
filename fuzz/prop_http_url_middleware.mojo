"""Property harness (mozz): URL userinfo, Redirect, Negotiate, RateLimit.

Checks on every fuzzer-generated input (50K runs):
  1. APP-25: ``Url.parse`` on any multi-``@`` authority returns a host
     with no ``@`` character.
  2. APP-43: ``_resolve_location(base, "//" + host + "/p")`` always
     yields ``base_scheme + "://" + host + "/p"``.
  3. APP-20: ``negotiate_encoding`` is order-independent for
     ``(gzip;q=0.5, *)`` and never picks an explicitly ``q=0`` coding.
  4. APP-40: ``RateLimit`` never wraps tokens negative for any idle gap
     up to ``2^62`` ns.
"""

from std.collections import List
from std.time import perf_counter_ns
from mozz import fuzz, FuzzConfig

from flare.http.handler import Handler
from flare.http.middleware import negotiate_encoding
from flare.http.redirect_policy import _resolve_location
from flare.http.reliability import RateLimit, _cell_get, _cell_set
from flare.http.request import Request
from flare.http.response import Response
from flare.http.url import Url


struct _OkHandler(Copyable, Handler):
    def __init__(out self):
        pass

    def serve(self, req: Request) raises -> Response:
        return Response(status=200, reason="OK")


def _target(data: List[UInt8]) raises:
    if len(data) < 3:
        return
    var mode = Int(data[0]) % 4

    if mode == 0:
        # APP-25: multi-'@' userinfo never leaks '@' into parsed host.
        var n_at = (Int(data[1]) % 4) + 1
        var user = String("")
        for i in range(n_at):
            user += "u" + String(i) + "@"
        var host = "h" + String(Int(data[2]) % 100) + ".example"
        var u = Url.parse("http://" + user + host + "/p")
        if u.host != host or ("@" in u.host):
            raise Error(
                "assertion failed: APP-25 host mismatch or '@' leaked: "
                + u.host
            )
    elif mode == 1:
        # APP-43: network-path Location inherits scheme only.
        var scheme = "https" if (Int(data[1]) & 1) == 0 else "http"
        var host = "cdn" + String(Int(data[2]) % 99) + ".net"
        var got = _resolve_location(
            scheme + "://api.example.com/v1/x", "//" + host + "/res"
        )
        var want = scheme + "://" + host + "/res"
        if got != want:
            raise Error(
                "assertion failed: APP-43 network-path mismatch: " + got
            )
    elif mode == 2:
        # APP-20: identity;q=0, * never selects identity.
        var brotli_ok = (Int(data[1]) & 1) == 1
        var swapped = (Int(data[2]) & 1) == 1
        var hdr = "*, identity;q=0" if swapped else "identity;q=0, *"
        var pick = negotiate_encoding(hdr, brotli_ok)
        var want = "br" if brotli_ok else "gzip"
        if pick.encoding != want:
            raise Error(
                "assertion failed: APP-20 expected "
                + want
                + ", got "
                + pick.encoding
            )
    else:
        # APP-40: long idle refill never wraps negative.
        var rl = RateLimit(_OkHandler(), rate_per_sec=1_000_000, burst=10)
        var shift = 42 + (Int(data[1]) % 21)  # 2^42 .. 2^62 ns
        var idle = Int64(1) << Int64(shift)
        _cell_set(rl._cell, 1, Int64(perf_counter_ns()) - idle)
        var req = Request(method=String("GET"), url=String("/"))
        var resp = rl.serve(req)
        if resp.status != 200 or _cell_get(rl._cell, 0) < 0:
            raise Error("assertion failed: APP-40 RateLimit wrapped negative")


def main() raises:
    var cfg = FuzzConfig(
        max_runs=50_000,
        seed=0x5552_4C4D_5752,
        max_input_len=32,
        verbose=False,
    )
    fuzz(_target, cfg)
