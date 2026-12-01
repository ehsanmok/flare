"""Example - a per-client rate limit shared by all workers
(``flare.http.PerClientRateLimit``).

``PerClientRateLimit`` gives each client (by default each peer IP) its
own token bucket: ``rate_per_sec`` tokens a second, up to ``burst``.
Over the limit a client gets ``429`` with ``Retry-After`` and an empty
body, and the inner handler does not run. The bucket table is shared by
every copy of the handler, so with ``srv.serve(h, num_workers=N)`` the
limit holds across all workers, and it never holds more than
``max_keys`` buckets.

The example drives two copies of one handler in-process, standing in
for two workers; under ``srv.serve(h, num_workers=N)`` the same handler
runs unchanged.

Run:
    pixi run example-per-client-rate-limit
"""

from flare.http import Handler, PerClientRateLimit, Request, Response, ok
from flare.net import IpAddr, SocketAddr
from flare.runtime import libc_nanosleep_ms


@fieldwise_init
struct Api(Copyable, Handler):
    def serve(self, req: Request) raises -> Response:
        return ok("hello")


def _from(ip: String) raises -> Request:
    return Request(
        method=String("GET"),
        url=String("/"),
        peer=SocketAddr(IpAddr(ip, False), UInt16(40000)),
    )


def _api_key(req: Request) raises -> String:
    """A custom key: the client's API key header instead of its IP."""
    return req.headers.get("x-api-key")


def _show(who: String, resp: Response) raises:
    var ra = resp.headers.get("Retry-After")
    print(" ", who, "->", resp.status, "Retry-After: " + ra if ra else "")


def main() raises:
    print("=" * 60)
    print("flare example - per-client rate limit across workers")
    print("=" * 60)

    # 5 requests/s per client, bursts of 3, at most 10,000 clients tracked.
    var worker_a = PerClientRateLimit(
        Api(), rate_per_sec=5, burst=3, max_keys=10_000
    )
    var worker_b = worker_a.copy()  # what serve(num_workers=N) does

    print("1. one client spends one budget, whichever worker serves it")
    for i in range(4):
        var w = worker_a.copy() if i % 2 == 0 else worker_b.copy()
        _show("203.0.113.7", w.serve(_from("203.0.113.7")))

    print("2. another client has its own budget")
    _show("198.51.100.9", worker_b.serve(_from("198.51.100.9")))

    print("3. the bucket refills at rate_per_sec (one token per 200 ms)")
    _ = libc_nanosleep_ms(250)
    _show("203.0.113.7", worker_a.serve(_from("203.0.113.7")))

    print("4. key by API key instead of IP")
    var by_key = PerClientRateLimit(
        Api(), rate_per_sec=1, burst=1, key=_api_key
    )
    var r = _from("192.0.2.1")
    r.headers.set("x-api-key", "team-a")
    _show("team-a", by_key.serve(r))
    _show("team-a", by_key.serve(r))
    print("  buckets held:", by_key.key_count())

    print()
    print("OK.")
