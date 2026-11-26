"""Example - a cross-worker TTL cache (``flare.runtime.SharedCache``).

``HttpServer.serve(handler, num_workers=N)`` gives every worker its own
copy of the handler, so plain handler fields are per-worker state. A
``SharedCache`` field is the exception: it is a handle, and all copies
of it share one bounded store. A value one worker puts is a hit on
every other worker until its TTL runs out or someone invalidates it.

The example drives two copies of one handler in-process, standing in
for two workers; under ``srv.serve(h, num_workers=N)`` the same handler
runs unchanged.

Run:
    pixi run example-shared-cache
"""

from flare.http import Handler, Request, Response, ok
from flare.runtime import SharedCache, libc_nanosleep_ms


def _render(path: String) -> List[UInt8]:
    """Stand-in for the slow path: a database row, a rendered page."""
    var body = List[UInt8]()
    for b in String("rendered ", path).as_bytes():
        body.append(b)
    return body^


@fieldwise_init
struct Pages(Copyable, Handler):
    """Serve from the cache, render and store on a miss."""

    var cache: SharedCache
    var ttl_ms: Int

    def serve(self, req: Request) raises -> Response:
        var body = List[UInt8]()
        var state = "HIT"
        if not self.cache.get(req.url, body):
            state = "MISS"
            body = _render(req.url)
            # False means "not cached" (too large, say); still served.
            _ = self.cache.put(req.url, body, self.ttl_ms)
        var resp = ok(String(unsafe_from_utf8=body))
        resp.headers.set("X-Cache", state)
        return resp^


def _show(who: String, resp: Response) raises:
    print(" ", who, "->", resp.headers.get("X-Cache"), "|", resp.text())


def main() raises:
    print("=" * 60)
    print("flare example - cross-worker TTL cache")
    print("=" * 60)

    # Caps bound the store: at most 1024 entries and 1 MiB of values.
    var worker_a = Pages(
        cache=SharedCache(max_entries=1024, max_bytes=1 << 20), ttl_ms=50
    )
    var worker_b = worker_a.copy()  # what serve(num_workers=N) does

    print("1. a value put by one worker is a hit on another")
    _show("worker A", worker_a.serve(Request.test_get("/page/1")))
    _show("worker B", worker_b.serve(Request.test_get("/page/1")))

    print("2. invalidate is seen by every worker")
    _ = worker_b.cache.invalidate("/page/1")
    _show("worker A", worker_a.serve(Request.test_get("/page/1")))

    print("3. an entry is never returned after its TTL (50 ms here)")
    _show("worker B", worker_b.serve(Request.test_get("/page/1")))
    _ = libc_nanosleep_ms(60)
    _show("worker B", worker_b.serve(Request.test_get("/page/1")))

    print("4. the caps hold: a full cache evicts its oldest entries")
    var small = SharedCache(max_entries=4, max_bytes=4096)
    for i in range(10):
        _ = small.put(String("k", i), _render(String("/", i)), 60_000)
    var kept = 0
    var out = List[UInt8]()
    for i in range(10):
        if small.get(String("k", i), out):
            kept += 1
    print("  put 10 entries into a 4-entry cache, retrievable:", kept)
    print("  largest value one put accepts:", small.max_value_bytes())

    print()
    print("OK.")
