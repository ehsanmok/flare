"""Client process for the heap-allocation census.

Drives one server process over a single reused connection:
``FF_WARMUP`` requests absorb one-time work, the client writes
``FF_READY_FILE_CLIENT``, waits for ``FF_GO_FILE`` (the driver takes
its first counter snapshot in between), then issues ``FF_REQUESTS``
requests and exits. Any non-2xx or transport failure is fatal.

The wire comes from ``FF_PROTO``: HTTP/1.1 uses the pooled keep-alive
path and HTTP/2 uses h2c prior knowledge, both through
:class:`flare.http.HttpClient`. Between measured requests the client
waits ``FF_REQUEST_GAP_US`` microseconds, so each request starts from a
quiet connection instead of racing the previous response's tail; that
is what makes the server-side allocator count reproducible.

HTTP/3 is not driven from here: its transport moves allocator calls
between requests with ACK coalescing, packet batching and pacing, so
the census replays the server's HTTP/3 driver in-process instead.
"""

from std.os import getenv
from std.pathlib import Path

from flare.http import HttpClient
from flare.utils import usleep


def _env_int(name: String, fallback: Int) raises -> Int:
    var raw = getenv(name, "")
    if raw.byte_length() == 0:
        return fallback
    return Int(raw)


def _wait_for(path: String, timeout_ms: Int) raises:
    var waited = 0
    while not Path(path).exists():
        if waited >= timeout_ms:
            raise Error("alloc census client: timed out waiting for " + path)
        usleep(1000)
        waited += 1


def _touch(path: String) raises:
    Path(path).write_text("1\n")


def _ok(status: Int) -> Bool:
    return status >= 200 and status < 300


def _drive_tcp(
    mut client: HttpClient,
    path: String,
    warmup: Int,
    measured: Int,
    gap_us: Int,
    ready: String,
    go: String,
    done: String,
    stop: String,
) raises:
    for _ in range(warmup):
        var r = client.get(path)
        if not _ok(r.status):
            raise Error(
                "alloc census client: warmup status " + String(r.status)
            )
    _touch(ready)
    _wait_for(go, 120_000)
    for _ in range(measured):
        var r = client.get(path)
        if not _ok(r.status):
            raise Error(
                "alloc census client: measured status " + String(r.status)
            )
        if gap_us > 0:
            usleep(gap_us)
    # Keep the connection open until the driver has taken its second
    # snapshot: a teardown racing the snapshot would vary the count.
    _touch(done)
    _wait_for(stop, 120_000)


def main() raises:
    var proto = getenv("FF_PROTO", "h1")
    var path = getenv("FF_PATH", "/")
    var ready = getenv("FF_READY_FILE_CLIENT", "")
    var go = getenv("FF_GO_FILE", "")
    var done = getenv("FF_DONE_FILE", "")
    var stop = getenv("FF_STOP_FILE", "")
    var warmup = _env_int("FF_WARMUP", 50)
    var measured = _env_int("FF_REQUESTS", 200)
    var gap_us = _env_int("FF_REQUEST_GAP_US", 0)
    if warmup < 0 or warmup > 100:
        raise Error("alloc census client: FF_WARMUP out of range")
    if measured < 1 or measured > 1000:
        raise Error("alloc census client: FF_REQUESTS out of range")
    if gap_us < 0 or gap_us > 1_000_000:
        raise Error("alloc census client: FF_REQUEST_GAP_US out of range")

    var tcp_port = _env_int("FF_TCP_PORT", 0)
    if tcp_port <= 0 or tcp_port > 65535:
        raise Error("alloc census client: bad FF_TCP_PORT")
    var base = "http://127.0.0.1:" + String(tcp_port)
    if proto == "h2":
        var client = HttpClient(base_url=base, prefer_h2c=True)
        _drive_tcp(
            client, path, warmup, measured, gap_us, ready, go, done, stop
        )
    else:
        var client = HttpClient(base_url=base).with_pool()
        _drive_tcp(
            client, path, warmup, measured, gap_us, ready, go, done, stop
        )
