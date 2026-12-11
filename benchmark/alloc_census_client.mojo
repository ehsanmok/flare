"""Client process for the heap-allocation census.

Drives one server process over a single reused connection:
``FF_WARMUP`` requests absorb one-time work, the client writes
``FF_READY_FILE_CLIENT``, waits for ``FF_GO_FILE`` (the driver takes
its first counter snapshot in between), then issues ``FF_REQUESTS``
requests and exits. Any non-2xx or transport failure is fatal.

The wire comes from ``FF_PROTO``. HTTP/1.1 uses the pooled keep-alive
path and HTTP/2 uses h2c prior knowledge, both through
:class:`flare.http.HttpClient`. HTTP/3 drives
:class:`flare.http3.Http3ClientConnection` directly: the goal is one
plain request/response over QUIC, and the convenience client's
happy-eyeballs race would probe the server's unserved TCP listener on
every request, adding a client-side timeout that says nothing about the
server's h3 allocation cost.
"""

from std.os import getenv
from std.pathlib import Path

from flare.http import HttpClient
from flare.http3 import Http3ClientConnection
from flare.net import IpAddr, SocketAddr
from flare.qpack import QpackHeader
from flare.quic.client import QuicClientConnection
from flare.tls import RustlsQuicConnector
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
    if warmup < 0 or warmup > 100:
        raise Error("alloc census client: FF_WARMUP out of range")
    if measured < 1 or measured > 1000:
        raise Error("alloc census client: FF_REQUESTS out of range")

    if proto == "h3":
        var udp_port = _env_int("FF_UDP_PORT", 0)
        if udp_port <= 0 or udp_port > 65535:
            raise Error("alloc census client: bad FF_UDP_PORT")
        var ca = Path(
            getenv(
                "FF_TLS_CA",
                "tests/tls/fixtures/rustls-quic-client/ca.pem",
            )
        ).read_text()
        var alpn = List[String]()
        alpn.append(String("h3"))
        var connector = RustlsQuicConnector(ca, alpn^)
        var quic = QuicClientConnection.connect(
            SocketAddr(IpAddr.localhost(), UInt16(udp_port)),
            connector,
            String("localhost"),
        )
        var h3 = Http3ClientConnection(quic^)
        var authority = "localhost:" + String(udp_port)
        for _ in range(warmup):
            var r = h3.fetch(
                "GET",
                "https",
                authority,
                path,
                List[QpackHeader](),
                List[UInt8](),
            )
            if not _ok(r.status):
                raise Error(
                    "alloc census client: warmup status " + String(r.status)
                )
        _touch(ready)
        _wait_for(go, 120_000)
        for _ in range(measured):
            var r = h3.fetch(
                "GET",
                "https",
                authority,
                path,
                List[QpackHeader](),
                List[UInt8](),
            )
            if not _ok(r.status):
                raise Error(
                    "alloc census client: measured status " + String(r.status)
                )
        _touch(done)
        _wait_for(stop, 120_000)
        h3.close()
        return

    var tcp_port = _env_int("FF_TCP_PORT", 0)
    if tcp_port <= 0 or tcp_port > 65535:
        raise Error("alloc census client: bad FF_TCP_PORT")
    var base = "http://127.0.0.1:" + String(tcp_port)
    if proto == "h2":
        var client = HttpClient(base_url=base, prefer_h2c=True)
        _drive_tcp(client, path, warmup, measured, ready, go, done, stop)
    else:
        var client = HttpClient(base_url=base).with_pool()
        _drive_tcp(client, path, warmup, measured, ready, go, done, stop)
