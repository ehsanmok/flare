"""Server process for the heap-allocation census.

Runs one workload and writes its bound ports to a ready file so the
out-of-process driver can reach it:

- ``FF_PROTO`` (``h1`` | ``h2``) selects the wire. Both are served by
  the TCP reactor; the client chooses h1 keep-alive or h2c prior
  knowledge.
- ``FF_STATIC_ROOT`` non-empty serves ``FileServer`` from that
  directory instead of the ``Hello, World!`` handler.
- ``FF_READY_FILE`` receives ``"<tcp_port> <udp_port>\\n"`` (the UDP
  port is ``0`` for the TCP workloads).

The reactor runs one worker with the benchmark posture (idle and write
timeouts off, a high keep-alive request cap). Nothing here is specific
to counting: the allocator shim observes this process from outside, so
the server is an ordinary flare server.

HTTP/3 is measured in this process instead. For ``FF_PROTO=h3`` the
server builds the request stream before ``FF_READY_FILE`` appears, then
after ``FF_GO_FILE`` appears feeds it through :class:`Http3Connection`,
dispatches each request to the same handler, and drains the response
frames, writing ``FF_DONE_FILE`` at the end. A live QUIC exchange
cannot produce the same per-request allocation count twice: ACK
coalescing, packet batching and the peer's pacing all move allocator
calls between requests. The in-memory driver keeps the HTTP/3 and
handler work and drops that transport timing, which makes the count
reproducible.

``FF_CENSUS_SELFTEST=1`` runs a fixed allocation loop and exits;
``FF_CENSUS_SELFTEST=2`` exits without the loop. The driver uses the
two together to prove the preload shim sees the loop's calls on top of
the process's startup allocations before any measurement is trusted.
"""

from std.collections.span import Span
from std.os import getenv
from std.pathlib import Path

from flare.http import FnHandlerCT, HttpServer, Response, ServerConfig
from flare.http.fs import FileServer
from flare.http.handler import Handler
from flare.http.request import Request
from flare.http.server import ok
from flare.http3 import (
    H3_FRAME_TYPE_HEADERS,
    Http3Connection,
    encode_http3_frame,
)
from flare.net import SocketAddr
from flare.qpack import QpackHeader, encode_field_section
from flare.utils import usleep


def _dynamic(req: Request) raises -> Response:
    return ok("Hello, World!")


comptime Dynamic = FnHandlerCT[_dynamic]


def _write_ready(path: String, tcp_port: Int, udp_port: Int) raises:
    if path.byte_length() > 0:
        Path(path).write_text(String(tcp_port) + " " + String(udp_port) + "\n")


def _selftest():
    """A known, fixed amount of heap work for the shim go/no-go."""
    var acc = 0
    for _ in range(64):
        var l = List[UInt8]()
        l.resize(1 << 16, UInt8(0))
        acc += Int(l[65535]) + 1
        var s = String()
        for _ in range(256):
            s += "abcdefgh"
        acc += s.byte_length()
    print("alloc census selftest", acc)


def _wait_for(path: String, timeout_ms: Int) raises:
    var waited = 0
    while not Path(path).exists():
        if waited >= timeout_ms:
            raise Error("alloc census server: timed out waiting for " + path)
        usleep(1000)
        waited += 1


def _touch(path: String) raises:
    Path(path).write_text("1\n")


def _h3_request_frame(path: String) raises -> List[UInt8]:
    """One GET request as an H3 HEADERS frame (QPACK static table)."""
    var headers = List[QpackHeader]()
    headers.append(QpackHeader(":method", "GET"))
    headers.append(QpackHeader(":scheme", "https"))
    headers.append(QpackHeader(":authority", "localhost"))
    headers.append(QpackHeader(":path", String(path)))
    var payload = List[UInt8]()
    encode_field_section(headers, payload)
    var out = List[UInt8]()
    encode_http3_frame(H3_FRAME_TYPE_HEADERS, Span[UInt8, _](payload), out)
    return out^


def _h3_replay[
    H: Handler
](
    var handler: H,
    path: String,
    requests: Int,
    ready: String,
    go: String,
    done: String,
    stop: String,
) raises:
    """Drive ``requests`` through the real HTTP/3 server driver.

    Setup (QPACK encoding, connection construction) happens before the
    ready file, so the allocator counters the driver snapshots around
    the go/done window cover only the per-request work.
    """
    var frame = _h3_request_frame(path)
    var conn = Http3Connection()
    _write_ready(ready, 0, 0)
    _wait_for(go, 120_000)
    for i in range(requests):
        var sid = i * 4  # client-initiated bidirectional stream
        conn.feed_stream_chunk(sid, frame.copy())
        conn.signal_end_of_stream(sid)
        var completed = conn.take_completed_streams()
        for j in range(len(completed)):
            var rid = completed[j]
            var req = conn.take_request(rid)
            var resp = handler.serve(req).lower()
            conn.emit_response(rid, resp^)
            _ = conn.take_response_frames(rid)
    _touch(done)
    _wait_for(stop, 120_000)


def main() raises:
    var selftest = getenv("FF_CENSUS_SELFTEST", "0")
    if selftest == "1":
        _selftest()
        return
    if selftest == "2":
        return

    var cfg = ServerConfig()
    cfg.idle_timeout_ms = 0
    cfg.write_timeout_ms = 0
    cfg.max_keepalive_requests = 100_000

    var proto = getenv("FF_PROTO", "h1")
    var static_root = getenv("FF_STATIC_ROOT", "")
    var use_files = static_root.byte_length() > 0
    var ready = getenv("FF_READY_FILE", "")

    if proto == "h3":
        var path = getenv("FF_PATH", "/")
        var requests = Int(getenv("FF_REQUESTS", "200"))
        if requests < 1 or requests > 1000:
            raise Error("alloc census server: FF_REQUESTS out of range")
        var go = getenv("FF_GO_FILE", "")
        var done = getenv("FF_DONE_FILE", "")
        var stop = getenv("FF_STOP_FILE", "")
        if use_files:
            _h3_replay(
                FileServer.new(static_root),
                path,
                requests,
                ready,
                go,
                done,
                stop,
            )
        else:
            _h3_replay(Dynamic(), path, requests, ready, go, done, stop)
        return

    var srv = HttpServer.bind(SocketAddr.localhost(UInt16(0)), cfg^)
    _write_ready(ready, Int(srv.local_addr().port), 0)
    if use_files:
        srv.serve(FileServer.new(static_root))
    else:
        srv.serve(Dynamic())
