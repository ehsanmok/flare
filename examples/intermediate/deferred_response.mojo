"""Deferred responses: answer later without blocking the worker.

A handler that has to wait for something (here a slow TCP backend)
returns `defer(p)`. `p` implements `Pending`: the worker parks the
request, keeps serving everything else, and calls `p.poll` again only
when the socket `p` named is readable. `poll` finally returns the
response; `release` runs exactly once on every exit (done, client gone,
deadline, shutdown) and is where the backend socket is closed.

This runs a backend that takes 300 ms per lookup, a flare server in
front of it, and shows that `/health` answers while `/kv/alpha` is
still parked. `/quick/beta` sets `defer(p, deadline_ms=100)`, so it
answers 504 before the backend replies.

Run:
    pixi run example-deferred-response
"""

from flare.http import HttpClient, HttpServer, Request, Response, ok
from flare.http import ServerConfig
from flare.http.deferred import Park, Pending, Poll, defer
from flare.http.handler import Handler
from flare.net import SocketAddr
from flare.runtime._libc_time import libc_nanosleep_ms
from flare.tcp import TcpListener, TcpStream
from flare.testing import fork_server, kill_forked_server
from flare.utils import exit, fork

comptime MAX_UPSTREAM_BODY: Int = 64 * 1024


struct UpstreamGet(Pending):
    """One lookup on the backend: it writes the value and closes."""

    var conn: TcpStream
    var body: List[UInt8]
    var armed: Bool

    def __init__(out self, var conn: TcpStream):
        self.conn = conn^
        self.body = List[UInt8]()
        self.armed = False

    def poll(mut self, mut park: Park) raises -> Poll:
        if park.cancel().cancelled():
            # The server is draining: answer now, not at its deadline.
            return Poll.ready(Response(status=503))
        if not self.armed:
            # The first poll runs before any readiness: do not read the
            # (blocking) socket, just park on it.
            self.armed = True
            return Poll.readable(self.conn.fd())
        # Every later poll follows a readable event, so one read cannot
        # block.
        var buf = List[UInt8](length=4096, fill=0)
        var n = self.conn.read(buf.unsafe_ptr(), 4096)
        if n == 0:  # backend closed: the value is complete
            return Poll.ready(
                ok(String(unsafe_from_utf8=Span[UInt8, _](self.body)))
            )
        if len(self.body) + n > MAX_UPSTREAM_BODY:
            raise Error("upstream reply too large")  # -> sanitized 500
        for i in range(n):
            self.body.append(buf[i])
        return Poll.readable(self.conn.fd())  # more to come: park again

    def release(mut self, reason: Int):
        # Exactly once, on every exit; the worker no longer watches the fd.
        self.conn.close()


@fieldwise_init
struct KvApp(Copyable, Handler):
    var backend_port: Int

    def serve(self, req: Request) raises -> Response:
        if req.url == "/health":
            return ok("up")  # never defers: the ordinary path
        var quick = req.url.startswith("/quick/")
        if quick or req.url.startswith("/kv/"):
            var key = String(req.url[byte= 7 if quick else 4:])
            if key.byte_length() == 0 or key.byte_length() > 128:
                return Response(status=400)
            var conn = TcpStream.connect(
                SocketAddr.localhost(UInt16(self.backend_port))
            )
            conn.write_all((key + "\n").as_bytes())
            # /quick/ gives up after 100 ms (504), well inside the
            # server-wide handler_timeout_ms; /kv/ keeps that bound.
            return defer(UpstreamGet(conn^), deadline_ms=100 if quick else 0)
        return Response(status=404)


def _backend(mut listener: TcpListener):
    """A slow line-protocol backend: read a key, wait, write its value."""
    while True:
        try:
            var c = listener.accept()
            var buf = List[UInt8](length=256, fill=0)
            var n = c.read(buf.unsafe_ptr(), 256)
            var key = String(unsafe_from_utf8=Span[UInt8, _](buf)[0:n]).strip()
            _ = libc_nanosleep_ms(300)
            c.write_all((String("value-of-") + String(key)).as_bytes())
            c.close()
        except:
            return


def _read_all(mut c: TcpStream) -> String:
    var out = String("")
    var buf = List[UInt8](length=4096, fill=0)
    while True:
        var n: Int
        try:
            n = c.read(buf.unsafe_ptr(), 4096)
        except:
            break
        if n <= 0:
            break
        out += String(unsafe_from_utf8=Span[UInt8, _](buf)[0:n])
    return out^


def main() raises:
    print("=== flare deferred response example ===")

    var backend = TcpListener.bind(SocketAddr.localhost(0))
    var backend_port = Int(backend.local_addr().port)
    var backend_pid = fork()
    if backend_pid == 0:
        _backend(backend)
        exit()
    backend.close()

    var srv = HttpServer.bind(
        SocketAddr.localhost(0),
        ServerConfig(
            handler_timeout_ms=5_000,  # a parked request past this gets 504
            max_parked_per_worker=1024,  # beyond this: 503 + Retry-After
        ),
    )
    var addr = srv.local_addr()
    print("[server] listening on 127.0.0.1:" + String(addr.port))
    var pid = fork_server(srv^, KvApp(backend_port))

    # Ask for a slow key and do not wait for it.
    var slow = TcpStream.connect(addr)
    slow.set_recv_timeout(5_000)
    slow.write_all(
        "GET /kv/alpha HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
        .as_bytes()
    )
    _ = libc_nanosleep_ms(50)

    # The same single worker answers this while /kv/alpha is parked.
    with HttpClient(base_url="http://127.0.0.1:" + String(addr.port)) as c:
        var h = c.get("/health")
        print("GET /health (alpha still parked) ->", h.status, "|", h.text())

    var reply = _read_all(slow)
    slow.close()
    var at = reply.find("\r\n\r\n").value()
    print("GET /kv/alpha ->", String(reply[byte = at + 4 :]))

    # A route deadline shorter than the backend's 300 ms: 504 at 100 ms.
    with HttpClient(base_url="http://127.0.0.1:" + String(addr.port)) as c:
        var q = c.get("/quick/beta")
        print("GET /quick/beta (deadline_ms=100) ->", q.status)

    kill_forked_server(pid)
    kill_forked_server(backend_pid)
    print("=== done ===")
