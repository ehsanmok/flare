"""Server process for the heap-allocation census.

Runs one workload and writes its bound ports to a ready file so the
out-of-process driver can reach it:

- ``FF_PROTO`` (``h1`` | ``h2`` | ``h3``) selects the wire. ``h1`` and
  ``h2`` are both served by the TCP reactor; the client chooses h1 or
  h2c prior knowledge.
- ``FF_STATIC_ROOT`` non-empty serves ``FileServer`` from that
  directory instead of the ``Hello, World!`` handler.
- ``FF_READY_FILE`` receives ``"<tcp_port> <udp_port>\\n"`` (the UDP
  port is ``0`` unless ``FF_PROTO=h3``).

The reactor runs one worker with the benchmark posture (idle and write
timeouts off, a high keep-alive request cap). Nothing here is specific
to counting: the allocator shim observes this process from outside, so
the server is an ordinary flare server.

``FF_CENSUS_SELFTEST=1`` runs a fixed allocation loop and exits; the
driver uses it to prove the preload shim sees calls before measuring.
"""

from std.os import getenv
from std.pathlib import Path

from flare.http import FnHandlerCT, HttpServer, Response, ServerConfig
from flare.http.fs import FileServer
from flare.http.request import Request
from flare.http.server import ok
from flare.net import SocketAddr
from flare.quic import QuicServerConfig


def _dynamic(req: Request) raises -> Response:
    return ok("Hello, World!")


comptime Dynamic = FnHandlerCT[_dynamic]


def _write_ready(path: String, tcp_port: Int, udp_port: Int) raises:
    if path.byte_length() > 0:
        Path(path).write_text(String(tcp_port) + " " + String(udp_port) + "\n")


def _selftest():
    """A known, fixed amount of heap work for the shim go/no-go."""
    var acc = 0
    for i in range(1000):
        var l = List[Int]()
        for j in range(8):
            l.append(i + j)
        var s = String("x")
        s += String(l[7])
        acc += len(l) + s.byte_length()
    print("alloc census selftest", acc)


def _h3_alpn() -> List[String]:
    var alpn = List[String]()
    alpn.append(String("h3"))
    return alpn^


def main() raises:
    if getenv("FF_CENSUS_SELFTEST", "0") == "1":
        _selftest()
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
        var udp_cfg = QuicServerConfig()
        udp_cfg.host = String("127.0.0.1")
        udp_cfg.port = UInt16(0)
        udp_cfg.rustls_config.cert_chain_pem = Path(
            getenv(
                "FF_TLS_CERT",
                "tests/tls/fixtures/rustls-quic-client/cert.pem",
            )
        ).read_text()
        udp_cfg.rustls_config.private_key_pem = Path(
            getenv(
                "FF_TLS_KEY",
                "tests/tls/fixtures/rustls-quic-client/key.pem",
            )
        ).read_text()
        udp_cfg.rustls_config.alpn_protocols = _h3_alpn()
        # Keep the connection alive across the measurement pause.
        udp_cfg.max_idle_timeout_ms = UInt64(300_000)
        var srv = HttpServer.bind_with_http3(
            SocketAddr.localhost(UInt16(0)), udp_cfg^, cfg^
        )
        _write_ready(
            ready,
            Int(srv.local_addr().port),
            Int(srv.local_http3_addr().port),
        )
        if use_files:
            srv.serve_http3(FileServer.new(static_root))
        else:
            srv.serve_http3(Dynamic())
        return

    var srv = HttpServer.bind(SocketAddr.localhost(UInt16(0)), cfg^)
    _write_ready(ready, Int(srv.local_addr().port), 0)
    if use_files:
        srv.serve(FileServer.new(static_root))
    else:
        srv.serve(Dynamic())
