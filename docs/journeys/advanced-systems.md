---
title: "Advanced: Multi-Protocol"
section: User Journeys
order: 2
summary: Build low-latency production gateways with inline runnable examples for PostgreSQL, Redis, TLS/mTLS and live cert reload, HTTP/2, HTTP/3 over QUIC, WS over H2/H3, unary gRPC, streaming proxies, ComptimeRouter, UDS sidecars, work stealing, and direct Reactor loops.
---

# Advanced persona: multi-protocol systems

This journey walks through Flare's high-throughput systems surface with complete Mojo snippets drawn from all 35 programs in `examples/advanced/`. One `Handler` stack serves HTTP/1.1, HTTP/2, HTTP/3 over QUIC, WebSocket, and unary gRPC on the same thread-per-core reactor.

![Unified multi-protocol dispatch on one handler](../diagrams/protocol-dispatch.excalidraw.svg)

## 1. Production server wiring, PostgreSQL, and Redis

![Thread-per-core reactor and non-blocking deferred I/O](../diagrams/reactor-deferred-flow.excalidraw.svg)

### Production middleware template

Stack `CatchPanic` -> `StructuredLogger` -> `RequestId` -> `Router` with a `/healthz` readiness route. `CatchPanic` stays on the outside so any handler error becomes a sanitized `500` with its `X-Request-Id` preserved in the JSON log line.

```mojo
from flare.http import (
    CatchPanic,
    HttpServer,
    Request,
    RequestId,
    Response,
    Router,
    StructuredLogger,
    ok,
)
from flare.net import SocketAddr

def healthz(req: Request) raises -> Response:
    return ok("ok\n")

def list_users(req: Request) raises -> Response:
    var resp = ok('{"users":[{"id":1,"name":"ada"}]}')
    resp.headers.set("Content-Type", "application/json")
    return resp^

def main() raises:
    var router = Router()
    router.get("/healthz", healthz)
    router.get("/users", list_users)

    var app = CatchPanic(StructuredLogger(RequestId(router^)))
    var srv = HttpServer.bind(SocketAddr.localhost(8080))
    srv.serve(app^, num_workers=4)
```

### Non-blocking PostgreSQL (`PgPool`) and Redis (`RedisPool`)

`flare.pg` speaks PostgreSQL protocol v3 natively with SCRAM-SHA-256 authentication, prepared statements, and automatic query pipelining (`PgConfig.pipeline_depth = 16` by default). Pair `PgPool` with `SharedCache` for cache-aside reads and write-invalidate updates, or use `RedisPool` for a shared cache across service replicas.

```mojo
from flare.pg import PgConfig, PgPool, PgStatement, PgParams
from flare.redis import RedisConfig, RedisPool
from flare.runtime import SharedCache

# Per-worker pipelined Postgres pool (default pipeline_depth = 16):
var pg_cfg = PgConfig(
    host="127.0.0.1",
    port=5432,
    user="postgres",
    password="secret",
    database="postgres",
    max_connections=8,
)
var pg_pool = PgPool(pg_cfg^)
var cache = SharedCache(max_entries=4096, max_bytes=4 << 20)

# Or a non-blocking Redis pool shared across service instances:
var redis_pool = RedisPool(RedisConfig(host="127.0.0.1", port=6379))
```

```bash
pixi run example-production-setup
pixi run example-unified-middleware
DATABASE_URL=postgres://postgres:secret@127.0.0.1:5432/postgres pixi run example-db-gateway
REDIS_ADDR=127.0.0.1:6379 pixi run example-redis-cache
```

## 2. TLS 1.3, mTLS, session tickets, and zero-downtime cert reload

TLS is a property of binding, not of your handler. `HttpServer.bind_tls` negotiates ALPN (`h2` or `http/1.1`) on the reactor using non-blocking memory BIOs, so every route (including chunked streaming responses) runs unchanged over TLS.

```mojo
from flare.http import HttpServer, Router
from flare.net import SocketAddr

var alpn = List[String]()
alpn.append("h2")
alpn.append("http/1.1")

var srv = HttpServer.bind_tls(
    SocketAddr.localhost(8443),
    cert_file="server.crt",
    key_file="server.key",
    alpn=alpn^,
)
srv.serve(router^, num_workers=4)
```

### Mutual TLS (mTLS) and live certificate rotation

Enable mTLS with `require_client_cert=True` and `client_ca_bundle`. Flare rejects `require_client_cert=True` without a CA bundle at construction time rather than silently skipping verification. Call `acceptor.reload()` to swap renewed certificates live without restarting workers.

```mojo
from flare.tls import TlsAcceptor, TlsServerConfig

var cfg = TlsServerConfig(
    cert_file="server.pem",
    key_file="server.key",
    require_client_cert=True,
    client_ca_bundle="client-ca.pem",
)
var acceptor = TlsAcceptor(cfg^)

# Triggered by a file watcher, timer, or SIGHUP handler:
acceptor.reload()
```

```bash
pixi run example-https
pixi run example-cert-reload
pixi run example-mtls
pixi run example-session-tickets
```

## 3. HTTP/2, h2c, and ALPN dispatch

`HttpServer` automatically peeks the HTTP/2 connection preface on cleartext sockets (h2c) and dispatches ALPN `h2` on TLS sockets, passing standard `Request` values straight to your `Router`. On the client side, `HttpClient(prefer_h2c=True)` speaks HTTP/2 cleartext through the same `.get()` / `.post()` methods.

```mojo
from flare.http import HttpClient, HttpServer, Request, Response, ok
from flare.net import SocketAddr
from flare.testing import fork_server, kill_forked_server

def route(req: Request) raises -> Response:
    if req.url == "/":
        return ok('{"hello":"h2"}')
    return Response(status=404, reason="Not Found")

def main() raises:
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var port = srv.local_addr().port
    var pid = fork_server(srv^, route)

    var base = "http://127.0.0.1:" + String(port)
    with HttpClient(prefer_h2c=True, base_url=base) as client:
        var resp = client.get("/")
        print("H2 GET / ->", resp.status, resp.text())

    kill_forked_server(pid)
```

```bash
pixi run example-http2-server-router
pixi run example-http2-client
pixi run example-h2c-client
pixi run example-http2
pixi run example-http2-config
pixi run example-alpn-dispatch-demo
```

## 4. HTTP/3 and QUIC v1

`HttpServer.bind_with_http3` binds both TCP and QUIC/UDP so the exact same `Handler` answers HTTP/1.1, HTTP/2, and HTTP/3 (85/85 `h3spec` conformance). `HttpClient(prefer_http3=True)` dials QUIC/HTTP/3 from the same client call site.

```mojo
from flare.http import HttpClient, HttpServer
from flare.net import IpAddr, SocketAddr
from flare.quic import QuicServerConfig

var tcp_addr = SocketAddr(IpAddr.localhost(), UInt16(8443))
var udp_cfg = QuicServerConfig()
udp_cfg.host = "127.0.0.1"
udp_cfg.port = UInt16(8443)
udp_cfg.rustls_config.cert_chain_pem = cert_pem^
udp_cfg.rustls_config.private_key_pem = key_pem^
var h3_alpn = List[String]()
h3_alpn.append("h3")
udp_cfg.rustls_config.alpn_protocols = h3_alpn^

var srv = HttpServer.bind_with_http3(tcp_addr, udp_cfg^)
```

Run the live HTTP/3 client/server demos plus the sans-I/O QUIC/HTTP/3 codec walkthroughs:

```bash
pixi run example-http3-server
pixi run example-http3-client
pixi run example-http3-server-walkthrough
pixi run example-h3-codec-demo
pixi run example-quic-codec-demo
pixi run example-quic-handler-dispatch
```

## 5. Unary gRPC over HTTP/2

Implement `GrpcUnary`, wrap it in `GrpcService` (which implements `flare.http.Handler`), and mount it directly on `HttpServer`. `grpc-status` and `grpc-message` ride in genuine HTTP/2 trailing `HEADERS`, and `GrpcClient` invokes `/package.Service/Method` over the same HTTP/2 transport.

```mojo
from std.collections.span import Span
from flare.grpc import (
    GrpcCallContext,
    GrpcClient,
    GrpcService,
    GrpcUnary,
    GrpcUnaryReply,
)
from flare.http import HttpServer
from flare.net import SocketAddr
from flare.testing import fork_server, kill_forked_server

@fieldwise_init
struct Greeter(Copyable, GrpcUnary):
    def serve_unary(
        mut self,
        ctx: GrpcCallContext,
        request_bytes: Span[UInt8, _],
    ) raises -> GrpcUnaryReply:
        var greeting = "hello, " + String(unsafe_from_utf8=request_bytes)
        return GrpcUnaryReply.ok(List[UInt8](greeting.as_bytes()))

def main() raises:
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var port = srv.local_addr().port
    var pid = fork_server(srv^, GrpcService(Greeter()))

    var ch = GrpcClient("http://127.0.0.1:" + String(port))
    var reply = ch.call("/demo.Greeter/SayHello", "flare".as_bytes())
    print("ok:", reply.is_ok(), "reply:", String(unsafe_from_utf8=Span[UInt8, _](reply.message)))

    kill_forked_server(pid)
```

```bash
pixi run example-grpc-unary-server
pixi run example-grpc-unary-demo
pixi run example-grpc-client-demo
```

## 6. WebSockets over HTTP/2 and HTTP/3 + `permessage-deflate`

Flare implements Extended CONNECT WebSockets over HTTP/2 (RFC 8441), WebSockets over HTTP/3 (RFC 9220 via `HttpServer.attach_ws_h3` and `WsOverH3Stream.open`), and RFC 7692 `permessage-deflate` compression.

```bash
pixi run example-ws-over-h2
pixi run example-ws-over-h3
pixi run example-ws-permessage-deflate
```

## 7. Streaming proxies, LLM SSE fronts, uploads, and client pooling

Stream multi-gigabyte bodies or live LLM token feeds with bounded memory and kernel-level backpressure (`StreamHandler` + `UpstreamChunkSource`), and reuse keep-alive connections across upstream calls via `HttpClient.with_pool()`.

```bash
pixi run example-streaming-proxy
pixi run example-openai-sse-front
pixi run example-http-stream-client
pixi run example-streaming-upload
pixi run example-client-pool
```

## 8. Compile-time routing, Unix sockets, work stealing, and raw reactor

### Compile-time `ComptimeRouter`

When your route table is known at compile time, `ComptimeRouter[ROUTES]` parses every pattern at compile time and unrolls route dispatch with zero runtime table lookups.

```mojo
from flare.http import ComptimeRoute, ComptimeRouter, Method, Request, Response, ok

def home(req: Request) raises -> Response:
    return ok("home")

def get_user(req: Request) raises -> Response:
    return ok("user=" + req.param("id"))

def files(req: Request) raises -> Response:
    return ok("files=" + req.param("*"))

comptime ROUTES: List[ComptimeRoute] = [
    ComptimeRoute(Method.GET, "/", home),
    ComptimeRoute(Method.GET, "/users/:id", get_user),
    ComptimeRoute(Method.GET, "/files/*", files),
]

var router = ComptimeRouter[ROUTES]()
var resp = router.serve(Request.test_get("/users/42"))
```

### Unix domain socket sidecar IPC

Skip TCP overhead and use filesystem permissions (`chmod 0600`) for local sidecar services via `UnixListener` and `UnixStream`.

```mojo
from flare.uds import UnixListener, UnixStream

var listener = UnixListener.bind("/tmp/flare_sidecar.sock")
var client = UnixStream.connect("/tmp/flare_sidecar.sock")
var server = listener.accept()

client.write_all("ping".as_bytes())
var buf = List[UInt8](length=16, fill=0)
var n = server.read(buf.unsafe_ptr(), 16)
print("received:", String(unsafe_from_utf8=buf[:n]))
```

```bash
pixi run example-comptime-router
pixi run example-uds-sidecar
pixi run example-work-stealing
pixi run example-reactor
```

## All 35 advanced examples

| Example | Command | Concept |
|---|---|---|
| [`production_setup.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/production_setup.mojo) | `pixi run example-production-setup` | Production server template |
| [`unified_middleware.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/unified_middleware.mojo) | `pixi run example-unified-middleware` | Control plane + streaming stack |
| [`db_gateway.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/db_gateway.mojo) | `pixi run example-db-gateway` | `PgPool` + `SharedCache` + `defer` |
| [`redis_cache.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/redis_cache.mojo) | `pixi run example-redis-cache` | `RedisPool` + `defer` |
| [`https_server.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/https_server.mojo) | `pixi run example-https` | TLS server + chunked streaming |
| [`cert_reload.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/cert_reload.mojo) | `pixi run example-cert-reload` | Zero-downtime TLS cert reload |
| [`mtls.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/mtls.mojo) | `pixi run example-mtls` | Mutual TLS client verification |
| [`session_tickets.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/session_tickets.mojo) | `pixi run example-session-tickets` | Opt-in TLS session tickets |
| [`http2.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http2.mojo) | `pixi run example-http2` | HTTP/2 driver + h2c detection |
| [`alpn_dispatch_demo.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/alpn_dispatch_demo.mojo) | `pixi run example-alpn-dispatch-demo` | ALPN protocol dispatch |
| [`http2_server_router.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http2_server_router.mojo) | `pixi run example-http2-server-router` | `Router` over HTTP/2 |
| [`http2_config.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http2_config.mojo) | `pixi run example-http2-config` | `Http2Config` SETTINGS |
| [`http2_client.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http2_client.mojo) | `pixi run example-http2-client` | `HttpClient(prefer_h2c=True)` |
| [`h2c_client.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/h2c_client.mojo) | `pixi run example-h2c-client` | RFC 7540 h2c Upgrade client |
| [`http3_server.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http3_server.mojo) | `pixi run example-http3-server` | One `Handler` across H1/H2/H3 |
| [`http3_client.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http3_client.mojo) | `pixi run example-http3-client` | `HttpClient(prefer_http3=True)` |
| [`http3_server_walkthrough.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http3_server_walkthrough.mojo) | `pixi run example-http3-server-walkthrough` | HTTP/3 driver lifecycle |
| [`h3_codec_demo.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/h3_codec_demo.mojo) | `pixi run example-h3-codec-demo` | HTTP/3 + QPACK byte codec |
| [`quic_codec_demo.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/quic_codec_demo.mojo) | `pixi run example-quic-codec-demo` | QUIC v1 sans-I/O codec |
| [`quic_handler_dispatch.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/quic_handler_dispatch.mojo) | `pixi run example-quic-handler-dispatch` | RFC 9000 frame dispatch |
| [`ws_over_h2.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/ws_over_h2.mojo) | `pixi run example-ws-over-h2` | RFC 8441 WS over HTTP/2 |
| [`ws_over_h3.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/ws_over_h3.mojo) | `pixi run example-ws-over-h3` | RFC 9220 WS over HTTP/3 |
| [`ws_permessage_deflate.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/ws_permessage_deflate.mojo) | `pixi run example-ws-permessage-deflate` | RFC 7692 WS compression |
| [`grpc_unary_server.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/grpc_unary_server.mojo) | `pixi run example-grpc-unary-server` | Reactor-mounted gRPC server |
| [`grpc_unary_demo.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/grpc_unary_demo.mojo) | `pixi run example-grpc-unary-demo` | gRPC wire adapter |
| [`grpc_client_demo.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/grpc_client_demo.mojo) | `pixi run example-grpc-client-demo` | Unary gRPC client |
| [`http_stream_client.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http_stream_client.mojo) | `pixi run example-http-stream-client` | Streamed response download |
| [`streaming_upload.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/streaming_upload.mojo) | `pixi run example-streaming-upload` | Streamed `ChunkSource` upload |
| [`client_pool.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/client_pool.mojo) | `pixi run example-client-pool` | `HttpClient.with_pool()` |
| [`streaming_proxy.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/streaming_proxy.mojo) | `pixi run example-streaming-proxy` | Backpressured streaming proxy |
| [`openai_sse_front.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/openai_sse_front.mojo) | `pixi run example-openai-sse-front` | Token-streaming SSE front-end |
| [`comptime_router.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/comptime_router.mojo) | `pixi run example-comptime-router` | Compile-time `ComptimeRouter` |
| [`uds_sidecar.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/uds_sidecar.mojo) | `pixi run example-uds-sidecar` | `UnixListener` / `UnixStream` |
| [`work_stealing.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/work_stealing.mojo) | `pixi run example-work-stealing` | Cross-worker `HandoffQueue` |
| [`reactor.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/reactor.mojo) | `pixi run example-reactor` | Direct `flare.runtime.Reactor` |

Want deeper internals, RFC matrices, or operational tuning? Continue to [Architecture](../architecture.md), [Cookbook](../cookbook.md), [Operations](../operations.md), and [Security](../security.md).
