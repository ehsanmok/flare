---
title: Cookbook
section: Architecture & Reference
order: 2
summary: End-to-end recipes for PostgreSQL gateways, Redis caches, streaming, and production middleware.
---

# Cookbook

Examples are organised under [`examples/`](https://github.com/ehsanmok/flare/tree/main/examples/) into three
tiers — **basic**, **intermediate**, and **advanced**. Each example
is a single self-contained file: clone, run, see what changes when
you tweak it. Every example is part of `pixi run tests` and runs on
CI, so they stay green with the code. Run any single example with
`pixi run example-<name>` (see [`pixi.toml`](https://github.com/ehsanmok/flare/blob/main/pixi.toml) for the
full task list).

## Imports and handler shapes

`flare.prelude` and the root `flare` package export the same list: `Request`, `Response`, `Router`, `HttpServer`, the `ok` / `ok_json` / `not_found` / ... builders, `Method` / `Status`, the `Handler` family, `SocketAddr`, the extractors, the stock middleware, sessions, and the TCP / TLS / Unix / WebSocket types. A symbol is on it if another exported symbol's signature names it, or if the examples need it. Wire-format codecs, runtime primitives and anything in a `_`-prefixed module keep their own import, for example `from flare.http2 import Http2Connection`. Code meant to last is better off naming the module it takes things from.

`srv.serve(r^)` accepts any `Handler`. Multi-worker (`num_workers=N`) needs a `Copyable` handler, since each worker gets its own `H.copy()`; `Router` qualifies because its routes sit behind an Arc-style refcount. `raises` on a handler is optional and tracks the body: drop it when the handler cannot fail, keep it when it parses input or does I/O (the server converts a raise to a sanitized 500). For stateful infallible handlers see [`HandlerInfallible`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/infallible_handler.mojo).

Free with every server: 404 on unknown paths, 405 with `Allow`, sanitized 4xx/5xx, peer-FIN cancellation, RFC 7230 size limits, per-worker `kqueue` / `epoll` (opt-in `io_uring`).

## Basic — networking primitives, hello-world HTTP, simple WS

The "first ten minutes with flare" surface. Plain functions, no
typed extractors, no middleware composition. If you're skimming to
see whether the framework feels right, start here.

| File | What it shows |
|---|---|
| [`addresses.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/addresses.mojo) | `IpAddr`, `SocketAddr`, v4 / v6 classification |
| [`dns_resolution.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/dns_resolution.mojo) | `resolve()`, `resolve_v4()`, `resolve_v6()`, numeric-IP passthrough |
| [`error_handling.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/error_handling.mojo) | typed error hierarchy and the context each error carries |
| [`tcp_echo.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/tcp_echo.mojo) | `TcpListener` + `TcpStream` round-trip, TCP options |
| [`udp.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/udp.mojo) | `UdpSocket.bind`, `send_to`, `recv_from`, `DatagramTooLarge`, `try_set_dont_fragment` |
| [`encoding.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/encoding.mojo) | gzip / deflate compress and decompress |
| [`tls.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/tls.mojo) | `TlsConfig`, `TlsStream.connect`, raw TLS handshake + GET |
| [`http_get.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/http_get.mojo) | `HttpClient` GET / POST / PUT / PATCH / DELETE / HEAD |
| [`websocket_echo.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/websocket_echo.mojo) | `WsClient` connect, send, receive |
| [`ergonomics.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/ergonomics.mojo) | high-level requests-style API (`BufReader`, `WsMessage`, `Auth`) |
| [`http_server.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/http_server.mojo) | `HttpServer` with routing, JSON responses, response helpers |
| [`router.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/router.mojo) | `Router` with path parameters, method dispatch, 404 / 405 |
| [`ws_server.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/ws_server.mojo) | `WsServer` handshake + frame loop |
| [`cookies.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/cookies.mojo) | `Cookie`, `CookieJar`, `parse_cookie_header`, `parse_set_cookie_header` |

## Intermediate — building a real app

Typed extractors, shared state, middleware composition, sessions,
forms, multipart uploads, content-encoding negotiation, CORS,
static files, Server-Sent Events. The next 30 minutes after the
basics.

| File | What it shows |
|---|---|
| [`extractors.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/extractors.mojo) | Typed extractors (`PathInt`, `QueryStr`, `HeaderStr`, ...), reflective `Extracted[H]` auto-injection, and `State[T]` registration-time injection alongside request extractors |
| [`typed_extractors.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/typed_extractors.mojo) | `OptionalPath{Int,Str,Float,Bool}` optional path params + `JsonAs[T: FromJson]` typed-body deserialization |
| [`state.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/state.mojo) | Shared application state via a captured wrapping `Handler` (a `Counters` snapshot tagged onto responses) -- the no-injection pattern; for injected state beside extractors see `State[T]` in `extractors.mojo` |
| [`middleware.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/middleware.mojo) | Middleware composition (outside-in): `RequestID` → `Logger` → `Timing` → `Recover` → `RequireAuth` → `Router` |
| [`middleware_stack.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/middleware_stack.mojo) | `Logger` + `RequestId` + `Compress` + `CatchPanic` chain |
| [`multicore.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/multicore.mojo) | `HttpServer.serve(..., num_workers=default_worker_count())` |
| [`shared_cache.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/shared_cache.mojo) | `SharedCache`: a TTL cache every worker shares (`put` / `get` / `invalidate`) |
| [`per_client_rate_limit.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/per_client_rate_limit.mojo) | `PerClientRateLimit`: a token bucket per client IP (or custom key), shared by every worker; `429` + `Retry-After` over the limit |
| [`static_response.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/static_response.mojo) | Pre-encoded `StaticResponse` + `HttpServer.serve_static` fast path |
| [`cancel.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/cancel.mojo) | `CancelHandler` polling `cancel.cancelled()` between expensive steps |
| [`drain.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/drain.mojo) | `HttpServer.drain(timeout_ms)` per-worker (caller wires SIGTERM today) |
| [`deferred_response.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/deferred_response.mojo) | Deferred response via `defer(p)` + `Pending`: park a request on a slow backend socket, keep serving, answer when it is readable; `defer(p, deadline_ms=N)` gives one route a shorter deadline (504); `release` runs exactly once |
| [`sse.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/sse.mojo) | Streaming response body via `ChunkSource` (Server-Sent Events shape) |
| [`response_from_body.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/response_from_body.mojo) | Opt-in `Response[B: Body]` ergonomics via `response_from_body` (buffered `InlineBody` + chunk-streamed `ChunkedBody` over a forked server) |
| [`request_cookies.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/request_cookies.mojo) | Reading inbound `Cookie:` headers + the `Cookies` extractor |
| [`forms.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/forms.mojo) | `application/x-www-form-urlencoded` parsing + the `Form` extractor |
| [`multipart_upload.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/multipart_upload.mojo) | `multipart/form-data` (file uploads) + the `Multipart` extractor |
| [`sessions.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/sessions.mojo) | Typed `Session[T]` over `CookieSessionStore` (HMAC-SHA256 signed) |
| [`http_ws_one_port.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/http_ws_one_port.mojo) | HTTP and WebSocket served by one `HttpServer` on one port, via `ServerConfig.ws` |
| [`cors.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/cors.mojo) | `Cors` permissive vs allowlist + preflight + credentials |
| [`static_files.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/static_files.mojo) | `FileServer` with HEAD + Range, symlink-confined path safety, opt-in precompressed `.br` / `.gz` siblings |
| [`openapi.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/openapi.mojo) | Derive an OpenAPI 3.1 document from a live `Router` with `spec_from_router` |
| [`brotli.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/brotli.mojo) | `compress_brotli` / `decompress_brotli` + `Compress` middleware emitting `br` |
| [`ok_json_typed.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/ok_json_typed.mojo) | Typed JSON request → typed JSON response via `ok_json_value` |
| [`infallible_handler.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/infallible_handler.mojo) | `HandlerInfallible` + `WithRaises` adapter for provably no-`raises` paths |
| [`trailers.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/trailers.mojo) | HTTP/1.1 trailer fields (gRPC-style status trailer): `Response.trailers`, `Trailer:` header, smuggling guard |
| [`multi_listener.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/multi_listener.mojo) | `HttpServer.bind(List[SocketAddr])` over multiple distinct addresses, single accept loop |
| [`reliability.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/reliability.mojo) | `Retry[Inner]` + `PostHocDeadline[Inner]` + `RetryPolicy` -- RFC 9110 §9.2.2 idempotent-method gate (GET / HEAD / PUT / DELETE / OPTIONS), opt-in exponential backoff with jitter (`backoff_base_ms` / `backoff_max_ms` / `backoff_jitter_ms`), post-hoc 504 wall-clock guard |
| [`http_cache.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/http_cache.mojo) | `Cache[Inner, S]` middleware over an `InMemoryCacheStore` -- RFC 9111 freshness check on `CacheEntry.is_fresh`, `Vary`-aware secondary key, conditional revalidation (`If-None-Match` / `If-Modified-Since` + 304 folding back into the cached entry) |
| [`template_inheritance.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/template_inheritance.mojo) | Single-level template inheritance: parent layout + child overrides via `{% block %}` / `{% extends %}` / `Template.render_extending` |
| [`template_records.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/template_records.mojo) | Record loops: `{% for f in rows %}` over `TemplateRecord`, named-field access (`{{ f.id }}`), escaped by default, `Template.render_into` into a caller-owned buffer |

## Advanced — comptime, low-level reactor, HTTP/2, mTLS, work-stealing

The Mojo-unique surfaces (compile-time route tables, direct
reactor primitives, `io_uring`), HTTP/2-specific dispatch, mTLS,
ACME-style cert reload, AF_UNIX sidecar IPC, multi-worker
handoff. Don't reach for these until the intermediate tier feels
natural.

| File | What it shows |
|---|---|
| [`comptime_router.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/comptime_router.mojo) | `ComptimeRouter[routes]` with comptime segment parsing and per-route dispatch unroll |
| [`reactor.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/reactor.mojo) | direct `flare.runtime.Reactor` usage for custom protocols |
| [`work_stealing.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/work_stealing.mojo) | `HandoffQueue` + `WorkerHandoffPool` + `FLARE_SOAK_WORKERS` knob |
| [`uds_sidecar.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/uds_sidecar.mojo) | `UnixListener` / `UnixStream` AF_UNIX sidecar IPC |
| [`db_gateway.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/db_gateway.mojo) | A Postgres-backed API: `defer(p)` handlers running `flare.pg` statements, a `SharedCache` read-through (`X-Cache: HIT` / `MISS`) and invalidate-after-UPDATE, on `WORKERS` workers. Needs a database; see [Postgres gateway](#postgres-gateway-deferred-handlers-and-a-shared-cache) |
| [`redis_cache.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/redis_cache.mojo) | A cache shared across instances: `defer(p)` handlers running `flare.redis` GET, SET with a TTL and DEL against one Redis. Needs a Redis; see [Redis](#redis-a-cache-shared-across-instances) |
| [`streaming_proxy.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/streaming_proxy.mojo) | streaming-proxy surface: `StreamHandler` + `attach_upstream(UpstreamChunkSource)` + `relay_upstream()` over `serve_streaming`, relaying a `FrameMux` backend with watermark backpressure, no fd, no `Span`, no per-connection table in front code |
| [`cert_reload.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/cert_reload.mojo) | `TlsAcceptor.reload()` for ACME / Let's Encrypt cert rotation without restart |
| [`mtls.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/mtls.mojo) | mTLS configuration + construction-time validation |
| [`session_tickets.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/session_tickets.mojo) | Session tickets: off on a certificate/key bind, opt-in through `TlsServerConfig(enable_session_tickets=True)`; the client captures the ticket and resumes on a second connection |
| [`https_server.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/https_server.mojo) | In-process HTTPS server: `HttpServer.bind_tls` + `serve` (reactor-multiplexed, ALPN-dispatched h1 or h2) with a buffered handler and a `stream_response` chunked body over `SSL_write` |
| [`http2.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http2.mojo) | `Http2Connection` driver, ALPN dispatch, h2c upgrade detection |
| [`http2_config.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http2_config.mojo) | `Http2Config` SETTINGS knobs + validation |
| [`http2_client.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http2_client.mojo) | `HttpClient(prefer_h2c=True)` GET + POST over h2c (cleartext HTTP/2 via prior knowledge) |
| [`http2_server_router.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http2_server_router.mojo) | Path-dispatching handler served over HTTP/2 via the unified `HttpServer.serve(handler)` (auto-dispatches HTTP/1.1 + HTTP/2 on the same port) |
| [`h2c_client.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/h2c_client.mojo) | HTTP/2 cleartext client via the `Upgrade: h2c` + `HTTP2-Settings` dance (RFC 7540 §3.2): first request flows over h1 then carries forward to h2 |
| [`client_pool.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/client_pool.mojo) | `HttpClient.with_pool` — keyed idle reuse, per-origin caps, stale-conn retry |
| [`ws_over_h2.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/ws_over_h2.mojo) | RFC 8441 WebSockets-over-HTTP/2 (Extended CONNECT + `:protocol=websocket`) |
| [`ws_over_h3.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/ws_over_h3.mojo) | RFC 9220 WebSockets-over-HTTP/3: `attach_ws_h3` server and `WsOverH3Stream` client over live QUIC |
| [`ws_permessage_deflate.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/ws_permessage_deflate.mojo) | RFC 7692 `permessage-deflate` extension: offer / negotiate / compress / decompress |
| [`alpn_dispatch_demo.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/alpn_dispatch_demo.mojo) | ALPN -> wire-protocol dispatcher decisions: h1 / h2c / h2 / h3, including RFC 7301 §3.2 server-preference negotiation |
| [`http3_server.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http3_server.mojo) | Serve the same `Handler` over HTTP/1.1 + HTTP/2 + HTTP/3 simultaneously: TCP listener for h1 / h2c / h2 alongside a UDP listener for h3 |
| [`http3_client.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http3_client.mojo) | `HttpClient(prefer_http3=True)` live HTTP/3 GET over QUIC: Alt-Svc discovery, happy-eyeballs race vs h2 / h1, transparent fallback |
| [`http3_server_walkthrough.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http3_server_walkthrough.mojo) | `Http3Connection` driver lifecycle walkthrough (pure state-machine surface; pairs with `http3_server.mojo`) |
| [`quic_codec_demo.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/quic_codec_demo.mojo) | QUIC varint / frame codec / transport params / state machine / congestion controller round-trips |
| [`h3_codec_demo.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/h3_codec_demo.mojo) | HTTP/3 codec round-trip without a QUIC stream: QPACK field sections + RFC 9114 §7 frame codec + request reader |
| [`quic_handler_dispatch.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/quic_handler_dispatch.mojo) | RFC 9000 §19 transport-frame dispatch via `FrameHandler` + `parse_frame_into` (per-type callbacks, no union carrier) |
| [`grpc_unary_server.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/grpc_unary_server.mojo) | Reactor-mounted gRPC unary server: a `GrpcService` served over the unified `HttpServer` H2 reactor, `grpc-status` in H2 trailers |
| [`grpc_unary_demo.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/grpc_unary_demo.mojo) | Sans-I/O gRPC unary adapter (no socket): LPM framing + metadata + status + `run_unary_call` orchestration |
| [`grpc_client_demo.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/grpc_client_demo.mojo) | `GrpcClient` unary RPC over the `HttpClient` HTTP/2 path (h2c), against a forked gRPC-speaking server |
| [`openai_sse_front.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/openai_sse_front.mojo) | OpenAI-shaped `chat.completion.chunk` SSE front relaying an upstream token stream over `UpstreamChunkSource` / `FrameMux` with watermark backpressure |
| [`unified_middleware.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/unified_middleware.mojo) | One `Logger(RequestId(Router))` middleware stack shared across both a `Handler` control plane and a `StreamHandler` streaming endpoint |
| [`production_setup.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/production_setup.mojo) | Production-shaped server: `RequestId` + `StructuredLogger` + `CatchPanic` + graceful shutdown + healthz |

---

## "I want to..." quick links

| Goal | Start here |
|---|---|
| Serve hello-world | [`http_server.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/http_server.mojo) |
| Add a route with a parameter | [`router.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/router.mojo) |
| Make HTTP requests | [`http_get.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/http_get.mojo) |
| Download a large body without buffering it | `HttpClient.get_streaming(url)` for `http://`, `get_streaming_tls(url)` for `https://`, then loop `read_chunk(n)` |
| Accept a chunked upload | Nothing to do -- `Transfer-Encoding: chunked` request bodies are decoded before `Handler.serve` sees them |
| Talk WebSocket | [`websocket_echo.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/websocket_echo.mojo) |
| Keep a UDP datagram on the wire as one packet | [`udp.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/udp.mojo) -- `try_set_dont_fragment()`; a dual-stack socket sets the IPv4 control too, so v4-mapped peers are covered |
| Use TLS as a client | [`tls.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/tls.mojo) |
| Terminate HTTPS in-process (h1 or h2 by ALPN, multi-worker) | [`https_server.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/https_server.mojo) |
| Manage cookies | [`cookies.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/cookies.mojo) |
| Pass typed inputs to a handler | [`extractors.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/extractors.mojo) |
| Share state across handlers | [`state.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/state.mojo) |
| Stack middleware | [`middleware.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/middleware.mojo) |
| Stack `Logger` / `RequestId` / `Compress` / `CatchPanic` | [`middleware_stack.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/middleware_stack.mojo) |
| Scale to all cores | [`multicore.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/multicore.mojo) |
| Cache data once for every worker | [`shared_cache.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/shared_cache.mojo) |
| Skip the parser entirely | [`static_response.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/static_response.mojo) |
| Detect mid-handler client disconnect | [`cancel.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/cancel.mojo) |
| Drain on SIGTERM | [`drain.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/drain.mojo) |
| Wait on a database / upstream / cache without blocking the worker | [`deferred_response.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/deferred_response.mojo) -- return `defer(p)`; the worker re-polls `p` when its fd is readable. Give one route a tighter deadline than `handler_timeout_ms` with `defer(p, deadline_ms=N)` |
| Query PostgreSQL without blocking the worker | [`db_gateway.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/db_gateway.mojo) and [PostgreSQL client](features.md#postgresql-client) -- `flare.pg` `PgPool` + `PgCall` inside a `defer(p)` handler |
| Cache Postgres rows for every worker and drop them on write | [`db_gateway.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/db_gateway.mojo) -- see [Postgres gateway](#postgres-gateway-deferred-handlers-and-a-shared-cache) |
| Share a cache across processes or machines (Redis) | [`redis_cache.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/redis_cache.mojo) -- `flare.redis` `RedisPool` + `RedisCall` inside a `defer(p)` handler; see [Redis](#redis-a-cache-shared-across-instances) |
| Stream a response body / SSE | [`sse.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/sse.mojo) |
| Read inbound cookies | [`request_cookies.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/request_cookies.mojo) |
| Parse a form POST | [`forms.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/forms.mojo) |
| Accept file uploads | [`multipart_upload.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/multipart_upload.mojo) |
| Use signed-cookie sessions | [`sessions.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/sessions.mojo) |
| Configure CORS | [`cors.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/cors.mojo) |
| Serve static files (with `Range`, precompressed `.br` / `.gz` siblings, or symlink-confined roots) | [`static_files.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/static_files.mojo) |
| Publish an OpenAPI spec for my routes | [`openapi.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/openapi.mojo) -- `spec_from_router(router, title, version)` then `emit_openapi_json`; body schemas are hand-written, the router cannot supply them |
| Send `Content-Encoding: br` | [`brotli.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/brotli.mojo) |
| Return a typed JSON response | [`ok_json_typed.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/ok_json_typed.mojo) |
| Use a no-`raises` handler | [`infallible_handler.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/infallible_handler.mojo) |
| Compile-time route table | [`comptime_router.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/comptime_router.mojo) |
| Drive the reactor directly | [`reactor.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/reactor.mojo) |
| Reload a TLS cert without restart | [`cert_reload.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/cert_reload.mojo) |
| Configure mTLS | [`mtls.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/mtls.mojo) |
| Resume TLS sessions (opt-in) | [`session_tickets.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/session_tickets.mojo) -- server tickets are off by default; opt in with `TlsServerConfig(enable_session_tickets=True)` and resume with `TlsStream.connect_resumed` |
| Drive HTTP/2 directly | [`http2.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http2.mojo) |
| Tune HTTP/2 SETTINGS | [`http2_config.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http2_config.mojo) |
| Make HTTP/2 client requests (h2c via prior knowledge; `https://` auto-negotiates h2 vs h1.1 via ALPN) | [`http2_client.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http2_client.mojo) |
| Serve HTTP/1.1 + HTTP/2 from one port | [`http2_server_router.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http2_server_router.mojo) |
| Serve HTTP and WebSocket from one port | [`http_ws_one_port.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/http_ws_one_port.mojo) -- set `ServerConfig.ws = WsUpgrade(ws_fn)`, or `WsUpgrade(ws_fn, offload=True)` to give each socket its own thread |
| Bound a slow or silent peer on the client | `HttpClient.with_read_timeout(ms)` arms `SO_RCVTIMEO` for each read; the `timeout_ms` constructor argument bounds the connect and, on `https://`, the TLS handshake. There is no whole-request deadline yet |
| Stream a response too large to buffer | [`http_stream_client.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http_stream_client.mojo) -- `get_streaming(url)` on either scheme, then loop `read_chunk(n)` until it returns empty |
| Upload a body too large to buffer | [`streaming_upload.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/streaming_upload.mojo) -- `send_chunked` from a `ChunkSource`; pass `body_size` when the length is known |
| AF_UNIX sidecar IPC | [`uds_sidecar.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/uds_sidecar.mojo) |
| Proxy an external producer's stream with end-to-end backpressure | [`streaming_proxy.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/streaming_proxy.mojo) |
| Even out skewed-keepalive load | [`work_stealing.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/work_stealing.mojo) |
| Tune keep-alive / idle timeouts | `ServerConfig.idle_timeout_ms` and `max_keepalive_requests`; a busy keep-alive connection keeps one timer-wheel entry across requests (see [Configuration knobs](features.md#configuration-knobs)) |
| Measure allocator calls per request or memory per idle connection | `pixi run --environment bench bench-alloc-census` / `bench-conn-memory` -- see [Allocation census and held-connection memory](benchmark.md#allocation-census-and-held-connection-memory) |
| Emit gRPC-style HTTP/1.1 trailers | [`trailers.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/trailers.mojo) |
| Bind a single worker on multiple addresses | [`multi_listener.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/multi_listener.mojo) |
| Speak h2c via the `Upgrade` dance from a client | [`h2c_client.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/h2c_client.mojo) |
| Reuse h1.1 connections via `HttpClient.with_pool` | [`client_pool.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/client_pool.mojo) |
| Tunnel WebSockets over HTTP/2 (RFC 8441) | [`ws_over_h2.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/ws_over_h2.mojo) |
| Tunnel WebSockets over HTTP/3 (RFC 9220) | [`ws_over_h3.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/ws_over_h3.mojo) |
| Compress WebSocket payloads with `permessage-deflate` | [`ws_permessage_deflate.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/ws_permessage_deflate.mojo) |
| Stand up a production-shaped server (RequestId + structured logs + graceful shutdown + healthz) | [`production_setup.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/production_setup.mojo) |
| Reuse markup via template inheritance (`{% block %}` / `{% extends %}`) | [`template_inheritance.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/template_inheritance.mojo) |
| Loop over record rows and read named fields in a template | [`template_records.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/template_records.mojo) |
| Retry idempotent requests + bound handler latency | [`reliability.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/reliability.mojo) |
| Cache GET responses with RFC 9111 freshness + revalidation | [`http_cache.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/http_cache.mojo) |
| Route inbound TLS connections to h1 / h2 / h3 by ALPN | [`alpn_dispatch_demo.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/alpn_dispatch_demo.mojo) |
| Serve HTTP/3 alongside HTTP/1.1 + HTTP/2 on the same Handler | [`http3_server.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http3_server.mojo) |
| Pick the WebSocket carrier wire by negotiated ALPN | `flare.ws.WsAutoClient` + `flare.ws.decide_wire` (`tests/ws/test_ws_autoclient.mojo`) |

## Postgres gateway: deferred handlers and a shared cache

[`db_gateway.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/db_gateway.mojo) puts the three
pieces together: a [deferred response](features.md#deferred-responses) (`defer(p)` with a
`Pending`) lets a handler wait for Postgres without blocking its worker,
[`flare.pg`](features.md#postgresql-client) runs the statements, and a `SharedCache` keeps rows
that every worker can serve. It is the cache-aside pattern:

- `GET /items/{id}`: a cache hit answers at once with `X-Cache: HIT`. A
  miss defers, runs `SELECT ... WHERE id = $1`, caches the rendered row
  for 10 s and answers `X-Cache: MISS`. A missing row is 404 and is not
  cached.
- `POST` or `PUT /items/{id}` with `{"price": N}`: the body is checked
  first, and anything but exactly that shape is 400 before the cache or
  the database is touched. Then the handler defers
  `UPDATE items SET price = $1 WHERE id = $2` and invalidates the key
  **only after the UPDATE succeeded**, so the next GET is a MISS that
  reads the new price. If the server rejects the UPDATE (a constraint,
  say), the cache is left alone and the client gets an empty 500. No
  database text reaches the client on any path.
- The pool config sets `idle_timeout_ms` and `max_lifetime_ms`, so idle backends go back to the server and every connection re-authenticates periodically ([features.md](features.md#idle-timeout-and-max-lifetime)).
- Ids and prices are bound as parameters, never spliced into SQL, and
  are checked to fit a Postgres `integer` first, so an out-of-range
  value is a 400 rather than a database error.

Start Postgres 18 (the image stores passwords as SCRAM-SHA-256, which is
what `flare.pg` speaks):

```bash
docker run -d --name flare-pg -p 127.0.0.1:5432:5432 -e POSTGRES_PASSWORD=secret postgres:18
```

Seed it, with `docker exec -i flare-pg psql -U postgres -v ON_ERROR_STOP=1`
and this SQL on stdin:

```sql
CREATE TABLE items (id integer PRIMARY KEY, name text NOT NULL, price integer NOT NULL);
INSERT INTO items VALUES (1, 'widget', 1000), (2, 'gadget', 2500);
```

Run the example and try it:

```bash
DATABASE_URL=postgres://postgres:secret@127.0.0.1:5432/postgres WORKERS=4 pixi run example-db-gateway
curl -i http://127.0.0.1:8080/items/1                            # X-Cache: MISS
curl -i http://127.0.0.1:8080/items/1                            # X-Cache: HIT
curl -i -X POST -d '{"price": 1250}' http://127.0.0.1:8080/items/1   # 204
curl -i http://127.0.0.1:8080/items/1                            # X-Cache: MISS, "price":1250
```

`DATABASE_URL` takes `postgres://USER:PASSWORD@HOST:PORT/DATABASE`. HOST
is a host name, an IPv4 address or a bracketed IPv6 address
(`[::1]:5432`); a name is looked up off the worker for every new
connection, so a database that moves is found again without a restart
([features.md](features.md#host-names)). There is no percent-encoding. `PORT` defaults to 8080 and `WORKERS` to 4.
`PG_ALLOW_TRUST=1` also accepts a server that asks for no password
(`trust`), for a local database only; see
[features.md](features.md#passwordless-servers-allow_trust). Without
`DATABASE_URL` the example prints a hint and exits, which is what
`pixi run examples` sees. In production connect as a role that has only
`SELECT, UPDATE` on `items`, not as `postgres`.

The read path, cut down to fit here (it builds as it stands):

```mojo
from flare.prelude import *
from flare.http.deferred import Park, Pending, Poll, defer
from flare.pg import PgCall, PgConfig, PgPool, PgParams, PgStatement
from flare.runtime import SharedCache


def _id(s: StringSlice) -> Optional[Int]:
    """1..9 digits: always fits a Postgres integer."""
    var b = s.as_bytes()
    if len(b) == 0 or len(b) > 9:
        return None
    var v = 0
    for c in b:
        if c < UInt8(ord("0")) or c > UInt8(ord("9")):
            return None
        v = v * 10 + Int(c - UInt8(ord("0")))
    return v


struct CachedRead(Pending):
    """A miss: read the row, cache it for 10 s, answer MISS."""

    var call: PgCall
    var cache: SharedCache
    var key: String

    def __init__(out self, var call: PgCall, cache: SharedCache, key: String):
        self.call = call^
        self.cache = cache.copy()
        self.key = key

    def poll(mut self, mut park: Park) raises -> Poll:
        if not self.call.poll(park):  # a PgError becomes a sanitized 500
            return self.call.wait()
        var res = self.call.take_result()
        if res.rows() == 0:
            return Poll.ready(Response(status=404, reason="Not Found"))
        var body = List[UInt8](String(res.int(0, 0)).as_bytes())
        _ = self.cache.put(self.key, body, 10_000)
        var resp = Response(status=200, reason="OK", body=body^)
        resp.headers.set("X-Cache", "MISS")
        return Poll.ready(resp^)

    def release(mut self, reason: Int):
        pass  # dropping `call` returns or closes its connection


@fieldwise_init
struct Prices(Copyable, Handler):
    var pool: PgPool
    var select: PgStatement
    var cache: SharedCache

    def serve(self, req: Request) raises -> Response:
        if not req.url.startswith("/items/"):
            return Response(status=404, reason="Not Found")
        var id = _id(req.url[byte=7:])
        if not id:
            return Response(status=400, reason="Bad Request")
        var key = String("item:", id.value())
        var body = List[UInt8]()
        if self.cache.get(key, body):
            var resp = Response(status=200, reason="OK", body=body^)
            resp.headers.set("X-Cache", "HIT")
            return resp^
        var p = PgParams()
        p.add(id.value())
        return defer(CachedRead(self.pool.call(self.select, p^), self.cache, key))


def main() raises:
    var pool = PgPool(PgConfig(
        addr=SocketAddr.localhost(5432),
        user="postgres",
        password="secret",
        database="postgres",
    ))
    var select = pool.prepare("SELECT price FROM items WHERE id = $1")
    var cache = SharedCache(max_entries=10_000, max_bytes=8 << 20)
    var srv = HttpServer.bind(SocketAddr.localhost(8080))
    srv.serve(Prices(pool^, select, cache^), num_workers=4)
```

The write path is in the example (`WriteItem`). Two things it gets right
that are easy to get wrong:

- **Invalidate, do not write through.** A write handler that puts its
  own row in the cache needs the whole row (the UPDATE only knows the
  price), and two concurrent writes can put their rows in the opposite
  order to their commits. Dropping the key after the UPDATE lets the
  next read fetch whatever is committed.
- **Invalidate only after success.** A failed write (rejected by the
  server, database down, pool full) changed nothing, so the cached row
  stays correct and keeps taking load off the database.

What invalidation does not cover, and the TTL bounds. A GET that missed
and read the old row just before an UPDATE can put that row back after
the invalidate. An UPDATE whose request ended before its result (the
client left, the deadline passed, the connection was lost) may still
commit with no invalidate, since flare sends no cancel request. In both
cases the old row is served until its TTL (10 s in the example) runs
out. Keep the TTL as short as the data needs; a stricter scheme needs a
per-key version check.

## Redis: a cache shared across instances

`SharedCache` is shared by the workers of one process. When several
flare processes (or machines) must see the same entries, and a delete
issued by one must be a miss for all, keep them in Redis with
`flare.redis`. [`redis_cache.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/redis_cache.mojo)
is the whole app: `PUT /cache/{key}?ttl_ms=N`, `GET` and `DELETE`.

```bash
docker run -d --name flare-redis -p 127.0.0.1:6379:6379 redis:7-alpine
REDIS_ADDR=127.0.0.1:6379 PORT=8080 pixi run example-redis-cache
REDIS_ADDR=127.0.0.1:6379 PORT=8081 pixi run example-redis-cache   # a second instance
curl -i -X PUT -d hello 'http://127.0.0.1:8080/cache/k?ttl_ms=60000'   # 204
curl -i http://127.0.0.1:8081/cache/k                                   # 200 hello
curl -i -X DELETE http://127.0.0.1:8080/cache/k                         # 204
curl -i http://127.0.0.1:8081/cache/k                                   # 404
```

The shape is the same as a Postgres call: build the pool once, give each
handler a copy, and return `defer(p)` with a `Pending` that owns the
call.

```mojo
from flare.http import HttpServer, Request, Response, Router, not_found, ok
from flare.http.deferred import Park, Pending, Poll, defer
from flare.http.handler import Handler
from flare.net import SocketAddr
from flare.redis import RedisCall, RedisConfig, RedisErrorKind, RedisPool


struct CacheGet(Pending):
    var call: RedisCall

    def __init__(out self, var call: RedisCall):
        self.call = call^

    def poll(mut self, mut park: Park) raises -> Poll:
        var done = False
        var kind = 0
        try:
            done = self.call.poll(park)
        except e:
            kind = e.kind
        if kind == RedisErrorKind.PROTOCOL:
            return Poll.ready(Response(status=502, reason="Bad Gateway"))
        if kind != 0:
            return Poll.ready(Response(status=503, reason="Service Unavailable"))
        if not done:
            return self.call.wait()
        var reply = self.call.take_reply()
        if reply.is_nil():
            return Poll.ready(not_found())
        return Poll.ready(ok(String(reply.text())))

    def release(mut self, reason: Int):
        pass  # dropping `call` returns or closes its connection, once


@fieldwise_init
struct Cache(Copyable, Handler):
    var pool: RedisPool

    def serve(self, req: Request) raises -> Response:
        return defer(CacheGet(self.pool.get(req.param("key"))))


def main() raises:
    var pool = RedisPool(RedisConfig(
        addr=SocketAddr.parse("127.0.0.1:6379"),
        password="secret",          # empty: no AUTH is sent
        max_connections=4,          # per worker
        max_reply_bytes=64 * 1024,  # also caps the value of a SET
    ))
    var r = Router()
    r.get("/cache/:key", Cache(pool^))
    var srv = HttpServer.bind(SocketAddr.localhost(8080))
    srv.serve(r^, num_workers=4)
```

`pool.set(key, value, px_ms=500)` (or `ex_s=60`) and `pool.delete(key)`
return a `RedisCall` the same way; after `poll` returns True,
`take_reply()` gives a `RedisReply` with `is_nil()`, `bytes()`, `text()`
and, for DEL, `deleted()`.

What to know before relying on it:

- **Errors are kinds, not text.** `poll` raises `RedisError`; branch on
  `kind`. `UNAVAILABLE` (Redis down, pool wait refused or expired) and
  `LIMIT` are a 503, `PROTOCOL` a 502. `SERVER` (Redis answered the
  command with an error; `code` holds its first word, such as `OOM`)
  keeps the connection. An error you let escape `Pending.poll` becomes
  flare's bodiless 500. `message` is a fixed flare string for logs and
  never holds a key, a value or the password.
- **Every reply is bounded.** A value larger than `max_reply_bytes` is
  refused from its header; a reply that is malformed, cut short or not
  what the command returns closes the connection instead of returning
  it to the pool.
- **A released request releases its call once.** When the peer goes
  away, the deadline passes or the server drains, dropping the
  `RedisCall` closes a connection that had a command in flight (a late
  reply can never answer another request) and gives up a place in the
  queue. A SET or DEL already sent may still have been applied.
- **TLS is all or nothing.** `RedisConfig(tls=TlsConfig(ca_bundle=...,
  server_name="cache.internal"))` verifies the server before AUTH is
  sent and never falls back to plaintext. Without `tls`, the password,
  keys and values cross the network in clear: fine on loopback, not
  across hosts.
- **Keep `handler_timeout_ms` on.** It is the bound on connect, TLS,
  AUTH and a slow reply; `max_wait_ms` bounds only the wait for a free
  connection.

## Reading data from a `Request`

flare exposes inbound request data through a layered surface — the
right shape depends on whether you want a plain field, a parsed
primitive, or a typed struct populated by the request as a whole.
The table below is the canonical reference; pick the cheapest shape
that gets you the value you need.

| Shape | What you get | Example | When to reach for it |
|---|---|---|---|
| **Plain field access** | The raw string / bytes / list / `HeaderMap` directly off `Request` | `req.method`, `req.url`, `req.body`, `req.headers`, `req.peer`, `req.version` | You want the wire-level value as the parser saw it. No copying, no extraction. |
| **Path params** | Value matched by a Router path segment (`:name`) | `req.param("id") raises -> String`, `req.has_param`, `req.params_mut()["id"] = ...` | The URL path itself carries the value. `param` raises if the segment didn't match (use `has_param` to peek). |
| **Query params** | Single value from the URL's query string | `req.query_param("k") -> String` (returns `""` if missing), `req.has_query_param` | Querystring `?k=v` style data; return-value-on-miss makes one-line reads natural. |
| **Cookies** | Inbound `Cookie` header parsed into name/value pairs | `req.cookies() -> CookieJar`, `req.cookie("name") -> String` (returns `""` if missing), `req.has_cookie` | Inspecting an inbound `Cookie` header directly. For typed extraction prefer the `Cookies` extractor. |
| **Body decoding** | Body interpreted as text / JSON / raw bytes | `req.text() -> String`, `req.json() raises -> json.Value`, `req.body: List[UInt8]` | Reading the body opportunistically inside a handler without an extractor. |
| **`*.extract(req)` extractors** | Typed value from the body or a header set | `Form.extract(req) -> Form`, `Multipart.extract(req) -> MultipartForm`, `Cookies.extract(req) -> Cookies` | Hand-written extractor pipeline; reach for this when the auto-injection adapter is overkill but you still want typed parsing. |
| **Comptime-keyed extractors** | Single typed primitive keyed at compile time | `PathInt["id"]`, `QueryStr["q"]`, `OptionalQueryInt["page"]`, `HeaderStr["Authorization"]`, `Json[T]` | Building blocks for the auto-injection shape (next row); each one is a `Defaultable` struct with a `value` field. |
| **`Extracted[H]` auto-injection** | A handler struct whose fields are the extractor set; the adapter walks the field list per request and populates each | `r.get("/users/:id", Extracted[GetUser]())` where `GetUser(HandlerExtractor)` declares `id: PathInt["id"]` etc. | Production handler shape: declarative, typed, monomorphised. The adapter raises 400 with the parser error on extractor failure; `serve` raises propagate to 500. |

Examples that exercise each shape, in order: the [`router.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/router.mojo)
example covers plain field + path param shapes; [`request_cookies.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/request_cookies.mojo)
walks the cookie surface; [`forms.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/forms.mojo)
and [`multipart_upload.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/multipart_upload.mojo)
use the `*.extract(req)` extractors; [`extractors.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/extractors.mojo)
and [`ok_json_typed.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/ok_json_typed.mojo)
show comptime-keyed extractors and the `Extracted[H]` auto-injection
adapter.
