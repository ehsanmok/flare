---
title: Examples Gallery (81)
section: Examples
order: 0
summary: Complete index of all 81 runnable Mojo examples in examples/basic, examples/intermediate, and examples/advanced with one-line pixi run commands.
---

# Examples gallery

Every example in `examples/` is a standalone Mojo program with a matching `pixi run` task in `pixi.toml`. Most examples run self-contained on loopback or in-process and exit cleanly; `db_gateway` and `redis_cache` print setup hints and exit `0` when `DATABASE_URL` or `REDIS_ADDR` is unset.

For guided explanations of how these pieces fit together, follow the persona journeys:

- [Basic persona: Web APIs and sockets](../journeys/basic-web-apis.md) (15 examples)
- [Intermediate persona: Production services](../journeys/intermediate-services.md) (31 examples)
- [Advanced persona: Multi-protocol systems](../journeys/advanced-systems.md) (35 examples)

## Basic examples (15)

| File | Command | What it demonstrates |
|---|---|---|
| `examples/basic/addresses.mojo` | `pixi run example-addresses` | IPv4, IPv6, and `SocketAddr` parsing and formatting |
| `examples/basic/cookies.mojo` | `pixi run example-cookies` | `Cookie`, `CookieJar`, and `Set-Cookie` parsing |
| `examples/basic/dns_resolution.mojo` | `pixi run example-dns` | Hostname to IP resolution via `flare.dns` |
| `examples/basic/encoding.mojo` | `pixi run example-encoding` | HTTP `gzip` and `deflate` compression and decompression |
| `examples/basic/ergonomics.mojo` | `pixi run example-ergonomics` | High-level `flare.prelude` request and response helpers |
| `examples/basic/error_handling.mojo` | `pixi run example-errors` | Structured network error handling |
| `examples/basic/http_get.mojo` | `pixi run example-http` | `HttpClient` `GET`, `POST`, `PUT`, `PATCH`, `DELETE` |
| `examples/basic/http_server.mojo` | `pixi run example-http-server` | End-to-end `HttpServer` loopback driven by `HttpClient` |
| `examples/basic/router.mojo` | `pixi run example-router` | `Router` path parameters, method dispatch, `404`/`405` |
| `examples/basic/tcp_echo.mojo` | `pixi run example-tcp` | `TcpListener` and `TcpStream` echo round-trip |
| `examples/basic/tls.mojo` | `pixi run example-tls` | Verified TLS 1.3 client with `TlsStream` |
| `examples/basic/udp.mojo` | `pixi run example-udp` | `UdpSocket` datagram send and receive |
| `examples/basic/websocket_echo.mojo` | `pixi run example-ws` | RFC 6455 WebSocket echo client |
| `examples/basic/websocket_echo_server.mojo` | `pixi run example-websocket-echo-server` | Multi-connection WebSocket echo server (Autobahn target) |
| `examples/basic/ws_server.mojo` | `pixi run example-ws-server` | `WsServer` loopback server |

## Intermediate examples (31)

| File | Command | What it demonstrates |
|---|---|---|
| `examples/intermediate/brotli.mojo` | `pixi run example-brotli` | `compress_brotli` and `Compress(..., enable_brotli=True)` |
| `examples/intermediate/cancel.mojo` | `pixi run example-cancel` | Cooperative cancellation with `Cancel`, `CancelHandler`, `WithCancel` |
| `examples/intermediate/cors.mojo` | `pixi run example-cors` | `Cors` origin allowlist and `OPTIONS` preflight middleware |
| `examples/intermediate/deferred_response.mojo` | `pixi run example-deferred-response` | Non-blocking `defer(p)` on a slow backend socket |
| `examples/intermediate/drain.mojo` | `pixi run example-drain` | Graceful `HttpServer.drain` with `ShutdownReport` |
| `examples/intermediate/extractors.mojo` | `pixi run example-extractors` | Typed request extractors with `Extracted[H]` |
| `examples/intermediate/forms.mojo` | `pixi run example-forms` | `application/x-www-form-urlencoded` form parsing |
| `examples/intermediate/http_cache.mojo` | `pixi run example-http-cache` | RFC 9111 `Cache` middleware composed with `Logger` |
| `examples/intermediate/http_ws_one_port.mojo` | `pixi run example-http-ws-one-port` | HTTP routes and WebSocket upgrades on one port |
| `examples/intermediate/infallible_handler.mojo` | `pixi run example-infallible-handler` | `HandlerInfallible` vs raising `Handler` |
| `examples/intermediate/middleware.mojo` | `pixi run example-middleware` | Custom `Logger` and `Auth` middleware wrapping `Router` |
| `examples/intermediate/middleware_stack.mojo` | `pixi run example-middleware-stack` | `CatchPanic`, `Logger`, `RequestId`, and `Compress` stack |
| `examples/intermediate/multi_listener.mojo` | `pixi run example-multi-listener` | Binding multiple `SocketAddr` ports in one process |
| `examples/intermediate/multicore.mojo` | `pixi run example-multicore` | Thread-per-core `HttpServer.serve(..., num_workers=N)` |
| `examples/intermediate/multipart_upload.mojo` | `pixi run example-multipart-upload` | RFC 7578 `multipart/form-data` file and field uploads |
| `examples/intermediate/ok_json_typed.mojo` | `pixi run example-ok-json-typed` | Typed `json.Value` request to `ok_json_value` response |
| `examples/intermediate/openapi.mojo` | `pixi run example-openapi` | Generating and serving OpenAPI 3.1 from a `Router` |
| `examples/intermediate/per_client_rate_limit.mojo` | `pixi run example-per-client-rate-limit` | Cross-worker `PerClientRateLimit` token buckets |
| `examples/intermediate/reliability.mojo` | `pixi run example-reliability` | `Retry`, `PostHocDeadline`, and `RateLimit` middleware |
| `examples/intermediate/request_cookies.mojo` | `pixi run example-request-cookies` | Reading request cookies and setting response cookies |
| `examples/intermediate/response_from_body.mojo` | `pixi run example-response-from-body` | Buffered and streamed `Response[B: Body]` ergonomics |
| `examples/intermediate/sessions.mojo` | `pixi run example-sessions` | HMAC-SHA256 signed cookies and typed sessions |
| `examples/intermediate/shared_cache.mojo` | `pixi run example-shared-cache` | Cross-worker TTL cache with `flare.runtime.SharedCache` |
| `examples/intermediate/sse.mojo` | `pixi run example-sse` | Server-Sent Events streaming via `ChunkSource` |
| `examples/intermediate/state.mojo` | `pixi run example-state` | Shared handler state via struct fields |
| `examples/intermediate/static_files.mojo` | `pixi run example-static-files` | `FileServer` with `HEAD`, `ETag`, and `Range` support |
| `examples/intermediate/static_response.mojo` | `pixi run example-static-response` | Pre-encoded literal responses with `serve_static` |
| `examples/intermediate/template_inheritance.mojo` | `pixi run example-template-inheritance` | HTML template layouts via `{% extends %}` and `{% block %}` |
| `examples/intermediate/template_records.mojo` | `pixi run example-template-records` | Record loops, field access, and `render_into` |
| `examples/intermediate/trailers.mojo` | `pixi run example-trailers` | HTTP/1.1 chunked trailer fields |
| `examples/intermediate/typed_extractors.mojo` | `pixi run example-typed-extractors` | `OptionalPath*` and `JsonAs[T]` typed struct extraction |

## Advanced examples (35)

| File | Command | What it demonstrates |
|---|---|---|
| `examples/advanced/alpn_dispatch_demo.mojo` | `pixi run example-alpn-dispatch-demo` | ALPN protocol dispatch across `h2` and `http/1.1` |
| `examples/advanced/cert_reload.mojo` | `pixi run example-cert-reload` | Zero-downtime TLS certificate hot-reload |
| `examples/advanced/client_pool.mojo` | `pixi run example-client-pool` | `HttpClient.with_pool()` idle keep-alive connection reuse |
| `examples/advanced/comptime_router.mojo` | `pixi run example-comptime-router` | Compile-time route dispatch with `ComptimeRouter` |
| `examples/advanced/db_gateway.mojo` | `pixi run example-db-gateway` | Non-blocking `flare.pg` `PgPool` + `SharedCache` gateway |
| `examples/advanced/grpc_client_demo.mojo` | `pixi run example-grpc-client-demo` | Unary gRPC client over h2c |
| `examples/advanced/grpc_unary_demo.mojo` | `pixi run example-grpc-unary-demo` | Unary gRPC wire adapter over HTTP/2 |
| `examples/advanced/grpc_unary_server.mojo` | `pixi run example-grpc-unary-server` | Reactor-mounted `GrpcService` on `HttpServer` |
| `examples/advanced/h2c_client.mojo` | `pixi run example-h2c-client` | HTTP/2 cleartext via RFC 7540 `Upgrade: h2c` |
| `examples/advanced/h3_codec_demo.mojo` | `pixi run example-h3-codec-demo` | HTTP/3 frame and QPACK header byte round-trip |
| `examples/advanced/http2.mojo` | `pixi run example-http2` | HTTP/2 driver, h2c preface detection, and ALPN |
| `examples/advanced/http2_client.mojo` | `pixi run example-http2-client` | `HttpClient(prefer_h2c=True)` over cleartext HTTP/2 |
| `examples/advanced/http2_config.mojo` | `pixi run example-http2-config` | Tuning HTTP/2 `SETTINGS` via `Http2Config` |
| `examples/advanced/http2_server_router.mojo` | `pixi run example-http2-server-router` | Serving `flare.http.Router` over HTTP/2 |
| `examples/advanced/http3_client.mojo` | `pixi run example-http3-client` | `HttpClient(prefer_http3=True)` live HTTP/3 over QUIC |
| `examples/advanced/http3_server.mojo` | `pixi run example-http3-server` | One `Handler` across H1, h2c, H2, and H3 |
| `examples/advanced/http3_server_walkthrough.mojo` | `pixi run example-http3-server-walkthrough` | Full HTTP/3 server driver lifecycle walkthrough |
| `examples/advanced/http_stream_client.mojo` | `pixi run example-http-stream-client` | Unbuffered streamed response downloads |
| `examples/advanced/https_server.mojo` | `pixi run example-https` | Unified reactor HTTPS server with chunked streaming |
| `examples/advanced/mtls.mojo` | `pixi run example-mtls` | Mutual TLS client certificate validation |
| `examples/advanced/openai_sse_front.mojo` | `pixi run example-openai-sse-front` | OpenAI-shaped streaming SSE front-end with backpressure |
| `examples/advanced/production_setup.mojo` | `pixi run example-production-setup` | Production server with `RequestId`, structured logs, `/healthz` |
| `examples/advanced/quic_codec_demo.mojo` | `pixi run example-quic-codec-demo` | Sans-I/O QUIC v1 varint, frames, state machine, CUBIC |
| `examples/advanced/quic_handler_dispatch.mojo` | `pixi run example-quic-handler-dispatch` | RFC 9000 section 19 transport-frame dispatch |
| `examples/advanced/reactor.mojo` | `pixi run example-reactor` | Direct `flare.runtime.Reactor` event loop usage |
| `examples/advanced/redis_cache.mojo` | `pixi run example-redis-cache` | Non-blocking `flare.redis` `RedisPool` + `defer(p)` |
| `examples/advanced/session_tickets.mojo` | `pixi run example-session-tickets` | Opt-in TLS session tickets via `TlsServerConfig` |
| `examples/advanced/streaming_proxy.mojo` | `pixi run example-streaming-proxy` | `StreamHandler` + `UpstreamChunkSource` reverse proxy |
| `examples/advanced/streaming_upload.mojo` | `pixi run example-streaming-upload` | Streaming large uploads chunk by chunk |
| `examples/advanced/uds_sidecar.mojo` | `pixi run example-uds-sidecar` | `UnixListener` and `UnixStream` sidecar IPC |
| `examples/advanced/unified_middleware.mojo` | `pixi run example-unified-middleware` | One middleware stack for control plane and streaming |
| `examples/advanced/work_stealing.mojo` | `pixi run example-work-stealing` | Cross-worker `HandoffQueue` connection handoff |
| `examples/advanced/ws_over_h2.mojo` | `pixi run example-ws-over-h2` | RFC 8441 Extended CONNECT WebSocket over HTTP/2 |
| `examples/advanced/ws_over_h3.mojo` | `pixi run example-ws-over-h3` | RFC 9220 live WebSocket over HTTP/3 and QUIC |
| `examples/advanced/ws_permessage_deflate.mojo` | `pixi run example-ws-permessage-deflate` | RFC 7692 WebSocket `permessage-deflate` codec |
