---
title: "Advanced: Multi-Protocol"
section: User Journeys
order: 2
summary: Build production gateways and low-latency systems with async PostgreSQL and Redis, mTLS and live certificate reload, HTTP/2, HTTP/3 over QUIC, WebSocket over H2/H3, unary gRPC, streaming proxies, compile-time routing, UDS sidecars, and raw reactor primitives across all 35 advanced examples.
---

# Advanced persona: multi-protocol systems

This journey covers Flare's systems-level surface through all 35 runnable programs in `examples/advanced/`. One `Handler` stack can serve HTTP/1.1, HTTP/2, HTTP/3 over QUIC, WebSocket, and unary gRPC while talking to PostgreSQL, Redis, and upstream streaming APIs without blocking worker threads.

![Unified multi-protocol dispatch on one handler](../diagrams/protocol-dispatch.excalidraw.svg)

## 1. Production wiring, PostgreSQL, and Redis

Combine non-blocking database pools, cross-worker caches, and structured telemetry on the thread-per-core reactor.

![Thread-per-core reactor and non-blocking deferred I/O](../diagrams/reactor-deferred-flow.excalidraw.svg)

- **Production-shaped server** (`examples/advanced/production_setup.mojo`, `pixi run example-production-setup`): wires `RequestId`, structured logging, `CatchPanic`, and `/healthz` readiness checks into a clean deployment template.
- **Unified middleware across control plane and data plane** (`examples/advanced/unified_middleware.mojo`, `pixi run example-unified-middleware`): shares one `Handler` middleware stack across both ordinary REST endpoints and streaming endpoints.
- **PostgreSQL cache-aside gateway** (`examples/advanced/db_gateway.mojo`, `pixi run example-db-gateway`): pairs `flare.pg` (`PgPool`, pipelined by default with `PgConfig.pipeline_depth = 16`, SCRAM-SHA-256 auth) with `SharedCache` and `defer(p)` for cache-aside `SELECT` and write-invalidate `UPDATE`.
- **Distributed Redis cache** (`examples/advanced/redis_cache.mojo`, `pixi run example-redis-cache`): uses `flare.redis` (`RedisPool`) with `defer(p)` for non-blocking `GET`, `SET` with TTL, and `DEL` across service replicas.

## 2. TLS 1.3, mTLS, session tickets, and zero-downtime cert reload

Flare drives OpenSSL through non-blocking memory BIOs on the reactor and supports live certificate swaps without dropping active connections.

- **HTTPS server with streaming** (`examples/advanced/https_server.mojo`, `pixi run example-https`): serves TLS on the unified reactor (`bind_tls`) including chunked streaming responses over `SSL_write`.
- **Zero-downtime certificate reload** (`examples/advanced/cert_reload.mojo`, `pixi run example-cert-reload`): swaps X.509 certificate chains and private keys live without restarting workers or interrupting open sockets.
- **Mutual TLS (mTLS)** (`examples/advanced/mtls.mojo`, `pixi run example-mtls`): configures client CA verification and enforces mutual authentication on incoming TLS handshakes.
- **Opt-in TLS session tickets** (`examples/advanced/session_tickets.mojo`, `pixi run example-session-tickets`): shows how stateless session tickets stay off by default on plain cert/key binds and are enabled explicitly via `TlsServerConfig`.

## 3. HTTP/2, h2c, and ALPN dispatch

Serve and consume full RFC 9113 HTTP/2 (passing 100% of `h2spec`) with stream multiplexing, HPACK header compression, flow control, and Rapid Reset / MadeYouReset protections.

- **HTTP/2 + h2c upgrade detection** (`examples/advanced/http2.mojo`, `pixi run example-http2`): exercises the HTTP/2 connection driver, cleartext preface detection, and ALPN dispatch.
- **ALPN wire dispatch** (`examples/advanced/alpn_dispatch_demo.mojo`, `pixi run example-alpn-dispatch-demo`): routes negotiated `h2` and `http/1.1` connections to protocol drivers.
- **HTTP/2 router server** (`examples/advanced/http2_server_router.mojo`, `pixi run example-http2-server-router`): serves a standard `flare.http.Router` over HTTP/2 on the unified `HttpServer`.
- **HTTP/2 `SETTINGS` tuning** (`examples/advanced/http2_config.mojo`, `pixi run example-http2-config`): configures `Http2Config` frame sizes, initial stream windows, header list caps, and max concurrent streams.
- **Unified `HttpClient` over h2c** (`examples/advanced/http2_client.mojo`, `pixi run example-http2-client`): issues `GET` and `POST` calls with `HttpClient(prefer_h2c=True)`.
- **RFC 7540 HTTP/1.1 -> h2c Upgrade client** (`examples/advanced/h2c_client.mojo`, `pixi run example-h2c-client`): negotiates cleartext HTTP/2 via the `Upgrade: h2c` handshake.

## 4. HTTP/3 and QUIC v1

Flare includes a pure-Mojo sans-I/O QUIC v1 (RFC 9000/9001/9002) and HTTP/3 + QPACK (RFC 9114/9204) stack passing 85/85 `h3spec` cases.

- **Unified HTTP/3 server** (`examples/advanced/http3_server.mojo`, `pixi run example-http3-server`): runs the exact same `Handler` across HTTP/1.1, h2c, HTTP/2, and HTTP/3.
- **Unified HTTP/3 client** (`examples/advanced/http3_client.mojo`, `pixi run example-http3-client`): performs live HTTP/3 over QUIC round-trips via `HttpClient(prefer_http3=True)` with fallback support.
- **HTTP/3 server lifecycle walkthrough** (`examples/advanced/http3_server_walkthrough.mojo`, `pixi run example-http3-server-walkthrough`): walks step by step through QUIC handshake, unidirectional control/QPACK streams, request dispatch, and graceful close.
- **HTTP/3 codec demo** (`examples/advanced/h3_codec_demo.mojo`, `pixi run example-h3-codec-demo`): encodes and decodes HTTP/3 frames and QPACK headers directly at the byte level.
- **QUIC v1 codec demo** (`examples/advanced/quic_codec_demo.mojo`, `pixi run example-quic-codec-demo`): round-trips QUIC varints, packet headers, transport frames, transport parameters, and CUBIC congestion control.
- **QUIC transport-frame dispatch** (`examples/advanced/quic_handler_dispatch.mojo`, `pixi run example-quic-handler-dispatch`): demonstrates RFC 9000 section 19 frame handling in the sans-I/O sublayer.

## 5. WebSockets over HTTP/2 and HTTP/3 + compression

Extend WebSockets beyond HTTP/1.1 Upgrade into multiplexed HTTP/2 streams, QUIC HTTP/3 streams, and compressed frames.

- **WebSocket over HTTP/2 (RFC 8441)** (`examples/advanced/ws_over_h2.mojo`, `pixi run example-ws-over-h2`): negotiates `SETTINGS_ENABLE_CONNECT_PROTOCOL` and adapts HTTP/2 DATA streams to WebSocket frames.
- **WebSocket over HTTP/3 (RFC 9220)** (`examples/advanced/ws_over_h3.mojo`, `pixi run example-ws-over-h3`): runs a live WebSocket server and client over real QUIC/HTTP/3.
- **RFC 7692 `permessage-deflate`** (`examples/advanced/ws_permessage_deflate.mojo`, `pixi run example-ws-permessage-deflate`): negotiates window bits and compresses/decompresses WebSocket messages.

## 6. Unary gRPC over HTTP/2

Mount gRPC services directly on Flare's HTTP/2 reactor with length-prefixed protobuf framing, percent-encoded `grpc-message` trailers, and decompression budgets.

- **Reactor-mounted gRPC unary server** (`examples/advanced/grpc_unary_server.mojo`, `pixi run example-grpc-unary-server`): mounts a `GrpcService` onto `HttpServer`'s HTTP/2 path.
- **gRPC unary adapter demo** (`examples/advanced/grpc_unary_demo.mojo`, `pixi run example-grpc-unary-demo`): exercises the bytes-in / bytes-out gRPC unary wire adapter directly.
- **Unary gRPC client** (`examples/advanced/grpc_client_demo.mojo`, `pixi run example-grpc-client-demo`): calls a forked gRPC greeter server over h2c and inspects status codes and trailers.

## 7. Streaming proxies, LLM SSE fronts, and large uploads

Pump unbounded streams with bounded memory and explicit backpressure across clients and servers.

- **Streaming download client** (`examples/advanced/http_stream_client.mojo`, `pixi run example-http-stream-client`): consumes a response body chunk by chunk without buffering the full payload.
- **Streaming upload client** (`examples/advanced/streaming_upload.mojo`, `pixi run example-streaming-upload`): uploads a body larger than RAM from a `ChunkSource`.
- **Keep-alive client pool** (`examples/advanced/client_pool.mojo`, `pixi run example-client-pool`): reuses idle connections across requests via `HttpClient.with_pool()`.
- **Streaming reverse proxy** (`examples/advanced/streaming_proxy.mojo`, `pixi run example-streaming-proxy`): pumps an upstream producer to a downstream client with `StreamHandler`, `UpstreamChunkSource`, and backpressure.
- **OpenAI-shaped SSE front-end** (`examples/advanced/openai_sse_front.mojo`, `pixi run example-openai-sse-front`): streams token chunks from a backend through an SSE front-end without unbounded buffering.

## 8. Compile-time routing, Unix sockets, work stealing, and raw reactor

Reach directly into Flare's lowest-level performance primitives when every microsecond counts.

- **Compile-time route dispatch** (`examples/advanced/comptime_router.mojo`, `pixi run example-comptime-router`): dispatches fixed route tables at compile time via `ComptimeRouter`.
- **Unix domain socket sidecar** (`examples/advanced/uds_sidecar.mojo`, `pixi run example-uds-sidecar`): communicates with local sidecars over `UnixListener` and `UnixStream`.
- **Cross-worker connection handoff** (`examples/advanced/work_stealing.mojo`, `pixi run example-work-stealing`): uses `HandoffQueue` for load balancing across reactor workers.
- **Direct `Reactor` loop** (`examples/advanced/reactor.mojo`, `pixi run example-reactor`): registers file descriptors and timers directly on `flare.runtime.Reactor`.

## Advanced examples checklist

| # | Example | Run command | Focus |
|---|---|---|---|
| 1 | `production_setup.mojo` | `pixi run example-production-setup` | Production server template |
| 2 | `unified_middleware.mojo` | `pixi run example-unified-middleware` | Control plane + streaming stack |
| 3 | `db_gateway.mojo` | `pixi run example-db-gateway` | `PgPool` + `SharedCache` + `defer` |
| 4 | `redis_cache.mojo` | `pixi run example-redis-cache` | `RedisPool` + `defer` |
| 5 | `https_server.mojo` | `pixi run example-https` | TLS server + chunked streaming |
| 6 | `cert_reload.mojo` | `pixi run example-cert-reload` | Zero-downtime TLS cert reload |
| 7 | `mtls.mojo` | `pixi run example-mtls` | Mutual TLS client verification |
| 8 | `session_tickets.mojo` | `pixi run example-session-tickets` | Opt-in TLS session tickets |
| 9 | `http2.mojo` | `pixi run example-http2` | HTTP/2 driver + h2c detection |
| 10 | `alpn_dispatch_demo.mojo` | `pixi run example-alpn-dispatch-demo` | ALPN protocol dispatch |
| 11 | `http2_server_router.mojo` | `pixi run example-http2-server-router` | `Router` over HTTP/2 |
| 12 | `http2_config.mojo` | `pixi run example-http2-config` | `Http2Config` SETTINGS |
| 13 | `http2_client.mojo` | `pixi run example-http2-client` | `HttpClient(prefer_h2c=True)` |
| 14 | `h2c_client.mojo` | `pixi run example-h2c-client` | RFC 7540 h2c Upgrade client |
| 15 | `http3_server.mojo` | `pixi run example-http3-server` | One `Handler` across H1/H2/H3 |
| 16 | `http3_client.mojo` | `pixi run example-http3-client` | `HttpClient(prefer_http3=True)` |
| 17 | `http3_server_walkthrough.mojo` | `pixi run example-http3-server-walkthrough` | HTTP/3 driver lifecycle |
| 18 | `h3_codec_demo.mojo` | `pixi run example-h3-codec-demo` | HTTP/3 + QPACK byte codec |
| 19 | `quic_codec_demo.mojo` | `pixi run example-quic-codec-demo` | QUIC v1 sans-I/O codec |
| 20 | `quic_handler_dispatch.mojo` | `pixi run example-quic-handler-dispatch` | RFC 9000 frame dispatch |
| 21 | `ws_over_h2.mojo` | `pixi run example-ws-over-h2` | RFC 8441 WS over HTTP/2 |
| 22 | `ws_over_h3.mojo` | `pixi run example-ws-over-h3` | RFC 9220 WS over HTTP/3 |
| 23 | `ws_permessage_deflate.mojo` | `pixi run example-ws-permessage-deflate` | RFC 7692 WS compression |
| 24 | `grpc_unary_server.mojo` | `pixi run example-grpc-unary-server` | Reactor-mounted gRPC server |
| 25 | `grpc_unary_demo.mojo` | `pixi run example-grpc-unary-demo` | gRPC wire adapter |
| 26 | `grpc_client_demo.mojo` | `pixi run example-grpc-client-demo` | Unary gRPC client |
| 27 | `http_stream_client.mojo` | `pixi run example-http-stream-client` | Streamed response download |
| 28 | `streaming_upload.mojo` | `pixi run example-streaming-upload` | Streamed `ChunkSource` upload |
| 29 | `client_pool.mojo` | `pixi run example-client-pool` | `HttpClient.with_pool()` |
| 30 | `streaming_proxy.mojo` | `pixi run example-streaming-proxy` | Backpressured streaming proxy |
| 31 | `openai_sse_front.mojo` | `pixi run example-openai-sse-front` | Token-streaming SSE front-end |
| 32 | `comptime_router.mojo` | `pixi run example-comptime-router` | Compile-time `ComptimeRouter` |
| 33 | `uds_sidecar.mojo` | `pixi run example-uds-sidecar` | `UnixListener` / `UnixStream` |
| 34 | `work_stealing.mojo` | `pixi run example-work-stealing` | Cross-worker `HandoffQueue` |
| 35 | `reactor.mojo` | `pixi run example-reactor` | Direct `flare.runtime.Reactor` |

Want deeper design details, RFC conformance matrices, or operational tuning? Browse [Architecture](../architecture.md), [Cookbook](../cookbook.md), [Operations](../operations.md), and [Security](../security.md).
