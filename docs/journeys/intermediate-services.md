---
title: "Intermediate: Services"
section: User Journeys
order: 1
summary: Build structured web services with typed extractors, forms and multipart uploads, sessions, HTML templates, middleware stacks, static files, HTTP caching, SSE, OpenAPI 3.1, deferred responses, graceful drain, and multicore scaling across all 31 intermediate examples.
---

# Intermediate persona: production services

This journey covers everything needed to ship a real web application or microservice in Flare, walking through all 31 runnable programs in `examples/intermediate/`.

![Request lifecycle and static middleware stack](../diagrams/request-lifecycle.excalidraw.svg)

## 1. Typed JSON, extractors, and handler ergonomics

Move past raw string parsing by declaring typed input extractors and structured output helpers.

- **Typed JSON in and out** (`examples/intermediate/ok_json_typed.mojo`, `pixi run example-ok-json-typed`): parses JSON into `json.Value` and emits `application/json` responses with `ok_json_value`.
- **Declarative extractors** (`examples/intermediate/extractors.mojo`, `pixi run example-extractors`): binds path, query, header, and JSON extractors onto handler structs wrapped with `Extracted[H]`.
- **Optional path params and `JsonAs[T]`** (`examples/intermediate/typed_extractors.mojo`, `pixi run example-typed-extractors`): serves both `/items` and `/items/:id` from one handler via `OptionalPathInt` and deserializes bodies directly into `FromJson` structs with `JsonAs[T]`.
- **Infallible handlers** (`examples/intermediate/infallible_handler.mojo`, `pixi run example-infallible-handler`): compares plain raising handlers against `HandlerInfallible` when a route cannot fail.
- **Typed body responses** (`examples/intermediate/response_from_body.mojo`, `pixi run example-response-from-body`): bridges buffered and streamed `Body` implementations through `response_from_body`.
- **Pre-encoded literal responses** (`examples/intermediate/static_response.mojo`, `pixi run example-static-response`): serves fixed payloads at zero per-request formatting cost via `serve_static`.

## 2. Forms, multipart uploads, cookies, and signed sessions

Handle browser submissions, file uploads, and tamper-proof session cookies with default parser limits enforced against DoS inputs.

- **URL-encoded forms** (`examples/intermediate/forms.mojo`, `pixi run example-forms`): parses `application/x-www-form-urlencoded` bodies with built-in field count caps.
- **Multipart file uploads** (`examples/intermediate/multipart_upload.mojo`, `pixi run example-multipart-upload`): decodes RFC 7578 `multipart/form-data` fields and uploaded files with part count and size limits.
- **Request and response cookies** (`examples/intermediate/request_cookies.mojo`, `pixi run example-request-cookies`): reads inbound `Cookie` headers and attaches `Set-Cookie` headers on responses.
- **HMAC-signed cookies and typed sessions** (`examples/intermediate/sessions.mojo`, `pixi run example-sessions`): signs and verifies session state using HMAC-SHA256 so tampered cookies are rejected before reaching handler logic.

## 3. Server-rendered HTML templates

Flare includes a fast, XSS-safe template engine with HTML escaping, loops over typed records, and layout inheritance.

- **Record loops and `render_into`** (`examples/intermediate/template_records.mojo`, `pixi run example-template-records`): renders a fortunes-style HTML page directly from typed record rows with automatic HTML escaping.
- **Template inheritance** (`examples/intermediate/template_inheritance.mojo`, `pixi run example-template-inheritance`): composes shared page layouts with `{% extends %}` and `{% block %}` overrides.

## 4. Middleware composition, compression, CORS, and reliability

Because Flare middleware is nested at compile time, you can stack observability, compression, CORS, caching, and fault-tolerance layers without paying dynamic dispatch overhead.

- **Custom middleware composition** (`examples/intermediate/middleware.mojo`, `pixi run example-middleware`): wraps a `Router` with custom `Logger` and `Auth` middleware structs.
- **Standard production stack** (`examples/intermediate/middleware_stack.mojo`, `pixi run example-middleware-stack`): stacks `CatchPanic(Logger(RequestId(Compress(handler))))`, negotiating `Content-Encoding: gzip` by default using Flare's thread-local encoder.
- **Opt-in Brotli compression** (`examples/intermediate/brotli.mojo`, `pixi run example-brotli`): demonstrates `compress_brotli` / `decompress_brotli` and enables `Compress(..., enable_brotli=True)` to negotiate `Content-Encoding: br` when clients prefer it.
- **CORS allowlists and preflight** (`examples/intermediate/cors.mojo`, `pixi run example-cors`): handles `OPTIONS` preflight requests, origin allowlists, credentials, and exposed headers.
- **RFC 9111 HTTP cache middleware** (`examples/intermediate/http_cache.mojo`, `pixi run example-http-cache`): composes HTTP `Cache` middleware with `Logger`, respecting `Cache-Control`, `Vary`, and conditional validation.
- **Retry, deadline, and rate-limit middleware** (`examples/intermediate/reliability.mojo`, `pixi run example-reliability`): wraps handlers with `Retry[Inner]`, `PostHocDeadline[Inner]`, and `RateLimit` primitives.

## 5. Static files, SSE, one-port HTTP+WS, trailers, and OpenAPI

- **Static file server with `HEAD` and `Range`** (`examples/intermediate/static_files.mojo`, `pixi run example-static-files`): serves files from disk with path-traversal protection, `ETag` / conditional `304`, and byte-range `206 Partial Content` responses.
- **Server-Sent Events (SSE)** (`examples/intermediate/sse.mojo`, `pixi run example-sse`): streams incremental `text/event-stream` events over the `ChunkSource` streaming path.
- **HTTP routes + WebSocket on one port** (`examples/intermediate/http_ws_one_port.mojo`, `pixi run example-http-ws-one-port`): serves REST routes and upgrades WebSocket paths on the same listener.
- **HTTP/1.1 trailer fields** (`examples/intermediate/trailers.mojo`, `pixi run example-trailers`): emits chunked trailer headers (such as `grpc-status` / checksums) after the response body.
- **OpenAPI 3.1 generation** (`examples/intermediate/openapi.mojo`, `pixi run example-openapi`): derives and serves an OpenAPI 3.1 JSON document directly from a running `Router`.

## 6. State, multicore scaling, cancellation, deferral, and drain

Scale cleanly across all CPU cores while keeping shutdowns graceful and slow I/O non-blocking.

- **Shared handler state** (`examples/intermediate/state.mojo`, `pixi run example-state`): holds application dependencies in fields on a `Handler` struct.
- **Multicore `SO_REUSEPORT` workers** (`examples/intermediate/multicore.mojo`, `pixi run example-multicore`): scales `HttpServer.serve(..., num_workers=N)` across threads with thread-per-core reactors.
- **Multiple listeners in one process** (`examples/intermediate/multi_listener.mojo`, `pixi run example-multi-listener`): binds `HttpServer.bind(List[SocketAddr])` across several ports in one server process.
- **Cross-worker TTL cache** (`examples/intermediate/shared_cache.mojo`, `pixi run example-shared-cache`): shares cached payloads across all worker threads with `flare.runtime.SharedCache`.
- **Cross-worker per-client rate limiting** (`examples/intermediate/per_client_rate_limit.mojo`, `pixi run example-per-client-rate-limit`): enforces per-IP token buckets shared across every worker via `PerClientRateLimit`.
- **Deferred non-blocking responses** (`examples/intermediate/deferred_response.mojo`, `pixi run example-deferred-response`): parks a request on a slow backend socket with `defer(p)` while the worker keeps answering other clients.
- **Cooperative cancellation** (`examples/intermediate/cancel.mojo`, `pixi run example-cancel`): propagates timeouts and client disconnects with `Cancel`, `CancelHandler`, and `WithCancel`.
- **Graceful shutdown and drain** (`examples/intermediate/drain.mojo`, `pixi run example-drain`): stops accepting new connections, finishes in-flight requests up to a deadline, and returns a `ShutdownReport` via `HttpServer.drain`.

## Intermediate examples checklist

| # | Example | Run command | Focus |
|---|---|---|---|
| 1 | `ok_json_typed.mojo` | `pixi run example-ok-json-typed` | `ok_json_value` typed JSON |
| 2 | `extractors.mojo` | `pixi run example-extractors` | `Extracted[H]` injection |
| 3 | `typed_extractors.mojo` | `pixi run example-typed-extractors` | `OptionalPath*` + `JsonAs[T]` |
| 4 | `infallible_handler.mojo` | `pixi run example-infallible-handler` | `HandlerInfallible` |
| 5 | `response_from_body.mojo` | `pixi run example-response-from-body` | `Response[B: Body]` bridge |
| 6 | `static_response.mojo` | `pixi run example-static-response` | `serve_static` literal bytes |
| 7 | `forms.mojo` | `pixi run example-forms` | URL-encoded forms |
| 8 | `multipart_upload.mojo` | `pixi run example-multipart-upload` | RFC 7578 multipart uploads |
| 9 | `request_cookies.mojo` | `pixi run example-request-cookies` | Request/response cookies |
| 10 | `sessions.mojo` | `pixi run example-sessions` | HMAC-signed cookies & sessions |
| 11 | `template_records.mojo` | `pixi run example-template-records` | Record loops, HTML escaping |
| 12 | `template_inheritance.mojo` | `pixi run example-template-inheritance` | `{% extends %}` / `{% block %}` |
| 13 | `middleware.mojo` | `pixi run example-middleware` | Custom middleware nesting |
| 14 | `middleware_stack.mojo` | `pixi run example-middleware-stack` | `CatchPanic`, `Logger`, `RequestId`, `Compress` |
| 15 | `brotli.mojo` | `pixi run example-brotli` | Opt-in `enable_brotli=True` (`br`) |
| 16 | `cors.mojo` | `pixi run example-cors` | CORS allowlist + preflight |
| 17 | `http_cache.mojo` | `pixi run example-http-cache` | RFC 9111 `Cache` middleware |
| 18 | `reliability.mojo` | `pixi run example-reliability` | `Retry`, `PostHocDeadline`, `RateLimit` |
| 19 | `static_files.mojo` | `pixi run example-static-files` | `FileServer`, `HEAD`, `Range` |
| 20 | `sse.mojo` | `pixi run example-sse` | Server-Sent Events streaming |
| 21 | `http_ws_one_port.mojo` | `pixi run example-http-ws-one-port` | HTTP + WebSocket on one port |
| 22 | `trailers.mojo` | `pixi run example-trailers` | HTTP/1.1 chunked trailers |
| 23 | `openapi.mojo` | `pixi run example-openapi` | OpenAPI 3.1 from live `Router` |
| 24 | `state.mojo` | `pixi run example-state` | Struct-captured state |
| 25 | `multicore.mojo` | `pixi run example-multicore` | `num_workers=N` `SO_REUSEPORT` |
| 26 | `multi_listener.mojo` | `pixi run example-multi-listener` | Multiple listening ports |
| 27 | `shared_cache.mojo` | `pixi run example-shared-cache` | Cross-worker `SharedCache` |
| 28 | `per_client_rate_limit.mojo` | `pixi run example-per-client-rate-limit` | Cross-worker `PerClientRateLimit` |
| 29 | `deferred_response.mojo` | `pixi run example-deferred-response` | Non-blocking `defer(p)` |
| 30 | `cancel.mojo` | `pixi run example-cancel` | `Cancel` + `CancelHandler` |
| 31 | `drain.mojo` | `pixi run example-drain` | Graceful `HttpServer.drain` |

Ready for PostgreSQL, Redis, HTTP/2, HTTP/3/QUIC, gRPC, mTLS, zero-downtime cert reload, streaming proxies, and reactor internals? Continue to the [Advanced persona journey](advanced-systems.md).
