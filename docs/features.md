---
title: Features
section: Architecture & Reference
order: 1
summary: Complete public API surface, protocol conformance, and configuration reference for every Flare module.
---

# Features

Complete inventory of what ships in [`flare/`](https://github.com/ehsanmok/flare/tree/main/flare/), generated
by walking [`flare/__init__.mojo`](https://github.com/ehsanmok/flare/blob/main/flare/__init__.mojo) plus each
submodule. Every entry here is part of the stable public surface
(see [Stability](#stability)). Internal types (anything in `_*.mojo`)
are intentionally excluded.

For runnable code, [`cookbook.md`](cookbook.md) maps "I want to..." to
an example file. For layering and the request lifecycle, see
[`architecture.md`](architecture.md).

- [What serves what](#what-serves-what)
- [HTTP server](#http-server)
- [HTTP client](#http-client)
- [Routing](#routing)
- [Handlers and extractors](#handlers-and-extractors)
- [Middleware](#middleware)
- [Cookies, sessions, auth](#cookies-sessions-auth)
- [Forms and content-encoding](#forms-and-content-encoding)
- [Body, streaming, SSE, templates, static files](#body-streaming-sse-templates-static-files)
- [Streaming proxy surface (v0.9)](#streaming-proxy-surface-v09)
- [Observability](#observability)
- [HTTP/2](#http2)
- [WebSocket](#websocket)
- [TLS](#tls)
- [TCP, UDP, Unix sockets, DNS, addressing](#tcp-udp-unix-sockets-dns-addressing)
- [Crypto](#crypto)
- [I/O primitives](#io-primitives)
- [Reactor and runtime](#reactor-and-runtime)
- [Performance internals](#performance-internals)
- [Errors](#errors)
- [Configuration knobs](#configuration-knobs)
- [Stability](#stability)

## What serves what

Which wire works over which transport, at which worker count. The
handler is the same object in every cell.

| Wire | Cleartext, 1 worker | Cleartext, N workers | TLS, 1 worker | TLS, N workers |
|---|---|---|---|---|
| HTTP/1.1 | yes | yes | yes | yes |
| HTTP/2 | yes (h2c) | yes (h2c) | yes (ALPN `h2`) | yes (ALPN `h2`) |
| HTTP/3 | n/a | n/a | yes (`serve_http3`) | yes (`QuicServerConfig.num_workers`) |
| WebSocket | yes | yes | yes (over h1 or h2) | yes |

Every HTTP/2 cell above is verified against **curl**, not just against
flare's own client. That distinction matters: flare's client emits
HPACK H=0 literals, so an h2 server that rejected Huffman-coded headers
passed the whole in-tree h2 suite while being unable to answer curl,
a browser, or h2load (fixed in v0.10 -- see
`Http2Config.allow_huffman_decode`). `pixi run interop-smoke` is the
guard against that class of bug returning.

Cleartext picks the protocol with the RFC 9113 §3.4 preface peek; TLS
picks it from the ALPN the handshake negotiated. `bind` with a list (several
distinct addresses) is single-worker only -- multi-worker uses
`SO_REUSEPORT` on one address, and the N x M cross product is not built.
The io_uring buffer-ring path is HTTP/1.1 cleartext only and stays
opt-in. Its workers wait on the ring for at most 100 ms
(`io_uring_enter` with a timeout), so an idle worker sees the stop flag
and `shutdown()` / `drain` return without traffic.

## HTTP server

**Changed in v0.11 (breaking, with shims); shims removed in v0.12.** The
server surface went from nineteen entry points to four names. v0.11 kept
some of the old spellings as delegating shims; v0.12 removed them. The
table is the migration guide.

| Before (removed in v0.12) | Now |
|---|---|
| `bind(addr, config, h2_config)` | `bind(addr, config)`; HTTP/2 settings live at `config.h2` |
| `bind_many(addrs, config)` | `bind(addrs, config)` -- `bind` takes an address or a list |
| `serve(handler, ws_handler)` | `attach_ws_h2(ws_handler)` then `serve(handler)` |
| `serve_tls(h)` / `serve_tls(h, n)` | `serve(h)` / `serve(h, n)` on a `bind_tls` server |
| `serve_ws_upgrade(h, ws_fn, ...)` | `ServerConfig.ws = WsUpgrade(ws_fn, offload)`, then `serve(h)` |
| `serve_static_multicore(resp, n)` | `serve_static(resp, n)` |
| `ServerConfig.ws_handler` / `.ws_offload` | `ServerConfig.ws.handler` / `.ws.offload` |
| asserts inside `serve_comptime` | `ServerConfig.check[cfg]()`, callable anywhere |

`bind_many`, `serve_tls`, `serve_ws_upgrade`, `serve_static_multicore`
and `serve_comptime` were removed in v0.12. `serve_cancellable`,
`serve_view` and `serve_static` now raise when a TLS context or extra
listeners are bound, instead of silently ignoring both. They run one
reactor over the first address; to serve several addresses
(`HttpServer.bind(List[SocketAddr])`) use `serve()`, which accepts on
every listener.

**Changed in v0.11 (breaking): stricter HTTP/1.1 request parsing.**
Each of these used to be accepted and is now answered 400 (or 501),
because a front end could read the same bytes as a different request:

- `Content-Length` counts only as a header line of its own; the value
  must be 1-18 digits. `Transfer-Encoding` is read across every line,
  must end in `chunked`, and may not appear alongside `Content-Length`.
  Any coding before `chunked` is a 501, since flare does not decode
  transfer codings.
- A bare LF ending the header block, a field line without a colon, an
  empty field name, and more than one `Host` field.
- A method that is not a token, a request target with anything other
  than visible ASCII, and a control byte other than HTAB in a field
  value.
- Repeated fields are all kept: `headers.get(name)` returns the first
  value and `get_all(name)` every one. Previously the last line won.
  `name_at(i)` / `value_at(i)` for `i` in `range(headers.len())` walk
  every field in arrival order, repeats as separate entries, without
  copying.

| Surface | Where |
|---|---|
| `HttpServer.bind(addr)` / `serve(handler)` / `serve(handler, num_workers=N)` — version-aware listener that dispatches HTTP/1.1, HTTP/2 over TLS (ALPN), and h2c (RFC 9113 §3.4 preface peek, no `Upgrade` dance) to the same handler | [`http_server.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/http_server.mojo), [`http2.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http2.mojo), [`http2_server_router.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http2_server_router.mojo) |
| `HttpServer.bind(addrs: List[SocketAddr])` — single-worker listener over multiple distinct addresses; the accept loop walks every fd and demuxes onto the same handler. `bind` takes one address or a list; `bind_many`, the pre-0.11 spelling, was removed in v0.12 | [`multi_listener.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/multi_listener.mojo) |
| HTTP/1.1 trailer fields (RFC 7230 §4.1.2 / §4.4) — `StreamingResponse[B].trailers: HeaderMap` on the outbound side (buffered `Response` uses `Content-Length` and never carries trailers), automatic `Trailer:` header, smuggling guard rejects trailers when `Content-Length` is present or when forbidden trailer names are listed; `HttpClient` parses inbound trailers off the chunked decoder and lands them on `Response.trailers` (also a `HeaderMap`) | [`trailers.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/trailers.mojo), [`tests/http/test_h1_trailers.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_h1_trailers.mojo) |
| `HttpServer.serve_static(StaticResponse, num_workers=1)` — pre-encoded static-response fast path that skips parsing and handler dispatch; `num_workers > 1` runs one listener per worker thread (used by `flare_mc_static` bench row) | [`static_response.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/static_response.mojo) |
| `ServerConfig.check[config]()` — build-time invariant checks on a comptime `ServerConfig`; `serve_comptime[handler, config]()`, the pre-0.11 spelling, was removed in v0.12 | `flare.http.server` |
| Per-worker `SO_REUSEPORT` listeners by default (`num_workers >= 2`); `FLARE_REUSEPORT_WORKERS=0` switches to single-listener `EPOLLEXCLUSIVE` shape | [`multicore.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/multicore.mojo) |
| Connections are balanced across workers at accept time, so the kernel's random 4-tuple hash does not leave one worker with 27-32 % of them (`FLARE_BALANCE_ACCEPT=0` opts out) | [`multicore.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/multicore.mojo) |
| `pin_cores=True` (default): worker N pinned to core `N % num_cpus()` on Linux, no-op on macOS | [`multicore.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/multicore.mojo) |
| `HttpServer.drain(timeout_ms) -> ShutdownReport` per worker: closes the listener, keeps the reactor serving for the full `timeout_ms` (in-flight responses finish), then stops it; `drain(0)` is a hard stop | [`drain.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/drain.mojo) |
| `ServerConfig` (request / handler / `read_body_timeout_ms` deadlines, `max_header_size`, `max_body_size`, `max_keepalive_requests`, `idle_timeout_ms`) | `flare.http.server` |
| Response builders: `ok(body)`, `ok_json(body)`, `bad_request(msg)`, `not_found(msg)`, `internal_error(msg)`, `redirect(url)` | `flare.http.server` |
| `Method` enum, `Status` enum, `Response` with header / body / status, `ResponsePool` for response object reuse | `flare.http.{request,response,response_pool}` |
| `Request.peer` threaded from the accept path | `flare.http.request` |
| `precompute_response(status, content_type, body) -> StaticResponse` — keep-alive + `Connection: close` wire forms both pre-encoded; a `HEAD` request is answered with the head only (no body) | [`static_response.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/static_response.mojo) |

## HTTP client

**Added in v0.11.** `with_h2c(prior_knowledge, upgrade)` is the builder
spelling for the `prefer_h2c` / `h2c_upgrade` constructor arguments,
which still work. `pool_stats()` returns one snapshot across all three
connection pools rather than four separate accessors. The default
`User-Agent` is derived from the library version; it had been the
literal `flare/0.1.0` for nine releases.

| Surface | Where |
|---|---|
| `HttpClient(base_url, auth=...)`, `HttpClient(prefer_h2c=True)` — version-aware over TLS+ALPN; `prefer_h2c=True` opts into HTTP/2 cleartext via prior knowledge | [`http_get.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/http_get.mojo), [`http2_client.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http2_client.mojo) |
| `HttpClient.with_pool(...)` — connection pool keyed on `(scheme, host, port)`, idle reuse, per-origin caps, stale-conn retry. Covers cleartext HTTP/1.1 and, over TLS, a `TlsConnectionPool` for HTTPS keep-alive (the whole established `TlsStream` is pooled); `idle_count()` / `tls_idle_count()` expose pool depth | [`client_pool.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/client_pool.mojo), [`tests/http/test_tls_client_pool.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_tls_client_pool.mojo) |
| HTTP/2 connection reuse, always on: an h2 connection (ALPN `h2` over TLS, or h2c prior knowledge) stays open after a response and the next request to the same origin runs on it as a new stream, so neither it nor a `GrpcClient` call pays another TCP and TLS handshake. A connection that went away while idle is dropped; the request is re-sent on a fresh one only when it is idempotent. GOAWAY'd or exhausted connections are not reused | [`tests/http/test_h2_client_pool.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_h2_client_pool.mojo) |
| HTTP/2 client receive windows that follow the path: stream and connection windows open at 4 MiB and grow together, up to 16 MiB, when a PING round trip carried two thirds of the window (hyper's bandwidth-delay-product estimator); a sample that does not grow them backs off for a second. `Http2ClientConnection.receive` drives it and is what the client, gRPC and WebSocket drivers call | `flare.http2.client` |
| `HttpClient(h2c_upgrade=True)` — h2c via Upgrade (RFC 7540 §3.2): client emits `Upgrade: h2c` + `HTTP2-Settings` on the first request, reads 101, carries the peer SETTINGS forward into a fresh h2 connection | [`h2c_client.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/h2c_client.mojo), [`tests/http/test_h2c_client_upgrade.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_h2c_client_upgrade.mojo) |
| `HttpClient(prefer_http3=True)` / `.with_prefer_http3()` — HTTP/3 over QUIC: per-origin `Alt-Svc` (RFC 7838) discovery + cache, happy-eyeballs race of the HTTP/3-vs-HTTP/2 connection establishment on first contact (the request is sent once on the winner, never duplicated), transparent fallback to HTTP/2/HTTP/1.1 on any QUIC failure. Idempotent requests may ride 0-RTT on a resumed connection (replaying at 1-RTT if the server rejects). HTTP/3 connections are pooled + multiplexed per origin | [`http3_client.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http3_client.mojo), [`tests/http/test_h3_live_dial.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_h3_live_dial.mojo) |
| `.with_redirect_policy(...)` — `RedirectPolicy.follow_all()` / `.same_origin_only()` / `.deny()` factories; modes on `RedirectMode.FOLLOW_ALL` / `.SAME_ORIGIN_ONLY` / `.DENY`; `TooManyRedirects` error. Origins compare the host case-insensitively (RFC 6454). A `Location` is resolved per RFC 3986 §5.2: absolute, network-path (`//host/path` keeps only the base scheme), origin-relative, query-only (`?page=2` keeps the base path), fragment-only and relative paths, with `.` / `..` segments removed from the resolved path | `flare.http.{redirect_policy,error}` |
| `.with_cookies()` — pointer-backed `CookieStore` cookie jar; captures `Set-Cookie` and replays matching cookies on subsequent requests. **Changed in v0.11 (breaking)**: cookies are scoped per RFC 6265 -- host-only unless `Domain` names the setting host or a parent, `Path`-matched, `Secure` only over https -- where the jar used to replay every cookie to every origin; a `Domain` for another site is refused. `cookie_header(url)` takes the URL to match. On a redirect to another origin the caller's own `Cookie` and `Proxy-Authorization` headers are dropped, as `Authorization` already was | [`tests/http/test_cookie_store.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_cookie_store.mojo) |
| `.with_retry(RetryPolicy)` — bounded retry + backoff for idempotent requests | [`tests/http/test_client_ux.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_client_ux.mojo) |
| `auto_decompress=True` (default) — transparent response body decompression (gzip / deflate / brotli) driven by `Content-Encoding`, bounded by a 16 MiB decompressed-size cap (zip-bomb guard) tunable via `.with_max_decompressed_bytes(n)` | [`tests/http/test_http.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_http.mojo) |
| `RequestBuilder(method, url)` — per-request method / headers / query / typed body; `MultipartFormBuilder` assembles `multipart/form-data` bodies (RFC 7578) client-side | [`tests/http/test_multipart_builder.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_multipart_builder.mojo) |
| `HttpClient.send_chunked(method, url, source, content_type, body_size, cancel)` — streaming *upload* from a `ChunkSource`, one chunk in flight, body never materialised. `body_size` (v0.11) switches the framing from `Transfer-Encoding: chunked` to `Content-Length` when the producer knows its length; `cancel` (v0.11) is threaded to `source.next()` so an upload can be abandoned between chunks. A source that raises mid-body propagates *without* writing the chunked terminator, so a truncated upload is never framed as a complete one. One-shot by design: no pooling, no redirects, no retries, since a streamed body cannot be replayed | [`streaming_upload.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/streaming_upload.mojo), [`test_client_stream_upload.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_client_stream_upload.mojo) |
| `HttpClient.get_streaming(url)` `-> HttpStreamResponse` — streaming *download* on `http://` and `https://` alike (v0.11; replaces the cleartext-only `get_streaming` plus its `get_streaming_tls` twin). The wire is whatever negotiation settles: ALPN picks `h2` or `http/1.1` on TLS, and the matching reader is used, so an h2 response streams rather than falling back. `read_chunk()` pulls the body in bounded memory; `read_all(limit)` is for bodies known to be small. `send_streaming(req)` is the primitive and `post_streaming(url, body)` the SSE / JSON-lines convenience. Auth and the cookie jar are attached; redirects and retries apply only until the head is parsed, because a streamed body cannot be replayed. The connection is exclusive and is not pooled. HTTP/1 framing is strict: informational 1xx heads are consumed, trailers land in their own `HeaderMap`, `max_header_bytes` bounds the head *and* each chunk-size line *and* the trailer section, and the reader refuses 101, a status outside 100-599, conflicting or duplicate `Content-Length`, a `Transfer-Encoding` whose final coding is not `chunked`, whitespace in a chunk-size line, obs-fold continuation lines, whitespace before a field-name colon, framing or routing fields in a trailer section, and a truncated body. HEAD, 204, 304 and a 2xx to CONNECT are bodyless | [`http_stream_client.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http_stream_client.mojo), [`test_stream_request_headers.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_stream_request_headers.mojo) |
| `.with_proxy(url)` + `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` / `ALL_PROXY` env — routes requests through an HTTP proxy via a `CONNECT` tunnel (both `http://` and `https://`; TLS runs over the tunnel via `TlsStream.connect_over_tcp`) | [`tests/http/test_client_proxy.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_client_proxy.mojo) |
| Module-level helpers: `get`, `post`, `put`, `patch`, `delete`, `head` — `post` with `String` body sets `Content-Type: application/json` automatically | `flare.http.client` |
| `Auth`, `BasicAuth(user, pass)`, `BearerAuth(token)` — both wires | `flare.http.auth` |
| `Response.json()`, `.text()`, `.raise_for_status()`, `.ok()`, `.status` | `flare.http.response` |

## Routing

| Surface | Where |
|---|---|
| `Router` — runtime trie with path parameters (`:name`), wildcards (`*`), method dispatch, 404 / 405-with-`Allow`. Routes are matched in place against the request path (no per-request segment list or per-route capture `Dict`; captures are written only for the winning route). `Handler & Copyable & Movable` so `srv.serve(router^, num_workers=N)` resolves to the multi-worker overload; boxed struct handlers shared across worker copies via an Arc-style refcount | [`router.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/router.mojo), [`tests/http/test_router_copy.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_router_copy.mojo) |
| `ComptimeRouter[ROUTES]`, `ComptimeRoute(method, path, handler)` — segments parsed at compile time, dispatch loop unrolled per route; as in `Router`, `*` is valid only as the last segment — a pattern with a middle `*` (e.g. `/files/*/meta`) matches nothing (404) instead of capturing the tail | [`comptime_router.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/comptime_router.mojo) |
| Application-scoped state via captured handlers — wrap your handler in a struct that holds shared state by value; for shared mutation, use a `flare.runtime.Pool` heap-address handle | [`state.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/state.mojo) |

## Handlers and extractors

### Handler traits

| Trait | What it gets | Where |
|---|---|---|
| `Handler` | `serve(req: Request) raises -> Response` | `flare.http.handler` |
| `CancelHandler` | `serve(req: Request, cancel: Cancel) raises -> Response`; `cancel.cancelled()` flips on peer FIN, deadline elapse, or graceful drain | [`cancel.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/cancel.mojo) |
| Deferred response: `defer(p)` with `Pending`, `Poll`, `Park`, `Waker` | A `Handler` returns `defer(p)` to park the request on an fd or a same-worker `Waker` and answer later without blocking the worker; works on h1, h2 and h3 (`serve`, `serve_http3`). `release` runs exactly once on completion, peer close, deadline (`handler_timeout_ms`, which `defer(p, deadline_ms=N)` can shorten per request; 504), drain or limit (`max_parked_per_conn` / `max_parked_per_worker`, 503 + `Retry-After`). See [Deferred responses](#deferred-responses) | [`deferred_response.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/deferred_response.mojo), [`test_deferred_response.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_deferred_response.mojo) |
| PostgreSQL client: `PgPool`, `PgCall`, `PgParams`, `PgResult` (`flare.pg`) | Pure-Mojo protocol v3 client for a deferred handler: prepared statements (extended query, text format), SCRAM-SHA-256 (a passwordless `trust` server only with the explicit `PgConfig.allow_trust` opt-in), optional TLS with no plaintext fallback, an address or a host name looked up off the worker for every new connection, one capped pool per worker (`max_connections`, `max_wait_ms`, `max_waiters`) with optional `idle_timeout_ms` and `max_lifetime_ms` retirement, every server byte bounded by `max_result_bytes`. See [PostgreSQL client](#postgresql-client) | [`db_gateway.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/db_gateway.mojo) (needs `DATABASE_URL`), [`tests/pg/`](https://github.com/ehsanmok/flare/tree/main/tests/pg/) |
| Deferred handler + Postgres + `SharedCache` together | Cache-aside API: a GET serves a `SharedCache` hit at once (`X-Cache: HIT`) or defers a `SELECT` and caches the row for a short TTL (`MISS`); a POST/PUT validates its JSON body (400 first), defers a parameterized `UPDATE` and invalidates the key only after it succeeded, leaving the cache untouched (empty 500) when Postgres rejects it. Runs on N workers that share one cache. Walkthrough, `docker run` line and seed SQL in [cookbook.md](cookbook.md#postgres-gateway-deferred-handlers-and-a-shared-cache) | [`db_gateway.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/db_gateway.mojo) |
| Redis client: `RedisPool`, `RedisCall`, `RedisReply` (`flare.redis`) | A cache shared across instances, for a deferred handler: `pool.get(key)`, `pool.set(key, value, px_ms=...)` / `ex_s=...` (a TTL is required) and `pool.delete(key)` return a `RedisCall` to poll from a `Pending`, the same way as `PgCall`. Optional AUTH (`user`, `password`) and optional TLS that is always verified, with no plaintext fallback. One capped pool per worker (`max_connections`, `max_wait_ms`, `max_waiters`); every reply bounded by `max_reply_bytes`; a malformed, truncated or oversized reply fails closed and its connection is never reused. Walkthrough in [cookbook.md](cookbook.md#redis-a-cache-shared-across-instances) | [`redis_cache.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/redis_cache.mojo) (needs `REDIS_ADDR`), [`tests/redis/`](https://github.com/ehsanmok/flare/tree/main/tests/redis/) |
| `ViewHandler` | Receives `RequestView[origin]` for zero-copy reads (no `String` materialisation) | `flare.http.handler` |
| `WithCancel[Inner]` | Adapt a `CancelHandler` to fit the `Handler` shape | `flare.http.handler` |
| `WithViewCancel[Inner]` | Same, for `ViewHandler` + `Cancel` | `flare.http.handler` |
| `FnHandler(fn)` / `FnHandlerCT(fn)` | Wrap a plain `def` as a `Handler` (runtime / comptime) | `flare.http.handler` |

### Extractors

Concrete typed extractors (`.value` is the parsed primitive):

| Extractor | Type | Source |
|---|---|---|
| `PathInt[name]` / `PathStr[name]` / `PathFloat[name]` / `PathBool[name]` | path parameter | [`extractors.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/extractors.mojo) |
| `QueryInt[name]` / `QueryStr` / `QueryFloat` / `QueryBool` | query string | [`extractors.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/extractors.mojo) |
| `OptionalQueryInt[name]` / `OptionalQueryStr` / `OptionalQueryFloat` / `OptionalQueryBool` | optional query | [`extractors.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/extractors.mojo) |
| `HeaderInt[name]` / `HeaderStr` / `HeaderFloat` / `HeaderBool` | request header | [`extractors.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/extractors.mojo) |
| `OptionalHeaderInt[name]` / `OptionalHeaderStr` / `OptionalHeaderFloat` / `OptionalHeaderBool` | optional header | [`extractors.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/extractors.mojo) |
| `Peer` | client `SocketAddr` from accept path | `flare.http.extract` |
| `BodyBytes` / `BodyText` | raw request body | `flare.http.extract` |
| `Json[T]` | JSON-decoded body | `flare.http.extract` |
| `Form[T]` | `application/x-www-form-urlencoded` body | [`forms.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/forms.mojo) |
| `Multipart` | `multipart/form-data` body | [`multipart_upload.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/multipart_upload.mojo) |
| `Cookies` | inbound `Cookie:` header → `CookieJar` | [`request_cookies.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/request_cookies.mojo) |

Extractor traits + reflective adapter:

| Surface | What it does | Where |
|---|---|---|
| `Extractor` trait | Anything that pulls a value from a `Request` | `flare.http.extract` |
| `Extracted[H]` | Reflects on a struct's fields, runs every extractor before `serve`; malformed input becomes a sanitised 400. Copies a registration-time prototype per request, so pre-set fields survive | [`extractors.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/extractors.mojo) |
| `State[T]` | No-op extractor field carrying registration-time state (DB pool, config, cache) alongside request-derived extractors -- the analogue of axum's `State(db)`. Set it on a prototype `H`, then `Extracted[H](proto^)` | [`extractors.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/extractors.mojo) |

Custom types are handled by writing your own `Extractor` struct
that pulls and validates the value from the request. The
extractor surface is intentionally concrete — every type is
named — so the IDE, the compiler, and the reader all see the
same shape.

## Deferred responses

A handler that has to wait for something else (a database, an upstream
HTTP call, a cache fill) can finish its response later without blocking
the worker thread.

The handler returns `defer(p)`, where `p` is a value of your own type
that implements `Pending`. The worker *parks* the request and goes on
serving other connections. It calls `p.poll` again only when the file
descriptor `p` named is ready, or when another component on the same
worker calls the request's `Waker`. `poll` eventually returns the final
`Response`. On every way out, `p.release(reason)` is called exactly once.

`defer(p)` returns an ordinary `Response` (a placeholder with status 0),
so `Router`, middleware and extractors compose unchanged.

Runnable example: [`examples/intermediate/deferred_response.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/deferred_response.mojo).

### Deferred API

Everything is in `flare.http.deferred` (also re-exported by `flare.http`
and `flare.prelude`).

```mojo
trait Pending(Deinitable, Movable):
    def poll(mut self, mut park: Park) raises -> Poll: ...
    def release(mut self, reason: Int): ...

Poll.ready(resp)      # done: resp goes out through the normal write path
Poll.readable(fd)     # park until fd is readable (or hung up / errored)
Poll.writable(fd)     # park until fd is writable (non-blocking connect)
Poll.woken()          # park until this request's Waker.wake() is called

park.cancel()         # Cancel token: SHUTDOWN once a drain has started
park.waker()          # Waker: wake() resumes this request (same worker)

defer(p) -> Response  # box p, return the placeholder
defer(p, deadline_ms=200)  # same, expiring after min(200, handler_timeout_ms)
```

Rules for a `Pending`:

- It owns what it needs (copies of request fields, its socket, buffers).
  It must not borrow from the `Request`.
- `poll` runs on the owning worker only, never re-entrantly, and never
  after `release`.
- The **first** `poll` runs right after the handler returns, before any
  readiness. It must not read a blocking socket: return
  `Poll.readable(fd)` and read on the next call.
- Every later `poll` follows a readiness event or a wake, so one read
  will not block. If more is needed, return `Poll.readable(fd)` again.
- A parked request waits on exactly one source at a time.
- The worker stops watching the fd before it calls `poll` or `release`,
  so closing the fd in either is safe. Close owned fds in `release`.
- `release(reason)` gets a `CancelReason`:

  | Reason | When |
  |---|---|
  | `NONE` | `poll` returned `Poll.ready` |
  | `PEER_CLOSED` | peer FIN or reset, h2 `RST_STREAM`, h3 `RESET_STREAM` / `STOP_SENDING`, connection closed |
  | `TIMEOUT` | parked longer than its deadline (`min(deadline_ms, handler_timeout_ms)`) |
  | `SHUTDOWN` | still parked when the drain window ended |
  | `REJECTED` | a park limit, a raising `poll`, an invalid fd, or a path that cannot park |

### Where it works

| Entry point | Deferral |
|---|---|
| `HttpServer.serve` (h1, h2, h2c, TLS; one or N workers) | supported |
| `HttpServer.serve_http3` | supported |
| `serve_cancellable`, `serve_streaming` (`StreamConn.send_response`), the io_uring buffer-ring loop | not supported: the request is answered 500 and the `Pending` is released with `REJECTED` |
| `TestClient` | no wire: the test gets the placeholder back (`resp.is_deferred()`); dropping it releases with `REJECTED` |
| `H2cTestClient` | answered 500, released with `REJECTED` |

With N workers each worker serves its own copy of the handler, and a
parked request stays on the worker that parsed it. A handler that owns
client state (a pooled upstream connection) must give each copy its own.

### Limits and failure behaviour

Everything fails closed. No text from a `Pending` reaches the peer.

| Event | Wire result | `release` |
|---|---|---|
| `poll` returns `Poll.ready(resp)` | `resp` | `NONE` |
| more than `max_parked_per_worker` or `max_parked_per_conn` parked | `503`, `Retry-After: 1`, empty body; never polled | `REJECTED` |
| `poll` raises | sanitized `500` (the message only with `expose_error_messages`) | `REJECTED` |
| `poll` names a negative fd or one the loop owns, or returns another deferral | `500` | `REJECTED` |
| parked longer than its deadline (`min(deadline_ms, handler_timeout_ms)`) | `504`, empty body; on h1 with `Connection: close` | `TIMEOUT` |
| peer closes or resets | nothing | `PEER_CLOSED` |
| h1: the peer's FIN was read together with the request (`nc -N`, `shutdown(SHUT_WR)` right after sending) | the response, with `Connection: close` | `NONE` if it completes |
| `drain(t)` | the cancel token turns `SHUTDOWN` at once; the request may still complete until `t` | `NONE` if it completes |
| still parked at the end of the drain window | `503`, best effort | `SHUTDOWN` |
| `handler_timeout_ms == 0` | every deferral is refused with `500` (a park would be unbounded), with or without `deadline_ms` | `REJECTED` |
| middleware wrote a body into the placeholder | `500` | `REJECTED` |

`ServerConfig` fields:

- `max_parked_per_conn` (default 100): per connection. It matters on h2
  and h3, where one connection carries many streams.
- `max_parked_per_worker` (default 16_384): per worker.
- `handler_timeout_ms` (default 30_000): the parked deadline. It is
  absolute from the moment of parking and is not re-armed by a re-park.
  A route can shorten it for one request with `defer(p, deadline_ms=N)`:
  that request expires after `min(N, handler_timeout_ms)`, measured from
  the same moment. A route can never extend the server bound, and
  `deadline_ms <= 0` (the default) keeps `handler_timeout_ms`.

Requests that answer without deferring never touch the park table, so a
full table does not affect plain routes.

While an HTTP/1.1 request is parked:

- No pipelined request on that connection is dispatched until the
  deferred response has been written. Responses to pipelined requests
  that were served *before* it are written at once.
- The idle timer does not run; the parked deadline bounds the request.
- Bytes the peer sends are buffered up to `max_header_size`. Past that
  the worker stops reading from the connection until the response is
  ready.
- A FIN that arrives *after* the request parked releases it with
  `PEER_CLOSED` and nothing is written, whether the peer closed or only
  shut down its write side: the two look the same to the server. This
  differs from a synchronous handler, whose response is already written
  by then. A FIN read *together with* the request is a half-close: the
  request stays parked and is answered, then the connection closes. The
  worker does not watch that connection meanwhile, so a later reset is
  seen only when the response is written or the deadline passes.

`HttpServer.park_stats()` returns counters summed over the workers
(`parked`, `admitted`, `completed`, `released_*`, `rejected`,
`stale_wakes`). At rest `admitted == completed + released_peer +
released_timeout + released_shutdown + released_error + parked`.

### Wakers and shared sockets

`park.waker()` gives a `Waker` that another component **on the same
worker** can call to resume the request, for example the leader of a
coalesced cache fill waking its followers, which parked with
`Poll.woken()`.

- `wake()` returns `True` for a live request. Wakes before the next poll
  coalesce into one poll.
- `wake()` on a request that has already ended returns `False` and counts
  `stale_wakes`. It never reaches another request that reused the slot.
- `wake()` from another thread raises. A producer on another thread
  signals through an fd (an `eventfd`) that the `Pending` parks on.
- A `Waker` is valid while the worker that issued it is serving.

Several parked requests may wait on the same fd, for example one
multiplexed upstream socket:

- every request with an outstanding reply parks on the shared fd;
- a readiness event polls the request that has waited longest;
- that request reads every reply available, files each one under its
  tag, calls `wake()` for the requests they belong to, and returns `Poll.ready` if its
  own reply is in, else `Poll.readable(fd)` again;
- the fd stays registered while any request waits on it.

Polls are bounded per loop turn: each turn polls the requests whose fd
was ready and the ones woken before the turn's park phase. A wake issued
during that phase is polled in the next turn, so a wake loop cannot
starve I/O.

### Middleware and deferred responses

Middleware that runs before the handler (auth, rate limit, `RequestId`)
is unaffected. Middleware that adds headers on the way out adds them to
the placeholder; when the final response is written, each placeholder
header the final response does not set itself is appended.

Middleware that inspects or rewrites the body sees the placeholder, not
the final response:

- `Compress` does not compress a deferred body.
- `Conditional` adds no ETag and answers no 304 for a deferred body.
- `Retry` does not retry a deferred response.
- `Cache` never stores a placeholder.
- `Logger`, `StructuredLogger` and `Metrics` record status 0.
- `PostHocDeadline`, and any wrapper that builds a fresh `Response`,
  drops the placeholder: the request is answered with the wrapper's
  response (or 500) and the `Pending` is released with `REJECTED`.

`Response.is_deferred()` lets a wrapper skip its post-processing. The
shipped wrappers are checked in
[`tests/http/test_deferred_middleware.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_deferred_middleware.mojo).

### Cost when nothing defers

`Response` grows by one word. Each dispatch site tests it once. Each
loop turn tests "is anything parked" once. Nothing is allocated, no
syscall is made and no timer is armed until a handler returns
`defer(...)`.

## PostgreSQL client

`flare.pg` runs SQL statements against PostgreSQL from a
[deferred handler](#deferred-responses), without blocking the worker thread. It
is written in Mojo: no libpq. It speaks protocol v3 with the
extended-query flow (prepared statements, text format), authenticates
with SCRAM-SHA-256, optionally over TLS, and keeps a pool of connections
per worker thread with a hard cap.

One `PgCall` is one execution of one statement. Connect, TLS, SCRAM and
the statement all run on non-blocking sockets; while a call waits, its
request is parked and the worker serves other connections.

Import from `flare.pg`. It is not part of `flare.prelude`.

### PostgreSQL example

```mojo
from flare.prelude import *
from flare.http.deferred import Park, Pending, Poll, defer
from flare.net import SocketAddr
from flare.pg import (
    PgCall,
    PgConfig,
    PgErrorKind,
    PgParams,
    PgPool,
    PgStatement,
)


def _strict_int(s: String) -> Optional[Int]:
    """Digits only, 1..18 of them, so the value cannot overflow."""
    if s.byte_length() == 0 or s.byte_length() > 18:
        return None
    var v = 0
    for b in s.as_bytes():
        if b < UInt8(ord("0")) or b > UInt8(ord("9")):
            return None
        v = v * 10 + Int(b - UInt8(ord("0")))
    return v


struct ItemQuery(Pending):
    """One SELECT. Owns its PgCall; borrows nothing from the request."""

    var call: PgCall

    def __init__(out self, var call: PgCall):
        self.call = call^

    def poll(mut self, mut park: Park) raises -> Poll:
        var done = False
        var kind = 0
        var text = String()
        try:
            done = self.call.poll(park)
        except e:
            kind = e.kind
            text = String(e)
        if kind == PgErrorKind.UNAVAILABLE or kind == PgErrorKind.LIMIT:
            return Poll.ready(
                Response(status=503, reason="Service Unavailable")
            )
        if kind == PgErrorKind.PROTOCOL:
            return Poll.ready(Response(status=502, reason="Bad Gateway"))
        if kind != 0:
            raise Error("pg failed: " + text)  # logged; the peer gets a 500
        if not done:
            return self.call.wait()
        var res = self.call.take_result()
        if res.rows() == 0:
            return Poll.ready(Response(status=404, reason="Not Found"))
        return Poll.ready(
            ok(String(res.int(0, 0)) + "," + String(res.text(0, 1)))
        )

    def release(mut self, reason: Int):
        pass  # dropping `call` returns or closes its connection


@fieldwise_init
struct GetItem(Copyable, Handler):
    var pool: PgPool
    var stmt: PgStatement

    def serve(self, req: Request) raises -> Response:
        var parts = req.url.split("/")
        var id = _strict_int(String(parts[len(parts) - 1]))
        if not id:
            return Response(status=400, reason="Bad Request")
        var p = PgParams()
        p.add(id.value())  # bound as $1, never spliced into the SQL
        return defer(ItemQuery(self.pool.call(self.stmt, p^)))


def main() raises:
    var cfg = PgConfig(
        addr=SocketAddr.localhost(5432),
        user="app",
        password="secret",
        database="app",
        max_connections=4,  # per worker: 8 workers -> at most 32 backends
    )
    var pool = PgPool(cfg^)
    var stmt = pool.prepare("SELECT id, name FROM items WHERE id = $1")
    var srv = HttpServer.bind(SocketAddr.localhost(8080))
    srv.serve(GetItem(pool^, stmt), num_workers=8)
```

The runnable version, with a `SharedCache` in front and an UPDATE that
invalidates it, is [`db_gateway.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/db_gateway.mojo);
[cookbook.md](cookbook.md#postgres-gateway-deferred-handlers-and-a-shared-cache)
has the `docker run` line and the seed SQL. The same shape runs against
a real server in
[`tests/pg/test_pg_live.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/pg/test_pg_live.mojo).

### PostgreSQL API

| Type | What it is |
|---|---|
| `PgConfig` | Address, credentials, TLS and limits. Checked when the pool is built. |
| `PgPool` | A shared handle to one pool. Copies (one per worker, per route, per request) all reach the same pool. |
| `PgStatement` | Handle to SQL registered with `pool.prepare(sql)`. |
| `PgParams` | Positional parameters `$1..$n`: `add(Int)`, `add(String)`, `add_null()`. |
| `PgCall` | One execution: `pool.call(stmt, params^)`, then `poll(park)`, `wait()` and `take_result()` from a `Pending`. |
| `PgResult` | Rows of one statement: `rows()`, `columns()`, `rows_affected()`, `column_name(c)`, `is_null(r, c)`, `text(r, c)`, `bytes(r, c)`, `int(r, c)`. |
| `PgError`, `PgErrorKind` | The one error type; `kind` is one of the values below. |
| `PgPoolStats` | Counters of the calling worker's sub-pool, from `pool.stats()`. |

**Statements are registered up front.** `prepare` works only while the
pool handle has never been copied; once a handler holds a copy it
raises. SQL therefore cannot be built from request data, and workers
read the statement registry without locks. Each connection sends
`Parse` for a statement the first time it runs it, and only `Bind` /
`Execute` after that.

**A call belongs to one worker.** `pool.call` binds the call to the
calling thread and its sub-pool, and `poll` must run on that thread,
which is what a `Pending` does.

**Values are text.** Parameters are sent, and columns are returned, in
PostgreSQL's text format. `int(r, c)` parses a decimal column and raises
on NULL or on anything else.

### PostgreSQL configuration

| Field | Default | Allowed | Meaning |
|---|---|---|---|
| `addr` | `addr` or `host` | | A resolved `SocketAddr`. |
| `host`, `port` | `host` or `addr` | `host`: 1..1024 bytes, no NUL; `port`: 1..65535 | `PgConfig(host="db.internal", port=5432, ...)`. A host name, looked up again for every new connection (see [Host names](#host-names)), or an IP literal, used as is. |
| `user`, `password`, `database` | required | at most 1024 bytes, no NUL | Credentials. `user` may not be empty. An empty `database` selects the one named after the user, as PostgreSQL does. |
| `tls` | `None` | | See below. |
| `max_connections` | 4 | 1..1024 | Connections **per worker thread**. |
| `max_result_bytes` | 1 MiB | 8 KiB..256 MiB | Bytes the server may send for one call, notices included. |
| `max_wait_ms` | 10 000 | 0..600 000 | Longest a call waits for a connection. 0: never wait. |
| `max_waiters` | 1024 | 0..1 000 000 | Calls that may wait in one worker's queue. 0: never wait. |
| `allow_trust` | `False` | | Also accept a server that asks for no password (`trust`). See [Passwordless servers](#passwordless-servers-allow_trust). |
| `idle_timeout_ms` | 0 | 0..86 400 000 | Close a connection left idle this long. 0 disables it (never). See [Idle timeout and max lifetime](#idle-timeout-and-max-lifetime). |
| `max_lifetime_ms` | 0 | 0..86 400 000 | Never hand a connection this old to a new call, and close it. 0 disables it (never). |
| `pipeline_depth` | 16 | 1..64 | Maximum in-flight pipelined queries per PostgreSQL connection. Set to `1` to disable pipelining. |

Every field is also a constructor keyword argument; set them before
building the pool. An invalid config
raises in `PgPool(cfg)`, never at first use.

#### PostgreSQL over TLS

| `tls` | libpq equivalent | What you get |
|---|---|---|
| `None` | `sslmode=disable` | Plaintext. Use only on a trusted network. |
| `TlsConfig(ca_bundle=..., server_name=...)` | `verify-full` | Encrypted, and the server's certificate chain and name are verified. An empty `server_name` means the configured `host` name; it is required with `addr` or an IP literal `host`, which give no name to verify. An empty `ca_bundle` uses the default CA bundle. |
| `TlsConfig.insecure()` (`verify=NONE`) | `require` | Encrypted, but the server is **not** authenticated: an active attacker can impersonate it. |

With `tls` set there is no fallback to plaintext. If the server answers
the TLS request with "no", or the handshake or verification fails, the
call fails with `UNAVAILABLE` and no startup message, user name or
password is sent. Client certificates and ALPN are not supported and are
refused by `PgConfig.check`.

Authentication is SCRAM-SHA-256. A server that asks for cleartext or MD5
passwords (or Kerberos, GSS, SSPI) or offers only `SCRAM-SHA-256-PLUS`
is refused with `AUTH`. By default, so is a server that skips
authentication (`trust`). Channel binding is not implemented, so with
`verify=NONE` SCRAM alone does not stop a relay attack; use verified
TLS.

#### Passwordless servers (`allow_trust`)

`PgConfig(..., allow_trust=True)` (in the spirit of libpq's
`require_auth`) also accepts a server that answers the startup message
with AuthenticationOk and asks for no password, which is what a pg_hba
`trust` rule does. Nothing is sent to such a server before the first
statement, and the configured password, if any, is never sent and is
wiped from the connection.

What stays refused with the setting on:

- cleartext and MD5 passwords, and every other method but SCRAM: the
  password is never sent in a form the server could read or replay;
- AuthenticationOk once SCRAM has started and before the server's
  signature is verified: a server that asks for SCRAM must finish it;
- with `tls` set, anything before the TLS handshake, verification
  included, has finished.

If the server asks for SCRAM, SCRAM runs as without the setting, and a
wrong password still fails with `AUTH`.

**The risk.** With `allow_trust` the server is no longer authenticated,
for every connection of the pool, including when the real server uses
SCRAM: anyone who can answer on the server's address (a spoofed DNS
answer, a hijacked address, a
process that took the port) can reply AuthenticationOk without a
password, then see every statement and parameter and forge results.
Only two things contain this: a network you trust end to end (loopback
on a host you control, a local container network, a private link), or
verified TLS (`TlsConfig` with a CA and `server_name`), which
authenticates the server by its certificate instead. On the server
side, `trust` lets any client that reaches it in; that is the server
operator's choice. Keep the setting off for anything else.

### The pool

Each worker thread has its own sub-pool of at most `max_connections`
connections, created on that worker's first call. The server therefore
sees at most (workers that used the pool) × `max_connections` backends
from one flare process. Size PostgreSQL's `max_connections` for that
product.

A call takes an idle connection if there is one, else opens a new one if
the sub-pool is below its cap, else waits:

- A freed connection goes to the **oldest** waiting call.
- A call that has waited `max_wait_ms` fails with `UNAVAILABLE`.
- A call that would be waiter number `max_waiters + 1` fails with
  `UNAVAILABLE` at once.

The wait limit is driven by one timer file descriptor per sub-pool,
created the first time a call has to wait (`timerfd` on Linux, a kqueue
timer on macOS). A worker that never queues a call never creates it.

`max_wait_ms` defaults to 10 s, below `ServerConfig`'s default
`handler_timeout_ms` (30 s), so a request that waits the full time gets
the pool's 503 before the server's 504. Keep `max_wait_ms` below
`handler_timeout_ms` if you change either.

**Reuse.** A connection goes back to the pool only when the server
reports it idle and outside a transaction, with nothing left unread.
Before a pooled connection is used again it is checked once; a dead one,
or one with unexpected bytes waiting, is closed and replaced without
failing the call. A connection that ends a statement inside a
transaction block (a statement such as `BEGIN`) is closed, so no call
ever inherits another call's transaction.

**Reconnecting.** When a new connection fails for a transport reason
(refused, reset, TLS failure, the server starting up or shutting down),
the sub-pool stops opening connections for a short time: 50 ms, doubling
on each further failure up to 1 s, and reset by the first success.
Calls that would need a new connection inside that window fail with
`UNAVAILABLE` immediately. The next call after it connects again, with
TLS and SCRAM redone; nothing needs restarting. A wrong password is not
a transport failure and does not start the window.

#### Host names

With `PgConfig(host="db.internal", port=5432, ...)`, every new connection
starts by looking the name up, so a database that moves to another
address (a failover, a re-pointed DNS record) is found again by the next
connection, with no restart. A connection already in the pool is used
without a lookup. An IP literal (`"10.0.0.5"`, `"::1"`) is never looked
up and behaves exactly like `addr=`.

- **The worker never blocks.** The lookup (`getaddrinfo`, so
  `/etc/hosts`, `resolv.conf` and `nsswitch.conf` apply) runs on a
  short-lived OS thread, through `flare.dns.BackgroundResolver`; the call
  waits on a pipe like any other parked call while the worker serves
  other requests. Each worker has at most one lookup in flight per pool,
  and the new connections that start meanwhile share it.
- **A lookup is part of the connection attempt.** It runs with a pool
  slot already reserved, so `max_connections`, `max_wait_ms` and
  `max_waiters` apply unchanged: calls queued behind it wait at most
  `max_wait_ms`.
- **Address order.** The returned addresses are tried in the resolver's
  order. A refused or unreachable address moves on to the next within
  the same attempt; when all fail, the call fails with `UNAVAILABLE`.
  TLS, authentication and startup failures are never retried on another
  address.
- **Failures.** A lookup that fails, times out or returns no address
  fails the calls waiting for it with `UNAVAILABLE` (the message names
  neither the host nor the resolver's reason) and starts the reconnect
  backoff above, once per lookup. Calls inside the window fail at once,
  with no lookup, so a dead resolver is not hammered. A call that waited
  for a lookup checks the window again when it arrives, so if another
  attempt failed meanwhile it fails at once too, with no dial.
- **TLS.** With `server_name` empty, the certificate is verified against
  the configured `host`, never against an address or name from the DNS
  answer. A host name is no reason to drop verified TLS: without it, a
  spoofed DNS answer is an address attacker (see the risk above).
- **Limits.** There is no address cache and no lookup timeout of
  flare's own: a lookup ends when the system resolver gives up
  (`resolv.conf` `timeout` × `attempts`). If that is longer than
  `handler_timeout_ms`, the request ends with the server's 504 first.
  There is no per-address connect timeout either: an address that never
  answers holds the attempt until the request's deadline.
  `PgPool.stats()` counts `lookups` and `lookups_failed`.

#### Idle timeout and max lifetime

Both are off (0) by default.

- **`idle_timeout_ms`**: a connection that has sat idle in the pool this
  long is closed. It is never handed to another call.
- **`max_lifetime_ms`**: a connection is never handed to a new call once
  it is this old, counted from when its slot was reserved, before the
  connect. A connection that reaches the limit while it runs a statement
  finishes the statement and is closed when it returns to the pool, never
  in the middle. A call waiting behind it gets a new connection.

A retired connection gets a Terminate message and is then closed, so the
server ends its backend at once. The next call opens a new connection,
with TLS and SCRAM, and does not fail because of the retirement.

There is no reaper thread and no timer per connection. An idle connection
is checked for both limits when its worker's sub-pool is next touched:
by a new call or by `pool.stats()` on that worker. So `stats()` can close
connections. A worker that gets no calls keeps its expired idle
connections open until its next call, but never uses them. Retiring a
connection costs one TCP, TLS and SCRAM setup on the next call. Use
seconds or more, not milliseconds.

#### Pool stats

`pool.stats()` returns the calling worker's counters: `open`, `idle`,
`leased`, `waiting`, `peak_open`, `opened`, `closed`, `calls_ok`,
`calls_failed`, `broken`, `closed_idle` (closed past
`idle_timeout_ms`) and `closed_lifetime` (closed past
`max_lifetime_ms`), `lookups` and `lookups_failed` (host name lookups,
see [Host names](#host-names)). At any time `open == idle + leased`,
`opened - closed == open` and `closed_idle + closed_lifetime <= closed`.
`broken` is 0 whenever no call is running.

### PostgreSQL errors

`PgCall.poll` raises `PgError`. Its `message` is for logs only. Do not
put it, the SQLSTATE or the SQL in a response; the example above returns
empty 503 and 502 bodies and lets everything else become flare's
sanitised 500.

| `PgErrorKind` | When | Connection | Suggested response |
|---|---|---|---|
| `SERVER` | The server rejected this statement (constraint, syntax, bad value). `sqlstate` is set. | Reused | 500, or your own mapping of `sqlstate` |
| `UNAVAILABLE` | No connection in time, queue full, backoff window, connect refused, TLS refused or failed, connection lost, server shutting down. | Closed | 503 |
| `AUTH` | Wrong password, or the server asked for a method flare refuses. | Closed | 500 |
| `PROTOCOL` | A malformed, truncated or unexpected server message. | Closed | 502 |
| `LIMIT` | The call's server bytes exceeded `max_result_bytes`, or another protocol cap. | Closed | 503 |
| `INTERNAL` | Misuse: a call polled off its thread or after it failed, or more than 256 threads on one pool. | | 500 |

flare does not retry a statement. `UNAVAILABLE` means a retry on a new
connection may succeed, but whether the statement already ran on the
server is unknown once it was sent.

### A request that goes away mid-statement

When the client disconnects, the request passes `handler_timeout_ms`, or
the server drains, flare releases the parked request and drops its
`PgCall`. What happens then:

- A call still waiting in the queue just leaves it.
- A call that holds a connection with a statement in flight **closes
  that connection**. It is never returned to the pool, so the next call
  cannot read the abandoned statement's rows.

flare does not send a PostgreSQL cancel request. Closing the socket does
not by itself stop the statement: stock PostgreSQL notices the closed
connection only when it next reads from or writes to it, so the
statement can run to completion. Two consequences:

- The slot is free as soon as the socket is closed, while the backend is
  still busy. After many abandoned slow statements the server can
  briefly hold more backends than workers × `max_connections`.
- A client that keeps starting a slow statement and disconnecting can
  keep backends busy.

Set these on the server (or on the role flare connects as) to bound it:

| Setting | Effect |
|---|---|
| `statement_timeout` | Ends any statement that runs longer. The simplest bound. |
| `client_connection_check_interval` (PostgreSQL 14+) | The server checks during a statement whether the client is still connected and stops if not. |
| `idle_in_transaction_session_timeout` | Not needed for flare's own connections (they never stay in a transaction), but a sound default for the role. |

Keeping `handler_timeout_ms` and `max_parked_per_worker` at sensible
values bounds how many statements can be in flight in the first place.

### PostgreSQL limits

| Limit | Value |
|---|---|
| Statements per pool | 256 |
| SQL text | 64 KiB, no NUL |
| Parameters per statement | 65 535 |
| Columns per result | 1664 |
| Server bytes per call | `max_result_bytes` |
| Worker threads per pool | 256 |
| SCRAM iterations accepted | 4096..100 000 |
| SCRAM salt | at most 64 bytes |
| Buffer memory kept per idle connection | 64 KiB for each of the read and write buffers |

Anything over a limit fails the call (or `prepare`); nothing is
truncated.

### Not supported

Transactions that span calls, `COPY`, `LISTEN` / `NOTIFY`, the
simple-query protocol, binary format, pipelining, more than one
statement in flight per connection, MD5 or cleartext passwords, channel
binding, client certificates, connection strings (DSNs) and cancel
requests.

### Server-side cost

Requests that do not use `flare.pg` pay nothing. A call on a pooled
connection costs one liveness check (a non-blocking `recv` peek), one
clock read and integer bookkeeping on top of the protocol messages.

### Verification

- Unit and driver tests in [`tests/pg/`](https://github.com/ehsanmok/flare/tree/main/tests/pg/): the wire codec
  against golden bytes, SCRAM against the RFC 7677 vector, the session
  state machine, the pool ledger, and the whole driver against a
  scripted backend (plain and TLS).
- Fuzz and property harnesses: `fuzz_pg_wire`, `fuzz_pg_scram`,
  `fuzz_pg_session`, `prop_pg_wire_roundtrip`, `prop_pg_pool_ledger`.
- Lean models in [`formal/`](https://github.com/ehsanmok/flare/blob/main/formal/README.md): the pool accounting
  (`Kernels/PgPool.lean`, idle timeout and max lifetime included: only
  idle connections are reaped, an expired one is never leased or kept,
  and each retirement is counted once in `closed`) and the
  accepted-message table with its
  `allow_trust` gate (`Kernels/PgSession.lean`: the gate differs from
  the table only at an AuthenticationOk at startup, and only with the
  setting on), both differentially tested against the
  Mojo code, plus the frame splitter and the SCRAM server-first checks.
- The threats considered are listed in
  [threat-model.md](threat-model.md#a4-the-database-server-flarepg).

## Middleware

Each layer is itself a `Handler` that holds another `Handler`. Stack
by nesting structs:

    CatchPanic(Logger(RequestId(router^)))

**Changed in v0.11 (breaking).** A layer binds its inner handler as
`Handler & Copyable`. It used to also require `Defaultable`, which
meant a handler carrying required state could not be wrapped at all
without adding a dummy field to satisfy the bound. The no-argument
form each layer offered is gone with it: write `Logger(MyHandler())`
rather than `Logger[MyHandler]()`.

| Layer | Behaviour | Where |
|---|---|---|
| `Logger[Inner]` | Space-delimited per-request line (`[flare] GET /users 200 12ms`) | [`middleware.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/middleware.mojo) |
| `RequestId[Inner]` | Generate / propagate `X-Request-Id` | [`middleware_stack.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/middleware_stack.mojo) |
| `AltSvc[Inner]` | Advertise the HTTP/3 endpoint (`Alt-Svc: h3=":port"; ma=...`, RFC 7838) on HTTP/1.1 and HTTP/2 responses, so browsers move to HTTP/3; a handler's own `Alt-Svc` is kept | [`test_middleware.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_middleware.mojo) |
| `Compress[Inner]` | gzip (default via thread-local encoder) / brotli (opt-in via `enable_brotli=True`) / identity content-encoding via q-value negotiation; small-body / already-encoded / partial-content (206, `Content-Range`) skip. Every other response carries `Vary: Accept-Encoding`, including the identity variant (no `Accept-Encoding`, identity preferred, every coding refused), so shared caches keep the variants apart; skipped responses get no `Vary` | [`middleware_stack.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/middleware_stack.mojo), [`brotli.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/brotli.mojo) |
| `CatchPanic[Inner]` | Convert handler panic to sanitised 500 | [`middleware_stack.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/middleware_stack.mojo) |
| `Cors[Inner]` + `CorsConfig` | WHATWG Fetch CORS protocol; permissive / allowlist / preflight short-circuit / credentials echo / exposed-headers / max-age. The allowlist is a set, independent of entry order: with `allow_credentials`, a `*` entry authorises nothing (a credentialed response may not use `*`) and the listed origins are matched wherever they appear. Every response carries `Vary: Origin`, including those without an `Origin`, from a rejected origin and the 403 to a rejected preflight, so shared caches keep CORS and non-CORS responses apart | [`cors.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/cors.mojo) |
| `Conditional[Inner]` | RFC 9110 §13 preconditions: `If-Match` / `If-None-Match` (304 / 412), `If-Modified-Since` / `If-Unmodified-Since`; opt-in auto-ETag from FNV-1a body hash via `Conditional.with_auto_etag`. On unsafe methods, `Conditional.with_validators(inner, lookup)` checks preconditions *before* the handler runs, from a `ValidatorLookup` returning the resource's current `Validators`. **Changed in v0.11 (breaking)**: without a lookup, an unsafe method's preconditions are left to the handler and its response passes through unchanged (it used to run the handler and then rewrite to 412, after the write had happened); only 2xx responses to GET / HEAD are rewritten to 304 / 412 | `flare.http.conditional` |
| `FileServer.new(root)` | Static file serving with GET / HEAD + RFC 9110 §14.4 single-Range, MIME inference, path safety (`..` / NUL / absolute path rejection), `index.html` directory fall-through. Opt-in `FileServer.new(root, precompressed=True)` serves `<file>.br` / `<file>.gz` (like nginx `gzip_static`) to a GET or HEAD without `Range` whose `Accept-Encoding` prefers that coding, with `Content-Encoding` and the original file's `Content-Type`; siblings open through the same check (one `openat2` on a link-free path, the realpath fallback otherwise), never stand in for a missing file, and every response carries `Vary: Accept-Encoding`. `Accept-Encoding` is parsed once per request, and the fallback from br to gzip reuses its weights. On Linux a path with no `..` after the root opens with one `openat2(RESOLVE_NO_SYMLINKS)`; refusing every symlink keeps it under the root with no gap between check and open, for one `open` and one `fstat` instead of a realpath walk, two `stat`s and an `open`. Paths through any symlink, the root's own included, fall back to a realpath-under-root check (so a re-pointed root symlink confines requests to its new target), whose root is resolved once in `new` and reused only while it is still the same directory (device and inode) the root names | [`static_files.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/static_files.mojo) |
| `Retry[Inner]` + `RetryPolicy` | Re-invoke the inner handler up to `max_attempts` times on 5xx; RFC 9110 §9.2.2 idempotent-method gate on by default (GET / HEAD / PUT / DELETE / OPTIONS retry; POST / PATCH pass through once unless `retry_only_idempotent` is `False`). Optional exponential backoff with jitter via `RetryPolicy(backoff_base_ms, backoff_max_ms, backoff_jitter_ms)` | [`reliability.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/reliability.mojo) |
| `PostHocDeadline[Inner]` | **Post-hoc** wall-clock guard: invokes the inner handler synchronously, then if the elapsed time exceeds `budget_ms`, replaces the response with a sanitised 504. Does **not** cancel the inner handler mid-execution -- it only refuses the response that was produced too late. `budget_ms <= 0` is the explicit "disabled" sentinel that always trips 504. The cancel-cell wiring that would let the deadline preempt the inner handler is a future addition. | [`reliability.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/reliability.mojo) |
| `RateLimit[Inner]` | Token-bucket admission gate: admits `rate_per_sec` req/s with a `burst` depth, rejects with `429 Too Many Requests` once the bucket is empty (inner handler never invoked on rejection). `rate_per_sec <= 0` disables it. The refill is exact for any idle time (the elapsed time is clamped to the time that fills the bucket); `burst * 1e9` and `rate_per_sec` must stay below 2^62 | [`reliability.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/reliability.mojo) |
| `PerClientRateLimit[Inner]` + `peer_ip_key` | One token bucket per client key (default: the peer IP without the port; pass `key=` for anything else), `rate_per_sec` with a `burst` depth. Over the limit: `429` with `Retry-After` (whole seconds, at least 1) and an empty body; the inner handler never runs. Every copy of the handler, so every worker of `serve(h, num_workers=N)`, shares one table of at most `max_keys` buckets (default 10,000, memory fixed at construction, about 200 bytes per key). A full table replaces its least recently used bucket only once that bucket has refilled; otherwise the new client gets `503` + `Retry-After: 1` and nothing is stored, so key churn never grants a second burst. Keys over `MAX_RATE_KEY_BYTES` (128) get `400`. The constructor raises on `rate_per_sec <= 0`, `max_keys` outside `1..=2^20`, or values past the 2^62 arithmetic bounds | [`per_client_rate_limit.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/per_client_rate_limit.mojo), [`tests/http/test_per_client_rate_limit.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_per_client_rate_limit.mojo) |
| `CircuitBreaker[Inner]` | Opens after `failure_threshold` consecutive failures (5xx or raise), fast-fails with `503` for `cooldown_ms` (counted from when the failing call returned, so a slow failure does not use up the cooldown), then a single half-open probe (other calls keep fast-failing with `503` while it is in flight); success closes it. `failure_threshold <= 0` disables it | [`reliability.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/reliability.mojo) |
| `negotiate_encoding(Accept-Encoding) -> Encoding` | RFC 9110 §12.5.3 q-value parser exposed for direct use. A coding takes the largest weight of an entry naming it, else the weight of `*`; the highest non-zero weight wins (ties br > gzip > identity), independent of entry order, and `identity;q=0, *` never selects identity. A bare `*` therefore picks br / gzip rather than identity. The header is parsed in place in one pass, with no allocation per entry | `flare.http.middleware` |

## HTTP caching (RFC 9111)

Cache primitives, an in-memory store, and a wrapping `Cache[Inner, S]`
middleware that handles RFC 9111 freshness and conditional revalidation.

| Surface | Where |
|---|---|
| `Cache[Inner, S]` — wrapping middleware: on cache hit + fresh-per-RFC-9111 entry, returns the stored response without invoking `Inner`; on miss / stale, runs `Inner` and stores the response (subject to `Cache-Control` directives). Conditional revalidation forwards `If-None-Match` / `If-Modified-Since` to upstream and folds 304 into the cached entry | [`http_cache.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/http_cache.mojo) |
| `parse_cache_control(headers) -> CacheControl` — RFC 9111 §5.2 directive parser (max-age, s-maxage, no-cache, no-store, private, public, must-revalidate, proxy-revalidate, immutable, stale-while-revalidate, stale-if-error) | `flare.http.cache.control` |
| `CacheControl` — typed directive struct with the full RFC 9111 §5.2 surface | `flare.http.cache.control` |
| `parse_vary_header(headers) -> List[String]` — RFC 9111 §4.1 `Vary:` parser feeding the secondary cache-key derivation | `flare.http.cache.control` |
| Shared-cache storage rules (v0.11): one store serves every client of the process, so `private` responses are never stored, a response to a request carrying `Authorization` is stored only with `public`, `s-maxage` or `must-revalidate` (RFC 9111 §3.5), and a response to a request carrying `Cookie` only with `public` or a `Vary` naming `Cookie`. **Breaking**: these used to be stored and served to other clients | [`test_cache_middleware.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_cache_middleware.mojo) |
| `derive_cache_key(request) -> CacheKey`, `CacheKey` — method + canonical URL + `Vary`-aware secondary key | `flare.http.cache.key` |
| `CacheStore` trait + `InMemoryCacheStore(capacity)` — bounded FIFO store with `get` / `put` / `remove`; freshness logic lives on `CacheEntry` (parsed `CacheControl` + `Vary` carried at insert time so the lookup path doesn't re-parse) | `flare.http.cache.store` |
| `CacheEntry.is_fresh(now_ms)` — RFC 9111 §4.2 freshness check against the entry's parsed directives and `Date:` baseline | `flare.http.cache.store` |

## Cookies, sessions, auth

| Surface | Where |
|---|---|
| `Cookie`, `CookieJar`, `SameSite`; `Cookie.session(name, value)` for a session cookie with `Path=/`, `Secure`, `HttpOnly`, `SameSite=Lax` | [`cookies.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/cookies.mojo) |
| `parse_cookie_header`, `parse_set_cookie_header` (RFC 6265) | [`cookies.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/cookies.mojo) |
| `signed_cookie_encode(value, key)` / `signed_cookie_decode(cookie, key)` — HMAC-SHA256 over base64url payload + tag | `flare.http.session` |
| `signed_cookie_decode_keys(cookie, keys)` — accept any of N keys, for graceful key rotation | `flare.http.session` |
| `Session[T]`, `SessionCodec`, `StringSessionCodec` | [`sessions.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/sessions.mojo) |
| `CookieSessionStore` (signed-cookie-backed), `InMemorySessionStore` (server-side); both satisfy the `SessionStore` read trait (`cookie_name` + `load`); both expire sessions server-side after `ttl_s` (default `DEFAULT_SESSION_TTL_S`, one day; `0` = never) and have `*_at(..., now_s)` forms that take the clock | [`sessions.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/sessions.mojo) |
| `BackedSessionStore[B: SessionBackend]` — CSPRNG-id signed cookie + a pluggable `SessionBackend` (`get`/`set`/`delete`/`sweep`) with TTL expiry (default one day) + `destroy` revocation; `MemorySessionBackend` reference impl; `new_session_id()` (256-bit `/dev/urandom` id) | [`tests/http/test_session.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_session.mojo) |
| `Auth`, `BasicAuth`, `BearerAuth`, `AuthError` | `flare.http.{auth,auth_extract}` |
| HAProxy PROXY v1 + v2 parser, `ProxyParseError` | `flare.http.proxy_protocol` |

**Changed in v0.11 (breaking).** `Cookie.to_set_cookie_header()` raises
(and so `Response.set_cookie` does) on a name that is not a token, a value
outside RFC 6265 cookie-octets -- above all a `;`, which injected attributes
-- a `Domain` / `Path` with a control byte or `;`, or an unknown `SameSite`.
`SameSite=None` now also emits `Secure`. `parse_set_cookie_header` reads a
negative `Max-Age` as "expire now" instead of dropping the sign, and ignores
a malformed one.

**Changed in v0.11 (breaking).** Every session store now needs a key of
at least 16 bytes (`MIN_SESSION_KEY_BYTES`) and raises at construction
without one; the zero-argument constructors, and `Defaultable`, are
gone from `CookieSessionStore` and `InMemorySessionStore`.
`add_previous_key` raises on a short key too, and `signed_cookie_decode`
refuses to verify under one. A short key used to be kept as an empty
"invalid" marker that could not sign but did verify, so a store built
from an unset environment variable accepted cookies anyone could forge.

**Changed in v0.12 (breaking): sessions expire server-side by default.**
Before, a validly signed session cookie was accepted for as long as the
signing key stayed in use, and `BackedSessionStore` defaulted to a TTL of
0 (never). Now `CookieSessionStore`, `InMemorySessionStore` and
`BackedSessionStore` take `ttl_s` and default it to
`DEFAULT_SESSION_TTL_S` (86400 s, one day); pass `ttl_s=0` to opt out.
`CookieSessionStore` signs an absolute expiry into the cookie
(`"<expiry epoch second>|<value>"`, covered by the MAC) and `load` refuses
an expired cookie, and a validly signed one that carries no expiry, so
cookies issued before this change sign their holders out once. The
expiry is compared with the wall clock, so it survives a restart and
holds across workers whose clocks agree. `InMemorySessionStore.insert`
stamps the entry (re-inserting restarts its lifetime) and gains
`sweep(now_s)`. Each store has an `*_at` form (`encode_at`, `load_at`,
`insert_at`) that takes the time as an argument, as
`BackedSessionStore` already took `now_s`.

## Forms and content-encoding

| Surface | Where |
|---|---|
| `FormData`, `parse_form_urlencoded`, `urldecode`, `urlencode`, `Form` extractor (decoding raises on a malformed escape or when the decoded bytes are not valid UTF-8; the `Form` extractor then answers 400) | [`forms.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/forms.mojo) |
| `MultipartPart`, `MultipartForm`, `parse_multipart_form_data`, `Multipart` extractor (server parse); `MultipartFormBuilder` (client build) | [`multipart_upload.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/multipart_upload.mojo) |
| `Url`, `UrlParseError` — URL parser, percent decoding | `flare.http.url` |
| `Encoding` enum, `compress_gzip` / `decompress_gzip`, `compress_brotli` / `decompress_brotli`, `decompress_deflate` | [`encoding.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/encoding.mojo), [`brotli.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/brotli.mojo) |
| `decode_content("br" / "gzip" / "deflate" / "identity", ...)` | `flare.http.encoding` |

## Body, streaming, SSE, templates, static files

| Surface | Where |
|---|---|
| `Body`, `InlineBody`, `ChunkedBody`, `ChunkSource`, `drain_body` | `flare.http.body` |
| `StreamingResponse[B]`, `serialize_streaming_response` | `flare.http.streaming_response` |
| `stream_response[S: ChunkSource](source, status)` — wire-agnostic streaming from the normal `Handler.serve -> Response` contract: the returned `Response.body_stream` is pulled a bounded batch at a time per writable edge and framed as H1 chunked, H2 DATA, H3 DATA, or chunked-over-`SSL_write` (https). Batching is what keeps an N-chunk response from costing N reactor turns; a source that yields an empty chunk ends the batch, which is how a live-but-idle source (SSE) avoids being re-polled in a tight loop. The **same handler streams byte-identically on every wire** (proven by `tests/http/test_cross_wire_streaming.mojo`); the H1 head is framed by the shared `frame_h1_stream_head_into` adapter | `flare.http.response`, `flare.http._server.write` |
| `response_from_body[B: Body](body, status, reason)` — opt-in `Response[B]` ergonomics: lowers any `Body` impl into the concrete `Response` (buffered when length-known, `body_stream`-chunked otherwise) for the normal `Handler` path, no hot-path change | `flare.http.response` |
| Inbound `Transfer-Encoding: chunked` request bodies — the reactor sizes a chunked request from its chunk framing (`scan_chunked_end`) instead of the absent `Content-Length`, and decodes it before dispatch, so a streamed upload reaches `Handler.serve` whole. `max_body_size` is enforced during the framing walk, not after, so an upload cannot grow the read buffer past the limit; malformed framing is a 400. Before v0.10 a chunked request was declared complete the moment its headers landed and the handler saw an empty body | `flare.http.proto.chunked`, [`tests/http/test_chunked_request.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_chunked_request.mojo) |
| HTTP/2 and HTTP/3 request fields — every octet of a field name and value is checked against one comptime class table, one lookup per byte, with the same rejection set as the RFC 9113 §8.2.1 rules it is built from | [`tests/h3/test_request_field_byte_classes.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/h3/test_request_field_byte_classes.mojo) |
| HTTP/1.1 server read path — head bytes (method, target, header names and values) are checked against one comptime byte-class table, one lookup per byte, and a span is validated before any `String` is built from it, so a rejected head allocates nothing. `recv` writes straight into the connection's read buffer, which grows only by the bytes actually received and only once it is full; it stops at `max_header_size` + `max_body_size` plus one read, and a pipelined tail is shifted in place only while the buffer is within the retention cap | [`tests/http/test_h1_head_byte_classes.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_h1_head_byte_classes.mojo), [`tests/http/test_h1_server_read_path.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_h1_server_read_path.mojo), [`tests/http/test_pipelined_read_window.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_pipelined_read_window.mojo) |
| `RequestView[origin]`, `parse_request_view` — zero-copy borrow over the parsed request, paired with `ViewHandler` | `flare.http.request_view` |
| `HeaderMap`, `HeaderInjectionError`, `HeaderMapView`, `parse_header_view` | `flare.http.{headers,header_view}` |
| `StaticResponse`, `precompute_response` — pre-encoded wire form for fixed-body endpoints | [`static_response.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/static_response.mojo) |
| Streamed HTTP/3 request bodies — with `Http3Config.stream_request_bodies` a request reaches `Handler.serve` on its HEADERS and `Request.body_stream()` yields the body as DATA arrives (a `ChunkSource`, so it can be put straight on a streaming response). Flow-control credit is granted only as the handler reads, so a slow handler holds at most one stream window per request; a reset stream makes the source raise | `flare.http.request_body`, [`tests/h3/test_h3_streaming_body.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/h3/test_h3_streaming_body.mojo) |
| `SseEvent`, `SseChannel` (in-memory FIFO + cancel-aware `ChunkSource` wrapper), `format_sse_event`, `sse_response` (buffered snapshot), `stream_sse_response` (K1 streaming via the Router/Handler path over H1 chunked + H2 DATA), `SseStreamingResponse[B]` | [`sse.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/sse.mojo) |
| Askama-shape templates: `{{ name }}` (HTML-escaped, `| safe` opt-out), `{% if %}...{% endif %}`, `{% for x in name %}...{% endfor %}`, single-level inheritance via `{% block <name> %}...{% endblock %}` + `{% extends "<parent>" %}` (rendered via `Template.render_extending(ctx, parent)`), `TemplateError`. Record loops: `TemplateRecord` rows bound with `ctx.set_records(name, rows)` iterate via `{% for f in rows %}` and read named fields with `{{ f.id }}` / `{% if f.show %}`; field values are escaped by default and the fields a template may read are declared to `Template.compile(src, fields)` so an unknown field fails at load, not at render. `Template.render_into(ctx, out)` appends to a caller-owned `List[UInt8]` and reuses its capacity; source size, control-tag nesting and rendered output are capped and fail closed | `flare.http.template`, [`template_inheritance.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/template_inheritance.mojo), [`template_records.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/template_records.mojo) |
| `ByteRange`, `parse_range`, `FileServer` (see [Middleware](#middleware)) | `flare.http.fs`, [`static_files.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/static_files.mojo) |

## Streaming proxy surface (v0.9)

The shape a streaming proxy (any reverse proxy that pumps an external
producer's output to a client) needs: a typed streaming server whose
response body's chunks arrive on a reactor-registered fd, with
backpressure coupled across upstream and downstream. The front is
a `StreamHandler` plus a typed state struct — no raw reactor loop, no
`UnsafePointer` state smuggling, no per-slot `alloc` tables, no manual
byte parsing, and — for the common single-upstream relay — no file
descriptors, no byte `Span` wrapping, and no per-connection table in
front code at all. See
[`streaming_proxy.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/streaming_proxy.mojo) for
the end-to-end shape; a complete relay front is `on_open` (attach a
source) + `on_upstream` (`conn.relay_upstream()`).

| Surface | Where |
|---|---|
| `StreamHandler` — typed lifecycle trait (`on_open` / `on_upstream` / `on_writable` / `on_close`); the handler struct's fields are its shared state | `flare.http.streaming_server`, `flare` |
| `StreamConn` — framework-owned per-connection handle: owns the client `TcpStream`, a per-connection `Cancel`, one optional framework-owned upstream source, and a single coalescing outbound buffer (`send` queues; the reactor drains on writable edges) | `flare.http.streaming_server`, `flare` |
| `HttpServer.serve_streaming[H](handler, max_in_flight=0, retry_after_s=1)` — the streaming entry point; `max_in_flight` admits with a 503 + `Retry-After` past the cap. A `serve_streaming[H](handler, num_workers=N)` overload fans out across N workers (`StreamFrontend` + shared reactor loop), each worker with its own handler copy | [`tests/http/test_streaming_multicore.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_streaming_multicore.mojo), `flare.http.server` |
| `conn.attach_upstream(source)` + `conn.relay_upstream()` — hand an `UpstreamChunkSource` to the framework (it watches the fd, owns the source, closes it on teardown, and cancels upstream on client disconnect); `relay_upstream` is the whole drain loop. No descriptors, no table, no manual close | `flare.http.streaming_server` |
| `conn.send(data)` — accepts `Span[UInt8, _]` (zero-copy), `List[UInt8]`, or a `StringSlice`/string; a front sends bytes or text with no `Span[UInt8, _]` wrap at the call site | `flare.http.streaming_server` |
| `conn.attach_upstream(fd)` / `detach_upstream()` (low-level) — register a raw front-owned upstream fd (a bare pipe / eventfd, not an `UpstreamChunkSource`) so the reactor fires `on_upstream`; the front then owns the fd's close | `flare.http.streaming_server` |
| `AsyncChunkSource` trait + `ChunkPoll` tri-state (`ready(bytes)` / `pending(fd)` / `eof()`) — a body whose chunks arrive asynchronously without busy-polling | `flare.http.async_body`, `flare` |
| `UpstreamChunkSource` — concrete `AsyncChunkSource` over a framed UDS logical stream; `UpstreamChunkSource.connect(path)` dials it in one call (`request_id` defaults to `1`); `poll(cancel)` returns the tri-state, `send_cancel()` propagates a client disconnect upstream | `flare.http.async_body`, `flare` |
| Watermark backpressure: `conn.set_watermarks(hi, lo)`, `write_buffer_full()`, `apply_backpressure()` — hi/lo hysteresis gates upstream read interest so a slow client cannot force unbounded buffering | `flare.http.streaming_server` |
| Incremental inbound body: `conn.enable_inbound()`, `conn.read_body(max_bytes)` returning `ChunkPoll` — bounded-memory consumption of a large request body | `flare.http.streaming_server` |
| Write coalescing: K `send` calls in one tick flush in one `send(2)`; `conn.write_syscalls()` observes it | `flare.http.streaming_server` |
| `FrameMux` — multiplexes many logical streams over one owned `UnixStream` (`open` / `send_chunk` / `done` / `cancel` / `flush` / `pump` / `poll`); frame `\| u32 len \| u64 request_id \| u8 kind \| payload \|` via `encode_frame` / `decode_frame`, `Frame`, `FrameKind`, `FrameDemux`; fuzz-clean | `flare.uds.frame_mux` |
| `ByteReader[origin]` / `ByteWriter` — bounds-checked, endian-aware byte cursors (checked u8/u16/u32/u64 be+le, `read_utf8`); replace raw `UnsafePointer` frame parsing | `flare.io`, `flare` |

## Observability

| Surface | Where |
|---|---|
| `Logger[Inner]` — space-delimited line, grep / `jq` friendly, zero-dep | `flare.http.middleware` |
| `StructuredLogger[Inner]` — JSON-per-line additive sibling: `{"ts","method","url","status","latency_ms","request_id","peer"}`; works with Datadog / Elastic / Loki / Splunk / CloudWatch out of the box | `flare.http.structured_logger` |
| `Metrics[Inner]` — Prometheus text-exposition middleware; emits `flare_http_requests_total{method,status}`, `flare_http_request_duration_seconds_bucket{le}`, `..._sum`, `..._count`, `flare_http_requests_in_flight`, `flare_http_request_errors_total` with the canonical Prometheus default-bucket layout | `flare.http.metrics` |

## HTTP/2

`HttpServer` and `HttpClient` are HTTP-version-aware: the reactor
auto-dispatches HTTP/1.1, HTTP/2 over TLS+ALPN, and h2c per RFC 9113
§3.4 to the same handler. The low-level codec / state-machine
primitives in `flare.http2` are public for callers who want their
own dispatch loop.

| Surface | Where |
|---|---|
| `Http2Connection` synchronous driver — `take_request() -> Request`, `emit_response(...)` queues `HEADERS [+ DATA]` straight into the outbox (header names lowercased into one scratch buffer, the HEADERS length filled in after the block is encoded, the body appended once; leading, trailing and streaming header blocks share the path); strips `Connection / Transfer-Encoding / Keep-Alive / Proxy-Connection / Upgrade` per RFC 9113 §8.2.2 | [`http2.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http2.mojo) |
| Reactor wiring (one fd → one `Http2Connection`, ALPN dispatch, h2 prior-knowledge per RFC 9113 §3.4) | `flare.http._unified_reactor_impl`, [`http2_server_router.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http2_server_router.mojo) |
| h2c via Upgrade (mid-stream switch from h1 to h2 per RFC 7540 §3.2) | `flare.http._unified_reactor_impl._migrate_h1_to_h2`, [`tests/http/test_h2c_upgrade.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_h2c_upgrade.mojo) |
| RFC 8441 Extended CONNECT dispatch + SETTINGS latch (server side); fuzz-covered (`fuzz-extended-connect`) | `flare.http2.state` |
| `Http2Config` — SETTINGS knobs validated at construction | [`http2_config.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http2_config.mojo) |
| `is_h2_alpn(...)`, `detect_h2c_upgrade(headers)` | `flare.http2.server` |
| `H2_PREFACE`, `H2_DEFAULT_FRAME_SIZE`, `H2_MAX_FRAME_SIZE`, `Http2Error`, `Http2ErrorCode` | `flare.http2` |
| Frame codec: `Frame`, `FrameFlags`, `FrameHeader`, `FrameType`, `encode_frame`, `parse_frame` (RFC 9113 §4, all 10 frame types); fuzz-clean (`fuzz-h2-frame`) | `flare.http2.frame` |
| Stream state: `Stream`, `StreamState`, `Connection.handle_frame` (RFC 9113 §5); fuzz-clean (`fuzz-h2-continuation`, `fuzz-h2-rapid-reset`) | `flare.http2.state` |
| Request header fields are moved, not copied, from the HPACK-decoded list into the stream and then into the `Request` (method, url, `HeaderMap`, trailers); the header-list cap, request validation and `content-length` parsing run on the decoded list before the move. `HeaderMap.set` / `append` take their name and value by ownership (`h.set(k^, v^)` moves them in; a borrowed string is copied as before; the CR/LF injection check is unchanged) | `flare.http2.state`, `flare.http2.server`, `flare.http.headers` |
| HPACK (RFC 7541): `HpackEncoder`, `HpackDecoder`, `HpackHeader`, `encode_integer` / `decode_integer` (4/5/6/7-bit prefix codec); static + dynamic table, all four indexing modes, dynamic-table size update; the encoder (`encode`, `encode_into`, `encode_field_into`, appending to a caller-owned buffer) sends a field equal to a static entry (`:status: 200`) as one indexed byte and every other field as a literal without indexing, and keeps no dynamic table; fuzz-clean (`fuzz-hpack-decoder`) | `flare.http2.hpack` |
| HPACK Huffman **decode on by default** (`Http2Config.allow_huffman_decode`) — RFC 7541 §5.2 makes Huffman the encoder's choice, signalled per literal by the H bit, so a decoder must accept both forms. curl, browsers and h2load all Huffman-code by default; this defaulted to `False` through v0.9, which made the h2 server unable to complete a request from any of them. `allow_huffman_encode` stays off: what the server emits is its own choice and H=0 is side-channel-free by construction | `flare.http2.server` |
| HPACK Huffman codec — scalar-correct, H=1 wire-up + RFC 7541 §C.4 fixtures, and a 256-entry table-driven fast decoder that resolves codes of length <= 8 in one lookup and codes of length 9..30 in one canonical lookup after comparing the next 30 bits against per-length limits; the decode tables are compile-time constants bound once per string (HPACK and QPACK share this decoder; `pixi run bench-huffman` compares it with the scalar codec) | `flare.http.hpack_huffman`, `flare.http.hpack_huffman_simd` |
| CONTINUATION-flood / RAPID-RESET (CVE-2023-44487) state-machine fuzz coverage | `fuzz/fuzz_h2_continuation.mojo`, `fuzz/fuzz_h2_rapid_reset.mojo` |
| RFC 8441 Extended CONNECT (client side — `WsClient` over h2): `Http2ClientConnection.send_extended_connect` + `WsOverH2Stream` adapter + `bootstrap_ws_over_h2` | [`ws_over_h2.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/ws_over_h2.mojo), `flare.ws.client_h2` |
| RFC 8441 Extended CONNECT (server side — WS-over-h2 bridge): `Http2Connection.take_extended_connect_streams` / `accept_ws_over_h2` (200 without END_STREAM) / `drain_stream_data` + `WsOverH2ServerStream` (unmasked server frames, unmasks client frames); full paired-driver round-trip | [`tests/ws/test_ws_h2_roundtrip.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/ws/test_ws_h2_roundtrip.mojo), `flare.ws.server_h2` |
| RFC 8441 Extended CONNECT (server side — reactor sidecar dispatch): edge-driven `WsH2Handler` (`on_open`/`on_message`/`on_close`) + `HttpServer.attach_ws_h2(ws_handler)` then `serve(handler)` route a live CONNECT stream to the handler over the unified reactor (boxed `WsH2Hooks`, zero-cost when none is attached, one copy per worker under `serve(h, num_workers)`, every address of a multi-address `bind`; the `serve[H, W]` overload this replaces went away in v0.11); forked h2c e2e | [`tests/ws/test_ws_h2_reactor.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/ws/test_ws_h2_reactor.mojo), `flare.ws.server_h2`, `flare.http.server` |
| RFC 9220 WebSocket over HTTP/3 (server side): `HttpServer.attach_ws_h3(ws_handler)` then `serve_http3(handler)`; an extended CONNECT stream is ready on its HEADERS (no FIN), `:protocol: websocket` + `sec-websocket-version: 13` become a `WsOverH3ServerStream` tunnel driven through an edge-driven `WsH3Handler`, another `:protocol` gets 501; tunnel bytes are credited back to MAX_DATA as taken, and `Http3Tunnel` handles carry the connection's serial so a stale one never reaches a reused slot; with several workers each serves its own copy of the sidecar | [`tests/h3/test_h3_websocket.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/h3/test_h3_websocket.mojo), `flare.ws.server_h3`, `flare.quic.server` |
| RFC 9220 WebSocket over HTTP/3 (client side): `WsOverH3Stream.open(h3, authority, path)` waits for the server's SETTINGS, refuses unless they enable extended CONNECT, sends `CONNECT` with `:protocol: websocket` and requires a 200; `send_frame` masks (RFC 6455 §5.3), `try_pull_frame` refuses a masked server frame, `close` sends CLOSE then FIN. `Http3ClientConnection.peer_connect_protocol` / `send_request_open(protocol=)` underneath | [`ws_over_h3.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/ws_over_h3.mojo), `flare.ws.client_h3`, `flare.http3.client` |
| HTTP/3 request body limit: `Http3Config.max_body_size` (default 10 MiB, as on h2); a larger body is answered 413 and, since the client is still sending, STOP_SENDING (H3_NO_ERROR, RFC 9114 §4.1.2) asks it to stop -- any response sent before the request ended does the same; bytes after the reader stops are dropped, not buffered. Bodies stay buffered for `Handler.serve` (one-shot, see `flare.http.request_chunks`); an edge-driven consumer uses an extended CONNECT tunnel | `flare.http3.server`, `flare.quic.server` |
| Request trailers: `Request.trailers` carries the trailer section on h1 (chunked), h2 and h3, kept apart from `headers`; fields a trailer may not carry (framing, routing, auth, content metadata; RFC 9110 §6.5.1, `trailer_field_allowed`) are dropped, and a malformed h1 trailer line is a 400 | `flare.http.request`, `flare.http.proto.chunked` |
| HTTP/2 concurrent multiplexed server streaming (K1): a handler returning `stream_response` / `stream_sse_response` ships a bounded batch of DATA frames per writable edge; **many** streaming responses run concurrently on one connection with a fair per-stream pump, `min(conn, stream)` send-window bounding, and WINDOW_UPDATE re-pump (no single-active-stream ceiling); trailers close each stream — the same body-stream path as H1 chunked | [`tests/http2/test_h2_conn_handle.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http2/test_h2_conn_handle.mojo), [`tests/http2/test_h2_server_handler.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http2/test_h2_server_handler.mojo), `flare.http._h2_conn_handle`, `flare.http2.server` |
| Per-stream `Cancel` propagation (peer RST_STREAM → handler `cancel.cancelled()`): `Http2ConnHandle` carries a `Dict[StreamId, Cancel]`, RST_STREAM / GOAWAY / drain all signal the matching cell | `flare.http._h2_conn_handle`, [`tests/http2/test_h2_per_stream_cancel.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http2/test_h2_per_stream_cancel.mojo) |
| h1.1 client connection pool: `HttpClient.with_pool(...)` keyed on `(scheme, host, port)`, idle reuse + per-origin caps + stale-conn retry | [`client_pool.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/client_pool.mojo), `flare.http.client_pool` |
| h2c via Upgrade (client side — `Upgrade` + `HTTP2-Settings` + 101 carry-forward) | [`h2c_client.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/h2c_client.mojo), [`tests/http/test_h2c_client_upgrade.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http/test_h2c_client_upgrade.mojo) |
| Incremental response streaming (v0.11): `Http2ClientConnection.enable_response_streaming(sid)` defers a stream's flow-control credit so it is returned by `drain_body` rather than on receipt, which is what keeps a large body bounded instead of buffered. `initial_response_headers` / `response_trailers` expose the head before the body completes | [`test_h2_streaming_state.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http2/test_h2_streaming_state.mojo) |
| HTTP/2 receive credit: the server returns connection-level credit in one `WINDOW_UPDATE(0)` per socket read (not one per DATA frame) and sends no stream `WINDOW_UPDATE` for a DATA frame that carries END_STREAM; DATA that overruns the window inside a single read is `GOAWAY(FLOW_CONTROL_ERROR)`. A unary POST draws one 13-byte frame per read | [`tests/http2/test_h2_state.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http2/test_h2_state.mojo), [`tests/http2/test_h2_server.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http2/test_h2_server.mojo), `flare.http2.server` |
| Request-body bound (v0.11): `Http2Config.max_body_size` resets an over-large stream with `ENHANCE_YOUR_CALM` and drops both its body and its header list. A malformed response is a stream error per RFC 9113 §8.1.1, never a connection error, so one bad stream cannot take its siblings down | [`test_h2_streaming_state.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http2/test_h2_streaming_state.mojo) |
| Per-event inbound read bound: one reactor event pulls at most 1 MiB of plaintext into an h2 server connection's inbound list, and the level-triggered reactor raises another event for the rest, so one peer cannot make a single event allocate or run without limit. Over TLS the fill never stops with bytes still buffered inside `SSL`: `SSL_read` lifts a whole record into OpenSSL even when it returns less than asked for, so a mid-record stop with the socket drained would leave the decrypted remainder unreachable with no readiness edge to fetch it. The fill therefore ends after a short read, or at the bound, only once `SSL_has_pending()` reports nothing buffered, and keeps going while OpenSSL does hold bytes -- a bounded fill loses nothing, and a drained record costs no extra socket read | [`test_h2_tls_inbound_bound.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http2/test_h2_tls_inbound_bound.mojo), [`test_h2_tls_inbound_record_boundary.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http2/test_h2_tls_inbound_record_boundary.mojo), [`test_h2_tls_fill.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/http2/test_h2_tls_fill.mojo), `flare.http._h2_conn_handle` |

## HTTP/3 + QUIC

End-to-end QUIC v1 (RFC 9000) + HTTP/3 (RFC 9114) server: the
sans-I/O codecs, the pure state machines, the OpenSSL AEAD
backend behind `QuicCrypto`, the rustls binding behind
`RustlsQuicAcceptor`, the QUIC UDP reactor (live
`recv -> dispatch -> handle -> drain -> protect -> sendto`
cycle), the per-stream HTTP/3 dispatch
(`Http3Connection` slab on `QuicListener`), the
Handler-mounted serve loop (`HttpServer.bind_with_http3 +
serve_http3[H]`), and the ALPN router on top of
`HttpServer.bind` are all wired. The same `Handler` instance
reaches HTTP/1.1 + h2c + HTTP/2 + HTTP/3 simultaneously.

**Live wire status (gate met).** The QUIC reactor I/O cycle is
live, the rustls FFI wrapper surfaces the per-level
`KeyChange` Handshake / 1-RTT keys back to
`QuicConnection.install_handshake_keys` /
`install_1rtt_keys`, and the Handler dispatch chain carries
requests end-to-end over the wire. The bench gate
(`flare_h3 >= 72,571 req/s vs quiche`) closed on the EPYC box:
flare HTTP/3 led at `74,653 req/s` (median, `+2.9 %` over
`quiche 0.22`) on the 1-client x 100-stream workload. On the
48-vCPU Xeon re-baseline it reads `129,635` against quiche's
`153,494 req/s` (`0.84x`). The speed came from the reactor
rewrite -- eliminating per-packet whole-connection deep copies
(in-place `ref` mutation), a cached-table QPACK decode path,
and coalesced 1-RTT egress with capacity-reserved packet
builders. See the `docs/benchmark.md` HTTP/3 row for the full
table and baselines.

The codec layer is byte-clean and covered by `fuzz-quic-varint`,
`fuzz-quic-long-header`, `fuzz-quic-frame-decode`,
`fuzz-quic-transport-params`, `fuzz-h3-frame`,
`fuzz-qpack-decode`, `fuzz-quic-packet-decrypt`,
`fuzz-quic-initial-handshake`, `fuzz-quic-connection-id`, and
`fuzz-h3-server` (200 K runs each, zero crashes); see the
[fuzz coverage table](#testing-and-fuzz-coverage). The codec
demo at [`quic_codec_demo.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/quic_codec_demo.mojo)
exercises varint, frame codec, transport parameters, state
machine, and congestion controller round-trips end-to-end. The
runnable server example at [`http3_server.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/http3_server.mojo)
serves a single `Handler` over HTTP/1.1 + HTTP/2 + HTTP/3 simultaneously.

**Limits and checks the server now enforces.** These came in with the
v0.11 audit fixes; before them the server accepted what follows.

- A handler that raises, or a request the h3 layer cannot build, now
  ends only that stream: `400` for a malformed request, `500` for a
  handler error (its text only with `expose_errors`). It used to stop
  `serve_http3` for every connection.
- Requests are validated like h2 ones. A missing or duplicated pseudo
  header, or a connection-specific field (`Connection`, `TE` other than
  `trailers`, ...), is refused instead of defaulting to `GET /`.
  Connection-specific fields are no longer emitted in responses.
- An Initial in a datagram under 1200 bytes is dropped (RFC 9000 sec
  14.1). Until the client's address is validated, the server sends at
  most three times what it received, and the handshake flight goes out
  in packets that fit a 1200-byte datagram.
- The server picks its own connection ID rather than adopting the
  client's, sets `retry_source_connection_id` after a Retry, and keeps
  `active_connection_id_limit` at 2. The flare client validates the
  connection IDs in the server's transport parameters, and the server
  validates the client's once the handshake reaches 1-RTT keys: a blob
  that does not decode, carries a server-only parameter, or lacks the
  client's `initial_source_connection_id` closes the connection with
  TRANSPORT_PARAMETER_ERROR (RFC 9000 sec 7.3, 18.2).
- 1-RTT key updates (RFC 9001 sec 6) work in both directions: a packet
  in the other key phase that opens under the next key generation
  rotates the keys, an older packet from the previous phase still opens,
  and a forged phase bit changes nothing. The server starts an update
  itself after `QuicServerConfig.key_update_interval` packets (2^23, the
  AES-GCM confidentiality limit), once a packet in the current phase has
  been acknowledged.
- Only CRYPTO, ACK, PADDING, PING and CONNECTION_CLOSE are accepted in
  Initial and Handshake packets, Initial keys are dropped once the
  handshake moves on, and HTTP/3 is dispatched only on 1-RTT or 0-RTT
  data.
- Stream ids, the bidi stream count and connection flow control are
  enforced, and credit is granted as the application consumes data
  rather than as the peer sends it. Each request stream's receive limit
  is kept a window ahead of what has arrived, with the window
  auto-tuned up to 16 MiB, so uploads are not held to the initial
  limit. Responses are framed only as far as the client's
  MAX_STREAM_DATA / MAX_DATA and the congestion window allow; the rest
  waits on the stream, and a STOP_SENDING is answered with RESET_STREAM. A request body is capped at
  10 MiB (`Http3RequestReader.max_body_bytes`); the QPACK encoder stream
  may not set a table capacity beyond what was advertised, and an
  instruction that names a missing or evicted entry (Insert With Name
  Reference, Duplicate) is `QPACK_ENCODER_STREAM_ERROR` (0x201) at once
  rather than a stalled stream.
- A request field section that cannot be decoded (a Required Insert
  Count the table cannot satisfy, a reference outside it, or a truncated
  prefix) is a connection error: the server closes the connection with
  `QPACK_DECOMPRESSION_FAILED` (0x200) instead of leaving the request
  unanswered. It advertises 0 blocked streams, so nothing waits for
  inserts. Any other HTTP/3 or QPACK error the driver raises closes the
  connection with its H3 code (`flare.http3.server.h3_error_code`) and
  no longer stops `serve_http3`.
- The HTTP/2-reserved frame types 0x02, 0x06, 0x08 and 0x09 (PRIORITY,
  PING, WINDOW_UPDATE, CONTINUATION) on a request stream are a connection
  error of type `H3_FRAME_UNEXPECTED` (0x105), not ignored as unknown
  frames.
- A peer SETTINGS frame carrying an HTTP/2-reserved identifier
  (0x02 to 0x05) is `H3_SETTINGS_ERROR` (RFC 9114 §7.2.4.1); other unknown
  identifiers are ignored.
- DATA, HEADERS, PUSH_PROMISE and the HTTP/2-reserved types on the
  peer's control stream are `H3_FRAME_UNEXPECTED` (RFC 9114 §7.2); CANCEL_PUSH,
  MAX_PUSH_ID and unknown types stay accepted.
- A client-initiated push stream (type 0x01) and a second QPACK encoder
  or decoder stream are `H3_STREAM_CREATION_ERROR` (RFC 9114 §6.2.2,
  RFC 9204 §4.2), like a second control stream.
- A request-stream frame other than HEADERS and DATA (an unknown or
  grease type) that declares more than `max_field_section_size` bytes
  (default 8192) is refused from its header with `H3_EXCESSIVE_LOAD`
  rather than buffered up to the QUIC flow-control window.
- A GOAWAY frame must carry exactly one varint: bytes after the stream id,
  an empty payload or a truncated id are `H3_FRAME_ERROR` (RFC 9114 §7.2.6,
  §7.1), not ignored.
- CRYPTO reassembly holds at most 64 KiB ahead of the next expected
  byte, and a request stream at most 2 MiB ahead of a gap.
- Duplicate packets are dropped, ACKs for packet numbers never sent
  close the connection with `PROTOCOL_VIOLATION`, and a connection's
  slot is reclaimed when it dies. `QuicServerConfig.max_connections`
  (10,000 by default) caps live connections; an Initial past it is
  dropped.

The bench figure above predates these checks and has not been re-run.

| Surface | Where |
|---|---|
| QUIC variable-length integer codec (RFC 9000 §16): `QuicVarint`, `quic_encode_varint`, `quic_decode_varint`, `quic_varint_encoded_length`, `QUIC_VARINT_MAX` | `flare.quic.varint` |
| QUIC long / short packet header codec (RFC 9000 §17): `QuicLongHeader`, `QuicShortHeader`, `QuicConnectionId`, `QuicInitialExtras`, `quic_encode_long_header`, `quic_encode_short_header`, `quic_parse_long_header`, `quic_parse_short_header`, `quic_parse_initial_extras` | `flare.quic.packet` |
| QUIC packet-type constants: `QUIC_PACKET_TYPE_INITIAL` / `_ZERO_RTT` / `_HANDSHAKE` / `_RETRY`, `QUIC_VERSION_1`, `QUIC_VERSION_NEGOTIATION`, `QUIC_MAX_CID_LENGTH` | `flare.quic` |
| QUIC transport-frame codec (RFC 9000 §19 — all 22 frame types: PADDING, PING, ACK / ACK_ECN, RESET_STREAM, STOP_SENDING, CRYPTO, NEW_TOKEN, STREAM, MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS_BIDI / _UNI, DATA_BLOCKED, STREAM_DATA_BLOCKED, STREAMS_BLOCKED_BIDI / _UNI, NEW_CONNECTION_ID, RETIRE_CONNECTION_ID, PATH_CHALLENGE, PATH_RESPONSE, CONNECTION_CLOSE (transport + application), HANDSHAKE_DONE, plus RFC 9221 DATAGRAM with / without length): typed payload structs (`AckFrame`, `StreamFrame`, `CryptoFrame`, `DatagramFrame`, ...) plus the `FrameHandler` trait + `parse_frame_into[H](buf, handler)` (MAX_STREAMS / STREAMS_BLOCKED above 2^60 and ACK ranges reaching below packet number 0 are a FRAME_ENCODING_ERROR) zero-carrier dispatcher (the parser walks one wire frame and fires the matching `on_*` callback on the caller's handler -- no intermediate union allocation), the per-type `encode_*(payload, mut out: List[UInt8])` writers that append to a caller-owned buffer, and the `FRAME_TYPE_*` constants | `flare.quic.frame` |
| QUIC transport parameters (RFC 9000 §18): `TransportParameters`, `encode_transport_parameters`, `decode_transport_parameters`, `empty_transport_parameters`, `check_client_transport_params` / `check_server_transport_params` (RFC 9000 §7.3 / §18.2 connection-ID authentication: an absent `initial_source_connection_id` differs from a zero-length one, `retry_source_connection_id` needs a Retry, no `preferred_address` with a zero-length CID); `initial_max_streams_bidi` / `_uni` above 2^60 and a `preferred_address` that breaks its RFC 9000 §18.2 layout (1..20-byte CID, 41 + CID-length bytes) are a TRANSPORT_PARAMETER_ERROR on decode; all `TP_ID_*` identifiers and defaults (`DEFAULT_MAX_UDP_PAYLOAD_SIZE`, `DEFAULT_ACK_DELAY_EXPONENT`, `DEFAULT_MAX_ACK_DELAY`, `DEFAULT_ACTIVE_CONNECTION_ID_LIMIT`) | `flare.quic.transport_params` |
| QUIC connection + stream state machines (RFC 9000 §3, §10, §13): `Connection`, `Stream`, `ConnectionEvents`, `handle_frame`, `mark_handshake_complete`, `is_idle_timeout_expired`, `connection_close`, `new_connection`, `new_stream`, `empty_events`; `CONN_STATE_*` and `STREAM_STATE_*` enums | `flare.quic.state` |
| QUIC congestion control (RFC 9002 §7): the `CongestionController` trait + `RenoController` (RFC 9002 NewReno) + `CubicController` (RFC 9438 CUBIC with RFC 9406 HyStart++ slow-start exit), selected by `CcChoice`. The 1-RTT loss-recovery path (`flare.quic._loss_recovery`) now runs an RTT estimator (RFC 9002 §5), ACK-based loss detection (§6.1 packet-number + time thresholds), the §6.2 PTO formula, and drives a CUBIC controller on every ACK / loss. Both peers use it: the client since v0.9 and the server since v0.11. The server paces 1-RTT egress (RFC 9002 §7.7): a token bucket refilled at 5/4 of the window per smoothed RTT, at least ten datagrams deep, with a timer to resume; paths whose smoothed RTT is under 4 ms are not paced, since RTTs are kept in whole milliseconds | `flare.quic.cc` |
| QUIC initial-secret + AEAD key schedule (RFC 9001 §5 + RFC 5869 HKDF): `hkdf_extract`, `hkdf_expand`, `hkdf_expand_label`, `derive_initial_secrets`, `QuicAead` enum, `QuicCrypto` trait, `OpenSslQuicCrypto`. OpenSSL AEAD backend (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305) + AES-ECB / ChaCha20 header-protection mask per RFC 9001 §5.3 / §5.4; key schedule is RFC 9001 Appendix A.1 byte-exact, AEAD vectors are RFC 9001 Appendix A byte-exact, both pinned by `tests/quic/test_crypto.mojo` + `tests/quic/test_openssl_quic_crypto.mojo` + `tests/quic/test_rfc9001_appendix_a.mojo`; fuzz-covered (`fuzz-quic-packet-decrypt`) | `flare.quic.crypto` |
| Batched UDP I/O (`flare.udp.batch`, Linux): `BatchReceiver` (one `recvmmsg(2)` drains a whole inbound burst), `send_batch` (one `sendmmsg(2)` for a vector of datagrams), `send_segmented` (GSO `UDP_SEGMENT` one-`sendmsg` egress), all behind `udp_batch_supported()` + an `ENOSYS`-latched fallback to per-datagram `recvfrom` / `sendto`. The QUIC reactor's per-tick drain uses `BatchReceiver` by default (disable with `FLARE_QUIC_NO_BATCH=1`); loopback A/B shows no throughput regression on the single-client HTTP/3 bench and tighter run-to-run variance | `flare.udp.batch` |
| HTTP/3 server driver: `Http3Connection` (per-connection driver mounted on `Handler`), `Http3Config` (SETTINGS carrier -- max field section size, QPACK table caps, CONNECT-Protocol toggle, GOAWAY soft cap), `Http3StreamType` (RFC 9114 §6.2 codepoints). `feed_stream_chunk` drives `Http3RequestReader` -> `Handler` -> response writer; `take_response_frames` drains encoded bytes, and `emit_response_split` queues only HEADERS and the DATA frame header and returns the body (then any trailers) so `QuicListener` moves it into the stream's send record without a copy; frame varints are written straight into the caller's buffer; the server opens its own control stream (stream 3: type 0x00 + SETTINGS) with the first 1-RTT flight (`take_control_stream_start`); CONTROL + QPACK uni-stream dispatch consumes SETTINGS / GOAWAY / MAX_PUSH_ID and replays peer QPACK encoder-stream inserts into a per-connection dynamic table (`take_qpack_decoder_frames` drains the owed Insert Count Increment); fuzz-covered (`fuzz-h3-server`) | `flare.http3.server` |
| QUIC server reactor: `QuicServerConfig`, `QuicListener`, `QuicConnection`, `ConnectionIdTable` (RFC 9000 §5 -- multiple connection IDs per peer). UDP bind + one blocking `recvmmsg` (`MSG_WAITFORONE`) per tick that wakes on the first datagram and takes the burst (blocking `recv_from` + `try_recv_from` fallback without `recvmmsg`) + per-datagram dispatch with coalesced 1-RTT egress. Idle-timeout dispatch follows RFC 9000 §10.1 (the timer uses the minimum of the server's and the client's non-zero `max_idle_timeout`, at least 3×PTO, is disabled when both are 0, and is restarted only by a successfully processed packet or the first ack-eliciting packet sent after one), plus stateless reset on unknown short-header DCIDs (RFC 9000 §10.3) and ack-delay timer dispatch, PROTOCOL_VIOLATION for a HANDSHAKE_DONE frame received by a server (RFC 9000 §19.20), STREAM_STATE_ERROR / STREAM_LIMIT_ERROR for a RESET_STREAM, STOP_SENDING, MAX_STREAM_DATA or STREAM_DATA_BLOCKED that names a stream half that does not exist or a stream above the advertised limit (RFC 9000 §4.6, §19.4-§19.13), the advertised unidirectional stream limit enforced on STREAM frames too, and RFC 9002 loss recovery: inbound ACK ranges drive a per-slot `LossRecovery`, lost frames are re-sent under fresh packet numbers, and a real PTO probes the oldest unacked packet (a handshake PTO re-sends the oldest CRYPTO of every space with data in flight, Initial first, RFC 9002 §6.2.4), bounded by `QuicServerConfig.max_pto_count`. A connection error closes the connection with a 1-RTT CONNECTION_CLOSE carrying the error code, then the slot stays in the closing state for three PTOs (at most 10 s), answering incoming packets with CONNECTION_CLOSE (rate limited) before it is reclaimed (RFC 9000 §10.2). After the peer's CONNECTION_CLOSE a connection is draining and the server (like `QuicClientConnection`, whose `send_stream` then raises) sends no packet at all (§10.2.2). Received packet numbers are tracked as at most 32 ACK ranges plus a floor, so a replayed packet from a range dropped at the cap is still recognised as a duplicate. Bulk 1-RTT egress goes out through UDP GSO (`UDP_SEGMENT`, up to 16 segments per `sendmsg`, latched off if the kernel refuses; `FLARE_QUIC_NO_GSO=1` disables it), with each packet sealed in place directly in the send batch rather than copied into it, each receive burst is answered by one drain per connection, and egress is paced on paths of 4 ms RTT or more; fuzz-covered (`fuzz-quic-initial-handshake`, `fuzz-quic-connection-id`) | `flare.quic.server` |
| HTTP/3 incremental server streaming (K1): a handler returning `stream_response` / `stream_sse_response` emits HEADERS first, then pumps one DATA frame per tick from the stashed (boxed) `ChunkSource` with a persistent per-stream send offset, MTU-bounded by datagram fragmentation, deferring FIN + trailers to end-of-stream (trailers are sent once, after the last DATA frame, never right after HEADERS) — the same wire-agnostic body-stream path as H1 chunked / H2 DATA (buffered path stays byte-identical) | [`tests/h3/test_h3_end_to_end.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/h3/test_h3_end_to_end.mojo), `flare.quic.server` |
| ALPN -> wire-protocol dispatcher: `WireProtocol` codepoints (UNKNOWN / HTTP_1_1 / H2C / HTTP_2 / HTTP_3), `ALPN_HTTP_1_1` / `ALPN_HTTP_2` / `ALPN_HTTP_3` identifiers, `dispatch_alpn`, `dispatch_h2c_upgrade`, `negotiate_alpn`, `wire_protocol_name`. The pure decision function the reactor consults after a TLS handshake completes | `flare.http.alpn_dispatch` |
| QUIC Retry address validation (RFC 9000 §8.1), server **and** client wired: `QuicServerConfig.require_address_validation` answers a token-less Initial with a Retry (HMAC token bound to peer addr + original DCID, amplification-safe) and only accepts a validated token; the client detects an inbound Retry, captures the token + server-chosen DCID, and re-sends its Initial. Codecs (`encode_retry_packet` / `verify_retry_integrity` RFC 9001 §5.8 + Appendix A.4, `mint_retry_token` / `validate_retry_token`, `encode_version_negotiation`) are spec-validated + fuzz-clean; a full loopback handshake-through-Retry e2e passes | `flare.quic.retry`, `flare.quic.server`, `flare.quic.client` |
| QUIC NEW_TOKEN (RFC 9000 §8.1.3): with `require_address_validation` the server sends a NEW_TOKEN token (HMAC, bound to the client IP, 24 h, distinct from Retry tokens; workers share the key) in its first 1-RTT flight; an Initial presenting it skips the Retry round trip but stays under the 3x amplification limit until the handshake validates the address, so a replayed token amplifies nothing; one that does not validate gets a Retry. Client: `QuicClientConnection.address_token()` + `start` / `connect(token=)`; a NEW_TOKEN sent to a server is a PROTOCOL_VIOLATION | `flare.quic.retry`, `flare.quic.server`, `flare.quic.client` |
| QUIC DATAGRAM transport (RFC 9221): `DatagramFrame` + `encode_datagram` / `FrameHandler.on_datagram`, the `max_datagram_frame_size` transport parameter (`TP_ID_MAX_DATAGRAM_FRAME_SIZE`), received datagrams surfaced on `ConnectionEvents.datagrams`, and the send / receive API: `QuicServerConfig.max_datagram_frame_size` + `QuicListener.send_datagram` / `take_datagrams`, `QuicClientConnection.start(max_datagram_frame_size=)` + `send_datagram` (own packets, congestion-controlled, never retransmitted; queues capped at 64 KiB; a DATAGRAM not advertised or over the advertised size is a PROTOCOL_VIOLATION) | `flare.quic.frame`, `flare.quic.transport_params`, `flare.quic.server`, `flare.quic.client` |
| HTTP Datagrams + Capsule Protocol (RFC 9297): `Http3Config.h3_datagram` advertises SETTINGS_H3_DATAGRAM (bind refuses it without `max_datagram_frame_size`); `QuicListener.send_http3_datagram` / `take_http3_datagrams` on an extended CONNECT `Http3Tunnel`; a Quarter Stream ID that names no stream is H3_DATAGRAM_ERROR, one for a stream that is not an open tunnel is dropped, and the peer's SETTINGS_H3_DATAGRAM must be 0/1 and backed by QUIC DATAGRAM (H3_SETTINGS_ERROR); sans-I/O `encode_capsule` / `parse_capsule` with a value cap, fuzz-covered (`fuzz-h3-capsule`) | `flare.http3.capsule`, `flare.quic.server` |
| QUIC path-MTU discovery (DPLPMTUD, RFC 9000 §14.3 / RFC 8899): both ends start at 1200 bytes and grow only as PING+PADDING probes are acknowledged -- the ceiling (the smaller of the local `max_udp_payload_size` and the peer's, which both ends now advertise) first, then a binary search; three unanswered probes rule a size out; probes stay outside loss recovery so their loss is not congestion (RFC 9002 §14.4). Two consecutive PTOs above 1200 bytes are a black hole (RFC 8899 §4.3): the size falls back to 1200, lost frames are re-split to fit (STREAM frames by offset), and probing resumes a minute later. Probes leave with the don't-fragment control set (`IP_MTU_DISCOVER=IP_PMTUDISC_PROBE` for IPv4 and `IPV6_MTU_DISCOVER=IPV6_PMTUDISC_PROBE` for IPv6 on Linux, `IP_DONTFRAG` for IPv4 elsewhere; a dual-stack socket applies both so v4-mapped peers are covered), so a probe the path cannot carry is dropped on the wire instead of fragmented, delivered and falsely acknowledged; with no don't-fragment control probing stays at 1200 bytes | `flare.quic._pmtud`, `flare.quic.server`, `flare.quic.client` |
| QUIC ECN (RFC 9000 §13.4, RFC 9002 §7.1), both ends, Linux: received datagrams' codepoints are read from `recvmmsg` control data (`UdpSocket.set_ecn`, `BatchReceiver.ecn`), counted per 1-RTT packet and reported in ACK_ECN frames. 1-RTT packets are marked ECT(0) per packet (an `IP_TOS` / `IPV6_TCLASS` control message, GSO batches included) for each connection that still marks: `QuicServerConfig.ecn` (default on) starts it, and a connection stops when the client's counts fail validation (`EcnValidator`: counts present, never falling, no ECT(1), growing by at least the packets newly acknowledged; checked on ACKs that advance the largest acknowledged) or when three PTOs pass with no counts back. A new CE count is a congestion event. The client (`QuicClientConnection.start(ecn=True)`, the default) receives through `recvmmsg` to read codepoints, reports them in its ACKs, and marks its socket ECT(0) under the same validation | `flare.quic._ecn`, `flare.quic.server`, `flare.quic.client`, `flare.udp` |
| QUIC ACK frequency (draft-ietf-quic-ack-frequency), receive side, both ends: `min_ack_delay` (1 ms) is advertised; ACK_FREQUENCY sets how many ack-eliciting packets (threshold) and how long (requested max ACK delay) an ACK may wait, the newest sequence number winning, and a delay below `min_ack_delay` is a PROTOCOL_VIOLATION; IMMEDIATE_ACK is acknowledged at once. Until a peer sends one, ACKs go out with every burst as before | `flare.quic.frame`, `flare.quic.state` |
| rustls QUIC binding: `RustlsQuicConfig`, `RustlsQuicAcceptor`, `RustlsQuicSession`, `RustlsQuicError`, `QuicEncryptionLevel`. C ABI shim over `rustls::quic::ServerConnection` (rustls 0.23); per-level CRYPTO frames feed / drain through `flare_rustls_quic_feed_crypto` / `_take_crypto`, negotiated ALPN via `flare_rustls_quic_alpn` | `flare.tls.rustls_quic` |
| HTTP/3 frame codec (RFC 9114 §7): `Http3Frame`, `Http3FrameType`, `encode_http3_frame`, `decode_http3_frame`; frame-type constants `H3_FRAME_TYPE_{DATA,HEADERS,CANCEL_PUSH,SETTINGS,PUSH_PROMISE,GOAWAY,MAX_PUSH_ID}` | `flare.http3.frame` |
| HTTP/3 SETTINGS payload (RFC 9114 §7.2.4): `Http3Setting`, `encode_http3_settings`, `decode_http3_settings`; standard identifiers `H3_SETTINGS_{QPACK_MAX_TABLE_CAPACITY,MAX_FIELD_SECTION_SIZE,QPACK_BLOCKED_STREAMS,ENABLE_CONNECT_PROTOCOL}` | `flare.http3.frame` |
| HTTP/3 request-stream state machine (RFC 9114 §4 + §7): `Http3RequestReader`, `Http3RequestEventHandler`, `feed_into[H]`; fires `on_headers` / `on_data` / `on_trailers` / `on_unknown_frame` / `on_protocol_error` callbacks on a caller-supplied handler, returns the byte count consumed (`0` == NEEDS_MORE), and tracks the INIT / BODY / TRAILERS / DONE phases via the `H3_REQUEST_STATE_*` tags | `flare.http3.request_reader` |
| HTTP/3 client response reading (v0.11): `Http3ResponseReader` consumes a response incrementally -- head available before the body completes, DATA yielded as it arrives, final-size checked against `content-length`, 1xx sections discarded and their field-section budget released (the budget is per-section per RFC 9114 §4.2). A stream that fails is isolated: `QuicClientConnection.cancel_stream` sends STOP_SENDING and RESET_STREAM once, marks the send half reset (`Stream.send_reset`) so no further STREAM frame can be emitted on it (RFC 9000 §3.1), and leaves sibling streams on the connection running; the two halves of a stream reset independently (`Stream.peer_reset` for a received RESET_STREAM, `Stream.send_reset` for STOP_SENDING or our own reset), so one never hides the other. `QuicClientConnection.poll` closes a connection that has been idle for the RFC 9000 §10.1 effective timeout (minimum of both advertised `max_idle_timeout` values, at least 3×PTO) and reports it through `ConnectionEvents.connection_closed`. A STOP_SENDING for a stream whose send half is not yet reset is answered with one RESET_STREAM carrying the same error code and the final size (RFC 9000 §3.5; `ConnectionEvents.stop_sending_resets`). A stream frame the server sends for a stream half that does not exist, a stream the client has not opened, or a stream above the 16 the client advertises ends the connection with a CONNECTION_CLOSE (STREAM_STATE_ERROR / STREAM_LIMIT_ERROR, RFC 9000 §4.6, §19) | [`test_h3_response_reader.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/h3/test_h3_response_reader.mojo), [`test_h3_client_mux.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/h3/test_h3_client_mux.mojo) |
| HTTP/3 response-stream writer (RFC 9114 §4 + §7): `encode_response_headers`, `encode_response_data`, `encode_response_trailers`; lowercases header names, rejects pseudo-headers in application + trailer sections, validates status in 100..599; QPACK-encodes field sections via `flare.qpack` | `flare.http3.response_writer` |
| QPACK encoder + decoder (RFC 9204 — static table per Appendix A, literal field lines with literal names, Huffman shared with HPACK; literals that are not valid UTF-8 are refused; the encoder finds a field's full and name-only static index in one lookup, dispatched on the name's length and first byte): `QpackHeader`, `encode_field_section`, `decode_field_section`, `static_table_lookup`, `static_table_find`, `static_table_find_name`, `static_table_match`, `QPACK_STATIC_TABLE_SIZE` | `flare.qpack` |
| QPACK dynamic table (RFC 9204 §3-4; `QpackEncoder` tracks no acknowledgments yet, so it references no dynamic entry in `encode` and refuses an `insert` that would evict): `QpackDynamicTable` (capacity-bounded eviction, absolute / relative indexing), encoder-stream instruction codec (Set Capacity, Insert With Name Reference, Insert With Literal Name, Duplicate) via `apply_encoder_instructions` / `apply_encoder_instructions_partial`, decoder-stream instructions (Section Ack, Stream Cancel, Insert Count Increment), dynamic field-section codec `encode_field_section_dynamic` / `decode_field_section_dynamic`, owners `QpackEncoder` / `QpackDecoder`; fuzz-clean (`fuzz-qpack-dynamic`) | `flare.qpack.dynamic` |

## gRPC

**Changed in v0.11.** The seventeen status codes are namespaced on the
struct: `GrpcStatus.NOT_FOUND` rather than `GRPC_STATUS_NOT_FOUND`. The
module-level names remain as aliases.

gRPC primitives on top of HTTP/2. The bottom two wire layers (LPM
framing, canonical Status codes, Metadata carrier) ship as sans-I/O
codecs. The **unary server** ships both the sans-I/O adapter
(`GrpcUnary` trait + `run_unary_call`) and the reactor-mounted
`GrpcService` over `HttpServer` H2, with `grpc-timeout` deadline
enforcement, gzip message-compression negotiation
(`grpc-accept-encoding` / `grpc-encoding`, request decompress + response
compress), and chainable interceptors (`Intercepted[I, H]`). The
handler's initial metadata is every request header except pseudo-headers,
`host`, `content-type`, `te`, `content-length` and the reserved `grpc-*`
keys, with keys lowercased and `-bin` values base64-decoded. A proto3
wire codec (`ProtoWriter` / `ProtoReader`) is the serializer handlers
target, and `tests/tools/proto_gen.py` generates Mojo message structs
(encode/decode) from a `.proto` for the supported subset (messages,
nested messages, enums, scalars, repeated, singular message fields).
The standard `grpc.health.v1.Health` ships both `Check` (unary) and
`Watch` (`HealthWatchHandler`, server-streaming status transitions), and
server reflection (`grpc.reflection.v1alpha`) answers `list_services`
**plus** `file_by_filename` / `file_containing_symbol` from a registered
`FileDescriptorProto` registry (mountable over the bidi
`ReflectionBidiHandler`). The **client** ships unary (`GrpcClient`,
including base64 binary `-bin` metadata) plus server-streaming /
client-streaming / bidirectional. All four **server** shapes ship as
reactor-mounted adapters: `GrpcService` (unary), `GrpcStreamingService`
(server-streaming, now **incrementally flushed** -- one DATA frame per
message via the K1 body-stream path), `GrpcClientStreamingService`, and
`GrpcBidiService`. `tests/tools/proto_gen.py` now also emits **`service`-block
codegen**: `PATH_*` consts, a typed `<Service>Server` trait, per-RPC byte
adapters, a typed `<Service>Client` stub, and a serialized
`FileDescriptorProto`. Still deferred: maps / oneof in the message
codegen.

A handler that raises now ends its call with `INTERNAL` and the fixed
message `handler raised`. The raise text used to be sent to the client
as `grpc-message`. To give the client a reason, return
`GrpcUnaryReply.err(GrpcStatus.err(code, reason))`. `grpc-message` is
percent-encoded on the way out and decoded by both clients
(`grpc_message_encode` / `grpc_message_decode`). Compressed request
frames share one 16 MiB inflate budget per call instead of 16 MiB
each. A `te` request field is accepted only when its comma-separated
token list holds `trailers` (RFC 9110 §10.1.4); a value that names a
different token, such as `notrailers`, is refused before the handler
runs.

See [`grpc_unary_demo.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/grpc_unary_demo.mojo)
for the sans-I/O adapter and
[`grpc_unary_server.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/grpc_unary_server.mojo)
for it mounted on the HTTP/2 reactor.

| Surface | Where |
|---|---|
| Length-prefixed message framing (gRPC wire format): `GrpcMessage`, `GrpcDecodeResult`, `GrpcCompressionFlag`, `encode_grpc_message`, `decode_grpc_message`, `GRPC_COMPRESSION_NONE`, `GRPC_COMPRESSION_COMPRESSED` | `flare.grpc.framing` |
| Canonical status codes (`GrpcStatus`): `GRPC_STATUS_OK`, `_CANCELLED`, `_UNKNOWN`, `_INVALID_ARGUMENT`, `_DEADLINE_EXCEEDED`, `_NOT_FOUND`, `_ALREADY_EXISTS`, `_PERMISSION_DENIED`, `_RESOURCE_EXHAUSTED`, `_FAILED_PRECONDITION`, `_ABORTED`, `_OUT_OF_RANGE`, `_UNIMPLEMENTED`, `_INTERNAL`, `_UNAVAILABLE`, `_DATA_LOSS`, `_UNAUTHENTICATED` | `flare.grpc.status` |
| Metadata carrier with binary / text key discipline (`-bin` suffix for binary keys, base64 transport): `GrpcMetadata`, `GrpcMetadataEntry` | `flare.grpc.metadata` |
| Unary server adapter: `GrpcUnary` per-method handler trait, `GrpcUnaryReply` typed handler return (`ok(body, metadata)` / `err(status, metadata)` factories), `GrpcRequestHeaders` typed request-HEADERS carrier (`Optional[String]` for `grpc-timeout` / `grpc-accept-encoding`), `GrpcCallContext` (parsed deadline + accept-encoding + initial metadata), `GrpcCallOutcome` (response bytes + final `GrpcStatus` + trailing `GrpcMetadata`), `parse_request_headers` (validates POST + `content-type: application/grpc[+proto]` + a `te` field whose comma-separated token list holds `trailers`, case-insensitively; a longer token such as `notrailers` is refused), `stitch_request_data` (concatenates LPM frames from HTTP/2 DATA, rejects compressed-flag set), `encode_unary_response` (wraps reply in uncompressed LPM), `emit_trailing_headers_status` (framework-controlled trailer entries: `grpc-status`, optional `grpc-message`, optional base64 `grpc-status-details-bin`), `run_unary_call` (sans-I/O orchestration that threads the call through the handler; never raises -- header / LPM / handler failures fold into typed `INVALID_ARGUMENT` / `INTERNAL` outcomes) | `flare.grpc.server` |
| Optional binary status details: `GrpcStatus.with_details(payload: List[UInt8])` attaches an opaque payload that the trailer emitter base64-encodes as `grpc-status-details-bin` per gRPC PROTOCOL-HTTP2 | `flare.grpc.status` |

## OpenAPI

OpenAPI 3.1 spec model + deterministic JSON emitter, plus
`spec_from_router` which derives a spec (paths, methods, path
parameters) by walking a runtime `Router`. Request/response body schemas
from the typed `Extracted[H]` handler remain a comptime follow-up (the
Router erases the handler type at registration).

| Surface | Where |
|---|---|
| Spec model: `OpenApiSpec`, `OpenApiInfo`, `OpenApiPath`, `OpenApiOperation`, `OpenApiParameter`, `OpenApiResponse` | `flare.openapi.spec` |
| Deterministic JSON emitter (stable key order — diffable specs in CI): `emit_openapi_json(spec) -> String` | `flare.openapi.spec` |
| Router derivation: `spec_from_router(router, title, version)` — route-table walk, `:id` → `{id}` templates, path params, one operation per method | [`tests/openapi/test_openapi.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/openapi/test_openapi.mojo) |

## WebSocket

| Surface | Where |
|---|---|
| `WsClient.connect(url)` — handshake + frame loop, `WsHandshakeError`; `connect(url, tls, subprotocols)` offers `Sec-WebSocket-Protocol` candidates and `WsClient.subprotocol` holds the one the server picked (`WsAutoClientConfig.subprotocols` does the same on both wires) | [`websocket_echo.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/websocket_echo.mojo) |
| `WsServer` — server-side handshake + frame loop; the upgrade head (request line, header lines, blank line) is bounded at 8 KiB like the HTTP/1.1 `max_header_size`, a head past it answered with `431` and closed | [`ws_server.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/ws_server.mojo), [`tests/ws/test_ws_upgrade_head_limit.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/ws/test_ws_upgrade_head_limit.mojo) |
| `WsHandler` trait + `WsServer.serve[H]` — stateful struct handler (per-connection state via `mut self`), the struct-handler twin of the `def(mut WsConnection)` callback | [`tests/ws/test_ws_stateful_handler.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/ws/test_ws_stateful_handler.mojo) |
| `WsMessage` — high-level text / binary message wrapper; a message received from the wire owns its already-validated payload instead of copying it into a `String`, and `as_text` builds the `String` on first use | [`ergonomics.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/ergonomics.mojo), [`tests/ws/test_ws_message_semantics.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/ws/test_ws_message_semantics.mojo) |
| `WsFrame`, `WsOpcode`, `WsCloseCode`, `WsProtocolError` — low-level frame surface; one header writer serves every encoder (7/16/64-bit lengths), a decoded frame keeps its unmasked payload by move, and the send path writes data frames straight into the connection's outbox with the same close-sent and `max_outbox` guards | `flare.ws.frame`, [`tests/ws/test_ws_frame_wire.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/ws/test_ws_frame_wire.mojo), [`tests/ws/test_ws_send_path.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/ws/test_ws_send_path.mojo), [`tests/ws/test_ws_decode_stream.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/ws/test_ws_decode_stream.mojo) |
| Mandatory client-mask validation, UTF-8 validation on text frames (RFC 6455) | `flare.ws.frame` |
| WS-over-HTTP/2 (RFC 8441), client + server — `WsOverH2Stream` + `bootstrap_ws_over_h2` (client) and `WsOverH2ServerStream` + `Http2Connection.{take_extended_connect_streams,accept_ws_over_h2,drain_stream_data}` (server); CONNECT + `:protocol=websocket` over one h2 stream, mask discipline both directions; full paired round-trip | [`tests/ws/test_ws_h2_roundtrip.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/ws/test_ws_h2_roundtrip.mojo), `flare.ws.client_h2`, `flare.ws.server_h2` |
| `permessage-deflate` (RFC 7692) — `PermessageDeflateConfig`, `compress_message` / `decompress_message`, `Sec-WebSocket-Extensions` parser + emitter, `negotiate_permessage_deflate`; default invariant: `no_context_takeover` on both sides + 16 MiB per-message decompressed cap | [`ws_permessage_deflate.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/ws_permessage_deflate.mojo), `flare.ws.permessage_deflate` |
| `permessage-deflate` context-takeover (RFC 7692 §7.1 default mode) — `PermessageDeflateContext`: persistent compressor + decompressor pair, LZ77 sliding window carries between messages, fuzz-covered lifecycle (`fuzz-pmd-context` × 3 targets, 350K runs) | `flare.ws.permessage_deflate.PermessageDeflateContext` |
| `WsAutoClient.connect()` — runtime ALPN-aware dispatcher: on `wss://` with `prefer_h2=True` it handshakes advertising `["h2", "http/1.1"]`, and if the peer selects `h2` drives the WS-over-HTTP/2 tunnel (`bootstrap_ws_over_h2`, RFC 8441 Extended CONNECT); otherwise it opens a fresh HTTP/1.1 `WsClient`. `chosen_wire` reports the outcome | [`tests/ws/test_ws_autoclient.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/ws/test_ws_autoclient.mojo), `flare.ws.auto_client` |
| `WsAutoClient` + `WsAutoClientConfig` + `WsWireChoice` + `decide_wire` — the pure decision function behind the dispatcher: consults URL scheme, `prefer_h2`, negotiated ALPN, and the peer's `ENABLE_CONNECT_PROTOCOL` SETTINGS flag (RFC 8441 §3); routes to HTTP/1.1, HTTP/2 (RFC 8441 Extended CONNECT), or FAILED. Folding this into a single `WsClient` `prefer_h2` knob (so callers don't pick between the two client types) is the remaining polish | [`tests/ws/test_ws_autoclient.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/ws/test_ws_autoclient.mojo), `flare.ws.auto_client` |

## TLS

| Surface | Where |
|---|---|
| `TlsStream.connect(host, port, TlsConfig)` — client | [`tls.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/tls.mojo) |
| `TlsConfig`, `TlsVerify` — verification mode (`TlsVerify.REQUIRED` (default) or `TlsVerify.NONE`) | `flare.tls.config` |
| `TlsAcceptor`, `TlsServerConfig`, `TlsInfo` — server side over OpenSSL | `flare.tls.acceptor` |
| `HttpServer.bind_tls(addr, cert, key, alpn)` + `serve[H](handler, num_workers)` — in-process HTTPS server; no reverse proxy needed. The handshake runs on the reactor as a `KIND_TLS` connection, then ALPN dispatches to HTTP/1.1 or HTTP/2; many TLS connections are concurrent and `num_workers > 1` scales across cores. Buffered **and** `stream_response` chunked bodies both ride ciphertext | [`https_server.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/https_server.mojo), `flare.http.server`, `flare.http._reactor.tls_conn_handle` |
| SNI certificates and hot reload on `bind_tls`: `TlsServerConfig.sni_certs` (`TlsSniCert(host, cert_file, key_file)`, exact host or `*.example.com`; unmatched or absent SNI gets the default pair) and `HttpServer.reload_tls()`, which re-reads every pair while serving (safe from another thread; connections already up keep their certificate; a pair that fails to load raises and stays as it was). Pairs live in an immutable per-context map swapped under a mutex and installed per handshake, so a reload never races a handshake | `flare.tls.acceptor`, `flare.http.server` |
| `TlsConnHandle` — non-blocking server-TLS state machine: owns the fd, drives `SSL_accept`/`SSL_read`/`SSL_write` mapping `WANT_READ`/`WANT_WRITE` onto the reactor `StepResult`; reads ALPN + SNI on completion (`flare_ssl_read_ex`/`write_ex` return explicit `FLARE_SSL_IO_*` sentinels) | `flare.http._reactor.tls_conn_handle`, `flare.tls._server_ffi` |
| `TlsAcceptor.reload()` — ACME / Let's Encrypt cert rotation without restart (also rotates the session-ticket key; pre-reload tickets do not resume) | [`cert_reload.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/cert_reload.mojo) |
| mTLS — construction-time validation of CA chain + client cert | [`mtls.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/mtls.mojo) |
| ALPN advertised + parsed on both sides; refusal-to-downgrade enforced | `flare.tls` |
| `TLS_PROTOCOL_TLS12`, `TLS_PROTOCOL_TLS13` (1.0 / 1.1 refused) | `flare.tls.acceptor` |
| Session resumption (RFC 5077 / RFC 8446 §4.6.1) — server-side ticket cache is off in every server context: `TlsServerConfig.enable_session_tickets` (default `False`) is the only way to turn it on, and off sends no tickets and keeps no server session cache, so every connection is a full handshake. The certificate/key form of `HttpServer.bind_tls` always runs with it off. Client-side reconnect is separately opt-in via `TlsConfig.enable_session_resumption` | [`session_tickets.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/session_tickets.mojo), [`tests/tls/test_tls_resume.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/tls/test_tls_resume.mojo), `flare.tls.acceptor`, `flare.tls.config` |
| Errors: `TlsHandshakeError`, `CertificateExpired`, `CertificateHostnameMismatch`, `CertificateUntrusted`, `TlsServerError`, `TlsServerNotImplemented` | `flare.tls.error` |

The first TLS context or connection flare creates sets `SIGPIPE` to
`SIG_IGN`, if its disposition is still the default. OpenSSL writes to
the socket without `MSG_NOSIGNAL`, so writing to a peer that had
disconnected raised `SIGPIPE` and ended the process. With the signal
ignored, the write fails with `EPIPE` and raises `NetworkError`. A
handler or `SIG_IGN` that the application installed itself is left
alone.

A `TlsSession` records the `host:port` it came from (`TlsSession.origin`),
and `connect_resumed` offers it only to that origin. For any other host
it runs a full handshake. It used to offer the session to whatever host
it was given. Sessions from `connect_over_tcp` carry no origin and are
never offered.

Breaking: an HTTPS response whose body runs to the end of the stream
(no `Content-Length`, not chunked) now raises `NetworkError` if the
server closes without a TLS `close_notify`, because nothing else shows
whether the body arrived whole. It used to be returned as complete.
Responses framed by length or chunking are unaffected.
`TlsStream.eof_was_unclean()` exposes the signal to other readers.

Changed in v0.12 (breaking): the HTTP/1.1 client now raises `NetworkError` when a chunked
response ends before its last chunk and the empty line after the
trailers, on TCP and on TLS. It used to return the bytes read so far as
the whole body.

An inbound chunked request now gets the same verdict however TCP splits
it. A chunk-size line of exactly `CHUNK_LINE_MAX` (4096) bytes is accepted
whether or not the first read ends after its CR, and a complete trailer
line over 4096 bytes is refused with 400 like a partial one (it used to
pass when it arrived whole).

The HTTP/1.1 request parser keeps header values as `String`s, so a value
that is not valid UTF-8 is now refused (400) even with
`accept_obs_text_in_field_value` on; valid UTF-8 obs-text is still
accepted. The same check covers obs-fold continuation lines.

With `allow_obs_fold` on, an obs-fold continuation line now gets the same
byte check as a field's first line (RFC 9110 sec 5.5, RFC 9112 sec 5.2):
control bytes other than HTAB, and obs-text unless
`accept_obs_text_in_field_value` is set, are refused with 400. They used
to reach the handler through a fold.

HTTP/1.1 client: a response head that contains a bare LF (a line not
ended by CRLF), or an empty line before its end, is now refused with
`NetworkError` by the buffered and the streaming readers. The head used
to run to the first CRLFCRLF with empty lines skipped, so an
LF-recognising cache in front of the client could see header-shaped bytes
as body.

HTTP/1.1 client: a status line whose code is longer than three digits
(`HTTP/1.1 2041 OK`) is refused. It used to be read as its first three
digits, so a 2041 became a bodyless 204.

HTTP/1.1 client pool: a connection is returned to the pool only after an
`HTTP/1.1` response that did not say `Connection: close`. An `HTTP/1.0`
response (even with `Connection: keep-alive`) now closes the connection,
so the next request opens a new one instead of writing to a socket the
server is closing.

Changed in v0.12 (breaking): the streaming download (`get_streaming` over HTTPS) now applies
the same close_notify rule to a close-delimited body: if the server resets
the connection without `close_notify`, the read raises `NetworkError`
instead of reporting the end of the body.

## TCP, UDP, Unix sockets, DNS, addressing

| Surface | Where |
|---|---|
| `TcpStream.connect(host, port)`, `TcpListener.bind(addr)`, IPv4 + IPv6, TCP options | [`tcp_echo.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/tcp_echo.mojo) |
| `UdpSocket.bind`, `send_to`, `recv_from`, `DatagramTooLarge`, `try_set_dont_fragment` (IPv4 and, on Linux, IPv6, so a dual-stack socket covers v4-mapped peers) | [`udp.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/udp.mojo) |
| `UnixListener`, `UnixStream`, `accept_uds_fd` — AF_UNIX sidecar IPC | [`uds_sidecar.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/uds_sidecar.mojo) |
| `IpAddr.parse(...)`, `IpAddr.is_v4()`/`is_v6()`, `is_private()`, `is_loopback()`, `SocketAddr.parse(...)`, `SocketAddr.localhost(port)`, `RawSocket` | [`addresses.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/addresses.mojo) |
| `resolve()`, `resolve_v4()`, `resolve_v6()` — getaddrinfo, dual-stack, numeric-IP passthrough | [`dns_resolution.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/dns_resolution.mojo) |
| `BackgroundResolver` — one lookup on a detached thread, signalled through a pipe an event loop parks on, so the worker never blocks (used by `flare.pg` host names) | [`tests/dns/test_background_resolve.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/dns/test_background_resolve.mojo) |

`UnixListener.bind` removes only a stale socket file, one whose probe
`connect(2)` is refused (nothing is listening on it). A path with a live
listener raises `AddressInUse`, and so does a socket the probe cannot
judge (for example one the caller may not write, `EACCES`, or a socket of
another type). A path that is not a socket raises `NetworkError`. None of
them is touched. It used to unlink whatever was at the path, and later
every socket whose probe failed for any reason. On destruction a listener
removes its socket file only if the file is still the one it created.

## Crypto

| Surface | Where |
|---|---|
| `hmac_sha256(key, message) -> List[UInt8]` | `flare.crypto.hmac` |
| `hmac_sha256_verify(key, message, tag) -> Bool` (constant-time compare) | `flare.crypto.hmac` |
| `base64url_encode` / `base64url_decode` (RFC 4648 §5, no padding) | `flare.crypto` |

## I/O primitives

| Surface | Where |
|---|---|
| `Readable` trait | `flare.io.buf_reader` |
| `BufReader` over any `Readable` | [`ergonomics.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/ergonomics.mojo) |

## Reactor and runtime

| Surface | Where |
|---|---|
| `Reactor` — `kqueue` (macOS), `epoll` (Linux); register / deregister fds, run one tick or until shutdown | [`reactor.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/reactor.mojo) |
| `Event`, `INTEREST_READ`, `INTEREST_WRITE`, `EVENT_READABLE`, `EVENT_WRITABLE`, `EVENT_ERROR`, `EVENT_HUP`, `WAKEUP_TOKEN`, `LISTENER_TOKEN` | `flare.runtime.event` |
| `TimerWheel` — hashed timing wheel for idle / deadline timeouts | `flare.runtime.timer_wheel` |
| `default_worker_count()`, `num_cpus()` | `flare.runtime` |
| AsyncRT thread engine — server workers and short tasks run on Mojo's AsyncRT pool, the one the stdlib uses; serving workers beyond the pool's `parallelism_level() - 1` leases, leaked watchdogs, per-connection WebSocket threads and forked children get dedicated OS threads | [`threading.md`](threading.md) |
| `HandoffPolicy.from_env()`, `HandoffQueue` (bounded MPSC FIFO of fd tokens), `WorkerHandoffPool.peek_idle_worker(exclude)` — cross-worker steering, gated on `FLARE_SOAK_WORKERS=on` | [`work_stealing.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/work_stealing.mojo) |
| `SharedCache(max_entries=, max_bytes=)` — cross-worker TTL cache of bytes: `put(key, value, ttl_ms)`, `get(key, out)`, `invalidate(key)`; sharded, bounded by entries and value bytes, keys capped at `MAX_KEY_BYTES`, every copy of the handle shares one store | [`shared_cache.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/shared_cache.mojo) |
| `IoUringRing`, `IoUringParams`, `is_io_uring_available()` — opt-in `io_uring` reactor on Linux ≥ 6.0 (`FLARE_BUFRING_HANDLER=1`); auto-fallback to `epoll` | `flare.runtime.io_uring` |
| `Cancel`, `CancelCell`, `CancelReason` (peer FIN / deadline / drain) plumbed to `CancelHandler` | [`cancel.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/cancel.mojo) |

## Performance internals

These are public but most users won't touch them directly; the
HTTP server already wires them in. Listed for completeness.

| Surface | Where |
|---|---|
| SIMD parsers: `simd_memmem`, `simd_percent_decode`, `simd_cookie_scan` (fuzzed against scalar oracle: `fuzz-header-scan`, 500K runs) | `flare.http.simd_parsers` |
| Header PHF: `StandardHeader`, `standard_header_count`, `standard_header_name`, `lookup_standard_header_bytes` / `_string`, `is_standard_header` — perfect-hash lookup over the 70 IANA standard headers | `flare.http.header_phf` |
| Method / value interning: `MethodIntern`, `ValueIntern`, `intern_method_bytes` / `_string`, `intern_common_value` / `_string` | `flare.http.intern` |
| HPACK Huffman codec (see [HTTP/2](#http2)) | `flare.http.hpack_huffman` |
| `BufferPool`, `BufferHandle` — pooled output buffers for the response writer | `flare.runtime.buffer_pool` |
| `IoVecBuf`, `writev_buf`, `writev_buf_all` — vectored I/O | `flare.runtime.iovec` |
| `DateCache` — once-per-second cached `Date:` header to avoid re-formatting. The HTTP/1.1 server reads the clock once per pipelined pass, at its first response, and once per response otherwise, so a response queued behind a slow handler in the same pass carries the pass's first `Date` | `flare.runtime.date_cache` |
| `ResponsePool` — per-worker `Response` object reuse | `flare.http.response_pool` |

## Errors

Typed error hierarchy. Each error carries enough context that a
caller can distinguish recoverable from terminal cases.

| Family | Errors |
|---|---|
| Top-level | `IoError`, `ValidationError` |
| HTTP | `HttpError`, `TooManyRedirects`, `HttpParseError` |
| Auth / proxy / template | `AuthError`, `ProxyParseError`, `TemplateError` |
| Headers / URL | `HeaderInjectionError`, `UrlParseError` |
| Network | `NetworkError`, `ConnectionRefused`, `ConnectionTimeout`, `ConnectionReset`, `AddressInUse`, `AddressParseError`, `BrokenPipe`, `DnsError`, `Timeout` |
| TLS | `TlsHandshakeError`, `CertificateExpired`, `CertificateHostnameMismatch`, `CertificateUntrusted`, `TlsServerError`, `TlsServerNotImplemented` |
| HTTP/2 | `Http2Error`, `Http2ErrorCode`, `HuffmanError` |
| WebSocket | `WsHandshakeError`, `WsProtocolError` |
| UDP | `DatagramTooLarge` |

Sanitised 4xx / 5xx bodies: extractor messages and the messages of
handlers that raise are logged to stderr with the request id
(`X-Request-Id`, `-` when absent) but never echoed to the client. See
[`security.md`](security.md) for the full policy.

## Configuration knobs

| Env var | Effect |
|---|---|
| `FLARE_REUSEPORT_WORKERS=0` | Switch from per-worker `SO_REUSEPORT` to shared-listener `EPOLLEXCLUSIVE` shape (7–22 % less req/s depending on path, uniformly tighter p99.99 σ under sustained load) |
| `FLARE_BALANCE_ACCEPT=0` | Turn off accept-time balancing: with per-worker `SO_REUSEPORT` listeners, a worker that is more than one connection ahead of the least-loaded peer hands new connections to it (Linux, `num_workers >= 2`, `HttpServer.serve` and `serve_static`) |
| `FLARE_BUFRING_HANDLER=1` | Opt into `io_uring` reactor on Linux ≥ 6.0; auto-fallback to `epoll` |
| `FLARE_SOAK_WORKERS=on` | Enable cross-worker `WorkerHandoffPool` for skewed-keepalive workloads |
| `FLARE_QUIC_NO_BATCH=1` | Force the QUIC reactor's per-datagram `recvfrom` drain instead of the default batched `recvmmsg` burst drain (Linux); use to A/B the syscall-batching win |
| `FLARE_QUIC_NO_DF=1` | Declare the don't-fragment socket controls unavailable: QUIC path-MTU probing stops at the 1200-byte base size instead of risking a fragmented probe that would be falsely acknowledged |
| `SOAK_DURATION_SECS=<n>` | Override default soak harness duration (`pixi run --environment bench bench-soak-*`) |
| `FLARE_LIB_DIR=<abs path>` | Directory holding the `libflare_*.so` FFI shims when running outside pixi. Checked before `$CONDA_PREFIX/lib`; ignored unless absolute |

**Changed (breaking).** With neither `FLARE_LIB_DIR` nor `CONDA_PREFIX`
set, the FFI shims are looked up by bare name on the system library
path. They used to be loaded from `build/` under the working directory,
so a program started in a directory someone else could write to ran
their `libflare_tls.so`. A bare checkout run outside pixi now needs
`FLARE_LIB_DIR=$PWD/build`.

`ServerConfig` defaults (override per-server): `max_header_size` (8192 B),
`max_body_size` (10 MiB), `max_keepalive_requests` (1000), `idle_timeout_ms`
(500), `read_body_timeout_ms` (30_000), `request_timeout_ms` (60_000),
`handler_timeout_ms` (30_000, the deadline of a [deferred response](#deferred-responses);
`defer(p, deadline_ms=N)` can only shorten it),
`max_parked_per_conn` (100) and `max_parked_per_worker` (16_384).

`max_body_size` may be as large as `Int.MAX` (effectively unlimited): the read-buffer
cap is compared as `len(read_buf) - max_header_size > max_body_size`, so the sum of
the two limits is never formed and cannot wrap.

Pipelined HTTP/1.1 requests that arrive in one read are served in one pass
(up to 32 requests or 64 KiB of responses) and their responses leave in one
flush, in request order. Each request is framed and parsed from its own bytes
only; the bytes of the requests already served are dropped once, when the pass
ends, so the caps above always count unread bytes. Responses are written one
behind the other in the connection's write buffer, which grows geometrically
so queuing them does not move it once per response. When the pass stops at a
request that is not complete yet (its body is still arriving) or that is
parked, the responses already queued are sent first, and a `100 Continue` for
that request follows them.

The HTTP/1.1 request parsers move the method, target, version and body they
built into `Request` (`Request.__init__` takes them by value; pass an owned
body with `^` to avoid a copy), so the parsed body is not copied again. Serializing a response borrows header names and the reason
phrase instead of copying them. `ok()` and `ok_json()` add their constant
`Content-Type` without the checked setter; values a handler sets still go
through `HeaderMap.set` and its CR/LF check.

The reactor's static and short-request fast paths decide `Connection: close`
by scanning the raw header block. The scan only matches `Connection:` at the
start of a header line (an `X-Connection:` header is ignored) and combines
every `Connection` line, so a later `Connection: close` is honoured. The value
is read as a comma-separated option list (RFC 9110 §7.6.1), so
`Connection: keep-alive, close` and `Connection: TE, close` close the
connection; HTTP/1.0 stays open only when a `keep-alive` option is present.

An error response the reactor generates itself (400, 408, 413, 431, 500, ...) for a
`HEAD` request carries the headers only, like any other response to HEAD (RFC 9110
§9.3.2).

**Changed in v0.11 (breaking).** `idle_timeout_ms` now also applies to
a connection that has not sent its first byte: it is armed at accept,
where before a silent connection was never timed out. `request_timeout_ms`
is enforced: reading one request, head and body, may take at most that
long from its first byte, and the answer to a peer that trickles bytes
just inside the idle timeout is a 408. The deadline starts at the first
read that leaves the request incomplete; a request that arrives whole
never reads the clock. `handler_timeout_ms` did not interrupt a
synchronous handler (it runs on the worker thread); it now bounds a
[deferred response](#deferred-responses) (504 past it). The streaming (`serve_streaming`) and io_uring
loops are unchanged.

A keep-alive HTTP/1.1 connection does not cancel and re-schedule its idle
timer on every request. It keeps its idle deadline next to the fire time of
the timer already in the wheel
([`IdleDeadline`](https://github.com/ehsanmok/flare/blob/main/flare/http/_reactor/idle_deadline.mojo)): a step moves
the deadline in place, a timer that fires early is re-armed once for the
remainder, and the timer is replaced only when the deadline moves earlier
(a write or body timeout shorter than the idle timeout). The connection
closes at the same moment either way, and the wheel holds one live entry
per connection instead of one dead entry per request. HTTP/2, WebSocket and
TLS-handshake connections still re-arm on every step.

WebSocket on the same port: set `ServerConfig.ws` to a
`WsUpgrade(ws_fn)` and any request that arrives with a valid RFC 6455
upgrade is handed to `ws_fn`, while everything else goes to the
ordinary `Handler`. The reactor scans the upgrade request's header
fields in one pass and reaches the same verdict as the standalone
`WsServer` (including the 426 for a wrong `Sec-WebSocket-Version`),
copying only the key and the last `Origin`
([`tests/ws/test_ws_upgrade_scan.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/ws/test_ws_upgrade_scan.mojo),
[`tests/ws/test_ws_upgrade_headers.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/ws/test_ws_upgrade_headers.mojo)). Each upgraded socket runs on its own detached
thread; `WsUpgrade(ws_fn, offload=False)` runs the handler on the
reactor thread instead, which blocks every other connection on that
worker until the WebSocket closes. The upgrade is cleartext only: on a
TLS-terminated listener (`bind_tls`) the `WsUpgrade` hook is ignored and a
`wss://` handshake is served as an ordinary HTTP/1.1 request inside TLS,
because the upgrade path writes on the raw socket. Use a separate
`WsServer` for `wss://`.

Offloaded handlers are capped process-wide by `WsUpgrade.max_offloaded`
(4096): an upgrade past the cap is answered 503 before anything is
detached. `WsUpgrade.on_reactor(handler)` instead keeps each upgraded
connection on the reactor worker, with no thread per connection: the
handler implements `WsReactorHandler` (`on_open`, `on_message` per
reassembled message, `on_close` once with the closing code, or 1006 if
the connection dropped), each connection gets its own copy of it, and
the RFC 6455 rules (masking, fragment sequencing, UTF-8, message cap,
PING, one CLOSE reply) are enforced before the handler sees anything. A
client that stops reading is closed with 1008 once `max_outbox` bytes
wait for it, and a connection idle for `idle_timeout_ms` is dropped.
WebSocket-over-HTTP/2 and -HTTP/3 tunnels apply the same rules.

**Changed in v0.11 (breaking).** `offload` defaults to `True`; it was
`False`, so one WebSocket client stalled its whole worker by default. A
handshake whose `Sec-WebSocket-Version` is not 13 is answered 426 with
`Sec-WebSocket-Version: 13` (RFC 6455 sec 4.4) and `Connection: close`; the
connection is closed after that response and a pipelined request behind it is
not served. The version used to go
unchecked, so any draft was upgraded. There is still no cap on offload threads.

**Changed in v0.11.** These were two loose fields, `ws_handler` and
`ws_offload`, which made it easy to set the handler and never learn
the offload flag existed. `serve_ws_upgrade(fn, ws_fn)` wired both; it
was a shim in v0.11 and was removed in v0.12.

```mojo
var cfg = ServerConfig()
cfg.ws = WsUpgrade(ws_fn)                  # was: cfg.ws_handler = ws_fn
var srv = HttpServer.bind(addr, cfg.copy())
srv.serve(http_fn)                         # was: srv.serve_ws_upgrade(http_fn, ws_fn)
```

Client-side timeouts: `HttpClient(timeout_ms=...)` bounds the TCP
connect and, on `https://`, the TLS handshake. `with_read_timeout(ms)`
arms `SO_RCVTIMEO` so a peer that goes silent mid-body cannot park the
caller. Both are per-phase bounds; there is no whole-request deadline
yet. Cleartext pooled sockets are re-armed on checkout, pooled TLS
connections keep whatever was armed when they were dialled, and
lowering the value to `0` clears neither. Build-time invariants (e.g. `max_body_size >=
max_header_size`) are checked by Mojo `comptime assert` when used with
`ServerConfig.check[config]()`.

## Known gaps

Caveats that would otherwise be buried inside a table cell. Nothing
here is a bug; each is a place where the shipped surface stops short
of what you might reasonably assume from the surrounding feature.

**HTTP client**

- Streaming over HTTP/3 is not reachable. `Http3Download` exists and is
  tested, but no entry point wires to it, so `get_streaming` settles on
  HTTP/1.1 or h2. Buffered h3 requests are unaffected.
- The streaming calls do not take the `Upgrade: h2c` path. They use
  prior knowledge when `with_h2c` asks for it and HTTP/1.1 otherwise. A
  streaming response cannot be re-read if the origin declines the
  upgrade, so the handshake is not attempted rather than guessed at.
- `send_chunked` skips the connection pool, redirects and retries. The
  body comes from a `ChunkSource` and cannot be replayed, so none of
  the three is safe. It does apply auth and the cookie jar.
- A streaming download owns its connection and does not return it to a
  pool.
- `with_read_timeout` bounds each read, not the whole request. There is
  no end-to-end deadline.
- `Expect: 100-continue` is rejected on the streaming path rather than
  handled.
- Request HEADERS are not split into CONTINUATION frames, so a header
  block larger than the peer's maximum frame size fails rather than
  spanning frames.

**HTTP server**

- `bind_tls(addr, TlsServerConfig)` applies mTLS, the minimum protocol
  version, the session-ticket policy and per-SNI certificates to the
  reactor's handshakes, and `HttpServer.reload_tls()` re-reads every
  certificate while serving.
- Multi-worker HTTP/3 (`QuicServerConfig.num_workers = N`) gives each
  worker its own `SO_REUSEPORT` socket, so the kernel spreads client
  flows by 4-tuple, not by load. A packet that arrives at the wrong
  worker after a migration is forwarded to the worker its connection ID
  names. That forwarded packet waits for the owner's next loop turn, at
  most 100 ms.
- `bind(List[SocketAddr])` is single-worker only for its address cross product.
- Multi-worker `serve`, `serve_streaming` and `serve_static` shut down the
  `bind()` listener before closing it, so the workers can bind their own
  `SO_REUSEPORT` sockets even while a forked parent still holds a copy of
  the server. The bound socket therefore stops listening for every process
  holding a copy; it costs one syscall per listener at startup.
- The io_uring buffer-ring handler path (`FLARE_BUFRING_HANDLER=1`) is
  HTTP/1.1 cleartext only and cannot stream. It arms no timers and no
  connection cap, so it serves only a config with every timeout at 0, no
  `max_connections` and no WebSocket upgrades; any other server uses the
  unified loop and says so on stderr at startup.
- `FileServer`'s kernel-confined open (`openat2(RESOLVE_NO_SYMLINKS)`) is
  Linux-only. On other targets, and for any path through a symlink (the
  root's own spelling included), the `realpath` check alone decides, so
  the gap between that check and the `open` remains; on Linux such a path
  also pays one failed `openat2` before the fallback.
- `PerClientRateLimit` keys on `req.peer`, which HTTP/3 and the
  io_uring buffer-ring path leave at `127.0.0.1:0`, so with the default
  key all clients on those paths share one bucket. Pass `key=` (for
  example an API-key header) there until they fill in the real peer.
- `PerClientRateLimit` guards its table with one mutex. It measured
  1.46 M admissions/s on 8 threads in-process against 2.25 M/s for
  `RateLimit`; the table is not sharded yet.
- The HTTP/2 stream table keeps its array fast path in a fixed ring of
  256 slots. Above 128 concurrent streams, or while a long-lived stream
  pins a slot, part of the table lives in the `Dict` fallback and
  spilled entries do not move back. The default
  `SETTINGS_MAX_CONCURRENT_STREAMS = 100` stays inside the ring.

**PostgreSQL client**

- [`db_gateway.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/db_gateway.mojo) needs a
  database (`DATABASE_URL`); without one it prints a hint and exits, so
  `pixi run examples` does not exercise the Postgres path. That runs
  against a real server in
  [`tests/pg/test_pg_live.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/pg/test_pg_live.mojo).
- `PgConfig.allow_trust` leaves the server unauthenticated, so use it only for a local database ([Passwordless servers](#passwordless-servers-allow_trust)).
- `idle_timeout_ms` and `max_lifetime_ms` are checked when a worker's pool is next used (a call or `stats()`), not by a timer, so an idle worker keeps expired connections open, unused, until then ([Idle timeout and max lifetime](#idle-timeout-and-max-lifetime)).
- `PgConfig` takes an address or a host name and port, not a connection
  string; `db_gateway.mojo` parses a minimal `postgres://` URL itself.
  A host name is looked up off the worker for every new connection, with
  no address cache, no lookup timeout of flare's own and no per-address
  connect timeout ([Host names](#host-names)).
- In `db_gateway.mojo`, a cache-aside read that missed just before an
  UPDATE can put the old row back after the write's invalidate, and an
  UPDATE abandoned mid-statement may commit with no invalidate; either
  way the old row is served until its TTL runs out (see
  [cookbook.md](cookbook.md#postgres-gateway-deferred-handlers-and-a-shared-cache)).
- Transactions spanning calls, `COPY`, `LISTEN` / `NOTIFY`, binary
  format, pipelining, channel binding, client certificates and cancel
  requests are not supported (full list in [Not supported](#not-supported)).

**Redis client**

- Commands are GET, SET with `PX` or `EX`, DEL of one key and AUTH.
  Pipelining, other commands, `SELECT`, `HELLO` / RESP3 negotiation,
  Cluster, Sentinel and client certificates are not supported; replies
  other than the scalar ones those commands return are refused.
- Limits: key 1..1024 bytes; value and reply payload at most
  `max_reply_bytes` (1 KiB..512 MiB, default 1 MiB); reply line 1024
  bytes; TTL at most ten years; `max_connections` 1..1024 per worker
  (default 4); `max_wait_ms` 0..600 000 (default 10 000); `max_waiters`
  0..1 000 000 (default 1024).
- Without `RedisConfig.tls` the password, keys and values cross the
  network in clear. `RedisConfig` takes a resolved address, not a URL.
- There is no connect timeout of its own: connect, TLS, AUTH and a slow
  reply are bounded by `ServerConfig.handler_timeout_ms`.
- A SET or DEL whose request went away mid-command may still have been
  applied by Redis.
- [`redis_cache.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/redis_cache.mojo) needs a
  Redis (`REDIS_ADDR`); without one it prints a hint and exits, so
  `pixi run examples` does not exercise the Redis path.
  [`tests/redis/test_redis_driver.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/redis/test_redis_driver.mojo)
  runs it against a scripted server, and
  [`tests/redis/test_redis_live.mojo`](https://github.com/ehsanmok/flare/blob/main/tests/redis/test_redis_live.mojo)
  against `redis:7-alpine`.

**QUIC and HTTP/3**

- Pacing works from whole-millisecond RTTs, so a path under 4 ms RTT is
  not paced; its window may leave in one burst.
- The QPACK dynamic table is dormant. Both ends work, statically.
- The h3 client rejects a request body larger than one packet.
- A dual-stack `AF_INET6` socket carries the don't-fragment control for
  both families only on Linux. Elsewhere `try_set_dont_fragment` reports
  it unavailable, so path-MTU probing stays at the 1200-byte base.

**gRPC**

- The code generator covers messages, nested messages, enums, scalars,
  repeated and singular message fields. Maps and `oneof` are not
  generated.
- `deflate` egress compression is not wired; gzip is.

**Elsewhere**

- `SharedCache` holds bytes only. The largest value one `put` accepts is
  `max_value_bytes()` (`max_bytes` split over up to 16 shards); a larger
  one is rejected and removes the key's previous value. Eviction is
  oldest-first per shard, and a `get` copies the value out under the
  shard lock.
- `flare.openapi` emits a spec from a router but derives no body
  schemas from extractors. Treat it as experimental.
- WebSocket frames are capped at `max_frame_size`, 16 MiB by default,
  on `WsConnection`, `WsClient` and both h2 carriers. A frame whose
  header declares more is answered with CLOSE 1009 and the receive
  raises; it used to be buffered towards any size up to 4 GiB. Raise
  the field before the first receive to accept larger frames.
  `recv()` delivers frame by frame, so the limit bounds a message there.
  `WsClient.recv_message()` reassembles fragmented messages (and skips
  PONG, validating UTF-8 over the whole text message) and applies the same
  limit to the reassembled payload: a longer message is answered with
  CLOSE 1009 and the call raises. It used to return each fragment as a
  message of its own.
- `WsConnection` now takes part in the closing handshake (RFC 6455
  sec 5.5.1). `recv()` answers a received CLOSE before returning it: it
  echoes the status code, sends an empty CLOSE for an empty body, and
  sends 1002 for a 1-byte body, a code that may not appear on the wire or
  a reason that is not UTF-8. `close()` sends one CLOSE, no longer claims
  to wait for the reply, and does nothing if a CLOSE went out already.
  After a CLOSE, `send_text`, `send_binary` and `send_frame` raise
  `NetworkError` instead of putting data frames on the wire; `send_frame`
  now takes `mut self`. Clients used to see EOF (1006) instead of the
  close code.
- `WsConnection.recv()` answers an unmasked client frame with CLOSE 1002
  before it raises `WsProtocolError` (RFC 6455 sec 5.1, 7.4.1). It used
  to close the socket with no status, so the client could not tell a
  protocol error from a network failure.
- `WsConnection.recv()` fails the connection with CLOSE 1007 (RFC 6455
  sec 8.1, 7.4.1) and raises `WsProtocolError` when a final TEXT frame's
  payload is not valid UTF-8, instead of handing it to the handler. A
  fragment is not checked by `recv()`, since it may end inside a
  multi-byte sequence; `recv_message()` checks the reassembled message. The 1009 close for an oversized frame now also
  counts as the connection's CLOSE, so later `send_*` calls raise.
- `WsFrame.decode_one` now raises `WsProtocolError` for a reserved opcode
  (0x3-0x7, 0xB-0xF), as RFC 6455 sec 5.2 requires of a receiver. It used
  to return the frame, so `recv()` handed it to the application. The
  server, client and h2 receive paths all decode through it.
- `WsClient.recv()` and `recv_message()` now raise `WsProtocolError` when
  the server sends a masked frame (RFC 6455 sec 5.1: a client MUST close
  the connection on one). They used to unmask it and return the payload.
- `WsClient.connect` now checks the whole `101` response (RFC 6455 sec
  4.1), not only `Sec-WebSocket-Accept`: it raises `WsHandshakeError`
  unless the response has `Upgrade: websocket` and a `Connection` field
  with the `upgrade` token, and it refuses one that names a
  `Sec-WebSocket-Protocol` the client did not offer (or more than one)
  or any `Sec-WebSocket-Extensions`. A server that skipped those fields
  used to connect.
- `WsAutoClientConfig.extensions` is not sent: the client frame path has
  no permessage-deflate, so it offers no extension.
- The standalone `WsServer` now checks the whole opening handshake (RFC
  6455 sec 4.2.1): a `GET` over HTTP/1.1, `Upgrade` and `Connection`
  matched as comma-separated tokens (`Connection: noupgrade` no longer
  counts), exactly one `Sec-WebSocket-Key` that is base64 of 16 bytes,
  and exactly one `Sec-WebSocket-Version` of 13. A refused handshake gets
  an HTTP answer before the close: 426 with `Sec-WebSocket-Version: 13`
  when only the version is wrong, 431 when the head passes the same
  8 KiB bound as the HTTP/1.1 server (`max_header_size`; request line,
  header lines and the blank line all count), 400 otherwise. A peer that
  hangs up mid-head is a closed connection, never the blank line that
  ends the headers. All of these used to be
  upgraded. The shared-listener upgrade (`ServerConfig.ws`) applies the
  same rule.
- `WsConnection.recv_message()` reassembles a fragmented message on the
  server side (RFC 6455 sec 5.4), as `WsClient.recv_message()` does on
  the client: PING is answered between fragments, a text message is
  checked for UTF-8 as a whole, a stray CONTINUATION or a new data frame
  inside a fragmented message fails the connection with 1002, invalid
  UTF-8 with 1007, and a message over `max_frame_size` with 1009. With
  the echo server built on it, the Autobahn suite passes every case it
  runs (301: 294 OK, 4 NON-STRICT, 3 INFORMATIONAL); the 42 failures
  v0.12 recorded in
  [`tests/tools/conformance/autobahn-known-fail.txt`](https://github.com/ehsanmok/flare/blob/main/tests/tools/conformance/autobahn-known-fail.txt)
  are gone. Sections 12 and 13 are excluded rather than failing: the
  standalone handshake does not negotiate permessage-deflate, so they
  would measure the test fixture.
- Batch UDP is Linux-only, and the `sendmmsg` / GSO egress path is
  built and measured but not wired into QUIC.
- `is_private()` does not recognise IPv6 unique local addresses.
- A crashed worker still reports `is_running() == True`.

**Platform**

- io_uring is Linux-only; macOS runs the same reactor over kqueue.
- Sanitizer builds are Linux-only. The Mojo toolchain ships no arm64
  ASan runtime, so `tests-asserts-all` is the local stand-in on Apple
  silicon and the real thing runs in CI.
- Named POSIX semaphores are unavailable on macOS, so `block_in_pool`
  fails open there.

## Stability

The public Mojo API is stable within a minor version: patch releases
never break source for the same minor. Breaking changes only land at
minor bumps. Internal types (anything in `_*.mojo`, or anything in
`flare.runtime.*` not re-exported from the package barrel) carry no
stability guarantee.

## Testing and fuzz coverage

Test code reaches for two cross-cutting helper modules that the
Mojo stdlib doesn't ship: `flare.testing` and `flare.utils`.

`flare.testing` ships two shapes:

- `TestClient[H]` — FastAPI-style in-process handler exerciser.
  Drives `Handler.serve` directly without binding a port, so
  the same `Request` builder + assertions used in production
  code paths work in unit tests. The compiler monomorphises
  the parametric `H` so a `TestClient[MyHandler]` invocation
  is a direct call, not a virtual dispatch.
- `fork_server(handler, addr)` / `kill_forked_server(pid)` —
  fork-and-serve so a single-process example or integration
  test can both serve and connect to itself, with the parent
  process retaining the handle.

`flare.utils` exposes the POSIX FFI thunks Mojo stdlib doesn't:
`fork` / `waitpid` / `kill` / `usleep` / `exit` / `getpid` +
`SIGKILL` / `SIGTERM` / `SIGINT`.

Tests under [`tests/`](https://github.com/ehsanmok/flare/tree/main/tests/) mirror the package layout:
`tests/{crypto,dns,grpc,h3,http,http2,io,net,openapi,pg,qpack,quic,redis,runtime,tcp,testing,tls,udp,uds,ws}/`.

| | Count |
|---|---|
| Unit + integration tests | 4465 across `tests/`, run as 22 per-area aggregate binaries |
| Examples (each part of `pixi run tests`) | 81 under [`examples/`](https://github.com/ehsanmok/flare/tree/main/examples/); `check-example-tasks` keeps the files, the `example-*` tasks and the `examples` aggregate in step |
| Fuzz harnesses | 92 under [`fuzz/`](https://github.com/ehsanmok/flare/tree/main/fuzz/) (67 fuzz + 25 property), 9M+ runs combined, zero known crashes; all run nightly since v0.11. Each `fuzz-*` / `prop-*` task builds its harness AOT into `build/fuzz/` via `fuzz/run.sh` |
| Sanitizer harnesses | `tests-asan` / `tests-tsan` on Linux, `tests-asserts-all` everywhere. The Mojo toolchain ships no arm64 sanitizer runtime, so the first two exit 0 with an explanation on macOS (see [`build.md`](build.md)) |
| Conformance corpora | RFC 7230 HTTP/1 wire shapes under [`tests/conformance/h1/`](https://github.com/ehsanmok/flare/tree/main/tests/conformance/h1/) (runner: `test-conformance-h1`); RFC 6455 WebSocket frames under [`tests/conformance/ws/`](https://github.com/ehsanmok/flare/tree/main/tests/conformance/ws/) (runner: `test-conformance-ws`, 13 fixtures; Autobahn-anchored case ids 1.x / 2.x / 3.x / 5.x / 7.x). External suites run through `pixi run conformance`: h2spec, and since v0.11 the full Autobahn fuzzing client against [`websocket_echo_server.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/websocket_echo_server.mojo), each gated against a documented known-fail list |

Per-harness breakdown (input → fuzzer):

| Target | Harness |
|---|---|
| WebSocket frames | `fuzz-ws`, `prop-ws` |
| WebSocket server | `fuzz-ws-server` |
| URL / percent-decode | `fuzz-url` |
| HTTP headers (parser) | `fuzz-headers`, `prop-headers` |
| HTTP responses | `fuzz-http-response` |
| HTTP server pipeline | `fuzz-http-server`, `fuzz-server-reactor-chunks` |
| Encoding (gzip / brotli / deflate) | `fuzz-encoding` |
| Cookies | `fuzz-cookie` |
| Reactor churn | `fuzz-reactor-churn` |
| Timer wheel | `prop-timer-wheel` |
| Auth | `prop-auth` |
| Router paths | `fuzz-router-paths` |
| Scheduler shutdown | `fuzz-scheduler-shutdown` |
| Typed extractors | `fuzz-extractors` |
| Comptime router (oracle vs runtime) | `fuzz-routes-comptime` |
| SIMD scanners (oracle vs scalar, including a request that starts mid-buffer) | `fuzz-header-scan` |
| Forms (urlencoded) | `fuzz-form` |
| Multipart forms | `fuzz-multipart` |
| Signed cookie / session decode | `fuzz-session-decode` |
| Range header | `fuzz-fs-range` |
| HTTP/2 frame codec | `fuzz-h2-frame` |
| HPACK decoder | `fuzz-hpack-decoder` |
| HPACK Huffman codec (oracle vs SIMD shim) | `fuzz-huffman-simd` |
| HTTP/2 CONTINUATION flood (CVE-2023-44487 shape) | `fuzz-h2-continuation` |
| HTTP/2 RAPID RESET (CVE-2023-44487 shape) | `fuzz-h2-rapid-reset` |
| RFC 8441 Extended CONNECT | `fuzz-extended-connect` |
| HTTP/2 preface peek | `fuzz-h2-preface-peek` |
| WebSocket `permessage-deflate` | `fuzz-ws-deflate` |
| WebSocket `permessage-deflate` context-takeover (persistent z_stream lifecycle) | `fuzz-pmd-context` |
| HAProxy PROXY v1 + v2 | `fuzz-proxy-protocol` |
| io_uring SQE / CQE codec | `fuzz-io-uring-sqe` |
| io_uring reactor cancel-surface | `fuzz-uring-reactor` |
| gRPC LPM message decoder | `fuzz-grpc-lpm-decoder` |
| gRPC adapter properties (proto reader bounds, `grpc-message` percent-encoding, handler-raise redaction, decompression budget, unary outcome, `te` trailers token) | `prop-grpc-proto-reader`, `prop-grpc-message-encoding`, `prop-grpc-handler-raise`, `prop-grpc-decompression-budget`, `prop-grpc-unary-outcome`, `prop-grpc-te-trailers` |
| QUIC varint codec (canonical round-trip + non-shortest policy) | `fuzz-quic-varint` |
| QUIC long header parser (consumed-bytes invariant) | `fuzz-quic-long-header` |
| QUIC transport-frame codec (RFC 9000 §19 — safety + idempotence on arbitrary bytes) | `fuzz-quic-frame-decode` |
| QUIC Retry token + integrity verify (RFC 9000 §8.1 / RFC 9001 §5.8 — arbitrary-byte Retry / NEW_TOKEN token validation + integrity verify never panic, no forged NEW_TOKEN token validates) | `fuzz-quic-retry` |
| QUIC transport-parameter codec (RFC 9000 §18 — typed-value stability across encode / decode / re-encode) | `fuzz-quic-transport-params` |
| HTTP/3 frame codec (multi-byte varint frame types) | `fuzz-h3-frame` |
| QPACK static-only decoder + round-trip (RFC 9204 — header stability across encode / decode) | `fuzz-qpack-decode` |
| QPACK dynamic-table encoder/decoder streams (RFC 9204 §3-4 — arbitrary-byte insert replay + field-section decode never panic) | `fuzz-qpack-dynamic` |
| QUIC packet AEAD (decrypt → re-encrypt round-trip; RFC 9001 §5) | `fuzz-quic-packet-decrypt` |
| QUIC Initial handshake parser (RFC 9000 §17.2.2 long header + CRYPTO frame extraction) | `fuzz-quic-initial-handshake` |
| QUIC Connection ID dispatch (`ConnectionIdTable.lookup` on arbitrary bytes) | `fuzz-quic-connection-id` |
| HTTP/3 server end-to-end (request stream feed → handler → response writer) | `fuzz-h3-server` |
| Cache-Control header parser (idempotent re-parse) | `fuzz-cache-control-parser` |
| Alt-Svc response-header parser (RFC 7838, idempotent re-parse) | `fuzz-alt-svc-parser` |
| ALPN -> wire-protocol dispatch (decision function on arbitrary bytes) | `fuzz-alpn-dispatch` |
| `ByteReader` / `ByteWriter` bounds-checked cursor (reads past end raise; `read_utf8` validates) | `fuzz-byte-cursor` |
| HTTP/1.1 chunked transfer-decoder (standalone) | `fuzz-chunked-decoder` |
| Conditional-request preconditions (ETag / date parse; RFC 9110 §13) | `fuzz-conditional` |
| UDS `FrameMux` frame codec (split-invariance encode / decode) | `fuzz-frame-mux` |
| HTTP/3 client response-stream reader (whole / byte-at-a-time / split feed) | `fuzz-h3-response-reader` |
| proto3 `ProtoReader` (varint / zigzag / wire-type decode) | `fuzz-proto-reader` |
| Template engine parser + renderer | `fuzz-template` |
| Server-side inbound chunked framing scanner (`scan_chunked_end`; total function on attacker bytes) | `fuzz-chunked-framing` |
| Sans-I/O WebSocket protocol core (`WsProtocol`; message cap, UTF-8, bounded outbox) | `fuzz-ws-protocol` |
| C-string handoff (`flare.net.cstr`; no NUL, libc `strlen` / `memcmp` agree) | `fuzz-cstr` |
| HTTP/3 capsule parser (RFC 9297 §3; split invariance, value cap) | `fuzz-h3-capsule` |
| QUIC 0-RTT EarlyData length framing | `fuzz-quic-early-data-len` |
| QUIC 0-RTT cross-connection replay strike set | `fuzz-quic-early-data-strike` |
| QUIC connection migration (CID switch / PATH_CHALLENGE parse) | `fuzz-quic-migration` |
| QUIC migration anti-amplification byte accounting | `fuzz-quic-migration-amplification` |
| PostgreSQL frame splitter, SCRAM messages and session state machine on arbitrary server bytes; result and pool-ledger round trips | `fuzz-pg-wire`, `fuzz-pg-scram`, `fuzz-pg-session`, `prop-pg-wire-roundtrip`, `prop-pg-pool-ledger` |
| Redis RESP reply decoder on arbitrary server bytes; reply and command round trip through arbitrary splits; sub-pool slot / connection agreement | `fuzz-redis-resp`, `prop-redis-resp`, `prop-redis-pool` |
