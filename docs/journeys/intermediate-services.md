---
title: "Intermediate: Services"
section: User Journeys
order: 1
summary: Build production Mojo web services with inline runnable examples for typed JSON extractors, forms, multipart uploads, signed sessions, HTML templates, middleware stacks, static files, HTTP caching, SSE, one-port HTTP+WS, OpenAPI 3.1, deferred responses, shared caches, rate limits, drain, and multicore.
---

# Intermediate persona: production services

This journey walks through the patterns needed to build real web services in Flare, with runnable Mojo code drawn directly from all 31 programs in `examples/intermediate/`.

![Request lifecycle and static middleware stack](../diagrams/request-lifecycle.excalidraw.svg)

## 1. Typed JSON and declarative request extractors

You can parse typed inputs directly inside a function handler or declare extractor fields on a struct wrapped with `Extracted[H]` so invalid inputs return `400 Bad Request` automatically before your handler logic runs.

### Typed JSON in (`JsonAs[T]`) and typed JSON out (`ok_json_value`)

```mojo
from json import Value, loads
from flare.http import (
    Extracted,
    FromJson,
    Handler,
    JsonAs,
    OptionalPathInt,
    PathInt,
    OptionalQueryInt,
    Request,
    Response,
    ok,
    ok_json_value,
)

# Shape 1: direct extraction inside a plain function handler
def list_user_posts(req: Request) raises -> Response:
    var id = PathInt["id"].extract(req).value
    var page_opt = OptionalQueryInt["page"].extract(req).value
    var page = page_opt.value() if page_opt else 1
    return ok("user " + String(id) + " posts (page " + String(page) + ")")

# Shape 2: typed struct deserialization via JsonAs[T]
@fieldwise_init
struct NewArticle(Copyable, Defaultable, FromJson):
    var title: String
    var words: Int

    def __init__(out self):
        self.title = ""
        self.words = 0

    def parse_json(mut self, value: Value) raises:
        self.title = value["title"].string_value()
        self.words = Int(value["words"].int_value())

@fieldwise_init
struct CreateArticle(Copyable, Defaultable, Handler):
    var body: JsonAs[NewArticle]

    def __init__(out self):
        self.body = JsonAs[NewArticle]()

    def serve(self, req: Request) raises -> Response:
        return ok(
            "created '"
            + self.body.value.title
            + "' ("
            + String(self.body.value.words)
            + " words)"
        )

# Shape 3: symmetric typed JSON output with ok_json_value
def echo_json(req: Request) raises -> Response:
    var parsed = loads(req.text())
    return ok_json_value(parsed)
```

Also explore `OptionalPathInt` (serve both `/items` and `/items/:id` from one handler), `HandlerInfallible` for non-raising routes, `response_from_body` for custom `Body` types, and `serve_static` for pre-encoded literal responses:

```bash
pixi run example-ok-json-typed
pixi run example-extractors
pixi run example-typed-extractors
pixi run example-infallible-handler
pixi run example-response-from-body
pixi run example-static-response
```

## 2. Forms, multipart uploads, cookies, and HMAC-signed sessions

Both form and multipart parsers enforce default field/part count caps (`1024` fields / `256` parts) to block algorithmic DoS attacks out of the box.

### URL-encoded forms and multipart file uploads

```mojo
from flare.http import Form, Multipart, Request, Response, ok, parse_form_urlencoded

def login(req: Request) raises -> Response:
    var form = Form.extract(req)
    var user = form.value.get("user")
    return ok("welcome " + user)

def upload_photo(req: Request) raises -> Response:
    var mp = Multipart.extract(req)
    var caption = mp.value.value("caption")
    var photo = mp.value.file("photo")
    return ok("saved " + photo.filename + " (" + String(len(photo.data)) + " bytes): " + caption)
```

### Tamper-proof HMAC-SHA256 sessions

`CookieSessionStore` signs stateless cookies with HMAC-SHA256; tampered cookies load as anonymous (`present == False`). For larger payloads, `InMemorySessionStore` keeps values server-side and signs only the session ID.

```mojo
from flare.crypto import hmac_sha256
from flare.http import CookieSessionStore, InMemorySessionStore, Request

def main() raises:
    var key = hmac_sha256(
        List[UInt8]("master-secret".as_bytes()),
        List[UInt8]("flare-session-v1".as_bytes()),
    )

    var store = CookieSessionStore(key=key.copy(), cookie_name="sid")
    var token = store.encode("user=alice;role=admin")

    var req = Request.test_get("/dashboard")
    req.headers.set("Cookie", "sid=" + token)
    var s = store.load(req)
    print("valid:", s.present, "value:", s.value)  # True, user=alice;role=admin

    var bad = Request.test_get("/dashboard")
    bad.headers.set("Cookie", "sid=tampered.value")
    print("tampered:", store.load(bad).present)    # False
```

```bash
pixi run example-forms
pixi run example-multipart-upload
pixi run example-request-cookies
pixi run example-sessions
```

## 3. Server-rendered HTML templates

`flare.http.template` compiles templates once at startup, escapes HTML entities automatically to prevent XSS, renders loops over `TemplateRecord` rows directly into a reusable byte buffer (`render_into`), and supports single-level layout inheritance with `{% extends %}` and `{% block %}`.

```mojo
from flare.http.template import Template, TemplateContext, TemplateRecord

def render_fortunes() raises -> String:
    var fields = List[String]()
    fields.append("id")
    fields.append("message")

    var tmpl = Template.compile(
        "<table>{% for f in fortunes %}"
        "<tr><td>{{ f.id }}</td><td>{{ f.message }}</td></tr>"
        "{% endfor %}</table>",
        fields,
    )

    var rows = List[TemplateRecord]()
    var r = TemplateRecord()
    r.set("id", "12")
    r.set("message", "<script>alert('x')</script>")  # escaped automatically
    rows.append(r^)

    var ctx = TemplateContext()
    ctx.set_records("fortunes", rows)

    var out = List[UInt8]()
    tmpl.render_into(ctx, out)
    return String(unsafe_from_utf8=Span[UInt8, _](out))
```

Layout inheritance with `{% extends %}` and `{% block %}`:

```mojo
from flare.http.template import Template, TemplateContext

def render_page() raises -> String:
    var parent = Template.compile(
        "<!doctype html><html><head><title>{% block title %}App{% endblock %}</title></head>"
        "<body><main>{% block content %}default{% endblock %}</main></body></html>"
    )
    var child = Template.compile(
        '{% extends "layout.html" %}'
        "{% block title %}{{ page_title }}{% endblock %}"
        "{% block content %}<p>Hello {{ user }}!</p>{% endblock %}"
    )
    var ctx = TemplateContext()
    ctx.set("page_title", "Welcome")
    ctx.set("user", "Ada")
    return child.render_extending(ctx, parent)
```

```bash
pixi run example-template-records
pixi run example-template-inheritance
```

## 4. Static middleware stacks: compression, CORS, caching, and reliability

Middleware wraps an inner `Handler` statically at compile time. `Compress` uses a fast thread-local gzip encoder by default (`enable_brotli=False`); pass `enable_brotli=True` when you want to negotiate `Content-Encoding: br`.

```mojo
from flare.http import (
    CatchPanic,
    Compress,
    Cors,
    Logger,
    RequestId,
    Router,
)

def build_app(var router: Router):
    # Default fast gzip compression:
    var stack = CatchPanic(
        Logger(
            RequestId(
                Compress(router^, min_size_bytes=512),
            ),
            prefix="[api]",
        )
    )
    # Opt in to Brotli negotiation alongside gzip:
    # var br_stack = Compress(router^, min_size_bytes=512, enable_brotli=True)
```

Run the full suite of middleware examples covering custom auth middleware, Brotli, CORS preflights, RFC 9111 HTTP caching (`Cache`), and `Retry` / `PostHocDeadline` / `RateLimit`:

```bash
pixi run example-middleware
pixi run example-middleware-stack
pixi run example-brotli
pixi run example-cors
pixi run example-http-cache
pixi run example-reliability
```

## 5. Static files, SSE, HTTP+WS on one port, trailers, and OpenAPI 3.1

### Static files with `HEAD`, `Range`, and symlink confinement

```mojo
from flare.http import FileServer, Request

var fs = FileServer.new("/var/www/public")
var resp = fs.serve(Request.test_get("/index.html"))  # sets Content-Type, ETag, Accept-Ranges
```

### Server-Sent Events (SSE) with backpressure

`SseChannel` implements `ChunkSource`, so the reactor drains records lazily on writable edges over both HTTP/1.1 (chunked) and HTTP/2 (`DATA` frames) without buffering the whole stream in memory.

```mojo
from flare.http import Request, Response, SseChannel, SseEvent, stream_sse_response

def events(req: Request) raises -> Response:
    var ch = SseChannel()
    ch.push(SseEvent.named("tick", "42"))
    ch.push(SseEvent.message("alpha"))
    ch.close()
    return stream_sse_response(ch^)
```

### HTTP routes and WebSocket on one port

Attach `WsUpgrade(ws_handler)` to `ServerConfig` so one `HttpServer` listener handles both normal HTTP requests and RFC 6455 upgrades on the same port.

```mojo
from flare.http import HttpServer, Request, Response, ServerConfig, WsUpgrade, ok
from flare.ws import WsConnection, WsOpcode
from flare.net import SocketAddr

def http_handler(req: Request) raises -> Response:
    return ok("hello " + req.url)

def ws_handler(mut conn: WsConnection) raises -> None:
    while True:
        var frame = conn.recv()
        if frame.opcode == WsOpcode.CLOSE:
            break
        conn.send_text("echo: " + frame.text_payload())

def main() raises:
    var cfg = ServerConfig()
    cfg.ws = WsUpgrade(ws_handler)
    var srv = HttpServer.bind(SocketAddr.localhost(8080), cfg^)
    srv.serve(http_handler)
```

### OpenAPI 3.1 from a live `Router`

`spec_from_router` extracts every registered path, HTTP method, and `:param` capture from your live `Router` and serializes OpenAPI 3.1 JSON via `emit_openapi_json`, so your spec stays in sync with your routes.

```mojo
from flare.http import Router
from flare.openapi import emit_openapi_json, spec_from_router

var spec = spec_from_router(router, title="Widget API", version="1.0.0")
var openapi_json = emit_openapi_json(spec)
```

```bash
pixi run example-static-files
pixi run example-sse
pixi run example-http-ws-one-port
pixi run example-trailers
pixi run example-openapi
```

## 6. Multicore scaling, shared caches, rate limiting, defer, and drain

### Cross-worker `SharedCache` and `PerClientRateLimit`

With `srv.serve(handler^, num_workers=N)`, each worker gets its own copy of `handler`. Plain fields stay thread-local (zero locking), while `SharedCache` and `PerClientRateLimit` are shared handles backed by bounded cross-worker tables.

```mojo
from flare.http import Handler, PerClientRateLimit, Request, Response, ok
from flare.runtime import SharedCache

@fieldwise_init
struct CachedPages(Copyable, Handler):
    var cache: SharedCache
    var ttl_ms: Int

    def serve(self, req: Request) raises -> Response:
        var body = List[UInt8]()
        var state = "HIT"
        if not self.cache.get(req.url, body):
            state = "MISS"
            body = List[UInt8](String("rendered " + req.url).as_bytes())
            _ = self.cache.put(req.url, body, self.ttl_ms)
        var resp = ok(String(unsafe_from_utf8=body))
        resp.headers.set("X-Cache", state)
        return resp^

# Wrap with cross-worker per-IP rate limiting (429 + Retry-After when exceeded):
var app = PerClientRateLimit(
    CachedPages(SharedCache(max_entries=1024, max_bytes=1 << 20), ttl_ms=5_000),
    rate_per_sec=100,
    burst=20,
    max_keys=10_000,
)
```

### Non-blocking deferred responses (`Pending` + `defer`)

When a route talks to a slow upstream socket, implement `Pending` and return `defer(p, deadline_ms=...)`. The worker parks the connection in `ParkTable`, keeps serving `/health` and other clients, and calls `poll` again only when the backend fd becomes readable. `release` runs once on every exit path (completion, deadline, client disconnect, or shutdown).

```mojo
from flare.http import Request, Response, ok
from flare.http.deferred import Park, Pending, Poll, defer
from flare.tcp import TcpStream

struct UpstreamGet(Pending):
    var conn: TcpStream
    var body: List[UInt8]
    var armed: Bool

    def __init__(out self, var conn: TcpStream):
        self.conn = conn^
        self.body = List[UInt8]()
        self.armed = False

    def poll(mut self, mut park: Park) raises -> Poll:
        if park.cancel().cancelled():
            return Poll.ready(Response(status=503))
        if not self.armed:
            self.armed = True
            return Poll.readable(self.conn.fd())
        var buf = List[UInt8](length=4096, fill=0)
        var n = self.conn.read(buf.unsafe_ptr(), 4096)
        if n == 0:
            return Poll.ready(ok(String(unsafe_from_utf8=Span[UInt8, _](self.body))))
        for i in range(n):
            self.body.append(buf[i])
        return Poll.readable(self.conn.fd())

    def release(mut self, reason: Int):
        self.conn.close()
```

### Graceful shutdown with `HttpServer.drain`

`srv.drain(timeout_ms=30_000)` stops accepting new sockets, lets in-flight requests finish up to the deadline, flips `CancelReason.SHUTDOWN` for remaining streams, and returns a `ShutdownReport`.

```bash
pixi run example-state
pixi run example-multicore
pixi run example-multi-listener
pixi run example-shared-cache
pixi run example-per-client-rate-limit
pixi run example-deferred-response
pixi run example-cancel
pixi run example-drain
```

## All 31 intermediate examples

| Example | Command | Concept |
|---|---|---|
| [`ok_json_typed.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/ok_json_typed.mojo) | `pixi run example-ok-json-typed` | `ok_json_value` typed JSON |
| [`extractors.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/extractors.mojo) | `pixi run example-extractors` | `Extracted[H]` injection |
| [`typed_extractors.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/typed_extractors.mojo) | `pixi run example-typed-extractors` | `OptionalPath*` + `JsonAs[T]` |
| [`infallible_handler.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/infallible_handler.mojo) | `pixi run example-infallible-handler` | `HandlerInfallible` |
| [`response_from_body.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/response_from_body.mojo) | `pixi run example-response-from-body` | `Response[B: Body]` bridge |
| [`static_response.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/static_response.mojo) | `pixi run example-static-response` | `serve_static` literal bytes |
| [`forms.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/forms.mojo) | `pixi run example-forms` | URL-encoded forms |
| [`multipart_upload.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/multipart_upload.mojo) | `pixi run example-multipart-upload` | RFC 7578 multipart uploads |
| [`request_cookies.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/request_cookies.mojo) | `pixi run example-request-cookies` | Request/response cookies |
| [`sessions.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/sessions.mojo) | `pixi run example-sessions` | HMAC-signed cookies & sessions |
| [`template_records.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/template_records.mojo) | `pixi run example-template-records` | Record loops, HTML escaping |
| [`template_inheritance.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/template_inheritance.mojo) | `pixi run example-template-inheritance` | `{% extends %}` / `{% block %}` |
| [`middleware.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/middleware.mojo) | `pixi run example-middleware` | Custom middleware nesting |
| [`middleware_stack.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/middleware_stack.mojo) | `pixi run example-middleware-stack` | `CatchPanic`, `Logger`, `RequestId`, `Compress` |
| [`brotli.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/brotli.mojo) | `pixi run example-brotli` | Opt-in `enable_brotli=True` (`br`) |
| [`cors.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/cors.mojo) | `pixi run example-cors` | CORS allowlist + preflight |
| [`http_cache.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/http_cache.mojo) | `pixi run example-http-cache` | RFC 9111 `Cache` middleware |
| [`reliability.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/reliability.mojo) | `pixi run example-reliability` | `Retry`, `PostHocDeadline`, `RateLimit` |
| [`static_files.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/static_files.mojo) | `pixi run example-static-files` | `FileServer`, `HEAD`, `Range` |
| [`sse.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/sse.mojo) | `pixi run example-sse` | Server-Sent Events streaming |
| [`http_ws_one_port.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/http_ws_one_port.mojo) | `pixi run example-http-ws-one-port` | HTTP + WebSocket on one port |
| [`trailers.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/trailers.mojo) | `pixi run example-trailers` | HTTP/1.1 chunked trailers |
| [`openapi.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/openapi.mojo) | `pixi run example-openapi` | OpenAPI 3.1 from live `Router` |
| [`state.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/state.mojo) | `pixi run example-state` | Struct-captured state |
| [`multicore.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/multicore.mojo) | `pixi run example-multicore` | `num_workers=N` `SO_REUSEPORT` |
| [`multi_listener.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/multi_listener.mojo) | `pixi run example-multi-listener` | Multiple listening ports |
| [`shared_cache.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/shared_cache.mojo) | `pixi run example-shared-cache` | Cross-worker `SharedCache` |
| [`per_client_rate_limit.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/per_client_rate_limit.mojo) | `pixi run example-per-client-rate-limit` | Cross-worker `PerClientRateLimit` |
| [`deferred_response.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/deferred_response.mojo) | `pixi run example-deferred-response` | Non-blocking `defer(p)` |
| [`cancel.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/cancel.mojo) | `pixi run example-cancel` | `Cancel` + `CancelHandler` |
| [`drain.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/drain.mojo) | `pixi run example-drain` | Graceful `HttpServer.drain` |

Ready for PostgreSQL, Redis, mTLS, live cert reload, HTTP/2, HTTP/3/QUIC, gRPC, streaming proxies, and reactor internals? Continue to the [Advanced persona journey](advanced-systems.md).
