---
title: Getting Started
section: Getting Started
order: 1
summary: Install Flare from mojo-forge, serve your first HTTP API, add typed JSON extractors and middleware, test handlers in-process, and call upstream services.
---

# Getting started

This guide takes you from a fresh Pixi workspace to a typed, middleware-wrapped HTTP service with in-process tests and a real client call.

## 1. Install Flare

Add `mojo-forge` to your `pixi.toml` channels and depend on `flare`:

```toml
[workspace]
channels = [
  "https://prefix.dev/mojo-forge",
  "https://conda.modular.com/max",
  "conda-forge",
]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]

[dependencies]
mojo = ">=1.3.0,<2.0.0"
flare = ">=0.14.1,<0.15"
```

Then install the environment:

```bash
pixi install
```

If you cloned the Flare repository itself, run any file with `pixi run mojo -I . <file.mojo>` or use the built-in tasks such as `pixi run example-http-server`.

## 2. Your first HTTP server

`Router` maps methods and path patterns to handler functions or structs. `HttpServer.bind` opens a socket and `serve` runs the event loop (`io_uring` or `epoll` on Linux, `kqueue` on macOS).

```mojo
from flare.prelude import *

def hello(req: Request) -> Response:
    return ok("Hello from Flare!")

def user_by_id(req: Request) -> Response:
    var id = req.param("id")
    return ok_json('{"id":"' + id + '"}')

def main() raises:
    var router = Router()
    router.get("/hello", hello)
    router.get("/users/:id", user_by_id)

    var srv = HttpServer.bind(SocketAddr.localhost(8080))
    srv.serve(router^)
```

Run the self-contained version in the repo:

```bash
pixi run example-http-server
```

To scale across CPU cores, pass `num_workers`:

```mojo
srv.serve(router^, num_workers=4)
```

Each worker runs its own reactor loop behind a `SO_REUSEPORT` socket with zero shared connection locks.

## 3. Typed JSON and request extractors

Instead of manually parsing path parameters or request bodies inside every handler, declare extractor fields on a handler struct and wrap it with `Extracted[H]`.

```mojo
from json import Value
from flare.http import (
    Extracted,
    FromJson,
    Handler,
    JsonAs,
    OptionalPathInt,
    Request,
    Response,
    ok,
    ok_json_value,
)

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
        return ok(self.body.value.title + " (" + String(self.body.value.words) + " words)")
```

When a client sends invalid JSON or missing fields, `Extracted` returns `400 Bad Request` before `serve` runs. For typed JSON responses, use `ok_json_value(value)` to serialize a `json.Value` with `Content-Type: application/json`.

Try both examples:

```bash
pixi run example-ok-json-typed
pixi run example-typed-extractors
```

## 4. Compose middleware with zero overhead

Middleware wraps a `Handler` statically as a nested struct. The Mojo compiler monomorphizes the entire stack into direct calls.

![Request lifecycle and static middleware stack](diagrams/request-lifecycle.excalidraw.svg)

```mojo
from flare.http import CatchPanic, Compress, Logger, RequestId, Router

var stack = CatchPanic(
    Logger(
        RequestId(
            Compress(router^, min_size_bytes=512),
        ),
        prefix="[api]",
    )
)
```

Order matters from outside to inside:

1. `CatchPanic` turns an unhandled `raise` into a sanitized `500 Internal Server Error`.
2. `Logger` records method, path, status code, and latency.
3. `RequestId` echoes an inbound `X-Request-Id` or generates one.
4. `Compress` negotiates `gzip` by default using a thread-local encoder (pass `enable_brotli=True` to also negotiate `br`).

Run the full middleware demo:

```bash
pixi run example-middleware-stack
```

## 5. Test your API in-process (just like FastAPI's `TestClient`)

If you have used FastAPI's `TestClient(app)`, Flare ships the same workflow in `flare.testing`. `TestClient[H]` wraps any `Router`, `Handler`, or full middleware stack and executes requests directly in memory with zero sockets, zero ephemeral port races, and sub-millisecond test runs.

```mojo
from flare.http import (
    CatchPanic,
    HeaderMap,
    Request,
    RequestId,
    Response,
    Router,
    ok,
    ok_json,
)
from flare.testing import TestClient

def ping(req: Request) -> Response:
    return ok("pong")

def create_item(req: Request) raises -> Response:
    return ok_json('{"received":' + req.text() + "}")

def test_api() raises:
    var r = Router()
    r.get("/ping", ping)
    r.post("/items", create_item)

    # Wrap the exact middleware stack you ship in production:
    var app = CatchPanic(RequestId(r^))
    var client = TestClient(app^)

    # GET request
    var r1 = client.get("/ping")
    if r1.status != 200 or r1.text() != "pong":
        raise Error("unexpected GET /ping response")
    if r1.headers.get("x-request-id") == "":
        raise Error("RequestId middleware did not attach header")

    # POST JSON request with custom headers
    var headers = HeaderMap()
    headers.set("Content-Type", "application/json")
    var body = List[UInt8]('{"name":"widget"}'.as_bytes())
    var r2 = client.post("/items", body=body^, headers=headers^)
    if r2.status != 200:
        raise Error("unexpected POST /items status")

    # Unknown path -> 404, wrong method -> 405
    if client.get("/missing").status != 404:
        raise Error("expected 404")
    if client.delete("/ping").status != 405:
        raise Error("expected 405")
```

To test the exact same `Handler` over real HTTP/2 framing and HPACK compression in-process, swap `TestClient(app^)` for `H2cTestClient(app^)`.

## 6. Call upstream HTTP services

`HttpClient` speaks HTTP/1.1, HTTP/2 (`prefer_h2c=True` or TLS ALPN), and HTTP/3 (`prefer_http3=True`) through one call site, with optional keep-alive connection pooling (`HttpClient.with_pool()`).

```mojo
from flare.http import HttpClient

def fetch_status() raises:
    with HttpClient(base_url="http://127.0.0.1:8080") as client:
        var resp = client.get("/hello")
        print(resp.status, resp.text())
```

## Where to go next

- Want each idea explained with a program you can run? Take the [Tutorial](tutorial/01-first-server.md).
- Coming from Python or Rust? Read [Coming from FastAPI and Axum](coming-from-fastapi-and-axum.md).
- Want to explore fundamentals step by step? Start the [Basic persona journey](journeys/basic-web-apis.md).
- Building a service with databases, templates, or OpenAPI? Jump to [Intermediate](journeys/intermediate-services.md) or [Advanced](journeys/advanced-systems.md).
