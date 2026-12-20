---
title: Coming from FastAPI and Axum
section: Getting Started
order: 2
summary: Side-by-side mental map translating Python FastAPI and Rust Axum concepts, extractors, middleware, state, async I/O, and tests into Flare.
---

# Coming from FastAPI and Axum

If you already build web services in Python FastAPI or Rust Axum, most of Flare's model maps directly to patterns you know. The main differences are compile-time struct composition (no runtime dependency graph or boxed `Tower` services) and explicit non-blocking deferral (`ParkTable`) instead of an async/await runtime.

## Concept translation table

| Concept | Python FastAPI | Rust Axum | Flare (Mojo) |
|---|---|---|---|
| Route table | `@app.get("/users/{id}")` | `Router::new().route("/users/:id", get(h))` | `r.get("/users/:id", h)` or `ComptimeRouter` |
| Typed JSON input | `item: Item` (Pydantic `BaseModel`) | `Json(item): Json<Item>` | `var body: JsonAs[Item]` + `Extracted[H]` |
| Path and query params | Function arguments | `Path(id)`, `Query(q)` | `PathInt["id"]`, `OptionalPathInt["id"]`, `QueryParam["q"]` |
| Shared state | `Depends(get_db)` | `State(pool): State<PgPool>` | Struct fields on a `Handler`, `SharedCache`, `PgPool` |
| Middleware | `@app.middleware("http")` / Starlette | `router.layer(ServiceBuilder::new()...)` | Nested structs: `Logger(RequestId(Compress(router^)))` |
| Non-blocking DB / I/O | `async def` + `await pool.fetch(...)` | `async fn` + `sqlx::query(...).await` | `defer(p)` / `PgPool` / `RedisPool` via `ParkTable` |
| Streaming / SSE | `StreamingResponse(gen())` | `Sse::new(stream)` | `ChunkSource` / `StreamHandler` |
| HTML templates | `Jinja2Templates` | Askama / Tera | `flare.http.template` (`{% block %}`, `{% extends %}`, records) |
| OpenAPI spec | Auto-generated `/openapi.json` | `utoipa` | `flare.openapi` OpenAPI 3.1 from live `Router` |
| In-process tests | `TestClient(app)` | `tower::ServiceExt::oneshot` | `TestClient(handler^)` / `H2cTestClient(handler^)` |
| Multi-core scaling | `uvicorn --workers N` (multi-process) | Multi-threaded Tokio work-stealing | `srv.serve(h^, num_workers=N)` thread-per-core `SO_REUSEPORT` |

## Routing and typed extraction

In FastAPI, type annotations on a route function trigger runtime validation. In Axum, extractor types implement `FromRequest`. In Flare, you declare extractor fields on a handler struct and wrap it with `Extracted[H]`, so extraction code is specialized at compile time.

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
)

@fieldwise_init
struct UpdatePrice(Copyable, Defaultable, FromJson):
    var price: Int

    def __init__(out self):
        self.price = 0

    def parse_json(mut self, value: Value) raises:
        self.price = Int(value["price"].int_value())

@fieldwise_init
struct PatchItem(Copyable, Defaultable, Handler):
    var id: OptionalPathInt["id"]
    var payload: JsonAs[UpdatePrice]

    def __init__(out self):
        self.id = OptionalPathInt["id"]()
        self.payload = JsonAs[UpdatePrice]()

    def serve(self, req: Request) raises -> Response:
        if not self.id.value:
            return Response(status=400, reason="Bad Request")
        return ok("updated item " + String(self.id.value.value()))
```

See [examples/intermediate/extractors.mojo](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/extractors.mojo) and [examples/intermediate/typed_extractors.mojo](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/typed_extractors.mojo).

## Shared state without dynamic containers

In Axum you attach `Router::with_state(Arc<AppState>)`. In Flare a `Handler` is an ordinary Mojo struct, so dependencies live as typed fields on your handler struct.

When running with `num_workers > 1`:

- Read-only configuration can be copied or passed into each worker's handler.
- Mutable cross-worker caches use `flare.runtime.SharedCache` (sharded, TTL-evicted, safe across workers).
- Cross-worker rate limits use `flare.http.PerClientRateLimit`.
- Database and cache connections use non-blocking `PgPool` and `RedisPool`.

See `pixi run example-state`, `pixi run example-shared-cache`, and `pixi run example-per-client-rate-limit`.

## Middleware order vs Starlette and Tower

In Starlette/FastAPI and Tower/Axum, middleware execution order can feel inverted because `.layer()` wraps outward. In Flare, nesting is literal:

```mojo
var app = CatchPanic(
    Logger(
        RequestId(
            Cors(
                Compress(router^, min_size_bytes=512),
                allowed_origins=origins^,
            )
        )
    )
)
```

An incoming request enters `CatchPanic` first, then `Logger`, `RequestId`, `Cors`, `Compress`, and finally `router`. The response unwinds in reverse order. Because there is no type erasure, the compiler can inline across layers.

## Why deferred handlers instead of `async`/`await`

FastAPI uses Python `asyncio` coroutines and Axum uses Rust `Future` state machines on Tokio. Flare runs a thread-per-core reactor where ordinary handlers execute synchronously and return a `Response` immediately on the fast path.

When a route needs to talk to PostgreSQL, Redis, or an upstream socket, the handler returns a deferred `Park` value via `defer(...)`. The reactor registers the backend file descriptor, continues serving thousands of other requests on the same core, and resumes the parked connection when bytes arrive.

![Thread-per-core reactor and deferred I/O flow](diagrams/reactor-deferred-flow.excalidraw.svg)

This keeps plaintext and cached responses completely free of future allocation or scheduler overhead while still pipelining database queries (`PgConfig.pipeline_depth = 16` by default). See `pixi run example-deferred-response`, `pixi run example-db-gateway`, and `pixi run example-redis-cache`.

## Testing without spinning up sockets

If you are used to FastAPI's `TestClient(app)`, Flare's `TestClient` works the same way:

```mojo
from flare.testing import TestClient

var client = TestClient(app^)
var resp = client.get("/healthz")
```

No port binding, no flakiness from ephemeral ports, and full execution of your middleware stack, extractors, and router.
