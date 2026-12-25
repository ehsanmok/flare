---
title: 4. Middleware
section: Tutorial
order: 4
summary: Wrap a router in handlers that add headers, turn errors into 500s and compress responses, and choose their order.
---

# 4. Middleware

Some work applies to every request: catching errors, adding headers, logging, compressing. Middleware does it once, around the router.

## A wrapper is a handler

A middleware is a `Handler` that holds another handler. It can act before calling it, after, or instead of it.

```mojo
from flare.http import CatchPanic, Handler, Request, RequestId, Response, Router, ok
from flare.testing import TestClient


def show(req: Request) raises -> Response:
    return ok("note")


def broken(req: Request) raises -> Response:
    raise Error("database password is hunter2")


@fieldwise_init
struct RequireToken[Inner: Handler & Copyable](Copyable, Handler):
    var inner: Self.Inner
    var token: String

    def serve(self, req: Request) raises -> Response:
        if req.headers.get("x-token") != self.token:
            return Response(status=401)
        return self.inner.serve(req).lower()


def main() raises:
    var router = Router()
    router.get("/note", show)
    router.get("/broken", broken)

    var guarded = RequireToken(inner=router^, token="s3cret")
    var app = CatchPanic(RequestId(guarded^))
    var client = TestClient(app^)

    var denied = client.get("/note")
    print(denied.status)

    var headers = client.get("/note").headers.copy()
    print("has request id:", headers.get("x-request-id") != "")

    var auth = denied.headers.copy()
    auth.set("x-token", "s3cret")
    auth.set("x-request-id", "abc-123")
    var allowed = client.get("/note", headers=auth.copy())
    print(allowed.status, allowed.text(), allowed.headers.get("x-request-id"))

    var failed = client.get("/broken", headers=auth^)
    print(failed.status, failed.text())
```

<!-- output -->
```text
401
has request id: True
200 note abc-123
500 Internal Server Error
```

`.lower()` turns whatever the inner handler returned into a plain `Response`. Call it whenever you forward to an inner handler.

The error text in `broken` never reaches the client. `CatchPanic` replaces it with `Internal Server Error`.

## Order

The outermost wrapper runs first on the way in and last on the way out.

![The middleware stack as nested layers](../diagrams/tutorial-middleware.excalidraw.svg)

The diagram shows the stack above. A request passes `CatchPanic`, then `RequestId`, then `RequireToken`, then the router. The response comes back the other way. Two consequences follow. `CatchPanic` is outermost so that it covers errors raised by every layer inside it. `RequestId` is outside `RequireToken`, so even a `401` carries an id you can find in your logs.

## Built-in layers

`Logger` prints the method, URL, status and latency of each request. `Compress` gzips a response body when the client sends `Accept-Encoding` and the body is at least `min_size_bytes`.

```mojo
from flare.http import Compress, HeaderMap, Request, Response, Router, ok
from flare.testing import TestClient


def big(req: Request) raises -> Response:
    var body = String("")
    for _ in range(200):
        body += "note "
    return ok(body)


def main() raises:
    var router = Router()
    router.get("/big", big)
    var client = TestClient(Compress(router^, min_size_bytes=512))

    var plain = client.get("/big")
    print(len(plain.body), plain.headers.get("content-encoding") == "")

    var headers = HeaderMap()
    headers.set("Accept-Encoding", "gzip")
    var small = client.get("/big", headers=headers^)
    print(small.headers.get("content-encoding"), len(small.body) < 100)
```

<!-- output -->
```text
1000 True
gzip True
```

## Common mistakes

- `CatchPanic` placed inside `Logger` hides the exception from the logger, which then records a `500` instead of the error message.
- `ServerConfig` limits such as body size and timeouts are enforced by the server, so `TestClient` does not apply them. See [Security](../security.md).

CORS, caching, rate limits and sessions are wrappers of the same kind; see [Intermediate: production services](../journeys/intermediate-services.md).

Next: [5. The client](05-client.md).
