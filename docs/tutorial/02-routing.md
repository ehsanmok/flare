---
title: 2. Routing
section: Tutorial
order: 2
summary: Path parameters, method dispatch, the automatic 404 and 405, and mounting one router inside another.
---

# 2. Routing

A real service has many URLs, and parts of them are data: the `7` in `/notes/7`. The router matches the method and the path, and hands the captured parts to your handler.

## Parameters and methods

A segment that starts with `:` captures whatever is in that position. A final `*` matches the rest of the path.

```mojo
from flare.http import Request, Response, Router, ok
from flare.testing import TestClient


def list_notes(req: Request) raises -> Response:
    var tag = req.query_param_or("tag", "any")
    return ok("notes tagged " + tag)


def show_note(req: Request) raises -> Response:
    return ok("note " + req.param("id"))


def add_note(req: Request) raises -> Response:
    return ok("added: " + req.text())


def files(req: Request) raises -> Response:
    return ok("file route: " + req.url)


def main() raises:
    var router = Router()
    router.get("/notes", list_notes)
    router.post("/notes", add_note)
    router.get("/notes/:id", show_note)
    router.get("/files/*", files)

    var client = TestClient(router^)

    print(client.get("/notes").text())
    print(client.get("/notes?tag=mojo").text())
    print(client.get("/notes/7").text())
    print(client.post("/notes", body=List[UInt8]("buy milk".as_bytes())).text())
    print(client.get("/files/a/b.txt").text())

    var wrong = client.delete("/notes")
    print(wrong.status, "Allow:", wrong.headers.get("Allow"))
    print(client.get("/missing").status)
```

<!-- output -->
```text
notes tagged any
notes tagged mojo
note 7
added: buy milk
file route: /files/a/b.txt
405 Allow: GET, POST
404
```

The query string does not take part in matching, so `/notes?tag=mojo` reaches `list_notes`. Read it with `query_param_or`, or with `query_param_opt` when you need to know whether the key was there at all.

![How the router picks a response](../diagrams/tutorial-router.excalidraw.svg)

The diagram is the decision the router makes for each request. It first looks for a route whose path and method both match. Failing that, it tries the mounted routers. If the path matched some route under another method, the answer is then `405` with an `Allow` header listing the methods that would work, and otherwise it is `404`.

A `HEAD` request with no `HEAD` route of its own is served by the `GET` route.

## Group routes with mount

`mount` puts a whole router under a prefix. The inner router sees the path with the prefix removed, so it can be written and tested on its own.

```mojo
from flare.http import Request, Response, Router, ok
from flare.testing import TestClient


def show_note(req: Request) raises -> Response:
    return ok("note " + req.param("id"))


def health(req: Request) raises -> Response:
    return ok("up")


def main() raises:
    var notes = Router()
    notes.get("/:id", show_note)

    var router = Router()
    router.get("/health", health)
    router.mount("/api/notes", notes^)

    var client = TestClient(router^)
    print(client.get("/api/notes/7").text())
    print(client.get("/health").text())
    print(client.get("/notes/7").status)
```

<!-- output -->
```text
note 7
up
404
```

A mount prefix is literal text. `:param` and `*` are not allowed in it.

## Common mistakes

- `req.param("id")` raises when the route has no `:id` segment. The names must match exactly.
- A parameter is a `String`. Converting it by hand in every handler gets repetitive, and the next chapter replaces that with typed fields.

If your routes are all known at compile time, `ComptimeRouter` dispatches without a runtime lookup; see [`examples/advanced/comptime_router.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/advanced/comptime_router.mojo).

Next: [3. Extractors](03-extractors.md).
