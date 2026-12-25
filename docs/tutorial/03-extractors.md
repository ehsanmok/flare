---
title: 3. Extractors
section: Tutorial
order: 3
summary: Declare a handler's inputs as typed fields, parse JSON bodies into structs, and get a 400 for bad input without writing the check.
---

# 3. Extractors

Every handler that reads input has to convert it and reject what does not convert. Extractors move that work into the type of the handler.

## Inputs as fields

Write the handler as a struct. Each field is an extractor that names one input: `PathInt["id"]` is the path parameter `id` as an `Int`, and `OptionalQueryInt["limit"]` is the query parameter `limit`, which may be absent. Wrap the struct in `Extracted` to register it.

```mojo
from flare.http import (
    Extracted,
    Handler,
    OptionalQueryInt,
    PathInt,
    Request,
    Response,
    Router,
    ok,
)
from flare.testing import TestClient


@fieldwise_init
struct ShowNote(Copyable, Defaultable, Handler):
    var id: PathInt["id"]
    var limit: OptionalQueryInt["limit"]

    def __init__(out self):
        self.id = PathInt["id"]()
        self.limit = OptionalQueryInt["limit"]()

    def serve(self, req: Request) raises -> Response:
        var words = "all"
        if self.limit.value:
            words = String(self.limit.value.value())
        return ok("note " + String(self.id.value) + ", words: " + words)


def main() raises:
    var router = Router()
    router.get("/notes/:id", Extracted[ShowNote]())
    var client = TestClient(router^)

    print(client.get("/notes/7").text())
    print(client.get("/notes/7?limit=20").text())
    print(client.get("/notes/seven").status)
```

<!-- output -->
```text
note 7, words: all
note 7, words: 20
400
```

`serve` never sees `seven`. For each request `Extracted` copies your struct, fills the fields one by one, and stops at the first that fails.

![What Extracted does before serve](../diagrams/tutorial-extractors.excalidraw.svg)

Read the diagram from the top. The fields are filled in the order you declared them. Any failure leaves through the error branch with a `400`, so the body of `serve` can assume that every field holds a valid value.

`TestClient` marks its requests to expose error details, which makes the `400` body name the problem while you test. A running `HttpServer` sends a plain `Bad Request` unless you set `ServerConfig(expose_error_messages=True)`, and writes the detail to stderr.

There are `Path`, `Query` and `Header` extractors for `Int`, `Str`, `Float` and `Bool`, each with an `Optional` form.

## JSON bodies

For a body, describe the type once by implementing `FromJson`, then ask for `JsonAs[T]`.

```mojo
from json import Value
from flare.http import (
    Extracted,
    FromJson,
    Handler,
    JsonAs,
    Request,
    Response,
    Router,
    ok,
)
from flare.testing import TestClient


@fieldwise_init
struct NewNote(Copyable, Defaultable, FromJson):
    var title: String
    var words: Int

    def __init__(out self):
        self.title = ""
        self.words = 0

    def parse_json(mut self, value: Value) raises:
        self.title = value["title"].string_value()
        self.words = Int(value["words"].int_value())


@fieldwise_init
struct CreateNote(Copyable, Defaultable, Handler):
    var body: JsonAs[NewNote]

    def __init__(out self):
        self.body = JsonAs[NewNote]()

    def serve(self, req: Request) raises -> Response:
        ref note = self.body.value
        return ok("saved " + note.title + " (" + String(note.words) + " words)")


def bytes_of(text: String) -> List[UInt8]:
    return List[UInt8](text.as_bytes())


def main() raises:
    var router = Router()
    router.post("/notes", Extracted[CreateNote]())
    var client = TestClient(router^)

    var good = client.post(
        "/notes", body=bytes_of('{"title":"Mojo","words":1200}')
    )
    print(good.status, good.text())

    print(client.post("/notes", body=bytes_of("not json")).status)
    print(client.post("/notes").status)
```

<!-- output -->
```text
200 saved Mojo (1200 words)
400
400
```

The two rejected requests also write a `[flare:bad-request]` line each to stderr, with the reason.

## Common mistakes

- Every field of a struct wrapped in `Extracted` must be an extractor, so a plain `String` field does not compile. For a value set at registration time, such as configuration or a connection pool, use a `State[T]` or `SharedState[T]` field; see [`extractors.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/extractors.mojo).
- The struct needs a no-argument `__init__`, because `Extracted` builds it before it has any values.

Forms, multipart uploads and cookies have extractors too; see [Intermediate: production services](../journeys/intermediate-services.md).

Next: [4. Middleware](04-middleware.md).
