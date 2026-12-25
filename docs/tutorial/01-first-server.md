---
title: 1. A first server
section: Tutorial
order: 1
summary: Turn a function into an HTTP endpoint, call it in-process with TestClient, then put it on a port.
---

# 1. A first server

You want to answer HTTP requests from Mojo code, and you want to check the answers without starting a server and reaching for `curl`.

This tutorial grows one small service, a note store, over seven chapters. Run every program from a project that depends on flare (see [Getting started](../getting-started.md)), or from a clone of the repository with `pixi run mojo -I . file.mojo`.

## A handler is a function

A handler takes a `Request` and returns a `Response`. A `Router` decides which handler gets which request. `TestClient` calls the router directly, in memory, with no socket.

```mojo
from flare.http import Request, Response, Router, ok
from flare.testing import TestClient


def home(req: Request) raises -> Response:
    return ok("notes service")


def main() raises:
    var router = Router()
    router.get("/", home)

    var client = TestClient(router^)

    var hit = client.get("/")
    print(hit.status, hit.text())

    var miss = client.get("/nope")
    print(miss.status)
```

<!-- output -->
```text
200 notes service
404
```

`router.get` registers `home` for `GET /`. `ok(body)` builds a `200 OK` with a `text/plain` content type. Nobody registered `/nope`, so the router answered `404` itself.

`router^` moves the router into the client. After that line `router` is gone, which is why you register every route first.

![From a request to a response](../diagrams/tutorial-request-path.excalidraw.svg)

Follow the picture from left to right. The `Router` compares the method and path with its routes. A match calls your handler, and no match produces the `404`. `TestClient` enters at the router with a `Request` it built itself. `HttpServer` enters at the same place with a `Request` it parsed from bytes on a socket. Your handlers cannot tell the two apart, so what you test is what you serve.

## Put it on a port

`HttpServer.bind` opens the socket and `serve` runs the event loop. `serve` does not return while the server is up, so this program runs until you stop it with Ctrl-C.

<!-- compile-only -->
```mojo
from flare.http import HttpServer, Request, Response, Router, ok
from flare.net import SocketAddr


def home(req: Request) raises -> Response:
    return ok("notes service")


def main() raises:
    var router = Router()
    router.get("/", home)

    var server = HttpServer.bind(SocketAddr.localhost(8080))
    server.serve(router^)
```

In another terminal, `curl http://127.0.0.1:8080/` prints `notes service`.

`SocketAddr.localhost` listens on the loopback interface only, so other machines cannot reach it.

## Common mistakes

- Code placed after `serve` does not run while the server is up. Set everything up before the call.
- A handler function takes a `Request` and returns a `Response`. Mark it `raises` when it calls anything that can raise. To keep state or configuration, use a struct that implements `Handler`, which [chapter 3](03-extractors.md) introduces.

Next: [2. Routing](02-routing.md).
