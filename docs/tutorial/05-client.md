---
title: 5. The client
section: Tutorial
order: 5
summary: Call a real server with HttpClient, using a base URL, JSON bodies and status checks.
---

# 5. The client

Your service will call other services, and you want one test that goes over a real socket. `HttpClient` does the calling.

## A server to talk to

`TestClient` cannot test the client, because the client needs a port to connect to. `fork_server` starts your server in a child process and returns once it has had a moment to start. `kill_forked_server` stops it. Binding port `0` lets the operating system choose a free port, and `local_addr` tells you which.

```mojo
from flare.http import HttpClient, HttpServer, Request, Response, Router, ok
from flare.net import SocketAddr
from flare.testing import fork_server, kill_forked_server


def show(req: Request) raises -> Response:
    return ok("note " + req.param("id"))


def add(req: Request) raises -> Response:
    return ok("got " + req.headers.get("content-type") + ": " + req.text())


def main() raises:
    var router = Router()
    router.get("/notes/:id", show)
    router.post("/notes", add)

    var server = HttpServer.bind(SocketAddr.localhost(0))
    var port = server.local_addr().port
    var pid = fork_server(server^, router^)

    try:
        var url = "http://127.0.0.1:" + String(port)
        with HttpClient(base_url=url) as client:
            var one = client.get("/notes/7")
            print(one.status, one.text())

            var made = client.post("/notes", '{"title":"Mojo"}')
            print(made.text())

            var missing = client.get("/nothing")
            print(missing.status, missing.ok())
    finally:
        kill_forked_server(pid)
```

<!-- output -->
```text
200 note 7
got application/json: {"title":"Mojo"}
404 False
```

![The test process and the forked server](../diagrams/tutorial-client.excalidraw.svg)

In the diagram, the parent process is your program and the child runs `serve`. The requests travel over the loopback interface, through the same parser and event loop as in production. The parent kills the child at the end, and `finally` makes sure that happens when a request raises.

A `String` body is sent as JSON, with `Content-Type: application/json`. Pass a `List[UInt8]` to send bytes with no content type.

## Errors are responses

A `404` or `500` comes back as an ordinary `Response`. Check `ok()`, or call `raise_for_status()` to turn any non-2xx status into an error. A failure to connect raises.

## Beyond one request

The same client speaks HTTPS with certificate verification on by default, and negotiates HTTP/2 during the TLS handshake. `HttpClient.with_pool()` reuses connections. See [the feature inventory](../features.md) for redirects, retries, cookies and HTTP/3.

## Common mistakes

- Creating a new `HttpClient` for every request when you call the same host repeatedly. Keep one, and enable pooling.
- Leaving the forked server running. Put `kill_forked_server` in `finally`.

Next: [6. Concurrency](06-concurrency.md).
