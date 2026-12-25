---
title: 6. Concurrency
section: Tutorial
order: 6
summary: One worker is one event loop. See what a blocking handler costs, park a request instead, and add workers.
---

# 6. Concurrency

A server worker is a single thread running an event loop. It reads from many connections, but it runs one handler at a time. A handler that sleeps or waits on a slow backend stops every other request on that worker.

## Blocking and deferring

This server has two slow routes. `/blocking` sleeps inside the handler. `/deferred` returns `defer_after`, which tells the worker to send the response later and carry on. The program starts a slow request, then times a fast one.

```mojo
from std.time import perf_counter_ns

from flare.http import (
    HttpClient,
    HttpServer,
    Request,
    Response,
    Router,
    defer_after,
    ok,
)
from flare.net import SocketAddr
from flare.tcp import TcpStream
from flare.testing import fork_server, kill_forked_server
from flare.utils import usleep


def blocking(req: Request) raises -> Response:
    usleep(600_000)
    return ok("slow")


def deferred(req: Request) raises -> Response:
    return defer_after(600, ok("slow"))


def impatient(req: Request) raises -> Response:
    return defer_after(600, ok("slow"), deadline_ms=100)


def fast(req: Request) raises -> Response:
    return ok("fast")


def time_fast_behind(addr: SocketAddr, path: String) raises:
    var slow = TcpStream.connect(addr)
    var request = "GET " + path + " HTTP/1.1\r\nHost: x\r\n\r\n"
    slow.write_all(request.as_bytes())
    usleep(100_000)

    with HttpClient(base_url="http://127.0.0.1:" + String(addr.port)) as client:
        var start = perf_counter_ns()
        var reply = client.get("/fast")
        var ms = (perf_counter_ns() - start) // 1_000_000
        var verdict = "waited" if ms > 250 else "did not wait"
        print(path, "->", reply.text(), verdict)
    slow.close()


def main() raises:
    var router = Router()
    router.get("/blocking", blocking)
    router.get("/deferred", deferred)
    router.get("/impatient", impatient)
    router.get("/fast", fast)

    var server = HttpServer.bind(SocketAddr.localhost(0))
    var addr = server.local_addr()
    var pid = fork_server(server^, router^)

    try:
        time_fast_behind(addr, "/blocking")
        usleep(700_000)
        time_fast_behind(addr, "/deferred")

        with HttpClient(base_url="http://127.0.0.1:" + String(addr.port)) as c:
            print("/impatient ->", c.get("/impatient").status)
    finally:
        kill_forked_server(pid)
```

<!-- output -->
```text
/blocking -> fast waited
/deferred -> fast did not wait
/impatient -> 504
```

![A worker with a blocking handler and with a deferred one](../diagrams/tutorial-concurrency.excalidraw.svg)

The diagram compares the two paths. With `/blocking`, the request for `/fast` sits in the socket until the sleep ends. With `/deferred`, the worker parks the request, answers `/fast`, and sends the parked response when the timer fires.

`deadline_ms` bounds how long a request may stay parked. Past it the client gets a `504`.

`defer_after` only waits on a timer. To wait on a socket, such as a database reply, implement the `Pending` trait and return `defer(your_pending)`. [`deferred_response.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/deferred_response.mojo) does that. For the built-in drivers, `flare.pg` has `defer_pg`, and the [cookbook](../cookbook.md) shows Redis inside `defer(p)`.

## More workers

`num_workers` starts that many event loops, each on its own thread with its own listener. This program serves until you stop it.

<!-- compile-only -->
```mojo
from flare.http import HttpServer, Request, Response, Router, ok
from flare.net import SocketAddr
from flare.runtime import default_worker_count


def home(req: Request) raises -> Response:
    return ok("notes service")


def main() raises:
    var router = Router()
    router.get("/", home)

    var server = HttpServer.bind(SocketAddr.localhost(8080))
    server.serve(router^, num_workers=default_worker_count())
```

Each worker gets its own copy of the router, but handler structs registered on it are shared between the copies. State that workers change therefore needs a type built for sharing, such as `SharedCache`; see [Concurrency and threading](../concurrency.md).

## Common mistakes

- Adding workers to fix a blocking handler. It raises the number of slow requests you can absorb, and each one still stalls its worker.
- Expecting a long computation to be interrupted. Handlers are never preempted. A `CancelHandler` can check `cancel.cancelled()` between steps; see [`cancel.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/cancel.mojo).

Next: [7. WebSocket](07-websocket.md).
