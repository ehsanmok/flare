---
title: 7. WebSocket
section: Tutorial
order: 7
summary: Keep a connection open and exchange messages in both directions with WsServer and WsClient.
---

# 7. WebSocket

HTTP is one request and one response. When the server needs to push data, or both sides need to talk, use a WebSocket: the connection starts as an HTTP request and then carries messages in both directions.

## An echo with memory

The server gets one function call per connection, and the function runs for as long as the connection lives. State kept in local variables therefore belongs to that connection.

```mojo
from flare.net import SocketAddr
from flare.testing import kill_forked_server
from flare.utils import exit, fork
from flare.ws import WsClient, WsConnection, WsServer


def numbered_echo(mut conn: WsConnection) raises:
    var count = 0
    while True:
        var text: String
        try:
            text = conn.recv_message().as_text()
        except:
            return
        count += 1
        conn.send_text(String(count) + ": " + text)


def main() raises:
    var server = WsServer.bind(SocketAddr.localhost(0))
    var port = server.local_addr().port

    var pid = fork()
    if pid == 0:
        try:
            server.serve(numbered_echo)
        except:
            pass
        exit()
    server.close()

    try:
        var client = WsClient.connect("ws://127.0.0.1:" + String(port) + "/")
        for word in ["hello", "again"]:
            client.send_text(word)
            print(client.recv_message().as_text())
        client.close()
    finally:
        kill_forked_server(pid)
```

<!-- output -->
```text
1: hello
2: again
```

![The WebSocket exchange](../diagrams/tutorial-websocket.excalidraw.svg)

Follow the diagram from the top. The client sends an HTTP `GET` asking to upgrade, the server answers `101 Switching Protocols`, and from then on both sides send frames. `recv_message` reassembles fragmented messages and answers pings. When the client closes, the next `recv_message` raises, which ends the loop.

`server.serve(numbered_echo)` handles one connection at a time. Pass `num_workers` to serve several at once.

## Common mistakes

- Treating the exception from `recv_message` as a failure of the server. It is also how a normal close reaches your loop.
- Serving a long-lived connection on a single-threaded `WsServer` and wondering why a second client hangs.

## Where to go from here

- One port for both HTTP and WebSocket: [`http_ws_one_port.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/intermediate/http_ws_one_port.mojo).
- Services with templates, sessions, SSE and OpenAPI: [Intermediate journey](../journeys/intermediate-services.md).
- Postgres, Redis, TLS, HTTP/2, HTTP/3 and gRPC: [Advanced journey](../journeys/advanced-systems.md).
- Task-shaped recipes: [Cookbook](../cookbook.md).
