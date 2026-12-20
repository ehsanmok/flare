---
title: "Basic: Web APIs & Sockets"
section: User Journeys
order: 0
summary: Learn Flare fundamentals with inline runnable Mojo examples covering HTTP servers, routing, HTTP clients, cookies, compression, addresses, DNS, errors, TCP, UDP, TLS, and WebSockets.
---

# Basic persona: web APIs and sockets

This journey walks through Flare's core building blocks with complete, runnable Mojo code drawn from the 15 programs in `examples/basic/`. Every section shows the actual code inline and gives you the `pixi run` command to execute the full program locally.

![Flare user journeys map](../diagrams/user-journeys-map.excalidraw.svg)

## 1. Build an HTTP server and route requests

A Flare server pairs a `Router` (which matches HTTP methods and `:param` path segments) with `HttpServer.bind` and `serve`. `Router` automatically returns `404 Not Found` for unknown paths and `405 Method Not Allowed` with an `Allow` header when the path exists for another method.

```mojo
from flare.prelude import *

def home(req: Request) raises -> Response:
    return ok("flare - home")

def get_user(req: Request) raises -> Response:
    return ok("user id = " + req.param("id"))

def create_user(req: Request) raises -> Response:
    return ok("created")

def echo(req: Request) raises -> Response:
    return Response(status=Status.OK, reason="OK", body=req.body.copy())

def main() raises:
    var r = Router()
    r.get("/", home)
    r.get("/users/:id", get_user)
    r.post("/users", create_user)
    r.post("/echo", echo)

    # Drive the router directly in-process without opening a socket:
    var u_resp = r.serve(Request.test_get("/users/42"))
    print("GET /users/42 ->", u_resp.status, u_resp.text())  # 200 user id = 42

    var wrong = r.serve(Request(method=Method.PUT, url="/users"))
    print("PUT /users ->", wrong.status, "Allow:", wrong.headers.get("Allow"))  # 405

    # Or bind a real TCP port and serve:
    var srv = HttpServer.bind(SocketAddr.localhost(8080))
    srv.serve(r^)
```

Run both full server/router programs:

```bash
pixi run example-http-server   # forks a real server and drives it with HttpClient
pixi run example-router        # verifies literal routes, :id captures, 404, and 405
```

## 2. Call HTTP APIs with `HttpClient` and ergonomics helpers

For quick scripts, `flare.http` exposes one-shot `get()`, `post()`, `put()`, `patch()`, `delete()`, and `head()` helpers. For services talking to a base URL with authentication, construct `HttpClient` as a context manager with `BearerAuth` or `BasicAuth`.

```mojo
from flare.http import HttpClient, BearerAuth, get, post

def main() raises:
    # One-shot helpers (String body sets Content-Type: application/json)
    var r1 = get("http://127.0.0.1:8080/hello")
    print("GET status:", r1.status, "ok:", r1.ok())

    var r2 = post("http://127.0.0.1:8080/echo", '{"library": "flare"}')
    print("POST body:", r2.text())

    # Scoped client with base_url and Bearer token auth
    with HttpClient(
        base_url="https://api.example.com",
        auth=BearerAuth("my-token"),
    ) as client:
        var resp = client.get("/v1/status")
        resp.raise_for_status()
        print("status JSON:", resp.text())
```

Run the client examples:

```bash
pixi run example-http        # GET, POST, PUT, PATCH, DELETE, HEAD
pixi run example-ergonomics  # one-shot helpers, BasicAuth/BearerAuth, Response.json(), BufReader
```

## 3. Parse and manage cookies with `Cookie` and `CookieJar`

`CookieJar` serializes outgoing `Cookie:` headers on clients, while `parse_cookie_header` and `parse_set_cookie_header` decode raw header values on both sides of the wire.

```mojo
from flare.http import (
    Cookie,
    CookieJar,
    SameSite,
    parse_cookie_header,
    parse_set_cookie_header,
)

def main() raises:
    var jar = CookieJar()
    jar.set(
        Cookie(
            "session",
            "abc123",
            secure=True,
            http_only=True,
            same_site=SameSite.STRICT,
        )
    )
    jar.set(Cookie("lang", "en"))
    print("Cookie:", jar.to_request_header())

    # Server side: parse incoming Cookie header
    var pairs = parse_cookie_header("id=42; lang=fr")
    for i in range(len(pairs)):
        print(pairs[i].name, "=", pairs[i].value)

    # Client side: parse server Set-Cookie header
    var sc = parse_set_cookie_header("id=42; Path=/; Max-Age=3600; Secure")
    print(sc.name, sc.value, "max_age=", sc.max_age, "secure=", sc.secure)
```

```bash
pixi run example-cookies
```

## 4. Compress and decompress HTTP bodies

Flare ships gzip, deflate, and brotli codecs directly in `flare.http`. `decode_content` dispatches automatically on a `Content-Encoding` header value.

```mojo
from flare.http import (
    Encoding,
    compress_gzip,
    decompress_gzip,
    decode_content,
)

def main() raises:
    var original = String("Hello, flare! Repeated text compresses cleanly.")
    var raw = original.as_bytes()

    var gz = compress_gzip(Span[UInt8, _](raw), level=6)
    var restored = decompress_gzip(Span[UInt8, _](gz))
    var via_header = decode_content(Span[UInt8, _](gz), Encoding.GZIP)

    print("raw:", len(raw), "gzip:", len(gz), "restored:", len(restored))
    print("match:", String(unsafe_from_utf8=via_header) == original)
```

```bash
pixi run example-encoding
```

## 5. Addresses, DNS resolution, and typed network errors

Every address type validates inputs at parse time (blocking header or host injection), DNS helpers resolve IPv4 and IPv6 cleanly, and every error carries the failing address and errno as structured context.

```mojo
from flare.net import IpAddr, SocketAddr
from flare.dns import resolve, resolve_v4
from flare.net.error import ConnectionRefused, AddressParseError, DnsError

def main() raises:
    # IPv4, IPv6, and SocketAddr parsing
    var lan = IpAddr.parse("192.168.1.100")
    print(lan, "v4:", lan.is_v4(), "private:", lan.is_private())

    var v6 = SocketAddr.parse("[::1]:443")
    print("IPv6 socket:", v6.ip, "port:", v6.port)

    # DNS resolution (numeric IPs pass straight through with no network round-trip)
    var addrs = resolve_v4("localhost")
    for a in addrs:
        print("resolved:", a)

    # Structured errors include the failing target without needing a stack trace
    try:
        _ = IpAddr.parse("256.0.0.1")
    except e:
        print("caught parse error:", String(e))
```

```bash
pixi run example-addresses
pixi run example-dns
pixi run example-errors
```

## 6. Raw TCP, UDP, and verified TLS sockets

When you need a custom binary protocol, datagrams, or direct TLS outside HTTP, Flare provides RAII wrappers over TCP, UDP, and OpenSSL TLS 1.3.

### TCP stream round-trip

```mojo
from flare.tcp import TcpListener, TcpStream
from flare.net import SocketAddr

def main() raises:
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = listener.local_addr().port

    var client = TcpStream.connect(SocketAddr.localhost(port))
    var server = listener.accept()
    client.set_nodelay(True)

    var msg = String("hello, flare!")
    client.write_all(Span[UInt8](msg.as_bytes()))

    var buf = List[UInt8](length=64, fill=0)
    var n = server.read(buf.unsafe_ptr(), len(buf))
    print("server received:", String(unsafe_from_utf8=buf[:n]))
```

```bash
pixi run example-tcp
```

### UDP datagrams with sender tracking

```mojo
from flare.net import SocketAddr
from flare.udp import UdpSocket

def main() raises:
    var server = UdpSocket.bind(SocketAddr.localhost(0))
    var client = UdpSocket.bind(SocketAddr.localhost(0))

    var payload = String("hello over UDP")
    _ = client.send_to(
        Span[UInt8](payload.as_bytes()),
        SocketAddr.localhost(server.local_addr().port),
    )

    var buf = List[UInt8](length=128, fill=0)
    var received = server.recv_from(Span[UInt8](buf))
    print("got:", String(unsafe_from_utf8=buf[: received[0]]), "from:", received[1])
```

```bash
pixi run example-udp
```

### Verified TLS 1.3 client (`TlsStream`)

`TlsConfig()` verifies the server certificate chain and SNI hostname against the Pixi-managed CA bundle by default.

```mojo
from flare.tls import TlsConfig, TlsStream

def main() raises:
    var cfg = TlsConfig()  # TlsVerify.REQUIRED by default
    var tls = TlsStream.connect("example.com", UInt16(443), cfg)

    var req = String("GET / HTTP/1.0\r\nHost: example.com\r\nConnection: close\r\n\r\n")
    _ = tls.write(Span[UInt8](req.as_bytes()))

    var buf = List[UInt8](length=256, fill=0)
    var n = tls.read(buf.unsafe_ptr(), len(buf))
    print("first bytes:", String(unsafe_from_utf8=buf[:n]))
```

```bash
pixi run example-tls
```

## 7. WebSockets (RFC 6455)

Flare includes both `WsServer` and `WsClient` plus low-level `WsFrame` encoding/decoding, passing the Autobahn WebSocket conformance suite.

```mojo
from flare.ws import WsServer, WsConnection, WsClient, WsOpcode
from flare.net import SocketAddr

def on_connect(mut conn: WsConnection) raises:
    while True:
        var frame = conn.recv()
        if frame.opcode == WsOpcode.CLOSE:
            break
        conn.send_text("echo: " + frame.text_payload())

def main() raises:
    # Server side:
    var srv = WsServer.bind(SocketAddr.localhost(9001))
    srv.serve(on_connect)
```

On the client side, `WsClient` works as a context manager and returns typed `WsMessage` values:

```mojo
from flare.ws import WsClient

def talk_ws() raises:
    with WsClient.connect("ws://127.0.0.1:9001/") as ws:
        ws.send_text("hello websocket")
        var msg = ws.recv_message()
        print("reply:", msg.as_text())
```

Run all three WebSocket examples:

```bash
pixi run example-ws                     # WebSocket client + WsFrame encode/decode
pixi run example-ws-server              # WsServer loopback handshake and echo
pixi run example-websocket-echo-server  # persistent multi-connection Autobahn echo server
```

## All 15 basic examples

| Example | Command | Concept |
|---|---|---|
| [`addresses.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/addresses.mojo) | `pixi run example-addresses` | IPv4, IPv6, `SocketAddr` |
| [`dns_resolution.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/dns_resolution.mojo) | `pixi run example-dns` | `resolve`, `resolve_v4`, `resolve_v6` |
| [`error_handling.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/error_handling.mojo) | `pixi run example-errors` | Typed `NetworkError` hierarchy |
| [`tcp_echo.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/tcp_echo.mojo) | `pixi run example-tcp` | `TcpListener`, `TcpStream` |
| [`udp.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/udp.mojo) | `pixi run example-udp` | `UdpSocket` datagrams |
| [`tls.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/tls.mojo) | `pixi run example-tls` | Verified `TlsStream` client |
| [`http_get.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/http_get.mojo) | `pixi run example-http` | `HttpClient` HTTP verbs |
| [`ergonomics.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/ergonomics.mojo) | `pixi run example-ergonomics` | One-shot helpers, auth, `BufReader` |
| [`http_server.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/http_server.mojo) | `pixi run example-http-server` | `HttpServer` loopback + `HttpClient` |
| [`router.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/router.mojo) | `pixi run example-router` | Path params, 404/405 dispatch |
| [`cookies.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/cookies.mojo) | `pixi run example-cookies` | `Cookie`, `CookieJar`, parsers |
| [`encoding.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/encoding.mojo) | `pixi run example-encoding` | gzip and deflate codecs |
| [`websocket_echo.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/websocket_echo.mojo) | `pixi run example-ws` | `WsClient` and `WsFrame` |
| [`ws_server.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/ws_server.mojo) | `pixi run example-ws-server` | `WsServer` loopback |
| [`websocket_echo_server.mojo`](https://github.com/ehsanmok/flare/blob/main/examples/basic/websocket_echo_server.mojo) | `pixi run example-websocket-echo-server` | Persistent Autobahn WS echo |

Ready for typed JSON extractors, HTML templates, middleware stacks, SSE, OpenAPI, deferred I/O, and multicore scaling? Continue to the [Intermediate persona journey](intermediate-services.md).
