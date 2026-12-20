---
title: "Basic: Web APIs & Sockets"
section: User Journeys
order: 0
summary: Start here if you are new to Flare. Build HTTP servers and clients, route paths, handle cookies and compression, resolve DNS, and work with TCP, UDP, TLS, and WebSockets across all 15 basic examples.
---

# Basic persona: web APIs and sockets

This journey covers the foundational building blocks of Flare through all 15 runnable programs in `examples/basic/`. Follow them in order to go from your first HTTP server to raw TCP/UDP sockets, TLS clients, and WebSocket echo servers.

![Flare user journeys map](../diagrams/user-journeys-map.excalidraw.svg)

## 1. Serve HTTP and route requests

Start by binding an `HttpServer` on loopback, registering routes on `Router`, and hitting the endpoints with `HttpClient`.

- **Minimal HTTP server** (`examples/basic/http_server.mojo`, `pixi run example-http-server`): binds `HttpServer.bind(SocketAddr.localhost(0))`, wires `/hello`, `/json`, `/echo`, and `/whoami`, forks the server with `flare.testing.fork_server`, and exercises each route with `HttpClient`.
- **Routing, path parameters, and 404/405 dispatch** (`examples/basic/router.mojo`, `pixi run example-router`): registers static routes and `:param` captures across `GET`, `POST`, `PUT`, and `DELETE`, verifying `404 Not Found` and `405 Method Not Allowed` with `Allow` headers.
- **High-level ergonomics helpers** (`examples/basic/ergonomics.mojo`, `pixi run example-ergonomics`): demonstrates one-line request/response helpers (`ok`, `ok_json`, `get`, `post`, status helpers) from `flare.prelude`.

```mojo
from flare.prelude import *

def hello(req: Request) -> Response:
    return ok("Hello from flare!")

def main() raises:
    var r = Router()
    r.get("/hello", hello)
    var srv = HttpServer.bind(SocketAddr.localhost(8080))
    srv.serve(r^)
```

## 2. Make HTTP client calls, cookies, and compression

When your Mojo service acts as an HTTP client, `HttpClient` handles verbs, headers, cookies, and `Content-Encoding` decoding.

- **HTTP client verbs** (`examples/basic/http_get.mojo`, `pixi run example-http`): sends `GET`, `POST`, `PUT`, `PATCH`, and `DELETE` requests with headers and bodies.
- **Cookies and `CookieJar`** (`examples/basic/cookies.mojo`, `pixi run example-cookies`): parses `Set-Cookie` attributes (`HttpOnly`, `Secure`, `SameSite`, `Max-Age`, `Domain`, `Path`) and tracks cookies across requests with `CookieJar`.
- **Gzip and deflate encoding** (`examples/basic/encoding.mojo`, `pixi run example-encoding`): compresses and decompresses payloads with `compress_gzip`, `decompress_gzip`, `compress_deflate`, and `decompress_deflate`.

## 3. Addresses, DNS, and structured error handling

Before dropping down to raw transports, learn how Flare represents network addresses, resolves hostnames, and surfaces typed errors.

- **IP and socket addresses** (`examples/basic/addresses.mojo`, `pixi run example-addresses`): parses and formats IPv4, IPv6, and `SocketAddr` values, including loopback and wildcard bindings.
- **DNS resolution** (`examples/basic/dns_resolution.mojo`, `pixi run example-dns`): resolves hostnames to IPv4/IPv6 addresses via `flare.dns`.
- **Typed error handling** (`examples/basic/error_handling.mojo`, `pixi run example-errors`): inspects `NetworkError`, connection refused, timeout, and parse errors cleanly without leaking raw C errnos.

## 4. TCP, UDP, and TLS transports

Flare exposes clean RAII wrappers for stream, datagram, and encrypted sockets so you can build custom binary protocols or secure clients directly.

- **TCP echo server and client** (`examples/basic/tcp_echo.mojo`, `pixi run example-tcp`): binds `TcpListener`, accepts connections, and streams bytes over `TcpStream`.
- **UDP datagrams** (`examples/basic/udp.mojo`, `pixi run example-udp`): sends and receives datagrams on `UdpSocket` with peer address tracking.
- **TLS 1.3 client** (`examples/basic/tls.mojo`, `pixi run example-tls`): establishes a verified TLS connection with `TlsStream` using the system or Pixi CA bundle and SNI hostname verification.

## 5. WebSockets from client to server

Flare ships a full RFC 6455 WebSocket implementation (passing the Autobahn test suite) for both clients and servers.

- **WebSocket echo client** (`examples/basic/websocket_echo.mojo`, `pixi run example-ws`): connects to a WebSocket endpoint, sends text and binary frames, and handles close handshakes.
- **WebSocket server loopback** (`examples/basic/ws_server.mojo`, `pixi run example-ws-server`): accepts upgrades with `WsServer`, reads frames, and echoes payloads back to connected clients.
- **Persistent WebSocket echo server** (`examples/basic/websocket_echo_server.mojo`, `pixi run example-websocket-echo-server`): runs the multi-connection echo server used by the Autobahn conformance harness (self-tests and exits cleanly when invoked directly).

## Basic examples checklist

| # | Example | Run command | Focus |
|---|---|---|---|
| 1 | `addresses.mojo` | `pixi run example-addresses` | IPv4, IPv6, `SocketAddr` |
| 2 | `dns_resolution.mojo` | `pixi run example-dns` | Hostname resolution |
| 3 | `error_handling.mojo` | `pixi run example-errors` | Typed network errors |
| 4 | `tcp_echo.mojo` | `pixi run example-tcp` | `TcpListener`, `TcpStream` |
| 5 | `udp.mojo` | `pixi run example-udp` | `UdpSocket` datagrams |
| 6 | `tls.mojo` | `pixi run example-tls` | `TlsStream` client |
| 7 | `http_get.mojo` | `pixi run example-http` | `HttpClient` verbs |
| 8 | `ergonomics.mojo` | `pixi run example-ergonomics` | `flare.prelude` helpers |
| 9 | `http_server.mojo` | `pixi run example-http-server` | `HttpServer` + `Router` |
| 10 | `router.mojo` | `pixi run example-router` | Path params, 404/405 |
| 11 | `cookies.mojo` | `pixi run example-cookies` | `Cookie`, `CookieJar` |
| 12 | `encoding.mojo` | `pixi run example-encoding` | gzip and deflate codecs |
| 13 | `websocket_echo.mojo` | `pixi run example-ws` | WebSocket client |
| 14 | `ws_server.mojo` | `pixi run example-ws-server` | `WsServer` loopback |
| 15 | `websocket_echo_server.mojo` | `pixi run example-websocket-echo-server` | Multi-client WS echo |

Ready for typed JSON extractors, HTML templates, middleware stacks, SSE, OpenAPI, and multicore servers? Continue to the [Intermediate persona journey](intermediate-services.md).
