---
title: Overview
section: Getting Started
order: 0
summary: High-performance networking and web stack for Mojo covering HTTP/1.1, HTTP/2, HTTP/3/QUIC, WebSocket, gRPC, TLS, and async Postgres/Redis across 81 runnable examples.
---

# Flare documentation

Flare is a networking and web framework for Mojo. It implements HTTP/1.1, HTTP/2, HTTP/3 over QUIC v1, WebSocket across all three HTTP versions, unary gRPC, TLS 1.3 and mTLS, and non-blocking PostgreSQL and Redis drivers on a thread-per-core `io_uring`, `epoll`, and `kqueue` reactor.

Handlers and middleware compose statically as Mojo structs. There is no runtime reflection loop or vtable chain on the hot path, and slow database or cache calls park connections in `ParkTable` without blocking the worker thread.

![Flare architecture overview](diagrams/architecture-overview.excalidraw.svg)

## Choose your starting point

| If you want to... | Start here |
|---|---|
| Install Flare, build your first API, and test it in-process | [Getting Started](getting-started.md) |
| Learn the library step by step, from one route to WebSocket | [Tutorial](tutorial/01-first-server.md) |
| Map FastAPI or Rust Axum patterns to Flare | [Coming from FastAPI and Axum](coming-from-fastapi-and-axum.md) |
| Build basic HTTP servers, clients, cookies, TCP/UDP, TLS, and WebSockets | [Basic persona: Web APIs and sockets](journeys/basic-web-apis.md) |
| Add typed extractors, forms, templates, middleware, SSE, OpenAPI, and multicore | [Intermediate persona: Production services](journeys/intermediate-services.md) |
| Run Postgres, Redis, HTTP/2, HTTP/3, gRPC, mTLS, cert reload, and streaming proxies | [Advanced persona: Multi-protocol systems](journeys/advanced-systems.md) |
| Browse all 81 runnable programs with one-line `pixi run` commands | [Examples gallery](examples/index.md) |
| Look up every module, struct, trait, and function signature | [API reference](flare/index.html) |

## User journeys by persona

Each journey walks through real services and runnable files from `examples/` in order of complexity, so you can follow a full path from your first route to a multi-protocol production gateway.

![Flare user journeys map](diagrams/user-journeys-map.excalidraw.svg)

| Persona | Guide | Examples | Topics covered |
|---|---|---|---|
| Basic | [Basic Web APIs and sockets](journeys/basic-web-apis.md) | 15 (`examples/basic/`) | `HttpServer`, `HttpClient`, `Router`, cookies, gzip/deflate, errors, DNS, TCP, UDP, TLS, WebSockets |
| Intermediate | [Production services](journeys/intermediate-services.md) | 31 (`examples/intermediate/`) | `JsonAs[T]`, `Extracted[H]`, forms, multipart, sessions, templates, middleware stacks, static files, HTTP cache, `SharedCache`, rate limits, SSE, OpenAPI 3.1, defer, cancel, drain, multicore |
| Advanced | [Multi-protocol systems](journeys/advanced-systems.md) | 35 (`examples/advanced/`) | Postgres `PgPool`, Redis `RedisPool`, TLS/mTLS/cert reload, HTTP/2 & h2c, HTTP/3 & QUIC, WS over H2/H3, unary gRPC, streaming proxy/upload, `ComptimeRouter`, UDS, raw reactor, work stealing |

## Architecture and reference

- [Architecture](architecture.md): reactor event loop, sans-I/O protocol cores, memory-BIO TLS, and `ParkTable` deferred execution.
- [Feature inventory](features.md): complete public API surface and RFC coverage by subsystem.
- [Cookbook](cookbook.md): copy-paste recipes for Postgres gateways, Redis caches, SSE streaming, and operational wiring.
- [Concurrency and threading](concurrency.md): thread-per-core workers, `SO_REUSEPORT`, and safe cross-worker sharing.
- [Security and threat model](security.md): parser limits, Slowloris/flood defenses, MadeYouReset/Rapid Reset mitigations, and [threat model](threat-model.md).
- [Operations and benchmarks](operations.md): deployment tuning, graceful drain, TLS certificate hot-reload, and [benchmark methodology](benchmark.md).
