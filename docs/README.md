---
title: Docs Directory Index
section: Architecture & Reference
order: 12
summary: Quick map of every Markdown file under docs/ for repository browsers.
---

# Flare docs directory

The rendered documentation site starts at [`index.md`](index.md) and is built with `mojodoc` (`pixi run -e dev docs` or `pixi run -e dev docs-build`).

## Getting started

- [`index.md`](index.md): overview, architecture diagram, and starting-point table.
- [`getting-started.md`](getting-started.md): installation, first server, typed JSON, middleware, `TestClient`, and `HttpClient`.
- [`coming-from-fastapi-and-axum.md`](coming-from-fastapi-and-axum.md): side-by-side mental map from Python FastAPI and Rust Axum.

## Tutorial

- [`tutorial/01-first-server.md`](tutorial/01-first-server.md): a first server and `TestClient`.
- [`tutorial/02-routing.md`](tutorial/02-routing.md): path parameters, 404 and 405, mounting.
- [`tutorial/03-extractors.md`](tutorial/03-extractors.md): typed inputs and JSON bodies.
- [`tutorial/04-middleware.md`](tutorial/04-middleware.md): wrapping handlers.
- [`tutorial/05-client.md`](tutorial/05-client.md): `HttpClient` against a forked server.
- [`tutorial/06-concurrency.md`](tutorial/06-concurrency.md): blocking, deferred responses, workers.
- [`tutorial/07-websocket.md`](tutorial/07-websocket.md): `WsServer` and `WsClient`.

## User journeys and examples

- [`journeys/basic-web-apis.md`](journeys/basic-web-apis.md): basic persona (15 examples).
- [`journeys/intermediate-services.md`](journeys/intermediate-services.md): intermediate persona (31 examples).
- [`journeys/advanced-systems.md`](journeys/advanced-systems.md): advanced persona (35 examples).
- [`examples/index.md`](examples/index.md): complete gallery of all 81 runnable examples.

## Architecture and reference

- [`architecture.md`](architecture.md)
- [`features.md`](features.md)
- [`cookbook.md`](cookbook.md)
- [`concurrency.md`](concurrency.md)
- [`threading.md`](threading.md)
- [`tls-strategy.md`](tls-strategy.md)
- [`security.md`](security.md)
- [`threat-model.md`](threat-model.md)
- [`operations.md`](operations.md)
- [`benchmark.md`](benchmark.md)
- [`build.md`](build.md)
- [`development.md`](development.md)
