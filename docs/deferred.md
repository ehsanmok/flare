# Deferred responses

A handler that has to wait for something else (a database, an upstream
HTTP call, a cache fill) can finish its response later without blocking
the worker thread.

The handler returns `defer(p)`, where `p` is a value of your own type
that implements `Pending`. The worker *parks* the request and goes on
serving other connections. It calls `p.poll` again only when the file
descriptor `p` named is ready, or when another component on the same
worker calls the request's `Waker`. `poll` eventually returns the final
`Response`. On every way out, `p.release(reason)` is called exactly once.

`defer(p)` returns an ordinary `Response` (a placeholder with status 0),
so `Router`, middleware and extractors compose unchanged.

Runnable example: [`examples/intermediate/deferred_response.mojo`](../examples/intermediate/deferred_response.mojo).

## The API

Everything is in `flare.http.deferred` (also re-exported by `flare.http`
and `flare.prelude`).

```mojo
trait Pending(Deinitable, Movable):
    def poll(mut self, mut park: Park) raises -> Poll: ...
    def release(mut self, reason: Int): ...

Poll.ready(resp)      # done: resp goes out through the normal write path
Poll.readable(fd)     # park until fd is readable (or hung up / errored)
Poll.writable(fd)     # park until fd is writable (non-blocking connect)
Poll.woken()          # park until this request's Waker.wake() is called

park.cancel()         # Cancel token: SHUTDOWN once a drain has started
park.waker()          # Waker: wake() resumes this request (same worker)

defer(p) -> Response  # box p, return the placeholder
defer(p, deadline_ms=200)  # same, expiring after min(200, handler_timeout_ms)
```

Rules for a `Pending`:

- It owns what it needs (copies of request fields, its socket, buffers).
  It must not borrow from the `Request`.
- `poll` runs on the owning worker only, never re-entrantly, and never
  after `release`.
- The **first** `poll` runs right after the handler returns, before any
  readiness. It must not read a blocking socket: return
  `Poll.readable(fd)` and read on the next call.
- Every later `poll` follows a readiness event or a wake, so one read
  will not block. If more is needed, return `Poll.readable(fd)` again.
- A parked request waits on exactly one source at a time.
- The worker stops watching the fd before it calls `poll` or `release`,
  so closing the fd in either is safe. Close owned fds in `release`.
- `release(reason)` gets a `CancelReason`:

  | Reason | When |
  |---|---|
  | `NONE` | `poll` returned `Poll.ready` |
  | `PEER_CLOSED` | peer FIN or reset, h2 `RST_STREAM`, h3 `RESET_STREAM` / `STOP_SENDING`, connection closed |
  | `TIMEOUT` | parked longer than its deadline (`min(deadline_ms, handler_timeout_ms)`) |
  | `SHUTDOWN` | still parked when the drain window ended |
  | `REJECTED` | a park limit, a raising `poll`, an invalid fd, or a path that cannot park |

## Where it works

| Entry point | Deferral |
|---|---|
| `HttpServer.serve` (h1, h2, h2c, TLS; one or N workers) | supported |
| `HttpServer.serve_http3` | supported |
| `serve_cancellable`, `serve_streaming` (`StreamConn.send_response`), the io_uring buffer-ring loop | not supported: the request is answered 500 and the `Pending` is released with `REJECTED` |
| `TestClient` | no wire: the test gets the placeholder back (`resp.is_deferred()`); dropping it releases with `REJECTED` |
| `H2cTestClient` | answered 500, released with `REJECTED` |

With N workers each worker serves its own copy of the handler, and a
parked request stays on the worker that parsed it. A handler that owns
client state (a pooled upstream connection) must give each copy its own.

## Limits and failure behaviour

Everything fails closed. No text from a `Pending` reaches the peer.

| Event | Wire result | `release` |
|---|---|---|
| `poll` returns `Poll.ready(resp)` | `resp` | `NONE` |
| more than `max_parked_per_worker` or `max_parked_per_conn` parked | `503`, `Retry-After: 1`, empty body; never polled | `REJECTED` |
| `poll` raises | sanitized `500` (the message only with `expose_error_messages`) | `REJECTED` |
| `poll` names a negative fd or one the loop owns, or returns another deferral | `500` | `REJECTED` |
| parked longer than its deadline (`min(deadline_ms, handler_timeout_ms)`) | `504`, empty body; on h1 with `Connection: close` | `TIMEOUT` |
| peer closes or resets | nothing | `PEER_CLOSED` |
| h1: the peer's FIN was read together with the request (`nc -N`, `shutdown(SHUT_WR)` right after sending) | the response, with `Connection: close` | `NONE` if it completes |
| `drain(t)` | the cancel token turns `SHUTDOWN` at once; the request may still complete until `t` | `NONE` if it completes |
| still parked at the end of the drain window | `503`, best effort | `SHUTDOWN` |
| `handler_timeout_ms == 0` | every deferral is refused with `500` (a park would be unbounded), with or without `deadline_ms` | `REJECTED` |
| middleware wrote a body into the placeholder | `500` | `REJECTED` |

`ServerConfig` fields:

- `max_parked_per_conn` (default 100): per connection. It matters on h2
  and h3, where one connection carries many streams.
- `max_parked_per_worker` (default 16_384): per worker.
- `handler_timeout_ms` (default 30_000): the parked deadline. It is
  absolute from the moment of parking and is not re-armed by a re-park.
  A route can shorten it for one request with `defer(p, deadline_ms=N)`:
  that request expires after `min(N, handler_timeout_ms)`, measured from
  the same moment. A route can never extend the server bound, and
  `deadline_ms <= 0` (the default) keeps `handler_timeout_ms`.

Requests that answer without deferring never touch the park table, so a
full table does not affect plain routes.

While an HTTP/1.1 request is parked:

- No pipelined request on that connection is dispatched until the
  deferred response has been written. Responses to pipelined requests
  that were served *before* it are written at once.
- The idle timer does not run; the parked deadline bounds the request.
- Bytes the peer sends are buffered up to `max_header_size`. Past that
  the worker stops reading from the connection until the response is
  ready.
- A FIN that arrives *after* the request parked releases it with
  `PEER_CLOSED` and nothing is written, whether the peer closed or only
  shut down its write side: the two look the same to the server. This
  differs from a synchronous handler, whose response is already written
  by then. A FIN read *together with* the request is a half-close: the
  request stays parked and is answered, then the connection closes. The
  worker does not watch that connection meanwhile, so a later reset is
  seen only when the response is written or the deadline passes.

`HttpServer.park_stats()` returns counters summed over the workers
(`parked`, `admitted`, `completed`, `released_*`, `rejected`,
`stale_wakes`). At rest `admitted == completed + released_peer +
released_timeout + released_shutdown + released_error + parked`.

## Wakers and shared sockets

`park.waker()` gives a `Waker` that another component **on the same
worker** can call to resume the request, for example the leader of a
coalesced cache fill waking its followers, which parked with
`Poll.woken()`.

- `wake()` returns `True` for a live request. Wakes before the next poll
  coalesce into one poll.
- `wake()` on a request that has already ended returns `False` and counts
  `stale_wakes`. It never reaches another request that reused the slot.
- `wake()` from another thread raises. A producer on another thread
  signals through an fd (an `eventfd`) that the `Pending` parks on.
- A `Waker` is valid while the worker that issued it is serving.

Several parked requests may wait on the same fd, for example one
multiplexed upstream socket:

- every request with an outstanding reply parks on the shared fd;
- a readiness event polls the request that has waited longest;
- that request reads every reply available, files each one under its
  tag, calls `wake()` for the owners, and returns `Poll.ready` if its
  own reply is in, else `Poll.readable(fd)` again;
- the fd stays registered while any request waits on it.

Polls are bounded per loop turn: each turn polls the requests whose fd
was ready and the ones woken before the turn's park phase. A wake issued
during that phase is polled in the next turn, so a wake loop cannot
starve I/O.

## Middleware

Middleware that runs before the handler (auth, rate limit, `RequestId`)
is unaffected. Middleware that adds headers on the way out adds them to
the placeholder; when the final response is written, each placeholder
header the final response does not set itself is appended.

Middleware that inspects or rewrites the body sees the placeholder, not
the final response:

- `Compress` does not compress a deferred body.
- `Conditional` adds no ETag and answers no 304 for a deferred body.
- `Retry` does not retry a deferred response.
- `Cache` never stores a placeholder.
- `Logger`, `StructuredLogger` and `Metrics` record status 0.
- `PostHocDeadline`, and any wrapper that builds a fresh `Response`,
  drops the placeholder: the request is answered with the wrapper's
  response (or 500) and the `Pending` is released with `REJECTED`.

`Response.is_deferred()` lets a wrapper skip its post-processing. The
shipped wrappers are checked in
[`tests/http/test_deferred_middleware.mojo`](../tests/http/test_deferred_middleware.mojo).

## Cost when nothing defers

`Response` grows by one word. Each dispatch site tests it once. Each
loop turn tests "is anything parked" once. Nothing is allocated, no
syscall is made and no timer is armed until a handler returns
`defer(...)`.
