# PostgreSQL client

`flare.pg` runs SQL statements against PostgreSQL from a
[deferred handler](deferred.md), without blocking the worker thread. It
is written in Mojo: no libpq. It speaks protocol v3 with the
extended-query flow (prepared statements, text format), authenticates
with SCRAM-SHA-256, optionally over TLS, and keeps a pool of connections
per worker thread with a hard cap.

One `PgCall` is one execution of one statement. Connect, TLS, SCRAM and
the statement all run on non-blocking sockets; while a call waits, its
request is parked and the worker serves other connections.

Import from `flare.pg`. It is not part of `flare.prelude`.

## Example

```mojo
from flare.prelude import *
from flare.http.deferred import Park, Pending, Poll, defer
from flare.net import SocketAddr
from flare.pg import (
    PgCall,
    PgConfig,
    PgErrorKind,
    PgParams,
    PgPool,
    PgStatement,
)


def _strict_int(s: String) -> Optional[Int]:
    """Digits only, 1..18 of them, so the value cannot overflow."""
    if s.byte_length() == 0 or s.byte_length() > 18:
        return None
    var v = 0
    for b in s.as_bytes():
        if b < UInt8(ord("0")) or b > UInt8(ord("9")):
            return None
        v = v * 10 + Int(b - UInt8(ord("0")))
    return v


struct ItemQuery(Pending):
    """One SELECT. Owns its PgCall; borrows nothing from the request."""

    var call: PgCall

    def __init__(out self, var call: PgCall):
        self.call = call^

    def poll(mut self, mut park: Park) raises -> Poll:
        var done = False
        var kind = 0
        var text = String()
        try:
            done = self.call.poll(park)
        except e:
            kind = e.kind
            text = String(e)
        if kind == PgErrorKind.UNAVAILABLE or kind == PgErrorKind.LIMIT:
            return Poll.ready(
                Response(status=503, reason="Service Unavailable")
            )
        if kind == PgErrorKind.PROTOCOL:
            return Poll.ready(Response(status=502, reason="Bad Gateway"))
        if kind != 0:
            raise Error("pg failed: " + text)  # logged; the peer gets a 500
        if not done:
            return self.call.wait()
        var res = self.call.take_result()
        if res.rows() == 0:
            return Poll.ready(Response(status=404, reason="Not Found"))
        return Poll.ready(
            ok(String(res.int(0, 0)) + "," + String(res.text(0, 1)))
        )

    def release(mut self, reason: Int):
        pass  # dropping `call` returns or closes its connection


@fieldwise_init
struct GetItem(Copyable, Handler):
    var pool: PgPool
    var stmt: PgStatement

    def serve(self, req: Request) raises -> Response:
        var parts = req.url.split("/")
        var id = _strict_int(String(parts[len(parts) - 1]))
        if not id:
            return Response(status=400, reason="Bad Request")
        var p = PgParams()
        p.add(id.value())  # bound as $1, never spliced into the SQL
        return defer(ItemQuery(self.pool.call(self.stmt, p^)))


def main() raises:
    var cfg = PgConfig(
        addr=SocketAddr.localhost(5432),
        user="app",
        password="secret",
        database="app",
        max_connections=4,  # per worker: 8 workers -> at most 32 backends
    )
    var pool = PgPool(cfg^)
    var stmt = pool.prepare("SELECT id, name FROM items WHERE id = $1")
    var srv = HttpServer.bind(SocketAddr.localhost(8080))
    srv.serve(GetItem(pool^, stmt), num_workers=8)
```

The runnable version, with a `SharedCache` in front and an UPDATE that
invalidates it, is [`db_gateway.mojo`](../examples/advanced/db_gateway.mojo);
[cookbook.md](cookbook.md#postgres-gateway-deferred-handlers-and-a-shared-cache)
has the `docker run` line and the seed SQL. The same shape runs against
a real server in
[`tests/pg/test_pg_live_acceptance.mojo`](../tests/pg/test_pg_live_acceptance.mojo).

## The API

| Type | What it is |
|---|---|
| `PgConfig` | Address, credentials, TLS and limits. Checked when the pool is built. |
| `PgPool` | A shared handle to one pool. Copies (one per worker, per route, per request) all reach the same pool. |
| `PgStatement` | Handle to SQL registered with `pool.prepare(sql)`. |
| `PgParams` | Positional parameters `$1..$n`: `add(Int)`, `add(String)`, `add_null()`. |
| `PgCall` | One execution: `pool.call(stmt, params^)`, then `poll(park)`, `wait()` and `take_result()` from a `Pending`. |
| `PgResult` | Rows of one statement: `rows()`, `columns()`, `rows_affected()`, `column_name(c)`, `is_null(r, c)`, `text(r, c)`, `bytes(r, c)`, `int(r, c)`. |
| `PgError`, `PgErrorKind` | The one error type; `kind` is one of the values below. |
| `PgPoolStats` | Counters of the calling worker's sub-pool, from `pool.stats()`. |

**Statements are registered up front.** `prepare` works only while the
pool handle has never been copied; once a handler holds a copy it
raises. SQL therefore cannot be built from request data, and workers
read the statement registry without locks. Each connection sends
`Parse` for a statement the first time it runs it, and only `Bind` /
`Execute` after that.

**A call belongs to one worker.** `pool.call` binds the call to the
calling thread and its sub-pool, and `poll` must run on that thread,
which is what a `Pending` does.

**Values are text.** Parameters are sent, and columns are returned, in
PostgreSQL's text format. `int(r, c)` parses a decimal column and raises
on NULL or on anything else.

## Configuration

| Field | Default | Allowed | Meaning |
|---|---|---|---|
| `addr` | `addr` or `host` | | A resolved `SocketAddr`. |
| `host`, `port` | `host` or `addr` | `host`: 1..1024 bytes, no NUL; `port`: 1..65535 | `PgConfig(host="db.internal", port=5432, ...)`. A host name, looked up again for every new connection (see [Host names](#host-names)), or an IP literal, used as is. |
| `user`, `password`, `database` | required | at most 1024 bytes, no NUL | Credentials. `user` may not be empty. An empty `database` selects the one named after the user, as PostgreSQL does. |
| `tls` | `None` | | See below. |
| `max_connections` | 4 | 1..1024 | Connections **per worker thread**. |
| `max_result_bytes` | 1 MiB | 8 KiB..256 MiB | Bytes the server may send for one call, notices included. |
| `max_wait_ms` | 10 000 | 0..600 000 | Longest a call waits for a connection. 0: never wait. |
| `max_waiters` | 1024 | 0..1 000 000 | Calls that may wait in one worker's queue. 0: never wait. |
| `allow_trust` | `False` | | Also accept a server that asks for no password (`trust`). See [Passwordless servers](#passwordless-servers-allow_trust). |
| `idle_timeout_ms` | 0 | 0..86 400 000 | Close a connection left idle this long. 0 disables it (never). See [Idle timeout and max lifetime](#idle-timeout-and-max-lifetime). |
| `max_lifetime_ms` | 0 | 0..86 400 000 | Never hand a connection this old to a new call, and close it. 0 disables it (never). |

Every field is also a constructor keyword argument; set them before
building the pool. An invalid config
raises in `PgPool(cfg)`, never at first use.

### TLS

| `tls` | libpq equivalent | What you get |
|---|---|---|
| `None` | `sslmode=disable` | Plaintext. Use only on a trusted network. |
| `TlsConfig(ca_bundle=..., server_name=...)` | `verify-full` | Encrypted, and the server's certificate chain and name are verified. An empty `server_name` means the configured `host` name; it is required with `addr` or an IP literal `host`, which give no name to verify. An empty `ca_bundle` uses the default CA bundle. |
| `TlsConfig.insecure()` (`verify=NONE`) | `require` | Encrypted, but the server is **not** authenticated: an active attacker can impersonate it. |

With `tls` set there is no fallback to plaintext. If the server answers
the TLS request with "no", or the handshake or verification fails, the
call fails with `UNAVAILABLE` and no startup message, user name or
password is sent. Client certificates and ALPN are not supported and are
refused by `PgConfig.check`.

Authentication is SCRAM-SHA-256. A server that asks for cleartext or MD5
passwords (or Kerberos, GSS, SSPI) or offers only `SCRAM-SHA-256-PLUS`
is refused with `AUTH`. By default, so is a server that skips
authentication (`trust`). Channel binding is not implemented, so with
`verify=NONE` SCRAM alone does not stop a relay attack; use verified
TLS.

### Passwordless servers (`allow_trust`)

`PgConfig(..., allow_trust=True)` (in the spirit of libpq's
`require_auth`) also accepts a server that answers the startup message
with AuthenticationOk and asks for no password, which is what a pg_hba
`trust` rule does. Nothing is sent to such a server before the first
statement, and the configured password, if any, is never sent and is
wiped from the connection.

What stays refused with the setting on:

- cleartext and MD5 passwords, and every other method but SCRAM: the
  password is never sent in a form the server could read or replay;
- AuthenticationOk once SCRAM has started and before the server's
  signature is verified: a server that asks for SCRAM must finish it;
- with `tls` set, anything before the TLS handshake, verification
  included, has finished.

If the server asks for SCRAM, SCRAM runs as without the setting, and a
wrong password still fails with `AUTH`.

**The risk.** With `allow_trust` the server is no longer authenticated,
for every connection of the pool, including when the real server uses
SCRAM: anyone who can answer on the server's address (a spoofed DNS
answer, a hijacked address, a
process that took the port) can reply AuthenticationOk without a
password, then see every statement and parameter and forge results.
Only two things contain this: a network you trust end to end (loopback
on a host you control, a local container network, a private link), or
verified TLS (`TlsConfig` with a CA and `server_name`), which
authenticates the server by its certificate instead. On the server
side, `trust` lets any client that reaches it in; that is the server
operator's choice. Keep the setting off for anything else.

## The pool

Each worker thread has its own sub-pool of at most `max_connections`
connections, created on that worker's first call. The server therefore
sees at most (workers that used the pool) × `max_connections` backends
from one flare process. Size PostgreSQL's `max_connections` for that
product.

A call takes an idle connection if there is one, else opens a new one if
the sub-pool is below its cap, else waits:

- A freed connection goes to the **oldest** waiting call.
- A call that has waited `max_wait_ms` fails with `UNAVAILABLE`.
- A call that would be waiter number `max_waiters + 1` fails with
  `UNAVAILABLE` at once.

The wait limit is driven by one timer file descriptor per sub-pool,
created the first time a call has to wait (`timerfd` on Linux, a kqueue
timer on macOS). A worker that never queues a call never creates it.

`max_wait_ms` defaults to 10 s, below `ServerConfig`'s default
`handler_timeout_ms` (30 s), so a request that waits the full time gets
the pool's 503 before the server's 504. Keep `max_wait_ms` below
`handler_timeout_ms` if you change either.

**Reuse.** A connection goes back to the pool only when the server
reports it idle and outside a transaction, with nothing left unread.
Before a pooled connection is used again it is checked once; a dead one,
or one with unexpected bytes waiting, is closed and replaced without
failing the call. A connection that ends a statement inside a
transaction block (a statement such as `BEGIN`) is closed, so no call
ever inherits another call's transaction.

**Reconnecting.** When a new connection fails for a transport reason
(refused, reset, TLS failure, the server starting up or shutting down),
the sub-pool stops opening connections for a short time: 50 ms, doubling
on each further failure up to 1 s, and reset by the first success.
Calls that would need a new connection inside that window fail with
`UNAVAILABLE` immediately. The next call after it connects again, with
TLS and SCRAM redone; nothing needs restarting. A wrong password is not
a transport failure and does not start the window.

### Host names

With `PgConfig(host="db.internal", port=5432, ...)`, every new connection
starts by looking the name up, so a database that moves to another
address (a failover, a re-pointed DNS record) is found again by the next
connection, with no restart. A connection already in the pool is used
without a lookup. An IP literal (`"10.0.0.5"`, `"::1"`) is never looked
up and behaves exactly like `addr=`.

- **The worker never blocks.** The lookup (`getaddrinfo`, so
  `/etc/hosts`, `resolv.conf` and `nsswitch.conf` apply) runs on a
  short-lived OS thread, through `flare.dns.BackgroundResolver`; the call
  waits on a pipe like any other parked call while the worker serves
  other requests. Each worker has at most one lookup in flight per pool,
  and the new connections that start meanwhile share it.
- **A lookup is part of the connection attempt.** It runs with a pool
  slot already reserved, so `max_connections`, `max_wait_ms` and
  `max_waiters` apply unchanged: calls queued behind it wait at most
  `max_wait_ms`.
- **Address order.** The returned addresses are tried in the resolver's
  order. A refused or unreachable address moves on to the next within
  the same attempt; when all fail, the call fails with `UNAVAILABLE`.
  TLS, authentication and startup failures are never retried on another
  address.
- **Failures.** A lookup that fails, times out or returns no address
  fails the calls waiting for it with `UNAVAILABLE` (the message names
  neither the host nor the resolver's reason) and starts the reconnect
  backoff above, once per lookup. Calls inside the window fail at once,
  with no lookup, so a dead resolver is not hammered. A call that waited
  for a lookup checks the window again when it arrives, so if another
  attempt failed meanwhile it fails at once too, with no dial.
- **TLS.** With `server_name` empty, the certificate is verified against
  the configured `host`, never against an address or name from the DNS
  answer. A host name is no reason to drop verified TLS: without it, a
  spoofed DNS answer is an address attacker (see the risk above).
- **Limits.** There is no address cache and no lookup timeout of
  flare's own: a lookup ends when the system resolver gives up
  (`resolv.conf` `timeout` × `attempts`). If that is longer than
  `handler_timeout_ms`, the request ends with the server's 504 first.
  There is no per-address connect timeout either: an address that never
  answers holds the attempt until the request's deadline.
  `PgPool.stats()` counts `lookups` and `lookups_failed`.

### Idle timeout and max lifetime

Both are off (0) by default.

- **`idle_timeout_ms`**: a connection that has sat idle in the pool this
  long is closed. It is never handed to another call.
- **`max_lifetime_ms`**: a connection is never handed to a new call once
  it is this old, counted from when its slot was reserved, before the
  connect. A connection that reaches the limit while it runs a statement
  finishes the statement and is closed when it returns to the pool, never
  in the middle. A call waiting behind it gets a new connection.

A retired connection gets a Terminate message and is then closed, so the
server ends its backend at once. The next call opens a new connection,
with TLS and SCRAM, and does not fail because of the retirement.

There is no reaper thread and no timer per connection. An idle connection
is checked for both limits when its worker's sub-pool is next touched:
by a new call or by `pool.stats()` on that worker. So `stats()` can close
connections. A worker that gets no calls keeps its expired idle
connections open until its next call, but never uses them. Retiring a
connection costs one TCP, TLS and SCRAM setup on the next call. Use
seconds or more, not milliseconds.

### Stats

`pool.stats()` returns the calling worker's counters: `open`, `idle`,
`leased`, `waiting`, `peak_open`, `opened`, `closed`, `calls_ok`,
`calls_failed`, `broken`, `closed_idle` (closed past
`idle_timeout_ms`) and `closed_lifetime` (closed past
`max_lifetime_ms`), `lookups` and `lookups_failed` (host name lookups,
see [Host names](#host-names)). At any time `open == idle + leased`,
`opened - closed == open` and `closed_idle + closed_lifetime <= closed`.
`broken` is 0 whenever no call is running.

## Errors

`PgCall.poll` raises `PgError`. Its `message` is for logs only. Do not
put it, the SQLSTATE or the SQL in a response; the example above returns
empty 503 and 502 bodies and lets everything else become flare's
sanitised 500.

| `PgErrorKind` | When | Connection | Suggested response |
|---|---|---|---|
| `SERVER` | The server rejected this statement (constraint, syntax, bad value). `sqlstate` is set. | Reused | 500, or your own mapping of `sqlstate` |
| `UNAVAILABLE` | No connection in time, queue full, backoff window, connect refused, TLS refused or failed, connection lost, server shutting down. | Closed | 503 |
| `AUTH` | Wrong password, or the server asked for a method flare refuses. | Closed | 500 |
| `PROTOCOL` | A malformed, truncated or unexpected server message. | Closed | 502 |
| `LIMIT` | The call's server bytes exceeded `max_result_bytes`, or another protocol cap. | Closed | 503 |
| `INTERNAL` | Misuse: a call polled off its thread or after it failed, or more than 256 threads on one pool. | | 500 |

flare does not retry a statement. `UNAVAILABLE` means a retry on a new
connection may succeed, but whether the statement already ran on the
server is unknown once it was sent.

## A request that goes away mid-statement

When the client disconnects, the request passes `handler_timeout_ms`, or
the server drains, flare releases the parked request and drops its
`PgCall`. What happens then:

- A call still waiting in the queue just leaves it.
- A call that holds a connection with a statement in flight **closes
  that connection**. It is never returned to the pool, so the next call
  cannot read the abandoned statement's rows.

flare does not send a PostgreSQL cancel request. Closing the socket does
not by itself stop the statement: stock PostgreSQL notices the closed
connection only when it next reads from or writes to it, so the
statement can run to completion. Two consequences:

- The slot is free as soon as the socket is closed, while the backend is
  still busy. After many abandoned slow statements the server can
  briefly hold more backends than workers × `max_connections`.
- A client that keeps starting a slow statement and disconnecting can
  keep backends busy.

Set these on the server (or on the role flare connects as) to bound it:

| Setting | Effect |
|---|---|
| `statement_timeout` | Ends any statement that runs longer. The simplest bound. |
| `client_connection_check_interval` (PostgreSQL 14+) | The server checks during a statement whether the client is still connected and stops if not. |
| `idle_in_transaction_session_timeout` | Not needed for flare's own connections (they never stay in a transaction), but a sound default for the role. |

Keeping `handler_timeout_ms` and `max_parked_per_worker` at sensible
values bounds how many statements can be in flight in the first place.

## Limits

| Limit | Value |
|---|---|
| Statements per pool | 256 |
| SQL text | 64 KiB, no NUL |
| Parameters per statement | 65 535 |
| Columns per result | 1664 |
| Server bytes per call | `max_result_bytes` |
| Worker threads per pool | 256 |
| SCRAM iterations accepted | 4096..100 000 |
| SCRAM salt | at most 64 bytes |
| Buffer memory kept per idle connection | 64 KiB for each of the read and write buffers |

Anything over a limit fails the call (or `prepare`); nothing is
truncated.

## Not supported

Transactions that span calls, `COPY`, `LISTEN` / `NOTIFY`, the
simple-query protocol, binary format, pipelining, more than one
statement in flight per connection, MD5 or cleartext passwords, channel
binding, client certificates, connection strings (DSNs) and cancel
requests.

## Server-side cost

Requests that do not use `flare.pg` pay nothing. A call on a pooled
connection costs one liveness check (a non-blocking `recv` peek), one
clock read and integer bookkeeping on top of the protocol messages.

## Verification

- Unit and driver tests in [`tests/pg/`](../tests/pg/): the wire codec
  against golden bytes, SCRAM against the RFC 7677 vector, the session
  state machine, the pool ledger, and the whole driver against a
  scripted backend (plain and TLS).
- Fuzz and property harnesses: `fuzz_pg_wire`, `fuzz_pg_scram`,
  `fuzz_pg_session`, `prop_pg_wire_roundtrip`, `prop_pg_pool_ledger`.
- Lean models in [`formal/`](../formal/README.md): the pool accounting
  (`Kernels/PgPool.lean`, idle timeout and max lifetime included: only
  idle connections are reaped, an expired one is never leased or kept,
  and each retirement is counted once in `closed`) and the
  accepted-message table with its
  `allow_trust` gate (`Kernels/PgSession.lean`: the gate differs from
  the table only at an AuthenticationOk at startup, and only with the
  setting on), both differentially tested against the
  Mojo code, plus the frame splitter and the SCRAM server-first checks.
- The threats considered are listed in
  [threat-model.md](threat-model.md#a4-the-database-server-flarepg).
