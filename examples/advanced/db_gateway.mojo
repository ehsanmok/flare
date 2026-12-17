"""Example - a Postgres-backed API: deferred handlers + a shared cache.

``GET /items/{id}`` reads through a ``SharedCache`` that every worker
shares (cache-aside): a hit answers at once with ``X-Cache: HIT``; a miss
defers the request, runs a parameterized ``SELECT`` with ``flare.pg``,
stores the rendered row for ``TTL_MS`` and answers ``X-Cache: MISS``.

``POST`` (or ``PUT``) ``/items/{id}`` with ``{"price": N}`` validates the
body first (400 for anything else), then defers a parameterized
``UPDATE`` and drops the cached row only after the UPDATE succeeded, so
the next GET reads the new price. A statement the server rejects leaves
the cache as it was and answers an empty 500.

Start a database and seed it (see docs/cookbook.md for the one-liners):

    docker run -d --name flare-pg -p 127.0.0.1:5432:5432 -e POSTGRES_PASSWORD=secret postgres:18

Run:
    DATABASE_URL=postgres://postgres:secret@127.0.0.1:5432/postgres \\
        pixi run example-db-gateway
    curl -i http://127.0.0.1:8080/items/1          # X-Cache: MISS
    curl -i http://127.0.0.1:8080/items/1          # X-Cache: HIT
    curl -i -X POST -d '{"price": 1250}' http://127.0.0.1:8080/items/1

Environment: ``DATABASE_URL`` (unset: print a hint and exit), ``PORT``
(8080), ``WORKERS`` (4) and ``PG_ALLOW_TRUST`` (``1``: also accept a
passwordless ``trust`` server, on a local or trusted network only; see
docs/features.md#passwordless-servers-allow_trust).
"""

from std.os import getenv

from json import Value, dumps, loads

from flare.http import HttpServer, Request, Response
from flare.http.deferred import Park, Pending, Poll, defer
from flare.http.handler import Handler
from flare.net import SocketAddr
from flare.pg import PgCall, PgConfig, PgErrorKind, PgParams, PgPool
from flare.pg import PgStatement
from flare.runtime import SharedCache

comptime TTL_MS = 10_000
"""How long a row may be served from the cache. Also bounds how stale a
row can be in the two windows invalidation does not close (above
``WriteItem``)."""
comptime INT4_MAX = 2147483647


def _int4(s: StringSlice) -> Optional[Int]:
    """A non-negative Postgres ``integer``: digits only, no sign, at most
    ``INT4_MAX``, so the database never sees an out-of-range value."""
    var b = s.as_bytes()
    if len(b) == 0 or len(b) > 10:
        return None
    var v = 0
    for c in b:
        if c < UInt8(ord("0")) or c > UInt8(ord("9")):
            return None
        v = v * 10 + Int(c - UInt8(ord("0")))
    if v > INT4_MAX:
        return None
    return v


def _price(req: Request) -> Optional[Int]:
    """The body must be exactly ``{"price": N}``, N an integer in
    ``0..INT4_MAX``. Anything else (malformed JSON, another shape, a
    string, a float, a huge number) is None and becomes a 400."""
    try:
        var v = loads(req.text())
        if not v.is_object() or v.object_count() != 1:
            return None
        var p = v.get("price")
        if not p or not p.value().is_int():
            return None
        var n = Int(p.value().int_value())
        if n < 0 or n > INT4_MAX:
            return None
        return n
    except:
        return None


def _status(code: Int, reason: String) -> Response:
    """An empty response: no database text ever reaches the client."""
    return Response(status=code, reason=reason)


def _db_failure(kind: Int) -> Response:
    if kind == PgErrorKind.UNAVAILABLE or kind == PgErrorKind.LIMIT:
        return _status(503, "Service Unavailable")
    if kind == PgErrorKind.PROTOCOL:
        return _status(502, "Bad Gateway")
    return _status(500, "Internal Server Error")


def _item(var body: List[UInt8], cache: String) raises -> Response:
    var resp = Response(status=200, reason="OK", body=body^)
    resp.headers.set("Content-Type", "application/json")
    resp.headers.set("X-Cache", cache)
    return resp^


struct ReadItem(Pending):
    """A cache miss: SELECT the row, cache it, answer MISS."""

    var call: PgCall
    var cache: SharedCache
    var key: String

    def __init__(out self, var call: PgCall, cache: SharedCache, key: String):
        self.call = call^
        self.cache = cache.copy()
        self.key = key

    def poll(mut self, mut park: Park) raises -> Poll:
        var done = False
        var kind = 0
        try:
            done = self.call.poll(park)
        except e:
            kind = e.kind
        if kind != 0:
            return Poll.ready(_db_failure(kind))
        if not done:
            return self.call.wait()
        var res = self.call.take_result()
        if res.rows() == 0:
            return Poll.ready(_status(404, "Not Found"))
        var json = String(
            '{"id":',
            res.int(0, 0),
            ',"name":',
            dumps(Value(String(res.text(0, 1)))),
            ',"price":',
            res.int(0, 2),
            "}",
        )
        var body = List[UInt8](json.as_bytes())
        # False means "not cached" (over the cache's caps); still served.
        _ = self.cache.put(self.key, body, TTL_MS)
        return Poll.ready(_item(body^, "MISS"))

    def release(mut self, reason: Int):
        pass  # dropping `call` returns or closes its connection


# shortcut: two windows serve the old row until TTL_MS runs out: a GET that
# missed and read the old row just before an UPDATE can put it back after the
# invalidate, and an UPDATE whose request ended before its result (client
# gone, deadline, lost connection) may still commit with no invalidate;
# upgrade to a per-key version check in the cache if a write must be seen at
# once.
struct WriteItem(Pending):
    """UPDATE the row; drop its cache entry only once the UPDATE succeeded.
    Every failure leaves the cache as it was."""

    var call: PgCall
    var cache: SharedCache
    var key: String

    def __init__(out self, var call: PgCall, cache: SharedCache, key: String):
        self.call = call^
        self.cache = cache.copy()
        self.key = key

    def poll(mut self, mut park: Park) raises -> Poll:
        var done = False
        var kind = 0
        try:
            done = self.call.poll(park)
        except e:
            kind = e.kind
        if kind != 0:
            # Rejected by the server (a constraint, say): an empty 500.
            return Poll.ready(_db_failure(kind))
        if not done:
            return self.call.wait()
        var res = self.call.take_result()
        if res.rows_affected() == 0:
            return Poll.ready(_status(404, "Not Found"))
        _ = self.cache.invalidate(self.key)  # only after the UPDATE succeeded
        return Poll.ready(_status(204, "No Content"))

    def release(mut self, reason: Int):
        pass  # dropping `call` returns or closes its connection


@fieldwise_init
struct DbGateway(Copyable, Handler):
    """Every worker gets a copy; ``pool`` and ``cache`` are handles, so
    all copies share one pool registry and one cache."""

    var pool: PgPool
    var select: PgStatement
    var update: PgStatement
    var cache: SharedCache

    def serve(self, req: Request) raises -> Response:
        if not req.url.startswith("/items/"):
            return _status(404, "Not Found")
        var id = _int4(req.url[byte=7:])
        if not id:
            return _status(400, "Bad Request")
        var key = String("item:", id.value())
        var params = PgParams()
        if req.method == "GET":
            var body = List[UInt8]()
            if self.cache.get(key, body):
                return _item(body^, "HIT")
            params.add(id.value())  # bound as $1, never spliced into SQL
            return defer(
                ReadItem(self.pool.call(self.select, params^), self.cache, key)
            )
        if req.method == "POST" or req.method == "PUT":
            # Validate before any cache or database work.
            var price = _price(req)
            if not price:
                return _status(400, "Bad Request")
            params.add(price.value())
            params.add(id.value())
            return defer(
                WriteItem(self.pool.call(self.update, params^), self.cache, key)
            )
        var resp = _status(405, "Method Not Allowed")
        resp.headers.set("Allow", "GET, POST, PUT")
        return resp^


# shortcut: no percent-decoding or query parameters; use a real URL parser
# when you need them.
def _config(url: String) raises -> PgConfig:
    """``postgres://USER:PASSWORD@HOST:PORT/DATABASE``, HOST a name, an
    IPv4 address or a bracketed IPv6 address. ``flare.pg`` takes no
    connection strings, so the example splits this one itself. The error
    never echoes the URL: it holds the password."""
    var rest: String
    if url.startswith("postgres://"):
        rest = String(url[byte=11:])
    elif url.startswith("postgresql://"):
        rest = String(url[byte=13:])
    else:
        raise Error("DATABASE_URL must start with postgres://")
    var at_opt = rest.rfind("@")
    var colon_opt = rest.find(":")
    var slash_opt = rest.find("/", at_opt.value() if at_opt else 0)
    if (
        not at_opt
        or not colon_opt
        or colon_opt.value() > at_opt.value()
        or not slash_opt
    ):
        raise Error(
            "DATABASE_URL must be postgres://USER:PASSWORD@HOST:PORT/DB"
        )
    var at = at_opt.value()
    var colon = colon_opt.value()
    var slash = slash_opt.value()
    var hostport = String(rest[byte = at + 1 : slash])
    var host: String
    var port_text: String
    if hostport.startswith("["):
        var close_opt = hostport.find("]:")
        if not close_opt:
            raise Error("DATABASE_URL: an IPv6 host is [ADDRESS]:PORT")
        var close = close_opt.value()
        host = String(hostport[byte=1:close])
        port_text = String(hostport[byte = close + 2 :])
    else:
        var c_opt = hostport.find(":")
        if not c_opt or Bool(hostport.find(":", c_opt.value() + 1)):
            raise Error("DATABASE_URL: the host must be HOST:PORT")
        var c = c_opt.value()
        host = String(hostport[byte=:c])
        port_text = String(hostport[byte = c + 1 :])
    var port = _int4(port_text)
    if not port or port.value() < 1 or port.value() > 65535:
        raise Error("DATABASE_URL: the port must be in [1, 65535]")
    # A host name is looked up off the worker for every new connection,
    # so a database that moves is found again without a restart.
    return PgConfig(
        host=host,
        port=UInt16(port.value()),
        user=String(rest[byte=:colon]),
        password=String(rest[byte = colon + 1 : at]),
        database=String(rest[byte = slash + 1 :]),
        max_connections=4,  # per worker: WORKERS x 4 backends at most
        # A server that asks for no password (pg_hba trust) is refused
        # unless this is set; see docs/features.md#passwordless-servers-allow_trust
        # for when that is safe.
        allow_trust=getenv("PG_ALLOW_TRUST") == "1",
        # Give idle backends back after a minute, and re-authenticate
        # every connection at least every 30 minutes (0 disables each).
        idle_timeout_ms=60_000,
        max_lifetime_ms=1_800_000,
    )


def _env_int(name: String, default: Int, lo: Int, hi: Int) raises -> Int:
    var v = _int4(getenv(name, String(default)))
    if not v or v.value() < lo or v.value() > hi:
        raise Error(String(name, " must be an integer in [", lo, ", ", hi, "]"))
    return v.value()


def main() raises:
    var url = getenv("DATABASE_URL")
    if url.byte_length() == 0:
        print("db_gateway: set DATABASE_URL to run it, for example")
        print(
            "  DATABASE_URL=postgres://postgres:secret@127.0.0.1:5432/postgres"
        )
        print("Database and seed SQL: docs/cookbook.md (Postgres gateway).")
        return
    var port = _env_int("PORT", 8080, 1, 65535)
    var workers = _env_int("WORKERS", 4, 1, 256)

    var pool = PgPool(_config(url))
    # Statements are registered before the pool is shared with a handler.
    var select = pool.prepare("SELECT id, name, price FROM items WHERE id = $1")
    var update = pool.prepare("UPDATE items SET price = $1 WHERE id = $2")
    var cache = SharedCache(max_entries=10_000, max_bytes=8 << 20)

    var srv = HttpServer.bind(SocketAddr.localhost(UInt16(port)))
    print("db_gateway: http://127.0.0.1:" + String(port), "workers:", workers)
    srv.serve(DbGateway(pool^, select, update, cache^), num_workers=workers)
