"""Example - a cache shared across instances: deferred handlers + Redis.

Every instance of this server talks to the same Redis, so a value written
or deleted through one is seen by all of them:

- ``PUT /cache/{key}?ttl_ms=N`` stores the body for ``N`` milliseconds
  (``SET key value PX N``) and answers 204;
- ``GET /cache/{key}`` answers the value, or 404 once it expired or was
  deleted;
- ``DELETE /cache/{key}`` answers 204, or 404 when there was nothing to
  delete.

Each request is deferred: the worker keeps serving others while Redis
answers. A Redis that is down, slow or saying something unexpected turns
into a bodiless 503 or 502, never into its own text.

Start a Redis:

    docker run -d --name flare-redis -p 127.0.0.1:6379:6379 redis:7-alpine

Run two instances and watch them share it:
    REDIS_ADDR=127.0.0.1:6379 PORT=8080 pixi run example-redis-cache
    REDIS_ADDR=127.0.0.1:6379 PORT=8081 pixi run example-redis-cache
    curl -i -X PUT -d hello 'http://127.0.0.1:8080/cache/k?ttl_ms=60000'
    curl -i http://127.0.0.1:8081/cache/k           # 200 hello
    curl -i -X DELETE http://127.0.0.1:8080/cache/k
    curl -i http://127.0.0.1:8081/cache/k           # 404

Environment: ``REDIS_ADDR`` (``ip:port``; unset: print a hint and exit),
``REDIS_USER`` and ``REDIS_PASSWORD`` (AUTH; without TLS they cross the
network in clear), ``PORT`` (8080) and ``WORKERS`` (4).
"""

from std.os import getenv

from flare.http import HttpServer, Request, Response, Router
from flare.http import bad_request, not_found, ok
from flare.http.deferred import Park, Pending, Poll, defer
from flare.http.handler import Handler
from flare.net import SocketAddr
from flare.redis import RedisCall, RedisConfig, RedisErrorKind, RedisPool

comptime MAX_VALUE = 64 * 1024
comptime OP_GET = 0
comptime OP_SET = 1
comptime OP_DEL = 2


def _number(s: String, lo: Int, hi: Int) -> Optional[Int]:
    """Digits only, within ``[lo, hi]``."""
    var b = s.as_bytes()
    if len(b) == 0 or len(b) > 12:
        return None
    var v = 0
    for c in b:
        if c < UInt8(ord("0")) or c > UInt8(ord("9")):
            return None
        v = v * 10 + Int(c - UInt8(ord("0")))
    if v < lo or v > hi:
        return None
    return v


def _empty(status: Int, reason: String) -> Response:
    return Response(status=status, reason=reason)


struct CacheOp(Pending):
    """One GET, SET or DEL. Owns its ``RedisCall`` and borrows nothing
    from the request."""

    var call: RedisCall
    var op: Int

    def __init__(out self, var call: RedisCall, op: Int):
        self.call = call^
        self.op = op

    def poll(mut self, mut park: Park) raises -> Poll:
        var done = False
        var kind = 0
        try:
            done = self.call.poll(park)
        except e:
            kind = e.kind
            print(
                "redis_cache:", e
            )  # the log gets the reason, the peer does not
        if kind == RedisErrorKind.PROTOCOL:
            return Poll.ready(_empty(502, "Bad Gateway"))
        if kind != 0:
            return Poll.ready(_empty(503, "Service Unavailable"))
        if not done:
            return self.call.wait()
        var reply = self.call.take_reply()
        if self.op == OP_SET:
            return Poll.ready(_empty(204, "No Content"))
        if self.op == OP_DEL:
            if reply.deleted() == 0:
                return Poll.ready(not_found())
            return Poll.ready(_empty(204, "No Content"))
        if reply.is_nil():
            return Poll.ready(not_found())
        return Poll.ready(ok(String(reply.text())))

    def release(mut self, reason: Int):
        pass  # dropping `call` returns or closes its connection, once


@fieldwise_init
struct Cache(Copyable, Handler):
    var pool: RedisPool

    def serve(self, req: Request) raises -> Response:
        var key = req.param("key")
        if key.byte_length() == 0 or key.byte_length() > 256:
            return bad_request()
        if req.method == "GET":
            return defer(CacheOp(self.pool.get(key), OP_GET))
        if req.method == "DELETE":
            return defer(CacheOp(self.pool.delete(key), OP_DEL))
        # Rejected before any Redis work: a missing or silly TTL, a big body.
        var ttl = _number(req.query_param("ttl_ms"), 1, 86_400_000)
        if not ttl or len(req.body) > MAX_VALUE:
            return bad_request()
        return defer(
            CacheOp(self.pool.set(key, req.body, px_ms=ttl.value()), OP_SET)
        )


def main() raises:
    var addr = getenv("REDIS_ADDR")
    if addr.byte_length() == 0:
        print("redis_cache: set REDIS_ADDR to run it, for example")
        print("  REDIS_ADDR=127.0.0.1:6379")
        print(
            "Start a Redis with: docker run -p 127.0.0.1:6379:6379"
            " redis:7-alpine"
        )
        return
    var port = _number(getenv("PORT", "8080"), 1, 65535)
    var workers = _number(getenv("WORKERS", "4"), 1, 256)
    if not port or not workers:
        raise Error("redis_cache: PORT or WORKERS is not a number in range")

    # One pool; each worker gets its own capped set of connections.
    var pool = RedisPool(
        RedisConfig(
            addr=SocketAddr.parse(addr),
            user=getenv("REDIS_USER"),
            password=getenv("REDIS_PASSWORD"),
            max_connections=4,
            max_reply_bytes=MAX_VALUE,
        )
    )
    var router = Router()
    router.get("/cache/:key", Cache(pool.copy()))
    router.put("/cache/:key", Cache(pool.copy()))
    router.delete("/cache/:key", Cache(pool^))

    var srv = HttpServer.bind(SocketAddr.localhost(UInt16(port.value())))
    print(
        "redis_cache: http://127.0.0.1:" + String(port.value()),
        "workers:",
        workers.value(),
    )
    srv.serve(router^, num_workers=workers.value())
