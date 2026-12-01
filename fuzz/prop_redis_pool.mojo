"""Property test: one Redis sub-pool under random events, without sockets.

Drives the driver's own ``_SubPool.end``, ``_SubPool.sweep`` and
``_abandon`` (the paths a finished, failed, cancelled or drained call
takes) against a small model of who holds which slot, who waits and who
was handed a connection but not polled yet. Each input byte pair is one
event: a new call, a poll of a handed-off call, a clean or unclean end, a
drop while leased, queued or handed off, a clock advance with a sweep, or
a broken connection. After every event:

1. The ledger invariants: ``open == idle + leased``, ``opened - closed
   == open``, ``open <= cap``, ``waiting <= max_waiters``, and no idle
   connection while calls wait.
2. Slot and connection agree: an idle slot holds a connection at rest
   with empty buffers, a free slot holds none, and a connection that was
   in flight when its call was dropped is closed, never kept.
3. A lease ends once: ending or dropping the same call again changes
   nothing, and never touches the connection of the next owner.
4. Every call is counted once in ``calls_ok + calls_failed``.

Run:
    pixi run -e fuzz prop-redis-pool
"""

from mozz import fuzz, FuzzConfig

from flare.pg._pool_ledger import (
    ACQ_QUEUED,
    ACQ_REFUSED,
    OUT_FAILED,
    OUT_OK,
    SLOT_FREE,
    SLOT_IDLE,
    SLOT_LEASED,
)
from flare.redis.pool import (
    _C_CLOSED,
    _C_CMD,
    _C_READY,
    _RedisConn,
    _S_ACTIVE,
    _S_QUEUED,
    _SubPool,
    _abandon,
    _sub,
)
from flare.runtime import Pool


def _fingerprint(sub: Int) -> Int:
    """Changes whenever the ledger or a connection's stage does."""
    var sp = _sub(sub)
    var l = Pointer(to=sp[].ledger)
    var h = (
        l[].open
        + 7 * l[].idle
        + 31 * l[].leased
        + 127 * l[].closed
        + 8191 * l[].opened
        + 131071 * l[].calls_ok
        + 524287 * l[].calls_failed
        + 2147483 * l[].waiting()
        + 86028121 * l[].broken
    )
    for s in range(len(sp[].conns)):
        h = h * 1000003 + sp[].conns[s].stage + 16 * l[].slot_owner[s]
    return h


def _check(
    sub: Int,
    active: List[Int],
    granted: List[Int],
    queue: List[Int],
    ended: Int,
) raises:
    var sp = _sub(sub)
    var l = Pointer(to=sp[].ledger)
    if l[].open != l[].idle + l[].leased or l[].opened - l[].closed != l[].open:
        raise Error("conservation broken")
    if l[].open > l[].cap or l[].peak_open > l[].cap:
        raise Error("over the cap")
    if l[].waiting() != len(queue) or l[].waiting() > l[].max_waiters:
        raise Error("waiter count")
    if l[].waiting() > 0 and l[].idle != 0:
        raise Error("idle connection while calls wait")
    if l[].leased != len(active) // 2 + len(granted):
        raise Error("leased differs from the model")
    if l[].calls_ok + l[].calls_failed != ended:
        raise Error("a call was counted twice or not at all")
    if l[].broken != 0:
        raise Error("a broken mark outlived its lease")
    for i in range(0, len(active), 2):
        if l[].granted(active[i]) != active[i + 1]:
            raise Error("a lease moved")
        if sp[].conns[active[i + 1]].stage != _C_CMD:
            raise Error("a leased connection changed under its call")
    for i in range(len(queue)):
        if not l[].is_waiting(queue[i]) or l[].granted(queue[i]) >= 0:
            raise Error("a waiter is not waiting")
    for s in range(len(sp[].conns)):
        var stage = sp[].conns[s].stage
        var state = l[].slot_state[s]
        if state == SLOT_FREE and stage != _C_CLOSED:
            raise Error("a free slot holds a connection")
        if state == SLOT_IDLE:
            if stage != _C_READY:
                raise Error("an idle slot holds no connection at rest")
            if len(sp[].conns[s].rbuf) != 0 or len(sp[].conns[s].wbuf) != 0:
                raise Error("an idle connection kept bytes of a call")
    for i in range(len(granted)):
        var s = l[].granted(granted[i])
        if s < 0:
            raise Error("a handoff was lost")
        var want = _C_READY if l[].lease_live(s) else _C_CLOSED
        if sp[].conns[s].stage != want:
            raise Error("a handed-off slot and its connection disagree")


def _adopt(sub: Int, slot: Int) raises:
    """What ``RedisCall._adopt`` and the first write do, without a
    socket: the connection is now mid-command, with bytes in flight."""
    var sp = _sub(sub)
    while len(sp[].conns) <= slot:
        sp[].conns.append(_RedisConn())
    var want = _C_READY if sp[].ledger.lease_live(slot) else _C_CLOSED
    if sp[].conns[slot].stage != want:
        raise Error("a leased slot and its connection disagree")
    sp[].conns[slot].stage = _C_CMD
    sp[].conns[slot].rbuf.append(UInt8(36))
    sp[].conns[slot].wbuf.append(UInt8(42))


def _run(sub: Int, data: List[UInt8]) raises:
    var sp = _sub(sub)
    var active = List[Int]()  # (call, slot) pairs
    var granted = List[Int]()  # handed a slot, not polled yet
    var queue = List[Int]()  # waiting calls, oldest first
    var now = 0
    var ended = 0
    var i = 3
    while i + 1 < len(data):
        var op = Int(data[i]) % 8
        var arg = Int(data[i + 1])
        i += 2
        var idle = sp[].ledger.idle
        var handoff = queue[0] if len(queue) > 0 else -1
        if op <= 1:
            var call = sp[].next_call
            sp[].next_call += 1
            var r = sp[].ledger.acquire(call, now)
            if r == ACQ_REFUSED:
                ended += 1
            elif r == ACQ_QUEUED:
                queue.append(call)
            else:
                _adopt(sub, r)
                active.append(call)
                active.append(r)
        elif op == 2 and len(granted) > 0:
            # the handed-off call is polled
            var call = granted.pop(arg % len(granted))
            var slot = sp[].ledger.granted(call)
            _adopt(sub, slot)
            active.append(call)
            active.append(slot)
        elif op <= 5 and len(active) > 0:
            var k = 2 * (arg % (len(active) // 2))
            var call = active[k]
            var slot = active[k + 1]
            _ = active.pop(k + 1)
            _ = active.pop(k)
            var clean = op == 3
            if op == 3:
                sp[].end(slot, call, True, OUT_OK)
            elif op == 4:
                if (arg & 64) != 0:
                    sp[].ledger.mark_broken(slot, call)
                sp[].end(slot, call, False, OUT_FAILED)
            else:
                _abandon(sub, _S_ACTIVE, slot, call)
            ended += 1
            if handoff >= 0:
                _ = queue.pop(0)
                granted.append(handoff)
                if sp[].ledger.granted(handoff) != slot:
                    raise Error("the freed slot skipped the oldest waiter")
                if sp[].ledger.lease_live(slot) != clean:
                    raise Error("wrong connection state handed off")
            elif (sp[].ledger.idle == idle + 1) != clean:
                raise Error("idle only from a clean end")
            # exactly once: the same call can neither end nor drop it again
            var before = _fingerprint(sub)
            sp[].end(slot, call, True, OUT_OK)
            sp[].end(slot, call, False, OUT_FAILED)
            _abandon(sub, _S_ACTIVE, slot, call)
            _abandon(sub, _S_QUEUED, -1, call)
            if _fingerprint(sub) != before:
                raise Error("a lease ended twice")
        elif op == 6 and len(queue) + len(granted) > 0:
            # a call is dropped while queued, or handed off but not polled
            var n = arg % (len(queue) + len(granted))
            if n < len(queue):
                var call = queue.pop(n)
                _abandon(sub, _S_QUEUED, -1, call)
                if sp[].ledger.is_waiting(call):
                    raise Error("a dropped waiter still waits")
            else:
                var call = granted.pop(n - len(queue))
                var slot = sp[].ledger.granted(call)
                var live = sp[].ledger.lease_live(slot)
                _abandon(sub, _S_QUEUED, -1, call)
                if sp[].ledger.granted(call) >= 0:
                    raise Error("a dropped handoff still holds its slot")
                if handoff >= 0:
                    _ = queue.pop(0)
                    granted.append(handoff)
                    if sp[].ledger.granted(handoff) != slot:
                        raise Error("the slot skipped the oldest waiter")
                elif (sp[].ledger.idle == idle + 1) != live:
                    raise Error("an unused live connection was not kept")
            ended += 1
        elif op == 7:
            now += arg
            sp[].sweep(now, 0)
            while len(queue) > 0 and not sp[].ledger.is_waiting(queue[0]):
                _ = queue.pop(0)
                ended += 1
            if len(queue) != sp[].ledger.waiting():
                raise Error("expiry out of order")
        _check(sub, active, granted, queue, ended)


def target(data: List[UInt8]) raises:
    if len(data) < 4:
        return
    var sub = Pool[_SubPool].alloc_move(
        _SubPool(1 + Int(data[0]) % 4, Int(data[1]) % 5, Int(data[2]) % 3 * 40)
    )
    try:
        _run(sub, data)
    finally:
        Pool[_SubPool].free(sub)


def main() raises:
    print("[mozz] property: Redis sub-pool invariants...")
    var seeds = List[List[UInt8]]()
    var handoff: List[UInt8] = [0, 2, 1, 0, 0, 0, 0, 0, 0, 3, 0, 6, 0, 2, 0]
    seeds.append(handoff^)
    var mixed = List[UInt8]()
    for k in range(160):
        mixed.append(UInt8((k * 29 + 3) % 256))
    seeds.append(mixed^)
    fuzz(
        target,
        FuzzConfig(
            max_runs=50_000,
            seed=0,
            verbose=True,
            crash_dir=".mozz_crashes/redis_pool",
            corpus_dir="fuzz/corpus/redis_pool",
            max_input_len=256,
        ),
        seeds,
    )
