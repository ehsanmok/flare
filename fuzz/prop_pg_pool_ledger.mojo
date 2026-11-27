"""Property test: ``PgPoolLedger`` under random event sequences.

Each input byte pair is one event: acquire, finish (clean or not), a
stale finish, leave, a clock advance with expiry, mark-broken, or a
connect failure / success. A small model in the harness tracks who holds
which slot and the FIFO of waiters. After every event:

1. ``open == idle + leased``, ``opened - closed == open``, ``open <=
   cap``, ``waiting <= max_waiters``, and with waiters there is no idle
   connection and no free slot.
2. The call a ``finish`` hands off to is the oldest waiter; waiters that
   left or expired never get a lease.
3. A lease ends once: a second or foreign ``finish`` changes nothing.
4. A connection marked broken is never kept, and a refused ``acquire``
   reserves nothing.
5. Every acquire is counted once in ``calls_ok + calls_failed`` when it
   ends.

Run:
    pixi run -e fuzz prop-pg-pool-ledger
"""

from mozz import fuzz, FuzzConfig

from flare.pg._pool_ledger import (
    ACQ_QUEUED,
    ACQ_REFUSED,
    OUT_FAILED,
    OUT_OK,
    PgPoolLedger,
)


def _check(
    l: PgPoolLedger, held: List[Int], queue: List[Int], ended: Int
) raises:
    if l.open != l.idle + l.leased or l.opened - l.closed != l.open:
        raise Error("conservation broken")
    if l.open > l.cap or l.peak_open > l.cap:
        raise Error("over the cap")
    if l.waiting() != len(queue) or l.waiting() > l.max_waiters:
        raise Error("waiter count")
    if l.waiting() > 0 and (l.idle != 0 or l.open != l.cap):
        raise Error("idle connection or free slot while calls wait")
    if l.leased != len(held) // 2:
        raise Error("leased differs from the model")
    for i in range(0, len(held), 2):
        if l.granted(held[i]) != held[i + 1]:
            raise Error("a lease moved")
    for i in range(len(queue)):
        if not l.is_waiting(queue[i]) or l.granted(queue[i]) >= 0:
            raise Error("a waiter is not waiting")
    if l.calls_ok + l.calls_failed != ended:
        raise Error("a call was counted twice or not at all")
    if l.broken < 0 or l.broken > l.leased:
        raise Error("broken gauge")


def target(data: List[UInt8]) raises:
    if len(data) < 4:
        return
    var cap = 1 + Int(data[0]) % 4
    var max_waiters = Int(data[1]) % 5
    var max_wait = Int(data[2]) % 3 * 40
    var l = PgPoolLedger(cap, max_waiters, max_wait)
    var held = List[Int]()  # (call, slot) pairs
    var queue = List[Int]()  # waiting calls, oldest first
    var deadline = List[Int]()
    var broken = List[Int]()  # calls that marked their slot broken
    var now = 0
    var next_call = 1
    var ended = 0
    var i = 3
    while i + 1 < len(data):
        var op = Int(data[i]) % 8
        var arg = Int(data[i + 1])
        i += 2
        if op <= 1:
            var call = next_call
            next_call += 1
            var full = l.open == l.cap and l.idle == 0
            var opened = l.opened
            var r = l.acquire(call, now)
            if r == ACQ_REFUSED:
                ended += 1
                if l.opened != opened:
                    raise Error("a refused acquire reserved a slot")
                if not full and l.may_connect(now):
                    raise Error("refused with a slot available")
            elif r == ACQ_QUEUED:
                if not full:
                    raise Error("queued with a slot available")
                queue.append(call)
                deadline.append(now + max_wait)
            else:
                for k in range(1, len(held), 2):
                    if held[k] == r:
                        raise Error("one slot leased twice")
                held.append(call)
                held.append(r)
        elif op <= 3 and len(held) > 0:
            var k = 2 * (arg % (len(held) // 2))
            var call = held[k]
            var slot = held[k + 1]
            var clean = op == 2 and l.lease_live(slot) or (arg & 64) != 0
            var was_broken = call in broken
            var idle = l.idle
            var woken = l.finish(
                slot, call, clean, OUT_OK if clean else OUT_FAILED
            )
            ended += 1
            _ = held.pop(k + 1)
            _ = held.pop(k)
            if len(queue) > 0:
                if woken != queue[0]:
                    raise Error("handoff skipped the oldest waiter")
                _ = queue.pop(0)
                _ = deadline.pop(0)
                held.append(woken)
                held.append(slot)
                if l.lease_live(slot) != (clean and not was_broken):
                    raise Error("wrong connection state handed off")
            else:
                if woken != -1:
                    raise Error("handoff with nobody waiting")
                if (l.idle == idle + 1) != (clean and not was_broken):
                    raise Error("idle only from a clean, unbroken finish")
            # exactly once: neither the old owner nor a stranger can end it
            var before = l.closed + l.idle + l.calls_ok + l.calls_failed
            if l.finish(slot, call, False, OUT_FAILED) != -1:
                raise Error("second finish handed off")
            if l.finish(slot, next_call + 1000, True, OUT_OK) != -1:
                raise Error("foreign finish handed off")
            if l.closed + l.idle + l.calls_ok + l.calls_failed != before:
                raise Error("a lease ended twice")
        elif op == 4 and len(queue) > 0:
            var k = arg % len(queue)
            var call = queue.pop(k)
            _ = deadline.pop(k)
            if not l.leave(call) or l.leave(call):
                raise Error("leave is not exactly once")
            ended += 1
        elif op == 5:
            now += arg
            var out = List[Int]()
            l.expire(now, out)
            var n = 0
            while n < len(queue) and deadline[n] <= now:
                n += 1
            if len(out) != n:
                raise Error("wrong set of expired waiters")
            for _ in range(n):
                if out[0] != queue[0]:
                    raise Error("expiry out of order")
                _ = out.pop(0)
                _ = queue.pop(0)
                _ = deadline.pop(0)
                ended += 1
        elif op == 6 and len(held) > 0:
            var k = 2 * (arg % (len(held) // 2))
            l.mark_broken(held[k + 1], held[k])
            if held[k] not in broken:
                broken.append(held[k])
        elif op == 7:
            if (arg & 1) != 0:
                l.connect_failed(now)
                if l.may_connect(now) or not l.may_connect(now + 1000):
                    raise Error("backoff window out of bounds")
            else:
                l.connect_ok()
                if not l.may_connect(now):
                    raise Error("backoff not reset")
        _check(l, held, queue, ended)


def main() raises:
    print("[mozz] property: PgPoolLedger invariants...")
    var seeds = List[List[UInt8]]()
    var handoff: List[UInt8] = [0, 2, 1, 0, 0, 0, 0, 0, 0, 2, 0]
    seeds.append(handoff^)
    var mixed = List[UInt8]()
    for k in range(120):
        mixed.append(UInt8((k * 29 + 3) % 256))
    seeds.append(mixed^)
    fuzz(
        target,
        FuzzConfig(
            max_runs=100_000,
            seed=0,
            verbose=True,
            crash_dir=".mozz_crashes/pg_pool_ledger",
            corpus_dir="fuzz/corpus/pg_pool_ledger",
            max_input_len=256,
        ),
        seeds,
    )
