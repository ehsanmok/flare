"""Park ledger: the accounting kernel for deferred responses.

A request whose handler returned ``defer(p)`` is *parked* on a worker
until its ``Pending`` completes or the request is released (peer close,
deadline, drain, error). This file decides, for one worker, who holds a
park slot and when it ends. It is sans-I/O: plain values in, plain
values out. The fds, timers, boxes and responses live in
``flare/http/_reactor/park.mojo``, which calls it for every admit,
terminal and wake on the h1, h2 and h3 paths.

What it guarantees (proved for the Lean model in
``formal/Flare/Kernels/ParkLedger.lean``):

- a ``(slot, generation)`` gets at most one terminal event; a later
  terminal or wake for it changes nothing but ``stale_wakes``;
- ``parked <= max_per_worker`` and, per connection, the live count is
  ``<= max_per_conn``;
- ``admitted == completed + released_* + parked``;
- an admit at a limit only increments ``rejected``.
"""

comptime PARK_REJECT: Int = -1
"""``admit`` result when a limit refuses the request."""

comptime PARK_END_COMPLETED: Int = 0
comptime PARK_END_PEER: Int = 1
comptime PARK_END_TIMEOUT: Int = 2
comptime PARK_END_SHUTDOWN: Int = 3
comptime PARK_END_ERROR: Int = 4
"""Terminal reasons; the values of ``CancelReason`` (``NONE`` ..
``REJECTED``)."""


struct ParkLedger(Movable):
    """Slots, generations and counters for one worker's parked requests."""

    var max_per_worker: Int
    var max_per_conn: Int
    var owner: Int
    """Thread id of the owning worker (data only; ``Waker`` checks it)."""
    var ctl: Int
    """Address of the server's shared counter block (data only; a
    ``Waker`` reports a stale wake there), or 0."""

    var live: List[Bool]
    var gen: List[Int]
    """Bumped on every admit, so a handle from an earlier tenant of the
    slot never matches."""
    var conn: List[Int]
    var queued: List[Bool]
    """The slot is on ``ready`` for its current generation (wakes
    coalesce)."""
    var free: List[Int]
    var per_conn: Dict[Int, Int]
    var ready: List[Int]
    var ready_gen: List[Int]

    var parked: Int
    var admitted: Int
    var completed: Int
    var released_peer: Int
    var released_timeout: Int
    var released_shutdown: Int
    var released_error: Int
    var rejected: Int
    var stale_wakes: Int

    def __init__(out self, max_per_worker: Int, max_per_conn: Int):
        self.max_per_worker = max_per_worker
        self.max_per_conn = max_per_conn
        self.owner = 0
        self.ctl = 0
        self.live = List[Bool]()
        self.gen = List[Int]()
        self.conn = List[Int]()
        self.queued = List[Bool]()
        self.free = List[Int]()
        self.per_conn = Dict[Int, Int]()
        self.ready = List[Int]()
        self.ready_gen = List[Int]()
        self.parked = 0
        self.admitted = 0
        self.completed = 0
        self.released_peer = 0
        self.released_timeout = 0
        self.released_shutdown = 0
        self.released_error = 0
        self.rejected = 0
        self.stale_wakes = 0

    def is_live(self, slot: Int, gen: Int) -> Bool:
        return (
            slot >= 0
            and slot < len(self.live)
            and self.live[slot]
            and self.gen[slot] == gen
        )

    def admit(mut self, conn: Int) -> Int:
        """Give ``conn`` a slot and queue its first poll; ``PARK_REJECT``
        at either limit (nothing but ``rejected`` changes)."""
        var held = self.per_conn.get(conn, 0)
        if self.parked >= self.max_per_worker or held >= self.max_per_conn:
            self.rejected += 1
            return PARK_REJECT
        var slot: Int
        if len(self.free) > 0:
            slot = self.free.pop()
        else:
            slot = len(self.live)
            self.live.append(False)
            self.gen.append(0)
            self.conn.append(0)
            self.queued.append(False)
        self.live[slot] = True
        self.gen[slot] += 1
        self.conn[slot] = conn
        self.queued[slot] = True
        self.ready.append(slot)
        self.ready_gen.append(self.gen[slot])
        self.per_conn[conn] = held + 1
        self.parked += 1
        self.admitted += 1
        return slot

    def finish(mut self, slot: Int, gen: Int, reason: Int) -> Bool:
        """The one terminal event of ``(slot, gen)``. False, and no
        change, when it already ended."""
        if not self.is_live(slot, gen):
            return False
        self._end(slot, reason)
        return True

    def _end(mut self, slot: Int, reason: Int):
        var c = self.conn[slot]
        self.live[slot] = False
        self.queued[slot] = False
        var held = self.per_conn.get(c, 0)
        if held <= 1:
            try:
                _ = self.per_conn.pop(c)
            except:
                pass
        else:
            self.per_conn[c] = held - 1
        self.parked -= 1
        self.free.append(slot)
        if reason == PARK_END_COMPLETED:
            self.completed += 1
        elif reason == PARK_END_PEER:
            self.released_peer += 1
        elif reason == PARK_END_TIMEOUT:
            self.released_timeout += 1
        elif reason == PARK_END_SHUTDOWN:
            self.released_shutdown += 1
        else:
            self.released_error += 1

    def mark_ready(mut self, slot: Int, gen: Int) -> Bool:
        """Queue a poll of a live ``(slot, gen)``; repeated calls before
        the poll coalesce. False when it is not live."""
        if not self.is_live(slot, gen):
            return False
        if not self.queued[slot]:
            self.queued[slot] = True
            self.ready.append(slot)
            self.ready_gen.append(gen)
        return True

    def wake(mut self, slot: Int, gen: Int) -> Bool:
        """``mark_ready`` for a ``Waker``: a stale handle is counted."""
        if self.mark_ready(slot, gen):
            return True
        self.stale_wakes += 1
        return False

    def take_ready(mut self, mut slots: List[Int], mut gens: List[Int]):
        """Move the queue out; wakes issued from here on wait for the
        next take."""
        swap(slots, self.ready)
        swap(gens, self.ready_gen)
        self.ready.clear()
        self.ready_gen.clear()

    def begin_poll(mut self, slot: Int, gen: Int) -> Bool:
        """Whether a taken queue entry is still due; clears the queued
        mark so a wake during the poll queues another one."""
        if not self.is_live(slot, gen) or not self.queued[slot]:
            return False
        self.queued[slot] = False
        return True

    def close_conn(mut self, conn: Int) -> List[Int]:
        """End every slot of ``conn`` as peer-closed; returns them."""
        var out = List[Int]()
        if conn not in self.per_conn:
            return out^
        # shortcut: scans every slot once per closing connection that
        # still holds parked requests; keep a per-connection slot list if
        # a profile shows this scan.
        for slot in range(len(self.live)):
            if self.live[slot] and self.conn[slot] == conn:
                self._end(slot, PARK_END_PEER)
                out.append(slot)
        return out^

    def drain_deadline(mut self) -> List[Int]:
        """End every live slot as shut down; returns them."""
        var out = List[Int]()
        for slot in range(len(self.live)):
            if self.live[slot]:
                self._end(slot, PARK_END_SHUTDOWN)
                out.append(slot)
        return out^
