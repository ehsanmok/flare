"""Pool ledger: the accounting kernel of one worker's Postgres sub-pool.

Decides who holds each connection slot, who waits and in what order, and
when a fresh connection may be attempted. Sans-I/O: plain values in,
plain values out; the clock is an argument. The sockets, sessions and
wakers live in ``flare/pg/pool.mojo``, which routes every lease, return,
close, wait, expiry and handoff through here.

A slot is FREE, IDLE (holds a reusable connection) or LEASED to exactly
one call. Calls are named by ids the caller never reuses. What holds
after every method:

- ``open == idle + leased``, ``opened - closed == open``, ``open <= cap``;
- ``waiting > 0`` implies ``idle == 0`` and ``open == cap``;
- ``waiting <= max_waiters``;
- a lease ends once: ``finish`` by anyone but the slot's owner changes
  nothing;
- a slot goes IDLE only from a ``finish`` its owner called clean, and
  never when it was marked broken;
- a freed slot or connection goes to the oldest call still waiting;
- ``closed_idle + closed_lifetime <= closed``; ``take`` never leases an
  idle connection past ``idle_timeout_ms`` or ``max_lifetime_ms``, and
  after ``give_back`` a slot holds a reusable connection only if it was
  returned clean, unbroken and inside ``max_lifetime_ms``.
"""

comptime ACQ_QUEUED = -1
"""``acquire``: no slot; the call waits in the queue."""
comptime ACQ_REFUSED = -2
"""``acquire``: no slot and no wait (waiter cap, zero wait, or a new
connection would be needed inside the reconnect backoff window)."""

comptime OUT_NONE = 0
"""``finish``: the call goes on (it replaces a dead idle connection)."""
comptime OUT_OK = 1
comptime OUT_FAILED = 2

comptime SLOT_FREE = 0
comptime SLOT_IDLE = 1
comptime SLOT_LEASED = 2

comptime BACKOFF_FIRST_MS = 50
comptime BACKOFF_MAX_MS = 1000


struct PgPoolLedger(Movable):
    var cap: Int
    var max_waiters: Int
    var max_wait_ms: Int

    var slot_state: List[Int]
    var slot_owner: List[Int]
    """The call a LEASED slot belongs to, else -1."""
    var slot_live: List[Bool]
    """The slot holds an established connection that was returned
    clean (so a new lease may reuse it)."""
    var slot_broken: List[Bool]
    var wait_call: List[Int]
    """Waiting calls, oldest first."""
    var wait_deadline: List[Int]

    var retry_at: Int
    """No fresh connection is attempted before this time."""
    var backoff_ms: Int

    var open: Int
    var idle: Int
    var leased: Int
    var broken: Int
    var peak_open: Int
    var opened: Int
    var closed: Int
    var calls_ok: Int
    var calls_failed: Int

    var idle_timeout_ms: Int
    """0: idle connections never expire."""
    var max_lifetime_ms: Int
    """0: connections never expire by age."""
    var slot_born: List[Int]
    """When the slot was reserved for its connection."""
    var slot_idle_at: List[Int]
    """When the slot last went IDLE through ``give_back``."""
    var closed_idle: Int
    var closed_lifetime: Int

    def __init__(out self, cap: Int, max_waiters: Int, max_wait_ms: Int):
        self.cap = cap
        self.max_waiters = max_waiters
        self.max_wait_ms = max_wait_ms
        self.slot_state = List[Int](length=cap, fill=SLOT_FREE)
        self.slot_owner = List[Int](length=cap, fill=-1)
        self.slot_live = List[Bool](length=cap, fill=False)
        self.slot_broken = List[Bool](length=cap, fill=False)
        self.wait_call = List[Int]()
        self.wait_deadline = List[Int]()
        self.retry_at = 0
        self.backoff_ms = 0
        self.open = 0
        self.idle = 0
        self.leased = 0
        self.broken = 0
        self.peak_open = 0
        self.opened = 0
        self.closed = 0
        self.calls_ok = 0
        self.calls_failed = 0
        self.idle_timeout_ms = 0
        self.max_lifetime_ms = 0
        self.slot_born = List[Int](length=cap, fill=0)
        self.slot_idle_at = List[Int](length=cap, fill=0)
        self.closed_idle = 0
        self.closed_lifetime = 0

    def waiting(self) -> Int:
        return len(self.wait_call)

    def _find(self, state: Int) -> Int:
        # shortcut: scans the slots (cap <= 1024, default 4); keep free
        # and idle lists if a profile shows this scan.
        for s in range(self.cap):
            if self.slot_state[s] == state:
                return s
        return -1

    def _lease(mut self, slot: Int, call: Int):
        self.slot_state[slot] = SLOT_LEASED
        self.slot_owner[slot] = call
        self.leased += 1

    def _reserve(mut self, slot: Int, call: Int):
        """Lease a FREE slot: a connection will be opened in it."""
        self.slot_live[slot] = False
        self.open += 1
        self.opened += 1
        if self.open > self.peak_open:
            self.peak_open = self.open
        self._lease(slot, call)

    def acquire(mut self, call: Int, now: Int) -> Int:
        """A slot for ``call``: one with an idle connection, else a free
        one (``lease_live`` tells which), else ``ACQ_QUEUED`` or
        ``ACQ_REFUSED``."""
        var slot = self._find(SLOT_IDLE)
        if slot >= 0:
            self.idle -= 1
            self._lease(slot, call)
            return slot
        slot = self._find(SLOT_FREE)
        if slot >= 0:
            if now < self.retry_at:
                self.calls_failed += 1
                return ACQ_REFUSED
            self._reserve(slot, call)
            return slot
        if self.max_wait_ms <= 0 or len(self.wait_call) >= self.max_waiters:
            self.calls_failed += 1
            return ACQ_REFUSED
        self.wait_call.append(call)
        self.wait_deadline.append(now + self.max_wait_ms)
        return ACQ_QUEUED

    def owns(self, slot: Int, call: Int) -> Bool:
        return (
            slot >= 0
            and slot < self.cap
            and self.slot_state[slot] == SLOT_LEASED
            and self.slot_owner[slot] == call
        )

    def lease_live(self, slot: Int) -> Bool:
        """Whether the leased slot carries a reusable connection."""
        return self.slot_live[slot]

    def granted(self, call: Int) -> Int:
        """The slot leased to ``call`` (a waiter learns of a handoff
        here), or -1."""
        for s in range(self.cap):
            if self.slot_state[s] == SLOT_LEASED and self.slot_owner[s] == call:
                return s
        return -1

    def is_waiting(self, call: Int) -> Bool:
        for i in range(len(self.wait_call)):
            if self.wait_call[i] == call:
                return True
        return False

    def mark_broken(mut self, slot: Int, call: Int):
        """The owner saw the connection break: it can no longer be
        returned clean."""
        if self.owns(slot, call) and not self.slot_broken[slot]:
            self.slot_broken[slot] = True
            self.broken += 1

    def finish(
        mut self, slot: Int, call: Int, clean: Bool, outcome: Int
    ) -> Int:
        """End the lease ``call`` holds on ``slot``. ``clean``: the
        connection is established, idle and outside any transaction, so
        it is kept; otherwise it is closed and the slot freed.

        Returns the waiting call that the connection (or the freed slot)
        was handed to, for the caller to wake, or -1. A call that does
        not own the slot changes nothing and gets -1.
        """
        if not self.owns(slot, call):
            return -1
        if outcome == OUT_OK:
            self.calls_ok += 1
        elif outcome == OUT_FAILED:
            self.calls_failed += 1
        var keep = clean and not self.slot_broken[slot]
        if self.slot_broken[slot]:
            self.slot_broken[slot] = False
            self.broken -= 1
        self.slot_owner[slot] = -1
        self.leased -= 1
        self.slot_live[slot] = keep
        if not keep:
            self.slot_state[slot] = SLOT_FREE
            self.open -= 1
            self.closed += 1
        if len(self.wait_call) > 0:
            # shortcut: pop(0) shifts the queue (<= max_waiters); use a
            # ring if a profile shows it.
            var next = self.wait_call.pop(0)
            _ = self.wait_deadline.pop(0)
            if keep:
                self._lease(slot, next)
            else:
                self._reserve(slot, next)
            return next
        if keep:
            self.slot_state[slot] = SLOT_IDLE
            self.idle += 1
        return -1

    def leave(mut self, call: Int) -> Bool:
        """``call`` stops waiting (it was released). False when it was
        not in the queue."""
        for i in range(len(self.wait_call)):
            if self.wait_call[i] == call:
                _ = self.wait_call.pop(i)
                _ = self.wait_deadline.pop(i)
                self.calls_failed += 1
                return True
        return False

    def expire(mut self, now: Int, mut expired: List[Int]):
        """Remove every waiter whose deadline has passed and append it to
        ``expired``. Deadlines are in queue order, so these are a prefix."""
        while len(self.wait_call) > 0 and self.wait_deadline[0] <= now:
            expired.append(self.wait_call.pop(0))
            _ = self.wait_deadline.pop(0)
            self.calls_failed += 1

    def next_deadline(self) -> Int:
        """The oldest waiter's deadline, or -1 with an empty queue."""
        return self.wait_deadline[0] if len(self.wait_deadline) > 0 else -1

    def may_connect(self, now: Int) -> Bool:
        return now >= self.retry_at

    def connect_failed(mut self, now: Int):
        """A connection attempt failed before it was ready, for a
        transport cause: back off, doubling up to one second."""
        if self.backoff_ms == 0:
            self.backoff_ms = BACKOFF_FIRST_MS
        elif self.backoff_ms < BACKOFF_MAX_MS:
            self.backoff_ms = min(self.backoff_ms * 2, BACKOFF_MAX_MS)
        self.retry_at = now + self.backoff_ms

    def connect_ok(mut self):
        self.backoff_ms = 0
        self.retry_at = 0

    # ── Idle timeout and max lifetime ──────────────────────────────────────

    def set_retire(mut self, idle_timeout_ms: Int, max_lifetime_ms: Int):
        self.idle_timeout_ms = idle_timeout_ms
        self.max_lifetime_ms = max_lifetime_ms

    def _life_due(self, slot: Int, now: Int) -> Bool:
        return (
            self.max_lifetime_ms > 0
            and now - self.slot_born[slot] >= self.max_lifetime_ms
        )

    def reap(mut self, now: Int, mut retired: List[Int]):
        """Free every IDLE slot past ``max_lifetime_ms`` (counted in
        ``closed_lifetime``) or else past ``idle_timeout_ms``
        (``closed_idle``) and append it to ``retired``: the caller closes
        those connections. A LEASED slot is never touched."""
        if self.idle == 0 or (
            self.idle_timeout_ms <= 0 and self.max_lifetime_ms <= 0
        ):
            return
        for s in range(self.cap):
            if self.slot_state[s] != SLOT_IDLE:
                continue
            if self._life_due(s, now):
                self.closed_lifetime += 1
            elif (
                self.idle_timeout_ms > 0
                and now - self.slot_idle_at[s] >= self.idle_timeout_ms
            ):
                self.closed_idle += 1
            else:
                continue
            self.slot_state[s] = SLOT_FREE
            self.slot_live[s] = False
            self.idle -= 1
            self.open -= 1
            self.closed += 1
            retired.append(s)

    def take(mut self, call: Int, now: Int, mut retired: List[Int]) -> Int:
        """``reap``, then ``acquire``: an expired idle connection is never
        leased. A freshly reserved slot is stamped born at ``now``."""
        self.reap(now, retired)
        var r = self.acquire(call, now)
        if r >= 0 and not self.slot_live[r]:
            self.slot_born[r] = now
        return r

    def give_back(
        mut self, slot: Int, call: Int, clean: Bool, outcome: Int, now: Int
    ) -> Int:
        """``finish``, but a clean connection past ``max_lifetime_ms`` is
        not kept (counted in ``closed_lifetime``; the caller closes it
        with Terminate). Afterwards ``lease_live(slot)`` says whether the
        connection was kept. A call that does not own the slot changes
        nothing and gets -1."""
        if not self.owns(slot, call):
            return -1
        var retire = (
            clean and not self.slot_broken[slot] and self._life_due(slot, now)
        )
        if retire:
            self.closed_lifetime += 1
        var next = self.finish(slot, call, clean and not retire, outcome)
        if self.slot_state[slot] == SLOT_IDLE:
            self.slot_idle_at[slot] = now
        elif self.slot_state[slot] == SLOT_LEASED and not self.slot_live[slot]:
            self.slot_born[slot] = now
        return next
