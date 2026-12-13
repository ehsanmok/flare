"""Cross-worker connection handoff."""

from std.collections import Optional
from std.ffi import external_call
from std.memory import Layout, Pointer, alloc
from std.os import getenv


# ── Pthread mutex helpers (ABI-stable across glibc / musl / macOS) ──────


comptime _MUTEX_BYTES: Int = 64  # generous upper bound across libc flavours


def _mutex_init(mu: Pointer[UInt8, _]) -> Bool:
    """Initialise the mutex blob with default attributes (NULL attr)."""
    var rc = external_call["pthread_mutex_init", Int32](
        mu.unsafe_bitcast[Int8](), Int(0)
    )
    return rc == Int32(0)


def _mutex_destroy(mu: Pointer[UInt8, _]):
    _ = external_call["pthread_mutex_destroy", Int32](mu.unsafe_bitcast[Int8]())


def _mutex_lock(mu: Pointer[UInt8, _]):
    _ = external_call["pthread_mutex_lock", Int32](mu.unsafe_bitcast[Int8]())


def _mutex_unlock(mu: Pointer[UInt8, _]):
    _ = external_call["pthread_mutex_unlock", Int32](mu.unsafe_bitcast[Int8]())


# ── HandoffQueue ────────────────────────────────────────────────────────


struct HandoffQueue(Defaultable, Movable):
    """Bounded MPSC FIFO of opaque ``Int`` tokens."""

    var slots: List[Int]
    var head: Int
    var tail: Int
    var count: Int
    var capacity: Int
    var mu: Pointer[UInt8, MutUntrackedOrigin]
    var pushes: Int
    var pops: Int
    var refused: Int

    def __init__(out self):
        self.slots = List[Int]()
        self.head = 0
        self.tail = 0
        self.count = 0
        self.capacity = 0
        self.mu = alloc(Layout[UInt8](count=_MUTEX_BYTES)).unsafe_leak()
        self.pushes = 0
        self.pops = 0
        self.refused = 0
        for i in range(_MUTEX_BYTES):
            self.mu[unsafe_offset=i] = UInt8(0)
        _ = _mutex_init(self.mu)

    def __init__(out self, capacity: Int):
        self.slots = List[Int](capacity=capacity)
        for _ in range(capacity):
            self.slots.append(0)
        self.head = 0
        self.tail = 0
        self.count = 0
        self.capacity = capacity
        self.mu = alloc(Layout[UInt8](count=_MUTEX_BYTES)).unsafe_leak()
        self.pushes = 0
        self.pops = 0
        self.refused = 0
        for i in range(_MUTEX_BYTES):
            self.mu[unsafe_offset=i] = UInt8(0)
        _ = _mutex_init(self.mu)

    def push(mut self, fd: Int) -> Bool:
        """Try to enqueue ``fd``. Returns True on success."""
        _mutex_lock(self.mu)
        if self.count >= self.capacity:
            self.refused += 1
            _mutex_unlock(self.mu)
            return False
        self.slots[self.tail] = fd
        self.tail = (self.tail + 1) % self.capacity
        self.count += 1
        self.pushes += 1
        _mutex_unlock(self.mu)
        return True

    def pop(mut self) -> Optional[Int]:
        """Try to dequeue one ``fd``. Returns ``None`` when empty."""
        _mutex_lock(self.mu)
        if self.count == 0:
            _mutex_unlock(self.mu)
            return Optional[Int]()
        var fd = self.slots[self.head]
        self.head = (self.head + 1) % self.capacity
        self.count -= 1
        self.pops += 1
        _mutex_unlock(self.mu)
        return Optional[Int](fd)

    def drain(mut self) -> List[Int]:
        """Pop every queued fd at once. Useful at the top of a reactor tick."""
        _mutex_lock(self.mu)
        var n = self.count
        var out = List[Int](capacity=n)
        var idx = self.head
        for _ in range(n):
            out.append(self.slots[idx])
            idx = (idx + 1) % self.capacity
        self.head = self.tail
        self.count = 0
        self.pops += n
        _mutex_unlock(self.mu)
        return out^

    def size(mut self) -> Int:
        _mutex_lock(self.mu)
        var n = self.count
        _mutex_unlock(self.mu)
        return n


# ── HandoffPolicy ───────────────────────────────────────────────────────


struct HandoffPolicy(Copyable, Defaultable):
    """Knobs for the work-stealing strategy."""

    var enabled: Bool
    var capacity: Int
    var steal_threshold: Int

    def __init__(out self):
        self.enabled = False
        self.capacity = 64
        self.steal_threshold = 4

    def __init__(out self, enabled: Bool, capacity: Int, steal_threshold: Int):
        self.enabled = enabled
        self.capacity = capacity
        self.steal_threshold = steal_threshold

    @staticmethod
    def from_env(var default: HandoffPolicy) -> HandoffPolicy:
        """Read ``FLARE_SOAK_WORKERS`` as the work-stealing toggle."""
        var v = getenv("FLARE_SOAK_WORKERS", "")
        var on = (v == "on") or (v == "1") or (v == "true")
        if on:
            return HandoffPolicy(True, default.capacity, 1)
        return default^


# ── WorkerHandoffPool ───────────────────────────────────────────────────


struct WorkerHandoffPool(Movable):
    """One :class:`HandoffQueue` per worker, addressable by worker id."""

    var queues: Pointer[HandoffQueue, MutUntrackedOrigin]
    var num: Int
    var policy: HandoffPolicy

    def __init__(out self, var policy: HandoffPolicy, num_workers: Int):
        self.num = num_workers
        self.queues = alloc(
            Layout[HandoffQueue](count=num_workers)
        ).unsafe_leak()
        for i in range(num_workers):
            self.queues.unsafe_offset(i).unsafe_write(
                HandoffQueue(policy.capacity)
            )
        self.policy = policy^

    def size(self) -> Int:
        return self.num

    def try_handoff(mut self, target: Int, fd: Int) -> Bool:
        """Push ``fd`` into worker ``target``'s queue."""
        if not self.policy.enabled:
            return False
        if target < 0 or target >= self.num:
            return False
        return self.queues.unsafe_offset(target)[].push(fd)

    def drain_local(mut self, worker_id: Int) -> List[Int]:
        """Drain the queue belonging to ``worker_id``."""
        if worker_id < 0 or worker_id >= self.num:
            return List[Int]()
        return self.queues.unsafe_offset(worker_id)[].drain()

    def peek_idle_worker(mut self, exclude: Int) -> Int:
        """Return the id of the peer with the shortest queue."""
        if not self.policy.enabled:
            return -1
        if self.num <= 1:
            return -1
        var best = -1
        # Only peers strictly below capacity qualify: starting at
        # ``capacity + 1`` returned a peer whose queue was exactly full,
        # for which the following ``try_handoff`` always fails (RT-04).
        var best_size = self.policy.capacity
        for i in range(self.num):
            if i == exclude:
                continue
            var s = self.queues.unsafe_offset(i)[].size()
            if s < best_size:
                best = i
                best_size = s
        return best

    def choose_handoff_target(
        mut self, local_worker: Int, local_load: Int
    ) -> Int:
        """Load-aware target for a *newly accepted* connection: the id of an idle peer to hand it to, or ``-1`` to keep it on
        """
        if not self.policy.enabled:
            return -1
        if self.num <= 1:
            return -1
        var peer = self.peek_idle_worker(local_worker)
        if peer < 0:
            return -1
        var peer_load = self.queues.unsafe_offset(peer)[].size()
        if local_load - peer_load >= self.policy.steal_threshold:
            return peer
        return -1
