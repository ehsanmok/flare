"""Deferred responses: finish a request later without blocking the worker."""

from std.atomic import Atomic, Ordering
from std.collections import Optional
from std.ffi import c_int
from std.memory import Layout, Pointer, alloc

from ..runtime import Pool
from ..runtime._thread import current_thread_id
from ._park_ledger import ParkLedger
from ._pending_box import PendingBox
from .cancel import Cancel
from .response import Response


trait Pending(Deinitable, Movable):
    """The continuation of a deferred request. User-implemented."""

    def poll(mut self, mut park: Park) raises -> Poll:
        """Advance the request."""
        ...

    def release(mut self, reason: Int):
        """Called exactly once, last, on every exit, with a ``CancelReason``: ``NONE`` (poll returned ``Poll.ready``),
        """
        ...


comptime POLL_READY: Int = 0
comptime POLL_READABLE: Int = 1
comptime POLL_WRITABLE: Int = 2
comptime POLL_WOKEN: Int = 3
comptime POLL_AFTER_MS: Int = 4

comptime _FlushFn = def(Int) thin -> None
comptime _BATCH_FLUSH_CAP: Int = 8


def _noop_flush(_ctx: Int):
    pass


struct BatchFlusher(Movable):
    """Zero-allocation per-batch deferred flush registry for coalesced I/O.

    Owned by ``ParkTable`` and passed via address inside ``Park._flusher``
    during a reactor park-drain batch so pool drivers (e.g. ``PgPool``) can
    coalesce multiple pipelined requests queued onto the same backend socket
    into a single ``send(2)``.
    """

    var _fns: Array[_FlushFn, _BATCH_FLUSH_CAP]
    var _ctxs: Array[Int, _BATCH_FLUSH_CAP]
    var _len: Int

    @always_inline
    def __init__(out self):
        self._fns = Array[_FlushFn, _BATCH_FLUSH_CAP](fill=_noop_flush)
        self._ctxs = Array[Int, _BATCH_FLUSH_CAP](fill=0)
        self._len = 0

    @always_inline
    def register(mut self, f: _FlushFn, ctx: Int) -> Bool:
        for i in range(self._len):
            if self._ctxs[i] == ctx:
                return True
        if self._len >= _BATCH_FLUSH_CAP:
            return False
        self._fns[self._len] = f
        self._ctxs[self._len] = ctx
        self._len += 1
        return True

    @always_inline
    def flush_all(mut self):
        var n = self._len
        self._len = 0
        for i in range(n):
            self._fns[i](self._ctxs[i])


struct Poll(Movable):
    """What ``Pending.poll`` reports."""

    var kind: Int
    var fd: Int
    var resp: Optional[Response]
    var persistent: Bool

    def __init__(out self, kind: Int, fd: Int, persistent: Bool = False):
        self.kind = kind
        self.fd = fd
        self.resp = Optional[Response]()
        self.persistent = persistent

    @staticmethod
    def ready(var resp: Response) -> Poll:
        """Done: ``resp`` goes out through the normal write path."""
        var out = Poll(POLL_READY, -1)
        out.resp = Optional[Response](resp^)
        return out^

    @staticmethod
    def readable(fd: c_int, persistent: Bool = False) -> Poll:
        """Park until ``fd`` is readable (or hung up / errored).

        Set ``persistent=True`` only when ``fd`` is a long-lived pooled socket
        that will not be closed and immediately reassigned to a new readable fd
        within the same ``poll()`` call; the park table may then keep ``fd``
        registered across consecutive park steps to avoid ``epoll_ctl`` churn.
        """
        return Poll(POLL_READABLE, Int(fd), persistent)

    @staticmethod
    def writable(fd: c_int) -> Poll:
        """Park until ``fd`` is writable (a non-blocking connect)."""
        return Poll(POLL_WRITABLE, Int(fd))

    @staticmethod
    def woken() -> Poll:
        """Park until this request's ``Waker.wake()`` is called."""
        return Poll(POLL_WOKEN, -1)

    @staticmethod
    def after_ms(ms: Int) -> Poll:
        """Park until ``ms`` milliseconds elapse on the worker's timer wheel."""
        return Poll(POLL_AFTER_MS, ms if ms > 0 else 0)


struct Waker(Copyable, ImplicitlyCopyable):
    """Resumes one parked request from another component on the same worker."""

    var _ledger: Int
    var _slot: Int
    var _gen: Int

    def __init__(out self, ledger: Int, slot: Int, gen: Int):
        self._ledger = ledger
        self._slot = slot
        self._gen = gen

    def wake(self) raises -> Bool:
        """Mark the request ready, whatever it is parked on; it is polled before the loop next blocks.
        """
        if self._ledger == 0:
            raise Error("Waker.wake: not bound to a parked request")
        var ledger = Pool[ParkLedger].get_ptr(self._ledger)
        if ledger[].owner != Int(current_thread_id()):
            raise Error("Waker.wake: called off the owning worker thread")
        var live = ledger[].wake(self._slot, self._gen)
        if not live:
            park_ctl_add(ledger[].ctl, PARK_CTL_STATS - 1, 1)
        return live


struct Park:
    """Per-poll context, valid for the duration of one ``poll`` call."""

    var _cell: Int
    var _ledger: Int
    var _slot: Int
    var _gen: Int
    var _flusher: Int

    def __init__(
        out self,
        cell: Int,
        ledger: Int,
        slot: Int,
        gen: Int,
        flusher: Int = 0,
    ):
        self._cell = cell
        self._ledger = ledger
        self._slot = slot
        self._gen = gen
        self._flusher = flusher

    def cancel(self) -> Cancel:
        """This request's cancel token: ``SHUTDOWN`` once a drain has started, so ``poll`` can answer early.
        """
        return Cancel(self._cell)

    def waker(self) -> Waker:
        """A handle that resumes this request (see :struct:`Waker`)."""
        return Waker(self._ledger, self._slot, self._gen)

    @always_inline
    def defer_flush(mut self, flush_fn: _FlushFn, ctx: Int) -> Bool:
        """Register a batch-end flush callback if the reactor is draining a
        batch; returns ``False`` when the caller must flush immediately."""
        if self._flusher == 0:
            return False
        var fl = Pointer[BatchFlusher, MutUntrackedOrigin](
            unsafe_from_address=self._flusher
        )
        return fl[].register(flush_fn, ctx)


comptime _ReleaseFn = def(Int, Int) thin -> None
comptime _PollFn = def(Int, mut Park) raises thin -> Poll


struct _BoxHead:
    """The three leading words of every ``_Boxed[P]``, readable without knowing ``P`` (``_pending_box._PendingHead`` reads the first).
    """

    var release_fn: _ReleaseFn
    var poll_fn: _PollFn
    var deadline_ms: Int


struct _Boxed[P: Pending](Movable):
    """The heap box behind a ``PendingBox``: the erased thunks, then the user's ``Pending``.
    """

    var release_fn: _ReleaseFn
    var poll_fn: _PollFn
    var deadline_ms: Int
    var p: Self.P

    def __init__(out self, var p: Self.P, deadline_ms: Int):
        self.release_fn = _release_thunk[Self.P]
        self.poll_fn = _poll_thunk[Self.P]
        self.deadline_ms = deadline_ms
        self.p = p^


def _poll_thunk[P: Pending](box: Int, mut park: Park) raises -> Poll:
    return Pool[_Boxed[P]].get_ptr(box)[].p.poll(park)


def _release_thunk[P: Pending](box: Int, reason: Int):
    Pool[_Boxed[P]].get_ptr(box)[].p.release(reason)
    Pool[_Boxed[P]].free(box)


def pending_poll(box: Int, mut park: Park) raises -> Poll:
    """Poll the ``Pending`` behind a box address."""
    return Pointer[_BoxHead, MutUntrackedOrigin](
        unsafe_from_address=box
    )[].poll_fn(box, park)


def pending_deadline_ms(box: Int) -> Int:
    """The ``deadline_ms`` given to ``defer`` for the box at ``box``."""
    return Pointer[_BoxHead, MutUntrackedOrigin](
        unsafe_from_address=box
    )[].deadline_ms


def defer[P: Pending](var pending: P, deadline_ms: Int = 0) -> Response:
    """Box ``pending`` and return the placeholder ``Response`` (status 0, empty body).
    """
    var resp = Response(status=0)
    try:
        resp.deferred = PendingBox(
            Pool[_Boxed[P]].alloc_move(_Boxed[P](pending^, deadline_ms))
        )
    except:
        pass
    return resp^


struct Delay(Pending):
    """A ``Pending`` that waits ``delay_ms`` milliseconds on the reactor timer
    wheel and then completes with ``resp``."""

    var _delay_ms: Int
    var _armed: Bool
    var _resp: Optional[Response]

    def __init__(out self, delay_ms: Int, var resp: Response):
        self._delay_ms = delay_ms if delay_ms > 0 else 0
        self._armed = False
        self._resp = Optional[Response](resp^)

    def poll(mut self, mut park: Park) raises -> Poll:
        if not self._armed and self._delay_ms > 0:
            self._armed = True
            return Poll.after_ms(self._delay_ms)
        return Poll.ready(self._resp.take())

    def release(mut self, reason: Int):
        pass


def defer_after(ms: Int, var resp: Response, deadline_ms: Int = 0) -> Response:
    """Deliver ``resp`` after ``ms`` milliseconds without blocking the worker.
    """
    if ms <= 0:
        return resp^
    return defer(Delay(ms, resp^), deadline_ms=deadline_ms)


struct ParkStats(Copyable, ImplicitlyCopyable):
    """Deferred-request counters summed over a server's workers (``HttpServer.park_stats()``).
    """

    var parked: Int
    var admitted: Int
    var completed: Int
    var released_peer: Int
    var released_timeout: Int
    var released_shutdown: Int
    var released_error: Int
    var rejected: Int
    var stale_wakes: Int

    def __init__(out self):
        self.parked = 0
        self.admitted = 0
        self.completed = 0
        self.released_peer = 0
        self.released_timeout = 0
        self.released_shutdown = 0
        self.released_error = 0
        self.rejected = 0
        self.stale_wakes = 0


comptime PARK_CTL_STATS: Int = 9
comptime PARK_CTL_DRAIN: Int = 9
comptime _PARK_CTL_CELLS: Int = 10


def _ctl_cell(addr: Int, i: Int) -> Pointer[Int64, MutUntrackedOrigin]:
    return Pointer[Int64, MutUntrackedOrigin](unsafe_from_address=addr + 8 * i)


def park_ctl_new() -> Int:
    """The heap block a server shares with its workers: the :struct:`ParkStats` counters (in field order) and the drain flag.
    """
    var p = alloc(Layout[Int64](length=_PARK_CTL_CELLS)).unsafe_leak()
    for i in range(_PARK_CTL_CELLS):
        p[unsafe_offset=i] = 0
    return Int(p)


def park_ctl_free(addr: Int):
    if addr != 0:
        Pointer[UInt8, MutUntrackedOrigin](
            unsafe_from_address=addr
        ).unsafe_free()


def park_ctl_add(addr: Int, i: Int, delta: Int):
    if addr != 0:
        _ = Atomic[Int64].fetch_add(_ctl_cell(addr, i), Int64(delta))


def park_ctl_set(addr: Int, i: Int, value: Int):
    if addr != 0:
        Atomic[Int64].store[ordering=Ordering.release](
            _ctl_cell(addr, i), Int64(value)
        )


def park_ctl_get(addr: Int, i: Int) -> Int:
    if addr == 0:
        return 0
    return Int(
        Atomic[Int64].load[ordering=Ordering.acquire](_ctl_cell(addr, i))
    )


def park_stats_read(addr: Int) -> ParkStats:
    var s = ParkStats()
    s.admitted = park_ctl_get(addr, 1)
    s.completed = park_ctl_get(addr, 2)
    s.released_peer = park_ctl_get(addr, 3)
    s.released_timeout = park_ctl_get(addr, 4)
    s.released_shutdown = park_ctl_get(addr, 5)
    s.released_error = park_ctl_get(addr, 6)
    s.rejected = park_ctl_get(addr, 7)
    s.stale_wakes = park_ctl_get(addr, 8)
    s.parked = park_ctl_get(addr, 0)
    return s
