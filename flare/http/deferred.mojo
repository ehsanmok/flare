"""Deferred responses: finish a request later without blocking the worker.

A handler that has to wait (a database, an upstream HTTP call, a cache
fill) returns ``defer(p)``, where ``p`` implements :trait:`Pending`. The
return value is an ordinary ``Response`` (a placeholder), so ``Router``,
middleware and extractors compose unchanged. The worker *parks* the
request and calls ``p.poll`` only when the fd it named is ready or its
:struct:`Waker` was called; ``poll`` eventually returns the final
``Response``. ``p.release(reason)`` is called exactly once on every
exit. See ``docs/features.md#deferred-responses`` for the rules and the
limits.

Supported by ``HttpServer.serve`` (h1, h2, h2c, TLS, one or N workers)
and ``HttpServer.serve_http3``. Every other loop answers 500 and
releases the ``Pending`` with ``CancelReason.REJECTED``.

Example:
    ```mojo
    struct UpstreamGet(Pending):
        var conn: TcpStream
        var body: List[UInt8]
        var armed: Bool

        def poll(mut self, mut park: Park) raises -> Poll:
            if not self.armed:
                self.armed = True
                return Poll.readable(self.conn.fd())
            var buf = List[UInt8](length=4096, fill=0)
            var n = self.conn.read(buf.unsafe_ptr(), 4096)
            if n == 0:
                return Poll.ready(ok(String(unsafe_from_utf8=self.body)))
            for i in range(n):
                self.body.append(buf[i])
            return Poll.readable(self.conn.fd())

        def release(mut self, reason: Int):
            self.conn.close()
    ```
"""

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
    """The continuation of a deferred request. User-implemented.

    Owns everything it needs: copies of request fields, its upstream
    socket or a handle into a per-worker client, buffers. It must not
    borrow from the ``Request``.
    """

    def poll(mut self, mut park: Park) raises -> Poll:
        """Advance the request. Called on the owning worker only: once
        after the handler returns ``defer(self)``, then each time the
        source named by the previous ``Poll`` is ready. Never re-entered,
        never called after ``release``.

        The first call runs before any readiness, so it must not read a
        blocking socket. A raise becomes a sanitized 500 and
        ``release(CancelReason.REJECTED)``.
        """
        ...

    def release(mut self, reason: Int):
        """Called exactly once, last, on every exit, with a
        ``CancelReason``: ``NONE`` (poll returned ``Poll.ready``),
        ``PEER_CLOSED``, ``TIMEOUT`` (the ``defer`` deadline, capped
        at ``handler_timeout_ms``),
        ``SHUTDOWN`` (drain deadline) or ``REJECTED`` (park limit, a
        raising ``poll``, an invalid fd, or a path that cannot park).

        Close owned fds here: the worker no longer watches them. The
        value is destroyed right after.
        """
        ...


comptime POLL_READY: Int = 0
comptime POLL_READABLE: Int = 1
comptime POLL_WRITABLE: Int = 2
comptime POLL_WOKEN: Int = 3


struct Poll(Movable):
    """What ``Pending.poll`` reports. Built only by the four factories,
    so a response and a wait cannot be mixed."""

    var kind: Int
    var fd: Int
    var resp: Optional[Response]

    def __init__(out self, kind: Int, fd: Int):
        self.kind = kind
        self.fd = fd
        self.resp = Optional[Response]()

    @staticmethod
    def ready(var resp: Response) -> Poll:
        """Done: ``resp`` goes out through the normal write path."""
        var out = Poll(POLL_READY, -1)
        out.resp = Optional[Response](resp^)
        return out^

    @staticmethod
    def readable(fd: c_int) -> Poll:
        """Park until ``fd`` is readable (or hung up / errored)."""
        return Poll(POLL_READABLE, Int(fd))

    @staticmethod
    def writable(fd: c_int) -> Poll:
        """Park until ``fd`` is writable (a non-blocking connect)."""
        return Poll(POLL_WRITABLE, Int(fd))

    @staticmethod
    def woken() -> Poll:
        """Park until this request's ``Waker.wake()`` is called."""
        return Poll(POLL_WOKEN, -1)


struct Waker(Copyable, ImplicitlyCopyable):
    """Resumes one parked request from another component on the same
    worker. A handle (ledger address, slot, generation): cheap to copy,
    and harmless once the request has ended. Valid while the worker that
    issued it is serving."""

    var _ledger: Int
    var _slot: Int
    var _gen: Int

    def __init__(out self, ledger: Int, slot: Int, gen: Int):
        self._ledger = ledger
        self._slot = slot
        self._gen = gen

    def wake(self) raises -> Bool:
        """Mark the request ready, whatever it is parked on; it is polled
        before the loop next blocks. Repeated wakes before that poll
        coalesce into one.

        Returns False, and counts ``ParkStats.stale_wakes``, when the
        request has already completed or been released. Raises when
        called from any thread but the owning worker's: a cross-thread
        producer signals through an fd (an ``eventfd``) that the
        ``Pending`` parks on.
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

    def __init__(out self, cell: Int, ledger: Int, slot: Int, gen: Int):
        self._cell = cell
        self._ledger = ledger
        self._slot = slot
        self._gen = gen

    def cancel(self) -> Cancel:
        """This request's cancel token: ``SHUTDOWN`` once a drain has
        started, so ``poll`` can answer early."""
        return Cancel(self._cell)

    def waker(self) -> Waker:
        """A handle that resumes this request (see :struct:`Waker`)."""
        return Waker(self._ledger, self._slot, self._gen)


comptime _ReleaseFn = def(Int, Int) thin -> None
comptime _PollFn = def(Int, mut Park) raises thin -> Poll


struct _BoxHead:
    """The three leading words of every ``_Boxed[P]``, readable without
    knowing ``P`` (``_pending_box._PendingHead`` reads the first)."""

    var release_fn: _ReleaseFn
    var poll_fn: _PollFn
    var deadline_ms: Int


struct _Boxed[P: Pending](Movable):
    """The heap box behind a ``PendingBox``: the erased thunks, then the
    user's ``Pending``. One allocation per deferral."""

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
    """Box ``pending`` and return the placeholder ``Response`` (status 0,
    empty body). Return it from the handler; middleware may add headers
    to it, and they are merged into the final response.

    Parameters:
        P: The user's ``Pending`` type.

    Args:
        pending: The continuation; the worker owns it from here and calls
            ``release`` on it exactly once.
        deadline_ms: This request's deadline in milliseconds, measured
            from the moment it is parked. It can only shorten the server's
            ``handler_timeout_ms``: the request expires after
            ``min(deadline_ms, handler_timeout_ms)``. ``0`` or less keeps
            ``handler_timeout_ms``.

    Returns:
        The placeholder response (``is_deferred()`` is True). If boxing
        fails (out of memory) it is a plain status-0 response, sent as 500.

    Example:
        ```mojo
        def serve(self, req: Request) raises -> Response:
            return defer(LookupPending(req.url), deadline_ms=250)
        ```
    """
    var resp = Response(status=0)
    try:
        resp.deferred = PendingBox(
            Pool[_Boxed[P]].alloc_move(_Boxed[P](pending^, deadline_ms))
        )
    except:
        # Out of memory: nothing is boxed, so the status-0 placeholder
        # goes out as a 500.
        pass
    return resp^


# ── Counters ─────────────────────────────────────────────────────────────────


struct ParkStats(Copyable, ImplicitlyCopyable):
    """Deferred-request counters summed over a server's workers
    (``HttpServer.park_stats()``). At rest ``admitted == completed +
    released_peer + released_timeout + released_shutdown + released_error
    + parked``."""

    var parked: Int
    """Currently parked."""
    var admitted: Int
    """Deferrals that got a slot."""
    var completed: Int
    var released_peer: Int
    var released_timeout: Int
    var released_shutdown: Int
    var released_error: Int
    """Admitted, then ``poll`` raised or named an invalid fd."""
    var rejected: Int
    """Refused at a park limit (never admitted)."""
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
"""Cell after the nine counters: non-zero once a drain was requested."""
comptime _PARK_CTL_CELLS: Int = 10


def _ctl_cell(addr: Int, i: Int) -> Pointer[Int64, MutUntrackedOrigin]:
    return Pointer[Int64, MutUntrackedOrigin](unsafe_from_address=addr + 8 * i)


def park_ctl_new() -> Int:
    """The heap block a server shares with its workers: the
    :struct:`ParkStats` counters (in field order) and the drain flag."""
    var p = alloc(Layout[Int64](count=_PARK_CTL_CELLS)).unsafe_leak()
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
        Atomic[Int64].store[ordering=Ordering.RELEASE](
            _ctl_cell(addr, i), Int64(value)
        )


def park_ctl_get(addr: Int, i: Int) -> Int:
    if addr == 0:
        return 0
    return Int(
        Atomic[Int64].load[ordering=Ordering.ACQUIRE](_ctl_cell(addr, i))
    )


def park_stats_read(addr: Int) -> ParkStats:
    var s = ParkStats()
    # The gauge is read last, so a request that ends mid-read is counted
    # as ended rather than as parked.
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
