"""Per-worker park table for deferred responses."""

from std.collections import Dict, Optional
from std.ffi import c_int
from std.memory import Pointer
from std.sys import stderr

from flare.errors import log_handler_error, map_handler_error
from flare.runtime import (
    INTEREST_READ,
    INTEREST_WRITE,
    Pool,
    Reactor,
    TimerWheel,
)
from flare.runtime._libc_time import monotonic_now_ms
from flare.runtime._thread import current_thread_id

from .cancel import CancelCell, CancelReason
from .deferred import (
    BatchFlusher,
    POLL_AFTER_MS,
    POLL_READY,
    POLL_WOKEN,
    POLL_WRITABLE,
    PARK_CTL_DRAIN,
    PARK_CTL_STATS,
    Park,
    Poll,
    park_ctl_add,
    park_ctl_get,
    pending_deadline_ms,
    pending_poll,
)
from .headers import HeaderMap
from ._park_ledger import PARK_REJECT, ParkLedger
from ._pending_box import pending_drop
from .response import Response

comptime PARK_TOKEN: UInt64 = 0x200_0000_0000
comptime _PARK_WAKE_TAG: UInt64 = UInt64(1) << UInt64(62)


struct ParkDone(Movable):
    """A parked request that just ended, for the loop to answer."""

    var conn: Int
    var sid: Int
    var serial: UInt64
    var resp: Optional[Response]
    var close: Bool

    def __init__(
        out self,
        conn: Int,
        sid: Int,
        serial: UInt64,
        var resp: Optional[Response],
        close: Bool,
    ):
        self.conn = conn
        self.sid = sid
        self.serial = serial
        self.resp = resp^
        self.close = close


def park_refusal(code: Int) -> Response:
    """The response for a refused deferral (``-park_admit``'s result): the canned 503 shed of a full table, else a sanitized 500.
    """
    if code == 503:
        var shed = Response(status=503, reason="Service Unavailable")
        try:
            shed.headers.set("Retry-After", "1")
        except:
            pass
        return shed^
    return Response(status=500, reason="Internal Server Error")


def park_deadline_ms(route_ms: Int, server_ms: Int) -> Int:
    """A parked request's deadline: its own ``deadline_ms`` when that is set and shorter than the server bound, else the server bound.
    """
    if route_ms > 0 and route_ms < server_ms:
        return route_ms
    return server_ms


struct ParkTable(Movable):
    var ledger: Int
    var ctl: Int
    var timeout_ms: Int
    var draining: Bool
    var warned: Bool

    # Per slot, indexed like the ledger's slots.
    var box: List[Int]
    var cells: List[CancelCell]
    var sid: List[Int]
    var serial: List[UInt64]
    var wait_fd: List[Int]
    var wait_w: List[Bool]
    var wait_persist: List[Bool]
    var kill: List[Int]
    var timer: List[UInt64]
    var wake_timer: List[UInt64]
    var expose: List[Bool]
    var rid: List[String]
    var headers: List[HeaderMap]

    var waiters: Dict[Int, List[Int]]
    var interest: Dict[Int, Int]
    var _stale_fds: List[Int]
    var _flusher: BatchFlusher
    var wheel: TimerWheel
    var _fired_scratch: List[UInt64]
    var published: List[Int]
    var _stats_pending: Int

    def __init__(
        out self,
        max_per_worker: Int,
        max_per_conn: Int,
        timeout_ms: Int,
        ctl: Int,
    ) raises:
        var ledger = ParkLedger(max_per_worker, max_per_conn)
        ledger.owner = Int(current_thread_id())
        ledger.ctl = ctl
        self.ledger = Pool[ParkLedger].alloc_move(ledger^)
        self.ctl = ctl
        self.timeout_ms = timeout_ms
        self.draining = False
        self.warned = False
        self.box = List[Int]()
        self.cells = List[CancelCell]()
        self.sid = List[Int]()
        self.serial = List[UInt64]()
        self.wait_fd = List[Int]()
        self.wait_w = List[Bool]()
        self.wait_persist = List[Bool]()
        self.kill = List[Int]()
        self.timer = List[UInt64]()
        self.wake_timer = List[UInt64]()
        self.expose = List[Bool]()
        self.rid = List[String]()
        self.headers = List[HeaderMap]()
        self.waiters = Dict[Int, List[Int]]()
        self.interest = Dict[Int, Int]()
        self._stale_fds = List[Int]()
        self._flusher = BatchFlusher()
        self.wheel = TimerWheel(now_ms=UInt64(monotonic_now_ms()))
        self._fired_scratch = List[UInt64](capacity=64)
        self.published = List[Int](length=PARK_CTL_STATS, fill=0)
        self._stats_pending = 0

    @always_inline
    def _l(self) -> Pointer[ParkLedger, MutUntrackedOrigin]:
        return Pool[ParkLedger].get_ptr(self.ledger)

    @always_inline
    def active(self) -> Bool:
        """Whether any request is parked (the loops skip the park phase otherwise).
        """
        return self._l()[].parked > 0

    @always_inline
    def has_fd_waiters(self) -> Bool:
        """Whether any parked request is waiting on an external fd."""
        return len(self.interest) > 0

    def _publish(mut self, force: Bool = False):
        if self.ctl == 0:
            return
        var l = self._l()
        if not force:
            self._stats_pending += 1
            if self._stats_pending < 64 and l[].parked > 0:
                return
        self._stats_pending = 0
        var now = [
            l[].parked,
            l[].admitted,
            l[].completed,
            l[].released_peer,
            l[].released_timeout,
            l[].released_shutdown,
            l[].released_error,
            l[].rejected,
        ]
        # reader never sees more parked than admitted.
        for i in range(PARK_CTL_STATS - 2, -1, -1):
            if now[i] != self.published[i]:
                park_ctl_add(self.ctl, i, now[i] - self.published[i])
                self.published[i] = now[i]

    @always_inline
    def flush_stats(mut self):
        if self._stats_pending > 0:
            self._publish(force=True)

    def _sync_clock(mut self) raises:
        """Advance the timer wheel; wake timers resume their slot while deadline
        timers queue release with ``TIMEOUT``."""
        self._fired_scratch.clear()
        self.wheel.advance(UInt64(monotonic_now_ms()), self._fired_scratch)
        var l = self._l()
        for i in range(len(self._fired_scratch)):
            var tok = self._fired_scratch[i]
            if (tok & _PARK_WAKE_TAG) != UInt64(0):
                var slot = Int(tok ^ _PARK_WAKE_TAG)
                if slot < len(self.wake_timer) and l[].live[slot]:
                    self.wake_timer[slot] = 0
                    _ = l[].mark_ready(slot, l[].gen[slot])
            else:
                var slot = Int(tok)
                if slot < len(self.kill) and l[].live[slot]:
                    if self.kill[slot] == 0:
                        self.kill[slot] = CancelReason.TIMEOUT
                    _ = l[].mark_ready(slot, l[].gen[slot])

    def admit(
        mut self,
        conn: Int,
        sid: Int,
        serial: UInt64,
        mut resp: Response,
        expose: Bool,
        rid: String,
    ) raises -> Int:
        """Park the request whose placeholder is ``resp``: its slot, or ``-503`` at a limit, or ``-500`` when it cannot be parked.
        """
        if self.timeout_ms <= 0:
            # A disabled handler_timeout_ms would make a park unbounded.
            if not self.warned:
                self.warned = True
                print(
                    "flare: deferred response refused: handler_timeout_ms is 0",
                    file=stderr,
                )
            return -500
        if len(resp.body) > 0 or resp.body_stream:
            return -500  # a wrapper wrote into the placeholder
        self._sync_clock()
        var l = self._l()
        # between the admit and the bookkeeping below can raise.
        while len(self.box) <= len(l[].live):
            self.box.append(0)
            self.cells.append(CancelCell())
            self.sid.append(0)
            self.serial.append(0)
            self.wait_fd.append(-1)
            self.wait_w.append(False)
            self.wait_persist.append(False)
            self.kill.append(0)
            self.timer.append(0)
            self.wake_timer.append(0)
            self.expose.append(False)
            self.rid.append(String(""))
            self.headers.append(HeaderMap())
        var slot = l[].admit(conn)
        if slot == PARK_REJECT:
            self._publish()
            return -503
        try:
            self.timer[slot] = self.wheel.schedule(
                park_deadline_ms(
                    pending_deadline_ms(resp.deferred.addr), self.timeout_ms
                ),
                UInt64(slot),
            )
        except:
            _ = l[].finish(slot, l[].gen[slot], CancelReason.REJECTED)
            self._publish()
            return -500
        self.box[slot] = resp.deferred.take()
        self.sid[slot] = sid
        self.serial[slot] = serial
        self.wait_fd[slot] = -1
        self.wait_persist[slot] = False
        self.kill[slot] = 0
        self.wake_timer[slot] = 0
        self.expose[slot] = expose
        self.rid[slot] = rid
        swap(self.headers[slot], resp.headers)
        self.cells[slot].reset()
        if self.draining:
            self.cells[slot].flip(CancelReason.SHUTDOWN)
        self._publish()
        return slot

    def poll_timeout(mut self, base_ms: Int) -> Int:
        """The loop's poll timeout while requests are parked: 0 when a poll is queued, else no later than the next parked deadline.
        """
        if len(self._l()[].ready) > 0:
            return 0
        var next = self.wheel.next_fire_ms()
        var now = UInt64(monotonic_now_ms())
        if next <= now:
            return 1
        var delta = Int(next - now)
        return delta if delta < base_ms else base_ms

    def on_fd_event(mut self, fd: Int, readable: Bool, writable: Bool):
        """A wait fd is ready: queue a poll of its oldest waiter that the event answers (errors and hang-ups answer any).
        """
        if fd not in self.waiters:
            return
        var l = self._l()
        try:
            ref cur = self.waiters[fd]
            for i in range(len(cur)):
                var slot = cur[i]
                if l[].queued[slot]:
                    continue  # already woken; it leaves the list when polled
                if (self.wait_w[slot] and writable) or (
                    not self.wait_w[slot] and readable
                ):
                    _ = l[].mark_ready(slot, l[].gen[slot])
                    return
        except:
            pass

    def cancel(mut self, slot: Int, conn: Int, sid: Int, reason: Int):
        """Queue the release of one parked stream (h2 RST_STREAM, an h3 reset); the park phase performs it.
        """
        var l = self._l()
        if (
            slot < 0
            or slot >= len(self.kill)
            or not l[].live[slot]
            or l[].conn[slot] != conn
            or self.sid[slot] != sid
        ):
            return
        self.kill[slot] = reason
        _ = l[].mark_ready(slot, l[].gen[slot])

    def begin_phase(mut self) raises:
        """Start of the park phase: note a requested drain (every parked request's cancel token turns ``SHUTDOWN``) and expire deadlines.
        """
        if not self.draining and park_ctl_get(self.ctl, PARK_CTL_DRAIN) != 0:
            self.signal_drain()
        self._sync_clock()
        self.flush_stats()

    def signal_drain(mut self):
        self.draining = True
        var l = self._l()
        for slot in range(len(l[].live)):
            if l[].live[slot]:
                self.cells[slot].flip(CancelReason.SHUTDOWN)

    def _detach(
        mut self, slot: Int, mut reactor: Reactor, defer_unreg: Bool = False
    ):
        """Stop watching the slot's wait fd before it is polled or released, so the ``Pending`` may close the fd in either call.

        When ``defer_unreg`` is set and the slot registered a persistent pooled
        fd, keep the kernel registration alive across the active drain batch and
        reclaim it in :meth:`flush_detached` if no waiter re-attaches.
        """
        var fd = self.wait_fd[slot]
        if fd < 0:
            return
        var persist = self.wait_persist[slot]
        self.wait_fd[slot] = -1
        self.wait_persist[slot] = False
        var rem_len: Int
        var want = 0
        try:
            ref cur = self.waiters[fd]
            var n = len(cur)
            var out_i = 0
            for i in range(n):
                var s = cur[i]
                if s != slot:
                    cur[out_i] = s
                    out_i += 1
                    want |= INTEREST_WRITE if self.wait_w[s] else INTEREST_READ
            cur.resize(unsafe_uninit_length=out_i)
            rem_len = out_i
        except:
            return
        if rem_len == 0:
            if defer_unreg and persist:
                self._stale_fds.append(fd)
                return
            try:
                reactor.unregister(c_int(fd))
            except:
                pass
            try:
                _ = self.waiters.pop(fd)
                _ = self.interest.pop(fd)
            except:
                pass
        else:
            if want != self.interest.get(fd, 0):
                try:
                    reactor.modify(c_int(fd), want)
                except:
                    pass
                self.interest[fd] = want

    def flush_detached(mut self, mut reactor: Reactor):
        """Unregister any persistent wait fds that ended a drain batch with zero
        waiters, and publish any pending park stats."""
        self.flush_stats()
        if len(self._stale_fds) == 0:
            return
        for i in range(len(self._stale_fds)):
            var fd = self._stale_fds[i]
            if fd not in self.waiters:
                continue
            var empty: Bool
            try:
                empty = len(self.waiters[fd]) == 0
            except:
                empty = True
            if empty:
                try:
                    reactor.unregister(c_int(fd))
                except:
                    pass
                try:
                    _ = self.waiters.pop(fd)
                    _ = self.interest.pop(fd)
                except:
                    pass
        self._stale_fds.clear()

    def _attach(
        mut self,
        slot: Int,
        fd: Int,
        writable: Bool,
        mut reactor: Reactor,
        persistent: Bool = False,
    ) raises:
        if fd < 0:
            raise Error("invalid wait fd")
        var want = INTEREST_WRITE if writable else INTEREST_READ
        if fd in self.waiters:
            var had = self.interest.get(fd, 0)
            if (had | want) != had:
                try:
                    reactor.modify(c_int(fd), had | want)
                    self.interest[fd] = had | want
                except:
                    reactor.register(c_int(fd), PARK_TOKEN | UInt64(fd), want)
                    self.interest[fd] = want
            self.waiters[fd].append(slot)
        else:
            reactor.register(c_int(fd), PARK_TOKEN | UInt64(fd), want)
            var one = List[Int](capacity=4)
            one.append(slot)
            self.waiters[fd] = one^
            self.interest[fd] = want
        self.wait_fd[slot] = fd
        self.wait_w[slot] = writable
        self.wait_persist[slot] = persistent and not writable

    def _released(
        mut self, slot: Int, reason: Int, var resp: Optional[Response]
    ) -> ParkDone:
        """After the ledger ended ``slot``: cancel its deadline, publish, release the ``Pending`` and hand back what to write.
        """
        try:
            _ = self.wheel.cancel(self.timer[slot])
        except:
            pass
        if self.wake_timer[slot] != 0:
            try:
                _ = self.wheel.cancel(self.wake_timer[slot])
            except:
                pass
            self.wake_timer[slot] = 0
        self._publish()
        var addr = self.box[slot]
        self.box[slot] = 0
        pending_drop(addr, reason)
        var placeholder = HeaderMap()
        swap(placeholder, self.headers[slot])
        if resp:
            for i in range(placeholder.len()):
                try:
                    if not resp.value().headers.contains(
                        placeholder._key_ref(i)
                    ):
                        resp.value().headers.append(
                            placeholder._key_ref(i), placeholder._val_ref(i)
                        )
                except:
                    pass
        return ParkDone(
            self._l()[].conn[slot],
            self.sid[slot],
            self.serial[slot],
            resp^,
            reason != CancelReason.NONE,
        )

    def _fail(mut self, slot: Int, gen: Int) -> Optional[ParkDone]:
        _ = self._l()[].finish(slot, gen, CancelReason.REJECTED)
        return Optional[ParkDone](
            self._released(
                slot,
                CancelReason.REJECTED,
                Optional[Response](park_refusal(500)),
            )
        )

    @always_inline
    def flush_batch(mut self):
        """Flush any coalesced deferred I/O registered during ``step(..., batch=True)``
        and publish any batched stats to the shared control cell.
        """
        self._flusher.flush_all()
        self.flush_stats()

    def step(
        mut self,
        slot: Int,
        gen: Int,
        mut reactor: Reactor,
        batch: Bool = False,
    ) -> Optional[ParkDone]:
        """Run one queued entry: release it if a reason is queued, else poll it.
        """
        var l = self._l()
        if not l[].begin_poll(slot, gen):
            return Optional[ParkDone]()
        self._detach(slot, reactor, batch)
        if self.wake_timer[slot] != 0:
            try:
                _ = self.wheel.cancel(self.wake_timer[slot])
            except:
                pass
            self.wake_timer[slot] = 0
        var why = self.kill[slot]
        if why != 0:
            _ = l[].finish(slot, gen, why)
            var gone = Optional[Response]()
            if why == CancelReason.TIMEOUT:
                gone = Optional[Response](
                    Response(status=504, reason="Gateway Timeout")
                )
            return Optional[ParkDone](self._released(slot, why, gone^))
        var flusher_addr = Int(Pointer(to=self._flusher)) if batch else 0
        var park = Park(
            self.cells[slot].handle()._addr,
            self.ledger,
            slot,
            gen,
            flusher_addr,
        )
        var out: Poll
        try:
            out = pending_poll(self.box[slot], park)
        except e:
            log_handler_error(self.rid[slot], String(e))
            var mapped = map_handler_error(String(e), self.expose[slot])
            _ = l[].finish(slot, gen, CancelReason.REJECTED)
            return Optional[ParkDone](
                self._released(
                    slot,
                    CancelReason.REJECTED,
                    Optional[Response](
                        Response(status=mapped.status, reason=mapped.reason)
                    ),
                )
            )
        if out.kind == POLL_READY:
            if not out.resp or out.resp.value().is_deferred():
                return self._fail(slot, gen)
            _ = l[].finish(slot, gen, CancelReason.NONE)
            return Optional[ParkDone](
                self._released(
                    slot,
                    CancelReason.NONE,
                    Optional[Response](out.resp.take()),
                )
            )
        if out.kind == POLL_WOKEN:
            return Optional[ParkDone]()
        if out.kind == POLL_AFTER_MS:
            if out.fd <= 0:
                _ = l[].mark_ready(slot, gen)
                return Optional[ParkDone]()
            try:
                self.wake_timer[slot] = self.wheel.schedule(
                    out.fd, _PARK_WAKE_TAG | UInt64(slot)
                )
            except:
                return self._fail(slot, gen)
            return Optional[ParkDone]()
        try:
            self._attach(
                slot,
                out.fd,
                out.kind == POLL_WRITABLE,
                reactor,
                out.persistent,
            )
        except:
            return self._fail(slot, gen)
        return Optional[ParkDone]()

    def close_conn(mut self, conn: Int, mut reactor: Reactor):
        """The connection is gone: release everything parked on it with ``PEER_CLOSED``.
        """
        var slots = self._l()[].close_conn(conn)
        for i in range(len(slots)):
            self._detach(slots[i], reactor)
            _ = self._released(
                slots[i], CancelReason.PEER_CLOSED, Optional[Response]()
            )
        self.flush_detached(reactor)

    def drain_deadline(mut self, mut reactor: Reactor) -> List[ParkDone]:
        """The drain window is over: release everything still parked with ``SHUTDOWN``; each gets a 503 to write, best effort.
        """
        var out = List[ParkDone]()
        var slots = self._l()[].drain_deadline()
        for i in range(len(slots)):
            self._detach(slots[i], reactor)
            out.append(
                self._released(
                    slots[i],
                    CancelReason.SHUTDOWN,
                    Optional[Response](
                        Response(status=503, reason="Service Unavailable")
                    ),
                )
            )
        self.flush_detached(reactor)
        return out^


def park_table_new(
    max_per_worker: Int, max_per_conn: Int, timeout_ms: Int, ctl: Int
) raises -> Int:
    """A worker's table, on the heap; call on the worker's own thread."""
    return Pool[ParkTable].alloc_move(
        ParkTable(max_per_worker, max_per_conn, timeout_ms, ctl)
    )


@always_inline
def park_table(addr: Int) -> Pointer[ParkTable, MutUntrackedOrigin]:
    return Pool[ParkTable].get_ptr(addr)


def park_table_free(addr: Int, mut reactor: Reactor):
    """Release whatever is still parked (``SHUTDOWN``) and free."""
    if addr == 0:
        return
    _ = park_table(addr)[].drain_deadline(reactor)
    Pool[ParkLedger].free(park_table(addr)[].ledger)
    Pool[ParkTable].free(addr)


def park_admit(
    parks: Int,
    conn: Int,
    sid: Int,
    serial: UInt64,
    mut resp: Response,
    expose: Bool,
    rid: String,
) -> Int:
    """Park a deferred response on the worker's table at ``parks``: the slot, or ``-503`` / ``-500`` (see :func:`park_refusal`).
    """
    if parks == 0:
        return -500
    try:
        return park_table(parks)[].admit(conn, sid, serial, resp, expose, rid)
    except:
        return -500


def park_take_ready(parks: Int, mut slots: List[Int], mut gens: List[Int]):
    """Start the park phase and take the queue of entries to step."""
    try:
        park_table(parks)[].begin_phase()
    except:
        pass
    park_table(parks)[]._l()[].take_ready(slots, gens)
