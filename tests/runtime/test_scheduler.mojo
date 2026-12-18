"""Tests for ``flare.runtime.scheduler.Scheduler``.

Covers:

- ``default_worker_count`` returns at least 1.
- A Scheduler with N=2 workers starts and shuts down cleanly.
- A Scheduler with N=4 workers starts and shuts down cleanly.
- ``shutdown()`` is idempotent.
- ``is_running`` goes False after shutdown.
- Multiple start/shutdown cycles do not leak.
- Serving workers are OS threads: they leave every AsyncRT pool thread
  free for fork/join work (a stdlib ``parallelize`` waits on all of its
  tasks) while a server with more workers than the pool has threads runs.

Runtime-behaviour tests (actual HTTP round-trips across N workers)
live in ``test_server_multicore.mojo`` (Step 10). The tests here are
lifecycle-only, which is what keeps them stable under kqueue +
pthread timing differences between platforms.

The scheduler is :trait:`Frontend`-generic; the tests use a tiny
local ``_NopFrontend`` that runs an idle loop and observes the
stop flag. That keeps the runtime tests free of any
:mod:`flare.http` dependency -- the layering inversion is what
made this possible.
"""

from std.atomic import Atomic, Ordering
from std.ffi import c_int, external_call
from std.memory import Layout, Pointer, alloc
from std.runtime import parallelism_level
from std.time import perf_counter_ns
from std.testing import assert_true, assert_equal, TestSuite

from flare.net import SocketAddr
from flare.runtime import Frontend, Scheduler, default_worker_count
from flare.tcp import TcpListener
from flare.runtime._balance import _HEADER_SLOTS, _W_STRIDE
from flare.runtime._libc_time import libc_nanosleep_ms
from flare.runtime._thread import ThreadHandle, _KIND_OS, _OpaquePtr, _null_ptr
from flare.runtime.scheduler import (
    load_stop_flag,
    store_worker_stat,
    WORKER_STAT_INFLIGHT,
    WORKER_STAT_STATUS,
    WORKER_STATUS_CLEAN,
)


# ── A minimal Frontend whose run_worker idles until stopping flips ──────────


@fieldwise_init
struct _NopFrontend(Copyable, Frontend):
    """Test-only frontend: spin in 50 ms sleeps until ``stopping``.

    No socket reads, no protocol logic -- the lifecycle tests
    exercise pthread spawn / join, the heap-shared stop flag, and
    the listener bind / cleanup paths that ``Scheduler`` owns.
    """

    var tag: Int

    def requires_per_worker_listener(self) -> Bool:
        return False

    def run_worker(
        mut self,
        listener_fd: Int,
        mut stopping: Bool,
        stats_addr: Int,
        extra_fds: List[Int] = List[Int](),
    ):
        var stopping_addr = Int(Pointer[Bool, _](to=stopping))
        while not load_stop_flag(stopping_addr):
            store_worker_stat(stats_addr, WORKER_STAT_INFLIGHT, 0)
            _ = libc_nanosleep_ms(50)
        store_worker_stat(stats_addr, WORKER_STAT_STATUS, WORKER_STATUS_CLEAN)


def _fd_open(fd: Int) -> Bool:
    # F_GETFD is 1 on Linux and macOS; it fails with EBADF on a closed fd.
    return external_call["fcntl", c_int](
        c_int(fd), c_int(1), c_int(0)
    ) >= c_int(0)


# ── default_worker_count ───────────────────────────────────────────────────


def test_default_worker_count_positive() raises:
    """``default_worker_count`` returns at least 1."""
    var n = default_worker_count()
    assert_true(n >= 1)


# ── Scheduler lifecycle ────────────────────────────────────────────────────


def test_scheduler_start_and_shutdown_n2() raises:
    """Scheduler with 2 workers: start, shut down cleanly."""
    var addr = SocketAddr.localhost(0)
    var s = Scheduler[_NopFrontend].start(
        addr=addr, frontend=_NopFrontend(0), num_workers=2, pin_cores=False
    )
    assert_true(s.is_running())
    s.shutdown()
    assert_true(not s.is_running())


def test_scheduler_start_and_shutdown_n4() raises:
    """Scheduler with 4 workers: start, shut down cleanly."""
    var addr = SocketAddr.localhost(0)
    var s = Scheduler[_NopFrontend].start(
        addr=addr, frontend=_NopFrontend(0), num_workers=4, pin_cores=False
    )
    assert_true(s.is_running())
    s.shutdown()
    assert_true(not s.is_running())


def test_scheduler_drain_returns_per_worker_reports() raises:
    """``Scheduler.drain`` returns one ``ShutdownReport`` per
    worker; the count matches ``num_workers``."""
    var addr = SocketAddr.localhost(0)
    var s = Scheduler[_NopFrontend].start(
        addr=addr, frontend=_NopFrontend(0), num_workers=3, pin_cores=False
    )
    var reports = s.drain(timeout_ms=200)
    assert_equal(len(reports), 3)
    for i in range(len(reports)):
        assert_equal(reports[i].drained, 1)
        assert_equal(reports[i].timed_out, 0)
        assert_equal(reports[i].in_flight_at_deadline, 0)
    assert_true(not s.is_running())
    # D9: idle workers exit cleanly, so no worker is reported crashed.
    assert_equal(s.crashed_worker_count(), 0)


def test_scheduler_drain_zero_timeout_is_hard_stop() raises:
    var addr = SocketAddr.localhost(0)
    var s = Scheduler[_NopFrontend].start(
        addr=addr, frontend=_NopFrontend(0), num_workers=2, pin_cores=False
    )
    var reports = s.drain(timeout_ms=0)
    assert_equal(len(reports), 2)
    for i in range(len(reports)):
        assert_equal(reports[i].drained, 0)


def test_scheduler_shutdown_idempotent() raises:
    """``shutdown()`` is safe to call twice."""
    var addr = SocketAddr.localhost(0)
    var s = Scheduler[_NopFrontend].start(
        addr=addr, frontend=_NopFrontend(0), num_workers=2, pin_cores=False
    )
    s.shutdown()
    s.shutdown()
    assert_true(not s.is_running())


def test_scheduler_multiple_start_cycles() raises:
    """Two start / shutdown cycles in sequence do not leak."""
    var addr = SocketAddr.localhost(0)
    for _ in range(2):
        var s = Scheduler[_NopFrontend].start(
            addr=addr,
            frontend=_NopFrontend(0),
            num_workers=2,
            pin_cores=False,
        )
        s.shutdown()


def _rendezvous(arg: _OpaquePtr) -> _OpaquePtr:
    """cells[0] arrivals, cells[1] tasks expected, cells[2] tasks that saw
    them all. Gives up after 3 s so a starved pool fails instead of hanging."""
    var a = Int(arg)
    var cells = Pointer[Int64, MutUntrackedOrigin](unsafe_from_address=a)
    var arrived = cells.unsafe_offset(0).unsafe_bitcast[Scalar[DType.int64]]()
    var seen = cells.unsafe_offset(2).unsafe_bitcast[Scalar[DType.int64]]()
    _ = Atomic[Int64].fetch_add(arrived, 1)
    var t0 = perf_counter_ns()
    while Atomic[Int64].load(arrived) < cells[unsafe_offset=1]:
        if perf_counter_ns() - t0 > 3_000_000_000:
            return _null_ptr()
    _ = Atomic[Int64].fetch_add(seen, 1)
    return _null_ptr()


def test_serving_workers_do_not_hold_pool_threads() raises:
    """Serving loops never return, so they must not occupy AsyncRT pool
    threads. With more workers than the pool has threads running, tasks
    that all have to run at once (what ``parallelize`` needs) still do."""
    var level = parallelism_level()
    var s = Scheduler[_NopFrontend].start(
        addr=SocketAddr.localhost(0),
        frontend=_NopFrontend(0),
        num_workers=level + 2,
        pin_cores=False,
    )
    for i in range(s._workers_len):
        assert_equal(
            Int(s._workers_ptr.value().unsafe_offset(i)[]._kind), Int(_KIND_OS)
        )
    var n = level - 1 if level > 2 else 2
    var cells = alloc(Layout[Int64](length=3)).unsafe_leak()
    cells.unsafe_offset(0).unsafe_write(Int64(0))
    cells.unsafe_offset(1).unsafe_write(Int64(n))
    cells.unsafe_offset(2).unsafe_write(Int64(0))
    var arg = _OpaquePtr(unsafe_from_address=Int(cells))
    var hs = List[ThreadHandle]()
    for _ in range(n):
        hs.append(ThreadHandle.spawn[_rendezvous](arg))
    for i in range(n):
        hs[i].join()
    assert_equal(Int(cells[unsafe_offset=2]), n)
    cells.unsafe_free()
    s.shutdown()


def test_scheduler_pin_cores_flag_default_no_crash() raises:
    """``pin_cores=True`` (default on Linux, no-op on macOS) does not crash."""
    var addr = SocketAddr.localhost(0)
    var s = Scheduler[_NopFrontend].start(
        addr=addr, frontend=_NopFrontend(0), num_workers=2, pin_cores=True
    )
    s.shutdown()


def test_shutdown_closes_the_shared_listener_after_the_workers_join() raises:
    """The shared listener's number is held by every worker. It was closed
    when the stop flag was stored, before any worker had seen the flag or
    joined, so a worker mid-poll-batch accepted on whatever the number
    named next. It must stay open until the workers have joined, then
    close exactly once."""
    from std.os import setenv, unsetenv

    # The shared listener is the opt-out shape; per-worker SO_REUSEPORT
    # listeners are the default and are closed once, by their owners.
    _ = setenv("FLARE_REUSEPORT_WORKERS", "0")
    var s = Scheduler[_NopFrontend].start(
        addr=SocketAddr.localhost(0),
        frontend=_NopFrontend(0),
        num_workers=1,
        pin_cores=False,
    )
    var listener_fd = s._shared_listener_fd
    assert_true(listener_fd >= 0)
    s._signal_stop()
    var open_after_signal = _fd_open(listener_fd)
    s._join_workers()
    s._record_crash_count()
    var open_after_join = _fd_open(listener_fd)
    s._free_resources()
    var open_after_free = _fd_open(listener_fd)
    s.shutdown()
    _ = unsetenv("FLARE_REUSEPORT_WORKERS")
    assert_true(open_after_signal, "closed before the workers saw the flag")
    assert_true(open_after_join, "closed by the join, before the free")
    assert_true(not open_after_free, "the shared listener was never closed")


@fieldwise_init
struct _StubbornFrontend(Copyable, Frontend):
    """Ignores the stop flag for ``hold_ms``, like a worker stuck in a
    handler, then exits."""

    var hold_ms: Int

    def requires_per_worker_listener(self) -> Bool:
        return False

    def run_worker(
        mut self,
        listener_fd: Int,
        mut stopping: Bool,
        stats_addr: Int,
        extra_fds: List[Int] = List[Int](),
    ):
        _ = libc_nanosleep_ms(self.hold_ms)
        store_worker_stat(stats_addr, WORKER_STAT_STATUS, WORKER_STATUS_CLEAN)


def test_drain_returns_at_its_deadline() raises:
    """``drain(timeout_ms)`` joined every worker without a bound, so one
    stuck worker held it for as long as the handler took."""
    from flare.runtime._libc_time import monotonic_now_ms

    var s = Scheduler[_StubbornFrontend].start(
        addr=SocketAddr.localhost(0),
        frontend=_StubbornFrontend(3000),
        num_workers=1,
        pin_cores=False,
    )
    var t0 = monotonic_now_ms()
    var reports = s.drain(timeout_ms=200)
    var took = monotonic_now_ms() - t0
    assert_true(took < 2000, "drain took " + String(took) + " ms")
    assert_equal(len(reports), 1)
    assert_equal(reports[0].drained, 0)


def test_start_raises_when_a_worker_listener_cannot_bind() raises:
    """A failed per-worker bind was skipped, leaving later workers on fd
    -1 or on another address's listener. The fd limit is lowered so the
    probe bind succeeds and the per-worker binds run out."""
    from std.ffi import c_int, external_call
    from std.memory import stack_allocation
    from std.sys.info import CompilationTarget

    # RLIMIT_NOFILE is 7 on Linux, 8 on macOS.
    var res = c_int(7) if CompilationTarget.is_linux() else c_int(8)
    var lim = stack_allocation[2, UInt64]()
    _ = external_call["getrlimit", c_int](res, lim)
    var soft = lim[unsafe_offset=0]
    var probe = external_call["socket", c_int](c_int(2), c_int(1), c_int(0))
    _ = external_call["close", c_int](probe)
    lim[unsafe_offset=0] = UInt64(Int(probe) + 2)
    _ = external_call["setrlimit", c_int](res, lim)
    var raised = False
    try:
        var s = Scheduler[_NopFrontend].start(
            addr=SocketAddr.localhost(0),
            frontend=_NopFrontend(0),
            num_workers=4,
            pin_cores=False,
        )
        s.shutdown()
    except:
        raised = True
    lim[unsafe_offset=0] = soft
    _ = external_call["setrlimit", c_int](res, lim)
    assert_true(raised, "start ran with workers missing their listeners")


# ── CONC-03: drain must not free the stop flag under a detached worker ──────


def _ld(addr: Int) -> Int64:
    var p = Pointer[Int64, MutUntrackedOrigin](unsafe_from_address=addr)
    return Atomic[Int64].load[ordering=Ordering.acquire](
        p.unsafe_bitcast[Scalar[DType.int64]]()
    )


def _st(addr: Int, v: Int64):
    var p = Pointer[Int64, MutUntrackedOrigin](unsafe_from_address=addr)
    Atomic[Int64].store[ordering=Ordering.release](
        p.unsafe_bitcast[Scalar[DType.int64]](), v
    )


@fieldwise_init
struct _GateFrontend(Copyable, Frontend):
    """One worker that is "stuck in a handler" until the gate opens, then
    returns to an ordinary serve loop that polls the stop flag."""

    var cells: Int  # [0] gate, [1] stop-flag addr seen, [2] outcome

    def requires_per_worker_listener(self) -> Bool:
        return False

    def run_worker(
        mut self,
        listener_fd: Int,
        mut stopping: Bool,
        stats_addr: Int,
        extra_fds: List[Int] = List[Int](),
    ):
        var stop_addr = Int(Pointer[Bool, _](to=stopping))
        _st(self.cells + 8, Int64(stop_addr))
        while _ld(self.cells) == 0:  # the handler that overran drain
            _ = libc_nanosleep_ms(1)
        var spins = 0
        while not load_stop_flag(stop_addr):  # the serve loop
            _ = libc_nanosleep_ms(1)
            spins += 1
            if spins > 2000:
                _st(self.cells + 16, 2)  # never saw the stop
                return
        _st(self.cells + 16, 1)  # saw the stop, exits


def _reissued_within(addr: Int, n: Int) -> Bool:
    """Allocate up to ``n`` stop-flag-sized cells (kept, never freed) and
    report whether one of them is the cell at ``addr``.

    The address goes through an atomic cell first: the optimizer may
    otherwise fold "a fresh allocation equals an older address" to False.
    """
    # 64 bytes: not the stop flag's size class, so it cannot take the cell.
    var scratch = Int(alloc(Layout[Int64](length=8)).unsafe_leak())
    for _ in range(n):
        var q = alloc(Layout[Bool](length=1)).unsafe_leak()
        q.unsafe_write(False)
        _st(scratch, Int64(Int(q)))
        if Int(_ld(scratch)) == addr:
            return True
    return False


def test_drain_keeps_the_stop_flag_allocated_for_a_detached_worker() raises:
    """``drain`` detached a stuck worker, left its context and stats cell
    allocated, and still freed the shared stop flag, which the worker
    re-reads on every serve-loop iteration (use after free).

    The verdict is "the flag cell was freed", observed as the cell being
    handed out again by one of the next allocations on this thread (a
    leaked cell can never come back); the calibration below raises instead
    of passing if the allocator would not reissue a freed cell.
    """
    var c0 = alloc(Layout[Bool](length=1)).unsafe_leak()
    var c1 = alloc(Layout[Bool](length=1)).unsafe_leak()
    var c2 = alloc(Layout[Bool](length=1)).unsafe_leak()
    var cal = Int(c0)
    c0.unsafe_free()
    c1.unsafe_free()
    c2.unsafe_free()
    assert_true(
        _reissued_within(cal, 64),
        "setup: the allocator does not reissue a freed cell",
    )
    var cp = alloc(Layout[Int64](length=3)).unsafe_leak()
    var cells = Int(cp)
    _st(cells, 0)
    _st(cells + 8, 0)
    _st(cells + 16, 0)
    var s = Scheduler[_GateFrontend].start(
        addr=SocketAddr.localhost(0),
        frontend=_GateFrontend(cells),
        num_workers=1,
        pin_cores=False,
    )
    while _ld(cells + 8) == 0:
        _ = libc_nanosleep_ms(1)
    var stop_addr = Int(_ld(cells + 8))
    var reports = s.drain(timeout_ms=50)  # the worker is still in its handler
    assert_equal(reports[0].drained, 0, "setup: the worker was not detached")
    var aliased = _reissued_within(stop_addr, 64)
    _st(cells, 1)  # the handler returns
    while _ld(cells + 16) == 0:
        _ = libc_nanosleep_ms(1)
    var outcome = _ld(cells + 16)
    assert_true(not aliased, "drain freed the stop flag under a live worker")
    assert_equal(Int(outcome), 1, "the detached worker never saw the stop")


# ── CONC-04: drain must still free the joined workers' listeners ────────────


@fieldwise_init
struct _OneStuckFrontend(Copyable, Frontend):
    """The first worker to arrive is "stuck in a handler" until the gate
    opens; the others serve an idle loop and exit on the stop flag. The
    stuck worker publishes its listener fds."""

    var cells: Int  # [0] ticket, [1] gate, [2] primary fd, [3] extra fd

    def requires_per_worker_listener(self) -> Bool:
        return False

    def run_worker(
        mut self,
        listener_fd: Int,
        mut stopping: Bool,
        stats_addr: Int,
        extra_fds: List[Int] = List[Int](),
    ):
        var ticket = Atomic[Int64].fetch_add(
            Pointer[Int64, MutUntrackedOrigin](
                unsafe_from_address=self.cells
            ).unsafe_bitcast[Scalar[DType.int64]](),
            1,
        )
        if ticket == 0:
            _st(
                self.cells + 24,
                Int64(extra_fds[0]) if len(extra_fds) > 0 else -2,
            )
            _st(self.cells + 16, Int64(listener_fd))
            while _ld(self.cells + 8) == 0:
                _ = libc_nanosleep_ms(1)
            return
        var stop_addr = Int(Pointer[Bool, _](to=stopping))
        while not load_stop_flag(stop_addr):
            _ = libc_nanosleep_ms(1)


def _drain_with_one_stuck(extras: List[SocketAddr]) raises:
    var cells = Int(alloc(Layout[Int64](length=4)).unsafe_leak())
    _st(cells, 0)
    _st(cells + 8, 0)
    _st(cells + 16, -1)
    _st(cells + 24, -1)
    var s = Scheduler[_OneStuckFrontend].start(
        addr=SocketAddr.localhost(0),
        frontend=_OneStuckFrontend(cells),
        num_workers=2,
        pin_cores=False,
        extra_addrs=extras.copy(),
    )
    var n_lis = 2 + 2 * len(extras)
    assert_equal(len(s._per_worker_listener_addrs), n_lis)
    var fds = List[Int]()
    for i in range(n_lis):
        var lp = Pointer[TcpListener, MutUntrackedOrigin](
            unsafe_from_address=s._per_worker_listener_addrs[i]
        )
        fds.append(Int(lp[].as_raw_fd()))
    while _ld(cells + 16) < 0:
        _ = libc_nanosleep_ms(1)
    var stuck_primary = Int(_ld(cells + 16))
    var group = s._balance_addr
    var reports = s.drain(timeout_ms=300)
    # glibc hands a just-freed block back to the next same-size alloc.
    var probe = alloc(
        Layout[Int64](length=_HEADER_SLOTS + 2 * _W_STRIDE)
    ).unsafe_leak()
    var group_freed = group != 0 and Int(probe) == group
    probe.unsafe_free()
    var detached = 0
    for i in range(len(reports)):
        if reports[i].drained == 0:
            detached += 1
    var open_stuck = 0
    var open_joined = 0
    for i in range(n_lis):
        # Primary i is worker i's; extras are 2 + w * n_extra + j.
        var owner = i if i < 2 else (i - 2) // len(extras)
        var stuck = fds[owner] == stuck_primary
        if _fd_open(fds[i]):
            if stuck:
                open_stuck += 1
            else:
                open_joined += 1
    _st(cells + 8, 1)  # let the stuck worker go
    assert_equal(detached, 1)
    assert_true(not group_freed, "the balancing group was freed under a worker")
    assert_equal(open_joined, 0, "a joined worker's listener stayed open")
    assert_equal(
        open_stuck, 1 + len(extras), "the stuck worker's listeners were closed"
    )


def test_drain_closes_the_joined_workers_listeners() raises:
    """``drain`` with one detached worker cleared the whole listener list,
    so every joined worker's ``SO_REUSEPORT`` listener stayed bound."""
    _drain_with_one_stuck(List[SocketAddr]())


def test_drain_closes_the_joined_workers_extra_listeners() raises:
    """Same, with an extra address: the stuck worker's primary and extra
    listeners stay open (its thread may use them), every other one
    closes."""
    var extras = List[SocketAddr]()
    extras.append(SocketAddr.localhost(0))
    _drain_with_one_stuck(extras)


# ── CONC-05: drain must not close the shared listener under a worker ────────


@fieldwise_init
struct _GateShared(Copyable, Frontend):
    """One worker that records its (shared) listener fd and then stays
    "in a handler" until the gate opens."""

    var cells: Int  # [0] gate, [1] listener fd seen (+1), [2] done

    def requires_per_worker_listener(self) -> Bool:
        return False

    def run_worker(
        mut self,
        listener_fd: Int,
        mut stopping: Bool,
        stats_addr: Int,
        extra_fds: List[Int] = List[Int](),
    ):
        _st(self.cells + 8, Int64(listener_fd + 1))
        while _ld(self.cells) == 0:  # the handler that overran drain
            _ = libc_nanosleep_ms(1)
        _st(self.cells + 16, 1)


def test_drain_keeps_the_shared_listener_open_for_a_detached_worker() raises:
    """``drain`` detaches a worker that outlives the deadline and then
    freed the shared listener it still holds: the number named another
    file the next time the process opened one."""
    from std.os import setenv, unsetenv

    _ = setenv("FLARE_REUSEPORT_WORKERS", "0")
    var cells = Int(alloc(Layout[Int64](length=3)).unsafe_leak())
    _st(cells, 0)
    _st(cells + 8, 0)
    _st(cells + 16, 0)
    var s = Scheduler[_GateShared].start(
        addr=SocketAddr.localhost(0),
        frontend=_GateShared(cells),
        num_workers=1,
        pin_cores=False,
    )
    _ = unsetenv("FLARE_REUSEPORT_WORKERS")
    assert_true(s._shared_listener_fd >= 0, "shared-listener mode not selected")
    while _ld(cells + 8) == 0:
        _ = libc_nanosleep_ms(1)
    var lfd = Int(_ld(cells + 8)) - 1
    assert_equal(lfd, s._shared_listener_fd)
    var reports = s.drain(timeout_ms=50)
    var detached = reports[0].drained == 0
    var still_open = _fd_open(lfd)
    _st(cells, 1)  # let the detached worker return
    while _ld(cells + 16) == 0:
        _ = libc_nanosleep_ms(1)
    if still_open:
        # The listener was deliberately leaked with the worker; close it.
        _ = external_call["close", c_int](c_int(lfd))
    assert_true(detached, "the worker was not detached")
    assert_true(still_open, "drain closed the listener under a live worker")


# ── Entry point ───────────────────────────────────────────────────────────


def main() raises:
    print("=" * 60)
    print("test_scheduler.mojo — multicore scheduler lifecycle")
    print("=" * 60)
    print()
    TestSuite.discover_tests[__functions_in_module()]().run()
