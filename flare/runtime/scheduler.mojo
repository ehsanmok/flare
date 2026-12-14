"""Multicore scheduler: 1 shared listener, N reactors, N workers."""

from std.atomic import Atomic, Ordering
from std.ffi import c_int, external_call
from std.memory import Layout, Pointer, alloc, stack_allocation

from std.os import getenv
from std.sys.info import CompilationTarget
from ..net import SocketAddr
from ..net._libc import _close
from ..tcp import TcpListener

from ._thread import ThreadHandle, num_cpus, _OpaquePtr
from .frontend import Frontend
from ._balance import balance_group_alloc, balance_group_free
from .reuseport import bind_reuseport, bind_shared

# Re-exported so the reactor loops' existing
from .scheduler_stats import (
    load_stop_flag,
    store_stop_flag,
    store_worker_stat,
    load_worker_stat,
    WORKER_STAT_INFLIGHT,
    WORKER_STAT_STATUS,
    WORKER_STAT_DONE,
    WORKER_STAT_SLOTS,
    WORKER_STAT_GROUP,
    WORKER_STAT_INDEX,
    WORKER_STATUS_RUNNING,
    WORKER_STATUS_CLEAN,
    WORKER_STATUS_CRASHED,
)
from ._worker import _WorkerCtx, _worker_entry
from ._libc_time import monotonic_now_ms


@fieldwise_init
struct ShutdownReport(Copyable, ImplicitlyCopyable):
    """Per-worker drain summary returned by :meth:`Scheduler.drain`."""

    var drained: Int
    var timed_out: Int
    var in_flight_at_deadline: Int
    var crashed: Int


@always_inline
def _scheduler_free_raw(raw: _OpaquePtr):
    raw.unsafe_free()


def _pre_expand_fdtable(seed_fd: Int):
    """Pre-expand Linux's process fdtable once while single-threaded.

    Multi-threaded servers accepting thousands of connections simultaneously
    otherwise stall every worker in kernel ``expand_files()`` /
    ``synchronize_rcu()`` at each power-of-two growth (64 -> 128 -> ... -> 64K).
    """
    comptime if CompilationTarget.is_linux():
        if seed_fd < 0:
            return
        # struct rlimit { uint64_t rlim_cur; uint64_t rlim_max; };
        var rlim = stack_allocation[2, UInt64]()
        rlim[unsafe_offset=0] = 0
        rlim[unsafe_offset=1] = 0
        # RLIMIT_NOFILE = 7 on Linux (x86_64 and aarch64).
        var rc = external_call["getrlimit", c_int](c_int(7), rlim)
        if rc != 0:
            return
        var cur = Int(rlim[unsafe_offset=0])
        if cur < 256:
            return
        var target = cur - 64
        if target > 65535:
            target = 65535
        # F_DUPFD_CLOEXEC = 1030 on Linux.
        var dup_fd = external_call["fcntl", c_int](
            c_int(seed_fd), c_int(1030), c_int(target)
        )
        if dup_fd >= 0:
            _ = _close(dup_fd)


def _scheduler_free_ctxs[F: Frontend](addrs: List[Int]):
    for i in range(len(addrs)):
        var raw = _OpaquePtr(unsafe_from_address=addrs[i])
        var typed = raw.unsafe_bitcast[_WorkerCtx[F]]()
        typed.unsafe_deinit_pointee()
        _scheduler_free_raw(raw)


struct Scheduler[F: Frontend](Movable):
    """Owns ``num_workers`` workers, each running a frontend's serving loop sharing a single listener fd (or its own
    """

    var _workers_ptr: Pointer[ThreadHandle, MutUntrackedOrigin]
    var _workers_len: Int
    var _shared_listener_addr: Int
    var _shared_listener_fd: Int
    var _per_worker_listener_addrs: List[Int]
    var _ctx_addrs: List[Int]
    var _stopping_addr: Int
    var _stats_addrs: List[Int]
    var _balance_addr: Int
    var _last_crash_count: Int

    def __init__(out self):
        """Build an empty scheduler; use ``Scheduler.start`` instead."""
        # Pointer is non-nullable; build C NULL from a runtime 0.
        var null_addr = 0
        self._workers_ptr = Pointer[ThreadHandle, MutUntrackedOrigin](
            unsafe_from_address=null_addr
        )
        self._workers_len = 0
        self._shared_listener_addr = 0
        self._shared_listener_fd = -1
        self._per_worker_listener_addrs = List[Int]()
        self._ctx_addrs = List[Int]()
        self._stopping_addr = 0
        self._stats_addrs = List[Int]()
        self._balance_addr = 0
        self._last_crash_count = 0

    @staticmethod
    def start(
        addr: SocketAddr,
        var frontend: Self.F,
        num_workers: Int,
        pin_cores: Bool = True,
        extra_addrs: List[SocketAddr] = List[SocketAddr](),
    ) raises -> Scheduler[Self.F]:
        """Spawn ``num_workers`` threads sharing one listener."""
        if num_workers < 1 or num_workers > 256:
            raise Error(
                "Scheduler.start: num_workers must be in 1..=256 (got "
                + String(num_workers)
                + ")"
            )
        var s = Scheduler[Self.F]()

        var stop_ptr = alloc(Layout[Bool](count=1)).unsafe_leak()
        stop_ptr.unsafe_write(False)
        var stop_raw = stop_ptr.unsafe_bitcast[UInt8]()
        var stopping_addr = Int(stop_ptr)
        s._stopping_addr = stopping_addr

        var frontend_demands_per_worker = (
            frontend.requires_per_worker_listener()
        )

        var use_reuseport_workers = True
        if getenv("FLARE_REUSEPORT_WORKERS") == "0":
            use_reuseport_workers = False

        var listener_fd: Int = -1
        # Pointer is non-nullable; build C NULL from a runtime 0.
        var null_addr = 0
        var listener_ptr = Pointer[TcpListener, MutUntrackedOrigin](
            unsafe_from_address=null_addr
        )
        var prebind_per_worker = (
            frontend_demands_per_worker
            or use_reuseport_workers
            or len(extra_addrs) > 0
        )

        for j in range(len(extra_addrs)):
            try:
                var xprobe = bind_reuseport(extra_addrs[j])
                _ = xprobe^
            except e:
                _scheduler_free_raw(stop_raw)
                s._stopping_addr = 0
                raise e^
        if prebind_per_worker:
            try:
                var probe = bind_reuseport(addr)
                _ = probe^
            except e:
                _scheduler_free_raw(stop_raw)
                s._stopping_addr = 0
                raise e^
            s._shared_listener_addr = 0
            s._shared_listener_fd = -1
        else:
            var bound = bind_shared(addr)
            try:
                bound._socket.set_nonblocking(True)
            except e:
                _scheduler_free_raw(stop_raw)
                s._stopping_addr = 0
                raise e^
            listener_fd = Int(bound.as_raw_fd())
            var lp = alloc(Layout[TcpListener](count=1)).unsafe_leak()
            lp.unsafe_write(bound^)
            listener_ptr = lp
            s._shared_listener_addr = Int(lp)
            s._shared_listener_fd = listener_fd

        s._workers_ptr = alloc(
            Layout[ThreadHandle](count=num_workers)
        ).unsafe_leak()
        s._workers_len = 0

        if num_workers >= 2 and getenv("FLARE_BALANCE_ACCEPT") != "0":
            s._balance_addr = balance_group_alloc(num_workers)
        for w in range(num_workers):
            var sp = alloc(Layout[Int64](count=WORKER_STAT_SLOTS)).unsafe_leak()
            sp[unsafe_offset=WORKER_STAT_INFLIGHT] = Int64(0)
            sp[unsafe_offset=WORKER_STAT_STATUS] = Int64(WORKER_STATUS_RUNNING)
            sp[unsafe_offset=WORKER_STAT_DONE] = Int64(0)
            sp[unsafe_offset=WORKER_STAT_GROUP] = Int64(s._balance_addr)
            sp[unsafe_offset=WORKER_STAT_INDEX] = Int64(w)
            s._stats_addrs.append(Int(sp))

        # the multi-worker bufring crash on commit 88ea2f7.
        if prebind_per_worker:
            for _ in range(num_workers):
                try:
                    var pwl = bind_reuseport(addr)
                    pwl._socket.set_nonblocking(True)
                    var ptr = alloc(Layout[TcpListener](count=1)).unsafe_leak()
                    ptr.unsafe_write(pwl^)
                    s._per_worker_listener_addrs.append(Int(ptr))
                except e:
                    s._abandon_start()
                    raise e^

        var extra_worker_fds = List[List[Int]]()
        for _ in range(num_workers):
            var per_worker = List[Int]()
            for j in range(len(extra_addrs)):
                try:
                    var xl = bind_reuseport(extra_addrs[j])
                    xl._socket.set_nonblocking(True)
                    var xfd = Int(xl.as_raw_fd())
                    var xptr = alloc(Layout[TcpListener](count=1)).unsafe_leak()
                    xptr.unsafe_write(xl^)
                    s._per_worker_listener_addrs.append(Int(xptr))
                    per_worker.append(xfd)
                except e:
                    s._abandon_start()
                    raise e^
            extra_worker_fds.append(per_worker^)

        if num_workers >= 2:
            var seed_fd = listener_fd
            if prebind_per_worker and len(s._per_worker_listener_addrs) > 0:
                var first_pwl = Pointer[TcpListener, MutUntrackedOrigin](
                    unsafe_from_address=s._per_worker_listener_addrs[0]
                )
                seed_fd = Int(first_pwl[].as_raw_fd())
            _pre_expand_fdtable(seed_fd)

        for i in range(num_workers):
            var frontend_copy = frontend.copy()
            var worker_listener_fd: Int = listener_fd
            if prebind_per_worker and i < len(s._per_worker_listener_addrs):
                var pwl_ptr = Pointer[TcpListener, MutUntrackedOrigin](
                    unsafe_from_address=s._per_worker_listener_addrs[i]
                )
                worker_listener_fd = Int(pwl_ptr[].as_raw_fd())
            var worker_stats_addr = (
                s._stats_addrs[i] if i < len(s._stats_addrs) else 0
            )
            var worker_extra_fds = List[Int]()
            if i < len(extra_worker_fds):
                worker_extra_fds = extra_worker_fds[i].copy()
            var ctx = _WorkerCtx[Self.F](
                worker_listener_fd,
                addr,
                frontend_copy^,
                stopping_addr,
                i,
                pin_cores,
                worker_stats_addr,
                worker_extra_fds^,
            )
            # Native Mojo allocator (see _scheduler_free_raw for why).
            var ctx_ptr = alloc(
                Layout[_WorkerCtx[Self.F]](count=1)
            ).unsafe_leak()
            ctx_ptr.unsafe_write(ctx^)
            var arg = ctx_ptr.unsafe_bitcast[UInt8]()
            var ctx_addr = Int(ctx_ptr)

            var spawned = False
            try:
                var th = ThreadHandle.spawn_os[_worker_entry[Self.F]](arg)
                s._workers_ptr.unsafe_offset(s._workers_len).unsafe_write(th^)
                s._workers_len += 1
                s._ctx_addrs.append(ctx_addr)
                spawned = True
            except:
                pass
            if not spawned:
                store_stop_flag(stopping_addr, True)
                for j in range(s._workers_len):
                    try:
                        s._workers_ptr.unsafe_offset(j)[].join()
                    except:
                        pass
                    s._workers_ptr.unsafe_offset(j).unsafe_deinit_pointee()
                _scheduler_free_raw(s._workers_ptr.unsafe_bitcast[UInt8]())
                # Pointer is non-nullable; C NULL from a runtime 0.
                var null_addr = 0
                s._workers_ptr = Pointer[ThreadHandle, MutUntrackedOrigin](
                    unsafe_from_address=null_addr
                )
                s._workers_len = 0
                _scheduler_free_ctxs[Self.F](s._ctx_addrs)
                s._ctx_addrs.clear()
                ctx_ptr.unsafe_deinit_pointee()
                _scheduler_free_raw(ctx_ptr.unsafe_bitcast[UInt8]())
                # Free the pre-allocated per-worker stats cells.
                for k in range(len(s._stats_addrs)):
                    _scheduler_free_raw(
                        _OpaquePtr(unsafe_from_address=s._stats_addrs[k])
                    )
                s._stats_addrs.clear()
                balance_group_free(s._balance_addr)
                s._balance_addr = 0
                s._free_per_worker_listeners()
                if Int(listener_ptr) != 0:
                    listener_ptr.unsafe_deinit_pointee()
                    _scheduler_free_raw(listener_ptr.unsafe_bitcast[UInt8]())
                s._shared_listener_addr = 0
                s._shared_listener_fd = -1
                _scheduler_free_raw(stop_raw)
                s._stopping_addr = 0
                raise Error("pthread_create failed in Scheduler.start")

        return s^

    def _abandon_start(mut self):
        """Undo a ``start`` that failed before any worker was spawned: free the listeners, stats cells, stop flag and worker array.
        """
        self._free_resources()
        if Int(self._workers_ptr) != 0:
            _scheduler_free_raw(self._workers_ptr.unsafe_bitcast[UInt8]())
            var null_addr = 0
            self._workers_ptr = Pointer[ThreadHandle, MutUntrackedOrigin](
                unsafe_from_address=null_addr
            )
        self._workers_len = 0

    def _signal_stop(mut self):
        if self._stopping_addr != 0:
            store_stop_flag(self._stopping_addr, True)

    def _join_workers(mut self):
        for i in range(self._workers_len):
            try:
                self._workers_ptr.unsafe_offset(i)[].join()
            except:
                pass
            self._workers_ptr.unsafe_offset(i).unsafe_deinit_pointee()
        if self._workers_len > 0:
            _scheduler_free_raw(self._workers_ptr.unsafe_bitcast[UInt8]())
            var null_addr = 0
            self._workers_ptr = Pointer[ThreadHandle, MutUntrackedOrigin](
                unsafe_from_address=null_addr
            )
            self._workers_len = 0

    def _record_crash_count(mut self):
        """Snapshot how many workers exited crashed (call after join, before freeing the stats cells).
        """
        var crashed = 0
        for i in range(len(self._stats_addrs)):
            if (
                load_worker_stat(self._stats_addrs[i], WORKER_STAT_STATUS)
                == WORKER_STATUS_CRASHED
            ):
                crashed += 1
        self._last_crash_count = crashed

    def _free_per_worker_listeners(mut self):
        """Close and free every pre-bound per-worker listener (primaries and extras).
        """
        for i in range(len(self._per_worker_listener_addrs)):
            var pwl_raw = _OpaquePtr(
                unsafe_from_address=self._per_worker_listener_addrs[i]
            )
            var pwl_typed = pwl_raw.unsafe_bitcast[TcpListener]()
            pwl_typed.unsafe_deinit_pointee()
            _scheduler_free_raw(pwl_raw)
        self._per_worker_listener_addrs.clear()

    def _free_resources(mut self):
        _scheduler_free_ctxs[Self.F](self._ctx_addrs)
        self._ctx_addrs.clear()

        if self._shared_listener_addr != 0:
            var raw = _OpaquePtr(unsafe_from_address=self._shared_listener_addr)
            var typed = raw.unsafe_bitcast[TcpListener]()
            typed.unsafe_deinit_pointee()
            _scheduler_free_raw(raw)
            self._shared_listener_addr = 0
            self._shared_listener_fd = -1

        self._free_per_worker_listeners()

        for i in range(len(self._stats_addrs)):
            _scheduler_free_raw(
                _OpaquePtr(unsafe_from_address=self._stats_addrs[i])
            )
        self._stats_addrs.clear()
        balance_group_free(self._balance_addr)
        self._balance_addr = 0

        if self._stopping_addr != 0:
            var stop_raw = _OpaquePtr(unsafe_from_address=self._stopping_addr)
            _scheduler_free_raw(stop_raw)
            self._stopping_addr = 0

    def shutdown(mut self) raises:
        """Signal every worker to stop and wait for them to join."""
        self._signal_stop()
        self._join_workers()
        self._record_crash_count()
        self._free_resources()

    def is_running(self) -> Bool:
        """Return True if any worker has not yet joined."""
        return self._workers_len > 0

    def crashed_worker_count(self) -> Int:
        """Number of workers whose last run exited crashed (poll failure), captured during the most recent ``shutdown`` /
        """
        return self._last_crash_count

    def drain(mut self, timeout_ms: Int) raises -> List[ShutdownReport]:
        """Graceful multi-worker shutdown."""
        var deadline_ms = timeout_ms if timeout_ms > 0 else 0
        var n_workers = len(self._stats_addrs)

        self._signal_stop()

        var n = self._workers_len
        var done = List[Bool](length=n, fill=True)
        if deadline_ms > 0:
            var until = monotonic_now_ms() + deadline_ms
            while True:
                var all_done = True
                for i in range(n):
                    done[i] = (
                        load_worker_stat(self._stats_addrs[i], WORKER_STAT_DONE)
                        != 0
                    )
                    if not done[i]:
                        all_done = False
                if all_done or monotonic_now_ms() >= until:
                    break
                _ = external_call["sched_yield", c_int]()
        var stuck = List[Int]()
        for i in range(n):
            try:
                if done[i]:
                    self._workers_ptr.unsafe_offset(i)[].join()
                else:
                    self._workers_ptr.unsafe_offset(i)[].detach()
                    stuck.append(i)
            except:
                pass
            self._workers_ptr.unsafe_offset(i).unsafe_deinit_pointee()
        if n > 0:
            _scheduler_free_raw(self._workers_ptr.unsafe_bitcast[UInt8]())
            var null_addr = 0
            self._workers_ptr = Pointer[ThreadHandle, MutUntrackedOrigin](
                unsafe_from_address=null_addr
            )
            self._workers_len = 0

        var reports = List[ShutdownReport]()
        for i in range(n_workers):
            var inflight = load_worker_stat(
                self._stats_addrs[i], WORKER_STAT_INFLIGHT
            )
            var status = load_worker_stat(
                self._stats_addrs[i], WORKER_STAT_STATUS
            )
            var on_time = i >= n or done[i]
            reports.append(
                ShutdownReport(
                    drained=1 if deadline_ms > 0 and on_time else 0,
                    timed_out=inflight if on_time else max(inflight, 1),
                    in_flight_at_deadline=inflight,
                    crashed=1 if status == WORKER_STATUS_CRASHED else 0,
                )
            )
        self._record_crash_count()

        if len(stuck) > 0:
            for k in range(len(stuck) - 1, -1, -1):
                var idx = stuck[k]
                if idx < len(self._ctx_addrs):
                    _ = self._ctx_addrs.pop(idx)
                if idx < len(self._stats_addrs):
                    _ = self._stats_addrs.pop(idx)
            var n_lis = len(self._per_worker_listener_addrs)
            var n_extra = 0
            if n > 0 and n_lis > n:
                n_extra = (n_lis - n) // n
            var is_stuck = List[Bool](length=n, fill=False)
            for k in range(len(stuck)):
                is_stuck[stuck[k]] = True
            var kept = List[Int]()
            for p in range(n_lis):
                var owner = p if p < n else (p - n) // n_extra
                if not (owner < n and is_stuck[owner]):
                    kept.append(self._per_worker_listener_addrs[p])
            self._per_worker_listener_addrs = kept^
            self._shared_listener_addr = 0
            self._shared_listener_fd = -1
            self._stopping_addr = 0
            self._balance_addr = 0

        # Step 4: free everything (stats cells are read above first).
        self._free_resources()
        return reports^


def default_worker_count() -> Int:
    """Sensible default worker count: ``num_cpus()``."""
    return num_cpus()
