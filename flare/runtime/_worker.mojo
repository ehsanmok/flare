"""Per-worker context and pthread entry point for the scheduler."""

from std.ffi import c_int, external_call
from std.memory import Pointer, alloc

from ..net import SocketAddr

from ._thread import (
    ThreadHandle,
    pin_target_cpu,
    restore_thread_affinity,
    save_thread_affinity,
    _OpaquePtr,
)
from .frontend import Frontend
from .scheduler_stats import (
    WORKER_STAT_DONE,
    load_stop_flag,
    store_worker_stat,
)


# ── Per-worker context ───────────────────────────────────────────────────────


struct _WorkerCtx[F: Frontend](Movable):
    """Heap-allocated context passed to a pthread start routine."""

    var listener_fd: Int
    """The listener fd this worker will use."""
    var extra_fds: List[Int]
    """This worker's listeners on the *additional* bind addresses, one fd per extra address, in the order the addresses were passed"""
    var bind_addr: SocketAddr
    """Bind address (the same one the Scheduler resolved)."""
    var frontend: Self.F
    var stopping_addr: Int
    var worker_idx: Int
    var pin_cores: Bool
    var stats_addr: Int
    """Heap address of this worker's two-slot ``Int64`` stats cell (in-flight snapshot + exit status)."""

    def __init__(
        out self,
        listener_fd: Int,
        bind_addr: SocketAddr,
        var frontend: Self.F,
        stopping_addr: Int,
        worker_idx: Int,
        pin_cores: Bool,
        stats_addr: Int,
        var extra_fds: List[Int] = List[Int](),
    ):
        self.listener_fd = listener_fd
        self.bind_addr = bind_addr
        self.frontend = frontend^
        self.stopping_addr = stopping_addr
        self.worker_idx = worker_idx
        self.pin_cores = pin_cores
        self.stats_addr = stats_addr
        self.extra_fds = extra_fds^


# ── Worker entry point (comptime-specialised per F) ─────────────────────────


def _worker_entry[F: Frontend](arg: _OpaquePtr) -> _OpaquePtr:
    """Start routine for one reactor worker."""
    var ctx_addr = Int(arg)
    var raw = Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=ctx_addr)
    var ctx_ptr = raw.unsafe_bitcast[_WorkerCtx[F]]()

    var stopping_ptr = Pointer[Bool, MutUntrackedOrigin](
        unsafe_from_address=ctx_ptr[].stopping_addr
    )

    # CPU pinning is best-effort: on macOS it's a no-op and on
    # Linux an overly-ambitious CPU index might raise. Pinning
    # happens from the worker itself via pthread_self, so we
    # re-wrap the current thread id into a ThreadHandle just to
    # reuse the ``pin_to_cpu`` helper. The thread is a dedicated OS
    # thread (serving loops never run on the AsyncRT pool); the mask is
    # still put back before the loop returns.
    var saved_mask = 0
    if ctx_ptr[].pin_cores:
        saved_mask = save_thread_affinity()
        try:
            var cpu = pin_target_cpu(ctx_ptr[].worker_idx)
            var self_handle = ThreadHandle(
                _thread_id=external_call["pthread_self", UInt64]()
            )
            self_handle.pin_to_cpu(cpu)
        except:
            pass

    # ``stopping_ptr[]`` dereferences to the heap-allocated Bool.
    # The frontend's serving loop takes ``stopping`` as a ``def``
    # parameter (reference semantics in Mojo), so every
    # iteration re-reads the live flag from this stable heap
    # address. That address was captured at
    # ``Scheduler.start`` time and stays valid until
    # ``Scheduler.shutdown`` joins every worker.
    #
    # ``run_worker`` is declared on the trait without ``raises``
    # so impls cannot throw across the pthread boundary; the
    # impl is responsible for catching internally and exiting
    # cleanly when the stop flag flips.
    ctx_ptr[].frontend.run_worker(
        ctx_ptr[].listener_fd,
        stopping_ptr[],
        ctx_ptr[].stats_addr,
        ctx_ptr[].extra_fds.copy(),
    )
    restore_thread_affinity(saved_mask)
    store_worker_stat(ctx_ptr[].stats_addr, WORKER_STAT_DONE, 1)

    # Ctx ownership: the Scheduler main thread destroys + frees every
    # ctx AFTER joining the worker, so we don't touch it here.
    # Pointer is non-nullable; build C NULL from a runtime 0.
    var null_addr = 0
    return Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=null_addr)
