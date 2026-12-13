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


struct _WorkerCtx[F: Frontend](Movable):
    """Heap-allocated context passed to a pthread start routine."""

    var listener_fd: Int
    var extra_fds: List[Int]
    var bind_addr: SocketAddr
    var frontend: Self.F
    var stopping_addr: Int
    var worker_idx: Int
    var pin_cores: Bool
    var stats_addr: Int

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


def _worker_entry[F: Frontend](arg: _OpaquePtr) -> _OpaquePtr:
    var ctx_addr = Int(arg)
    var raw = Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=ctx_addr)
    var ctx_ptr = raw.unsafe_bitcast[_WorkerCtx[F]]()

    var stopping_ptr = Pointer[Bool, MutUntrackedOrigin](
        unsafe_from_address=ctx_ptr[].stopping_addr
    )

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

    ctx_ptr[].frontend.run_worker(
        ctx_ptr[].listener_fd,
        stopping_ptr[],
        ctx_ptr[].stats_addr,
        ctx_ptr[].extra_fds.copy(),
    )
    restore_thread_affinity(saved_mask)
    store_worker_stat(ctx_ptr[].stats_addr, WORKER_STAT_DONE, 1)

    var null_addr = 0
    return Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=null_addr)
