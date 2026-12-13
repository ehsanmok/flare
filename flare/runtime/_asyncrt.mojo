"""AsyncRT task backend for ``ThreadHandle``: flare's thread engine."""

from std.atomic import Atomic, Ordering
from std.ffi import _get_global, c_int, external_call
from std.memory import Layout, OptionalPointer, Pointer, alloc
from std.runtime import parallelism_level
from std.sys import stderr
from std.sys.info import CompilationTarget
from std.time import perf_counter_ns


comptime _OpaquePtr = Pointer[UInt8, MutUntrackedOrigin]

comptime _CELL_ARG: Int = 0
comptime _CELL_STATE: Int = 1
comptime _CELL_STARTED: Int = 2
comptime _CELL_CHAIN: Int = 3
comptime _CELL_SLOTS: Int = 4

comptime _STATE_RUNNING: Int64 = 0
comptime _STATE_DONE: Int64 = 1
comptime _STATE_DETACHED: Int64 = 2


@always_inline
def _slot(
    cell: Int, i: Int
) -> Pointer[Scalar[DType.int64], MutUntrackedOrigin]:
    return (
        Pointer[Int64, MutUntrackedOrigin](unsafe_from_address=cell)
        .unsafe_offset(i)
        .unsafe_bitcast[Scalar[DType.int64]]()
    )


@always_inline
def _load(cell: Int, i: Int) -> Int64:
    return Atomic[Int64].load[ordering=Ordering.ACQUIRE](_slot(cell, i))


@always_inline
def _cas_state(cell: Int, expected: Int64, desired: Int64) -> Bool:
    var e = expected
    return Atomic[Int64].compare_exchange(_slot(cell, _CELL_STATE), e, desired)


@always_inline
def _chain(cell: Int) -> _OpaquePtr:
    return _OpaquePtr(unsafe_from_address=cell + _CELL_CHAIN * 8)


@always_inline
def _chain_wait(cell: Int):
    external_call["KGEN_CompilerRT_AsyncRT_Wait", NoneType](_chain(cell))


@always_inline
def _chain_complete(cell: Int):
    external_call["KGEN_CompilerRT_AsyncRT_Complete", NoneType](_chain(cell))


def _destroy_cell(cell: Int):
    external_call["KGEN_CompilerRT_AsyncRT_DestroyChain", NoneType](
        _chain(cell)
    )
    Pointer[Int64, MutUntrackedOrigin](unsafe_from_address=cell).unsafe_free()


def _asyncrt_trampoline[
    start: def(_OpaquePtr) thin -> _OpaquePtr
](cell_ptr: _OpaquePtr):
    """AsyncRT work item: run ``start(arg)``, then publish completion."""
    var cell = Int(cell_ptr)
    Atomic[Int64].store[ordering=Ordering.RELEASE](
        _slot(cell, _CELL_STARTED), 1
    )
    var arg_addr = Int(_load(cell, _CELL_ARG))
    _ = start(_OpaquePtr(unsafe_from_address=arg_addr))
    if _cas_state(cell, _STATE_RUNNING, _STATE_DONE):
        _chain_complete(cell)
    else:
        # Detached. Complete before destroying: AsyncRT does not allow
        # dropping the last reference to a chain that never became
        # available.
        _chain_complete(cell)
        _destroy_cell(cell)


def asyncrt_spawn[
    start: def(_OpaquePtr) thin -> _OpaquePtr
](arg: _OpaquePtr) -> UInt64:
    """Enqueue ``start(arg)`` on the AsyncRT pool."""
    var raw = alloc(Layout[Int64](count=_CELL_SLOTS)).unsafe_leak()
    for i in range(_CELL_SLOTS):
        raw.unsafe_offset(i).unsafe_write(Int64(0))
    raw.unsafe_offset(_CELL_ARG).unsafe_write(Int64(Int(arg)))
    var cell = Int(raw)
    external_call["KGEN_CompilerRT_AsyncRT_InitializeChain", NoneType](
        _chain(cell)
    )
    # worker_id -1: no worker preference, any free worker takes it.
    external_call[
        "KGEN_CompilerRT_AsyncRT_Execute",
        NoneType,
        def(_OpaquePtr) thin -> None,
        _OpaquePtr,
        Int,
    ](
        _asyncrt_trampoline[start],
        _OpaquePtr(unsafe_from_address=cell),
        -1,
    )
    return UInt64(cell)


def asyncrt_join(cell_id: UInt64):
    """Wait for the task at ``cell_id`` to finish, then free its cell."""
    var cell = Int(cell_id)
    _chain_wait(cell)
    _destroy_cell(cell)


def asyncrt_detach(cell_id: UInt64):
    """Let the task at ``cell_id`` finish on its own."""
    var cell = Int(cell_id)
    if not _cas_state(cell, _STATE_RUNNING, _STATE_DETACHED):
        _chain_wait(cell)
        _destroy_cell(cell)


def _nudge_task(arg: _OpaquePtr):
    pass


comptime _NUDGE_EVERY_NS: Int = 1_000_000


def asyncrt_wait_started(cell_id: UInt64):
    """Block until the task at ``cell_id`` has begun running."""
    var cell = Int(cell_id)
    var last = perf_counter_ns()
    while _load(cell, _CELL_STARTED) == 0:
        var now = perf_counter_ns()
        if Int(now - last) >= _NUDGE_EVERY_NS:
            external_call[
                "KGEN_CompilerRT_AsyncRT_Execute",
                NoneType,
                def(_OpaquePtr) thin -> None,
                _OpaquePtr,
                Int,
            ](_nudge_task, _OpaquePtr(unsafe_from_address=cell), -1)
            last = now
        _ = external_call["sched_yield", c_int]()


# ── Pool liveness (fork) ────────────────────────────────────────────────────
# One process-global cell, via the stdlib's KGEN global table:
#   [0] pid the verdict belongs to, [1] verdict (_POOL_ALIVE / _POOL_DEAD).
# A forked child inherits the parent's cell, and the pid mismatch makes it
# decide again for itself.

comptime _POOL_ALIVE: Int64 = 1
comptime _POOL_DEAD: Int64 = 2


def _pool_cell_init() -> OptionalPointer[NoneType, UntrackedOrigin[mut=True]]:
    var raw = alloc(Layout[Int64](count=2)).unsafe_leak()
    raw.unsafe_offset(0).unsafe_write(Int64(0))
    raw.unsafe_offset(1).unsafe_write(Int64(0))
    return Pointer[NoneType, UntrackedOrigin[mut=True]](
        unsafe_from_address=Int(raw)
    )


def _pool_cell_destroy(p: OptionalPointer[NoneType, UntrackedOrigin[mut=True]]):
    if p:
        Pointer[Int64, MutUntrackedOrigin](
            unsafe_from_address=Int(p.value())
        ).unsafe_free()


def _pool_cell() -> Int:
    var p = _get_global[
        "flare_asyncrt_pool", _pool_cell_init, _pool_cell_destroy
    ]()
    return Int(p.value())


def _process_thread_count(pid: Int32) -> Int:
    """Threads in this process, or -1 if the OS would not say."""
    comptime if CompilationTarget.is_macos():
        comptime PROC_PIDTASKINFO: c_int = 4
        comptime TASKINFO_SIZE: Int = 96
        comptime THREADNUM_OFFSET: Int = 84
        var buf = alloc(Layout[UInt8](count=TASKINFO_SIZE)).unsafe_leak()
        var rc = external_call["proc_pidinfo", c_int](
            c_int(pid), PROC_PIDTASKINFO, UInt64(0), buf, c_int(TASKINFO_SIZE)
        )
        var n = -1
        if Int(rc) == TASKINFO_SIZE:
            n = Int(
                buf.unsafe_offset(THREADNUM_OFFSET).unsafe_bitcast[Int32]()[]
            )
        buf.unsafe_free()
        return n
    else:
        try:
            var stat: String
            with open("/proc/self/stat", "r") as f:
                stat = f.read()
            var close = stat.rfind(")")
            if close < 0:
                return -1
            # After ")": field 3 (state) is index 0, so field 20 is 17.
            var fields = stat[byte = close + 1 :].split()
            if len(fields) <= 17:
                return -1
            return Int(fields[17])
        except:
            return -1


def asyncrt_pool_alive() -> Bool:
    """True when this process's AsyncRT pool has its worker threads."""
    var cell = _pool_cell()
    var pid32 = external_call["getpid", Int32]()
    var pid = Int64(Int(pid32))
    if _load(cell, 0) == pid:
        return _load(cell, 1) == _POOL_ALIVE
    var threads = _process_thread_count(pid32)
    var alive = threads < 0 or threads >= parallelism_level() + 1
    # Verdict first, then pid: a reader that sees our pid (acquire)
    # sees our verdict.
    Atomic[Int64].store[ordering=Ordering.RELEASE](
        _slot(cell, 1), _POOL_ALIVE if alive else _POOL_DEAD
    )
    Atomic[Int64].store[ordering=Ordering.RELEASE](_slot(cell, 0), pid)
    if not alive:
        print(
            "flare: AsyncRT pool has no worker threads in pid",
            pid,
            "(forked child?); using OS threads in this process",
            file=stderr,
        )
    return alive
