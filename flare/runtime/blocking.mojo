"""Blocking-escape hatch: ``block_in_pool``."""

from std.ffi import external_call
from std.memory import Layout, Pointer, alloc, unsafe_memcpy
from std.sys.info import CompilationTarget

from ..http.cancel import Cancel, CancelReason
from ._thread import ThreadHandle


# Process-wide cap on concurrent pool threads. Enforced by
# ``block_in_pool`` and ``resolve_async`` via a kernel-backed POSIX
# named semaphore (see ``_pool_try_acquire`` / ``_pool_release``): a
# call that would exceed the cap raises "pool saturated" instead of
# spawning the over-limit thread, so a pathological fan-out cannot
# thread-bomb the process. The cap is shared across both entry points
# (they draw from the same pool).
comptime MAX_POOL_SIZE: Int = 32


comptime _SEM_MODE: Int32 = 0o600


@always_inline
def _o_creat() -> Int32:
    comptime if CompilationTarget.is_linux():
        return Int32(0x40)
    else:
        return Int32(0x200)


@always_inline
def _pool_sem_name() -> String:
    var pid = external_call["getpid", Int32]()
    return String("/flare_pool_") + String(Int(pid))


@always_inline
def _pool_reset():
    """Unlink the per-process pool semaphore so the next acquire recreates it at ``MAX_POOL_SIZE``.
    """
    var name = _pool_sem_name()
    _ = external_call["sem_unlink", Int32](name.unsafe_ptr())


@always_inline
def _pool_sem_open(name: String) -> Pointer[UInt8, MutUntrackedOrigin]:
    comptime if CompilationTarget.is_macos():
        return external_call["sem_open", Pointer[UInt8, MutUntrackedOrigin]](
            name.unsafe_ptr(),
            _o_creat(),
            0,
            0,
            0,
            0,
            0,
            0,
            Int(_SEM_MODE),
            Int(MAX_POOL_SIZE),
        )
    else:
        return external_call["sem_open", Pointer[UInt8, MutUntrackedOrigin]](
            name.unsafe_ptr(), _o_creat(), _SEM_MODE, Int32(MAX_POOL_SIZE)
        )


@always_inline
def _sem_open_failed(sem: Pointer[UInt8, MutUntrackedOrigin]) -> Bool:
    var addr = Int(sem)
    return addr == -1 or addr == 0


@always_inline
def _pool_try_acquire() -> Bool:
    var name = _pool_sem_name()
    var sem = _pool_sem_open(name)
    if _sem_open_failed(sem):
        return False
    var rc = external_call["sem_trywait", Int32](sem)
    _ = external_call["sem_close", Int32](sem)
    return rc == Int32(0)


@always_inline
def _pool_release():
    var name = _pool_sem_name()
    var sem = _pool_sem_open(name)
    if _sem_open_failed(sem):
        return
    _ = external_call["sem_post", Int32](sem)
    _ = external_call["sem_close", Int32](sem)


# Error message buffer size. Truncates longer Error strings.
comptime _ERR_BUF_CAP: Int = 256


@fieldwise_init
struct _Task[T: Deinitable & Movable](Movable):
    """Heap-allocated task delivered to the worker."""

    var work: def() raises thin -> Self.T

    var result_addr: Int

    var err_buf_addr: Int

    var err_len_addr: Int

    var success_addr: Int


def _block_thunk[
    T: Deinitable & Movable
](arg: Pointer[UInt8, MutUntrackedOrigin]) -> Pointer[
    UInt8, MutUntrackedOrigin
]:
    var raw = Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=Int(arg))
    var task_ptr = raw.unsafe_bitcast[_Task[T]]()
    var task = task_ptr.unsafe_take_pointee()

    var result_ptr = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=task.result_addr
    ).unsafe_bitcast[T]()
    var err_buf = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=task.err_buf_addr
    )
    var err_len_ptr = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=task.err_len_addr
    ).unsafe_bitcast[Int]()
    var success_ptr = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=task.success_addr
    )

    try:
        var result = task.work()
        result_ptr.unsafe_write(result^)
        success_ptr[unsafe_offset=0] = UInt8(1)
        err_len_ptr[unsafe_offset=0] = 0
    except e:
        var msg = String(e)
        var msg_span = msg.as_bytes()
        var n = msg.byte_length()
        if n > _ERR_BUF_CAP - 1:
            n = _ERR_BUF_CAP - 1
        unsafe_memcpy(dest=err_buf, src=msg_span.unsafe_ptr(), count=n)
        err_buf[unsafe_offset=n] = UInt8(0)  # NUL terminator
        err_len_ptr[unsafe_offset=0] = n
        success_ptr[unsafe_offset=0] = UInt8(0)

    # The submitter owns the result / err / success buffers; it
    task_ptr.unsafe_free()

    # Pointer is non-nullable; build C NULL from a runtime 0.
    var null_addr = 0
    return Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=null_addr)


def _raise_cancel(prefix: String, reason: Int) raises:
    """Raise with the prefix + per-reason suffix that test_block_in_pool pins in its assert_raises blocks.
    """
    if reason == CancelReason.PEER_CLOSED:
        raise Error(prefix + " (peer closed)")
    elif reason == CancelReason.TIMEOUT:
        raise Error(prefix + " (timeout)")
    elif reason == CancelReason.SHUTDOWN:
        raise Error(prefix + " (shutdown)")
    else:
        raise Error(prefix)


def block_in_pool[
    T: Deinitable & Movable
](work: def() raises thin -> T, cancel: Cancel) raises -> T:
    """Run ``work()`` as an AsyncRT task; wait for its result on the calling thread.
    """
    if cancel.cancelled():
        _raise_cancel("block_in_pool: cancelled", cancel.reason())

    if not _pool_try_acquire():
        raise Error(
            "block_in_pool: pool saturated (MAX_POOL_SIZE="
            + String(MAX_POOL_SIZE)
            + " concurrent pool threads)"
        )

    var result_ptr = alloc(Layout[T](count=1)).unsafe_leak()
    var err_buf = alloc(Layout[UInt8](count=_ERR_BUF_CAP)).unsafe_leak()
    var err_len_ptr = alloc(Layout[Int](count=1)).unsafe_leak()
    var success_ptr = alloc(Layout[UInt8](count=1)).unsafe_leak()

    err_len_ptr[unsafe_offset=0] = 0
    success_ptr[unsafe_offset=0] = UInt8(0)

    var task_ptr = alloc(Layout[_Task[T]](count=1)).unsafe_leak()
    task_ptr.unsafe_write(
        _Task[T](
            work=work,
            result_addr=Int(result_ptr),
            err_buf_addr=Int(err_buf),
            err_len_addr=Int(err_len_ptr),
            success_addr=Int(success_ptr),
        )
    )

    # Joining is the right primitive here: the user-visible API
    # is synchronous, so the submitter needs to wait until the worker
    var task_opaque = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=Int(task_ptr)
    )
    try:
        var handle = ThreadHandle.spawn[_block_thunk[T]](task_opaque)
        handle.join()
    except e:
        _pool_release()
        raise e^
    _pool_release()

    var success = success_ptr[unsafe_offset=0] == UInt8(1)
    var post_cancelled = cancel.cancelled()
    var post_reason = cancel.reason() if post_cancelled else CancelReason.NONE

    if success:
        var out = result_ptr.unsafe_take_pointee()
        result_ptr.unsafe_free()
        err_buf.unsafe_free()
        err_len_ptr.unsafe_free()
        success_ptr.unsafe_free()

        if post_cancelled:
            _raise_cancel("block_in_pool: cancelled mid-flight", post_reason)

        return out^

    # Failure path: copy the error message out and raise.
    var n = err_len_ptr[unsafe_offset=0]
    var msg_bytes = List[UInt8]()
    msg_bytes.resize(n, UInt8(0))
    if n > 0:
        unsafe_memcpy(dest=msg_bytes.unsafe_ptr(), src=err_buf, count=n)
    var msg = String(
        unsafe_from_utf8=Span[UInt8, origin_of(msg_bytes)](msg_bytes)
    )

    result_ptr.unsafe_free()
    err_buf.unsafe_free()
    err_len_ptr.unsafe_free()
    success_ptr.unsafe_free()

    raise Error(msg)
