"""Thread handles and CPU pinning for flare's scheduler."""

from std.collections import Optional
from std.ffi import (
    external_call,
    c_int,
    c_size_t,
    OwnedDLHandle,
    get_errno,
)
from std.memory import Layout, Pointer, alloc, unsafe_memset_zero
from std.sys.info import CompilationTarget

from ._asyncrt import (
    asyncrt_detach,
    asyncrt_join,
    asyncrt_pool_alive,
    asyncrt_spawn,
    asyncrt_wait_started,
)


comptime _OpaquePtr = Pointer[UInt8, MutUntrackedOrigin]
comptime _NullableOpaquePtr = Optional[_OpaquePtr]

comptime _KIND_OS: UInt8 = 0
comptime _KIND_ASYNCRT: UInt8 = 1


@always_inline
def _null_ptr() -> _OpaquePtr:
    """Non-null opaque sentinel for unused thread start-routine returns/args.

    Mojo 1.3 ``Pointer`` is non-nullable and aborts on address 0; C FFI calls
    that require a real ``NULL`` use ``_NullableOpaquePtr`` (``None``) instead.
    """
    return _OpaquePtr(unsafe_from_address=1)


struct ThreadHandle(Movable):
    """Owning handle to a live OS thread or AsyncRT task."""

    var _thread_id: UInt64

    var _kind: UInt8

    def __init__(out self, *, _thread_id: UInt64, _kind: UInt8 = _KIND_OS):
        self._thread_id = _thread_id
        self._kind = _kind

    @staticmethod
    def spawn[
        start: def(_OpaquePtr) thin -> _OpaquePtr
    ](arg: _OpaquePtr,) raises -> ThreadHandle:
        """Run ``start(arg)`` as a task on the AsyncRT pool."""
        # A forked child has no pool workers; see asyncrt_pool_alive.
        if asyncrt_pool_alive():
            return ThreadHandle(
                _thread_id=asyncrt_spawn[start](arg), _kind=_KIND_ASYNCRT
            )
        return ThreadHandle.spawn_os[start](arg)

    @staticmethod
    def spawn_os[
        start: def(_OpaquePtr) thin -> _OpaquePtr
    ](arg: _OpaquePtr,) raises -> ThreadHandle:
        """Spawn a dedicated OS thread (pthread) that runs ``start(arg)``."""
        var tid = UInt64(0)
        var tid_addr = Int(Pointer[UInt64, _](to=tid))
        var tid_ptr = Pointer[UInt64, MutUntrackedOrigin](
            unsafe_from_address=tid_addr
        )

        # attr == NULL means default thread attributes (PTHREAD_CREATE_JOINABLE).
        var null_attr: _NullableOpaquePtr = None

        var rc = external_call[
            "pthread_create",
            c_int,
            Pointer[UInt64, MutUntrackedOrigin],  # thread*
            _NullableOpaquePtr,  # attr*
            def(_OpaquePtr) thin -> _OpaquePtr,  # start routine
            _OpaquePtr,  # arg
        ](tid_ptr, null_attr, start, arg)

        if rc != c_int(0):
            raise Error("pthread_create failed with rc=" + String(Int(rc)))
        return ThreadHandle(_thread_id=tid)

    def join(mut self) raises:
        """Wait for the thread to finish."""
        if self._thread_id == 0:
            return
        if self._kind == _KIND_ASYNCRT:
            asyncrt_join(self._thread_id)
            self._thread_id = UInt64(0)
            return
        var null_retval: _NullableOpaquePtr = None
        var rc = external_call[
            "pthread_join",
            c_int,
            UInt64,  # thread
            _NullableOpaquePtr,  # retval** (NULL)
        ](self._thread_id, null_retval)
        if rc != c_int(0):
            raise Error("pthread_join failed with rc=" + String(Int(rc)))
        self._thread_id = UInt64(0)

    def detach(mut self) raises:
        """Detach the thread so the OS reclaims it when it exits."""
        if self._thread_id == 0:
            return
        if self._kind == _KIND_ASYNCRT:
            asyncrt_detach(self._thread_id)
            self._thread_id = UInt64(0)
            return
        var rc = external_call["pthread_detach", c_int, UInt64](self._thread_id)
        if rc != c_int(0):
            raise Error("pthread_detach failed with rc=" + String(Int(rc)))
        self._thread_id = UInt64(0)

    def wait_started(self):
        """Block until the thread has begun running its start routine."""
        if self._kind == _KIND_ASYNCRT and self._thread_id != 0:
            asyncrt_wait_started(self._thread_id)

    def pin_to_cpu(self, cpu: Int) raises:
        """Pin the thread to CPU ``cpu``."""
        if self._kind == _KIND_ASYNCRT:
            return
        comptime if CompilationTarget.is_linux():
            comptime _CPUSET_SIZE: Int = 128
            var cpuset_ptr = alloc(
                Layout[UInt8](length=_CPUSET_SIZE)
            ).unsafe_leak()
            unsafe_memset_zero(cpuset_ptr, _CPUSET_SIZE)
            var byte_idx = cpu // 8
            var bit_idx = cpu % 8
            if byte_idx < _CPUSET_SIZE:
                cpuset_ptr[unsafe_offset=byte_idx] = cpuset_ptr[
                    unsafe_offset=byte_idx
                ] | UInt8(1 << bit_idx)
            var rc = external_call[
                "pthread_setaffinity_np",
                c_int,
                UInt64,
                c_size_t,
                _OpaquePtr,  # cpu_set_t *
            ](self._thread_id, c_size_t(_CPUSET_SIZE), cpuset_ptr)
            cpuset_ptr.unsafe_free()
            if rc != c_int(0):
                raise Error(
                    "pthread_setaffinity_np failed with rc=" + String(Int(rc))
                )
        else:
            # macOS: no hard pin. Leave the scheduler alone.
            pass


comptime _CPUSET_BYTES: Int = 128


def save_thread_affinity() -> Int:
    """Snapshot the calling thread's CPU mask, for :func:`restore_thread_affinity`.
    """
    comptime if CompilationTarget.is_linux():
        var buf = alloc(Layout[UInt8](length=_CPUSET_BYTES)).unsafe_leak()
        unsafe_memset_zero(buf, _CPUSET_BYTES)
        var rc = external_call[
            "pthread_getaffinity_np", c_int, UInt64, c_size_t, _OpaquePtr
        ](current_thread_id(), c_size_t(_CPUSET_BYTES), buf)
        if rc != c_int(0):
            buf.unsafe_free()
            return 0
        return Int(buf)
    else:
        return 0


def restore_thread_affinity(saved: Int):
    """Put back the mask :func:`save_thread_affinity` returned and free it. A no-op for 0.
    """
    if saved == 0:
        return
    var buf = _OpaquePtr(unsafe_from_address=saved)
    comptime if CompilationTarget.is_linux():
        _ = external_call[
            "pthread_setaffinity_np", c_int, UInt64, c_size_t, _OpaquePtr
        ](current_thread_id(), c_size_t(_CPUSET_BYTES), buf)
    buf.unsafe_free()


def pin_target_cpu(worker_idx: Int) -> Int:
    """The CPU worker ``worker_idx`` pins to: the ``worker_idx``-th CPU of the calling thread's allowed set, wrapping round it.
    """
    comptime if CompilationTarget.is_linux():
        var buf = alloc(Layout[UInt8](length=_CPUSET_BYTES)).unsafe_leak()
        unsafe_memset_zero(buf, _CPUSET_BYTES)
        var rc = external_call[
            "sched_getaffinity", c_int, c_int, c_size_t, _OpaquePtr
        ](c_int(0), c_size_t(_CPUSET_BYTES), buf)
        var allowed = List[Int]()
        if rc == c_int(0):
            for cpu in range(_CPUSET_BYTES * 8):
                if (Int(buf[unsafe_offset=cpu // 8]) >> (cpu % 8)) & 1:
                    allowed.append(cpu)
        buf.unsafe_free()
        if len(allowed) > 0:
            return allowed[worker_idx % len(allowed)]
    return worker_idx % num_cpus()


@always_inline
def current_thread_id() -> UInt64:
    """Return the OS thread id of the calling thread (pthread_self)."""
    return external_call["pthread_self", UInt64]()


def num_cpus() -> Int:
    """Return the number of available logical CPUs."""
    comptime _SC_NPROCESSORS_ONLN_LINUX: c_int = 84
    comptime _SC_NPROCESSORS_ONLN_MACOS: c_int = 58
    comptime if CompilationTarget.is_linux():
        var rc = external_call["sysconf", Int, c_int](
            _SC_NPROCESSORS_ONLN_LINUX
        )
        if rc <= 0:
            return 1
        return rc
    else:
        var rc = external_call["sysconf", Int, c_int](
            _SC_NPROCESSORS_ONLN_MACOS
        )
        if rc <= 0:
            return 1
        return rc
