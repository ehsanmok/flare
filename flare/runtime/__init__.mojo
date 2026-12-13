"""``flare.runtime`` — event-loop primitives for the Stage 1 reactor."""

from .event import (
    Event,
    INTEREST_READ,
    INTEREST_WRITE,
    EVENT_READABLE,
    EVENT_WRITABLE,
    EVENT_ERROR,
    EVENT_HUP,
    WAKEUP_TOKEN,
    LISTENER_TOKEN,
)
from .reactor import Reactor
from .timer_wheel import TimerWheel
from ._thread import num_cpus
from .frontend import Frontend
from .scheduler import Scheduler, default_worker_count
from .pool import Pool, PoolableConn
from .buffer_pool import BufferHandle, BufferPool
from .iovec import IoVecBuf, writev_buf, writev_buf_all
from .io_uring import (
    IoUringRing,
    IoUringParams,
    is_io_uring_available,
    io_uring_setup,
    io_uring_enter,
    io_uring_register,
    SYS_IO_URING_SETUP,
    SYS_IO_URING_ENTER,
    SYS_IO_URING_REGISTER,
)
from .blocking import block_in_pool, MAX_POOL_SIZE
from ._libc_time import libc_usleep, libc_nanosleep_ms, monotonic_now_ms
from .handoff import HandoffPolicy, HandoffQueue, WorkerHandoffPool
from .date_cache import DateCache
from .shared_cache import SharedCache, MAX_KEY_BYTES
