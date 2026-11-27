"""``TimerFd``: a one-shot monotonic timer as a pollable fd.

For code that can only wait on an fd (a deferred response parks on
``Poll.readable(fd)``): the fd turns readable when the timer fires and
stays readable until the timer is armed again or disarmed. Linux uses
``timerfd``; macOS uses a private kqueue holding one ``EVFILT_TIMER``.
Not thread-safe: one owner thread.
"""

from std.ffi import c_int, external_call, get_errno
from std.memory import stack_allocation
from std.sys.info import CompilationTarget

from flare.net._libc import _close, _strerror
from flare.net._libc_event import (
    EVFILT_TIMER,
    EV_ADD,
    EV_DELETE,
    EV_ONESHOT,
    KEVENT_SIZE,
    _kevent,
    _kevent_set,
    _kqueue,
)
from flare.net.error import NetworkError

comptime _CLOCK_MONOTONIC: c_int = 1
comptime _TFD_NONBLOCK: c_int = 0o4000
comptime _TFD_CLOEXEC: c_int = 0o2000000
comptime _TIMER_IDENT: UInt64 = 1


struct TimerFd(Movable):
    var _fd: c_int

    def __init__(out self) raises:
        """A disarmed timer.

        Raises:
            NetworkError: If the fd cannot be created (fd limit).
        """
        comptime if CompilationTarget.is_macos():
            self._fd = _kqueue()
        else:
            self._fd = external_call["timerfd_create", c_int](
                _CLOCK_MONOTONIC, _TFD_NONBLOCK | _TFD_CLOEXEC
            )
        if self._fd < 0:
            var e = get_errno()
            raise NetworkError(_strerror(e.value) + " (timer fd)", Int(e.value))

    def __deinit__(deinit self):
        if self._fd >= 0:
            _ = _close(self._fd)

    def fd(self) -> c_int:
        """The fd to wait on for readability; borrowed."""
        return self._fd

    def arm(self, ms: Int) raises:
        """Fire once, ``ms`` milliseconds from now (at least 1). Replaces
        any earlier setting and clears a timer that already fired.

        Raises:
            NetworkError: If the OS refuses the setting.
        """
        self._set(ms if ms > 0 else 1)

    def disarm(self):
        """Cancel the timer and clear it if it already fired."""
        try:
            self._set(0)
        except:
            pass

    def _set(self, ms: Int) raises:
        comptime if CompilationTarget.is_macos():
            # A fired one-shot stays queued on the kqueue until fetched:
            # delete the timer, fetch what is queued, then add it again.
            var ch = stack_allocation[KEVENT_SIZE, UInt8]()
            var ev = stack_allocation[KEVENT_SIZE, UInt8]()
            var zero = stack_allocation[16, UInt8]()
            for i in range(16):
                zero.unsafe_offset(i).unsafe_write(0)
            _kevent_set(ch, _TIMER_IDENT, EVFILT_TIMER, EV_DELETE, 0, 0, 0)
            _ = _kevent(self._fd, ch, c_int(1), ev, c_int(0), zero)
            _ = _kevent(self._fd, ch, c_int(0), ev, c_int(1), zero)
            if ms == 0:
                return
            _kevent_set(
                ch,
                _TIMER_IDENT,
                EVFILT_TIMER,
                EV_ADD | EV_ONESHOT,
                0,
                Int64(ms),
                0,
            )
            if _kevent(self._fd, ch, c_int(1), ev, c_int(0), zero) < 0:
                var e = get_errno()
                raise NetworkError(
                    _strerror(e.value) + " (kevent timer)", Int(e.value)
                )
        else:
            # struct itimerspec: it_interval (0: one-shot), then it_value.
            # Setting it also resets the expiration count, so a fired
            # timer stops reading as ready.
            var its = stack_allocation[4, Int64]()
            its[unsafe_offset=0] = 0
            its[unsafe_offset=1] = 0
            its[unsafe_offset=2] = Int64(ms // 1000)
            its[unsafe_offset=3] = Int64((ms % 1000) * 1_000_000)
            var rc = external_call["timerfd_settime", c_int](
                self._fd, c_int(0), Int(its), 0
            )
            if rc < 0:
                var e = get_errno()
                raise NetworkError(
                    _strerror(e.value) + " (timerfd_settime)", Int(e.value)
                )
