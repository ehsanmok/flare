"""``TimerFd``: readable once fired, and only until re-armed or disarmed."""

from std.ffi import c_int, c_uint
from std.memory import stack_allocation
from std.testing import TestSuite, assert_false, assert_true

from flare.net._libc import _poll
from flare.runtime._libc_time import monotonic_now_ms
from flare.runtime.timer_fd import TimerFd


def _readable(fd: c_int, ms: Int) -> Bool:
    var pfd = stack_allocation[8, UInt8]()
    for i in range(8):
        pfd.unsafe_offset(i).unsafe_write(0)
    pfd.unsafe_bitcast[c_int]().unsafe_write(fd)
    pfd.unsafe_offset(4).unsafe_bitcast[Int16]().unsafe_write(Int16(1))
    return _poll(pfd, c_uint(1), c_int(ms)) > 0


def test_timer_fd_fires_once_after_the_delay() raises:
    var t = TimerFd()
    assert_true(t.fd() >= 0)
    assert_false(_readable(t.fd(), 0), "a new timer is not armed")
    var t0 = monotonic_now_ms()
    t.arm(60)
    assert_false(_readable(t.fd(), 20), "fired early")
    assert_true(_readable(t.fd(), 2000), "never fired")
    assert_true(monotonic_now_ms() - t0 >= 55, "fired before its delay")
    assert_true(_readable(t.fd(), 0), "stays readable until re-armed")


def test_timer_fd_rearm_and_disarm_clear_a_fired_timer() raises:
    var t = TimerFd()
    t.arm(1)
    assert_true(_readable(t.fd(), 2000))
    t.arm(10_000)
    assert_false(_readable(t.fd(), 30), "re-arming must clear the fired state")
    t.arm(0)  # clamped to 1 ms
    assert_true(_readable(t.fd(), 2000))
    t.disarm()
    assert_false(_readable(t.fd(), 30), "disarm must clear the fired state")
    t.arm(5_000)
    t.disarm()
    assert_false(_readable(t.fd(), 30), "disarm must cancel a pending timer")
    t.disarm()  # keeps the fd open across the poll above


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
