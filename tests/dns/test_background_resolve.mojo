"""Tests for ``BackgroundResolver``: a lookup on a detached thread that
signals its caller through a pipe.

``start`` returns at once and the fd turns readable when the lookup ends;
``take`` gives the same addresses as ``resolve``. A name ``resolve``
refuses finishes as a failure. One lookup at a time; the resolver is
reusable after ``take``; dropping it mid-lookup leaks no fd.
"""

from std.ffi import c_int, c_uint
from std.testing import (
    TestSuite,
    assert_equal,
    assert_false,
    assert_raises,
    assert_true,
)

from flare.dns import BackgroundResolver, resolve
from flare.net._libc import _close, _poll
from flare.net._libc_event import _pipe
from flare.runtime._libc_time import libc_nanosleep_ms


def _readable(fd: c_int, timeout_ms: Int) -> Bool:
    var pfd = List[Int32](length=2, fill=0)
    pfd[0] = Int32(fd)
    pfd[1] = 1  # POLLIN
    var n = _poll(
        pfd.unsafe_ptr().unsafe_bitcast[UInt8](), c_uint(1), c_int(timeout_ms)
    )
    return n > 0 and (Int(pfd[1]) >> 16) & 1 != 0


def _wait(mut r: BackgroundResolver) raises:
    for _ in range(100):
        if r.finished():
            return
        _ = _readable(r.fd(), 100)
    raise Error("the lookup did not finish within 10 s")


def _lowest_free_fd() raises -> Int:
    var fds = List[c_int](length=2, fill=c_int(-1))
    if _pipe(fds.unsafe_ptr()) != 0:
        raise Error("pipe failed")
    _ = _close(fds[0])
    _ = _close(fds[1])
    return Int(fds[0])


def test_lookup_signals_the_fd_and_matches_resolve() raises:
    var r = BackgroundResolver("localhost")
    assert_false(r.busy())
    assert_false(r.finished(), "nothing started")
    r.start()
    assert_true(r.busy())
    assert_true(_readable(r.fd(), 10_000), "the fd turns readable")
    _wait(r)
    var got = r.take()
    var want = resolve("localhost")
    assert_equal(len(got), len(want))
    for i in range(len(want)):
        assert_equal(String(got[i]), String(want[i]), "resolver order kept")
    assert_false(r.busy(), "idle after take")
    assert_false(_readable(r.fd(), 0), "the pipe was drained")


def test_a_refused_name_finishes_as_a_failure() raises:
    var label = String()
    for _ in range(64):
        label += "a"
    var r = BackgroundResolver(label + ".example")
    r.start()
    _wait(r)
    with assert_raises(contains="lookup failed"):
        _ = r.take()
    assert_false(r.busy())


def test_one_lookup_at_a_time_and_reuse() raises:
    var r = BackgroundResolver("127.0.0.1")
    r.start()
    with assert_raises(contains="in flight"):
        r.start()
    var idle = BackgroundResolver("127.0.0.1")
    with assert_raises(contains="no finished lookup"):
        _ = idle.take()  # never started
    _wait(r)
    assert_equal(String(r.take()[0]), "127.0.0.1")
    for _ in range(3):
        r.start()
        _wait(r)
        assert_equal(String(r.take()[0]), "127.0.0.1")


def test_drop_mid_lookup_leaks_nothing() raises:
    var base = _lowest_free_fd()
    for _ in range(10):
        var r = BackgroundResolver("localhost")
        r.start()
        _ = r^  # dropped while the helper may still run
    # Each helper closes the pipe once its lookup returns.
    for _ in range(500):
        if _lowest_free_fd() <= base:
            return
        _ = libc_nanosleep_ms(10)
    assert_true(False, "pipe fds outlived their helpers")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
