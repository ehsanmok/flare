"""The per-stream send record of the QUIC server (``_StreamTx``).

Queued bytes are ``head[head_pos:]`` followed by ``buf[pos:]``. The
1-RTT drain frames them through ``append_range`` and ``consume``, so a
STREAM frame may take bytes from the head, the buffer or both, and the
bytes come out in order whatever the split.
"""

from std.collections import List
from std.collections.span import Span
from std.testing import TestSuite, assert_equal, assert_raises, assert_true

from flare.quic._server_types import _StreamTx


def _bytes(start: Int, n: Int) -> List[UInt8]:
    var out = List[UInt8](capacity=n)
    for i in range(n):
        out.append(UInt8((start + i) % 251))
    return out^


def _record(head_len: Int, buf_len: Int) -> _StreamTx:
    var st = _StreamTx()
    st.head = _bytes(0, head_len)
    st.buf = _bytes(head_len, buf_len)
    return st^


def _range(st: _StreamTx, start: Int, n: Int) raises -> List[UInt8]:
    var out = List[UInt8]()
    st.append_range(out, start, n)
    return out^


def test_pending_covers_head_and_buf() raises:
    assert_equal(_record(5, 7).pending(), 12)
    assert_equal(_record(0, 7).pending(), 7)
    assert_equal(_record(5, 0).pending(), 5)
    assert_equal(_StreamTx().pending(), 0)


def test_append_range_within_head_within_buf_and_across() raises:
    var st = _record(10, 20)
    assert_true(_range(st, 2, 5) == _bytes(2, 5))
    assert_true(_range(st, 12, 6) == _bytes(12, 6))
    assert_true(_range(st, 7, 10) == _bytes(7, 10))
    assert_true(_range(st, 0, 30) == _bytes(0, 30))
    assert_true(_range(st, 10, 0) == List[UInt8]())


def test_append_range_with_one_segment_empty() raises:
    assert_true(_range(_record(0, 9), 3, 6) == _bytes(3, 6))
    assert_true(_range(_record(9, 0), 3, 6) == _bytes(3, 6))


def test_append_range_appends_after_existing_bytes() raises:
    var st = _record(4, 4)
    var out = _bytes(200, 3)
    st.append_range(out, 2, 4)
    var want = _bytes(200, 3)
    want.extend(Span[UInt8, _](_bytes(2, 4)))
    assert_true(out == want)


def test_append_range_out_of_bounds_raises_untouched() raises:
    var st = _record(4, 4)
    var out = _bytes(100, 2)
    with assert_raises():
        st.append_range(out, 5, 4)
    with assert_raises():
        st.append_range(out, -1, 2)
    with assert_raises():
        st.append_range(out, 0, -1)
    assert_true(out == _bytes(100, 2))


def test_consume_across_the_boundary() raises:
    var st = _record(10, 20)
    st.consume(4)
    assert_equal(st.pending(), 26)
    assert_equal(st.off, UInt64(4))
    assert_true(_range(st, 0, 26) == _bytes(4, 26))
    st.consume(9)
    assert_equal(len(st.head), 0, "the framed head is released")
    assert_equal(st.head_pos, 0)
    assert_equal(st.pending(), 17)
    assert_equal(st.off, UInt64(13))
    assert_true(_range(st, 0, 17) == _bytes(13, 17))
    st.consume(17)
    assert_equal(st.pending(), 0)
    assert_equal(st.off, UInt64(30))
    assert_equal(len(st.buf), 0, "a drained buffer is released")


def test_bytes_appended_to_buf_follow_the_head() raises:
    var st = _record(3, 0)
    st.consume(1)
    st.buf.extend(Span[UInt8, _](_bytes(3, 5)))
    assert_true(_range(st, 0, st.pending()) == _bytes(1, 7))


def test_compaction_of_a_large_buf_is_unchanged() raises:
    comptime N = 200_000
    var st = _record(16, N)
    st.consume(16 + 150_000)
    assert_equal(st.pos, 0, "the sent prefix is compacted away")
    assert_equal(len(st.buf), N - 150_000)
    assert_equal(st.pending(), N - 150_000)
    assert_true(
        _range(st, 0, st.pending()) == _bytes(16 + 150_000, N - 150_000)
    )


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
