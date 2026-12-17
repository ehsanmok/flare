"""Unit tests for ``_compact_read_buf_drop_prefix`` in
:mod:`flare.http._server_reactor_impl`.

The per-request read-buffer compaction at the end of every
on_readable_* state-machine iteration uses this helper to shift the
trailing bytes (typically pipelined-next-request bytes that arrived
in the same recv) to the front of the buffer: in place while the
buffer is within the retention cap, into an exact-size copy above it.

Test cases
----------

1. drop everything (drop_n == len) -> empty result.
2. drop prefix shorter than buffer -> trailing bytes preserved.
3. drop with empty trailing -> empty result + no crash.
4. drop_n == 1 -> 1-byte shift, trailing bytes preserved.
5. drop_n large enough to be defensive (>= len) -> empty result.
6. defensive over-shoot (drop_n > len) -> empty result, no crash.
7. a fully consumed buffer gives its capacity back, and a fresh
   ``ConnHandle`` holds no read buffer, so idle keep-alive
   connections cost no per-connection read buffer.
8. a tail within the cap keeps the allocation for every overlap; one
   behind a large body gives the large allocation back.
"""

from std.testing import assert_equal, assert_true, TestSuite

from flare.http._server_reactor_impl import _compact_read_buf_drop_prefix
from flare.http._reactor.conn_handle import ConnHandle
from flare.net import SocketAddr
from flare.tcp import TcpListener, TcpStream


def test_drop_zero_keeps_full_buffer() raises:
    """Edge case: callers should skip drop_n=0 themselves, but
    if they don't the helper must not corrupt."""
    var buf = List[UInt8]()
    buf.append(UInt8(ord("a")))
    buf.append(UInt8(ord("b")))
    buf.append(UInt8(ord("c")))
    _compact_read_buf_drop_prefix(buf, 0)
    assert_equal(len(buf), 3)
    assert_equal(Int(buf[0]), ord("a"))
    assert_equal(Int(buf[1]), ord("b"))
    assert_equal(Int(buf[2]), ord("c"))


def test_drop_one_shifts_remaining() raises:
    var buf = List[UInt8]()
    for c in [ord("X"), ord("a"), ord("b"), ord("c")]:
        buf.append(UInt8(c))
    _compact_read_buf_drop_prefix(buf, 1)
    assert_equal(len(buf), 3)
    assert_equal(Int(buf[0]), ord("a"))
    assert_equal(Int(buf[1]), ord("b"))
    assert_equal(Int(buf[2]), ord("c"))


def test_drop_prefix_keeps_trailing() raises:
    """Pipelined-next-request shape: drop the consumed request's
    bytes, keep the next request's prefix."""
    var data = String("GET /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\n")
    var buf = List[UInt8]()
    var p = data.unsafe_ptr()
    for i in range(data.byte_length()):
        buf.append(p[unsafe_offset=i])
    var first_end = 19  # length of "GET /a HTTP/1.1\r\n\r\n"
    _compact_read_buf_drop_prefix(buf, first_end)
    assert_equal(len(buf), data.byte_length() - first_end)
    # First byte of leftover should be 'G' (start of next request).
    assert_equal(Int(buf[0]), ord("G"))


def test_drop_all_clears_buffer() raises:
    """``drop_n == len`` -> empty buffer, no crash."""
    var buf = List[UInt8]()
    for c in [ord("a"), ord("b"), ord("c")]:
        buf.append(UInt8(c))
    _compact_read_buf_drop_prefix(buf, 3)
    assert_equal(len(buf), 0)


def test_drop_more_than_len_clears_buffer() raises:
    """Defensive: over-shoot drop_n -> empty buffer, no crash."""
    var buf = List[UInt8]()
    for c in [ord("a"), ord("b"), ord("c")]:
        buf.append(UInt8(c))
    _compact_read_buf_drop_prefix(buf, 999)
    assert_equal(len(buf), 0)


def test_drop_all_releases_capacity() raises:
    """Full consumption retains small keep-alive buffers (<= 16 KiB) and
    releases oversized buffers."""
    var small = List[UInt8](capacity=8192)
    for _ in range(40):
        small.append(UInt8(ord("x")))
    _compact_read_buf_drop_prefix(small, 40)
    assert_equal(len(small), 0)
    assert_true(small.capacity() <= 16384)

    var big = List[UInt8](capacity=32768)
    for _ in range(40):
        big.append(UInt8(ord("x")))
    assert_true(big.capacity() >= 32768)
    _compact_read_buf_drop_prefix(big, 40)
    assert_equal(len(big), 0)
    assert_equal(big.capacity(), 0)


def test_drop_prefix_keeps_pipelined_tail_and_data() raises:
    """A partial drop still keeps the pipelined bytes."""
    var buf = List[UInt8](capacity=8192)
    for i in range(10):
        buf.append(UInt8(i))
    _compact_read_buf_drop_prefix(buf, 4)
    assert_equal(len(buf), 6)
    assert_equal(Int(buf[0]), 4)
    assert_equal(Int(buf[5]), 9)


def test_new_conn_handle_has_no_read_buffer() raises:
    """An accepted connection holds no read buffer until bytes arrive."""
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = UInt16(listener.local_addr().port)
    var client = TcpStream.connect(SocketAddr.localhost(port))
    var handle = ConnHandle(listener.accept())
    assert_equal(len(handle.read_buf), 0)
    assert_equal(handle.read_buf.capacity(), 0)
    _ = client^


def test_drop_from_empty_is_noop() raises:
    """Empty input + any drop_n -> still empty, no crash."""
    var buf = List[UInt8]()
    _compact_read_buf_drop_prefix(buf, 0)
    assert_equal(len(buf), 0)
    _compact_read_buf_drop_prefix(buf, 5)
    assert_equal(len(buf), 0)


def test_drop_long_buffer_preserves_byte_order() raises:
    """64-byte payload, drop 16-byte prefix, verify the remaining
    48 bytes match the original tail exactly. Catches any
    off-by-one in the memcpy bounds.
    """
    var n = 64
    var buf = List[UInt8]()
    for i in range(n):
        buf.append(UInt8(i & 0xFF))
    _compact_read_buf_drop_prefix(buf, 16)
    assert_equal(len(buf), n - 16)
    for i in range(len(buf)):
        assert_equal(Int(buf[i]), (i + 16) & 0xFF)


def _filled(n: Int, cap: Int) -> List[UInt8]:
    var buf = List[UInt8](capacity=cap)
    for i in range(n):
        buf.append(UInt8((i * 7 + i // 251) & 0xFF))
    return buf^


def test_tail_shifts_in_place_for_every_overlap() raises:
    """A tail in a buffer within the retention cap moves to the front of
    the same allocation, byte for byte, whether the old and new ranges
    overlap (keep > drop) or not, at the edges keep == drop and drop +- 1.
    """
    var n = 1000
    for drop in [1, 2, 3, 333, 499, 500, 501, 997, 999]:
        var buf = _filled(n, 8192)
        var ptr = Int(buf.unsafe_ptr())
        _compact_read_buf_drop_prefix(buf, drop)
        assert_equal(len(buf), n - drop)
        assert_true(Int(buf.unsafe_ptr()) == ptr, "drop " + String(drop))
        assert_equal(buf.capacity(), 8192)
        for i in range(len(buf)):
            var j = i + drop
            assert_equal(Int(buf[i]), (j * 7 + j // 251) & 0xFF)


def test_tail_kept_in_place_at_the_retention_cap() raises:
    """A buffer of exactly 16 KiB, the size the read path grows to after
    a kept tail, keeps its allocation."""
    var buf = _filled(16384, 16384)
    var ptr = Int(buf.unsafe_ptr())
    _compact_read_buf_drop_prefix(buf, 16000)
    assert_true(Int(buf.unsafe_ptr()) == ptr)
    assert_equal(len(buf), 384)
    assert_equal(Int(buf[0]), (16000 * 7 + 16000 // 251) & 0xFF)


def test_tail_behind_large_body_releases_capacity() raises:
    """A small tail behind a large body does not pin the body-sized
    allocation: the tail moves to an exact-size buffer."""
    var n = 300_000
    var buf = _filled(n, n)
    _compact_read_buf_drop_prefix(buf, n - 40)
    assert_equal(len(buf), 40)
    assert_true(buf.capacity() <= 16 * 1024)
    for i in range(40):
        var j = n - 40 + i
        assert_equal(Int(buf[i]), (j * 7 + j // 251) & 0xFF)


def main() raises:
    var suite = TestSuite()
    suite.test[test_tail_shifts_in_place_for_every_overlap]()
    suite.test[test_tail_kept_in_place_at_the_retention_cap]()
    suite.test[test_tail_behind_large_body_releases_capacity]()
    suite.test[test_drop_zero_keeps_full_buffer]()
    suite.test[test_drop_one_shifts_remaining]()
    suite.test[test_drop_prefix_keeps_trailing]()
    suite.test[test_drop_all_clears_buffer]()
    suite.test[test_drop_more_than_len_clears_buffer]()
    suite.test[test_drop_all_releases_capacity]()
    suite.test[test_drop_prefix_keeps_pipelined_tail_and_data]()
    suite.test[test_new_conn_handle_has_no_read_buffer]()
    suite.test[test_drop_from_empty_is_noop]()
    suite.test[test_drop_long_buffer_preserves_byte_order]()
    suite^.run()
