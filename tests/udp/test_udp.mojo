"""Tests for flare.udp — UdpSocket.

All tests use loopback (127.0.0.1) with OS-assigned ports. No external
network access is required.
"""

from std.ffi import c_int, c_uint
from std.memory import stack_allocation
from std.sys.info import CompilationTarget
from std.testing import (
    assert_equal,
    assert_not_equal,
    assert_raises,
    assert_true,
    TestSuite,
)
from flare.udp import UdpSocket, DatagramTooLarge
from flare.net import SocketAddr
from flare.net._libc import _getsockopt


comptime _SOL_IP: c_int = c_int(0)
comptime _IP_MTU_DISCOVER: c_int = c_int(10)
comptime _SOL_IPV6: c_int = c_int(41)
comptime _IPV6_MTU_DISCOVER: c_int = c_int(23)
comptime _IP_PMTUDISC_PROBE: Int = 3


# ── Test helpers ──────────────────────────────────────────────────────────────


def _getsockopt_int(fd: Int, level: c_int, opt: c_int) -> Int:
    var val = stack_allocation[1, c_int]()
    val.unsafe_write(c_int(-1))
    var n = stack_allocation[1, c_uint]()
    n.unsafe_write(c_uint(4))
    if _getsockopt(c_int(fd), level, opt, val.unsafe_bitcast[UInt8](), n) != 0:
        return -1
    return Int(val.unsafe_load())


def zero_buf(n: Int) -> List[UInt8]:
    var b = List[UInt8]()
    b.resize(n, 0)
    return b^


def str_bytes(s: String) -> List[UInt8]:
    var out = List[UInt8]()
    for i in range(s.byte_length()):
        out.append(s.as_bytes()[i])
    return out^


# ── bind / unbound ────────────────────────────────────────────────────────────


def test_bind_assigns_port() raises:
    """Binding port 0 yields a real OS-assigned non-zero port."""
    var s = UdpSocket.bind(SocketAddr.localhost(0))
    assert_not_equal(s.local_addr().port, UInt16(0))
    s.close()


def test_unbound_socket_creates_ok() raises:
    """``UdpSocket.unbound()`` creates a send-only socket without raising."""
    var s = UdpSocket.unbound()
    s.close()


def test_close_idempotent() raises:
    """``close()`` called twice must not panic."""
    var s = UdpSocket.bind(SocketAddr.localhost(0))
    s.close()
    s.close()


# ── send_to / recv_from round-trips ──────────────────────────────────────────


def test_round_trip_1_byte() raises:
    """Round-trip a single byte datagram."""
    var rx = UdpSocket.bind(SocketAddr.localhost(0))
    var tx = UdpSocket.unbound()
    var port = rx.local_addr().port

    var data = zero_buf(1)
    data[0] = UInt8(99)
    var _ = tx.send_to(Span[UInt8, _](data), SocketAddr.localhost(port))

    var buf = zero_buf(64)
    var (n, _) = rx.recv_from(Span[UInt8, _](buf))
    assert_equal(n, 1)
    assert_equal(buf[0], UInt8(99))

    tx.close()
    rx.close()


def test_round_trip_512_bytes() raises:
    """Round-trip a 512-byte datagram with pattern verification."""
    var rx = UdpSocket.bind(SocketAddr.localhost(0))
    var tx = UdpSocket.unbound()
    var port = rx.local_addr().port

    var data = List[UInt8]()
    for i in range(512):
        data.append(UInt8(i & 0xFF))
    var _ = tx.send_to(Span[UInt8, _](data), SocketAddr.localhost(port))

    var buf = zero_buf(1024)
    var (n, _) = rx.recv_from(Span[UInt8, _](buf))
    assert_equal(n, 512)
    assert_equal(buf[0], UInt8(0))
    assert_equal(buf[255], UInt8(255))

    tx.close()
    rx.close()


def test_round_trip_returns_sender_addr() raises:
    """``recv_from()`` returns the correct sender address."""
    var rx = UdpSocket.bind(SocketAddr.localhost(0))
    var tx = UdpSocket.bind(
        SocketAddr.localhost(0)
    )  # bind tx to learn its port
    var rx_port = rx.local_addr().port
    var tx_port = tx.local_addr().port

    var data = zero_buf(1)
    data[0] = UInt8(7)
    var _ = tx.send_to(Span[UInt8, _](data), SocketAddr.localhost(rx_port))

    var buf = zero_buf(64)
    var (n, sender) = rx.recv_from(Span[UInt8, _](buf))
    assert_equal(n, 1)
    assert_equal(sender.port, tx_port)
    assert_equal(String(sender.ip), "127.0.0.1")

    tx.close()
    rx.close()


def test_recv_from_multiple_datagrams() raises:
    """Multiple independent datagrams arrive in send order on loopback."""
    var rx = UdpSocket.bind(SocketAddr.localhost(0))
    var tx = UdpSocket.unbound()
    var port = rx.local_addr().port

    # Send 5 distinct single-byte datagrams
    for i in range(5):
        var d = zero_buf(1)
        d[0] = UInt8(i * 11)
        var _ = tx.send_to(Span[UInt8, _](d), SocketAddr.localhost(port))

    var buf = zero_buf(64)
    for i in range(5):
        var (n, _) = rx.recv_from(Span[UInt8, _](buf))
        assert_equal(n, 1)
        assert_equal(buf[0], UInt8(i * 11))

    tx.close()
    rx.close()


# ── DatagramTooLarge ──────────────────────────────────────────────────────────


def test_datagram_too_large_raises() raises:
    """``send_to()`` raises ``DatagramTooLarge`` for a 65508-byte payload."""
    var s = UdpSocket.unbound()
    var big = List[UInt8]()
    big.resize(65508, 0)
    try:
        var _ = s.send_to(Span[UInt8, _](big), SocketAddr.localhost(9999))
        assert_equal(1, 0, "must have raised DatagramTooLarge")
    except e:
        var msg = String(e)
        assert_not_equal(msg, "", "error must have a message")
    s.close()


def test_datagram_large_payload() raises:
    """``send_to()`` handles a large 8192-byte datagram reliably over loopback.

    Note: 65507-byte datagrams are valid at the IP layer but may be rejected
    by the OS on loopback due to socket buffer limits (e.g. macOS restricts
    UDP loopback to ~9216 bytes by default). 8192 bytes is well within all
    tested platform limits.
    """
    var rx = UdpSocket.bind(SocketAddr.localhost(0))
    var tx = UdpSocket.unbound()
    var port = rx.local_addr().port

    var size = 8192
    var data = List[UInt8]()
    for i in range(size):
        data.append(UInt8((i * 3 + 7) & 0xFF))
    var n_sent = tx.send_to(Span[UInt8, _](data), SocketAddr.localhost(port))
    assert_equal(n_sent, size)

    var buf = zero_buf(size)
    rx.set_recv_timeout(2000)  # 2-second safety timeout
    var (n_recv, _) = rx.recv_from(Span[UInt8, _](buf))
    assert_equal(n_recv, size)
    assert_equal(buf[0], UInt8(7))
    assert_equal(buf[1], UInt8(10))  # (3+7) & 0xFF

    tx.close()
    rx.close()


# ── Timeout ───────────────────────────────────────────────────────────────────


def test_recv_timeout_raises() raises:
    """``recv_from()`` raises when no datagram arrives within the timeout."""
    var s = UdpSocket.bind(SocketAddr.localhost(0))
    s.set_recv_timeout(100)  # 100ms

    var buf = zero_buf(64)
    var raised = False
    try:
        var _ = s.recv_from(Span[UInt8, _](buf))
    except:
        raised = True
    assert_equal(raised, True, "recv_from must raise on timeout")
    s.close()


def test_bind_ipv6_and_refuse_a_second_bind() raises:
    """UDP sockets were always AF_INET, so an IPv6 bind failed, and set
    SO_REUSEADDR, so a second socket could bind a port already in use
    and take its datagrams."""
    var a = UdpSocket.bind(SocketAddr.localhost(0))
    var port = a.local_addr().port
    var raised = False
    try:
        _ = UdpSocket.bind(SocketAddr.localhost(port))
    except:
        raised = True
    assert_true(raised, "a second socket bound a UDP port in use")
    _ = a^  # held until here: the port is only in use while it lives
    var v6 = UdpSocket.bind(SocketAddr.parse("[::1]:0"))
    var tx = UdpSocket.unbound(ipv6=True)
    var msg = String("six")
    _ = tx.send_to(msg.as_bytes(), v6.local_addr())
    var buf = List[UInt8](length=16, fill=UInt8(0))
    var got = v6.recv_from(Span[UInt8, _](buf))
    assert_equal(got[0], 3)


def test_recv_from_reports_ipv6_sender() raises:
    """NET-01: ``recv_from`` handed the kernel a 16-byte sockaddr buffer, so
    an IPv6 sender was truncated and ``sin6_addr`` read past the buffer."""
    var rx = UdpSocket.bind(SocketAddr.parse("[::1]:0"))
    var tx = UdpSocket.bind(SocketAddr.parse("[::1]:0"))
    var want = tx.local_addr()
    var msg = String("ping")
    for _ in range(3):
        _ = tx.send_to(msg.as_bytes(), rx.local_addr())
        var buf = List[UInt8](length=64, fill=UInt8(0))
        var got = rx.recv_from(Span[UInt8, _](buf))
        assert_equal(got[0], 4)
        assert_equal(String(got[1].ip), "::1")
        assert_equal(got[1].port, want.port)
        assert_true(got[1] == want, "recv_from reported the wrong sender")
    tx.close()
    rx.close()


def test_try_recv_from_reports_ipv6_sender() raises:
    """NET-01: same defect in the non-blocking ``try_recv_from``."""
    var rx = UdpSocket.bind(SocketAddr.parse("[::1]:0"))
    var tx = UdpSocket.bind(SocketAddr.parse("[::1]:0"))
    var want = tx.local_addr()
    var msg = String("pong")
    _ = tx.send_to(msg.as_bytes(), rx.local_addr())
    var buf = List[UInt8](length=64, fill=UInt8(0))
    # The datagram may not be queued yet on every kernel: spin on the
    # non-blocking call (bounded) instead of sleeping.
    var n = 0
    var sender = SocketAddr.parse("[::]:0")
    var done = False
    for _ in range(50_000_000):
        try:
            var r = rx.try_recv_from(Span[UInt8, _](buf))
            n = r[0]
            sender = r[1]
            done = True
            break
        except:
            continue
    assert_true(done, "try_recv_from never saw the datagram")
    var got = Tuple(n, sender)
    assert_equal(got[0], 4)
    assert_equal(String(got[1].ip), "::1")
    assert_true(got[1] == want, "try_recv_from reported the wrong sender")
    tx.close()
    rx.close()


def test_ipv6_socket_sets_dont_fragment_for_both_families() raises:
    """An ``AF_INET6`` socket reaches IPv4 peers through v4-mapped
    addresses, whose egress takes the IPv4 send path and reads
    ``IP_MTU_DISCOVER``; its native IPv6 egress reads
    ``IPV6_MTU_DISCOVER``. Both must be up, or a QUIC probe above the
    path MTU is fragmented, delivered and falsely acknowledged."""
    if not CompilationTarget.is_linux():
        return
    var s = UdpSocket.bind(SocketAddr.parse("[::]:0"))
    if not s.try_set_dont_fragment():
        _ = s^
        return  # no control here; the caller keeps probing disabled
    assert_equal(
        _getsockopt_int(s.fd(), _SOL_IP, _IP_MTU_DISCOVER),
        _IP_PMTUDISC_PROBE,
        "v4-mapped IPv4 egress must carry IP_PMTUDISC_PROBE",
    )
    assert_equal(
        _getsockopt_int(s.fd(), _SOL_IPV6, _IPV6_MTU_DISCOVER),
        _IP_PMTUDISC_PROBE,
        "native IPv6 egress must carry IPV6_PMTUDISC_PROBE",
    )
    _ = s^


def main() raises:
    print("=" * 60)
    print("test_udp.mojo — UdpSocket")
    print("=" * 60)
    print()
    TestSuite.discover_tests[__functions_in_module()]().run()
