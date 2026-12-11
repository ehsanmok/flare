"""Path-MTU probes must leave with the IPv4 don't-fragment bit set.

A QUIC PMTU probe larger than the path MTU is meant to be dropped by the
path and ruled out once it goes unacknowledged. If the IPv4 socket lets the
kernel fragment the probe, the fragments reach the peer and are
acknowledged, so the search can validate a size the path cannot carry as a
single datagram. The probe must therefore be sent with DF set: on Linux the
listener's IPv4 UDP socket runs with ``IP_MTU_DISCOVER`` at
``IP_PMTUDISC_PROBE`` (which also ignores a stale kernel PMTU cache), or with
``IP_DONTFRAG`` where that is the platform's control.

A platform that offers no don't-fragment control must fail closed: probing
stops at the 1200-byte base datagram size instead of fragmenting. That branch
is driven two ways: ``FLARE_QUIC_NO_DF=1`` tells the listener the control is
unavailable, and the preload in ``tests/quic/fixtures/no_df_setsockopt.c``
makes the real ``setsockopt`` call answer ``ENOPROTOOPT`` so the runtime
fallback is exercised too.
"""

from std.ffi import c_int, c_uint
from std.memory import stack_allocation
from std.os import getenv
from std.pathlib import Path
from std.sys.info import CompilationTarget
from std.testing import TestSuite, assert_equal, assert_true

from flare.net import SocketAddr
from flare.net._libc import _getsockopt, _setsockopt
from flare.quic._pmtud import PMTU_BASE
from flare.quic.client import QuicClientConnection
from flare.quic.server import QuicListener, QuicServerConfig
from flare.tls import RustlsQuicConnector
from flare.udp import UdpSocket


comptime _FIXDIR: String = "tests/tls/fixtures/rustls-quic-client/"

# Socket option values (Linux; the same level/option numbering is used by
# the BSDs for the options they provide).
comptime _SOL_IP: c_int = c_int(0)
comptime _IP_MTU_DISCOVER: c_int = c_int(10)
comptime _IP_PMTUDISC_DO: Int = 2
comptime _IP_PMTUDISC_PROBE: Int = 3
# IP_DONTFRAG: 67 on Linux, 28 on Darwin.
comptime _IP_DONTFRAG: c_int = c_int(
    28
) if CompilationTarget.is_macos() else c_int(67)


def _getsockopt_int(fd: Int, level: c_int, optname: c_int) -> Int:
    """Read one integer-valued socket option, or -1 when it is absent."""
    var val = stack_allocation[1, c_int]()
    val.unsafe_write(c_int(-1))
    var n = stack_allocation[1, c_uint]()
    n.unsafe_write(c_uint(4))
    var rc = _getsockopt(
        c_int(fd), level, optname, val.unsafe_bitcast[UInt8](), n
    )
    if rc != 0:
        return -1
    return Int(val.unsafe_load())


def _setsockopt_int(fd: Int, level: c_int, optname: c_int, value: Int) -> Bool:
    """Set one integer-valued socket option; False when it is refused."""
    var v = stack_allocation[1, c_int]()
    v.unsafe_write(c_int(value))
    return (
        _setsockopt(
            c_int(fd), level, optname, v.unsafe_bitcast[UInt8](), c_uint(4)
        )
        == 0
    )


def _dont_fragment_available() raises -> Bool:
    """Whether this process can put DF on an IPv4 UDP socket at all."""
    var s = UdpSocket.bind(SocketAddr.localhost(0))
    var ok = _setsockopt_int(
        s.fd(), _SOL_IP, _IP_MTU_DISCOVER, _IP_PMTUDISC_PROBE
    )
    if not ok:
        ok = _setsockopt_int(s.fd(), _SOL_IP, _IP_DONTFRAG, 1)
    _ = s^
    return ok


def _no_df_expected() raises -> Bool:
    """Whether the listener is meant to run without a DF control: either the
    platform refuses it or ``FLARE_QUIC_NO_DF=1`` asks for that state."""
    if getenv("FLARE_QUIC_NO_DF", "") == "1":
        return True
    return not _dont_fragment_available()


def _start_pair() raises -> Tuple[QuicListener, QuicClientConnection]:
    """A bound IPv4 listener and a client that has emitted its Initial."""
    var alpn = List[String]()
    alpn.append(String("h3"))
    var cfg = QuicServerConfig()
    cfg.host = String("127.0.0.1")
    cfg.port = UInt16(0)
    cfg.rustls_config.cert_chain_pem = Path(_FIXDIR + "cert.pem").read_text()
    cfg.rustls_config.private_key_pem = Path(_FIXDIR + "key.pem").read_text()
    cfg.rustls_config.alpn_protocols = alpn.copy()
    var listener = QuicListener.bind(cfg)
    var quic = QuicClientConnection.start(
        listener.local_addr(),
        RustlsQuicConnector(Path(_FIXDIR + "ca.pem").read_text(), alpn^),
        String("localhost"),
    )
    return (listener^, quic^)


def test_ipv4_listener_sets_dont_fragment_on_its_socket() raises:
    """The socket the listener sends probes from carries DF for the whole
    connection lifetime, not just for one datagram."""
    if _no_df_expected():
        return
    var cfg = QuicServerConfig()
    cfg.host = String("127.0.0.1")
    cfg.port = UInt16(0)
    var listener = QuicListener.bind(cfg)
    var fd = listener.udp_fd()
    comptime if CompilationTarget.is_linux():
        assert_equal(
            _getsockopt_int(fd, _SOL_IP, _IP_MTU_DISCOVER),
            _IP_PMTUDISC_PROBE,
            "IPv4 socket must probe with IP_PMTUDISC_PROBE (DF, cache ignored)",
        )
    else:
        var df = _getsockopt_int(fd, _SOL_IP, _IP_DONTFRAG)
        if df < 0:
            df = _getsockopt_int(fd, _SOL_IP, _IP_MTU_DISCOVER)
        assert_true(
            df == 1 or df == _IP_PMTUDISC_DO or df == _IP_PMTUDISC_PROBE,
            "IPv4 socket must carry a don't-fragment control",
        )
    listener.close()


def test_probes_are_acknowledged_and_grow_the_path_when_df_is_set() raises:
    """With DF available the search still runs: a probe above the base is
    sent and its acknowledgement raises the size egress fills to."""
    if _no_df_expected():
        return
    var p = _start_pair()
    ref listener = p[0]
    ref quic = p[1]
    for _ in range(60):
        _ = listener.tick(timeout_ms=10)
        _ = listener.drain_all_egress()
        _ = quic.poll(timeout_ms=10)
        if (
            quic.is_established()
            and listener.connection_count() > 0
            and listener.connections[0].pmtu.probe_size == 0
            and listener.connections[0].pmtu.current > PMTU_BASE
        ):
            break
    assert_true(quic.is_established(), "the handshake completed")
    assert_true(
        listener.connections[0].pmtu.current > PMTU_BASE,
        "an acknowledged probe raised the path above the base size",
    )
    listener.close()
    quic.close()


def test_probing_stops_at_the_base_size_when_df_is_unavailable() raises:
    """A listener told that the DF control is unavailable (or running on a
    platform that has none) must not send probes above the base size, so the
    path size never rises above 1200 and no probe is left in flight."""
    if not _no_df_expected():
        return
    var p = _start_pair()
    ref listener = p[0]
    ref quic = p[1]
    for _ in range(60):
        _ = listener.tick(timeout_ms=10)
        _ = listener.drain_all_egress()
        _ = quic.poll(timeout_ms=10)
        if (
            quic.is_established()
            and listener.connection_count() > 0
            and listener.handshake_done_sent[0]
        ):
            break
    assert_true(quic.is_established(), "the handshake completed")
    assert_true(
        listener.connection_count() > 0, "the server accepted the connection"
    )
    assert_true(listener.handshake_done_sent[0], "1-RTT is usable")
    # Let the PTO and probe timers run with the handshake behind them.
    for _ in range(40):
        _ = listener.tick(timeout_ms=10)
        _ = listener.drain_all_egress()
        _ = quic.poll(timeout_ms=10)
    ref pm = listener.connections[0].pmtu
    assert_equal(pm.current, PMTU_BASE, "egress stays at the base size")
    assert_equal(pm.probe_size, 0, "no probe is in flight")
    listener.close()
    quic.close()


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
