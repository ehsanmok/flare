"""Deterministic property tests for Runtime, Net, and TLS policy invariants.

Covers five high-impact Runtime / Net / TLS defects:
  * ENC-01 (144ed0a1): ``IpAddr.is_multicast()`` matches strictly ``ff00::/8``
    for IPv6 (``ff02::1`` is multicast; ``00ff::1`` / ``0fff::1`` printed by
    RFC 5952 as ``ff::1`` / ``fff::1`` are NOT multicast).
  * ENC-02 (5a85e66a): ``civil_to_unix_seconds`` and ``unix_seconds_to_civil``
    use floor-division era so dates before year 0 round-trip exactly and
    consecutive days differ by 86400 seconds.
  * RT-01 (8fbcfc85): ``TimerWheel.next_fire_ms()`` is always a lower bound
    (``<=`` true fire time) when overflow timers are queued after slot > 0.
  * RT-05 (8e1b2089): ``BufferPool.release()`` drops handles whose public
    ``bytes.capacity()`` was shrunk below their size class so ``acquire(n)``
    always returns capacity ``>= n``.
  * TLS policy (bb943886 / 5757276b): ``TlsServerConfig`` defaults
    ``enable_session_tickets`` to ``False``, rejects mTLS without a CA bundle,
    and rejects empty SNI hosts; ``c_str_addr`` rejects embedded NUL & empty
    TLS paths.
"""

from std.testing import assert_equal, assert_false, assert_true

from flare.net.address import IpAddr
from flare.runtime.buffer_pool import BufferPool
from flare.net.cstr import EMPTY_REJECT, c_str_addr
from flare.runtime.date_cache import (
    civil_to_unix_seconds,
    unix_seconds_to_civil,
)
from flare.runtime.timer_wheel import TimerWheel
from flare.tls.acceptor import TlsServerConfig, TlsSniCert


def test_net_ipv6_multicast_exact_ff00_8() raises:
    """ENC-01: ff00::/8 is multicast; 00ff::1 / 0fff::1 are not."""
    # Real ff00::/8 multicast addresses MUST return True.
    assert_true(IpAddr.parse("ff02::1").is_multicast())
    assert_true(IpAddr.parse("ff00::").is_multicast())
    assert_true(IpAddr.parse("ffff::1").is_multicast())

    # RFC 5952-shortened non-multicast addresses starting with "ff" MUST be False.
    assert_false(
        IpAddr.parse("00ff::1").is_multicast(),
        "ENC-01: 00ff::1 (printed ff::1) is NOT ff00::/8 multicast",
    )
    assert_false(
        IpAddr.parse("0fff::1").is_multicast(),
        "ENC-01: 0fff::1 (printed fff::1) is NOT ff00::/8 multicast",
    )
    assert_false(
        IpAddr.parse("0ff0::2").is_multicast(),
        "ENC-01: 0ff0::2 (printed ff0::2) is NOT ff00::/8 multicast",
    )


def test_runtime_civil_unix_bijection_before_year_zero() raises:
    """ENC-02: floor-division era keeps negative-year dates exact."""
    # Walk dates across year 0 and negative eras: consecutive days differ by 86400s
    # and round-trip cleanly through unix_seconds_to_civil.
    var prev = civil_to_unix_seconds(-401, 12, 31, 0, 0, 0)
    var cur = civil_to_unix_seconds(-400, 1, 1, 0, 0, 0)
    assert_equal(cur - prev, 86400)

    var years = List[Int]()
    years.append(-2000)
    years.append(-401)
    years.append(-400)
    years.append(-1)
    years.append(0)
    years.append(1)
    years.append(1970)
    years.append(2026)

    for i in range(len(years)):
        var y = years[i]
        var s = civil_to_unix_seconds(y, 2, 28, 12, 34, 56)
        var ct = unix_seconds_to_civil(s)
        assert_equal(ct.year, y)
        assert_equal(ct.month, 2)
        assert_equal(ct.day, 28)
        assert_equal(ct.hour, 12)
        assert_equal(ct.minute, 34)
        assert_equal(ct.second, 56)


def test_runtime_timer_wheel_overflow_next_fire_lower_bound() raises:
    """RT-01: next_fire_ms() <= true fire time when overflow timers exist."""
    var tw = TimerWheel(now_ms=UInt64(0))
    # Advance to slot 500 (near end of 512-slot wheel).
    var fired = List[UInt64]()
    _ = tw.advance(UInt64(500), fired)
    # Schedule timer 520ms out (fires at 1020ms, goes into overflow).
    _ = tw.schedule(520, UInt64(1))
    # Overflow promotion runs at slot-0 boundary = 512ms.
    # next_fire_ms() MUST be <= 512 (not 500 + 512 = 1012).
    var hint = tw.next_fire_ms()
    assert_true(
        hint <= UInt64(512),
        "RT-01: next_fire_ms()="
        + String(hint)
        + " exceeded promotion bound 512",
    )


def test_runtime_buffer_pool_drops_undersized_handle() raises:
    """RT-05: releasing a shrunk handle does not poison subsequent acquire()."""
    var pool = BufferPool()
    var h = pool.acquire(60_000)
    assert_true(h.bytes.capacity() >= 60_000)
    # Caller replaces public `bytes` with an empty List (capacity 0) and releases.
    h.bytes = List[UInt8]()
    pool.release(h^)

    var h2 = pool.acquire(60_000)
    assert_true(
        h2.bytes.capacity() >= 60_000,
        "RT-05: acquire(60000) returned undersized capacity "
        + String(h2.bytes.capacity()),
    )


def test_tls_config_policy_and_cstr_boundary() raises:
    """TLS policy: tickets off by default, mTLS needs CA, SNI needs host, cstr NUL/empty.
    """
    var cfg = TlsServerConfig(cert_file="cert.pem", key_file="key.pem")
    assert_false(cfg.enable_session_tickets)

    # require_client_cert=True without client_ca_bundle MUST raise.
    var mtls_rejected = False
    try:
        _ = TlsServerConfig(
            cert_file="cert.pem",
            key_file="key.pem",
            require_client_cert=True,
            client_ca_bundle="",
        )
    except:
        mtls_rejected = True
    assert_true(
        mtls_rejected,
        "TlsServerConfig allowed require_client_cert=True with empty CA bundle",
    )

    # Empty SNI host MUST raise.
    var sni_rejected = False
    try:
        var snis = List[TlsSniCert]()
        snis.append(TlsSniCert("", "cert.pem", "key.pem"))
        _ = TlsServerConfig(
            cert_file="cert.pem",
            key_file="key.pem",
            sni_certs=snis^,
        )
    except:
        sni_rejected = True
    assert_true(sni_rejected, "TlsServerConfig allowed empty SNI host")

    # c_str_addr(EMPTY_REJECT) MUST reject empty string and embedded NUL.
    var empty_rejected = False
    try:
        var empty = String("")
        _ = c_str_addr(empty, EMPTY_REJECT, "TLS certificate path")
    except:
        empty_rejected = True
    assert_true(empty_rejected)

    var nul_rejected = False
    try:
        var bad = String("cert.pem") + String(chr(0)) + String(".bak")
        _ = c_str_addr(bad, EMPTY_REJECT, "TLS certificate path")
    except:
        nul_rejected = True
    assert_true(nul_rejected)


def main() raises:
    test_net_ipv6_multicast_exact_ff00_8()
    test_runtime_civil_unix_bijection_before_year_zero()
    test_runtime_timer_wheel_overflow_next_fire_lower_bound()
    test_runtime_buffer_pool_drops_undersized_handle()
    test_tls_config_policy_and_cstr_boundary()
    print("PASS: test_runtime_net_tls_invariants_property")
