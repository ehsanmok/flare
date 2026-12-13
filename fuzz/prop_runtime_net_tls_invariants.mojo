"""Property harness (mozz): Runtime, Net & TLS invariants (ENC-01/02, RT-01/05, TLS).

Checks on every fuzzer-generated input (50K runs):
  1. ENC-01: non-multicast IPv6 addresses with first group ``0x00ff`` or
     ``0x0ff0..0x0fff`` never report ``is_multicast() == True``.
  2. ENC-02: ``unix_seconds_to_civil(civil_to_unix_seconds(y, m, d, ...))``
     round-trips identically across negative and positive years.
  3. RT-01: ``TimerWheel.next_fire_ms()`` never exceeds the slot-0 promotion
     boundary when an overflow timer is scheduled at any slot ``[1, 511]``.
  4. RT-05: ``BufferPool.acquire(min_cap)`` always returns ``capacity >= min_cap``
     even after releasing shrunk handles.
  5. TLS policy: ``TlsServerConfig`` always rejects ``require_client_cert=True``
     with empty ``client_ca_bundle``.
"""

from std.collections import List
from mozz import fuzz, FuzzConfig

from flare.net.address import IpAddr
from flare.runtime.buffer_pool import BufferPool
from flare.runtime.date_cache import (
    civil_to_unix_seconds,
    unix_seconds_to_civil,
)
from flare.runtime.timer_wheel import TimerWheel
from flare.tls.acceptor import TlsServerConfig


def _target(data: List[UInt8]) raises:
    if len(data) < 3:
        return
    var mode = Int(data[0]) % 5

    if mode == 0:
        # ENC-01: 0x00ff and 0x0ff0..0x0fff MUST NOT be multicast.
        var tail = Int(data[1]) % 16
        var hex = "0123456789abcdef"
        var addr_str: String
        if (Int(data[2]) & 1) == 0:
            addr_str = "00ff::" + String(hex[byte=tail])
        else:
            addr_str = "0ff" + String(hex[byte=tail]) + "::1"
        if IpAddr.parse(addr_str).is_multicast():
            raise Error(
                "assertion failed: ENC-01 false multicast for " + addr_str
            )
    elif mode == 1:
        # ENC-02: round-trip across [-2000, +2500]
        var y = (Int(data[1]) * 17 + Int(data[2])) % 4500 - 2000
        var m = (Int(data[1]) % 12) + 1
        var d = (Int(data[2]) % 28) + 1
        var s = civil_to_unix_seconds(y, m, d, 0, 0, 0)
        var ct = unix_seconds_to_civil(s)
        if ct.year != y or ct.month != m or ct.day != d:
            raise Error("assertion failed: ENC-02 civil/unix round-trip broke")
    elif mode == 2:
        # RT-01: slot in [1, 511], overflow timer -> next_fire_ms <= 512.
        var slot = ((Int(data[1]) << 1) | (Int(data[2]) & 1)) % 511 + 1
        var tw = TimerWheel(now_ms=UInt64(0))
        var fired = List[UInt64]()
        _ = tw.advance(UInt64(slot), fired)
        var delay = 513 + (Int(data[2]) % 200)
        _ = tw.schedule(delay, UInt64(1))
        var hint = tw.next_fire_ms()
        if hint > UInt64(512):
            raise Error(
                "assertion failed: RT-01 next_fire_ms exceeded slot-0 bound"
            )
    elif mode == 3:
        # RT-05: release shrunk handle, next acquire still satisfies min_capacity.
        var min_cap = 1024 + (Int(data[1]) * 256)
        var pool = BufferPool()
        var h = pool.acquire(min_cap)
        h.bytes = List[UInt8]()
        pool.release(h^)
        var h2 = pool.acquire(min_cap)
        if h2.bytes.capacity() < min_cap:
            raise Error(
                "assertion failed: RT-05 acquire returned undersized handle"
            )
    else:
        var rejected = False
        try:
            _ = TlsServerConfig(
                cert_file="cert.pem",
                key_file="key.pem",
                require_client_cert=True,
                client_ca_bundle="",
            )
        except:
            rejected = True
        if not rejected:
            raise Error(
                "assertion failed: TLS mTLS allowed empty client_ca_bundle"
            )


def main() raises:
    var cfg = FuzzConfig(
        max_runs=50_000,
        seed=0x5254_4E45_5431,
        max_input_len=32,
        verbose=False,
    )
    fuzz(_target, cfg)
