"""Regression tests for QUIC Optimistic ACK (CVE-2025-4820) and NDSS 2026
Connection Hold-On Flood defenses.

Covers:
- Periodic skipped 1-RTT packet numbers in ``QuicConnection.alloc_tx_1rtt_pn``
  with bounded ring storage (<= 8 entries).
- ``QuicListener._consume_acks`` closing with ``QUIC_PROTOCOL_VIOLATION`` (0x0a)
  when an attacker ACKs a skipped packet number.
- ``QuicServerConfig.handshake_timeout_ms`` evicting incomplete handshakes
  before ``max_idle_timeout_ms``, while completed handshakes retain the full
  idle timeout.
- ``QuicServerConfig.max_pending_handshakes`` rejecting excess unauthenticated
  Initials while still admitting new Initials once pending handshakes complete.
"""

from std.collections import List
from std.testing import assert_equal, assert_false, assert_true, TestSuite

from flare.net import IpAddr, SocketAddr
from flare.quic import (
    ConnectionId,
    LongHeader,
    PACKET_TYPE_INITIAL,
    QUIC_VERSION_1,
    QuicConnection,
    QuicListener,
    QuicServerConfig,
)
from flare.quic.state import (
    CONN_STATE_CLOSED,
    QUIC_PROTOCOL_VIOLATION,
    empty_events,
    mark_handshake_complete,
)


def _cid(seed: Int) -> ConnectionId:
    var b = List[UInt8](capacity=8)
    for i in range(8):
        b.append(UInt8((seed + i * 17) & 0xFF))
    return ConnectionId(b^)


def _fake_initial(dcid_seed: Int, scid_seed: Int) -> LongHeader:
    return LongHeader(
        packet_type=PACKET_TYPE_INITIAL,
        version=QUIC_VERSION_1,
        dcid=_cid(dcid_seed),
        scid=_cid(scid_seed),
        payload_offset=30,
    )


def _bind_cfg(
    idle_ms: UInt64 = UInt64(30_000),
    handshake_ms: UInt64 = UInt64(5_000),
    max_pending: Int = 1_024,
) raises -> QuicListener:
    var cfg = QuicServerConfig()
    cfg.host = String("127.0.0.1")
    cfg.port = UInt16(0)
    cfg.max_idle_timeout_ms = idle_ms
    cfg.handshake_timeout_ms = handshake_ms
    cfg.max_pending_handshakes = max_pending
    return QuicListener.bind(cfg)


def test_optimistic_ack_skips_packet_numbers_and_bounds_ring() raises:
    var qc = QuicConnection(_cid(1), _cid(2))
    var sent = List[UInt64]()
    for _ in range(1_000):
        var pn = qc.alloc_tx_1rtt_pn()
        sent.append(pn)
        qc.tx_1rtt_pn = pn + UInt64(1)

    assert_true(
        len(qc.skipped_1rtt_pns) > 0,
        "must periodically skip 1-RTT packet numbers",
    )
    assert_true(
        len(qc.skipped_1rtt_pns) <= 8,
        "skipped PN ring must stay bounded at <= 8",
    )

    var trap = qc.skipped_1rtt_pns[0]
    for i in range(len(sent)):
        assert_true(sent[i] != trap, "skipped PN must never be sent")

    var bad_ack = List[UInt64]()
    bad_ack.append(trap - UInt64(1))
    bad_ack.append(trap + UInt64(1))
    assert_true(
        qc.ack_hits_skipped_1rtt_pn(bad_ack),
        "ACK spanning a skipped PN must be detected",
    )

    var good_ack = List[UInt64]()
    good_ack.append(UInt64(0))
    good_ack.append(UInt64(5))
    assert_false(
        qc.ack_hits_skipped_1rtt_pn(good_ack),
        "ACK excluding skipped PNs must pass",
    )


def test_consume_acks_closes_on_skipped_pn_protocol_violation() raises:
    var listener = _bind_cfg()
    var peer = SocketAddr.localhost(44444)
    var slot = listener._accept_initial(_fake_initial(10, 11), peer)
    assert_true(slot >= 0)

    # Advance 1-RTT PNs until at least one skipped PN is recorded.
    while len(listener.connections[slot].skipped_1rtt_pns) == 0:
        var pn = listener.connections[slot].alloc_tx_1rtt_pn()
        listener.connections[slot].tx_1rtt_pn = pn + UInt64(1)
    # Send one more PN past the skipped PN so the skipped PN is < tx_1rtt_pn
    # (isolating the skipped-PN check from the >= next_pn check).
    var after = listener.connections[slot].alloc_tx_1rtt_pn()
    listener.connections[slot].tx_1rtt_pn = after + UInt64(1)

    var trap = listener.connections[slot].skipped_1rtt_pns[0]
    var ev = empty_events()
    ev.acked_ranges.append(trap)
    ev.acked_ranges.append(trap)
    listener._consume_acks(slot, ev)

    assert_true(
        listener.connections[slot].closing,
        "ACKing a skipped PN must trigger connection close",
    )
    assert_equal(
        listener.connections[slot].conn.close_error_code,
        QUIC_PROTOCOL_VIOLATION,
    )
    listener.close()


def test_handshake_timeout_evicts_incomplete_handshake_early() raises:
    var listener = _bind_cfg(
        idle_ms=UInt64(30_000), handshake_ms=UInt64(500), max_pending=16
    )
    var peer = SocketAddr.localhost(44445)
    var slot = listener._accept_initial(_fake_initial(20, 21), peer)
    assert_true(slot >= 0)
    assert_true(listener.connections[slot].alive)

    var base = listener.timer_wheel._current_tick_ms
    _ = listener.advance_timers(base + UInt64(200))
    assert_true(
        listener.connections[slot].alive,
        "slot should remain alive before handshake_timeout_ms",
    )

    _ = listener.advance_timers(base + UInt64(600))
    assert_false(
        listener.connections[slot].alive,
        "incomplete handshake must expire at handshake_timeout_ms (500ms)",
    )
    assert_true(listener.slot_free[slot])
    listener.close()


def test_completed_handshake_retains_full_idle_timeout() raises:
    var listener = _bind_cfg(
        idle_ms=UInt64(30_000), handshake_ms=UInt64(500), max_pending=16
    )
    var peer = SocketAddr.localhost(44446)
    var slot = listener._accept_initial(_fake_initial(30, 31), peer)
    assert_true(slot >= 0)

    var hs_ev = empty_events()
    mark_handshake_complete(listener.connections[slot].conn, UInt64(0), hs_ev)
    _ = listener.schedule_idle_timeout(slot)

    var base = listener.timer_wheel._current_tick_ms
    _ = listener.advance_timers(base + UInt64(2_000))
    assert_true(
        listener.connections[slot].alive,
        "completed handshake must NOT expire at handshake_timeout_ms",
    )
    listener.close()


def test_max_pending_handshakes_caps_incomplete_initials() raises:
    var listener = _bind_cfg(
        idle_ms=UInt64(30_000), handshake_ms=UInt64(5_000), max_pending=3
    )
    var peer = SocketAddr.localhost(44447)
    var s0 = listener._accept_initial(_fake_initial(40, 41), peer)
    var s1 = listener._accept_initial(_fake_initial(42, 43), peer)
    var s2 = listener._accept_initial(_fake_initial(44, 45), peer)
    assert_true(s0 >= 0 and s1 >= 0 and s2 >= 0)

    # 4th incomplete Initial must be rejected.
    var s3 = listener._accept_initial(_fake_initial(46, 47), peer)
    assert_equal(s3, -1)

    # Once one handshake completes, a new Initial is admitted again.
    var hs_ev = empty_events()
    mark_handshake_complete(listener.connections[s0].conn, UInt64(0), hs_ev)
    var s4 = listener._accept_initial(_fake_initial(48, 49), peer)
    assert_true(s4 >= 0)
    listener.close()


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
