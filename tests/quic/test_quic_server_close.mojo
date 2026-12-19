"""The server's close sends CONNECTION_CLOSE and keeps a closing period
(RFC 9000 sec 10.2, 10.2.1, 11.1; QUIC-22).

Loopback tests: a real ``QuicClientConnection`` against a ``QuicListener``
in lockstep on one thread (ephemeral ports). The server closes the
connection through ``_close_for`` -- the path every connection error it
detects takes -- and the client must receive the CONNECTION_CLOSE with
the error code; packets arriving afterwards are answered with
CONNECTION_CLOSE, and the slot is reclaimed only after three PTOs.
"""

from std.collections import List
from std.collections.span import Span
from std.pathlib import Path
from std.testing import assert_equal, assert_false, assert_true

from flare.net import IpAddr, SocketAddr
from flare.quic import (
    ConnectionId,
    PACKET_TYPE_INITIAL,
    QUIC_VERSION_1,
    QuicListener,
    QuicServerConfig,
    TIMER_KIND_IDLE,
    TIMER_KIND_PTO,
    encode_long_header,
    encode_timer_token,
    encode_varint,
)
from flare.quic._server_support import _monotonic_ms
from flare.quic.client import QuicClientConnection
from flare.quic.state import CONN_STATE_CLOSED, CONN_STATE_ESTABLISHED
from flare.tls import RustlsQuicConnector


comptime _FIXDIR: String = "tests/tls/fixtures/rustls-quic-client/"


def _alpn() -> List[String]:
    var a = List[String]()
    a.append(String("h3"))
    return a^


def _bind(with_tls: Bool = True) raises -> QuicListener:
    var cfg = QuicServerConfig()
    cfg.host = String("127.0.0.1")
    cfg.port = UInt16(0)
    if with_tls:
        cfg.rustls_config.cert_chain_pem = Path(
            _FIXDIR + "cert.pem"
        ).read_text()
        cfg.rustls_config.private_key_pem = Path(
            _FIXDIR + "key.pem"
        ).read_text()
        cfg.rustls_config.alpn_protocols = _alpn()
    return QuicListener.bind(cfg)


def _established(
    mut server: QuicListener, connector: RustlsQuicConnector
) raises -> QuicClientConnection:
    var client = QuicClientConnection.start(
        server.local_addr(), connector, String("localhost")
    )
    for _ in range(60):
        _ = server.tick(timeout_ms=20)
        _ = client.poll(timeout_ms=20)
        if client.is_established():
            break
    assert_true(client.is_established(), "handshake must complete")
    for _ in range(4):
        _ = server.tick(timeout_ms=20)
        _ = client.poll(timeout_ms=20)
    return client^


def _live_slot(server: QuicListener) -> Int:
    for i in range(len(server.connections)):
        if not server.slot_free[i]:
            return i
    return -1


def _poll_close(mut client: QuicClientConnection) raises -> Bool:
    """Whether the next poll reports a CONNECTION_CLOSE; fills ``code``."""
    var ev = client.poll(timeout_ms=100)
    return ev.connection_closed


def _send_ping(mut client: QuicClientConnection) raises:
    """A 1-RTT PING straight onto the socket (no client-side guards).

    The client has already received the server's CONNECTION_CLOSE and so
    is draining (QUIC-24: a draining client builds no packet); the test
    plays a peer that did not notice, so the state is lifted for the build
    and restored."""
    var payload: List[UInt8] = [0x01]
    while len(payload) < 16:
        payload.append(0)
    var state = client.conn.state
    client.conn.state = CONN_STATE_ESTABLISHED
    var dg = client._build_1rtt(payload^, ack_eliciting=True)
    client.conn.state = state
    _ = client.sock.send_to(Span[UInt8, _](dg), client.peer)


def test_close_reaches_the_client_as_connection_close() raises:
    """Every connection error the server detects ends with silence: the
    client learned nothing and sent on until its own idle timeout."""
    var server = _bind()
    var connector = RustlsQuicConnector(
        Path(_FIXDIR + "ca.pem").read_text(), _alpn()
    )
    var client = _established(server, connector)
    var slot = _live_slot(server)
    assert_true(slot >= 0)
    server._close_for(slot, UInt64(0x05), String("stream id"))
    assert_false(server.connections[slot].alive)
    var ev = client.poll(timeout_ms=200)
    assert_true(ev.connection_closed, "no CONNECTION_CLOSE reached the client")
    assert_equal(Int(ev.error_code), 5)
    server.close()
    client.close()


def test_http3_errors_close_with_the_application_frame() raises:
    """HTTP/3 and QPACK codes travel in the application CONNECTION_CLOSE
    (0x1d, RFC 9114 sec 8); they went out as transport closes (0x1c),
    where 0x100-0x1ff means a TLS alert."""
    var server = _bind()
    var connector = RustlsQuicConnector(
        Path(_FIXDIR + "ca.pem").read_text(), _alpn()
    )
    var client = _established(server, connector)
    var slot = _live_slot(server)
    server._close_for(slot, UInt64(0x100), String(""), application=True)
    assert_equal(Int(server.connections[slot].close_frame[0]), 0x1D)
    var ev = client.poll(timeout_ms=200)
    assert_true(ev.connection_closed)
    assert_equal(Int(ev.error_code), 0x100)
    server.close()
    client.close()


def test_closing_state_answers_packets_and_lasts_three_ptos() raises:
    """RFC 9000 sec 10.2.1: in the closing state an endpoint answers
    incoming packets with CONNECTION_CLOSE; sec 10.2: the state lasts at
    least three PTOs, so the slot is not reclaimed by the next timer."""
    var server = _bind()
    var connector = RustlsQuicConnector(
        Path(_FIXDIR + "ca.pem").read_text(), _alpn()
    )
    var client = _established(server, connector)
    var slot = _live_slot(server)
    assert_true(slot >= 0)
    server._close_for(slot, UInt64(0x05), String("stream id"))
    assert_true(client.poll(timeout_ms=200).connection_closed)
    # A packet from the peer is answered with CONNECTION_CLOSE again.
    _send_ping(client)
    _ = server.tick(timeout_ms=200)
    assert_true(
        client.poll(timeout_ms=200).connection_closed,
        "a packet in the closing state was not answered",
    )
    # The measured closing period (three PTOs) can be a few ms on loopback,
    # shorter than this test's own polling. Re-arm the closing timer far in
    # the future so scheduling jitter cannot end the period; the length of
    # the period is covered by the _enter_closing arithmetic, not here.
    var old_id = server.connections[slot].idle_timer_id
    if old_id != UInt64(0):
        _ = server.timer_wheel.cancel(old_id)
    server.connections[slot].idle_timer_id = server.timer_wheel.schedule(
        after_ms=5000, token=encode_timer_token(TIMER_KIND_IDLE, slot)
    )
    # A PTO or ACK-delay timer of the slot firing now must not end the
    # closing state (it used to reclaim the slot at once).
    _ = server.timer_wheel.schedule(
        after_ms=1, token=encode_timer_token(TIMER_KIND_PTO, slot)
    )
    _ = server.advance_timers(server.timer_wheel.now_ms() + UInt64(10))
    assert_false(server.slot_free[slot], "closing ended before 3 PTOs")
    # Past the closing period the slot is reclaimed.
    _ = server.advance_timers(_monotonic_ms() + UInt64(20_000))
    assert_true(server.slot_free[slot], "closing slot never reclaimed")
    server.close()
    client.close()


def test_connection_close_answers_are_rate_limited() raises:
    """RFC 9000 sec 10.2.1: the closing endpoint limits the CONNECTION_CLOSE
    packets it sends; here the 1st, 2nd and 4th incoming packets are
    answered, not the 3rd."""
    var server = _bind()
    var connector = RustlsQuicConnector(
        Path(_FIXDIR + "ca.pem").read_text(), _alpn()
    )
    var client = _established(server, connector)
    var slot = _live_slot(server)
    server._close_for(slot, UInt64(0x05), String("stream id"))
    assert_true(client.poll(timeout_ms=200).connection_closed)
    var answered = List[Bool]()
    for _ in range(4):
        _send_ping(client)
        _ = server.tick(timeout_ms=200)
        answered.append(client.poll(timeout_ms=100).connection_closed)
    assert_true(answered[0] and answered[1])
    assert_false(answered[2], "the 3rd packet must not be answered")
    assert_true(answered[3])
    server.close()
    client.close()


def _initial(dcid: ConnectionId, scid: ConnectionId) raises -> List[UInt8]:
    var hdr = encode_long_header(
        PACKET_TYPE_INITIAL, QUIC_VERSION_1, dcid, scid, type_specific_bits=0
    )
    var out = List[UInt8]()
    for i in range(len(hdr)):
        out.append(hdr[i])
    var token_len = encode_varint(UInt64(0))
    for i in range(len(token_len)):
        out.append(token_len[i])
    var payload_len = encode_varint(UInt64(1))
    for i in range(len(payload_len)):
        out.append(payload_len[i])
    out.append(UInt8(0))
    while len(out) < 1200:
        out.append(UInt8(0))
    return out^


def test_close_before_1rtt_keys_sends_initial_close() raises:
    """RFC 9000 §10.2.3: before 1-RTT keys are installed, CONNECTION_CLOSE is
    sent in an Initial packet and enters the closing state until the closing
    timer reclaims the slot."""
    var server = _bind(with_tls=False)
    var peer = SocketAddr(IpAddr.localhost(), UInt16(1234))
    var b = List[UInt8]()
    for i in range(8):
        b.append(UInt8(0x10 + i))
    var dcid = ConnectionId(b.copy())
    var scid = ConnectionId(b^)
    _ = server.dispatch_datagram(Span[UInt8, _](_initial(dcid, scid)), peer)
    assert_equal(server.connection_count(), 1)
    server._close_for(0, UInt64(0x0A), String("early"))
    assert_false(server.connections[0].alive)
    assert_true(server.connections[0].closing)
    assert_equal(server.connections[0].close_level, 0)
    # Past the closing period the slot is reclaimed.
    _ = server.advance_timers(_monotonic_ms() + UInt64(40_000))
    assert_true(server.slot_free[0])
    server.close()


def main() raises:
    test_close_reaches_the_client_as_connection_close()
    test_http3_errors_close_with_the_application_frame()
    test_closing_state_answers_packets_and_lasts_three_ptos()
    test_connection_close_answers_are_rate_limited()
    test_close_before_1rtt_keys_sends_initial_close()
    print("test_quic_server_close: 5 passed")
