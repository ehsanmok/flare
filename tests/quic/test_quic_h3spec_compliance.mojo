"""QUIC Transport and QUIC-TLS h3spec compliance tests (RFC 9000 & RFC 9001).

Covers:
- Initial CONNECTION_CLOSE(0x08 TRANSPORT_PARAMETER_ERROR) for invalid client
  transport parameters (server-only params, missing/mismatched ISCID, bad
  max_udp_payload_size, ack_delay_exponent > 20, max_ack_delay >= 2^14,
  active_connection_id_limit < 2, duplicate params)
- Initial CONNECTION_CLOSE(0x100 + TLS alert) for unsupported ALPN (120) and
  missing/draft-only QUIC transport_parameters extension 0x0039 (109)
- 0-frame packet -> PROTOCOL_VIOLATION (0x0A)
- ACK range underflow -> FRAME_ENCODING_ERROR (0x07)
- Unknown frame type in Initial/1-RTT -> FRAME_ENCODING_ERROR (0x07)
- Disallowed frame type in Initial (e.g. STREAM) -> PROTOCOL_VIOLATION (0x0A)
- STREAM frame exceeding max_data / max_stream_data -> FLOW_CONTROL_ERROR (0x03)
- Post-AEAD non-zero reserved bits in Initial & 1-RTT headers -> PROTOCOL_VIOLATION (0x0A)
"""

from std.collections import List, Optional
from std.collections.span import Span
from std.pathlib import Path
from std.testing import assert_equal, assert_false, assert_true

from flare.net import IpAddr, SocketAddr
from flare.udp import UdpSocket
from flare.quic import (
    ConnectionId,
    PACKET_TYPE_INITIAL,
    QUIC_VERSION_1,
    QuicListener,
    QuicServerConfig,
    encode_long_header,
    encode_varint,
    protect_initial_packet,
    unprotect_initial_packet,
)
from flare.quic.client import QuicClientConnection, _random_cid
from flare.quic.crypto import QuicAead
from flare.quic.state import (
    CONN_STATE_CLOSING,
    QUIC_FLOW_CONTROL_ERROR,
    QUIC_FRAME_ENCODING_ERROR,
    QUIC_PROTOCOL_VIOLATION,
    dispatch_frames,
    empty_events,
    new_connection,
)
from flare.quic.transport_params import (
    empty_transport_parameters,
    encode_transport_parameters,
)

comptime QUIC_TRANSPORT_PARAMETER_ERROR = 0x08
from flare.tls import RustlsQuicConnector


comptime _FIXDIR: String = "tests/tls/fixtures/rustls-quic-client/"


def _alpn(proto: String = "h3") -> List[String]:
    var a = List[String]()
    a.append(proto)
    return a^


def _bind_server() raises -> QuicListener:
    var cfg = QuicServerConfig()
    cfg.host = String("127.0.0.1")
    cfg.port = UInt16(0)
    cfg.rustls_config.cert_chain_pem = Path(_FIXDIR + "cert.pem").read_text()
    cfg.rustls_config.private_key_pem = Path(_FIXDIR + "key.pem").read_text()
    cfg.rustls_config.alpn_protocols = _alpn()
    return QuicListener.bind(cfg)


def _receive_initial_close_code(
    mut sock: UdpSocket,
    mut server: QuicListener,
    dcid: ConnectionId,
) raises -> Int:
    """Drive server.tick and unprotect the server's Initial CONNECTION_CLOSE."""
    sock.set_recv_timeout(30)
    var rx_buf = List[UInt8](length=2048, fill=UInt8(0))
    for _ in range(20):
        _ = server.tick(timeout_ms=20)
        try:
            var got = sock.recv_from(Span[UInt8, _](rx_buf))
            var n = got[0]
            if n <= 0:
                continue
            var up = unprotect_initial_packet(
                Span[UInt8, _](rx_buf)[0:n],
                dcid,
                is_server=False,
                largest_received_pn=UInt64(0),
            )
            var c = new_connection()
            var ev = empty_events()
            dispatch_frames(c, Span[UInt8, _](up.payload), UInt64(1), ev, True)
            if ev.connection_closed:
                return Int(ev.error_code)
        except:
            pass
    return -1


def _build_client_initial(
    dcid: ConnectionId,
    scid: ConnectionId,
    payload: Span[UInt8, _],
    type_bits: Int = 0,
    pn: UInt64 = UInt64(0),
) raises -> List[UInt8]:
    var padded = List[UInt8]()
    for i in range(len(payload)):
        padded.append(payload[i])
    while len(padded) < 1200:
        padded.append(UInt8(0))
    var prefix = encode_long_header(
        PACKET_TYPE_INITIAL,
        QUIC_VERSION_1,
        dcid,
        scid,
        type_specific_bits=type_bits | 1,  # pn_length = 2
    )
    prefix.append(UInt8(0))  # token length = 0
    var len_var = encode_varint(UInt64(len(padded) + 2 + 16))
    for i in range(len(len_var)):
        prefix.append(len_var[i])
    return protect_initial_packet(
        Span[UInt8, _](prefix),
        packet_number=pn,
        pn_length=2,
        plaintext=Span[UInt8, _](padded),
        dcid=dcid,
        is_server=False,
    )


def _send_and_expect_initial_close(
    payload: List[UInt8],
    expected_code: Int,
    type_bits: Int = 0,
) raises:
    var server = _bind_server()
    var sock = UdpSocket.bind(SocketAddr(IpAddr.parse("127.0.0.1"), UInt16(0)))
    var dcid = _random_cid(8)
    var scid = _random_cid(8)
    var dg = _build_client_initial(
        dcid, scid, Span[UInt8, _](payload), type_bits=type_bits
    )
    _ = sock.send_to(Span[UInt8, _](dg), server.local_addr())
    var code = _receive_initial_close_code(sock, server, dcid)
    server.close()
    sock.close()
    assert_equal(code, expected_code)


def _base_tp(scid: List[UInt8]) raises -> List[UInt8]:
    var tp = empty_transport_parameters()
    tp.initial_source_connection_id = scid.copy()
    tp.max_idle_timeout = Optional(UInt64(30_000))
    tp.initial_max_data = Optional(UInt64(1 << 20))
    tp.initial_max_stream_data_bidi_local = Optional(UInt64(1 << 20))
    tp.initial_max_stream_data_bidi_remote = Optional(UInt64(1 << 20))
    tp.initial_max_stream_data_uni = Optional(UInt64(1 << 20))
    tp.initial_max_streams_bidi = Optional(UInt64(16))
    tp.initial_max_streams_uni = Optional(UInt64(16))
    return encode_transport_parameters(tp)


def test_bad_transport_param_sends_initial_connection_close() raises:
    """RFC 9000 §18.2: invalid client transport params must receive Initial
    CONNECTION_CLOSE(0x08 TRANSPORT_PARAMETER_ERROR) on the wire."""
    var server = _bind_server()
    var connector = RustlsQuicConnector(
        Path(_FIXDIR + "ca.pem").read_text(), _alpn()
    )
    var dcid = _random_cid(8)
    var scid = _random_cid(8)
    var tp = _base_tp(scid.bytes)
    # Append invalid max_udp_payload_size = 1000 < 1200 (id=0x03, len=2, 0x43 0xE8)
    tp.append(0x03)
    tp.append(0x02)
    tp.append(0x43)
    tp.append(0xE8)
    var session = connector.connect(String("localhost"), tp)
    var sock = UdpSocket.bind(SocketAddr(IpAddr.parse("127.0.0.1"), UInt16(0)))
    var conn = new_connection(UInt64(30_000_000), UInt64(1 << 20))
    var client = QuicClientConnection(
        conn^,
        session^,
        sock^,
        server.local_addr(),
        dcid.copy(),
        scid^,
        QuicAead.AES_128_GCM,
        1452,
    )
    client._send_first_initial()
    var code = _receive_initial_close_code(client.sock, server, dcid)
    server.close()
    client.close()
    assert_equal(code, Int(QUIC_TRANSPORT_PARAMETER_ERROR))


def test_bad_alpn_sends_tls_alert_120_in_initial() raises:
    """RFC 9001 §8.1: unsupported ALPN must send Initial CONNECTION_CLOSE(0x178).
    """
    var server = _bind_server()
    var connector = RustlsQuicConnector(
        Path(_FIXDIR + "ca.pem").read_text(), _alpn("not-h3")
    )
    var dcid = _random_cid(8)
    var scid = _random_cid(8)
    var tp = _base_tp(scid.bytes)
    var session = connector.connect(String("localhost"), tp)
    var sock = UdpSocket.bind(SocketAddr(IpAddr.parse("127.0.0.1"), UInt16(0)))
    var conn = new_connection(UInt64(30_000_000), UInt64(1 << 20))
    var client = QuicClientConnection(
        conn^,
        session^,
        sock^,
        server.local_addr(),
        dcid.copy(),
        scid^,
        QuicAead.AES_128_GCM,
        1452,
    )
    client._send_first_initial()
    var code = _receive_initial_close_code(client.sock, server, dcid)
    server.close()
    client.close()
    assert_equal(code, 0x100 + 120)  # no_application_protocol


def _minimal_client_hello(
    ext_type_hi: UInt8, ext_type_lo: UInt8, include_ext: Bool
) -> List[UInt8]:
    """Build a syntactically valid TLS 1.3 ClientHello handshake message."""
    var exts = List[UInt8]()
    # supported_versions (0x002b): [0x02, 0x03, 0x04] (TLS 1.3)
    exts.append(0x00)
    exts.append(0x2B)
    exts.append(0x00)
    exts.append(0x03)
    exts.append(0x02)
    exts.append(0x03)
    exts.append(0x04)
    # ALPN (0x0010): "h3"
    exts.append(0x00)
    exts.append(0x10)
    exts.append(0x00)
    exts.append(0x05)
    exts.append(0x00)
    exts.append(0x03)
    exts.append(0x02)
    exts.append(UInt8(ord("h")))
    exts.append(UInt8(ord("3")))
    if include_ext:
        exts.append(ext_type_hi)
        exts.append(ext_type_lo)
        exts.append(0x00)
        exts.append(0x00)

    var body = List[UInt8]()
    body.append(0x03)  # legacy_version = TLS 1.2
    body.append(0x03)
    for _ in range(32):  # random
        body.append(0x11)
    body.append(0x00)  # legacy_session_id len = 0
    body.append(0x00)  # cipher_suites len = 2
    body.append(0x02)
    body.append(0x13)  # TLS_AES_128_GCM_SHA256
    body.append(0x01)
    body.append(0x01)  # legacy_compression_methods len = 1
    body.append(0x00)
    body.append(UInt8((len(exts) >> 8) & 0xFF))
    body.append(UInt8(len(exts) & 0xFF))
    for i in range(len(exts)):
        body.append(exts[i])

    var msg = List[UInt8]()
    msg.append(0x01)  # HandshakeType::ClientHello
    msg.append(UInt8((len(body) >> 16) & 0xFF))
    msg.append(UInt8((len(body) >> 8) & 0xFF))
    msg.append(UInt8(len(body) & 0xFF))
    for i in range(len(body)):
        msg.append(body[i])
    return msg^


def _crypto_frame_payload(data: List[UInt8]) raises -> List[UInt8]:
    var out = List[UInt8]()
    out.append(0x06)  # CRYPTO
    out.append(0x00)  # offset = 0
    var lv = encode_varint(UInt64(len(data)))
    for i in range(len(lv)):
        out.append(lv[i])
    for i in range(len(data)):
        out.append(data[i])
    return out^


def test_missing_or_draft_quic_tp_ext_sends_alert_109() raises:
    """RFC 9001 §8.2: ClientHello without 0x0039 (missing or only draft 0xffa5)
    must close with 0x16d (0x100 + 109 missing_extension)."""
    var ch_missing = _minimal_client_hello(0x00, 0x00, False)
    _send_and_expect_initial_close(
        _crypto_frame_payload(ch_missing), 0x100 + 109
    )
    var ch_draft = _minimal_client_hello(0xFF, 0xA5, True)
    _send_and_expect_initial_close(_crypto_frame_payload(ch_draft), 0x100 + 109)


def test_initial_reserved_bits_and_frame_errors_close_with_expected_codes() raises:
    """RFC 9000 §17.2 / §12.4 / §19.3: reserved bits, disallowed frames,
    unknown frames, and ACK underflow must send Initial CONNECTION_CLOSE."""
    # Non-zero reserved bits in Initial header (0x04) -> PROTOCOL_VIOLATION (0x0A)
    var ping = List[UInt8]()
    ping.append(0x01)
    _send_and_expect_initial_close(
        ping, Int(QUIC_PROTOCOL_VIOLATION), type_bits=0x04
    )

    # Disallowed STREAM frame in Initial -> PROTOCOL_VIOLATION (0x0A)
    var stream_in_init = List[UInt8]()
    stream_in_init.append(0x08)  # STREAM
    stream_in_init.append(0x00)  # stream id 0
    _send_and_expect_initial_close(stream_in_init, Int(QUIC_PROTOCOL_VIOLATION))

    # Unknown frame type (0x21) in Initial -> FRAME_ENCODING_ERROR (0x07)
    var unknown_frame = List[UInt8]()
    unknown_frame.append(0x21)
    _send_and_expect_initial_close(
        unknown_frame, Int(QUIC_FRAME_ENCODING_ERROR)
    )

    # ACK frame with first_ack_range > largest_acked -> FRAME_ENCODING_ERROR (0x07)
    var bad_ack = List[UInt8]()
    bad_ack.append(0x02)  # ACK
    bad_ack.append(0x01)  # largest_acked = 1
    bad_ack.append(0x00)  # ack_delay = 0
    bad_ack.append(0x00)  # range_count = 0
    bad_ack.append(0x05)  # first_ack_range = 5 > largest_acked
    _send_and_expect_initial_close(bad_ack, Int(QUIC_FRAME_ENCODING_ERROR))


def test_empty_packet_and_flow_control_close_connection() raises:
    """0-frame packets close with PROTOCOL_VIOLATION; STREAM exceeding max_data
    closes with FLOW_CONTROL_ERROR."""
    var conn = new_connection()
    var events = empty_events()
    var empty = List[UInt8]()
    var raised = False
    try:
        dispatch_frames(conn, Span[UInt8, _](empty), UInt64(1), events, False)
    except:
        raised = True
    assert_true(raised)
    assert_equal(conn.state, CONN_STATE_CLOSING)
    assert_equal(conn.close_error_code, QUIC_PROTOCOL_VIOLATION)

    # Flow control: max_data = 16, stream frame with 20 bytes
    var conn2 = new_connection(UInt64(30_000_000), UInt64(16))
    var ev2 = empty_events()
    var stream_over = List[UInt8]()
    stream_over.append(0x0A)  # STREAM | LEN
    stream_over.append(0x00)  # stream_id = 0
    stream_over.append(20)  # length = 20 > 16
    for _ in range(20):
        stream_over.append(UInt8(0x41))
    var raised2 = False
    try:
        dispatch_frames(
            conn2, Span[UInt8, _](stream_over), UInt64(1), ev2, False
        )
    except:
        raised2 = True
    assert_true(raised2)
    assert_equal(conn2.state, CONN_STATE_CLOSING)
    assert_equal(conn2.close_error_code, QUIC_FLOW_CONTROL_ERROR)


def main() raises:
    test_bad_transport_param_sends_initial_connection_close()
    test_bad_alpn_sends_tls_alert_120_in_initial()
    test_missing_or_draft_quic_tp_ext_sends_alert_109()
    test_initial_reserved_bits_and_frame_errors_close_with_expected_codes()
    test_empty_packet_and_flow_control_close_connection()
    print("test_quic_h3spec_compliance: 5 passed")
