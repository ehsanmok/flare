"""Deterministic property tests for WebSocket protocol invariants.

Covers four high-impact RFC 6455 defects:
  * WS-01 (7aa8820c): ``WsFrame.decode_one`` rejects all reserved opcodes
    (0x3..0x7 and 0xB..0xF) with ``WsProtocolError`` (RFC 6455 §5.2).
  * WS-05 (ebd0a496): ``_ws_handshake_problem`` enforces GET + HTTP/1.1,
    exact comma-delimited tokens ``websocket`` / ``upgrade`` (never
    substring matches like ``noupgrade``), a single 16-byte base64
    ``Sec-WebSocket-Key``, and ``Sec-WebSocket-Version: 13``.
  * DOC-02 (ec9ec131): ``WsProtocol`` fails the session and queues
    ``CLOSE 1002`` (``PROTOCOL_ERROR``) on any unmasked client frame.
  * DOC-01 (dfe3f1f7): ``WsProtocol`` fails the session and queues
    ``CLOSE 1007`` (``INVALID_PAYLOAD``) on a non-UTF-8 TEXT message while
    still delivering arbitrary bytes in a BINARY message.
"""

from std.testing import assert_equal, assert_false, assert_true

from flare.ws.frame import WsCloseCode, WsFrame, WsOpcode
from flare.ws.protocol import WS_EVENT_CLOSED, WS_EVENT_MESSAGE, WsProtocol
from flare.ws.server import _ws_handshake_problem


def _one(s: String) -> List[String]:
    var out = List[String]()
    out.append(s)
    return out^


def test_ws_reserved_opcodes_rejected() raises:
    """WS-01: reserved opcodes 0x3..0x7 and 0xB..0xF raise WsProtocolError."""
    var valid_opcodes = List[Int]()
    valid_opcodes.append(0x0)
    valid_opcodes.append(0x1)
    valid_opcodes.append(0x2)
    valid_opcodes.append(0x8)
    valid_opcodes.append(0x9)
    valid_opcodes.append(0xA)

    for op in range(16):
        var is_valid = False
        for j in range(len(valid_opcodes)):
            if valid_opcodes[j] == op:
                is_valid = True
        # Construct an unmasked 0-length FIN frame for opcode `op`.
        var wire = List[UInt8]()
        wire.append(UInt8(0x80 | op))
        wire.append(UInt8(0x00))
        var raised = False
        try:
            _ = WsFrame.decode_one(Span[UInt8, _](wire))
        except:
            raised = True
        if is_valid:
            assert_false(raised, "valid opcode " + String(op) + " must decode")
        else:
            assert_true(
                raised,
                "WS-01: reserved opcode " + String(op) + " must raise",
            )


def test_ws_opening_handshake_validation() raises:
    """WS-05: method, version, token-not-substring, 16B base64 key, version 13.
    """
    var good_key = "dGhlIHNhbXBsZSBub25jZQ=="  # RFC 6455 §1.3 (16 bytes)
    # Valid baseline MUST succeed.
    assert_equal(
        _ws_handshake_problem(
            "GET",
            "HTTP/1.1",
            _one("websocket"),
            _one("keep-alive, Upgrade"),
            _one(good_key),
            _one("13"),
        ),
        "",
    )
    # Wrong method / wrong HTTP version MUST fail.
    assert_true(
        _ws_handshake_problem(
            "POST",
            "HTTP/1.1",
            _one("websocket"),
            _one("Upgrade"),
            _one(good_key),
            _one("13"),
        )
        != ""
    )
    assert_true(
        _ws_handshake_problem(
            "GET",
            "HTTP/1.0",
            _one("websocket"),
            _one("Upgrade"),
            _one(good_key),
            _one("13"),
        )
        != ""
    )
    # Substring traps MUST fail.
    assert_true(
        _ws_handshake_problem(
            "GET",
            "HTTP/1.1",
            _one("websocket"),
            _one("noupgrade"),
            _one(good_key),
            _one("13"),
        )
        != ""
    )
    # Short / non-16B base64 key MUST fail.
    assert_true(
        _ws_handshake_problem(
            "GET",
            "HTTP/1.1",
            _one("websocket"),
            _one("Upgrade"),
            _one("AAAA"),
            _one("13"),
        )
        != ""
    )
    # Duplicate key MUST fail.
    var dup_keys = List[String]()
    dup_keys.append(good_key)
    dup_keys.append(good_key)
    assert_true(
        _ws_handshake_problem(
            "GET",
            "HTTP/1.1",
            _one("websocket"),
            _one("Upgrade"),
            dup_keys,
            _one("13"),
        )
        != ""
    )
    # Wrong version MUST fail.
    assert_true(
        _ws_handshake_problem(
            "GET",
            "HTTP/1.1",
            _one("websocket"),
            _one("Upgrade"),
            _one(good_key),
            _one("8"),
        )
        != ""
    )


def test_ws_protocol_unmasked_client_frame_close_1002() raises:
    """DOC-02: unmasked client frame closes session with CLOSE 1002."""
    var proto = WsProtocol()
    var unmasked = WsFrame.text("hello").encode(mask=False)
    proto.inbox.extend(Span[UInt8, _](unmasked))
    var ev = proto.next_event()
    assert_true(Bool(ev))
    assert_equal(ev.value().kind, WS_EVENT_CLOSED)
    assert_equal(ev.value().code, Int(WsCloseCode.PROTOCOL_ERROR))
    assert_true(proto.failed)
    assert_true(proto.close_sent)
    # Outbox must carry a CLOSE frame with 1002 (0x03 0xEA).
    assert_true(len(proto.outbox) >= 4)
    assert_equal(proto.outbox[0], UInt8(0x88))
    assert_equal(proto.outbox[2], UInt8(0x03))
    assert_equal(proto.outbox[3], UInt8(0xEA))


def test_ws_protocol_invalid_utf8_text_close_1007() raises:
    """DOC-01: invalid UTF-8 TEXT -> CLOSE 1007; same bytes in BINARY -> delivered.
    """
    var bad_utf8 = List[UInt8]()
    bad_utf8.append(UInt8(0xC3))
    bad_utf8.append(UInt8(0x28))

    # Masked TEXT frame with invalid UTF-8 MUST fail with 1007.
    var proto_t = WsProtocol()
    var text_wire = WsFrame(
        opcode=WsOpcode.TEXT, payload=bad_utf8.copy()
    ).encode(mask=True)
    proto_t.inbox.extend(Span[UInt8, _](text_wire))
    var ev_t = proto_t.next_event()
    assert_true(Bool(ev_t))
    assert_equal(ev_t.value().kind, WS_EVENT_CLOSED)
    assert_equal(ev_t.value().code, Int(WsCloseCode.INVALID_PAYLOAD))
    assert_true(proto_t.failed)
    assert_equal(proto_t.outbox[2], UInt8(0x03))
    assert_equal(proto_t.outbox[3], UInt8(0xEF))

    # Masked BINARY frame with the exact same bytes MUST be delivered.
    var proto_b = WsProtocol()
    var bin_wire = WsFrame(
        opcode=WsOpcode.BINARY, payload=bad_utf8.copy()
    ).encode(mask=True)
    proto_b.inbox.extend(Span[UInt8, _](bin_wire))
    var ev_b = proto_b.next_event()
    assert_true(Bool(ev_b))
    assert_equal(ev_b.value().kind, WS_EVENT_MESSAGE)
    assert_false(ev_b.value().is_text)
    assert_equal(len(ev_b.value().payload), 2)


def main() raises:
    test_ws_reserved_opcodes_rejected()
    test_ws_opening_handshake_validation()
    test_ws_protocol_unmasked_client_frame_close_1002()
    test_ws_protocol_invalid_utf8_text_close_1007()
    print("PASS: test_ws_protocol_invariants_property")
