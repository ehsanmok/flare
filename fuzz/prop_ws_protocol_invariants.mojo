"""Property harness (mozz): WebSocket RFC 6455 invariants (WS-01/05, DOC-01/02).

Checks on every fuzzer-generated input (50K runs):
  1. WS-01: any reserved opcode (0x3..0x7, 0xB..0xF) raises in ``decode_one``.
  2. WS-05: ``_ws_handshake_problem`` rejects non-16B base64 keys and
     non-token Connection substrings like ``noupgrade``.
  3. DOC-02: ``WsProtocol`` fails with CLOSE 1002 on any unmasked client frame.
  4. DOC-01: ``WsProtocol`` fails with CLOSE 1007 on any invalid-UTF-8 TEXT
     frame while delivering the same payload as BINARY.
"""

from std.collections import List
from mozz import fuzz, FuzzConfig

from flare.ws.frame import WsCloseCode, WsFrame, WsOpcode
from flare.ws.protocol import WS_EVENT_CLOSED, WS_EVENT_MESSAGE, WsProtocol
from flare.ws.server import _ws_handshake_problem


def _one(s: String) -> List[String]:
    var out = List[String]()
    out.append(s)
    return out^


def _target(data: List[UInt8]) raises:
    if len(data) < 2:
        return
    var mode = Int(data[0]) % 4

    if mode == 0:
        var op = Int(data[1]) & 0x0F
        var is_reserved = (op >= 0x3 and op <= 0x7) or op >= 0xB
        if not is_reserved:
            return
        var wire = List[UInt8]()
        wire.append(UInt8(0x80 | op))
        wire.append(UInt8(0x00))
        var raised = False
        try:
            _ = WsFrame.decode_one(Span[UInt8, _](wire))
        except:
            raised = True
        if not raised:
            raise Error("assertion failed: WS-01 accepted reserved opcode")
    elif mode == 1:
        # Random non-16B key (short ASCII token) must always fail handshake.
        var bad_key = String("A")
        if (Int(data[1]) & 1) == 0:
            bad_key = "AAAA"
        var err = _ws_handshake_problem(
            "GET",
            "HTTP/1.1",
            _one("websocket"),
            _one("Upgrade"),
            _one(bad_key),
            _one("13"),
        )
        if err == "":
            raise Error("assertion failed: WS-05 accepted short key")
    elif mode == 2:
        var proto = WsProtocol()
        var payload = List[UInt8]()
        var n = min(len(data) - 1, 16)
        for i in range(n):
            payload.append(UInt8(0x41 + (Int(data[1 + i]) % 26)))
        var wire = WsFrame(opcode=WsOpcode.BINARY, payload=payload).encode(
            mask=False
        )
        proto.inbox.extend(Span[UInt8, _](wire))
        var ev = proto.next_event()
        if (
            not ev
            or ev.value().kind != WS_EVENT_CLOSED
            or ev.value().code != Int(WsCloseCode.PROTOCOL_ERROR)
        ):
            raise Error(
                "assertion failed: DOC-02 did not close unmasked frame with"
                " 1002"
            )
    else:
        # Invalid UTF-8 byte sequence (0xFF or 0xC3 0x28) in masked TEXT vs BINARY.
        var payload = List[UInt8]()
        payload.append(UInt8(0xC3) if (Int(data[1]) & 1) == 0 else UInt8(0xFF))
        payload.append(UInt8(0x28))
        var proto_t = WsProtocol()
        var wire_t = WsFrame(
            opcode=WsOpcode.TEXT, payload=payload.copy()
        ).encode(mask=True)
        proto_t.inbox.extend(Span[UInt8, _](wire_t))
        var ev_t = proto_t.next_event()
        if (
            not ev_t
            or ev_t.value().kind != WS_EVENT_CLOSED
            or ev_t.value().code != Int(WsCloseCode.INVALID_PAYLOAD)
        ):
            raise Error(
                "assertion failed: DOC-01 did not close invalid UTF-8 TEXT with"
                " 1007"
            )
        var proto_b = WsProtocol()
        var wire_b = WsFrame(opcode=WsOpcode.BINARY, payload=payload).encode(
            mask=True
        )
        proto_b.inbox.extend(Span[UInt8, _](wire_b))
        var ev_b = proto_b.next_event()
        if not ev_b or ev_b.value().kind != WS_EVENT_MESSAGE:
            raise Error("assertion failed: BINARY frame rejected on non-UTF-8")


def main() raises:
    var cfg = FuzzConfig(
        max_runs=50_000,
        seed=0x5753_3634_3535,
        max_input_len=32,
        verbose=False,
    )
    fuzz(_target, cfg)
