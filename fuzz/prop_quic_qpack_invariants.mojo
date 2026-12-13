"""Property harness (mozz): QPACK decoded cap + QUIC-09 / QUIC-10 invariants.

Checks on every fuzzer-generated input (50K runs):
  1. QPACK decoded field section size cap: N repeated static-indexed lines
     succeed at budget == N*42 and raise ``field section above limit`` at
     budget == N*42 - 1.
  2. QUIC-10: ``initial_max_streams_{bidi,uni}`` values above ``2^60`` are
     always rejected by ``decode_transport_parameters``.
  3. QUIC-09: a server ``QuicConnection`` rejects any plaintext payload
     containing ``HANDSHAKE_DONE`` (0x1E) with ``PROTOCOL_VIOLATION``.
"""

from std.collections import List
from mozz import fuzz, FuzzConfig

from flare.qpack.codec import decode_field_section
from flare.quic._server_types import QuicConnection
from flare.quic.packet import ConnectionId
from flare.quic.state import CONN_STATE_CLOSING
from flare.quic.transport_params import (
    TP_ID_INITIAL_MAX_STREAMS_BIDI,
    TP_ID_INITIAL_MAX_STREAMS_UNI,
    decode_transport_parameters,
)
from flare.quic.varint import encode_varint


def _target(data: List[UInt8]) raises:
    if len(data) < 3:
        return
    var mode = Int(data[0]) % 3

    if mode == 0:
        var count = (Int(data[1]) % 32) + 1
        var wire = List[UInt8](capacity=2 + count)
        wire.append(UInt8(0))
        wire.append(UInt8(0))
        for _ in range(count):
            wire.append(UInt8(0xC0 | 17))  # ":method: GET" -> 42 decoded bytes
        var total = UInt64(count * 42)
        var got = decode_field_section(Span[UInt8, _](wire), total)
        if len(got) != count:
            raise Error("assertion failed: QPACK count mismatch at exact cap")
        var rejected = False
        try:
            _ = decode_field_section(Span[UInt8, _](wire), total - UInt64(1))
        except e:
            rejected = "field section above limit" in String(e)
        if not rejected:
            raise Error("assertion failed: QPACK decoder bypassed decoded cap")
    elif mode == 1:
        var tp_id = (
            TP_ID_INITIAL_MAX_STREAMS_BIDI if (Int(data[1]) & 1)
            == 0 else TP_ID_INITIAL_MAX_STREAMS_UNI
        )
        var delta = UInt64(Int(data[2]) + 1)
        var val = (UInt64(1) << 60) + delta
        var vb = encode_varint(val)
        var ib = encode_varint(UInt64(tp_id))
        var lb = encode_varint(UInt64(len(vb)))
        var wire = List[UInt8]()
        for b in ib:
            wire.append(b)
        for b in lb:
            wire.append(b)
        for b in vb:
            wire.append(b)
        var accepted = True
        try:
            _ = decode_transport_parameters(Span[UInt8, _](wire))
        except:
            accepted = False
        if accepted:
            raise Error(
                "assertion failed: QUIC-10 accepted initial_max_streams > 2^60"
            )
    else:
        var cid1 = ConnectionId(List[UInt8](length=8, fill=data[1]))
        var cid2 = ConnectionId(List[UInt8](length=8, fill=data[2]))
        var qc = QuicConnection(cid1, cid2)
        var n_pad = Int(data[1]) % 4
        var payload = List[UInt8](capacity=n_pad + 1)
        for _ in range(n_pad):
            payload.append(UInt8(0x00))  # PADDING
        payload.append(UInt8(0x1E))  # HANDSHAKE_DONE
        var rejected = False
        try:
            _ = qc.dispatch_plaintext(
                Span[UInt8, _](payload), UInt64(1_000_000), UInt64(0)
            )
        except e:
            rejected = "PROTOCOL_VIOLATION" in String(e)
        if not rejected or qc.conn.state != CONN_STATE_CLOSING:
            raise Error(
                "assertion failed: QUIC-09 server accepted HANDSHAKE_DONE"
            )


def main() raises:
    var cfg = FuzzConfig(
        max_runs=50_000,
        seed=0x5155_4943_5150,
        max_input_len=32,
        verbose=False,
    )
    fuzz(_target, cfg)
