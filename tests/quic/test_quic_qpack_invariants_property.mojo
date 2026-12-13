"""Deterministic property tests for QUIC & QPACK protocol invariants.

Covers three high-impact RFC 9204 / RFC 9000 defects:
  * CVE-2025-64702 class (65a5af55): ``decode_field_section`` and
    ``decode_field_section_dynamic`` cap the *decoded* field section size
    (``sum(name + value + 32)``) at ``max_field_section_size`` as each
    line is decoded, preventing 1-byte indexed-line amplification bombs.
  * QUIC-10 (a788265d): ``decode_transport_parameters`` accepts
    ``initial_max_streams_bidi`` and ``initial_max_streams_uni`` up to
    ``2^60`` and rejects any value ``> 2^60`` per RFC 9000 §18.2.
  * QUIC-09 (0fc661cf): a server-role ``QuicConnection`` rejects a
    peer-sent ``HANDSHAKE_DONE`` frame (0x1E) with ``PROTOCOL_VIOLATION``
    and transitions to ``CONN_STATE_CLOSING`` (RFC 9000 §19.20).
"""

from std.testing import assert_equal, assert_false, assert_true

from flare.qpack.codec import (
    QPACK_FIELD_SECTION_TOO_LARGE,
    QpackHeader,
    decode_field_section,
    encode_field_section,
)
from flare.qpack.dynamic import QpackDynamicTable, decode_field_section_dynamic
from flare.quic._server_types import QuicConnection
from flare.quic.packet import ConnectionId
from flare.quic.state import CONN_STATE_CLOSING
from flare.quic.transport_params import (
    TP_ID_INITIAL_MAX_STREAMS_BIDI,
    TP_ID_INITIAL_MAX_STREAMS_UNI,
    decode_transport_parameters,
)
from flare.quic.varint import encode_varint


def _encode_single_tp_varint(tp_id: Int, val: UInt64) raises -> List[UInt8]:
    """Encode a single QUIC transport parameter carrying a varint value."""
    var val_bytes = encode_varint(val)
    var out = List[UInt8]()
    var id_bytes = encode_varint(UInt64(tp_id))
    var len_bytes = encode_varint(UInt64(len(val_bytes)))
    for b in id_bytes:
        out.append(b)
    for b in len_bytes:
        out.append(b)
    for b in val_bytes:
        out.append(b)
    return out^


def test_qpack_decoded_field_section_cap() raises:
    """CVE-2025-64702 class: decoded byte cap enforced on static & dynamic decode.
    """
    # Repeat a 1-byte static-indexed header (index 17: ":method: GET" -> 7+3+32 = 42 bytes)
    # 20 times -> only 22 bytes compressed, 840 bytes decoded!
    var wire = List[UInt8]()
    wire.append(UInt8(0))  # Required Insert Count = 0
    wire.append(UInt8(0))  # Delta Base = 0
    for _ in range(20):
        wire.append(UInt8(0xC0 | 17))  # 1-byte static indexed line

    # Exact cap (840) MUST succeed on both static and dynamic decoders.
    var got_s = decode_field_section(Span[UInt8, _](wire), UInt64(840))
    assert_equal(len(got_s), 20)
    var tbl = QpackDynamicTable(UInt64(0))
    var got_d = decode_field_section_dynamic(
        Span[UInt8, _](wire), tbl, UInt64(840)
    )
    assert_equal(len(got_d), 20)

    # Cap 839 (1 byte under) MUST raise QPACK_FIELD_SECTION_TOO_LARGE on both.
    var failed_s = False
    try:
        _ = decode_field_section(Span[UInt8, _](wire), UInt64(839))
    except e:
        failed_s = "field section above limit" in String(e)
    assert_true(
        failed_s,
        "QPACK static decoder failed to enforce decoded field section cap",
    )

    var failed_d = False
    try:
        _ = decode_field_section_dynamic(Span[UInt8, _](wire), tbl, UInt64(839))
    except e:
        failed_d = "field section above limit" in String(e)
    assert_true(
        failed_d,
        "QPACK dynamic decoder failed to enforce decoded field section cap",
    )


def test_quic_transport_params_max_streams_bound() raises:
    """QUIC-10: initial_max_streams_{bidi,uni} <= 2^60 accepted, > 2^60 rejected.
    """
    var limit = UInt64(1) << 60
    var ids = List[Int]()
    ids.append(TP_ID_INITIAL_MAX_STREAMS_BIDI)
    ids.append(TP_ID_INITIAL_MAX_STREAMS_UNI)

    for i in range(len(ids)):
        # Exact 2^60 MUST succeed.
        var ok_wire = _encode_single_tp_varint(ids[i], limit)
        var tp = decode_transport_parameters(Span[UInt8, _](ok_wire))
        if ids[i] == TP_ID_INITIAL_MAX_STREAMS_BIDI:
            assert_equal(tp.initial_max_streams_bidi.value(), limit)
        else:
            assert_equal(tp.initial_max_streams_uni.value(), limit)

        # 2^60 + 1 and 2^62 - 1 (max QUIC varint) MUST be rejected.
        var bad_vals = List[UInt64]()
        bad_vals.append(limit + UInt64(1))
        bad_vals.append((UInt64(1) << 62) - UInt64(1))
        for j in range(len(bad_vals)):
            var bad_wire = _encode_single_tp_varint(ids[i], bad_vals[j])
            var rejected = False
            try:
                _ = decode_transport_parameters(Span[UInt8, _](bad_wire))
            except:
                rejected = True
            assert_true(
                rejected,
                "QUIC-10: tp id="
                + String(ids[i])
                + " val="
                + String(bad_vals[j])
                + " must be rejected",
            )


def test_quic_server_rejects_client_handshake_done() raises:
    """QUIC-09: server role rejects HANDSHAKE_DONE (0x1E) with PROTOCOL_VIOLATION.
    """
    var cid1 = ConnectionId(List[UInt8](length=8, fill=UInt8(1)))
    var cid2 = ConnectionId(List[UInt8](length=8, fill=UInt8(2)))
    var qc = QuicConnection(cid1, cid2)
    var payload = List[UInt8]()
    payload.append(UInt8(0x1E))  # HANDSHAKE_DONE frame

    var rejected = False
    try:
        var ev = qc.dispatch_plaintext(
            Span[UInt8, _](payload), UInt64(1_000_000), UInt64(0)
        )
        assert_false(ev.handshake_done)
    except e:
        rejected = "PROTOCOL_VIOLATION" in String(e)
    assert_true(
        rejected,
        (
            "QUIC-09: server must reject client HANDSHAKE_DONE with"
            " PROTOCOL_VIOLATION"
        ),
    )
    assert_equal(qc.conn.state, CONN_STATE_CLOSING)
    assert_false(qc.conn.handshake_complete)


def main() raises:
    test_qpack_decoded_field_section_cap()
    test_quic_transport_params_max_streams_bound()
    test_quic_server_rejects_client_handshake_done()
    print("PASS: test_quic_qpack_invariants_property")
