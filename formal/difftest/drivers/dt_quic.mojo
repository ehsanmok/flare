"""Difftest driver: QUIC packet-number and transport-parameter codecs.

Targets (input layout as in formal/Oracle/ProtoQuicH3.lean):
  quic_pn.decode  byte 0 -> pn_length = (b0 % 4) + 1; bytes 1..4 ->
                  truncated_pn masked to pn_length bytes; bytes 5..12 ->
                  largest_pn masked to 62 bits
  quic_tp.decode  raw wire bytes -> decode_transport_parameters

Run: pixi run mojo -I . formal/difftest/drivers/dt_quic.mojo IN OUT
"""

from std.sys import argv

from flare.quic.protection import decode_packet_number
from flare.quic.transport_params import decode_transport_parameters

from _dtio import hex, read_cases, write_lines


def _be_slice(data: List[UInt8], start: Int, count: Int) -> UInt64:
    var acc = UInt64(0)
    for i in range(count):
        acc = (acc << UInt64(8)) | UInt64(Int(data[start + i]))
    return acc


def _fmt_opt(v: Optional[UInt64]) -> String:
    if v:
        return String(v.value())
    return "-"


def _pn_decode(data: List[UInt8]) -> String:
    if len(data) < 13:
        return "ERR"
    var pn_len = Int(data[0]) % 4 + 1
    var shift = UInt64(8 * pn_len)
    var mask = (UInt64(1) << shift) - UInt64(1)
    var tpn = _be_slice(data, 1, 4) & mask
    var largest = _be_slice(data, 5, 8) & (
        (UInt64(1) << UInt64(62)) - UInt64(1)
    )
    var out = decode_packet_number(tpn, pn_len, largest)
    return "OK:" + String(out)


def _tp_decode(data: List[UInt8]) -> String:
    try:
        var tp = decode_transport_parameters(Span[UInt8, _](data))
        return (
            "OK:"
            + hex(Span[UInt8, _](tp.original_destination_connection_id))
            + "|"
            + _fmt_opt(tp.max_idle_timeout)
            + "|"
            + hex(Span[UInt8, _](tp.stateless_reset_token))
            + "|"
            + _fmt_opt(tp.max_udp_payload_size)
            + "|"
            + _fmt_opt(tp.initial_max_data)
            + "|"
            + _fmt_opt(tp.initial_max_stream_data_bidi_local)
            + "|"
            + _fmt_opt(tp.initial_max_stream_data_bidi_remote)
            + "|"
            + _fmt_opt(tp.initial_max_stream_data_uni)
            + "|"
            + _fmt_opt(tp.initial_max_streams_bidi)
            + "|"
            + _fmt_opt(tp.initial_max_streams_uni)
            + "|"
            + _fmt_opt(tp.ack_delay_exponent)
            + "|"
            + _fmt_opt(tp.max_ack_delay)
            + "|"
            + ("1" if tp.disable_active_migration else "0")
            + "|"
            + _fmt_opt(tp.active_connection_id_limit)
            + "|"
            + hex(Span[UInt8, _](tp.initial_source_connection_id))
            + "|"
            + hex(Span[UInt8, _](tp.retry_source_connection_id))
            + "|"
            + _fmt_opt(tp.max_datagram_frame_size)
            + "|"
            + _fmt_opt(tp.min_ack_delay)
        )
    except:
        return "ERR"


def main() raises:
    var args = argv()
    var lines = List[String]()
    for c in read_cases(String(args[1])):
        if c.target == "quic_pn.decode":
            lines.append(_pn_decode(c.data))
        elif c.target == "quic_tp.decode":
            lines.append(_tp_decode(c.data))
        else:
            lines.append("BAD:unknown target " + c.target)
    write_lines(String(args[2]), lines)
