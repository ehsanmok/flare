"""Difftest driver: HTTP/3 frame codec (flare.http3.frame).

Targets (input layout as in formal/Oracle/ProtoQuicH3.lean):
  h3_frame.decode  raw wire bytes -> decode_http3_frame

Run: pixi run mojo -I . formal/difftest/drivers/dt_h3.mojo IN OUT
"""

from std.sys import argv

from flare.http3.frame import decode_http3_frame

from _dtio import hex, read_cases, write_lines


def _frame_decode(data: List[UInt8]) -> String:
    try:
        var f = decode_http3_frame(Span[UInt8, _](data))
        return (
            "OK:"
            + String(f.frame_type.raw)
            + ":"
            + hex(Span[UInt8, _](f.payload))
        )
    except:
        return "ERR"


def main() raises:
    var args = argv()
    var lines = List[String]()
    for c in read_cases(String(args[1])):
        if c.target == "h3_frame.decode":
            lines.append(_frame_decode(c.data))
        else:
            lines.append("BAD:unknown target " + c.target)
    write_lines(String(args[2]), lines)
