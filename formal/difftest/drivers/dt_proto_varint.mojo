"""Difftest driver: protobuf varint codec (flare.grpc.proto).

Targets (input layout as in formal/Oracle/ProtoQuicH3.lean):
  proto_varint.encode  bytes 0..7 big-endian UInt64 -> ProtoWriter._raw_varint
  proto_varint.decode  raw bytes -> ProtoReader._raw_varint

Run: pixi run mojo -I . formal/difftest/drivers/dt_proto_varint.mojo IN OUT
"""

from std.sys import argv

from flare.grpc.proto import ProtoReader, ProtoWriter

from _dtio import hex, read_cases, write_lines


def _be_take8(data: List[UInt8]) -> UInt64:
    var acc = UInt64(0)
    var n = min(8, len(data))
    for i in range(n):
        acc = (acc << UInt64(8)) | UInt64(Int(data[i]))
    return acc


def _encode(data: List[UInt8]) -> String:
    var w = ProtoWriter()
    w._raw_varint(_be_take8(data))
    return "OK:" + hex(Span[UInt8, _](w.buf))


def _decode(data: List[UInt8]) -> String:
    var r = ProtoReader(data)
    try:
        var v = r._raw_varint()
        return "OK:" + String(v) + "," + String(r.pos)
    except:
        return "ERR"


def main() raises:
    var args = argv()
    var lines = List[String]()
    for c in read_cases(String(args[1])):
        if c.target == "proto_varint.encode":
            lines.append(_encode(c.data))
        elif c.target == "proto_varint.decode":
            lines.append(_decode(c.data))
        else:
            lines.append("BAD:unknown target " + c.target)
    write_lines(String(args[2]), lines)
