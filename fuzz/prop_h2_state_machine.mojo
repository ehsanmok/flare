"""Property harness (mozz): HTTP/2 frame & stream state-machine invariants.

Checks on every fuzzer-generated input (50K runs):
  1. H2-07: any GOAWAY with length < 8 draws GOAWAY(FRAME_SIZE_ERROR).
  2. H2-11: with ``max_concurrent_streams = 0``, no odd stream id is ever
     admitted.
  3. H2-01: DATA whose length exceeds ``conn.recv_window`` always draws
     GOAWAY(FLOW_CONTROL_ERROR).
  4. H2-08: feeding client preface followed by any non-SETTINGS (or ACK
     SETTINGS) first frame emits GOAWAY(PROTOCOL_ERROR).
"""

from std.collections import List
from mozz import fuzz, FuzzConfig

from flare.http2 import (
    Frame,
    FrameFlags,
    FrameType,
    H2_PREFACE,
    HpackEncoder,
    HpackHeader,
    Http2Connection,
    Http2ErrorCode,
    encode_frame,
    parse_frame,
)
from flare.http2.state import Connection


def _mk_frame(
    ft: FrameType,
    flags: UInt8,
    sid: Int,
    var payload: List[UInt8],
) -> Frame:
    var f = Frame()
    f.header.length = len(payload)
    f.header.type = ft.copy()
    f.header.flags = FrameFlags(flags)
    f.header.stream_id = sid
    f.payload = payload^
    return f^


def _goaway_code(frames: List[Frame]) -> Int:
    for i in range(len(frames)):
        if (
            frames[i].header.type.value == FrameType.GOAWAY().value
            and len(frames[i].payload) >= 8
        ):
            return (
                (Int(frames[i].payload[4]) << 24)
                | (Int(frames[i].payload[5]) << 16)
                | (Int(frames[i].payload[6]) << 8)
                | Int(frames[i].payload[7])
            )
    return -1


def _goaway_in_wire(buf: Span[UInt8, _]) raises -> Int:
    var off = 0
    while off + 9 <= len(buf):
        var got = parse_frame(buf[off:])
        if not got:
            break
        var f = got.take()
        off += 9 + f.header.length
        if (
            f.header.type.value == FrameType.GOAWAY().value
            and len(f.payload) >= 8
        ):
            return (
                (Int(f.payload[4]) << 24)
                | (Int(f.payload[5]) << 16)
                | (Int(f.payload[6]) << 8)
                | Int(f.payload[7])
            )
    return -1


def _target(data: List[UInt8]) raises:
    if len(data) < 3:
        return
    var mode = Int(data[0]) % 4

    if mode == 0:
        var plen = Int(data[1]) % 16
        var conn = Connection()
        var reply = conn.handle_frame(
            _mk_frame(
                FrameType.GOAWAY(),
                UInt8(0),
                0,
                List[UInt8](length=plen, fill=data[2]),
            )
        )
        var code = _goaway_code(reply)
        if plen < 8 and code != Http2ErrorCode.FRAME_SIZE_ERROR().value:
            raise Error(
                "assertion failed: H2-07 short GOAWAY not FRAME_SIZE_ERROR"
            )
    elif mode == 1:
        var win = Int(data[1]) % 64
        var dlen = win + 1 + (Int(data[2]) % 32)
        var conn = Connection()
        var hdrs = List[HpackHeader]()
        hdrs.append(HpackHeader(":method", "POST"))
        hdrs.append(HpackHeader(":scheme", "https"))
        hdrs.append(HpackHeader(":path", "/"))
        hdrs.append(HpackHeader(":authority", "example.com"))
        var enc = HpackEncoder()
        var blk = enc.encode(hdrs)
        _ = conn.handle_frame(
            _mk_frame(FrameType.HEADERS(), FrameFlags.END_HEADERS(), 1, blk^)
        )
        conn.recv_window = win
        var reply = conn.handle_frame(
            _mk_frame(
                FrameType.DATA(),
                UInt8(0),
                1,
                List[UInt8](length=dlen, fill=UInt8(0x61)),
            )
        )
        if _goaway_code(reply) != Http2ErrorCode.FLOW_CONTROL_ERROR().value:
            raise Error(
                "assertion failed: H2-01 DATA > recv_window not"
                " FLOW_CONTROL_ERROR"
            )
    elif mode == 2:
        var sid = 1 + 2 * (Int(data[1]) % 50)
        var conn = Connection()
        conn.max_concurrent_streams = 0
        var hdrs = List[HpackHeader]()
        hdrs.append(HpackHeader(":method", "GET"))
        hdrs.append(HpackHeader(":scheme", "https"))
        hdrs.append(HpackHeader(":path", "/"))
        hdrs.append(HpackHeader(":authority", "example.com"))
        var enc = HpackEncoder()
        var blk = enc.encode(hdrs)
        _ = conn.handle_frame(
            _mk_frame(FrameType.HEADERS(), FrameFlags.END_HEADERS(), sid, blk^)
        )
        if conn._active_stream_count() != 0:
            raise Error(
                "assertion failed: H2-11 stream admitted at"
                " max_concurrent_streams=0"
            )
    else:
        var srv = Http2Connection()
        var wire = List[UInt8](String(H2_PREFACE).as_bytes())
        var ftype = Int(data[1]) % 9
        var flags = Int(data[2]) & 1
        if UInt8(ftype) == FrameType.SETTINGS().value and flags == 0:
            return
        var plen = 8 if UInt8(ftype) == FrameType.PING().value else 0
        var fb = encode_frame(
            _mk_frame(
                FrameType(UInt8(ftype)),
                UInt8(flags),
                0,
                List[UInt8](length=plen, fill=UInt8(0)),
            )
        )
        for b in fb:
            wire.append(b)
        srv.feed(Span[UInt8, _](wire))
        if (
            _goaway_in_wire(Span[UInt8, _](srv.outbox))
            != Http2ErrorCode.PROTOCOL_ERROR().value
        ):
            raise Error(
                "assertion failed: H2-08 non-SETTINGS first frame did not emit"
                " PROTOCOL_ERROR"
            )


def main() raises:
    var cfg = FuzzConfig(
        max_runs=50_000,
        seed=0x4832_5354_4154,
        max_input_len=32,
        verbose=False,
    )
    fuzz(_target, cfg)
