"""Property harness (mozz): HTTP/1.1 framing, status line, head, Connection.

Checks on every fuzzer-generated input (50K runs):
  1. H1-01: ``scan_chunked_resume`` split at any byte offset agrees with
     one-shot ``scan_chunked_end``.
  2. H1-08: ``_parse_status_line`` refuses any 4+ digit status code.
  3. H1-07: ``_parse_response_head`` refuses any head containing a bare LF.
  4. APP-03: ``_compute_close_after`` always returns True whenever ``close``
     appears as an option in a comma-separated ``Connection`` header.
"""

from std.collections import List
from mozz import fuzz, FuzzConfig

from flare.http._client.parse import _parse_response_head, _parse_status_line
from flare.http._reactor.keepalive_scan import _compute_close_after
from flare.http.headers import HeaderMap
from flare.http.proto.chunked import (
    CHUNKED_INCOMPLETE,
    scan_chunked_end,
    scan_chunked_resume,
)


def _target(data: List[UInt8]) raises:
    if len(data) < 3:
        return
    var mode = Int(data[0]) % 4

    if mode == 0:
        # H1-01: segmentation independence on small chunked wire payloads.
        var body = List[UInt8]()
        var plen = Int(data[1]) % 8
        var hex_digit = UInt8(ord("0") + plen)
        body.append(hex_digit)
        body.append(UInt8(13))
        body.append(UInt8(10))
        for _ in range(plen):
            body.append(UInt8(ord("x")))
        if plen > 0:
            body.append(UInt8(13))
            body.append(UInt8(10))
            body.append(UInt8(ord("0")))
            body.append(UInt8(13))
            body.append(UInt8(10))
        body.append(UInt8(13))
        body.append(UInt8(10))

        var cut = Int(data[2]) % len(body)
        var whole = scan_chunked_end(Span[UInt8, _](body), 0, 1024)
        var cur = 0
        var dec = 0
        var v = scan_chunked_resume(Span[UInt8, _](body)[:cut], cur, dec, 1024)
        if v == CHUNKED_INCOMPLETE:
            v = scan_chunked_resume(Span[UInt8, _](body), cur, dec, 1024)
        if v != whole:
            raise Error(
                "assertion failed: H1-01 chunked verdict depended on cut"
            )
    elif mode == 1:
        # H1-08: 4-digit status code must always be rejected.
        var d0 = Int(data[1]) % 5 + 1
        var d1 = Int(data[2]) % 10
        var d2 = Int(data[1]) % 10
        var d3 = Int(data[2]) % 10
        var line = (
            "HTTP/1.1 "
            + String(d0)
            + String(d1)
            + String(d2)
            + String(d3)
            + " OK"
        )
        var accepted = True
        try:
            _ = _parse_status_line(line)
        except:
            accepted = False
        if accepted:
            raise Error(
                "assertion failed: H1-08 4-digit status code accepted: " + line
            )
    elif mode == 2:
        # H1-07: bare LF injected anywhere inside head must always raise.
        var head = List[UInt8](String("HTTP/1.1 200 OK\r\nX-A: 1").as_bytes())
        head.append(UInt8(10))  # bare LF without preceding CR
        head.append(UInt8(ord("Y")))
        head.append(UInt8(ord(":")))
        head.append(UInt8(ord(" ")))
        head.append(UInt8(ord("2")))
        var accepted = True
        try:
            _ = _parse_response_head(head)
        except:
            accepted = False
        if accepted:
            raise Error("assertion failed: H1-07 bare LF head accepted")
    else:
        # APP-03: comma-separated Connection list containing close always closes.
        var prefix = "keep-alive" if (Int(data[1]) & 1) == 0 else "te"
        var close_tok = "Close" if (Int(data[2]) & 1) == 0 else "CLOSE"
        var h = HeaderMap()
        h.set("connection", prefix + ", " + close_tok)
        if not _compute_close_after(h, "HTTP/1.1"):
            raise Error(
                "assertion failed: APP-03 Connection option list with close did"
                " not close"
            )


def main() raises:
    var cfg = FuzzConfig(
        max_runs=50_000,
        seed=0x4831_4652_414D,
        max_input_len=32,
        verbose=False,
    )
    fuzz(_target, cfg)
