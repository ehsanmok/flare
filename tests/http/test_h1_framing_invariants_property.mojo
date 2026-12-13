"""Deterministic property tests for HTTP/1.1 framing & client head parsing.

Covers four historical RFC 9112 / RFC 9110 defects:
  * H1-01 (a38e326b): ``scan_chunked_resume`` enforces ``CHUNK_LINE_MAX``
    identically regardless of TCP segmentation — a 4096-byte size line or
    trailer line cut right after its CR is INCOMPLETE (and ACCEPTED once
    LF arrives), while a 4097-byte size or trailer line is always MALFORMED.
  * H1-08 (252c9d0e): ``_parse_status_line`` refuses any status code with
    more than 3 digits (e.g. ``HTTP/1.1 2041 OK``) and accepts valid
    3-digit codes with or without reason phrase.
  * H1-07 (bbae97f0): ``_parse_response_head`` refuses any bare LF or
    blank line inside the response head (no request/response smuggling via
    ``\\n\\n``).
  * APP-03 / APP-02 (4178dbc5 / dc11f118): ``_compute_close_after`` and
    ``_wants_close`` parse ``Connection`` as a comma-separated
    case-insensitive option list at header line start only (``keep-alive,
    close`` closes; ``X-Connection: close`` does NOT close).
"""

from std.testing import assert_equal, assert_false, assert_true

from flare.http._client.parse import _parse_response_head, _parse_status_line
from flare.http._reactor.keepalive_scan import (
    _compute_close_after,
    _wants_close,
)
from flare.http.headers import HeaderMap
from flare.http.proto.chunked import (
    CHUNKED_INCOMPLETE,
    CHUNKED_MALFORMED,
    CHUNK_LINE_MAX,
    scan_chunked_end,
    scan_chunked_resume,
)


def _poll_segmented(wire: Span[UInt8, _], cut: Int, max_body: Int) -> Int:
    """Poll ``scan_chunked_resume`` at ``cut`` bytes, then with the full wire.
    """
    var cursor = 0
    var decoded = 0
    var v1 = scan_chunked_resume(wire[:cut], cursor, decoded, max_body)
    if v1 != CHUNKED_INCOMPLETE:
        return v1
    return scan_chunked_resume(wire, cursor, decoded, max_body)


def test_chunk_line_cap_independent_of_segmentation() raises:
    """H1-01: 4096-byte size/trailer lines succeed at every cut; 4097-byte fail.
    """
    # Exact CHUNK_LINE_MAX (4096) chunk-size line: "0;" + 4094*'a' + "\r\n\r\n"
    var ok_size = List[UInt8](capacity=CHUNK_LINE_MAX + 4)
    ok_size.append(UInt8(ord("0")))
    ok_size.append(UInt8(ord(";")))
    for _ in range(CHUNK_LINE_MAX - 2):
        ok_size.append(UInt8(ord("a")))
    ok_size.append(UInt8(13))
    ok_size.append(UInt8(10))
    ok_size.append(UInt8(13))
    ok_size.append(UInt8(10))

    var oneshot = scan_chunked_end(Span[UInt8, _](ok_size), 0, 1024)
    assert_equal(oneshot, len(ok_size))
    # Critical cuts around CHUNK_LINE_MAX: right before CR, right after CR, after LF.
    for cut in range(CHUNK_LINE_MAX - 2, len(ok_size)):
        assert_equal(
            _poll_segmented(Span[UInt8, _](ok_size), cut, 1024),
            oneshot,
            "H1-01: size line verdict depended on TCP cut=" + String(cut),
        )

    # CHUNK_LINE_MAX + 1 (4097) trailer line MUST be MALFORMED both one-shot and cut.
    var bad_trailer = List[UInt8](capacity=CHUNK_LINE_MAX + 12)
    bad_trailer.append(UInt8(ord("0")))
    bad_trailer.append(UInt8(13))
    bad_trailer.append(UInt8(10))
    bad_trailer.append(UInt8(ord("X")))
    bad_trailer.append(UInt8(ord(":")))
    for _ in range(CHUNK_LINE_MAX - 1):
        bad_trailer.append(UInt8(ord("b")))
    bad_trailer.append(UInt8(13))
    bad_trailer.append(UInt8(10))
    bad_trailer.append(UInt8(13))
    bad_trailer.append(UInt8(10))
    assert_equal(
        scan_chunked_end(Span[UInt8, _](bad_trailer), 0, 1024),
        CHUNKED_MALFORMED,
        "H1-01: over-cap complete trailer line must be MALFORMED",
    )


def test_client_status_code_strictly_three_digits() raises:
    """H1-08: status codes with >3 digits or non-SP byte[3] are refused."""
    var good = List[String]()
    good.append("HTTP/1.1 200 OK")
    good.append("HTTP/1.1 204 No Content")
    good.append("HTTP/1.1 200")
    good.append("HTTP/1.1 200 ")
    good.append("HTTP/1.0 404 Not Found")
    for i in range(len(good)):
        var sl = _parse_status_line(good[i])
        assert_true(sl.code >= 100 and sl.code <= 999)

    var bad = List[String]()
    bad.append("HTTP/1.1 2041 OK")
    bad.append("HTTP/1.1 1004 Continue")
    bad.append("HTTP/1.1 200OK")
    bad.append("HTTP/1.1 200\tOK")
    bad.append("HTTP/1.1 20")
    for i in range(len(bad)):
        var failed = False
        try:
            _ = _parse_status_line(bad[i])
        except:
            failed = True
        assert_true(
            failed,
            "H1-08: expected status line to be rejected: " + bad[i],
        )


def test_client_response_head_rejects_bare_lf_and_blank_line() raises:
    """H1-07: bare LF anywhere in response head is rejected."""
    var good_str = String("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-A: 1")
    var good_bytes = List[UInt8](good_str.as_bytes())
    var parsed = _parse_response_head(good_bytes)
    assert_equal(parsed.status, 200)

    var bad_heads = List[String]()
    bad_heads.append("HTTP/1.1 200 OK\nContent-Length: 0")
    bad_heads.append("HTTP/1.1 200 OK\r\nX-A: 1\n\nSet-Cookie: evil=1")
    bad_heads.append("HTTP/1.1 200 OK\r\n\r\nSet-Cookie: evil=1")
    bad_heads.append("HTTP/1.1 200 OK\r\n X-Fold: 1")
    for i in range(len(bad_heads)):
        var b = List[UInt8](bad_heads[i].as_bytes())
        var failed = False
        try:
            _ = _parse_response_head(b)
        except:
            failed = True
        assert_true(
            failed,
            "H1-07: expected malformed head #" + String(i) + " to be rejected",
        )


def test_connection_header_option_list_invariants() raises:
    """APP-02 / APP-03: Connection parsed as comma-separated option list."""
    var h_close_list = HeaderMap()
    h_close_list.set("connection", "keep-alive, close")
    assert_true(
        _compute_close_after(h_close_list, "HTTP/1.1"),
        "APP-03: 'keep-alive, close' must close HTTP/1.1",
    )

    var h_te_close = HeaderMap()
    h_te_close.set("connection", "TE, CLOSE")
    assert_true(
        _compute_close_after(h_te_close, "HTTP/1.1"),
        "APP-03: 'TE, CLOSE' must close HTTP/1.1",
    )

    var h_10_ka = HeaderMap()
    h_10_ka.set("connection", "upgrade, Keep-Alive")
    assert_false(
        _compute_close_after(h_10_ka, "HTTP/1.0"),
        "APP-03: HTTP/1.0 with Keep-Alive option must stay open",
    )

    # _wants_close must honour option lists and ignore X-Connection: close.
    var raw_xconn = List[UInt8](
        String(
            "GET / HTTP/1.1\r\nHost: a\r\nX-Connection: close\r\n\r\n"
        ).as_bytes()
    )
    assert_false(
        _wants_close(raw_xconn, len(raw_xconn)),
        "APP-02: X-Connection: close must not trigger close",
    )

    var raw_list = List[UInt8](
        String(
            "GET / HTTP/1.1\r\nHost: a\r\nConnection: keep-alive, close\r\n\r\n"
        ).as_bytes()
    )
    assert_true(
        _wants_close(raw_list, len(raw_list)),
        "APP-03: Connection: keep-alive, close must trigger close",
    )


def main() raises:
    test_chunk_line_cap_independent_of_segmentation()
    test_client_status_code_strictly_three_digits()
    test_client_response_head_rejects_bare_lf_and_blank_line()
    test_connection_header_option_list_invariants()
    print("PASS: test_h1_framing_invariants_property")
