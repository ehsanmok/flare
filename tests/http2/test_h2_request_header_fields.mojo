"""How decoded HTTP/2 header fields become a request or response.

Drives :class:`Http2Connection` (server) and
:class:`Http2ClientConnection` (client) with hand-built HPACK blocks,
since ``HpackEncoder`` never indexes, so the dynamic table can be
exercised directly: entries inserted by one request and referenced by
later ones, the same entry referenced twice in one block, and entries
evicted as the table fills.

Pins:

- the request's method, path, version and exact header map (order, key
  casing, repeats, ``Host`` from ``:authority``, cookie crumbs joined
  last, pseudo-headers kept out);
- dynamic-table entries handed to a request stay intact for later
  requests, including after a refused or malformed block;
- trailers stay out of the header map and are filtered;
- content-length and header-list-size checks still see every field;
- split delivery (CONTINUATION, byte-at-a-time feeds) and interleaved
  streams give the same result;
- the client's response header list, 1xx handling and trailers.

A seeded property test checks random field lists against a model of
the HPACK dynamic table, fed in one piece and in random chunks.
"""

from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.http import HttpServer, Request, Response, ok
from flare.http2 import (
    FrameFlags,
    H2_PREFACE,
    HpackDecoder,
    HpackEncoder,
    HpackHeader,
    Http2ClientConnection,
    Http2Config,
    Http2Connection,
    Http2ErrorCode,
    parse_frame,
)
from flare.http2.hpack import encode_integer
from flare.net import SocketAddr
from flare.tcp import TcpStream
from flare.testing import fork_server, kill_forked_server


# ── wire helpers ────────────────────────────────────────────────────────


comptime _DATA = UInt8(0x0)
comptime _HEADERS = UInt8(0x1)
comptime _CONTINUATION = UInt8(0x9)
comptime _END_STREAM = UInt8(0x1)
comptime _END_HEADERS = UInt8(0x4)


def _frame(
    ty: UInt8, flags: UInt8, sid: Int, payload: List[UInt8]
) -> List[UInt8]:
    var out = List[UInt8]()
    var n = len(payload)
    out.append(UInt8((n >> 16) & 0xFF))
    out.append(UInt8((n >> 8) & 0xFF))
    out.append(UInt8(n & 0xFF))
    out.append(ty)
    out.append(flags)
    out.append(UInt8((sid >> 24) & 0x7F))
    out.append(UInt8((sid >> 16) & 0xFF))
    out.append(UInt8((sid >> 8) & 0xFF))
    out.append(UInt8(sid & 0xFF))
    for b in payload:
        out.append(b)
    return out^


def _whole(sid: Int, block: List[UInt8]) -> List[UInt8]:
    """One HEADERS frame carrying a whole block and ending the stream."""
    return _frame(_HEADERS, _END_HEADERS | _END_STREAM, sid, block)


def _bytes(s: String) -> List[UInt8]:
    return List[UInt8](s.as_bytes())


def _str(mut b: List[UInt8], s: String):
    """HPACK string literal, not Huffman-coded."""
    encode_integer(b, s.byte_length(), 7, UInt8(0))
    for x in s.as_bytes():
        b.append(x)


def _indexed(mut b: List[UInt8], idx: Int):
    """Indexed field (RFC 7541 sec 6.1)."""
    encode_integer(b, idx, 7, UInt8(0x80))


def _insert_new(mut b: List[UInt8], name: String, value: String):
    """Literal with incremental indexing, new name (sec 6.2.1)."""
    b.append(0x40)
    _str(b, name)
    _str(b, value)


def _insert_named(mut b: List[UInt8], idx: Int, value: String):
    """Literal with incremental indexing, indexed name (sec 6.2.1)."""
    encode_integer(b, idx, 6, UInt8(0x40))
    _str(b, value)


def _plain_new(mut b: List[UInt8], name: String, value: String):
    """Literal without indexing, new name (sec 6.2.2)."""
    b.append(0x00)
    _str(b, name)
    _str(b, value)


def _plain_named(mut b: List[UInt8], idx: Int, value: String):
    """Literal without indexing, indexed name (sec 6.2.2)."""
    encode_integer(b, idx, 4, UInt8(0))
    _str(b, value)


def _get_head(path: String) -> List[UInt8]:
    """``GET http <path>`` with ``:authority example.com``, nothing
    inserted into the dynamic table."""
    var b = List[UInt8]()
    b.append(0x82)  # :method GET
    b.append(0x86)  # :scheme http
    _plain_named(b, 4, path)  # :path
    _plain_named(b, 1, "example.com")  # :authority
    return b^


def _post_head(path: String) -> List[UInt8]:
    var b = List[UInt8]()
    b.append(0x83)  # :method POST
    b.append(0x86)
    _plain_named(b, 4, path)
    _plain_named(b, 1, "example.com")
    return b^


def _preface() -> List[UInt8]:
    var out = List[UInt8](String(H2_PREFACE).as_bytes())
    out.extend(Span[UInt8, _](_frame(UInt8(0x4), UInt8(0), 0, List[UInt8]())))
    return out^


def _server() raises -> Http2Connection:
    var c = Http2Connection()
    c.feed(Span[UInt8, _](_preface()))
    _ = c.drain()
    return c^


def _error_code(bytes: List[UInt8], ty: Int, sid: Int) raises -> Int:
    """Error code of the first frame of type ``ty`` (3 RST_STREAM, 7
    GOAWAY) on ``sid`` (any stream for GOAWAY), or -1 when none."""
    var off = 0
    while off < len(bytes):
        var got = parse_frame(Span[UInt8, _](bytes)[off:])
        if not got:
            break
        var f = got.value().copy()
        off += 9 + f.header.length
        if Int(f.header.type.value) != ty:
            continue
        if ty == 3 and f.header.stream_id != sid:
            continue
        var at = 4 if ty == 7 else 0
        return (
            (Int(f.payload[at]) << 24)
            | (Int(f.payload[at + 1]) << 16)
            | (Int(f.payload[at + 2]) << 8)
            | Int(f.payload[at + 3])
        )
    return -1


def _completed(c: Http2Connection, sid: Int) -> Bool:
    for id in c.take_completed_streams():
        if id == sid:
            return True
    return False


def _finish(mut c: Http2Connection, sid: Int) raises:
    c.emit_response(sid, Response(status=204))
    _ = c.drain()


def _serve(
    mut c: Http2Connection, sid: Int, block: List[UInt8]
) raises -> Request:
    """Feed one complete bodiless request and take it."""
    c.feed(Span[UInt8, _](_whole(sid, block)))
    assert_true(_completed(c, sid), "stream " + String(sid) + " not complete")
    var req = c.take_request(sid)
    _finish(c, sid)
    return req^


def _refused(
    mut c: Http2Connection, sid: Int, frames: List[UInt8], code: Int
) raises:
    """Feeding ``frames`` resets ``sid`` with ``code`` and leaves the
    connection open."""
    c.feed(Span[UInt8, _](frames))
    var out = c.drain()
    assert_equal(_error_code(out, 3, sid), code)
    assert_equal(_error_code(out, 7, 0), -1)
    assert_false(_completed(c, sid))


def _fields(req: Request) raises -> String:
    var s = String("")
    for i in range(req.headers.len()):
        s += req.headers.name_at(i) + "=" + req.headers.value_at(i) + "\n"
    return s^


def _trailer_fields(req: Request) raises -> String:
    var s = String("")
    for i in range(req.trailers.len()):
        s += req.trailers.name_at(i) + "=" + req.trailers.value_at(i) + "\n"
    return s^


def _pairs(hs: List[HpackHeader]) -> String:
    var s = String("")
    for h in hs:
        s += h.name + "=" + h.value + "\n"
    return s^


def _text(b: List[UInt8]) -> String:
    return String(unsafe_from_utf8=Span[UInt8, _](b))


comptime _LONG_TAG = "tag-value-longer-than-inline-string-storage-0123456789"
comptime _AGENT = "flare-header-test-agent/1.0 (dynamic table)"


# ── server: request shape ───────────────────────────────────────────────


def test_request_fields_keep_order_case_and_repeats() raises:
    """Pseudo-headers become method/url/Host and never reach the header
    map; regular fields keep their order and repeats; an equal ``host``
    is dropped in favour of ``:authority``; cookie crumbs are joined with
    ``"; "`` into one field appended last."""
    var c = _server()
    var b = List[UInt8]()
    b.append(0x82)
    b.append(0x87)  # :scheme https
    _plain_named(b, 4, "/a/b?c=d&e=f")
    _plain_named(b, 1, "example.com")
    _plain_new(b, "x-a", "one")
    _plain_named(b, 32, "a=1")  # cookie
    _plain_named(b, 19, "*/*")  # accept
    _plain_new(b, "x-a", "two")
    _plain_named(b, 32, "b=2")
    _plain_new(b, "x-empty", "")
    _plain_named(b, 38, "example.com")  # host, equal to :authority
    _plain_named(b, 32, "c=3")
    var req = _serve(c, 1, b)
    assert_equal(req.method, "GET")
    assert_equal(req.url, "/a/b?c=d&e=f")
    assert_equal(req.version, "HTTP/2")
    assert_equal(
        _fields(req),
        "Host=example.com\nx-a=one\naccept=*/*\nx-a=two\nx-empty=\n"
        + "cookie=a=1; b=2; c=3\n",
    )
    var xa = req.headers.get_all("x-a")
    assert_equal(len(xa), 2)
    assert_equal(xa[0], "one")
    assert_equal(xa[1], "two")
    assert_equal(req.trailers.len(), 0)
    assert_equal(len(req.body), 0)


def test_single_cookie_crumb_and_no_cookie() raises:
    """One crumb is passed through as is; no crumb adds no field."""
    var c = _server()
    var b = _get_head("/one")
    _plain_named(b, 32, "only=1")
    _plain_new(b, "x-z", "z")
    var req = _serve(c, 1, b)
    assert_equal(_fields(req), "Host=example.com\nx-z=z\ncookie=only=1\n")
    var req2 = _serve(c, 3, _get_head("/none"))
    assert_equal(_fields(req2), "Host=example.com\n")
    assert_false(req2.headers.contains("cookie"))


def test_host_field_without_authority_is_kept() raises:
    """Without ``:authority`` the ``host`` field is an ordinary field and
    keeps its lowercase name."""
    var c = _server()
    var b = List[UInt8]()
    b.append(0x82)
    b.append(0x86)
    b.append(0x84)  # :path /
    _plain_named(b, 38, "example.org")
    _plain_new(b, "x-b", "1")
    var req = _serve(c, 1, b)
    assert_equal(req.url, "/")
    assert_equal(_fields(req), "host=example.org\nx-b=1\n")
    assert_equal(req.headers.get("Host"), "example.org")


def test_plain_connect_keeps_the_default_path() raises:
    """A classic CONNECT carries no ``:path``: the request keeps url
    ``/`` and the method from ``:method``."""
    var c = _server()
    var b = List[UInt8]()
    _plain_named(b, 2, "CONNECT")
    _plain_named(b, 1, "example.com:443")
    var req = _serve(c, 1, b)
    assert_equal(req.method, "CONNECT")
    assert_equal(req.url, "/")
    assert_equal(req.version, "HTTP/2")
    assert_equal(_fields(req), "Host=example.com:443\n")


def test_post_method_and_body() raises:
    var c = _server()
    var b = _post_head("/submit")
    _plain_named(b, 31, "application/json")  # content-type
    c.feed(Span[UInt8, _](_frame(_HEADERS, _END_HEADERS, 1, b)))
    c.feed(Span[UInt8, _](_frame(_DATA, _END_STREAM, 1, _bytes('{"k":1}'))))
    assert_true(_completed(c, 1))
    var req = c.take_request(1)
    assert_equal(req.method, "POST")
    assert_equal(req.url, "/submit")
    assert_equal(_text(req.body), '{"k":1}')
    assert_equal(
        _fields(req), "Host=example.com\ncontent-type=application/json\n"
    )


def _connect_block(protocol_indexed: Bool) -> List[UInt8]:
    var b = List[UInt8]()
    _plain_named(b, 2, "CONNECT")
    b.append(0x87)  # :scheme https
    _plain_named(b, 4, "/chat")
    _plain_named(b, 1, "example.com")
    if protocol_indexed:
        _indexed(b, 62)
    else:
        _insert_new(b, ":protocol", "websocket")
    _plain_new(b, "sec-websocket-version", "13")
    return b^


def test_extended_connect_protocol_is_captured() raises:
    """Extended CONNECT records ``:protocol`` on the stream whether it
    arrives as a literal or as an indexed dynamic entry, and the stream
    and request keep every field."""
    var cfg = Http2Config()
    cfg.enable_connect_protocol = True
    var c = Http2Connection.with_config(cfg^)
    c.feed(Span[UInt8, _](_preface()))
    _ = c.drain()
    var sid = 1
    for k in range(2):
        c.feed(
            Span[UInt8, _](
                _frame(_HEADERS, _END_HEADERS, sid, _connect_block(k == 1))
            )
        )
        assert_equal(_error_code(c.drain(), 3, sid), -1)
        assert_true(sid in c.conn.streams)
        var s = c.conn.streams[sid].copy()
        assert_equal(s.extended_connect_protocol, "websocket")
        assert_equal(
            _pairs(s.headers),
            ":method=CONNECT\n:scheme=https\n:path=/chat\n"
            + ":authority=example.com\n:protocol=websocket\n"
            + "sec-websocket-version=13\n",
        )
        var req = c.take_request(sid)
        assert_equal(req.method, "CONNECT")
        assert_equal(req.url, "/chat")
        assert_equal(
            _fields(req),
            "Host=example.com\n:protocol=websocket\n"
            + "sec-websocket-version=13\n",
        )
        sid += 2


def test_huffman_coded_request() raises:
    """Huffman-coded literals, as real peers send them, decode to the same
    request as plain ones."""
    var enc = HpackEncoder()
    enc.allow_huffman = True
    var hs = List[HpackHeader]()
    hs.append(HpackHeader(":method", "GET"))
    hs.append(HpackHeader(":scheme", "https"))
    hs.append(HpackHeader(":path", "/huff/path?q=value"))
    hs.append(HpackHeader(":authority", "www.example.com"))
    hs.append(HpackHeader("user-agent", _AGENT))
    hs.append(HpackHeader("x-request-tag", _LONG_TAG))
    hs.append(HpackHeader("cookie", "session=abcdef"))
    hs.append(HpackHeader("accept", "text/html,application/xhtml+xml"))
    var block = enc.encode(Span[HpackHeader, _](hs))
    var c = _server()
    var req = _serve(c, 1, block)
    assert_equal(req.url, "/huff/path?q=value")
    assert_equal(
        _fields(req),
        String("Host=www.example.com\nuser-agent=")
        + _AGENT
        + "\nx-request-tag="
        + _LONG_TAG
        + "\naccept=text/html,application/xhtml+xml\n"
        + "cookie=session=abcdef\n",
    )


# ── server: dynamic table ───────────────────────────────────────────────


def _indexed_block() -> List[UInt8]:
    """After ``_inserting_block`` the dynamic table is 62 user-agent,
    63 x-request-tag, 64 :authority, 65 :path."""
    var b = List[UInt8]()
    b.append(0x82)
    b.append(0x86)
    _indexed(b, 65)
    _indexed(b, 64)
    _indexed(b, 63)
    _indexed(b, 62)
    return b^


def _inserting_block() -> List[UInt8]:
    var b = List[UInt8]()
    b.append(0x82)
    b.append(0x86)
    _insert_named(b, 4, "/items/first")
    _insert_named(b, 1, "example.com")
    _insert_new(b, "x-request-tag", _LONG_TAG)
    _insert_named(b, 58, _AGENT)
    return b^


def test_indexed_fields_survive_reuse_across_requests() raises:
    """Entries inserted by one request are handed to every later request
    that indexes them, intact, however many times they are used."""
    var c = _server()
    var want = (
        String("Host=example.com\nx-request-tag=")
        + _LONG_TAG
        + "\nuser-agent="
        + _AGENT
        + "\n"
    )
    var first = _serve(c, 1, _inserting_block())
    assert_equal(first.url, "/items/first")
    assert_equal(_fields(first), want)
    # The taken request is the caller's to change.
    first.headers.set("x-request-tag", "changed")
    first.url = "/changed"
    var sid = 3
    for _ in range(5):
        var req = _serve(c, sid, _indexed_block())
        assert_equal(req.method, "GET")
        assert_equal(req.url, "/items/first")
        assert_equal(_fields(req), want)
        req.headers.set("user-agent", "mutated")
        sid += 2


def test_same_entry_twice_in_one_block() raises:
    """Indexing one entry twice in a block yields two equal fields, and
    the entry is still there for the next request."""
    var c = _server()
    _ = _serve(c, 1, _inserting_block())
    var b = List[UInt8]()
    b.append(0x82)
    b.append(0x86)
    _indexed(b, 65)
    _indexed(b, 64)
    _indexed(b, 63)
    _indexed(b, 63)
    _indexed(b, 62)
    _indexed(b, 63)
    var req = _serve(c, 3, b)
    assert_equal(
        _fields(req),
        String("Host=example.com\nx-request-tag=")
        + _LONG_TAG
        + "\nx-request-tag="
        + _LONG_TAG
        + "\nuser-agent="
        + _AGENT
        + "\nx-request-tag="
        + _LONG_TAG
        + "\n",
    )
    var again = _serve(c, 5, _indexed_block())
    assert_equal(again.headers.get("x-request-tag"), _LONG_TAG)


def test_dynamic_name_with_a_new_value() raises:
    """A literal naming a dynamic entry takes the entry's name and its own
    value; the entry itself is unchanged."""
    var c = _server()
    _ = _serve(c, 1, _inserting_block())
    var b = _get_head("/n")
    _plain_named(b, 63, "other")  # name of x-request-tag
    _insert_named(b, 62, "agent-two")  # name of user-agent, inserted
    var req = _serve(c, 3, b)
    assert_equal(
        _fields(req),
        "Host=example.com\nx-request-tag=other\nuser-agent=agent-two\n",
    )
    # agent-two is now 62; everything else moved down one.
    var b2 = _get_head("/m")
    _indexed(b2, 62)
    _indexed(b2, 63)
    _indexed(b2, 64)
    var req2 = _serve(c, 5, b2)
    assert_equal(
        _fields(req2),
        String("Host=example.com\nuser-agent=agent-two\nuser-agent=")
        + _AGENT
        + "\nx-request-tag="
        + _LONG_TAG
        + "\n",
    )


def test_eviction_keeps_indexes_in_step() raises:
    """Inserting past the 4096-byte table evicts the oldest entries; the
    survivors keep their values and an index past them is a
    COMPRESSION_ERROR."""
    var c = _server()
    var sid = 1
    # 40 entries of 5 + 100 + 32 = 137 bytes, four requests of ten.
    for r in range(4):
        var b = _get_head("/fill")
        for k in range(10):
            var n = r * 10 + k
            var v = String("v") + String(n) + "-"
            while v.byte_length() < 100:
                v += "x"
            _insert_new(b, "x-big", v)
        _ = _serve(c, sid, b)
        sid += 2
    # 4096 // 137 = 29 entries survive: 39 (index 62) down to 11 (90).
    var b = _get_head("/read")
    _indexed(b, 62)
    _indexed(b, 90)
    var req = _serve(c, sid, b)
    var got = req.headers.get_all("x-big")
    assert_equal(len(got), 2)
    assert_true(got[0].startswith("v39-"))
    assert_equal(got[0].byte_length(), 100)
    assert_true(got[1].startswith("v11-"))
    sid += 2
    var gone = _get_head("/gone")
    _indexed(gone, 91)
    c.feed(Span[UInt8, _](_whole(sid, gone)))
    assert_equal(
        _error_code(c.drain(), 7, 0),
        Http2ErrorCode.COMPRESSION_ERROR().value,
    )


# ── server: trailers ────────────────────────────────────────────────────


def test_trailers_are_kept_apart_and_filtered() raises:
    """Trailer fields land in ``req.trailers`` only, minus the fields a
    trailer may not carry; an indexed trailer field leaves its table
    entry intact."""
    var c = _server()
    var head = _post_head("/upload")
    _insert_new(head, "x-tag", "t1")
    _plain_named(head, 28, "5")  # content-length
    c.feed(Span[UInt8, _](_frame(_HEADERS, _END_HEADERS, 1, head)))
    c.feed(Span[UInt8, _](_frame(_DATA, UInt8(0), 1, _bytes("hello"))))
    var tr = List[UInt8]()
    _indexed(tr, 62)  # x-tag: t1
    _plain_new(tr, "x-checksum", "abc")
    _plain_named(tr, 31, "text/plain")  # content-type: dropped
    _plain_named(tr, 32, "z=1")  # cookie: dropped
    _plain_named(tr, 28, "5")  # content-length: dropped
    _plain_new(tr, "x-trace", "t")
    c.feed(Span[UInt8, _](_whole(1, tr)))
    assert_equal(_error_code(c.drain(), 3, 1), -1)
    assert_true(_completed(c, 1))
    var req = c.take_request(1)
    _finish(c, 1)
    assert_equal(req.method, "POST")
    assert_equal(_text(req.body), "hello")
    assert_equal(_fields(req), "Host=example.com\nx-tag=t1\ncontent-length=5\n")
    assert_equal(_trailer_fields(req), "x-tag=t1\nx-checksum=abc\nx-trace=t\n")
    assert_false(req.headers.contains("x-checksum"))
    # The next request on the connection sees neither the body nor the
    # trailers, and the entry is still indexable.
    var nb = _get_head("/next")
    _indexed(nb, 62)
    var nxt = _serve(c, 3, nb)
    assert_equal(_fields(nxt), "Host=example.com\nx-tag=t1\n")
    assert_equal(nxt.trailers.len(), 0)
    assert_equal(len(nxt.body), 0)


def test_trailers_without_body() raises:
    """HEADERS, then trailers with END_STREAM and no DATA."""
    var c = _server()
    c.feed(Span[UInt8, _](_frame(_HEADERS, _END_HEADERS, 1, _get_head("/t"))))
    var tr = List[UInt8]()
    _plain_new(tr, "x-done", "yes")
    c.feed(Span[UInt8, _](_whole(1, tr)))
    assert_true(_completed(c, 1))
    var req = c.take_request(1)
    assert_equal(_fields(req), "Host=example.com\n")
    assert_equal(_trailer_fields(req), "x-done=yes\n")


def test_pseudo_header_in_trailers_is_refused() raises:
    var c = _server()
    c.feed(Span[UInt8, _](_frame(_HEADERS, _END_HEADERS, 1, _get_head("/t"))))
    var tr = List[UInt8]()
    tr.append(0x84)  # :path / in trailers
    _refused(
        c,
        1,
        _whole(1, tr),
        Http2ErrorCode.PROTOCOL_ERROR().value,
    )
    var req = _serve(c, 3, _get_head("/after"))
    assert_equal(req.url, "/after")


# ── server: content-length ──────────────────────────────────────────────


def _post_cl(values: List[String]) -> List[UInt8]:
    var b = _post_head("/cl")
    for v in values:
        _plain_named(b, 28, v)
    return b^


def test_content_length_is_still_checked() raises:
    """The content-length is read from the decoded fields: a value that
    matches the body is served, and a malformed, overflowing,
    disagreeing or unmet one resets the stream."""
    var c = _server()
    var proto = Http2ErrorCode.PROTOCOL_ERROR().value

    # Matching value: served.
    var one = List[String]()
    one.append("5")
    c.feed(Span[UInt8, _](_frame(_HEADERS, _END_HEADERS, 1, _post_cl(one))))
    c.feed(Span[UInt8, _](_frame(_DATA, _END_STREAM, 1, _bytes("hello"))))
    assert_true(_completed(c, 1))
    var ok1 = c.take_request(1)
    _finish(c, 1)
    assert_equal(_text(ok1.body), "hello")
    assert_equal(ok1.headers.get("content-length"), "5")

    # Body shorter than declared.
    var f = _frame(_HEADERS, _END_HEADERS, 3, _post_cl(one))
    f.extend(Span[UInt8, _](_frame(_DATA, _END_STREAM, 3, _bytes("abc"))))
    _refused(c, 3, f, proto)

    # Declared length but END_STREAM on HEADERS.
    _refused(c, 5, _whole(5, _post_cl(one)), proto)

    # Non-digit.
    var bad = List[String]()
    bad.append("5x")
    _refused(c, 7, _whole(7, _post_cl(bad)), proto)

    # Overflow.
    var big = List[String]()
    big.append("99999999999999999999999")
    _refused(c, 9, _whole(9, _post_cl(big)), proto)

    # Two fields that disagree.
    var two = List[String]()
    two.append("5")
    two.append("6")
    var g = _frame(_HEADERS, _END_HEADERS, 11, _post_cl(two))
    g.extend(Span[UInt8, _](_frame(_DATA, _END_STREAM, 11, _bytes("hello"))))
    _refused(c, 11, g, proto)

    # Empty value.
    var empty = List[String]()
    empty.append("")
    _refused(
        c,
        13,
        _whole(13, _post_cl(empty)),
        proto,
    )

    # Two equal fields: served, both kept.
    var same = List[String]()
    same.append("5")
    same.append("5")
    c.feed(Span[UInt8, _](_frame(_HEADERS, _END_HEADERS, 15, _post_cl(same))))
    c.feed(Span[UInt8, _](_frame(_DATA, _END_STREAM, 15, _bytes("world"))))
    assert_true(_completed(c, 15))
    var ok2 = c.take_request(15)
    _finish(c, 15)
    assert_equal(_text(ok2.body), "world")
    assert_equal(len(ok2.headers.get_all("content-length")), 2)

    # Zero with END_STREAM on HEADERS: served.
    var zero = List[String]()
    zero.append("0")
    var ok3 = _serve(c, 17, _post_cl(zero))
    assert_equal(len(ok3.body), 0)


def test_indexed_content_length_is_checked() raises:
    """A content-length that arrives as an indexed dynamic entry is
    checked like a literal one."""
    var c = _server()
    var b = _post_head("/a")
    _insert_named(b, 28, "4")
    c.feed(Span[UInt8, _](_frame(_HEADERS, _END_HEADERS, 1, b)))
    c.feed(Span[UInt8, _](_frame(_DATA, _END_STREAM, 1, _bytes("abcd"))))
    assert_true(_completed(c, 1))
    _ = c.take_request(1)
    _finish(c, 1)
    var b2 = _post_head("/b")
    _indexed(b2, 62)  # content-length: 4
    var f = _frame(_HEADERS, _END_HEADERS, 3, b2)
    f.extend(Span[UInt8, _](_frame(_DATA, _END_STREAM, 3, _bytes("abcdef"))))
    _refused(c, 3, f, Http2ErrorCode.PROTOCOL_ERROR().value)


# ── server: header-list cap ─────────────────────────────────────────────


def _capped_server() raises -> Http2Connection:
    var cfg = Http2Config()
    cfg.max_header_list_size = 256
    var c = Http2Connection.with_config(cfg^)
    c.feed(Span[UInt8, _](_preface()))
    _ = c.drain()
    return c^


def _pad(n: Int) -> String:
    var s = String("")
    for _ in range(n):
        s += "p"
    return s^


def _capped_block(pad: Int) -> List[UInt8]:
    """``:method GET`` 42 + ``:scheme http`` 43 + ``:path /`` 38 +
    ``:authority example.com`` 53 = 176 bytes, plus x-pad at
    5 + ``pad`` + 32."""
    var b = List[UInt8]()
    b.append(0x82)
    b.append(0x86)
    b.append(0x84)
    _plain_named(b, 1, "example.com")
    _insert_new(b, "x-pad", _pad(pad))
    return b^


def test_header_list_cap_boundary() raises:
    """A list of exactly the advertised size is served, one byte more
    resets the stream with ENHANCE_YOUR_CALM, and the connection stays
    usable with HPACK in step (the refused block's insert is
    indexable)."""
    var c = _capped_server()
    var at = _serve(c, 1, _capped_block(43))
    assert_equal(at.headers.get("x-pad"), _pad(43))
    var over = _capped_block(44)
    _insert_new(over, "x-k", "v")
    _refused(
        c,
        3,
        _whole(3, over),
        Http2ErrorCode.ENHANCE_YOUR_CALM().value,
    )
    var b = List[UInt8]()
    b.append(0x82)
    b.append(0x86)
    b.append(0x84)
    _plain_named(b, 1, "example.com")
    _indexed(b, 62)  # x-k: v, from the refused block
    var after = _serve(c, 5, b)
    assert_equal(_fields(after), "Host=example.com\nx-k=v\n")


def test_header_list_cap_counts_trailers() raises:
    """The cap covers the leading block and the trailers together."""
    var c = _capped_server()
    var tr = List[UInt8]()
    _plain_new(tr, "x-t", "v")  # 3 + 1 + 32 = 36
    # 176 + 44 + 36 = 256: served.
    c.feed(Span[UInt8, _](_frame(_HEADERS, _END_HEADERS, 1, _capped_block(7))))
    c.feed(Span[UInt8, _](_whole(1, tr)))
    assert_true(_completed(c, 1))
    var req = c.take_request(1)
    _finish(c, 1)
    assert_equal(_trailer_fields(req), "x-t=v\n")
    # 176 + 45 + 36 = 257: refused.
    c.feed(Span[UInt8, _](_frame(_HEADERS, _END_HEADERS, 3, _capped_block(8))))
    _refused(
        c,
        3,
        _whole(3, tr),
        Http2ErrorCode.ENHANCE_YOUR_CALM().value,
    )


# ── server: malformed blocks leave nothing behind ───────────────────────


def test_malformed_block_leaves_nothing_behind() raises:
    """A block refused for a bad field leaves no field in the next
    request, while the entries it inserted stay indexable."""
    var c = _server()
    var proto = Http2ErrorCode.PROTOCOL_ERROR().value
    var crlf = _get_head("/bad")
    _insert_new(crlf, "x-secret", "s3cr3t")
    _plain_new(crlf, "x-bad", "a\r\nb")
    _refused(c, 1, _whole(1, crlf), proto)

    var upper = _get_head("/bad")
    _plain_new(upper, "X-Upper", "1")
    _refused(c, 3, _whole(3, upper), proto)

    var conn_specific = _get_head("/bad")
    _plain_new(conn_specific, "connection", "keep-alive")
    _refused(
        c,
        5,
        _whole(5, conn_specific),
        proto,
    )

    var nul = _get_head("/bad")
    _plain_new(nul, "x-nul", String("a") + chr(0) + "b")
    _refused(c, 7, _whole(7, nul), proto)

    var ok = _get_head("/ok")
    _plain_new(ok, "x-ok", "1")
    var req = _serve(c, 9, ok)
    assert_equal(req.url, "/ok")
    assert_equal(_fields(req), "Host=example.com\nx-ok=1\n")

    var idx = _get_head("/idx")
    _indexed(idx, 62)
    var req2 = _serve(c, 11, idx)
    assert_equal(_fields(req2), "Host=example.com\nx-secret=s3cr3t\n")


def test_interleaved_streams_keep_their_own_fields() raises:
    """Two open streams, completed out of order, each keep their own
    fields, body and trailers."""
    var c = _server()
    var a = _post_head("/one")
    _insert_new(a, "x-who", "one")
    c.feed(Span[UInt8, _](_frame(_HEADERS, _END_HEADERS, 1, a)))
    var b = _get_head("/three")
    _insert_new(b, "x-who", "three")
    _indexed(b, 63)  # x-who: one, from stream 1
    c.feed(Span[UInt8, _](_whole(3, b)))
    c.feed(Span[UInt8, _](_frame(_DATA, UInt8(0), 1, _bytes("b1"))))
    var tr = List[UInt8]()
    _plain_new(tr, "x-end", "1")
    c.feed(Span[UInt8, _](_whole(1, tr)))
    var r3 = c.take_request(3)
    var r1 = c.take_request(1)
    assert_equal(r1.url, "/one")
    assert_equal(r3.url, "/three")
    assert_equal(_fields(r1), "Host=example.com\nx-who=one\n")
    assert_equal(_fields(r3), "Host=example.com\nx-who=three\nx-who=one\n")
    assert_equal(_text(r1.body), "b1")
    assert_equal(len(r3.body), 0)
    assert_equal(_trailer_fields(r1), "x-end=1\n")
    assert_equal(r3.trailers.len(), 0)


# ── server: split delivery ──────────────────────────────────────────────


def _split_stream() -> List[UInt8]:
    """Two requests: the first inserts entries and is split into
    HEADERS + two CONTINUATIONs mid-literal, the second indexes them."""
    var block = _inserting_block()
    var cut1 = 7
    var cut2 = len(block) - 9
    var p1 = List[UInt8]()
    var p2 = List[UInt8]()
    var p3 = List[UInt8]()
    for i in range(len(block)):
        if i < cut1:
            p1.append(block[i])
        elif i < cut2:
            p2.append(block[i])
        else:
            p3.append(block[i])
    var out = _frame(_HEADERS, _END_STREAM, 1, p1)
    out.extend(Span[UInt8, _](_frame(_CONTINUATION, UInt8(0), 1, p2)))
    out.extend(Span[UInt8, _](_frame(_CONTINUATION, _END_HEADERS, 1, p3)))
    out.extend(Span[UInt8, _](_whole(3, _indexed_block())))
    return out^


def _take_both(mut c: Http2Connection) raises -> String:
    var got = String("")
    for sid in [1, 3]:
        assert_true(_completed(c, sid))
        var req = c.take_request(sid)
        got += req.method + " " + req.url + "\n" + _fields(req)
    return got^


def test_split_delivery_matches_one_shot() raises:
    """CONTINUATION frames split mid-literal, and a byte-at-a-time feed,
    give the same requests as one feed."""
    var wire = _split_stream()
    var want = (
        String("GET /items/first\nHost=example.com\nx-request-tag=")
        + _LONG_TAG
        + "\nuser-agent="
        + _AGENT
        + "\n"
    )
    want = want + want

    var whole = _server()
    whole.feed(Span[UInt8, _](wire))
    assert_equal(_take_both(whole), want)

    var bytewise = _server()
    for i in range(len(wire)):
        var one = List[UInt8]()
        one.append(wire[i])
        bytewise.feed(Span[UInt8, _](one))
    assert_equal(_take_both(bytewise), want)


# ── server: property test ───────────────────────────────────────────────


struct _Rng(Movable):
    var s: UInt64

    def __init__(out self, seed: UInt64):
        self.s = seed

    def next(mut self) -> Int:
        # xorshift64*
        self.s ^= self.s >> 12
        self.s ^= self.s << 25
        self.s ^= self.s >> 27
        return Int((self.s * 2685821657736338717) >> 33)

    def below(mut self, n: Int) -> Int:
        return self.next() % n


def _rand_value(mut rng: _Rng) -> String:
    var kind = rng.below(4)
    if kind == 0:
        return String("")
    var n = 1 + rng.below(8) if kind == 1 else 16 + rng.below(110)
    var s = String("")
    for i in range(n):
        # Visible ASCII, interior spaces only.
        var ch = 32 + rng.below(95)
        if ch == 32 and (i == 0 or i == n - 1):
            ch = 97
        s += chr(ch)
    return s^


def test_random_field_lists_match_the_table_model() raises:
    """Property: for random field lists using every HPACK representation
    against a modelled dynamic table (with eviction), the request has
    exactly the encoded fields in order, cookie crumbs joined last. Fed
    whole and in random chunks on one connection."""
    var names = List[String]()
    names.append("x-a")
    names.append("x-b")
    names.append("accept")
    names.append("user-agent")
    names.append("x-a-much-longer-field-name-for-the-test")
    names.append("x-c")
    var c = _server()
    var rng = _Rng(0x9E3779B97F4A7C15)
    var table_n = List[String]()  # newest first
    var table_v = List[String]()
    var table_size = 0
    var sid = 1
    for it in range(400):
        var b = List[UInt8]()
        b.append(0x82)
        b.append(0x86)
        var path = String("/p/") + String(it)
        _plain_named(b, 4, path)
        _plain_named(b, 1, "example.com")
        var want = String("Host=example.com\n")
        var cookie = String("")
        var nfields = rng.below(10)
        for _ in range(nfields):
            var pick = rng.below(10)
            if pick == 0:
                var crumb = String("c") + String(rng.below(100)) + "=v"
                _plain_named(b, 32, crumb)
                if cookie.byte_length() > 0:
                    cookie += "; "
                cookie += crumb
                continue
            if pick <= 3 and len(table_n) > 0:
                var at = rng.below(len(table_n))
                _indexed(b, 62 + at)
                want += table_n[at] + "=" + table_v[at] + "\n"
                continue
            var name = names[rng.below(len(names))]
            var value = _rand_value(rng)
            want += name + "=" + value + "\n"
            if pick <= 6:
                _insert_new(b, name, value)
                var sz = name.byte_length() + value.byte_length() + 32
                while table_size + sz > 4096 and len(table_n) > 0:
                    var last = len(table_n) - 1
                    table_size -= (
                        table_n[last].byte_length()
                        + table_v[last].byte_length()
                        + 32
                    )
                    _ = table_n.pop()
                    _ = table_v.pop()
                table_n.insert(0, name)
                table_v.insert(0, value)
                table_size += sz
            else:
                _plain_new(b, name, value)
        if cookie.byte_length() > 0:
            want += "cookie=" + cookie + "\n"
        var wire = _whole(sid, b)
        if it % 2 == 0:
            c.feed(Span[UInt8, _](wire))
        else:
            var off = 0
            while off < len(wire):
                var n = 1 + rng.below(17)
                var chunk = List[UInt8]()
                while n > 0 and off < len(wire):
                    chunk.append(wire[off])
                    off += 1
                    n -= 1
                c.feed(Span[UInt8, _](chunk))
        assert_true(_completed(c, sid), "request " + String(it))
        var req = c.take_request(sid)
        _finish(c, sid)
        assert_equal(req.url, path)
        assert_equal(req.method, "GET")
        assert_equal(_fields(req), want, "request " + String(it))
        sid += 2


# ── client: response fields ─────────────────────────────────────────────


def _client_open(mut client: Http2ClientConnection) raises -> Int:
    var sid = client.next_stream_id()
    var empty = List[UInt8]()
    client.send_request(
        sid, "GET", "http", "example.com", "/", List[HpackHeader](), Span(empty)
    )
    _ = client.drain()
    return sid


def test_client_response_fields_and_trailers() raises:
    """The client's response keeps every non-``:status`` field in order,
    trailers appended after the leading block, and dynamic entries
    stay intact for the next response."""
    var client = Http2ClientConnection()
    _ = client.drain()
    var sid = _client_open(client)
    var head = List[UInt8]()
    head.append(0x88)  # :status 200
    _insert_new(head, "x-r", "one")
    _plain_named(head, 31, "text/plain")
    _insert_new(head, "x-r", _LONG_TAG)
    client.feed(Span[UInt8, _](_frame(_HEADERS, _END_HEADERS, sid, head)))
    client.feed(Span[UInt8, _](_frame(_DATA, UInt8(0), sid, _bytes("hi"))))
    var tr = List[UInt8]()
    _plain_new(tr, "grpc-status", "0")
    _indexed(tr, 63)  # x-r: one
    client.feed(Span[UInt8, _](_whole(sid, tr)))
    assert_equal(_error_code(client.drain(), 3, sid), -1)
    assert_true(client.response_ready(sid))
    var r = client.take_response(sid)
    assert_equal(r.status, 200)
    assert_equal(_text(r.body), "hi")
    assert_equal(
        _pairs(r.headers),
        String("x-r=one\ncontent-type=text/plain\nx-r=")
        + _LONG_TAG
        + "\ngrpc-status=0\nx-r=one\n",
    )

    var sid2 = _client_open(client)
    var h2 = List[UInt8]()
    h2.append(0x88)
    _indexed(h2, 62)
    _indexed(h2, 63)
    _indexed(h2, 62)
    client.feed(Span[UInt8, _](_whole(sid2, h2)))
    assert_true(client.response_ready(sid2))
    var r2 = client.take_response(sid2)
    assert_equal(
        _pairs(r2.headers),
        String("x-r=") + _LONG_TAG + "\nx-r=one\nx-r=" + _LONG_TAG + "\n",
    )


def test_client_informational_fields_are_not_kept() raises:
    """A 1xx block is consumed; only the final response's fields are
    returned."""
    var client = Http2ClientConnection()
    _ = client.drain()
    var sid = _client_open(client)
    var info = List[UInt8]()
    _plain_named(info, 8, "103")  # :status 103
    _plain_new(info, "link", "</a.css>; rel=preload")
    client.feed(Span[UInt8, _](_frame(_HEADERS, _END_HEADERS, sid, info)))
    assert_false(client.response_ready(sid))
    var fin = List[UInt8]()
    fin.append(0x88)
    _plain_new(fin, "x-final", "1")
    client.feed(Span[UInt8, _](_whole(sid, fin)))
    assert_true(client.response_ready(sid))
    var r = client.take_response(sid)
    assert_equal(r.status, 200)
    assert_equal(_pairs(r.headers), "x-final=1\n")


def test_client_content_length_is_still_checked() raises:
    """A response whose content-length disagrees with its body, or is
    malformed, resets the stream; 204 ignores content-length."""
    var proto = Http2ErrorCode.PROTOCOL_ERROR().value
    var client = Http2ClientConnection()
    _ = client.drain()

    var sid = _client_open(client)
    var h = List[UInt8]()
    h.append(0x88)
    _plain_named(h, 28, "5")
    client.feed(Span[UInt8, _](_frame(_HEADERS, _END_HEADERS, sid, h)))
    client.feed(Span[UInt8, _](_frame(_DATA, _END_STREAM, sid, _bytes("abc"))))
    assert_equal(_error_code(client.drain(), 3, sid), proto)

    var sid2 = _client_open(client)
    var h2 = List[UInt8]()
    h2.append(0x88)
    _plain_named(h2, 28, "5x")
    client.feed(Span[UInt8, _](_whole(sid2, h2)))
    assert_equal(_error_code(client.drain(), 3, sid2), proto)

    var sid3 = _client_open(client)
    var h3 = List[UInt8]()
    h3.append(0x88)
    _plain_named(h3, 28, "5")
    client.feed(Span[UInt8, _](_frame(_HEADERS, _END_HEADERS, sid3, h3)))
    client.feed(
        Span[UInt8, _](_frame(_DATA, _END_STREAM, sid3, _bytes("12345")))
    )
    assert_equal(_error_code(client.drain(), 3, sid3), -1)
    assert_true(client.response_ready(sid3))
    var r3 = client.take_response(sid3)
    assert_equal(_text(r3.body), "12345")
    assert_equal(_pairs(r3.headers), "content-length=5\n")

    var sid4 = _client_open(client)
    var h4 = List[UInt8]()
    h4.append(0x89)  # :status 204
    _plain_named(h4, 28, "10")
    client.feed(Span[UInt8, _](_whole(sid4, h4)))
    assert_equal(_error_code(client.drain(), 3, sid4), -1)
    assert_true(client.response_ready(sid4))
    var r4 = client.take_response(sid4)
    assert_equal(r4.status, 204)
    assert_equal(_pairs(r4.headers), "content-length=10\n")


# ── over a real connection ──────────────────────────────────────────────


def _echo(req: Request) raises -> Response:
    var out = req.method + " " + req.url + " " + req.version + "\n"
    for i in range(req.headers.len()):
        out += req.headers.name_at(i) + "=" + req.headers.value_at(i) + "\n"
    out += "--\n"
    for i in range(req.trailers.len()):
        out += req.trailers.name_at(i) + "=" + req.trailers.value_at(i) + "\n"
    out += "body=" + String(len(req.body)) + "\n"
    return ok(out)


def _round_trip(
    mut conn: TcpStream,
    mut inbox: List[UInt8],
    mut dec: HpackDecoder,
    wire: List[UInt8],
    sid: Int,
) raises -> String:
    """Send ``wire`` and return ``"<status>\\n<body>"`` for ``sid``, or
    ``"RST <code>"``."""
    conn.write_all(Span[UInt8, _](wire))
    var status = String("")
    var body = List[UInt8]()
    var tmp = List[UInt8](length=16384, fill=0)
    while True:
        while True:
            var got = parse_frame(Span[UInt8, _](inbox))
            if not got:
                break
            var f = got.value().copy()
            var used = 9 + f.header.length
            var rest = List[UInt8]()
            rest.extend(Span[UInt8, _](inbox)[used:])
            inbox = rest^
            var ty = Int(f.header.type.value)
            if ty == 4 and not f.header.flags.has(FrameFlags.ACK()):
                var ack = _frame(UInt8(0x4), UInt8(0x1), 0, List[UInt8]())
                conn.write_all(Span[UInt8, _](ack))
                continue
            if ty == 7:
                raise Error("unexpected GOAWAY")
            if f.header.stream_id != sid:
                continue
            if ty == 3:
                var code = (
                    (Int(f.payload[0]) << 24)
                    | (Int(f.payload[1]) << 16)
                    | (Int(f.payload[2]) << 8)
                    | Int(f.payload[3])
                )
                return String("RST ") + String(code)
            if ty == 1:
                var hs = dec.decode(Span[UInt8, _](f.payload))
                for h in hs:
                    if h.name == ":status":
                        status = h.value
            if ty == 0:
                body.extend(Span[UInt8, _](f.payload))
            var ends = f.header.flags.has(FrameFlags.END_STREAM())
            if (ty == 0 or ty == 1) and ends:
                return status + "\n" + _text(body)
        var n = conn.read(tmp.unsafe_ptr(), len(tmp))
        if n <= 0:
            raise Error("connection closed")
        inbox.extend(Span[UInt8, _](tmp)[:n])


def _echo_body(
    method: String, path: String, fields: String, trailers: String, n: Int
) -> String:
    return (
        String("200\n")
        + method
        + " "
        + path
        + " HTTP/2\n"
        + fields
        + "--\n"
        + trailers
        + "body="
        + String(n)
        + "\n"
    )


def test_fields_reach_the_handler_over_a_real_connection() raises:
    """Over h2c on a socket: dynamic-table reuse across requests, trailers,
    a content-length reset and a malformed block all reach (or are kept
    from) the handler exactly as with the in-memory driver."""
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var port = srv.local_addr().port
    var pid = fork_server(srv^, _echo)
    var results = List[String]()
    try:
        var conn = TcpStream.connect(SocketAddr.localhost(port))
        conn.set_recv_timeout(5000)
        conn.write_all(Span[UInt8, _](_preface()))
        var inbox = List[UInt8]()
        var dec = HpackDecoder()
        results.append(
            _round_trip(
                conn,
                inbox,
                dec,
                _whole(1, _inserting_block()),
                1,
            )
        )
        var sid = 3
        for _ in range(10):
            results.append(
                _round_trip(
                    conn,
                    inbox,
                    dec,
                    _whole(sid, _indexed_block()),
                    sid,
                )
            )
            sid += 2
        var head = _post_head("/upload")
        _insert_new(head, "x-tag", "t1")
        _plain_named(head, 28, "5")
        var tr = List[UInt8]()
        _indexed(tr, 62)
        _plain_new(tr, "x-checksum", "abc")
        _plain_named(tr, 32, "z=1")
        var w = _frame(_HEADERS, _END_HEADERS, sid, head)
        w.extend(Span[UInt8, _](_frame(_DATA, UInt8(0), sid, _bytes("hello"))))
        w.extend(Span[UInt8, _](_whole(sid, tr)))
        results.append(_round_trip(conn, inbox, dec, w, sid))
        sid += 2
        var cl = _post_head("/cl")
        _plain_named(cl, 28, "5")
        var w2 = _frame(_HEADERS, _END_HEADERS, sid, cl)
        var short = _frame(_DATA, _END_STREAM, sid, _bytes("abc"))
        w2.extend(Span[UInt8, _](short))
        results.append(_round_trip(conn, inbox, dec, w2, sid))
        sid += 2
        var badb = _get_head("/bad")
        _insert_new(badb, "x-secret", "s3cr3t")
        _plain_new(badb, "x-bad", "a\r\nb")
        results.append(
            _round_trip(
                conn,
                inbox,
                dec,
                _whole(sid, badb),
                sid,
            )
        )
        sid += 2
        var okb = _get_head("/ok")
        _indexed(okb, 62)  # x-secret, inserted by the refused block
        results.append(
            _round_trip(
                conn,
                inbox,
                dec,
                _whole(sid, okb),
                sid,
            )
        )
        conn.close()
    except e:
        kill_forked_server(pid)
        raise e^
    kill_forked_server(pid)

    var want = _echo_body(
        "GET",
        "/items/first",
        String("Host=example.com\nx-request-tag=")
        + _LONG_TAG
        + "\nuser-agent="
        + _AGENT
        + "\n",
        "",
        0,
    )
    assert_equal(len(results), 15)
    for i in range(11):
        assert_equal(results[i], want, "request " + String(i))
    assert_equal(
        results[11],
        _echo_body(
            "POST",
            "/upload",
            "Host=example.com\nx-tag=t1\ncontent-length=5\n",
            "x-tag=t1\nx-checksum=abc\n",
            5,
        ),
    )
    var proto = String("RST ") + String(Http2ErrorCode.PROTOCOL_ERROR().value)
    assert_equal(results[12], proto)
    assert_equal(results[13], proto)
    assert_equal(
        results[14],
        _echo_body("GET", "/ok", "Host=example.com\nx-secret=s3cr3t\n", "", 0),
    )


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
