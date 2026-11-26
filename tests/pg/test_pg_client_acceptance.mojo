"""G2 acceptance: the pure-Mojo PostgreSQL client, hermetic part.

Locked acceptance tests, written against the G2 API sketch
(``acceptance/G2/api.md``) before ``flare.pg`` exists. Nothing here needs
a database, a socket or G1: every check drives the sans-I/O pieces
(``flare.pg.wire``, ``flare.pg.scram``, ``flare.pg.session``) and the
no-I/O parts of the public surface (``PgConfig``, ``PgPool.prepare``,
``PgPool.call``, ``PgParams``, ``PgResult``) with scripted server bytes.

The test plays the PostgreSQL backend. It encodes v3 backend messages
itself and runs a real SCRAM-SHA-256 server: it reads the client-first
and client-final the session actually wrote, verifies the client proof
and answers with the matching server signature. So no assumption is made
about the SCRAM user the session sends, and a session that computes the
proof wrongly cannot pass. The crypto the test server uses
(``sha256``, ``pbkdf2_hmac_sha256``, ``hmac_sha256``) is pinned first by
FIPS 180-2, RFC 7914 section 11 and RFC 7677 vectors.

What is checked:

- crypto vectors: SHA-256 (FIPS 180-2), PBKDF2-HMAC-SHA256 (RFC 7914
  section 11), the RFC 7677 SCRAM-SHA-256 exchange (client proof and server
  signature) and a one-bit flip of ``v=`` rejected;
- every server-first / server-final rejection row of sketch section 4;
- wire: golden bytes of the fixed encoders, ``split_message`` bounds
  (need-more at every prefix, L < 4, sign bit, L > max), the DataRow and
  CommandComplete decoders' strictness;
- ``PgConfig.check`` and ``PgPool.prepare`` limits, ``PgPool.call`` does no
  I/O, a statement of another pool is refused;
- ``PgSession``: StartupMessage shape, SSLRequest paths ('N', bytes after
  'S', a pre-SSL 'E'), SELECT and UPDATE through Parse/Bind/Describe/
  Execute/Sync with text parameters and NULL, Parse sent once per
  connection, ``PgResult`` accessors (NULL, non-ASCII, strict int, UTF-8
  check, bounds), ServerErrors raised after ReadyForQuery with the
  connection reusable, sanitized messages, FATAL and auth-class errors,
  auth downgrades (cleartext, MD5, GSS, SSPI, trust), every disallowed tag
  of every state of the section 2 table, the BUSY message order, every
  limit (message length, 1664 columns, accumulated result), FAILED
  absorbing;
- truncation at every byte offset of a recorded valid exchange: the
  session asks for more and never reports a result early or a wrong one;
- property tests (seeded, deterministic): a backend-encoder round trip
  through random splits, arbitrary server bytes from every state never
  crash and leave the session in a legal state, ``split_message`` over
  random frame streams, the result bound.

Sketch gaps (recorded so the builder is not surprised): ``PgSession.state``
has no named constants, so states are compared to each other (the idle
value, the busy value, the single FAILED value); ``feed`` may consume one
or several messages per call, and the test loops like the driver does.
"""

from std.testing import (
    TestSuite,
    assert_equal,
    assert_false,
    assert_true,
)

from flare.crypto import hmac_sha256, pbkdf2_hmac_sha256, sha256
from flare.crypto.base64 import base64_decode, base64_encode
from flare.net import SocketAddr
from flare.pg import (
    PgConfig,
    PgErrorKind,
    PgParams,
    PgPool,
    PgResult,
    PgStatement,
)
from flare.pg.scram import ScramClient
from flare.pg.session import PgSession
from flare.pg.wire import (
    decode_command_complete,
    decode_data_row,
    encode_describe_portal,
    encode_execute,
    encode_ssl_request,
    encode_sync,
    encode_terminate,
    split_message,
)
from flare.tls import TlsConfig, TlsVerify


comptime _MIB = 1 << 20
comptime _NONCE = "rOprNGfwEbeRWgbNEkqO"
comptime _PASSWORD = "pencil-Secret-42"
comptime _SALT_B64 = "W22ZaJ0SNY7soEsUEjb6gQ=="
comptime _SQL = "SELECT id, name, price FROM items WHERE id = $1"
comptime _SQL_UPD = "UPDATE items SET price = $1 WHERE id = $2"


# ── Bytes ────────────────────────────────────────────────────────────────────


def _b(s: String) -> List[UInt8]:
    return List[UInt8](s.as_bytes())


def _sub(src: List[UInt8], a: Int, b: Int) -> List[UInt8]:
    var o = List[UInt8](capacity=max(0, b - a))
    for i in range(a, b):
        o.append(src[i])
    return o^


def _cat(mut dst: List[UInt8], src: List[UInt8]):
    for i in range(len(src)):
        dst.append(src[i])


def _eq(a: List[UInt8], b: List[UInt8]) -> Bool:
    if len(a) != len(b):
        return False
    for i in range(len(a)):
        if a[i] != b[i]:
            return False
    return True


def _hex(a: List[UInt8]) -> String:
    var digits = "0123456789abcdef"
    var s = String()
    for i in range(len(a)):
        s += String(digits[byte=Int(a[i] >> 4)])
        s += String(digits[byte=Int(a[i] & 15)])
    return s^


def _str(a: List[UInt8]) -> String:
    return String(unsafe_from_utf8=Span[UInt8, _](a))


def _contains(hay: String, needle: String) -> Bool:
    return hay.find(needle) >= 0


def _be32(mut o: List[UInt8], v: Int):
    o.append(UInt8((v >> 24) & 0xFF))
    o.append(UInt8((v >> 16) & 0xFF))
    o.append(UInt8((v >> 8) & 0xFF))
    o.append(UInt8(v & 0xFF))


def _be16(mut o: List[UInt8], v: Int):
    o.append(UInt8((v >> 8) & 0xFF))
    o.append(UInt8(v & 0xFF))


def _rd32(a: List[UInt8], i: Int) -> Int:
    var v = (
        (Int(a[i]) << 24)
        | (Int(a[i + 1]) << 16)
        | (Int(a[i + 2]) << 8)
        | Int(a[i + 3])
    )
    if v >= 0x80000000:
        v -= 0x100000000
    return v


def _rd16(a: List[UInt8], i: Int) -> Int:
    var v = (Int(a[i]) << 8) | Int(a[i + 1])
    if v >= 0x8000:
        v -= 0x10000
    return v


def _cstr(mut o: List[UInt8], s: String):
    _cat(o, _b(s))
    o.append(0)


# ── Test-side backend encoder (PostgreSQL protocol 3.0, server -> client) ──


def _msg(tag: String, body: List[UInt8]) -> List[UInt8]:
    var o = List[UInt8](capacity=len(body) + 5)
    o.append(tag.as_bytes()[0])
    _be32(o, len(body) + 4)
    _cat(o, body)
    return o^


def _auth(code: Int, extra: List[UInt8] = List[UInt8]()) -> List[UInt8]:
    var b = List[UInt8]()
    _be32(b, code)
    _cat(b, extra)
    return _msg("R", b)


def _auth_sasl(mechs: List[String]) -> List[UInt8]:
    var b = List[UInt8]()
    for m in mechs:
        _cstr(b, m)
    b.append(0)
    return _auth(10, b)


def _auth_cont(data: String) -> List[UInt8]:
    return _auth(11, _b(data))


def _auth_final(data: String) -> List[UInt8]:
    return _auth(12, _b(data))


def _auth_ok() -> List[UInt8]:
    return _auth(0)


def _param(k: String, v: String) -> List[UInt8]:
    var b = List[UInt8]()
    _cstr(b, k)
    _cstr(b, v)
    return _msg("S", b)


def _key_data(body_len: Int = 8) -> List[UInt8]:
    var b = List[UInt8]()
    for i in range(body_len):
        b.append(UInt8(i + 1))
    return _msg("K", b)


def _ready(status: String = "I") -> List[UInt8]:
    return _msg("Z", _b(status))


def _empty(tag: String) -> List[UInt8]:
    return _msg(tag, List[UInt8]())


def _row_desc(names: List[String]) -> List[UInt8]:
    var b = List[UInt8]()
    _be16(b, len(names))
    for n in names:
        _cstr(b, n)
        _be32(b, 0)  # table oid
        _be16(b, 0)  # attnum
        _be32(b, 25)  # type oid: text
        _be16(b, -1)  # typlen
        _be32(b, -1)  # typmod
        _be16(b, 0)  # format: text
    return _msg("T", b)


def _row_desc_n(n: Int) -> List[UInt8]:
    var names = List[String]()
    for i in range(n):
        names.append(String("c") + String(i))
    return _row_desc(names)


def _data_row_raw(cells: List[List[UInt8]], nulls: List[Bool]) -> List[UInt8]:
    var b = List[UInt8]()
    _be16(b, len(cells))
    for i in range(len(cells)):
        if nulls[i]:
            _be32(b, -1)
        else:
            _be32(b, len(cells[i]))
            _cat(b, cells[i])
    return _msg("D", b)


def _data_row(vals: List[String], nulls: List[Bool]) -> List[UInt8]:
    var cells = List[List[UInt8]]()
    for v in vals:
        cells.append(_b(v))
    return _data_row_raw(cells, nulls)


def _row(a: String) -> List[UInt8]:
    return _data_row([a], [False])


def _cmd(tag: String) -> List[UInt8]:
    var b = List[UInt8]()
    _cstr(b, tag)
    return _msg("C", b)


def _err_body(
    sev: String, code: String, msg: String, detail: String = ""
) -> List[UInt8]:
    var b = List[UInt8]()
    b.append(UInt8(ord("S")))
    _cstr(b, sev)
    b.append(UInt8(ord("V")))
    _cstr(b, sev)
    b.append(UInt8(ord("C")))
    _cstr(b, code)
    b.append(UInt8(ord("M")))
    _cstr(b, msg)
    if detail.byte_length() > 0:
        b.append(UInt8(ord("D")))
        _cstr(b, detail)
    b.append(0)
    return b^


def _err(
    sev: String, code: String, msg: String, detail: String = ""
) -> List[UInt8]:
    return _msg("E", _err_body(sev, code, msg, detail))


def _notice() -> List[UInt8]:
    return _msg("N", _err_body("NOTICE", "00000", "just a notice"))


def _plausible(tag: String) -> List[UInt8]:
    """A well-formed message for ``tag`` (used for disallowed-tag checks:
    the rejection must come from the state table, not from a bad body)."""
    if tag == "S":
        return _param("application_name", "x")
    if tag == "K":
        return _key_data()
    if tag == "Z":
        return _ready()
    if tag == "T":
        return _row_desc(["a"])
    if tag == "D":
        return _row("1")
    if tag == "C":
        return _cmd("SELECT 1")
    if tag == "N":
        return _notice()
    if tag == "E":
        return _err("ERROR", "22000", "x")
    if tag == "t":
        var b = List[UInt8]()
        _be16(b, 0)
        return _msg("t", b)
    if tag == "A":
        var b = List[UInt8]()
        _be32(b, 1)
        _cstr(b, "chan")
        _cstr(b, "")
        return _msg("A", b)
    if tag == "G" or tag == "H" or tag == "W":
        var b = List[UInt8]()
        b.append(0)
        _be16(b, 0)
        return _msg(tag, b)
    if tag == "d":
        return _msg("d", _b("row"))
    if tag == "v":
        var b = List[UInt8]()
        _be32(b, 0)
        _be32(b, 0)
        return _msg("v", b)
    if tag == "V":
        var b = List[UInt8]()
        _be32(b, 0)
        return _msg("V", b)
    return _empty(tag)  # 1 2 3 n I s c


def _all_tags() -> List[String]:
    return [
        "S",
        "K",
        "Z",
        "T",
        "D",
        "C",
        "N",
        "E",
        "1",
        "2",
        "3",
        "n",
        "I",
        "s",
        "t",
        "A",
        "G",
        "H",
        "W",
        "d",
        "c",
        "v",
        "V",
    ]


# ── Frontend message parsing (what the session wrote) ───────────────────────


@fieldwise_init
struct _Fe(Copyable):
    var tag: UInt8
    var body: List[UInt8]


def _fe_split(buf: List[UInt8]) raises -> List[_Fe]:
    """Split tagged frontend messages; the buffer must be an exact fit."""
    var out = List[_Fe]()
    var i = 0
    while i < len(buf):
        if i + 5 > len(buf):
            raise Error("frontend: truncated header at " + String(i))
        var l = _rd32(buf, i + 1)
        if l < 4 or i + 1 + l > len(buf):
            raise Error("frontend: bad length " + String(l))
        out.append(_Fe(buf[i], _sub(buf, i + 5, i + 1 + l)))
        i += 1 + l
    return out^


def _fe_tags(msgs: List[_Fe]) -> String:
    var s = String()
    for m in msgs:
        s += chr(Int(m.tag))
    return s^


def _cstr_at(b: List[UInt8], mut i: Int) raises -> String:
    var start = i
    while i < len(b) and b[i] != 0:
        i += 1
    if i >= len(b):
        raise Error("frontend: string without NUL")
    var s = _str(_sub(b, start, i))
    i += 1
    return s^


# ── Session driving (as the driver does: loop feed until it needs more) ─────


@fieldwise_init
struct _Res(Copyable):
    var kind: Int  # 0: no error
    var sqlstate: String
    var message: String


def _push(
    mut s: PgSession,
    mut pend: List[UInt8],
    data: List[UInt8],
    mut out: List[UInt8],
) raises -> _Res:
    _cat(pend, data)
    while len(pend) > 0:
        var n: Int
        try:
            n = s.feed(Span[UInt8, _](pend), out)
        except e:
            return _Res(e.kind, e.sqlstate, e.message)
        if n < 0 or n > len(pend):
            raise Error(
                "feed consumed " + String(n) + " of " + String(len(pend))
            )
        if n == 0:
            break
        pend = _sub(pend, n, len(pend))
    return _Res(0, "", "")


def _push_kind(
    mut s: PgSession, mut pend: List[UInt8], data: List[UInt8]
) raises -> Int:
    var out = List[UInt8]()
    return _push(s, pend, data, out).kind


def _begin_kind(
    mut s: PgSession, idx: Int, sql: String, mut out: List[UInt8]
) -> Int:
    var p = PgParams()
    p.add(7)
    try:
        s.begin(idx, sql, p, out)
    except e:
        return e.kind
    return 0


# ── Test-side SCRAM-SHA-256 server ───────────────────────────────────────────


def _sha(data: List[UInt8]) raises -> List[UInt8]:
    # The digest type is not named here (the sketch says InlineArray,
    # which this Mojo calls Array): any 32-element indexable type passes.
    var d = sha256(Span[UInt8, _](data))
    var o = List[UInt8](capacity=32)
    for i in range(32):
        o.append(d[i])
    return o^


def _pbkdf2(
    password: List[UInt8], salt: List[UInt8], it: Int
) raises -> List[UInt8]:
    var d = pbkdf2_hmac_sha256(
        Span[UInt8, _](password), Span[UInt8, _](salt), it
    )
    var o = List[UInt8](capacity=32)
    for i in range(32):
        o.append(d[i])
    return o^


struct _Scram(Movable):
    var password: String
    var salt: List[UInt8]
    var iters: Int
    var client_first_bare: String
    var server_first: String
    var nonce: String
    var mech: String

    def __init__(out self, password: String, iters: Int = 4096) raises:
        self.password = password
        self.salt = base64_decode(_SALT_B64)
        self.iters = iters
        self.client_first_bare = ""
        self.server_first = ""
        self.nonce = ""
        self.mech = ""

    def on_initial(mut self, out_msgs: List[UInt8]) raises:
        """Read the SASLInitialResponse; build server-first."""
        var m = _fe_split(out_msgs)
        assert_equal(len(m), 1, "one SASLInitialResponse")
        assert_equal(chr(Int(m[0].tag)), "p")
        var i = 0
        self.mech = _cstr_at(m[0].body, i)
        var dl = _rd32(m[0].body, i)
        i += 4
        assert_equal(dl, len(m[0].body) - i, "initial response length")
        var data = _str(_sub(m[0].body, i, len(m[0].body)))
        assert_true(data.startswith("n,,"), "gs2 header must be n,, : " + data)
        self.client_first_bare = String(data[byte=3:])
        var r = self.client_first_bare.find(",r=")
        assert_true(
            self.client_first_bare.startswith("n=") and r >= 0,
            "client-first-bare shape",
        )
        var cnonce = String(self.client_first_bare[byte = r + 3 :])
        assert_equal(cnonce, _NONCE, "session must use the given nonce")
        self.nonce = cnonce + "3rfcNHYJY1ZVvWVs7j"
        self.server_first = (
            "r="
            + self.nonce
            + ",s="
            + base64_encode(Span[UInt8, _](self.salt))
            + ",i="
            + String(self.iters)
        )

    def on_final(mut self, out_msgs: List[UInt8]) raises -> String:
        """Verify the client proof; return the server-final message."""
        var m = _fe_split(out_msgs)
        assert_equal(len(m), 1, "one SASLResponse")
        assert_equal(chr(Int(m[0].tag)), "p")
        var cf = _str(m[0].body)
        var pp = cf.find(",p=")
        assert_true(pp > 0, "client-final has a proof")
        var without = String(cf[byte=:pp])
        assert_equal(without, "c=biws,r=" + self.nonce)
        var proof = base64_decode(String(cf[byte = pp + 3 :]))
        var am = _b(
            self.client_first_bare + "," + self.server_first + "," + without
        )
        var sp = _pbkdf2(_b(self.password), self.salt, self.iters)
        var ck = hmac_sha256(sp, _b("Client Key"))
        var sk = _sha(ck)
        var cs = hmac_sha256(sk, am)
        var want = List[UInt8]()
        for i in range(32):
            want.append(ck[i] ^ cs[i])
        assert_true(_eq(proof, want), "client proof does not verify")
        var svk = hmac_sha256(sp, _b("Server Key"))
        var v = hmac_sha256(svk, am)
        return "v=" + base64_encode(Span[UInt8, _](v))


# ── Session stages ──────────────────────────────────────────────────────────

comptime _ST_STARTUP = 0
comptime _ST_SASL_CONT = 1
comptime _ST_SASL_FINAL = 2
comptime _ST_AWAIT_OK = 3
comptime _ST_AWAIT_READY = 4
comptime _ST_IDLE = 5
comptime _ST_BUSY = 6  # begin() with Parse, nothing received yet


def _new(max_result: Int = _MIB, tls: Bool = False, out s: PgSession):
    s = PgSession("app", _PASSWORD, "appdb", tls, max_result, _NONCE)


def _drive(
    mut s: PgSession,
    stage: Int,
    mut pend: List[UInt8],
    mut rec: List[UInt8],
) raises:
    """Advance a fresh session to ``stage``; every server byte fed is
    appended to ``rec`` (the recorded valid exchange)."""
    var out = List[UInt8]()
    s.start(out)
    if stage == _ST_STARTUP:
        return
    var sc = _Scram(_PASSWORD)
    var m = _auth_sasl(["SCRAM-SHA-256"])
    _cat(rec, m)
    out.clear()
    var r = _push(s, pend, m, out)
    assert_equal(r.kind, 0, "R(10) refused: " + r.message)
    sc.on_initial(out)
    assert_equal(sc.mech, "SCRAM-SHA-256")
    if stage == _ST_SASL_CONT:
        return
    m = _auth_cont(sc.server_first)
    _cat(rec, m)
    out.clear()
    r = _push(s, pend, m, out)
    assert_equal(r.kind, 0, "R(11) refused: " + r.message)
    var v = sc.on_final(out)
    if stage == _ST_SASL_FINAL:
        return
    m = _auth_final(v)
    _cat(rec, m)
    out.clear()
    r = _push(s, pend, m, out)
    assert_equal(r.kind, 0, "R(12) refused: " + r.message)
    assert_equal(len(out), 0, "no output after server-final")
    if stage == _ST_AWAIT_OK:
        return
    m = _auth_ok()
    _cat(rec, m)
    r = _push(s, pend, m, out)
    assert_equal(r.kind, 0, "R(0) refused: " + r.message)
    if stage == _ST_AWAIT_READY:
        return
    m = _param("client_encoding", "UTF8")
    _cat(m, _param("server_version", "18.0"))
    _cat(m, _notice())
    _cat(m, _key_data())
    _cat(m, _ready("I"))
    _cat(rec, m)
    r = _push(s, pend, m, out)
    assert_equal(r.kind, 0, "startup tail refused: " + r.message)
    assert_equal(len(out), 0, "no output while authenticating to idle")
    if stage == _ST_IDLE:
        return
    var p = PgParams()
    p.add(7)
    s.begin(0, _SQL, p, out)


def _at(stage: Int, max_result: Int = _MIB, out s: PgSession) raises:
    s = _new(max_result)
    var pend = List[UInt8]()
    var rec = List[UInt8]()
    _drive(s, stage, pend, rec)
    assert_equal(len(pend), 0, "valid exchange left unconsumed bytes")


def _failed_state() raises -> Int:
    var s = _new()
    var out = List[UInt8]()
    s.start(out)
    var pend = List[UInt8]()
    assert_equal(_push_kind(s, pend, _empty("X")), PgErrorKind.PROTOCOL)
    return s.state()


def _idle_state() raises -> Int:
    var s = _at(_ST_IDLE)
    return s.state()


def _busy_state() raises -> Int:
    var s = _at(_ST_BUSY)
    return s.state()


def _expect_at(stage: Int, data: List[UInt8], kind: Int, what: String) raises:
    var s = _at(stage)
    var pend = List[UInt8]()
    var got = _push_kind(s, pend, data)
    assert_equal(got, kind, what)
    if got != 0:
        assert_equal(s.state(), _failed_state(), what + ": not FAILED")


def _select_reply() -> List[UInt8]:
    var m = _empty("1")
    _cat(m, _empty("2"))
    _cat(m, _row_desc(["id", "name", "price"]))
    _cat(m, _data_row(["1", "widget é世", "250"], [False, False, False]))
    _cat(m, _data_row(["2", "", "-7"], [False, True, False]))
    _cat(m, _cmd("SELECT 2"))
    _cat(m, _ready("I"))
    return m^


# ═════════════════════════════════════════════════════════════════════════════
# Crypto vectors
# ═════════════════════════════════════════════════════════════════════════════


def test_sha256_fips_180_2_vectors() raises:
    assert_equal(
        _hex(_sha(_b("abc"))),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    )
    assert_equal(
        _hex(_sha(List[UInt8]())),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
    assert_equal(
        _hex(
            _sha(_b("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"))
        ),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    )


def test_pbkdf2_hmac_sha256_rfc7914_vectors() raises:
    # RFC 7914 section 11, first 32 bytes of each 64-byte DK.
    assert_equal(
        _hex(_pbkdf2(_b("passwd"), _b("salt"), 1)),
        "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc",
    )
    assert_equal(
        _hex(_pbkdf2(_b("Password"), _b("NaCl"), 80000)),
        "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56",
    )


# ═════════════════════════════════════════════════════════════════════════════
# SCRAM-SHA-256 (RFC 5802 / RFC 7677)
# ═════════════════════════════════════════════════════════════════════════════

comptime _RFC_SF = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"
comptime _RFC_V = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="


def _rfc_client() raises -> ScramClient:
    var c = ScramClient("user", "pencil", "rOprNGfwEbeRWgbNEkqO")
    var sf = _b(_RFC_SF)
    c.on_server_first(Span[UInt8, _](sf))
    return c^


def _sf_kind(server_first: String) -> Int:
    var c = ScramClient("user", "pencil", "rOprNGfwEbeRWgbNEkqO")
    var b = _b(server_first)
    try:
        c.on_server_first(Span[UInt8, _](b))
    except e:
        return e.kind
    return 0


def _sfinal_kind(msg: String) raises -> Int:
    var c = _rfc_client()
    var b = _b(msg)
    try:
        c.verify_server_final(Span[UInt8, _](b))
    except e:
        return e.kind
    return 0


def test_scram_rfc7677_vector() raises:
    var c = ScramClient("user", "pencil", "rOprNGfwEbeRWgbNEkqO")
    var first = List[UInt8]()
    c.client_first(first)
    assert_equal(_str(first), "n,,n=user,r=rOprNGfwEbeRWgbNEkqO")
    var sf = _b(_RFC_SF)
    c.on_server_first(Span[UInt8, _](sf))
    var fin = List[UInt8]()
    c.client_final(fin)
    assert_equal(
        _str(fin),
        "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,"
        + "p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=",
    )
    var v = _b(_RFC_V)
    c.verify_server_final(Span[UInt8, _](v))


def test_scram_server_final_bit_flip_rejected() raises:
    assert_equal(_sfinal_kind(_RFC_V), 0)
    var sig = base64_decode(String(_RFC_V[byte=2:]))
    for bit in [0, 7, 100, 255]:
        var flipped = sig.copy()
        flipped[bit // 8] ^= UInt8(1 << (bit % 8))
        assert_equal(
            _sfinal_kind("v=" + base64_encode(Span[UInt8, _](flipped))),
            PgErrorKind.AUTH,
            "one-bit flip of v= at bit " + String(bit),
        )
    var short = _sub(sig, 0, 31)
    assert_equal(
        _sfinal_kind("v=" + base64_encode(Span[UInt8, _](short))),
        PgErrorKind.AUTH,
    )
    assert_equal(_sfinal_kind("e=invalid-proof"), PgErrorKind.AUTH)
    assert_equal(_sfinal_kind(""), PgErrorKind.AUTH)
    assert_equal(_sfinal_kind("v=***"), PgErrorKind.AUTH)
    assert_equal(_sfinal_kind("x=" + String(_RFC_V[byte=2:])), PgErrorKind.AUTH)


def test_scram_server_first_rejections() raises:
    assert_equal(_sf_kind(_RFC_SF), 0)
    var tail = ",s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"
    # nonce does not extend the client nonce
    assert_equal(
        _sf_kind("r=XOprNGfwEbeRWgbNEkqO%hvY" + tail), PgErrorKind.AUTH
    )
    assert_equal(_sf_kind("r=rOprNGfwEbeRW" + tail), PgErrorKind.AUTH)
    assert_equal(_sf_kind("r=" + tail), PgErrorKind.AUTH)
    # salt missing / invalid / oversized
    var r = String("r=rOprNGfwEbeRWgbNEkqO%hvY")
    assert_equal(_sf_kind(r + ",i=4096"), PgErrorKind.AUTH)
    assert_equal(_sf_kind(r + ",s=,i=4096"), PgErrorKind.AUTH)
    assert_equal(_sf_kind(r + ",s=***,i=4096"), PgErrorKind.AUTH)
    var big = List[UInt8](length=65, fill=7)
    assert_equal(
        _sf_kind(r + ",s=" + base64_encode(Span[UInt8, _](big)) + ",i=4096"),
        PgErrorKind.AUTH,
        "salt over 64 bytes",
    )
    var ok64 = List[UInt8](length=64, fill=7)
    assert_equal(
        _sf_kind(r + ",s=" + base64_encode(Span[UInt8, _](ok64)) + ",i=4096"),
        0,
        "64-byte salt is allowed",
    )
    # iteration bounds [4096, 100000] and syntax
    var s = String(",s=W22ZaJ0SNY7soEsUEjb6gQ==")
    for bad in [
        "4095",
        "100001",
        "0",
        "-4096",
        "",
        "4096x",
        "99999999999999999999",
    ]:
        assert_equal(
            _sf_kind(r + s + ",i=" + bad), PgErrorKind.AUTH, "i=" + bad
        )
    assert_equal(_sf_kind(r + s), PgErrorKind.AUTH, "i= missing")
    # mandatory extension, order, garbage
    assert_equal(_sf_kind("m=ext," + _RFC_SF), PgErrorKind.AUTH)
    assert_equal(
        _sf_kind(
            "s=W22ZaJ0SNY7soEsUEjb6gQ==,r=rOprNGfwEbeRWgbNEkqO%hvY,i=4096"
        ),
        PgErrorKind.AUTH,
    )
    assert_equal(
        _sf_kind(
            "r=rOprNGfwEbeRWgbNEkqO%hvY,i=4096,s=W22ZaJ0SNY7soEsUEjb6gQ=="
        ),
        PgErrorKind.AUTH,
    )
    assert_equal(_sf_kind(""), PgErrorKind.AUTH)
    assert_equal(_sf_kind("e=other-error"), PgErrorKind.AUTH)


def test_scram_iteration_upper_bound_accepted() raises:
    var r = String("r=rOprNGfwEbeRWgbNEkqO%hvY,s=W22ZaJ0SNY7soEsUEjb6gQ==")
    assert_equal(_sf_kind(r + ",i=100000"), 0)
    var c = ScramClient("user", "pencil", "rOprNGfwEbeRWgbNEkqO")
    var sf = _b(r + ",i=100000")
    c.on_server_first(Span[UInt8, _](sf))
    var fin = List[UInt8]()
    c.client_final(fin)
    assert_true(_str(fin).startswith("c=biws,r=rOprNGfwEbeRWgbNEkqO%hvY,p="))


# ═════════════════════════════════════════════════════════════════════════════
# Wire codec
# ═════════════════════════════════════════════════════════════════════════════


def test_wire_fixed_encoders_golden() raises:
    var o = List[UInt8]()
    encode_ssl_request(o)
    assert_equal(_hex(o), "0000000804d2162f")
    o.clear()
    encode_sync(o)
    assert_equal(_hex(o), "5300000004")
    o.clear()
    encode_terminate(o)
    assert_equal(_hex(o), "5800000004")
    o.clear()
    encode_execute(o)
    assert_equal(_hex(o), "45000000090000000000")
    o.clear()
    encode_describe_portal(o)
    assert_equal(_hex(o), "44000000065000")
    # encoders append; they never clear the caller's buffer
    o = _b("xy")
    encode_sync(o)
    assert_equal(_hex(o), "78795300000004")


def _split_kind(buf: List[UInt8], pos: Int, max_len: Int) -> Int:
    try:
        _ = split_message(Span[UInt8, _](buf), pos, max_len)
    except e:
        return e.kind
    return 0


def test_split_message_bounds() raises:
    var m = _cmd("UPDATE 1")  # 'C' len=13 "UPDATE 1\0"
    var buf = _b("zz")
    _cat(buf, m)
    var f = split_message(Span[UInt8, _](buf), 2, 1024)
    assert_true(f.complete)
    assert_equal(Int(f.tag), ord("C"))
    assert_equal(f.body_start, 7)
    assert_equal(f.body_end, len(buf))
    # every strict prefix: need more, never a frame past the buffer
    for k in range(2, len(buf)):
        var p = _sub(buf, 0, k)
        var g = split_message(Span[UInt8, _](p), 2, 1024)
        assert_false(g.complete, "prefix " + String(k) + " reported complete")
    # length field rules
    for l in [0, 1, 3]:
        var b = _b("C")
        _be32(b, l)
        _cat(b, _b("xxxxxxxx"))
        assert_equal(
            _split_kind(b, 0, 1024), PgErrorKind.PROTOCOL, "L=" + String(l)
        )
    var neg = _b("D")
    neg.append(0x80)
    neg.append(0)
    neg.append(0)
    neg.append(0)
    assert_equal(_split_kind(neg, 0, 1 << 30), PgErrorKind.PROTOCOL, "sign bit")
    var neg1 = _b("D")
    _be32(neg1, -1)
    assert_equal(_split_kind(neg1, 0, 1 << 30), PgErrorKind.PROTOCOL, "L=-1")
    var big = _b("D")
    _be32(big, 8193)
    assert_equal(_split_kind(big, 0, 8192), PgErrorKind.LIMIT, "L > max_len")
    var exact = _b("D")
    _be32(exact, 8192)
    var e = split_message(Span[UInt8, _](exact), 0, 8192)
    assert_false(e.complete, "L == max_len accepted, body still missing")
    # L = 4: empty body, complete with 5 bytes
    var empty = _empty("1")
    var g = split_message(Span[UInt8, _](empty), 0, 1024)
    assert_true(g.complete)
    assert_equal(g.body_start, 5)
    assert_equal(g.body_end, 5)
    # fewer than 5 bytes: need more
    var three = _b("C")
    three.append(0)
    three.append(0)
    assert_false(split_message(Span[UInt8, _](three), 0, 1024).complete)
    assert_false(split_message(Span[UInt8, _](List[UInt8]()), 0, 1024).complete)


def _dr_kind(body: List[UInt8], ncols: Int) -> Int:
    var cells = List[Int]()
    try:
        decode_data_row(Span[UInt8, _](body), ncols, cells)
    except e:
        return e.kind
    return 0


def _dr_body(m: List[UInt8]) -> List[UInt8]:
    return _sub(m, 5, len(m))


def test_decode_data_row_strict() raises:
    var ok = _dr_body(_data_row(["ab", "", "c"], [False, True, False]))
    assert_equal(_dr_kind(ok, 3), 0)
    assert_equal(_dr_kind(ok, 2), PgErrorKind.PROTOCOL, "count != ncols")
    assert_equal(_dr_kind(ok, 4), PgErrorKind.PROTOCOL, "count != ncols")
    var extra = ok.copy()
    extra.append(0)
    assert_equal(_dr_kind(extra, 3), PgErrorKind.PROTOCOL, "leftover bytes")
    var short = _sub(ok, 0, len(ok) - 1)
    assert_equal(_dr_kind(short, 3), PgErrorKind.PROTOCOL, "cell past body")
    var b = List[UInt8]()
    _be16(b, 1)
    _be32(b, -2)
    assert_equal(_dr_kind(b, 1), PgErrorKind.PROTOCOL, "len -2")
    var huge = List[UInt8]()
    _be16(huge, 1)
    _be32(huge, 0x7FFFFFFF)
    _cat(huge, _b("abc"))
    assert_equal(_dr_kind(huge, 1), PgErrorKind.PROTOCOL, "len past body")
    var trunc = List[UInt8]()
    trunc.append(0)
    assert_equal(_dr_kind(trunc, 1), PgErrorKind.PROTOCOL, "no count")
    var negc = List[UInt8]()
    _be16(negc, -1)
    assert_equal(_dr_kind(negc, 1), PgErrorKind.PROTOCOL, "negative count")


def _cc(tag: String) -> Int:
    var b = _b(tag)
    b.append(0)
    try:
        return decode_command_complete(Span[UInt8, _](b))
    except e:
        return -1000 - e.kind


def test_decode_command_complete_grammar() raises:
    assert_equal(_cc("UPDATE 1"), 1)
    assert_equal(_cc("SELECT 2"), 2)
    assert_equal(_cc("DELETE 0"), 0)
    assert_equal(_cc("INSERT 0 5"), 5)
    assert_equal(_cc("UPDATE 123456789"), 123456789)
    assert_equal(_cc("SET"), -1, "no count")
    var P = -1000 - PgErrorKind.PROTOCOL
    for bad in [
        "UPDATE -1",
        "UPDATE 1x",
        "UPDATE  1",
        "UPDATE 1 ",
        "UPDATE +1",
        "UPDATE ",
        "update 1",
        "INSERT 0",
        "INSERT 1 5",
        "UPDATE 99999999999999999999999",
        "",
    ]:
        assert_equal(_cc(bad), P, "tag '" + bad + "'")
    var no_nul = _b("UPDATE 1")
    var k = 0
    try:
        _ = decode_command_complete(Span[UInt8, _](no_nul))
    except e:
        k = e.kind
    assert_equal(k, PgErrorKind.PROTOCOL, "tag without NUL")
    var trailing = _b("UPDATE 1")
    trailing.append(0)
    trailing.append(65)
    k = 0
    try:
        _ = decode_command_complete(Span[UInt8, _](trailing))
    except e:
        k = e.kind
    assert_equal(k, PgErrorKind.PROTOCOL, "bytes after the NUL")


# ═════════════════════════════════════════════════════════════════════════════
# PgConfig / PgPool (no I/O)
# ═════════════════════════════════════════════════════════════════════════════


def _cfg(
    user: String = "app",
    password: String = "pw",
    database: String = "app",
    tls: Optional[TlsConfig] = None,
    max_connections: Int = 4,
    max_result_bytes: Int = _MIB,
    port: Int = 5432,
) raises -> PgConfig:
    return PgConfig(
        addr=SocketAddr.parse("127.0.0.1:" + String(port)),
        user=user,
        password=password,
        database=database,
        tls=tls.copy(),
        max_connections=max_connections,
        max_result_bytes=max_result_bytes,
    )


def _refused(var c: PgConfig) -> Bool:
    var a = False
    try:
        c.check()
    except:
        a = True
    var b = False
    try:
        _ = PgPool(c^)
    except:
        b = True
    return a and b


def _accepted(var c: PgConfig) -> Bool:
    try:
        c.check()
        _ = PgPool(c^)
    except:
        return False
    return True


def test_config_check_fail_closed() raises:
    var k1024 = String("a") * 1024
    var k1025 = String("a") * 1025
    assert_true(_accepted(_cfg()))
    assert_true(_refused(_cfg(user="")), "empty user")
    assert_true(_accepted(_cfg(user=k1024)))
    assert_true(_refused(_cfg(user=k1025)), "user > 1024")
    assert_true(_refused(_cfg(database=k1025)), "database > 1024")
    assert_true(_refused(_cfg(password=k1025)), "password > 1024")
    assert_true(_refused(_cfg(user="ap\0p")), "NUL in user")
    assert_true(_refused(_cfg(database="a\0replication")), "NUL in database")
    assert_true(_refused(_cfg(password="p\0w")), "NUL in password")
    assert_true(_refused(_cfg(max_connections=0)))
    assert_true(_refused(_cfg(max_connections=-1)))
    assert_true(_accepted(_cfg(max_connections=1)))
    assert_true(_accepted(_cfg(max_connections=1024)))
    assert_true(_refused(_cfg(max_connections=1025)))
    assert_true(_refused(_cfg(max_result_bytes=8191)))
    assert_true(_accepted(_cfg(max_result_bytes=8192)))
    assert_true(_accepted(_cfg(max_result_bytes=256 * _MIB)))
    assert_true(_refused(_cfg(max_result_bytes=256 * _MIB + 1)))
    assert_true(
        _refused(_cfg(tls=TlsConfig(verify=TlsVerify.REQUIRED))),
        "verified TLS to an IP literal needs server_name",
    )
    assert_true(
        _accepted(
            _cfg(
                tls=TlsConfig(
                    verify=TlsVerify.REQUIRED, server_name="db.internal"
                )
            )
        )
    )


def test_pool_prepare_rules() raises:
    var pool = PgPool(_cfg())
    var raised = False
    try:
        _ = pool.prepare("")
    except:
        raised = True
    assert_true(raised, "empty SQL")
    raised = False
    try:
        _ = pool.prepare("SELECT 1\0; DROP TABLE items")
    except:
        raised = True
    assert_true(raised, "NUL in SQL")
    raised = False
    try:
        _ = pool.prepare(String("S") * (64 * 1024 + 1))
    except:
        raised = True
    assert_true(raised, "SQL over 64 KiB")
    _ = pool.prepare(String("S") * (64 * 1024))
    # 256 statements in total (the 64 KiB one included)
    for i in range(255):
        _ = pool.prepare("SELECT " + String(i))
    raised = False
    try:
        _ = pool.prepare("SELECT 'one too many'")
    except:
        raised = True
    assert_true(raised, "257th statement")
    # identical SQL returns the existing handle, so it does not count
    _ = pool.prepare("SELECT 3")
    # frozen once shared
    var pool2 = PgPool(_cfg())
    _ = pool2.prepare("SELECT 1")
    var shared = pool2.copy()
    raised = False
    try:
        _ = pool2.prepare("SELECT 2")
    except:
        raised = True
    assert_true(raised, "prepare after the handle was copied")
    raised = False
    try:
        _ = shared.prepare("SELECT 2")
    except:
        raised = True
    assert_true(raised, "prepare through a copy")
    _ = shared^


def test_pool_call_is_lazy_and_scoped_to_its_pool() raises:
    # port 1 on loopback: nothing listens; call() must not touch it
    var pool = PgPool(_cfg(port=1, max_connections=1))
    var stmt = pool.prepare(_SQL)
    var other = PgPool(_cfg(port=1))
    var foreign = other.prepare("SELECT 42")
    for _ in range(3):
        var p = PgParams()
        p.add(1)
        var c = pool.call(stmt, p^)
        _ = c^
    var st = pool.stats()
    assert_equal(st.open, 0)
    assert_equal(st.opened, 0)
    assert_equal(st.leased, 0)
    assert_equal(st.waiting, 0)
    assert_equal(st.idle, 0)
    assert_equal(st.peak_open, 0)
    assert_equal(st.calls_ok + st.calls_failed, 0)
    var raised = False
    try:
        var p = PgParams()
        _ = pool.call(foreign, p^)
    except:
        raised = True
    assert_true(raised, "statement from another pool")


def test_params_limit() raises:
    var p = PgParams()
    for i in range(65_535):
        p.add(i & 1)
    var s = _at(_ST_IDLE)
    var out = List[UInt8]()
    p.add(1)  # the 65_536th value: begin must refuse (Bind's Int16 count)
    var raised = False
    try:
        s.begin(0, _SQL, p, out)
    except:
        raised = True
    assert_true(raised, "more than 65_535 parameters")
    assert_equal(len(out), 0, "nothing written for a refused Bind")
    # 65_535 is the maximum and is accepted
    var s2 = _at(_ST_IDLE)
    var p2 = PgParams()
    for i in range(65_535):
        if i % 2 == 0:
            p2.add_null()
        else:
            p2.add(i)
    out.clear()
    s2.begin(0, _SQL, p2, out)
    var msgs = _fe_split(out)
    assert_equal(_fe_tags(msgs), "PBDES")


# ═════════════════════════════════════════════════════════════════════════════
# PgSession: connection setup
# ═════════════════════════════════════════════════════════════════════════════


def test_session_startup_message() raises:
    var s = _new()
    var out = List[UInt8]()
    s.start(out)
    assert_true(len(out) >= 8)
    assert_equal(_rd32(out, 0), len(out), "length prefix")
    assert_equal(_rd32(out, 4), 196608, "protocol 3.0")
    assert_equal(out[len(out) - 1], 0, "terminator")
    var i = 8
    var seen = Dict[String, String]()
    while i < len(out) - 1:
        var k = _cstr_at(out, i)
        var v = _cstr_at(out, i)
        assert_false(k in seen, "duplicate startup key " + k)
        assert_false(k.startswith("_pq_"), "no protocol options")
        assert_true(k != "replication", "no replication")
        seen[k] = v
    assert_equal(i, len(out) - 1, "exact fit")
    assert_equal(seen["user"], "app")
    assert_equal(seen["database"], "appdb")
    assert_equal(seen["client_encoding"], "UTF8")
    # password never on the wire in the startup message
    assert_false(_contains(_str(out), _PASSWORD))


def test_session_ssl_request_paths() raises:
    # 'N' with tls required: UNAVAILABLE, no plaintext fallback
    var s = _new(tls=True)
    var out = List[UInt8]()
    s.start(out)
    assert_equal(_hex(out), "0000000804d2162f")
    var pend = List[UInt8]()
    var r = _push(s, pend, _b("N"), out)
    assert_equal(r.kind, PgErrorKind.UNAVAILABLE, "'N' with tls set")
    assert_equal(_hex(out), "0000000804d2162f", "no startup sent after 'N'")
    # 'S' and then nothing: waits for TLS; on_tls_ready sends startup
    var s2 = _new(tls=True)
    out.clear()
    s2.start(out)
    out.clear()
    pend = List[UInt8]()
    r = _push(s2, pend, _b("S"), out)
    assert_equal(r.kind, 0)
    assert_equal(len(pend), 0, "'S' consumed")
    assert_equal(len(out), 0)
    s2.on_tls_ready(out)
    assert_equal(_rd32(out, 4), 196608, "startup after TLS")
    # bytes after 'S' before the handshake (CVE-2021-23222 class)
    var s3 = _new(tls=True)
    out.clear()
    s3.start(out)
    pend = List[UInt8]()
    var sx = _b("S")
    _cat(sx, _auth_ok())
    assert_equal(_push(s3, pend, sx, out).kind, PgErrorKind.PROTOCOL)
    # a pre-SSL server answers with an ErrorResponse
    var s4 = _new(tls=True)
    out.clear()
    s4.start(out)
    pend = List[UInt8]()
    var k4 = _push_kind(
        s4, pend, _err("FATAL", "08P01", "unsupported frontend protocol")
    )
    assert_equal(k4, PgErrorKind.UNAVAILABLE)
    # any other byte
    var s5 = _new(tls=True)
    out.clear()
    s5.start(out)
    pend = List[UInt8]()
    assert_equal(_push_kind(s5, pend, _b("Z")), PgErrorKind.PROTOCOL)


def test_session_full_handshake_is_quiet_and_idle() raises:
    var idle = _idle_state()
    var failed = _failed_state()
    var busy = _busy_state()
    assert_true(idle != failed and idle != busy and busy != failed)
    var s = _at(_ST_AWAIT_READY)
    assert_true(s.state() != idle, "R(0) alone is not ready")


def test_session_auth_downgrade_refused() raises:
    # Cleartext (3), MD5 (5, with salt), KerberosV5 (2), GSS (7), SSPI (9),
    # and AuthenticationOk without SCRAM (trust): all AUTH.
    var md5salt = _b("salt")
    var cases = List[List[UInt8]]()
    cases.append(_auth(3))
    cases.append(_auth(5, md5salt))
    cases.append(_auth(2))
    cases.append(_auth(7))
    cases.append(_auth(9))
    cases.append(_auth_ok())
    for i in range(len(cases)):
        _expect_at(
            _ST_STARTUP, cases[i], PgErrorKind.AUTH, "downgrade " + String(i)
        )
    # SASL without SCRAM-SHA-256
    _expect_at(
        _ST_STARTUP,
        _auth_sasl(["SCRAM-SHA-256-PLUS"]),
        PgErrorKind.AUTH,
        "only -PLUS offered",
    )
    _expect_at(_ST_STARTUP, _auth_sasl([]), PgErrorKind.AUTH, "no mechanism")
    # AuthenticationOk before the server signature was verified
    _expect_at(_ST_SASL_CONT, _auth_ok(), PgErrorKind.AUTH, "ok in CONT")
    _expect_at(_ST_SASL_FINAL, _auth_ok(), PgErrorKind.AUTH, "ok in FINAL")
    # a wrong server signature, then a valid-looking AuthenticationOk
    var bad_v = _auth_final("v=" + String(_RFC_V[byte=2:]))
    _cat(bad_v, _auth_ok())
    _expect_at(_ST_SASL_FINAL, bad_v, PgErrorKind.AUTH, "wrong v=")
    _expect_at(
        _ST_SASL_FINAL,
        _auth_final("e=invalid-proof"),
        PgErrorKind.AUTH,
        "server-final e=",
    )
    # bad server-first through the session
    _expect_at(
        _ST_SASL_CONT,
        _auth_cont("r=someoneelse,s=" + String(_SALT_B64) + ",i=4096"),
        PgErrorKind.AUTH,
        "foreign nonce",
    )
    _expect_at(
        _ST_SASL_CONT,
        _auth_cont("r=" + String(_NONCE) + "x,s=" + String(_SALT_B64) + ",i=1"),
        PgErrorKind.AUTH,
        "iterations below 4096",
    )


def test_session_both_mechanisms_offered_picks_scram_sha_256() raises:
    var s = _new()
    var out = List[UInt8]()
    s.start(out)
    out.clear()
    var pend = List[UInt8]()
    var r = _push(
        s, pend, _auth_sasl(["SCRAM-SHA-256-PLUS", "SCRAM-SHA-256"]), out
    )
    assert_equal(r.kind, 0)
    var sc = _Scram(_PASSWORD)
    sc.on_initial(out)
    assert_equal(sc.mech, "SCRAM-SHA-256", "no channel binding")


def test_session_wrong_password_fails_auth() raises:
    # The server knows another password: the client proof does not verify
    # at the server, which answers FATAL 28P01.
    var s = _at(_ST_SASL_FINAL)
    var pend = List[UInt8]()
    var out = List[UInt8]()
    var r = _push(
        s,
        pend,
        _err("FATAL", "28P01", 'password authentication failed for user "app"'),
        out,
    )
    assert_equal(r.kind, PgErrorKind.AUTH)
    assert_false(_contains(r.message, _PASSWORD))
    assert_equal(len(out), 0)


def test_session_errors_before_ready() raises:
    _expect_at(
        _ST_STARTUP,
        _err("FATAL", "28000", "no pg_hba.conf entry"),
        PgErrorKind.AUTH,
        "class 28 is AUTH",
    )
    _expect_at(
        _ST_STARTUP,
        _err("FATAL", "53300", "too many connections"),
        PgErrorKind.UNAVAILABLE,
        "FATAL before ready",
    )
    _expect_at(
        _ST_STARTUP,
        _err("FATAL", "3D000", 'database "appdb" does not exist'),
        PgErrorKind.UNAVAILABLE,
        "unknown database",
    )
    _expect_at(
        _ST_SASL_CONT,
        _err("ERROR", "08P01", "malformed SCRAM message"),
        PgErrorKind.UNAVAILABLE,
        "ERROR before ready",
    )


def test_session_await_ready_checks() raises:
    _expect_at(
        _ST_AWAIT_READY,
        _param("client_encoding", "SQL_ASCII"),
        PgErrorKind.PROTOCOL,
        "client_encoding must be UTF8",
    )
    _expect_at(
        _ST_AWAIT_READY,
        _key_data(16),
        PgErrorKind.PROTOCOL,
        "BackendKeyData not 12 bytes",
    )
    _expect_at(
        _ST_AWAIT_READY,
        _ready("T"),
        PgErrorKind.PROTOCOL,
        "ready in a transaction at startup",
    )
    var no_nul = _msg("S", _b("client_encoding"))
    _expect_at(
        _ST_AWAIT_READY, no_nul, PgErrorKind.PROTOCOL, "string without NUL"
    )
    # notices and other parameters are skipped
    var s = _at(_ST_AWAIT_READY)
    var pend = List[UInt8]()
    var m = _notice()
    _cat(m, _param("TimeZone", "UTC"))
    _cat(m, _param("client_encoding", "UTF8"))
    _cat(m, _key_data())
    _cat(m, _notice())
    _cat(m, _ready("I"))
    assert_equal(_push_kind(s, pend, m), 0)
    assert_equal(s.state(), _idle_state())


# ═════════════════════════════════════════════════════════════════════════════
# PgSession: statements
# ═════════════════════════════════════════════════════════════════════════════


def _check_select_result(mut res: PgResult) raises:
    assert_equal(res.rows(), 2)
    assert_equal(res.columns(), 3)
    assert_equal(String(res.column_name(0)), "id")
    assert_equal(String(res.column_name(1)), "name")
    assert_equal(String(res.column_name(2)), "price")
    assert_equal(res.int(0, 0), 1)
    assert_equal(String(res.text(0, 1)), "widget é世")
    assert_equal(res.int(0, 2), 250)
    assert_equal(res.int(1, 0), 2)
    assert_true(res.is_null(1, 1))
    assert_false(res.is_null(0, 1))
    assert_equal(res.int(1, 2), -7)
    assert_equal(len(res.bytes(0, 0)), 1)
    assert_equal(res.rows_affected(), 2)


def _raises_text(res: PgResult, r: Int, c: Int) -> Bool:
    try:
        _ = res.text(r, c)
    except:
        return True
    return False


def _raises_int(res: PgResult, r: Int, c: Int) -> Bool:
    try:
        _ = res.int(r, c)
    except:
        return True
    return False


def test_session_select_extended_query() raises:
    var s = _at(_ST_IDLE)
    var idle = s.state()
    var out = List[UInt8]()
    var p = PgParams()
    p.add(1)
    p.add("x'); DROP TABLE items; --")
    p.add_null()
    p.add(-42)
    s.begin(3, _SQL, p, out)
    assert_true(s.state() != idle, "busy after begin")
    var msgs = _fe_split(out)
    assert_equal(_fe_tags(msgs), "PBDES", "Parse Bind Describe Execute Sync")
    # Parse: name, the SQL verbatim, no parameter types (or all OID 0)
    var i = 0
    var pname = _cstr_at(msgs[0].body, i)
    assert_equal(_cstr_at(msgs[0].body, i), _SQL)
    var ntypes = _rd16(msgs[0].body, i)
    i += 2
    for t in range(ntypes):
        assert_equal(_rd32(msgs[0].body, i + 4 * t), 0, "type OID 0")
    assert_equal(i + 4 * ntypes, len(msgs[0].body))
    # Bind: unnamed portal, same statement, text format, the 4 values
    var b = msgs[1].body.copy()
    i = 0
    assert_equal(_cstr_at(b, i), "", "unnamed portal")
    assert_equal(_cstr_at(b, i), pname, "Bind names the parsed statement")
    var nf = _rd16(b, i)
    i += 2
    assert_true(nf == 0 or nf == 1, "parameter formats: all text")
    if nf == 1:
        assert_equal(_rd16(b, i), 0)
        i += 2
    assert_equal(_rd16(b, i), 4, "4 parameters")
    i += 2
    var want = List[String]()
    want.append("1")
    want.append("x'); DROP TABLE items; --")
    want.append("")
    want.append("-42")
    for k in range(4):
        var l = _rd32(b, i)
        i += 4
        if k == 2:
            assert_equal(l, -1, "NULL is length -1")
            continue
        assert_equal(l, want[k].byte_length())
        assert_equal(_str(_sub(b, i, i + l)), want[k])
        i += l
    var nr = _rd16(b, i)
    i += 2
    assert_true(nr == 0 or (nr == 1 and _rd16(b, i) == 0), "results text")
    i += 2 * nr
    assert_equal(i, len(b), "Bind exact fit")
    assert_equal(_hex(msgs[2].body), "5000", "Describe portal ''")
    assert_equal(_hex(msgs[3].body), "0000000000", "Execute '' max 0")
    assert_equal(len(msgs[4].body), 0, "Sync")
    # the SQL text is never altered by parameters
    assert_false(_contains(_str(msgs[0].body), "DROP"))
    # reply
    var pend = List[UInt8]()
    var o2 = List[UInt8]()
    var r = _push(s, pend, _select_reply(), o2)
    assert_equal(r.kind, 0, r.message)
    assert_equal(len(o2), 0)
    assert_equal(s.state(), idle)
    var res = s.take_result()
    _check_select_result(res)
    # NULL through text/int raises; out of range raises; UTF-8 checked
    assert_true(_raises_text(res, 1, 1))
    assert_true(_raises_int(res, 1, 1))
    assert_true(_raises_int(res, 0, 1), "non-numeric text through int")
    assert_true(_raises_text(res, 2, 0), "row out of range")
    assert_true(_raises_text(res, 0, 3), "column out of range")
    assert_true(_raises_text(res, -1, 0))
    var cn_raised = False
    try:
        _ = res.column_name(3)
    except:
        cn_raised = True
    assert_true(cn_raised)
    var isn_raised = False
    try:
        _ = res.is_null(0, 9)
    except:
        isn_raised = True
    assert_true(isn_raised)


def test_session_parse_once_per_connection_and_update() raises:
    var s = _at(_ST_IDLE)
    var idle = s.state()
    var out = List[UInt8]()
    var p = PgParams()
    p.add(1)
    s.begin(0, _SQL, p, out)
    var pend = List[UInt8]()
    assert_equal(_push_kind(s, pend, _select_reply()), 0)
    _ = s.take_result()
    # second use of statement 0: no Parse
    out.clear()
    var p2 = PgParams()
    p2.add(2)
    s.begin(0, _SQL, p2, out)
    assert_equal(_fe_tags(_fe_split(out)), "BDES")
    var m = _empty("2")
    _cat(m, _row_desc(["id", "name", "price"]))
    _cat(m, _cmd("SELECT 0"))
    _cat(m, _ready("I"))
    assert_equal(_push_kind(s, pend, m), 0)
    var r0 = s.take_result()
    assert_equal(r0.rows(), 0)
    assert_equal(r0.rows_affected(), 0)
    # a different statement: Parse again, then UPDATE (NoData)
    out.clear()
    var p3 = PgParams()
    p3.add(999)
    p3.add(1)
    s.begin(1, _SQL_UPD, p3, out)
    var msgs = _fe_split(out)
    assert_equal(_fe_tags(msgs), "PBDES")
    var u = _empty("1")
    _cat(u, _empty("2"))
    _cat(u, _empty("n"))
    _cat(u, _cmd("UPDATE 1"))
    _cat(u, _ready("I"))
    assert_equal(_push_kind(s, pend, u), 0)
    assert_equal(s.state(), idle)
    var ru = s.take_result()
    assert_equal(ru.rows(), 0)
    assert_equal(ru.rows_affected(), 1)
    # empty query response is accepted in place of CommandComplete
    out.clear()
    var p4 = PgParams()
    p4.add(5)
    s.begin(1, _SQL_UPD, p4, out)
    var e = _empty("2")
    _cat(e, _empty("n"))
    _cat(e, _empty("I"))
    _cat(e, _ready("I"))
    assert_equal(_push_kind(s, pend, e), 0)
    assert_equal(s.take_result().rows_affected(), -1)


def test_result_int_and_text_strict() raises:
    var s = _at(_ST_BUSY)
    var cells = List[List[UInt8]]()
    var vals: List[String] = [
        "-5",
        "0",
        "12a",
        "",
        "+5",
        " 5",
        "99999999999999999999",
        "9223372036854775807",
        "-9223372036854775808",
        "--1",
    ]
    for v in vals:
        cells.append(_b(v))
    var bad_utf8 = List[UInt8]()
    bad_utf8.append(0xFF)
    bad_utf8.append(0xFE)
    cells.append(bad_utf8^)
    var nulls = List[Bool](length=len(cells), fill=False)
    var names = List[String]()
    for i in range(len(cells)):
        names.append("c" + String(i))
    var m = _empty("1")
    _cat(m, _empty("2"))
    _cat(m, _row_desc(names))
    _cat(m, _data_row_raw(cells, nulls))
    _cat(m, _cmd("SELECT 1"))
    _cat(m, _ready("I"))
    var pend = List[UInt8]()
    assert_equal(_push_kind(s, pend, m), 0)
    var res = s.take_result()
    assert_equal(res.int(0, 0), -5)
    assert_equal(res.int(0, 1), 0)
    for c in [2, 3, 4, 5, 6, 9]:
        assert_true(_raises_int(res, 0, c), "strict int col " + String(c))
    assert_equal(res.int(0, 7), 9223372036854775807)
    assert_equal(res.int(0, 8), -9223372036854775807 - 1)
    assert_true(_raises_text(res, 0, 10), "invalid UTF-8 through text")
    assert_equal(len(res.bytes(0, 10)), 2)
    assert_equal(len(res.bytes(0, 3)), 0, "empty string is not NULL")
    assert_false(res.is_null(0, 3))


def test_session_server_error_after_ready_and_reusable() raises:
    var s = _at(_ST_BUSY)
    var idle = _idle_state()
    var pend = List[UInt8]()
    var out = List[UInt8]()
    var m = _empty("1")
    _cat(m, _empty("2"))
    _cat(
        m,
        _err(
            "ERROR",
            "22P02",
            'invalid input syntax for type integer: "abc"',
            "row-secret-value-42",
        ),
    )
    # nothing raised before ReadyForQuery
    var r = _push(s, pend, m, out)
    assert_equal(r.kind, 0, "SERVER must wait for ReadyForQuery")
    var tail = _notice()
    _cat(tail, _param("TimeZone", "UTC"))
    _cat(tail, _ready("I"))
    r = _push(s, pend, tail, out)
    assert_equal(r.kind, PgErrorKind.SERVER)
    assert_equal(r.sqlstate, "22P02")
    assert_true(_contains(r.message, "invalid input syntax"), r.message)
    assert_false(_contains(r.message, "row-secret-value-42"), "no D field")
    assert_equal(s.state(), idle, "connection reusable after SERVER")
    # and it is: the next statement runs (no Parse: statement 0 was parsed)
    out.clear()
    var p = PgParams()
    p.add(1)
    s.begin(0, _SQL, p, out)
    assert_equal(_fe_tags(_fe_split(out)), "BDES")
    var ok = _empty("2")
    _cat(ok, _row_desc(["id", "name", "price"]))
    _cat(ok, _data_row(["1", "n", "2"], [False, False, False]))
    _cat(ok, _cmd("SELECT 1"))
    _cat(ok, _ready("I"))
    assert_equal(_push_kind(s, pend, ok), 0)
    assert_equal(s.take_result().int(0, 2), 2)


def _is_sqlstate(s: String) -> Bool:
    if s.byte_length() != 5:
        return False
    for b in s.as_bytes():
        var dig = b >= UInt8(ord("0")) and b <= UInt8(ord("9"))
        var up = b >= UInt8(ord("A")) and b <= UInt8(ord("Z"))
        if not dig and not up:
            return False
    return True


def test_session_error_text_sanitized() raises:
    var s = _at(_ST_BUSY)
    var pend = List[UInt8]()
    var out = List[UInt8]()
    # M carries ESC, CR, LF and 1000 more bytes; D carries row data
    var body = List[UInt8]()
    body.append(UInt8(ord("S")))
    _cstr(body, "ERROR")
    body.append(UInt8(ord("C")))
    _cstr(body, "42601")
    body.append(UInt8(ord("M")))
    var mtext = String("bad\x1b[2J\r\nInjected: yes ") + String("A") * 1000
    _cstr(body, mtext)
    body.append(UInt8(ord("D")))
    _cstr(body, "card=4111111111111111")
    body.append(0)
    var m = _empty("1")
    _cat(m, _msg("E", body))
    _cat(m, _ready("I"))
    var r = _push(s, pend, m, out)
    assert_equal(r.kind, PgErrorKind.SERVER)
    assert_true(r.message.byte_length() <= 256, "message capped at 256")
    for b in r.message.as_bytes():
        assert_true(b >= 0x20 and b != 0x7F, "control byte in message")
    assert_false(_contains(r.message, "4111111111111111"))
    # sqlstate is never surfaced unvalidated
    var s2 = _at(_ST_BUSY)
    pend = List[UInt8]()
    var m2 = _empty("1")
    _cat(m2, _err("ERROR", "2!p0", "x"))
    _cat(m2, _ready("I"))
    var r2 = _push(s2, pend, m2, out)
    assert_true(r2.kind != 0)
    if r2.kind == PgErrorKind.SERVER:
        assert_true(_is_sqlstate(r2.sqlstate), "sqlstate validated")
    # an ErrorResponse field without NUL
    var s3 = _at(_ST_BUSY)
    pend = List[UInt8]()
    var nb = List[UInt8]()
    nb.append(UInt8(ord("M")))
    _cat(nb, _b("unterminated"))
    var m3 = _empty("1")
    _cat(m3, _msg("E", nb))
    assert_equal(_push_kind(s3, pend, m3), PgErrorKind.PROTOCOL)


def test_session_fatal_during_statement() raises:
    var s = _at(_ST_BUSY)
    var pend = List[UInt8]()
    var m = _empty("1")
    _cat(
        m,
        _err(
            "FATAL",
            "57P01",
            "terminating connection due to administrator command",
        ),
    )
    assert_equal(_push_kind(s, pend, m), PgErrorKind.UNAVAILABLE)
    assert_equal(s.state(), _failed_state())
    var s2 = _at(_ST_BUSY)
    pend = List[UInt8]()
    assert_equal(
        _push_kind(s2, pend, _err("PANIC", "XX000", "boom")),
        PgErrorKind.UNAVAILABLE,
    )


# ═════════════════════════════════════════════════════════════════════════════
# PgSession: the section 2 state table
# ═════════════════════════════════════════════════════════════════════════════


def _expect_tags_refused(stage: Int, skip: String, what: String) raises:
    var failed = _failed_state()
    for t in _all_tags():
        if skip.find(t) >= 0:
            continue
        var s = _at(stage)
        var pend = List[UInt8]()
        var out = List[UInt8]()
        var r = _push(s, pend, _plausible(t), out)
        assert_equal(
            r.kind,
            PgErrorKind.PROTOCOL,
            what + ": tag '" + t + "' must be PROTOCOL",
        )
        assert_equal(s.state(), failed, what + ": tag '" + t + "' not FAILED")
        assert_equal(len(out), 0, what + ": output after a refusal")


def test_state_table_auth_states() raises:
    # Each auth state accepts only its R(n) and E. NoticeResponse and
    # ParameterStatus are not tested here (the sketch tables disagree).
    _expect_tags_refused(_ST_STARTUP, "ENS", "STARTUP")
    _expect_tags_refused(_ST_SASL_CONT, "ENS", "SASL_CONTINUE")
    _expect_tags_refused(_ST_SASL_FINAL, "ENS", "SASL_FINAL")
    _expect_tags_refused(_ST_AWAIT_OK, "ENS", "AWAIT_OK")
    # out-of-order SASL steps: AUTH or PROTOCOL (the sketch allows both)
    var failed = _failed_state()
    var steps = List[List[UInt8]]()
    steps.append(_auth_cont("r=x"))
    steps.append(_auth_final("v=x"))
    steps.append(_auth_sasl(["SCRAM-SHA-256"]))
    for i in range(len(steps)):
        var st = _ST_STARTUP if i < 2 else _ST_SASL_CONT
        var s = _at(st)
        var pend = List[UInt8]()
        var k = _push_kind(s, pend, steps[i])
        assert_true(
            k == PgErrorKind.AUTH or k == PgErrorKind.PROTOCOL,
            "out-of-order SASL step " + String(i),
        )
        assert_equal(s.state(), failed)


def test_state_table_await_ready() raises:
    _expect_tags_refused(_ST_AWAIT_READY, "SKNZE", "AWAIT_READY")


def test_state_table_idle() raises:
    # IDLE accepts nothing (async N/S left to the driver's idle check)
    _expect_tags_refused(_ST_IDLE, "NSE", "IDLE")


def test_state_table_busy_first_message() raises:
    # Parse was sent: only '1' (and N, S, E) may come first
    _expect_tags_refused(_ST_BUSY, "1NSE", "BUSY")
    _expect_at(_ST_BUSY, _auth_ok(), PgErrorKind.PROTOCOL, "R in BUSY")


def _busy_seq(msgs: List[List[UInt8]]) raises -> Int:
    var s = _at(_ST_BUSY)
    var pend = List[UInt8]()
    var all = List[UInt8]()
    for m in msgs:
        _cat(all, m)
    var k = _push_kind(s, pend, all)
    if k != 0:
        assert_equal(s.state(), _failed_state(), "error leaves FAILED")
    return k


def test_state_table_busy_order() raises:
    var P = PgErrorKind.PROTOCOL
    var one = _empty("1")
    var two = _empty("2")
    var T = _row_desc(["a"])
    var D = _row("1")
    var C = _cmd("SELECT 1")
    var Z = _ready("I")
    var n = _empty("n")
    var E = _err("ERROR", "22000", "x")
    assert_equal(_busy_seq([two.copy()]), P, "2 before 1")
    assert_equal(_busy_seq([one.copy(), one.copy()]), P, "1 twice")
    assert_equal(_busy_seq([one.copy(), D.copy()]), P, "D before 2")
    assert_equal(_busy_seq([one.copy(), two.copy(), D.copy()]), P, "D before T")
    assert_equal(
        _busy_seq([one.copy(), two.copy(), C.copy()]), P, "C before T/n"
    )
    assert_equal(_busy_seq([one.copy(), two.copy(), Z.copy()]), P, "Z before C")
    assert_equal(
        _busy_seq([one.copy(), two.copy(), T.copy(), n.copy()]), P, "T then n"
    )
    assert_equal(
        _busy_seq([one.copy(), two.copy(), T.copy(), T.copy()]), P, "T twice"
    )
    assert_equal(
        _busy_seq([one.copy(), two.copy(), n.copy(), D.copy()]), P, "D after n"
    )
    assert_equal(
        _busy_seq([one.copy(), two.copy(), T.copy(), D.copy(), Z.copy()]),
        P,
        "Z before C",
    )
    assert_equal(
        _busy_seq([one.copy(), two.copy(), T.copy(), C.copy(), D.copy()]),
        P,
        "D after C",
    )
    assert_equal(
        _busy_seq([one.copy(), two.copy(), T.copy(), C.copy(), C.copy()]),
        P,
        "C twice",
    )
    for t in ["s", "t", "A", "K", "G", "H", "W", "d", "c", "3", "v", "V"]:
        assert_equal(
            _busy_seq(
                [one.copy(), two.copy(), T.copy(), D.copy(), _plausible(t)]
            ),
            P,
            "tag " + t + " in BUSY",
        )
    assert_equal(
        _busy_seq([one.copy(), two.copy(), T.copy(), D.copy(), _auth_ok()]),
        P,
        "R in BUSY",
    )
    assert_equal(
        _busy_seq([one.copy(), two.copy(), E.copy(), D.copy()]),
        P,
        "after E only N S Z",
    )
    assert_equal(
        _busy_seq([one.copy(), two.copy(), E.copy(), C.copy()]),
        P,
        "after E only N S Z",
    )
    assert_equal(
        _busy_seq([one.copy(), two.copy(), T.copy(), C.copy(), _ready("X")]),
        P,
        "bad transaction status",
    )
    assert_equal(
        _busy_seq(
            [one.copy(), two.copy(), T.copy(), C.copy(), _msg("Z", _b("II"))]
        ),
        P,
        "Z body not 1 byte",
    )
    # wrong DataRow column count
    assert_equal(
        _busy_seq(
            [
                one.copy(),
                two.copy(),
                T.copy(),
                _data_row(["1", "2"], [False, False]),
            ]
        ),
        P,
        "DataRow count != RowDescription count",
    )
    # allowed: N and S anywhere; Z('T'/'E') accepted by the session
    assert_equal(
        _busy_seq(
            [
                _notice(),
                one.copy(),
                _param("TimeZone", "UTC"),
                two.copy(),
                _notice(),
                T.copy(),
                D.copy(),
                _notice(),
                D.copy(),
                C.copy(),
                _param("a", "b"),
                Z.copy(),
            ]
        ),
        0,
    )
    assert_equal(
        _busy_seq([one.copy(), two.copy(), n.copy(), C.copy(), _ready("T")]),
        0,
    )
    assert_equal(
        _busy_seq([one.copy(), two.copy(), E.copy(), _notice(), _ready("E")]),
        PgErrorKind.SERVER,
    )


def test_failed_is_absorbing() raises:
    var s = _at(_ST_BUSY)
    var failed = _failed_state()
    var pend = List[UInt8]()
    assert_equal(_push_kind(s, pend, _plausible("t")), PgErrorKind.PROTOCOL)
    assert_equal(s.state(), failed)
    var out = List[UInt8]()
    # valid-looking bytes afterwards: no output, no result, still FAILED
    pend = List[UInt8]()
    _ = _push(s, pend, _select_reply(), out)
    assert_equal(len(out), 0)
    assert_equal(s.state(), failed)
    assert_true(_begin_kind(s, 0, _SQL, out) != 0, "begin in FAILED")
    assert_equal(len(out), 0, "no output from FAILED")
    assert_equal(s.state(), failed)
    # begin when not idle is refused too
    var s2 = _at(_ST_BUSY)
    var o2 = List[UInt8]()
    assert_true(_begin_kind(s2, 0, _SQL, o2) != 0, "begin while BUSY")
    assert_equal(len(o2), 0)


# ═════════════════════════════════════════════════════════════════════════════
# Limits
# ═════════════════════════════════════════════════════════════════════════════


def test_limit_message_length_checked_at_header() raises:
    # only the 5-byte header arrives: LIMIT now, never wait for 1 MB
    var s = _at(_ST_BUSY, 8192)
    var pend = List[UInt8]()
    var m = _empty("1")
    _cat(m, _empty("2"))
    _cat(m, _row_desc(["a"]))
    var h = _b("D")
    _be32(h, 1_000_000)
    _cat(m, h)
    assert_equal(_push_kind(s, pend, m), PgErrorKind.LIMIT)
    # also for skipped messages (NoticeResponse) and in auth states
    var s2 = _at(_ST_AWAIT_READY, 8192)
    pend = List[UInt8]()
    var n = _b("N")
    _be32(n, 1_000_000)
    assert_equal(_push_kind(s2, pend, n), PgErrorKind.LIMIT)
    var s3 = _new(8192)
    var out = List[UInt8]()
    s3.start(out)
    pend = List[UInt8]()
    var r = _b("R")
    _be32(r, 0x7FFFFFFF)
    assert_equal(_push_kind(s3, pend, r), PgErrorKind.LIMIT)
    # bad lengths
    for l in [0, 3, -1, -2147483648]:
        var s4 = _at(_ST_BUSY)
        pend = List[UInt8]()
        var b = _b("1")
        _be32(b, l)
        assert_equal(
            _push_kind(s4, pend, b), PgErrorKind.PROTOCOL, "L=" + String(l)
        )


def test_limit_columns() raises:
    var s = _at(_ST_BUSY)
    var pend = List[UInt8]()
    var m = _empty("1")
    _cat(m, _empty("2"))
    _cat(m, _row_desc_n(1665))
    assert_equal(_push_kind(s, pend, m), PgErrorKind.LIMIT, "1665 columns")
    # 1664 is accepted end to end
    var s2 = _at(_ST_BUSY)
    pend = List[UInt8]()
    var ok = _empty("1")
    _cat(ok, _empty("2"))
    _cat(ok, _row_desc_n(1664))
    var cells = List[List[UInt8]]()
    var nulls = List[Bool]()
    for i in range(1664):
        cells.append(_b(String(i)))
        nulls.append(i % 3 == 0)
    _cat(ok, _data_row_raw(cells, nulls))
    _cat(ok, _cmd("SELECT 1"))
    _cat(ok, _ready("I"))
    assert_equal(_push_kind(s2, pend, ok), 0)
    var res = s2.take_result()
    assert_equal(res.columns(), 1664)
    assert_equal(res.int(0, 1663), 1663)
    assert_true(res.is_null(0, 1662) == (1662 % 3 == 0))


def test_limit_accumulated_result() raises:
    var s = _at(_ST_BUSY, 8192)
    var pend = List[UInt8]()
    var m = _empty("1")
    _cat(m, _empty("2"))
    _cat(m, _row_desc(["blob"]))
    var big = String("x") * 1000
    var k = 0
    for _ in range(9):
        k = _push_kind(s, pend, m)
        if k != 0:
            break
        m = _row(big)
    if k == 0:
        m = List[UInt8]()
        for _ in range(4):
            _cat(m, _row(big))
        _cat(m, _cmd("SELECT 13"))
        _cat(m, _ready("I"))
        k = _push_kind(s, pend, m)
    assert_equal(k, PgErrorKind.LIMIT, "13 KB of rows under an 8 KiB cap")
    assert_equal(s.state(), _failed_state())


# ═════════════════════════════════════════════════════════════════════════════
# Truncation at every byte offset of a recorded valid exchange
# ═════════════════════════════════════════════════════════════════════════════


def test_truncation_every_offset_handshake() raises:
    var ref_s = _new()
    var pend = List[UInt8]()
    var H = List[UInt8]()
    _drive(ref_s, _ST_IDLE, pend, H)
    var idle = ref_s.state()
    var failed = _failed_state()
    for k in range(len(H) + 1):
        var s = _new()
        var out = List[UInt8]()
        s.start(out)
        out.clear()
        var pd = List[UInt8]()
        var r = _push(s, pd, _sub(H, 0, k), out)
        assert_equal(r.kind, 0, "valid prefix " + String(k) + " failed")
        if k < len(H):
            assert_true(s.state() != idle, "idle early at " + String(k))
            assert_true(s.state() != failed)
        r = _push(s, pd, _sub(H, k, len(H)), out)
        assert_equal(
            r.kind, 0, "rest after cut " + String(k) + ": " + r.message
        )
        assert_equal(s.state(), idle, "not idle after cut " + String(k))
        assert_equal(len(pd), 0)


def test_truncation_every_offset_query() raises:
    var Q = _select_reply()
    var busy = _busy_state()
    var idle = _idle_state()
    for k in range(len(Q) + 1):
        var s = _at(_ST_BUSY)
        var pd = List[UInt8]()
        var out = List[UInt8]()
        var r = _push(s, pd, _sub(Q, 0, k), out)
        assert_equal(r.kind, 0, "valid prefix " + String(k) + " failed")
        if k < len(Q):
            assert_equal(
                s.state(), busy, "result reported early at " + String(k)
            )
        r = _push(s, pd, _sub(Q, k, len(Q)), out)
        assert_equal(r.kind, 0)
        assert_equal(s.state(), idle)
        var res = s.take_result()
        _check_select_result(res)
    # byte by byte
    var s = _at(_ST_BUSY)
    var pd = List[UInt8]()
    for i in range(len(Q)):
        var one = List[UInt8]()
        one.append(Q[i])
        assert_equal(_push_kind(s, pd, one), 0)
    assert_equal(s.state(), idle)
    var res = s.take_result()
    _check_select_result(res)


# ═════════════════════════════════════════════════════════════════════════════
# Property tests (seeded, deterministic)
# ═════════════════════════════════════════════════════════════════════════════


struct _Rng(Movable):
    var x: UInt64

    def __init__(out self, seed: UInt64):
        self.x = seed | 1

    def next(mut self) -> UInt64:
        self.x ^= self.x << 13
        self.x ^= self.x >> 7
        self.x ^= self.x << 17
        return self.x

    def below(mut self, n: Int) -> Int:
        if n <= 1:
            return 0
        return Int(self.next() % UInt64(n))


def _push_split(
    mut s: PgSession, data: List[UInt8], mut rng: _Rng
) raises -> Int:
    """Feed ``data`` in random-sized chunks; returns the first error kind."""
    var pend = List[UInt8]()
    var i = 0
    while i < len(data):
        var n = 1 + rng.below(min(64, len(data) - i))
        var k = _push_kind(s, pend, _sub(data, i, i + n))
        if k != 0:
            return k
        i += n
    return 0


def test_prop_result_roundtrip_random_splits() raises:
    var rng = _Rng(0x9E3779B97F4A7C15)
    var idle = _idle_state()
    for trial in range(120):
        var ncols = 1 + rng.below(8)
        var nrows = rng.below(12)
        var names = List[String]()
        for c in range(ncols):
            names.append("col_" + String(c) + "_" + String(rng.below(1000)))
        var cells = List[List[List[UInt8]]]()
        var nulls = List[List[Bool]]()
        var m = _empty("1")
        _cat(m, _empty("2"))
        _cat(m, _row_desc(names))
        for _ in range(nrows):
            var rc = List[List[UInt8]]()
            var rn = List[Bool]()
            for _ in range(ncols):
                var cell = List[UInt8]()
                var l = rng.below(300)
                for _ in range(l):
                    cell.append(UInt8(rng.below(256)))
                rc.append(cell^)
                rn.append(rng.below(8) == 0)
            _cat(m, _data_row_raw(rc, rn))
            cells.append(rc^)
            nulls.append(rn^)
        _cat(m, _cmd("SELECT " + String(nrows)))
        _cat(m, _ready("I"))
        var s = _at(_ST_BUSY)
        assert_equal(_push_split(s, m, rng), 0, "trial " + String(trial))
        assert_equal(s.state(), idle)
        var res = s.take_result()
        assert_equal(res.rows(), nrows)
        assert_equal(res.columns(), ncols)
        assert_equal(res.rows_affected(), nrows)
        for c in range(ncols):
            assert_equal(String(res.column_name(c)), names[c])
        for r in range(nrows):
            for c in range(ncols):
                assert_equal(res.is_null(r, c), nulls[r][c])
                if nulls[r][c]:
                    continue
                var got = res.bytes(r, c)
                assert_equal(len(got), len(cells[r][c]))
                for i in range(len(got)):
                    assert_equal(got[i], cells[r][c][i])


def test_prop_arbitrary_server_bytes_fail_closed() raises:
    """From every state, arbitrary bytes (pure noise, and noise behind a
    real tag with a random length) never crash, never over-consume, and
    leave the session in a legal state; an error leaves it FAILED."""
    var rng = _Rng(0xD1B54A32D192ED03)
    var failed = _failed_state()
    var legal = List[Int]()
    legal.append(failed)
    # legal states: the ones a valid exchange passes through
    for st in range(_ST_BUSY + 1):
        var s = _at(st)
        legal.append(s.state())
    var tags = _all_tags()
    tags.append("R")
    for trial in range(400):
        var st = rng.below(_ST_BUSY + 1)
        var s = _at(st, 8192)
        var data = List[UInt8]()
        var mode = rng.below(3)
        if mode == 0:
            for _ in range(rng.below(200)):
                data.append(UInt8(rng.below(256)))
        else:
            for _ in range(1 + rng.below(4)):
                var t = tags[rng.below(len(tags))]
                data.append(t.as_bytes()[0])
                var l = rng.below(64) if mode == 1 else (
                    rng.below(1 << 31) - (1 << 30)
                )
                _be32(data, l)
                for _ in range(rng.below(80)):
                    data.append(UInt8(rng.below(256)))
        var k = _push_split(s, data, rng)
        assert_true(k >= 0 and k <= 5, "unknown kind " + String(k))
        var state = s.state()
        var ok = False
        for v in legal:
            if v == state:
                ok = True
        assert_true(
            ok, "illegal state " + String(state) + " trial " + String(trial)
        )
        if k != 0 and k != PgErrorKind.SERVER:
            assert_equal(state, failed, "error must leave FAILED")


def test_prop_split_message_random_streams() raises:
    var rng = _Rng(0x2545F4914F6CDD1D)
    for _ in range(300):
        var buf = List[UInt8]()
        var tags = List[Int]()
        var lens = List[Int]()
        for _ in range(1 + rng.below(6)):
            var t = 0x31 + rng.below(70)
            var l = rng.below(100)
            buf.append(UInt8(t))
            _be32(buf, l + 4)
            for _ in range(l):
                buf.append(UInt8(rng.below(256)))
            tags.append(t)
            lens.append(l)
        var cut = rng.below(len(buf) + 1)
        var view = _sub(buf, 0, cut)
        var pos = 0
        var i = 0
        while True:
            var f = split_message(Span[UInt8, _](view), pos, 1 << 20)
            if not f.complete:
                # need-more only when the next frame is really cut
                assert_true(i >= len(tags) or pos + 5 + lens[i] > cut)
                break
            assert_true(f.body_end <= cut, "frame past the buffer")
            assert_equal(Int(f.tag), tags[i])
            assert_equal(f.body_start, pos + 5)
            assert_equal(f.body_end - f.body_start, lens[i])
            pos = f.body_end
            i += 1
        if cut == len(buf):
            assert_equal(i, len(tags), "every frame recovered")


def test_prop_result_bound() raises:
    """Random caps and row sizes: a result is returned only if its cell
    bytes fit the cap; anything well under the cap is accepted; anything
    whose cells alone exceed the cap is LIMIT."""
    var rng = _Rng(0xBF58476D1CE4E5B9)
    for _ in range(60):
        var cap = 8192 + rng.below(56 * 1024)
        var nrows = 1 + rng.below(40)
        var size = rng.below(4096)
        var m = _empty("1")
        _cat(m, _empty("2"))
        _cat(m, _row_desc(["v"]))
        var row = _row(String("y") * size)
        var total_cells = 0
        var total_msgs = len(m)
        for _ in range(nrows):
            _cat(m, row)
            total_cells += size
            total_msgs += len(row)
        _cat(m, _cmd("SELECT " + String(nrows)))
        _cat(m, _ready("I"))
        var s = _at(_ST_BUSY, cap)
        var k = _push_split(s, m, rng)
        if k == 0:
            var res = s.take_result()
            var sum = 0
            for r in range(res.rows()):
                sum += len(res.bytes(r, 0))
            assert_true(sum <= cap, "result over max_result_bytes")
            assert_equal(res.rows(), nrows)
        else:
            assert_equal(k, PgErrorKind.LIMIT)
        if total_msgs * 2 <= cap:
            assert_equal(k, 0, "well under the cap must be accepted")
        if total_cells > cap:
            assert_equal(k, PgErrorKind.LIMIT, "cells over the cap")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
