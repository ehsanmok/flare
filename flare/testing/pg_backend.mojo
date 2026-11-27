"""Test-side PostgreSQL backend: v3 server-message encoders and a real
SCRAM-SHA-256 server (sans-I/O).

For tests, fuzz harnesses and scripted mock servers of ``flare.pg``. The
SCRAM server verifies the client proof and answers with the matching
server signature, so a client that computes either wrongly cannot pass.
Encoders append to a caller-owned ``mut out: List[UInt8]``.
"""

from flare.crypto import hmac_sha256, pbkdf2_hmac_sha256, sha256
from flare.crypto.base64 import base64_decode, base64_encode
from flare.pg import PgError, PgParams
from flare.pg.session import PgSession
from flare.pg.wire import find_nul, get_i32


def _b(s: String) -> List[UInt8]:
    return List[UInt8](s.as_bytes())


def _put32(mut out: List[UInt8], v: Int):
    for shift in [24, 16, 8, 0]:
        out.append(UInt8((v >> shift) & 0xFF))


def _put16(mut out: List[UInt8], v: Int):
    out.append(UInt8((v >> 8) & 0xFF))
    out.append(UInt8(v & 0xFF))


def _cstr(mut out: List[UInt8], s: String):
    out.extend(s.as_bytes())
    out.append(0)


def be_msg(tag: String, body: List[UInt8], mut out: List[UInt8]):
    out.append(tag.as_bytes()[0])
    _put32(out, len(body) + 4)
    out.extend(Span[UInt8, _](body))


def be_empty(tag: String, mut out: List[UInt8]):
    """``1`` ParseComplete, ``2`` BindComplete, ``n`` NoData, ``I``
    EmptyQueryResponse."""
    be_msg(tag, List[UInt8](), out)


def be_auth(code: Int, data: String, mut out: List[UInt8]):
    var b = List[UInt8]()
    _put32(b, code)
    b.extend(data.as_bytes())
    be_msg("R", b, out)


def be_sasl_mechanisms(mut out: List[UInt8]):
    var b = List[UInt8]()
    _put32(b, 10)
    _cstr(b, "SCRAM-SHA-256")
    b.append(0)
    be_msg("R", b, out)


def be_param(key: String, value: String, mut out: List[UInt8]):
    var b = List[UInt8]()
    _cstr(b, key)
    _cstr(b, value)
    be_msg("S", b, out)


def be_key_data(mut out: List[UInt8]):
    var b = List[UInt8]()
    _put32(b, 4242)
    _put32(b, 9999)
    be_msg("K", b, out)


def be_ready(status: String, mut out: List[UInt8]):
    be_msg("Z", _b(status), out)


def be_row_description(names: List[String], mut out: List[UInt8]):
    var b = List[UInt8]()
    _put16(b, len(names))
    for n in names:
        _cstr(b, n)
        _put32(b, 0)  # table oid
        _put16(b, 0)  # attribute number
        _put32(b, 25)  # type oid: text
        _put16(b, -1)  # type length
        _put32(b, -1)  # type modifier
        _put16(b, 0)  # format: text
    be_msg("T", b, out)


def be_data_row(
    cells: List[List[UInt8]], nulls: List[Bool], mut out: List[UInt8]
):
    var b = List[UInt8]()
    _put16(b, len(cells))
    for i in range(len(cells)):
        if nulls[i]:
            _put32(b, -1)
        else:
            _put32(b, len(cells[i]))
            b.extend(Span[UInt8, _](cells[i]))
    be_msg("D", b, out)


def be_text_row(values: List[String], mut out: List[UInt8]):
    var cells = List[List[UInt8]]()
    var nulls = List[Bool]()
    for v in values:
        cells.append(_b(v))
        nulls.append(False)
    be_data_row(cells, nulls, out)


def be_command(tag: String, mut out: List[UInt8]):
    var b = List[UInt8]()
    _cstr(b, tag)
    be_msg("C", b, out)


def be_error(
    tag: String,
    severity: String,
    code: String,
    message: String,
    mut out: List[UInt8],
):
    """ErrorResponse (``tag`` ``E``) or NoticeResponse (``N``)."""
    var b = List[UInt8]()
    b.append(UInt8(ord("S")))
    _cstr(b, severity)
    b.append(UInt8(ord("V")))
    _cstr(b, severity)
    b.append(UInt8(ord("C")))
    _cstr(b, code)
    b.append(UInt8(ord("M")))
    _cstr(b, message)
    b.append(0)
    be_msg(tag, b, out)


def be_ready_tail(mut out: List[UInt8]):
    """What follows AuthenticationOk: parameters, key data, ready."""
    be_auth(0, "", out)
    be_param("client_encoding", "UTF8", out)
    be_param("server_version", "18.0", out)
    be_key_data(out)
    be_ready("I", out)


struct ScramServer(Movable):
    """The server side of one SCRAM-SHA-256 exchange."""

    var password: String
    var salt: List[UInt8]
    var iterations: Int
    var _first_bare: String
    var _server_first: String

    def __init__(out self, password: String, iterations: Int = 4096):
        self.password = password
        self.salt = _b("flare-test-salt!")
        self.iterations = iterations
        self._first_bare = String("")
        self._server_first = String("")

    def on_initial(mut self, msg: Span[UInt8, _], mut out: List[UInt8]) raises:
        """Read a SASLInitialResponse (``p``); append
        AuthenticationSASLContinue."""
        if len(msg) < 5 or msg[0] != UInt8(ord("p")):
            raise Error("ScramServer: not a SASLInitialResponse")
        var z = find_nul(msg, 5, len(msg))
        if z < 0 or z + 5 > len(msg):
            raise Error("ScramServer: bad SASLInitialResponse")
        var data = String(unsafe_from_utf8=msg[z + 5 :])
        if not data.startswith("n,,"):
            raise Error("ScramServer: gs2 header is not n,,")
        self._first_bare = String(data[byte=3:])
        var r = self._first_bare.find("r=")
        if r < 0:
            raise Error("ScramServer: no client nonce")
        self._server_first = (
            "r="
            + String(self._first_bare[byte = r + 2 :])
            + "srvNonce,s="
            + base64_encode(Span[UInt8, _](self.salt))
            + ",i="
            + String(self.iterations)
        )
        be_auth(11, self._server_first, out)

    def on_final(mut self, msg: Span[UInt8, _], mut out: List[UInt8]) raises:
        """Read a SASLResponse (``p``) and verify the client proof:
        append AuthenticationSASLFinal, or raise."""
        if len(msg) < 5 or msg[0] != UInt8(ord("p")):
            raise Error("ScramServer: not a SASLResponse")
        var cf = String(unsafe_from_utf8=msg[5:])
        var pp = cf.find(",p=")
        if pp < 0:
            raise Error("ScramServer: no client proof")
        var without = String(cf[byte=:pp])
        var proof = base64_decode(String(cf[byte = pp + 3 :]))
        var am = _b(self._first_bare + "," + self._server_first + "," + without)
        var spa = pbkdf2_hmac_sha256(
            self.password.as_bytes(),
            Span[UInt8, _](self.salt),
            self.iterations,
        )
        var sp = List[UInt8]()
        for i in range(32):
            sp.append(spa[i])
        var ck = hmac_sha256(sp, _b("Client Key"))
        var ska = sha256(Span[UInt8, _](ck))
        var sk = List[UInt8]()
        for i in range(32):
            sk.append(ska[i])
        var sig = hmac_sha256(sk, am)
        if len(proof) != 32:
            raise Error("ScramServer: client proof rejected")
        for i in range(32):
            if proof[i] != ck[i] ^ sig[i]:
                raise Error("ScramServer: client proof rejected")
        var v = hmac_sha256(hmac_sha256(sp, _b("Server Key")), am)
        be_auth(12, "v=" + base64_encode(Span[UInt8, _](v)), out)


comptime TEST_NONCE = "rOprNGfwEbeRWgbNEkqO"
comptime TEST_PASSWORD = "pencil-Secret-42"


def feed_all(
    mut s: PgSession, data: List[UInt8], mut out: List[UInt8]
) raises PgError -> Int:
    """Feed ``data`` as a driver does (until the session needs more);
    returns the bytes consumed."""
    var pos = 0
    while pos < len(data):
        var n = s.feed(Span[UInt8, _](data)[pos:], out)
        if n == 0:
            break
        pos += n
    return pos


def idle_session(max_result_bytes: Int = 1 << 20, out s: PgSession) raises:
    """A session driven through startup and SCRAM to idle."""
    s = PgSession(
        "app", TEST_PASSWORD, "appdb", False, max_result_bytes, TEST_NONCE
    )
    var out = List[UInt8]()
    s.start(out)
    out.clear()
    var srv = ScramServer(TEST_PASSWORD)
    var m = List[UInt8]()
    be_sasl_mechanisms(m)
    _ = feed_all(s, m, out)
    m.clear()
    srv.on_initial(Span[UInt8, _](out), m)
    out.clear()
    _ = feed_all(s, m, out)
    m.clear()
    srv.on_final(Span[UInt8, _](out), m)
    out.clear()
    be_ready_tail(m)
    _ = feed_all(s, m, out)


def busy_session(
    stmt: Int = 0, max_result_bytes: Int = 1 << 20, out s: PgSession
) raises:
    """An idle session with one statement begun (one parameter)."""
    s = idle_session(max_result_bytes)
    var p = PgParams()
    p.add(7)
    var out = List[UInt8]()
    s.begin(stmt, "SELECT $1", p, out)
