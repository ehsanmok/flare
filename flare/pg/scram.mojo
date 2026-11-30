"""SCRAM-SHA-256 client (RFC 5802, RFC 7677), sans-I/O.

No channel binding: the gs2 header is ``n,,``. The password bytes are
used as given (no SASLprep table is shipped): this matches the server
for ASCII passwords and for non-ASCII passwords already in NFKC form;
any other password fails AUTH, closed, not open. The password is only
used to derive SaltedPassword and is dropped right after.
"""

from flare.crypto import hmac_sha256, hmac_sha256_verify, pbkdf2_hmac_sha256
from flare.crypto import sha256
from flare.crypto.base64 import base64_decode, base64_encode

from .error import PgError, _auth

comptime MIN_ITERATIONS = 4096
comptime MAX_ITERATIONS = 100_000
"""Bounds the CPU a hostile server can make one login cost."""
comptime MAX_SALT = 64


def _printable(b: Span[UInt8, _]) -> Bool:
    for c in b:
        if c < 0x21 or c > 0x7E:
            return False
    return True


def _starts(b: Span[UInt8, _], at: Int, p: StaticString) -> Bool:
    var t = p.as_bytes()
    if at + len(t) > len(b):
        return False
    for i in range(len(t)):
        if b[at + i] != t[i]:
            return False
    return True


def _next_comma(b: Span[UInt8, _], at: Int) -> Int:
    for i in range(at, len(b)):
        if b[i] == UInt8(ord(",")):
            return i
    return len(b)


def _saslname(user: String, mut out: List[UInt8]):
    for c in user.as_bytes():
        if c == UInt8(ord("=")):
            out.extend("=3D".as_bytes())
        elif c == UInt8(ord(",")):
            out.extend("=2C".as_bytes())
        else:
            out.append(c)


struct ScramClient(Movable):
    var _password: List[UInt8]
    var _first_bare: List[UInt8]
    var _cnonce_len: Int
    var _final_bare: List[UInt8]
    var _proof: List[UInt8]
    var _server_key: List[UInt8]
    var _auth_message: List[UInt8]
    var _ready: Bool

    def __init__(
        out self, user: String, password: String, client_nonce: String
    ):
        self._password = List[UInt8](password.as_bytes())
        self._first_bare = List[UInt8]()
        self._first_bare.extend("n=".as_bytes())
        _saslname(user, self._first_bare)
        self._first_bare.extend(",r=".as_bytes())
        self._first_bare.extend(client_nonce.as_bytes())
        self._cnonce_len = client_nonce.byte_length()
        self._final_bare = List[UInt8]()
        self._proof = List[UInt8]()
        self._server_key = List[UInt8]()
        self._auth_message = List[UInt8]()
        self._ready = False

    def client_first(self, mut out: List[UInt8]):
        """``n,,n=<user>,r=<nonce>``."""
        out.extend("n,,".as_bytes())
        out.extend(Span[UInt8, _](self._first_bare))

    def on_server_first(mut self, msg: Span[UInt8, _]) raises PgError:
        """Strict ``r=<nonce>,s=<salt>,i=<iterations>`` in that order.

        The nonce must extend the client nonce; the salt is base64 of
        1..64 bytes; iterations in [4096, 100000]. A mandatory extension
        (``m=``), any other attribute, or trailing bytes is AUTH.
        """
        if self._ready or not _printable(msg):
            raise _auth("bad server-first message")
        if not _starts(msg, 0, "r="):
            raise _auth("bad server-first message")
        var ne = _next_comma(msg, 2)
        var nonce = msg[2:ne]
        var cn_start = len(self._first_bare) - self._cnonce_len
        if len(nonce) <= self._cnonce_len:
            raise _auth("server nonce does not extend the client nonce")
        for i in range(self._cnonce_len):
            if nonce[i] != self._first_bare[cn_start + i]:
                raise _auth("server nonce does not extend the client nonce")
        if not _starts(msg, ne, ",s="):
            raise _auth("bad server-first message")
        var se = _next_comma(msg, ne + 3)
        var salt: List[UInt8]
        try:
            salt = base64_decode(String(unsafe_from_utf8=msg[ne + 3 : se]))
        except:
            raise _auth("bad salt")
        if len(salt) < 1 or len(salt) > MAX_SALT:
            raise _auth("bad salt")
        if not _starts(msg, se, ",i="):
            raise _auth("bad server-first message")
        var digits = msg[se + 3 :]
        if len(digits) < 1 or len(digits) > 6:
            raise _auth("bad iteration count")
        var iters = 0
        for c in digits:
            if c < 48 or c > 57:
                raise _auth("bad iteration count")
            iters = iters * 10 + Int(c - 48)
        if iters < MIN_ITERATIONS or iters > MAX_ITERATIONS:
            raise _auth("iteration count out of bounds")

        self._final_bare.extend("c=biws,r=".as_bytes())
        self._final_bare.extend(nonce)
        self._auth_message.extend(Span[UInt8, _](self._first_bare))
        self._auth_message.append(UInt8(ord(",")))
        self._auth_message.extend(msg)
        self._auth_message.append(UInt8(ord(",")))
        self._auth_message.extend(Span[UInt8, _](self._final_bare))
        try:
            var sp_a = pbkdf2_hmac_sha256(
                Span[UInt8, _](self._password), Span[UInt8, _](salt), iters
            )
            var sp = List[UInt8](capacity=32)
            for i in range(32):
                sp.append(sp_a[i])
            var ck = hmac_sha256(sp, List[UInt8]("Client Key".as_bytes()))
            var stored = sha256(Span[UInt8, _](ck))
            var sk = List[UInt8](capacity=32)
            for i in range(32):
                sk.append(stored[i])
            var sig = hmac_sha256(sk, self._auth_message)
            self._proof = List[UInt8](capacity=32)
            for i in range(32):
                self._proof.append(ck[i] ^ sig[i])
            self._server_key = hmac_sha256(
                sp, List[UInt8]("Server Key".as_bytes())
            )
        except:
            raise _auth("SCRAM key derivation failed")
        for i in range(len(self._password)):
            self._password[i] = 0
        self._password.clear()
        self._ready = True

    def forget(mut self):
        """Zero and drop the password (a ``trust`` server never asks for
        it)."""
        for i in range(len(self._password)):
            self._password[i] = 0
        self._password.clear()

    def client_final(self, mut out: List[UInt8]):
        """``c=biws,r=<nonce>,p=<proof>``; call after ``on_server_first``."""
        out.extend(Span[UInt8, _](self._final_bare))
        out.extend(",p=".as_bytes())
        out.extend(base64_encode(Span[UInt8, _](self._proof)).as_bytes())

    def verify_server_final(self, msg: Span[UInt8, _]) raises PgError:
        """Accept only ``v=<base64 of the 32-byte server signature>``,
        compared in constant time; ``e=...`` or anything else is AUTH."""
        if not self._ready or not _printable(msg) or not _starts(msg, 0, "v="):
            raise _auth("server signature rejected")
        var sig: List[UInt8]
        try:
            sig = base64_decode(String(unsafe_from_utf8=msg[2:]))
        except:
            raise _auth("server signature rejected")
        var ok: Bool
        try:
            ok = hmac_sha256_verify(self._server_key, self._auth_message, sig)
        except:
            raise _auth("server signature rejected")
        if not ok:
            raise _auth("server signature rejected")
