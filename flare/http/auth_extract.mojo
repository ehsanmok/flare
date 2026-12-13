"""Server-side authentication extractors (Bearer, Basic) and CSRF helpers."""

from std.format import Writable, Writer

from flare.crypto.random import random_bytes

from .extract import Extractor
from .request import Request
from .proto.utf8 import utf8_lossy_string


@fieldwise_init
struct AuthError(Copyable, Equatable, ImplicitlyCopyable, Writable):
    """Typed error raised by ``Authorization`` header parsers."""

    var _variant: Int
    var detail: String

    comptime MISSING_HEADER = AuthError(_variant=1, detail=String(""))
    comptime EMPTY_VALUE = AuthError(_variant=2, detail=String(""))
    comptime TOO_SHORT = AuthError(_variant=3, detail=String(""))
    comptime WRONG_SCHEME = AuthError(_variant=4, detail=String(""))
    comptime EMPTY_TOKEN = AuthError(_variant=5, detail=String(""))
    comptime B64_BAD_LENGTH = AuthError(_variant=6, detail=String(""))
    comptime B64_TOO_MUCH_PADDING = AuthError(_variant=7, detail=String(""))
    comptime B64_INVALID_CHAR = AuthError(_variant=8, detail=String(""))
    comptime B64_PADDING_BEFORE_TAIL = AuthError(_variant=9, detail=String(""))
    comptime MISSING_SEPARATOR = AuthError(_variant=10, detail=String(""))

    def __eq__(self, other: AuthError) -> Bool:
        return self._variant == other._variant

    def __ne__(self, other: AuthError) -> Bool:
        return self._variant != other._variant

    def variant_name(self) -> String:
        if self._variant == 1:
            return String("MISSING_HEADER")
        if self._variant == 2:
            return String("EMPTY_VALUE")
        if self._variant == 3:
            return String("TOO_SHORT")
        if self._variant == 4:
            return String("WRONG_SCHEME")
        if self._variant == 5:
            return String("EMPTY_TOKEN")
        if self._variant == 6:
            return String("B64_BAD_LENGTH")
        if self._variant == 7:
            return String("B64_TOO_MUCH_PADDING")
        if self._variant == 8:
            return String("B64_INVALID_CHAR")
        if self._variant == 9:
            return String("B64_PADDING_BEFORE_TAIL")
        if self._variant == 10:
            return String("MISSING_SEPARATOR")
        return String("UNKNOWN")

    def write_to[W: Writer](self, mut writer: W):
        writer.write("AuthError(", self.variant_name(), ")")
        if self.detail.byte_length() > 0:
            writer.write(": ", self.detail)


def _b64_value(b: Int) -> Int:
    if b >= ord("A") and b <= ord("Z"):
        return b - ord("A")
    if b >= ord("a") and b <= ord("z"):
        return b - ord("a") + 26
    if b >= ord("0") and b <= ord("9"):
        return b - ord("0") + 52
    if b == ord("+"):
        return 62
    if b == ord("/"):
        return 63
    return -1


def _b64_decode(s: String) raises AuthError -> List[UInt8]:
    """Decode RFC 4648 standard base64 into raw bytes."""
    var n = s.byte_length()
    if n == 0:
        return List[UInt8]()
    if n % 4 != 0:
        raise AuthError(_variant=6, detail=String("len=") + String(n))
    var out = List[UInt8](capacity=n // 4 * 3)
    var p = s.unsafe_ptr()
    var blocks = n // 4
    for blk in range(blocks):
        var v0 = _b64_value(Int(p[unsafe_offset=blk * 4 + 0]))
        var v1 = _b64_value(Int(p[unsafe_offset=blk * 4 + 1]))
        var b2 = Int(p[unsafe_offset=blk * 4 + 2])
        var b3 = Int(p[unsafe_offset=blk * 4 + 3])
        var v2 = -1 if b2 == ord("=") else _b64_value(b2)
        var v3 = -1 if b3 == ord("=") else _b64_value(b3)
        if v0 < 0 or v1 < 0:
            raise AuthError(_variant=8, detail=String("block ") + String(blk))
        if blk < blocks - 1 and (v2 < 0 or v3 < 0):
            raise AuthError(_variant=9, detail=String("block ") + String(blk))
        out.append(UInt8(((v0 << 2) | (v1 >> 4)) & 0xFF))
        if v2 >= 0:
            out.append(UInt8((((v1 & 0xF) << 4) | (v2 >> 2)) & 0xFF))
        if v3 >= 0:
            out.append(UInt8((((v2 & 0x3) << 6) | v3) & 0xFF))
    return out^


def _strip_auth_scheme(
    authz: String, scheme: String
) raises AuthError -> String:
    """Case-insensitively match ``scheme + " "`` after leading spaces and return the trailing token.
    """
    var n = authz.byte_length()
    if n == 0:
        raise AuthError(_variant=2, detail=String(""))
    var p = authz.unsafe_ptr()
    var i = 0
    while i < n and Int(p[unsafe_offset=i]) == ord(" "):
        i += 1
    var slen = scheme.byte_length()
    var need = slen + 1
    if i + need > n:
        raise AuthError(
            _variant=3,
            detail=String("need ")
            + String(need)
            + String(" bytes for '")
            + scheme
            + String(" '"),
        )
    var sp = scheme.unsafe_ptr()
    for j in range(slen):
        var a = p[unsafe_offset=i + j]
        var b = sp[unsafe_offset=j]
        if a >= UInt8(ord("A")) and a <= UInt8(ord("Z")):
            a += UInt8(32)
        if b >= UInt8(ord("A")) and b <= UInt8(ord("Z")):
            b += UInt8(32)
        if a != b:
            raise AuthError(_variant=4, detail=String("expected ") + scheme)
    if Int(p[unsafe_offset=i + slen]) != ord(" "):
        raise AuthError(_variant=4, detail=String("expected ") + scheme)
    i += need
    while i < n and Int(p[unsafe_offset=i]) == ord(" "):
        i += 1
    if i >= n:
        raise AuthError(_variant=5, detail=String(""))
    var out = String(capacity_bytes=n - i)
    for j in range(i, n):
        out += chr(Int(p[unsafe_offset=j]))
    return out^


def parse_bearer_token(authz: String) raises AuthError -> String:
    """Return the token from an ``Authorization: Bearer <token>`` value."""
    return _strip_auth_scheme(authz, "Bearer")


@fieldwise_init
struct BasicCredentials(Copyable):
    """Decoded RFC 7617 Basic credentials."""

    var username: String
    var password: String


def parse_basic_credentials(authz: String) raises AuthError -> BasicCredentials:
    """Decode ``Authorization: Basic <base64>`` into username and password."""
    var b64 = _strip_auth_scheme(authz, "Basic")
    var raw = _b64_decode(b64)
    var raw_n = len(raw)
    var split = -1
    for k in range(raw_n):
        if Int(raw[k]) == ord(":"):
            split = k
            break
    if split < 0:
        raise AuthError(_variant=10, detail=String(""))
    var user = utf8_lossy_string(Span[UInt8, _](raw)[:split])
    var pw = utf8_lossy_string(Span[UInt8, _](raw)[split + 1 : raw_n])
    return BasicCredentials(user^, pw^)


@fieldwise_init
struct BearerExtract(Copyable, Defaultable, Extractor):
    """Extracts the Bearer token from the inbound ``Authorization`` header."""

    var token: String

    def __init__(out self):
        self.token = ""

    def apply(mut self, req: Request) raises:
        if not req.headers.contains("authorization"):
            raise AuthError(_variant=1, detail=String("authorization"))
        self.token = parse_bearer_token(req.headers.get("authorization"))

    @staticmethod
    def extract(req: Request) raises -> Self:
        var out = Self()
        out.apply(req)
        return out^


@fieldwise_init
struct BasicExtract(Copyable, Defaultable, Extractor):
    """Extracts RFC 7617 Basic credentials from ``Authorization``."""

    var username: String
    var password: String

    def __init__(out self):
        self.username = ""
        self.password = ""

    def apply(mut self, req: Request) raises:
        if not req.headers.contains("authorization"):
            raise AuthError(_variant=1, detail=String("authorization"))
        var creds = parse_basic_credentials(req.headers.get("authorization"))
        self.username = creds.username
        self.password = creds.password

    @staticmethod
    def extract(req: Request) raises -> Self:
        var out = Self()
        out.apply(req)
        return out^


def csrf_token_b64url(token_bytes: List[UInt8]) -> String:
    """Render raw CSRF token bytes as unpadded URL-safe base64."""
    var n = len(token_bytes)
    var out = String(capacity_bytes=((n + 2) // 3) * 4)
    var alphabet = String(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    )
    var ap = alphabet.unsafe_ptr()
    var i = 0
    while i + 3 <= n:
        var a = Int(token_bytes[i])
        var b = Int(token_bytes[i + 1])
        var c = Int(token_bytes[i + 2])
        out += chr(Int(ap[unsafe_offset=a >> 2]))
        out += chr(Int(ap[unsafe_offset=((a & 3) << 4) | (b >> 4)]))
        out += chr(Int(ap[unsafe_offset=((b & 0xF) << 2) | (c >> 6)]))
        out += chr(Int(ap[unsafe_offset=c & 0x3F]))
        i += 3
    if n - i == 1:
        var a = Int(token_bytes[i])
        out += chr(Int(ap[unsafe_offset=a >> 2]))
        out += chr(Int(ap[unsafe_offset=(a & 3) << 4]))
    elif n - i == 2:
        var a = Int(token_bytes[i])
        var b = Int(token_bytes[i + 1])
        out += chr(Int(ap[unsafe_offset=a >> 2]))
        out += chr(Int(ap[unsafe_offset=((a & 3) << 4) | (b >> 4)]))
        out += chr(Int(ap[unsafe_offset=(b & 0xF) << 2]))
    return out^


comptime CSRF_TOKEN_MIN_CHARS: Int = 16


def new_csrf_token() raises -> String:
    """A fresh CSRF token: 32 CSPRNG bytes, base64url-encoded."""
    return csrf_token_b64url(random_bytes(32))


def csrf_token_compare(a: String, b: String) -> Bool:
    """Constant-time CSRF token comparison (rejects tokens < 16 chars)."""
    if (
        a.byte_length() < CSRF_TOKEN_MIN_CHARS
        or b.byte_length() < CSRF_TOKEN_MIN_CHARS
    ):
        return False
    if a.byte_length() != b.byte_length():
        return False
    var n = a.byte_length()
    var ap = a.unsafe_ptr()
    var bp = b.unsafe_ptr()
    var diff = UInt8(0)
    for i in range(n):
        diff |= ap[unsafe_offset=i] ^ bp[unsafe_offset=i]
    return diff == UInt8(0)


@fieldwise_init
struct CsrfToken(Copyable):
    """Double-submit CSRF token pair verified in constant time."""

    var cookie: String
    var submitted: String

    def verify(self) -> Bool:
        return csrf_token_compare(self.cookie, self.submitted)
