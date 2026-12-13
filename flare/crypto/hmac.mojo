"""HMAC-SHA256 + URL-safe base64 over the OpenSSL FFI."""

from std.ffi import c_int, OwnedDLHandle
from std.memory import Pointer

from ..net.socket import _find_flare_lib
from ..utils.dylib import dl_sym


# Mojo's ASAP destruction policy reclaims a function-local ``OwnedDLHandle``
# right after its last Mojo-visible use, which in a naive
# ``var lib = OwnedDLHandle(...); var fn = lib.get_function(...); fn(...)``
# pattern is the ``get_function`` call — *not* the ``fn(...)`` invocation,
# because once the cached function pointer has been read out the runtime
# considers ``lib`` dead. The destructor calls ``dlclose``, the dylib gets
# unmapped, and the cached pointer dangles into freed memory by the time we
# call it.  See the long discussion in ``flare/http/encoding.mojo`` and the
# brotli / ``_flare_fs_access`` ports for the same idiom.
#
# The fix is to anchor ``lib``'s lifetime to a scope that the runtime can
# see is still live during the FFI call: open the handle in the public
# function and pass it through to a ``read lib`` (borrowed) helper that
# does the ``get_function`` + invocation. The borrow keeps the outer
# ``OwnedDLHandle`` alive across the call.


def _do_hmac_sha256(
    imm lib: OwnedDLHandle,
    key: List[UInt8],
    msg: List[UInt8],
    mut out: List[UInt8],
) raises:
    var fn_hmac = dl_sym[def(Int, Int, Int, Int, Int) thin abi("C") -> c_int](
        lib, "flare_hmac_sha256"
    )
    var rc = fn_hmac(
        Int(key.unsafe_ptr()),
        len(key),
        Int(msg.unsafe_ptr()),
        len(msg),
        Int(out.unsafe_ptr()),
    )
    if Int(rc) != 0:
        raise Error("flare_hmac_sha256: FFI call failed")


def hmac_sha256(key: List[UInt8], msg: List[UInt8]) raises -> List[UInt8]:
    """Compute HMAC-SHA256(key, msg). Returns a 32-byte digest."""
    var out = List[UInt8](length=32, fill=UInt8(0))
    var lib = OwnedDLHandle(_find_flare_lib())
    _do_hmac_sha256(lib, key, msg, out)
    return out^


def _do_hmac_sha256_verify(
    imm lib: OwnedDLHandle,
    key: List[UInt8],
    msg: List[UInt8],
    mac: List[UInt8],
) raises -> Bool:
    var fn_v = dl_sym[def(Int, Int, Int, Int, Int) thin abi("C") -> c_int](
        lib, "flare_hmac_sha256_verify"
    )
    var rc = fn_v(
        Int(key.unsafe_ptr()),
        len(key),
        Int(msg.unsafe_ptr()),
        len(msg),
        Int(mac.unsafe_ptr()),
    )
    var rc_int = Int(rc)
    if rc_int < 0:
        raise Error("flare_hmac_sha256_verify: FFI call failed")
    return rc_int == 1


def hmac_sha256_verify(
    key: List[UInt8], msg: List[UInt8], mac: List[UInt8]
) raises -> Bool:
    """Verify an HMAC-SHA256 tag in constant time."""
    if len(mac) != 32:
        return False
    # An empty key makes the tag a public function of the message:
    # anyone can compute it. A caller whose key failed to load passed
    # ``[]`` and every forged tag verified.
    if len(key) == 0:
        return False
    var lib = OwnedDLHandle(_find_flare_lib())
    return _do_hmac_sha256_verify(lib, key, msg, mac)


# ── URL-safe base64 (RFC 4648 paragraph 5, no padding) ─────────────────────


def _b64_alphabet() -> StaticString:
    return "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def base64url_encode(data: List[UInt8]) -> String:
    """Encode bytes as URL-safe base64 (no padding)."""
    var alpha = _b64_alphabet().unsafe_ptr()
    var n = len(data)
    if n == 0:
        return ""
    var out = List[UInt8]()
    out.reserve((n * 4 + 2) // 3)
    var src = data.unsafe_ptr()
    var i = 0
    while i + 3 <= n:
        var b0 = Int(src[unsafe_offset=i])
        var b1 = Int(src[unsafe_offset=i + 1])
        var b2 = Int(src[unsafe_offset=i + 2])
        out.append(alpha[unsafe_offset=(b0 >> 2) & 63])
        out.append(alpha[unsafe_offset=((b0 << 4) | (b1 >> 4)) & 63])
        out.append(alpha[unsafe_offset=((b1 << 2) | (b2 >> 6)) & 63])
        out.append(alpha[unsafe_offset=b2 & 63])
        i += 3
    var rem = n - i
    if rem == 1:
        var b0 = Int(src[unsafe_offset=i])
        out.append(alpha[unsafe_offset=(b0 >> 2) & 63])
        out.append(alpha[unsafe_offset=(b0 << 4) & 63])
    elif rem == 2:
        var b0 = Int(src[unsafe_offset=i])
        var b1 = Int(src[unsafe_offset=i + 1])
        out.append(alpha[unsafe_offset=(b0 >> 2) & 63])
        out.append(alpha[unsafe_offset=((b0 << 4) | (b1 >> 4)) & 63])
        out.append(alpha[unsafe_offset=(b1 << 2) & 63])
    return String(unsafe_from_utf8=Span[UInt8, _](out))


@always_inline
def _b64_decode_byte(c: UInt8) raises -> Int:
    """Return the alphabet index of ``c``, or raise on invalid input."""
    if c >= 65 and c <= 90:
        return Int(c) - 65
    if c >= 97 and c <= 122:
        return Int(c) - 97 + 26
    if c >= 48 and c <= 57:
        return Int(c) - 48 + 52
    if c == 45 or c == 43:
        return 62
    if c == 95 or c == 47:
        return 63
    raise Error("base64url_decode: invalid character")


def base64url_decode(s: String) raises -> List[UInt8]:
    """Decode URL-safe base64 (with or without trailing ``=``)."""
    var n = s.byte_length()
    var src = s.unsafe_ptr()
    # Padding is optional, but when present it is one or two '=' that
    # complete the last quantum. Any run of '=' used to be stripped, so
    # "QQ=====" decoded like "QQ==".
    var total = n
    while n > 0 and src[unsafe_offset=n - 1] == 61:
        n -= 1
    var pad = total - n
    if pad > 2 or (pad > 0 and total % 4 != 0):
        raise Error("base64url_decode: invalid padding")
    if n == 0:
        return List[UInt8]()
    if n % 4 == 1:
        raise Error("base64url_decode: invalid length")

    var out = List[UInt8]()
    out.reserve((n * 3) // 4)
    var i = 0
    while i + 4 <= n:
        var b0 = _b64_decode_byte(src[unsafe_offset=i])
        var b1 = _b64_decode_byte(src[unsafe_offset=i + 1])
        var b2 = _b64_decode_byte(src[unsafe_offset=i + 2])
        var b3 = _b64_decode_byte(src[unsafe_offset=i + 3])
        out.append(UInt8(((b0 << 2) | (b1 >> 4)) & 255))
        out.append(UInt8(((b1 << 4) | (b2 >> 2)) & 255))
        out.append(UInt8(((b2 << 6) | b3) & 255))
        i += 4
    var rem = n - i
    # The bits past the last whole byte must be zero (RFC 4648 sec 3.5).
    # They were ignored, so "QR==" and "QQ==" both decoded to "A": two
    # spellings of one value, which a signed token must not have.
    if rem == 2:
        var b0 = _b64_decode_byte(src[unsafe_offset=i])
        var b1 = _b64_decode_byte(src[unsafe_offset=i + 1])
        if (b1 & 0xF) != 0:
            raise Error("base64url_decode: non-canonical trailing bits")
        out.append(UInt8(((b0 << 2) | (b1 >> 4)) & 255))
    elif rem == 3:
        var b0 = _b64_decode_byte(src[unsafe_offset=i])
        var b1 = _b64_decode_byte(src[unsafe_offset=i + 1])
        var b2 = _b64_decode_byte(src[unsafe_offset=i + 2])
        if (b2 & 0x3) != 0:
            raise Error("base64url_decode: non-canonical trailing bits")
        out.append(UInt8(((b0 << 2) | (b1 >> 4)) & 255))
        out.append(UInt8(((b1 << 4) | (b2 >> 2)) & 255))
    return out^
