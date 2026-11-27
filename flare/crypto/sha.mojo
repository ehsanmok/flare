"""SHA-256 and PBKDF2-HMAC-SHA256 over the OpenSSL FFI.

Both live in ``libflare_tls.so`` next to ``flare_hmac_sha256``
(``flare_sha256``, ``flare_pbkdf2_hmac_sha256``). PBKDF2 is one shim
call so SCRAM's ``Hi()`` does not cross the FFI once per iteration.
The ``_do_*(imm lib, ...)`` borrow keeps the handle mapped across the
call (see ``flare/crypto/hmac.mojo``).
"""

from std.ffi import c_int, OwnedDLHandle

from ..net.socket import _find_flare_lib
from ..utils.dylib import dl_sym


def _do_sha256(
    imm lib: OwnedDLHandle, data: Span[UInt8, _], mut out: Array[UInt8, 32]
) raises:
    var f = dl_sym[def(Int, Int, Int) thin abi("C") -> c_int](
        lib, "flare_sha256"
    )
    if Int(f(Int(data.unsafe_ptr()), len(data), Int(out.unsafe_ptr()))) != 0:
        raise Error("flare_sha256: FFI call failed")


def sha256(data: Span[UInt8, _]) raises -> Array[UInt8, 32]:
    """SHA-256 digest of ``data`` (FIPS 180-4)."""
    var out = Array[UInt8, 32](fill=0)
    var lib = OwnedDLHandle(_find_flare_lib())
    _do_sha256(lib, data, out)
    return out^


def _do_pbkdf2(
    imm lib: OwnedDLHandle,
    password: Span[UInt8, _],
    salt: Span[UInt8, _],
    iterations: Int,
    mut out: Array[UInt8, 32],
) raises:
    var f = dl_sym[def(Int, Int, Int, Int, c_int, Int) thin abi("C") -> c_int](
        lib, "flare_pbkdf2_hmac_sha256"
    )
    var rc = f(
        Int(password.unsafe_ptr()),
        len(password),
        Int(salt.unsafe_ptr()),
        len(salt),
        c_int(iterations),
        Int(out.unsafe_ptr()),
    )
    if Int(rc) != 0:
        raise Error("flare_pbkdf2_hmac_sha256: FFI call failed")


def pbkdf2_hmac_sha256(
    password: Span[UInt8, _], salt: Span[UInt8, _], iterations: Int
) raises -> Array[UInt8, 32]:
    """PBKDF2-HMAC-SHA256 with a 32-byte output (RFC 8018; SCRAM ``Hi``).

    Raises when ``iterations`` is outside ``[1, 2^31)``.
    """
    if iterations < 1 or iterations > Int(Int32.MAX):
        raise Error("pbkdf2_hmac_sha256: iterations out of range")
    var out = Array[UInt8, 32](fill=0)
    var lib = OwnedDLHandle(_find_flare_lib())
    _do_pbkdf2(lib, password, salt, iterations, out)
    return out^
