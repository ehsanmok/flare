"""``flare.crypto.random`` -- bytes from the operating system's CSPRNG."""

from std.ffi import external_call, c_int, c_size_t, get_errno
from std.memory import Pointer


# getentropy(2) refuses requests larger than this (EIO on Linux,
# EINVAL on macOS), so longer fills are issued in chunks.
comptime _GETENTROPY_MAX: Int = 256


def fill_random(mut buf: List[UInt8]) raises:
    """Overwrite every byte of ``buf`` with CSPRNG output."""
    var n = len(buf)
    var off = 0
    var p = buf.unsafe_ptr()
    while off < n:
        var take = n - off
        if take > _GETENTROPY_MAX:
            take = _GETENTROPY_MAX
        var rc = external_call["getentropy", c_int](
            p.unsafe_offset(off), c_size_t(take)
        )
        if rc != 0:
            raise Error(
                "fill_random: getentropy failed (errno "
                + String(get_errno().value)
                + ")"
            )
        off += take


def random_bytes(n: Int) raises -> List[UInt8]:
    """Return ``n`` bytes of CSPRNG output."""
    if n < 0:
        raise Error("random_bytes: negative length " + String(n))
    var out = List[UInt8](length=n, fill=0)
    fill_random(out)
    return out^
