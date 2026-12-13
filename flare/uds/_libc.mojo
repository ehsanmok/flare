"""``flare.uds._libc`` — internal AF_UNIX FFI helpers."""

from std.ffi import c_char, c_int, c_uint, external_call, get_errno, ErrNo
from std.memory import Pointer
from std.sys.info import CompilationTarget

from ..net.cstr import CSTR_PASS, EMPTY_REJECT, c_str_verdict


comptime AF_UNIX: c_int = 1
"""POSIX-defined constant for the AF_UNIX / AF_LOCAL address family."""

comptime SOCKADDR_UN_SIZE: c_uint = c_uint(
    110
) if not CompilationTarget.is_macos() else c_uint(106)
"""Total ``struct sockaddr_un`` size (in bytes)."""

comptime SUN_PATH_MAX: Int = 108 if not CompilationTarget.is_macos() else 104
"""Maximum path length flare's :class:`UnixListener.bind` accepts."""


def fill_sockaddr_un(
    buf: Pointer[UInt8, _],
    path: String,
) raises -> c_uint where type_of(buf).mut:
    """Populate a :data:`SOCKADDR_UN_SIZE`-byte buffer with a ``sockaddr_un`` for ``path`` and return the *used* length.
    """
    var path_bytes = path.byte_length()
    if path_bytes >= SUN_PATH_MAX:
        raise Error(
            "sockaddr_un: path too long ("
            + String(path_bytes)
            + " bytes, limit "
            + String(SUN_PATH_MAX - 1)
            + ")"
        )
    # Reject embedded NUL (would terminate the C string early and
    # bind to a shorter prefix path silently).
    var pp = path.unsafe_ptr()
    for i in range(path_bytes):
        if pp[unsafe_offset=i] == 0:
            raise Error("sockaddr_un: embedded NUL in path")

    var path_offset: Int
    comptime if CompilationTarget.is_macos():
        # BSD: [0]=sun_len, [1]=sun_family, [2..]=sun_path
        buf.unsafe_offset(0).unsafe_write(
            UInt8(Int(SOCKADDR_UN_SIZE))
        )  # sun_len
        buf.unsafe_offset(1).unsafe_write(UInt8(Int(AF_UNIX)))  # sun_family
        path_offset = 2
    else:
        # Linux: sa_family_t is uint16 little-endian (AF_UNIX=1)
        buf.unsafe_offset(0).unsafe_write(UInt8(1))
        buf.unsafe_offset(1).unsafe_write(UInt8(0))
        path_offset = 2

    for i in range(path_bytes):
        buf.unsafe_offset(path_offset + i).unsafe_write(pp[unsafe_offset=i])
    # NUL terminator
    buf.unsafe_offset(path_offset + path_bytes).unsafe_write(UInt8(0))

    return c_uint(path_offset + path_bytes + 1)


def read_path_from_sockaddr_un(
    buf: Pointer[UInt8, _],
    used_len: c_uint,
) raises -> String:
    """Decode a ``sockaddr_un`` buffer back into a Python-style path string."""
    var path_offset: Int = 2
    var max_len = Int(used_len) - path_offset
    if max_len < 0:
        return String("")
    if max_len > SUN_PATH_MAX:
        max_len = SUN_PATH_MAX
    # Collect the raw bytes and build the String from them as UTF-8, the
    # encoding ``fill_sockaddr_un`` wrote (``chr(b)`` per byte would decode
    # Latin-1 and re-encode every byte >= 0x80 as two bytes).
    var out = List[UInt8](capacity=max_len)
    for i in range(max_len):
        var b = buf.unsafe_offset(path_offset + i).unsafe_load()
        if b == 0:
            break
        out.append(b)
    return String(unsafe_from_utf8=Span[UInt8, _](out))


def unlink_path(var path: String) -> c_int:
    """Wrapper around ``unlink(2)``."""
    if c_str_verdict(path.as_bytes(), EMPTY_REJECT) != CSTR_PASS:
        return -1
    return external_call["unlink", c_int](path.as_c_string_span())


comptime PATH_NONE: Int = 0
comptime PATH_SOCKET: Int = 1
comptime PATH_OTHER: Int = 2


def lstat_kind(path: String) raises -> Tuple[Int, UInt64, UInt64]:
    """``(kind, dev, ino)`` for ``path`` without following a final symlink."""
    from std.ffi import OwnedDLHandle
    from ..utils.dylib import dl_sym, find_flare_lib

    var lib = OwnedDLHandle(find_flare_lib("fs"))
    var f = dl_sym[def(Int, Int, Int) thin abi("C") -> c_int](
        lib, "flare_fs_lstat_kind"
    )
    var bytes = path.as_bytes()
    var cpath = List[UInt8](length=len(bytes) + 1, fill=UInt8(0))
    for i in range(len(bytes)):
        cpath[i] = bytes[i]
    var out = List[UInt64](length=2, fill=UInt64(0))
    var rc = Int(
        f(
            Int(cpath.unsafe_ptr()),
            Int(out.unsafe_ptr()),
            Int(out.unsafe_ptr().unsafe_offset(1)),
        )
    )
    # Both held past the call: an OwnedDLHandle dropped after its last
    # use closes the library before f runs.
    _ = cpath^
    _ = lib^
    if rc < 0:
        raise Error("lstat failed for " + path)
    return (rc, out[0], out[1])
