"""Raw read/write for non-socket fds (pipe, eventfd) - split out of ``_libc``."""

from std.ffi import (
    c_int,
    c_size_t,
    c_ssize_t,
    OwnedDLHandle,
)
from std.memory import Pointer

from ..utils.dylib import find_flare_lib, dl_sym


def _find_flare_lib_for_io() -> String:
    return find_flare_lib("tls")


struct FlareRawIO(Movable):
    """Cached dlopen handle + function pointers for ``flare_read`` / ``flare_write`` in ``libflare_tls.so``.
    """

    var _lib: OwnedDLHandle

    var _read: def(c_int, Int, c_size_t) thin abi("C") -> c_ssize_t

    var _write: def(c_int, Int, c_size_t) thin abi("C") -> c_ssize_t

    def __init__(out self) raises:
        """Open ``libflare_tls.so`` and resolve the raw I/O entry points."""
        self._lib = OwnedDLHandle(_find_flare_lib_for_io())
        self._read = dl_sym[
            def(c_int, Int, c_size_t) thin abi("C") -> c_ssize_t
        ](self._lib, "flare_read")
        self._write = dl_sym[
            def(c_int, Int, c_size_t) thin abi("C") -> c_ssize_t
        ](self._lib, "flare_write")

    @always_inline
    def read(self, fd: c_int, buf: Pointer[UInt8, _], n: c_size_t) -> c_ssize_t:
        """Read up to ``n`` bytes from ``fd`` into ``buf`` via the cached ``flare_read`` pointer.
        """
        return self._read(fd, Int(buf), n)

    @always_inline
    def write(
        self, fd: c_int, buf: Pointer[UInt8, _], n: c_size_t
    ) -> c_ssize_t:
        """Write up to ``n`` bytes from ``buf`` to ``fd`` via the cached ``flare_write`` pointer.
        """
        return self._write(fd, Int(buf), n)


def _do_read_fd(
    imm lib: OwnedDLHandle,
    fd: c_int,
    buf: Pointer[UInt8, _],
    n: c_size_t,
) raises -> c_ssize_t:
    """Inner helper: resolve ``flare_read`` on the borrowed ``lib`` and call it.
    """
    var fn_r = dl_sym[def(c_int, Int, c_size_t) thin abi("C") -> c_ssize_t](
        lib, "flare_read"
    )
    return fn_r(fd, Int(buf), n)


def _do_write_fd(
    imm lib: OwnedDLHandle,
    fd: c_int,
    buf: Pointer[UInt8, _],
    n: c_size_t,
) raises -> c_ssize_t:
    """Inner helper: resolve ``flare_write`` on the borrowed ``lib`` and call it.
    """
    var fn_w = dl_sym[def(c_int, Int, c_size_t) thin abi("C") -> c_ssize_t](
        lib, "flare_write"
    )
    return fn_w(fd, Int(buf), n)


@always_inline
def _read_fd(
    fd: c_int, buf: Pointer[UInt8, _], n: c_size_t
) raises -> c_ssize_t:
    var lib = OwnedDLHandle(_find_flare_lib_for_io())
    return _do_read_fd(lib, fd, buf, n)


@always_inline
def _write_fd(
    fd: c_int, buf: Pointer[UInt8, _], n: c_size_t
) raises -> c_ssize_t:
    var lib = OwnedDLHandle(_find_flare_lib_for_io())
    return _do_write_fd(lib, fd, buf, n)
