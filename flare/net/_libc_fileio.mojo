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
    """Locate ``libflare_tls.so`` at runtime."""
    return find_flare_lib("tls")


# FlareRawIO: cached handle for the reactor's hot-path.
#
# The reactor calls ``_read_fd`` / ``_write_fd`` on every wakeup to drain
# the eventfd / self-pipe. Doing ``dlopen + dlsym + dlclose`` per wakeup
# is measurable under churn (Stage 2+ multi-threaded wakeup, the
# ``fuzz_reactor_churn`` workload). ``FlareRawIO`` opens the library and
# resolves ``flare_read`` / ``flare_write`` exactly once - subsequent
# I/O is a plain indirect call through the cached function pointer.
#
# Ownership invariant: the ``OwnedDLHandle`` field keeps the library
# mapped for the lifetime of the struct, so the cached function
# pointers stay valid. Moving the struct moves the handle + pointers
# together. ``Copyable`` would be wrong because duplicating an
# ``OwnedDLHandle`` would double-free on destruction.


struct FlareRawIO(Movable):
    """Cached dlopen handle + function pointers for ``flare_read`` / ``flare_write`` in ``libflare_tls.so``.
    """

    var _lib: OwnedDLHandle
    """Owned dlopen handle."""

    var _read: def(c_int, Int, c_size_t) thin abi("C") -> c_ssize_t
    """Cached pointer to ``flare_read`` in ``libflare_tls.so``."""

    var _write: def(c_int, Int, c_size_t) thin abi("C") -> c_ssize_t
    """Cached pointer to ``flare_write`` in ``libflare_tls.so``."""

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


# Per-call wrappers (convenience; prefer FlareRawIO on hot paths).
#
# Implementation note - ``read lib`` borrow trick:
#
# Mojo's ASAP (As Soon As Possible) destruction policy destroys an
# ``OwnedDLHandle`` immediately after its *last Mojo-visible use*, which
# in a naive ``var lib = OwnedDLHandle(...); var fn = lib.get_function(...);
# return fn(...)`` pattern is the ``get_function`` call, not the actual
# ``fn(...)`` invocation. ASAP then ``dlclose``s the library and unmaps
# it *before* the function pointer is called, crashing the JIT on both
# macOS ARM64 and Linux. (This was hidden on Linux while the pixi
# activation script ``LD_PRELOAD``ed ``libflare_tls.so``, which kept the
# library mapped regardless of ``dlclose``; the ``-z nodelete`` link flag
# does that now.)
#
# The fix, lifted from ``flare/http/encoding.mojo``: each public entry
# point opens ``lib`` itself, then delegates to a private helper that
# accepts ``lib`` as a ``read`` (borrowed) parameter. A borrow cannot
# be ASAP-destroyed - it stays alive for the helper's entire
# execution, including every C call inside it.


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
    """Read from any fd (socket, pipe, eventfd) via ``libflare_tls.so``."""
    var lib = OwnedDLHandle(_find_flare_lib_for_io())
    return _do_read_fd(lib, fd, buf, n)


@always_inline
def _write_fd(
    fd: c_int, buf: Pointer[UInt8, _], n: c_size_t
) raises -> c_ssize_t:
    """Write to any fd (socket, pipe, eventfd) via ``libflare_tls.so``."""
    var lib = OwnedDLHandle(_find_flare_lib_for_io())
    return _do_write_fd(lib, fd, buf, n)
