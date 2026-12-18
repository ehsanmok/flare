"""Cancel token plumbed from the reactor into request handlers."""

from std.atomic import Atomic, Ordering
from std.memory import Layout, Pointer, alloc


# ── Reason codes ─────────────────────────────────────────────────────────────


struct CancelReason:
    """Reason the cancel cell was flipped."""

    comptime NONE: Int = 0

    comptime PEER_CLOSED: Int = 1

    comptime TIMEOUT: Int = 2

    comptime SHUTDOWN: Int = 3

    comptime REJECTED: Int = 4


struct CancelCell(Movable):
    """Heap-allocated per-connection cancel cell."""

    var _addr: Int

    def __init__(out self) raises:
        """Allocate a fresh cell initialised to ``NONE``."""
        var p = alloc(Layout[Int](length=1)).unsafe_leak()
        p.unsafe_write(CancelReason.NONE)
        self._addr = Int(p)

    def __deinit__(deinit self):
        if self._addr != 0:
            var p = Pointer[Int, MutUntrackedOrigin](
                unsafe_from_address=self._addr
            )
            p.unsafe_deinit_pointee()
            p.unsafe_free()

    def flip(mut self, reason: Int) -> None:
        """Set the cell's reason with a release store."""
        if self._addr == 0:
            return
        var p = Pointer[Int, MutUntrackedOrigin](
            unsafe_from_address=self._addr
        ).unsafe_bitcast[Scalar[DType.int64]]()
        Atomic[Int64].store[ordering=Ordering.release](p, Int64(reason))

    def reset(mut self) -> None:
        """Reset the cell to ``NONE`` with a release store."""
        if self._addr == 0:
            return
        var p = Pointer[Int, MutUntrackedOrigin](
            unsafe_from_address=self._addr
        ).unsafe_bitcast[Scalar[DType.int64]]()
        Atomic[Int64].store[ordering=Ordering.release](
            p, Int64(CancelReason.NONE)
        )

    def handle(mut self) -> Cancel:
        """Hand out a ``Cancel`` value bound to this cell."""
        return Cancel(self._addr)


struct Cancel(Copyable, ImplicitlyCopyable):
    """A handle to a per-request cancel cell owned by the reactor."""

    var _addr: Int

    @always_inline
    def __init__(out self, addr: Int):
        self._addr = addr

    @staticmethod
    @always_inline
    def never() -> Cancel:
        """Return a sentinel ``Cancel`` whose ``cancelled()`` is always ``False``.
        """
        return Cancel(0)

    def cancelled(imm self) -> Bool:
        """Return True once the cell is non-zero (acquire load)."""
        if self._addr == 0:
            return False
        var p = Pointer[Int, MutUntrackedOrigin](
            unsafe_from_address=self._addr
        ).unsafe_bitcast[Scalar[DType.int64]]()
        return Atomic[Int64].load[ordering=Ordering.acquire](p) != Int64(
            CancelReason.NONE
        )

    def reason(imm self) -> Int:
        """Return the reason code currently in the cell (acquire load)."""
        if self._addr == 0:
            return CancelReason.NONE
        var p = Pointer[Int, MutUntrackedOrigin](
            unsafe_from_address=self._addr
        ).unsafe_bitcast[Scalar[DType.int64]]()
        return Int(Atomic[Int64].load[ordering=Ordering.acquire](p))

    def addr(imm self) -> Int:
        """Return the raw address of the backing cell (0 for the ``never()`` sentinel).
        """
        return self._addr
