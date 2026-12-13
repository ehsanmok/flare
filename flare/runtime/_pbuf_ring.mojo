"""Provided-buffer-ring memory helpers for :mod:`flare.runtime.uring_reactor`."""

from std.atomic import Atomic, Ordering
from std.memory import Pointer

from flare.runtime.io_uring_driver import libc_mmap, libc_munmap

# ── mmap helpers for kernel-shared buffer ring ───────────────────────────────


@always_inline
def _mmap_anon_rw(size: Int) -> Int:
    """Allocate ``size`` bytes of page-aligned anonymous memory (PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS).
    """
    # PROT_READ=1, PROT_WRITE=2; MAP_PRIVATE=2, MAP_ANONYMOUS=0x20.
    var p = libc_mmap(length=size, prot=3, flags=0x22, fd=-1, offset=0)
    if Int(p) == -1 or Int(p) == 0:
        return 0
    return Int(p)


@always_inline
def _munmap(addr: Int, size: Int) -> None:
    if addr == 0:
        return
    var p = Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=addr)
    _ = libc_munmap(p, size)


@always_inline
def _pbuf_ring_add(
    ring_addr: Int,
    ring_entries: Int,
    buf_addr: UInt64,
    buf_len: UInt32,
    bid: UInt16,
    buf_offset: Int,
    cur_tail: UInt16,
) -> None:
    """Write one ``struct io_uring_buf`` entry into the ring at index ``(cur_tail + buf_offset) & (ring_entries - 1)``.
    """
    var mask = ring_entries - 1
    var idx = (Int(cur_tail) + buf_offset) & mask
    var entry = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=ring_addr + idx * 16
    )
    # addr (offset 0, u64 LE)
    for i in range(8):
        entry.unsafe_offset(i).unsafe_write(
            UInt8(Int((buf_addr >> UInt64(8 * i)) & 0xFF))
        )
    # len (offset 8, u32 LE)
    for i in range(4):
        entry.unsafe_offset(8 + i).unsafe_write(
            UInt8(Int((buf_len >> UInt32(8 * i)) & 0xFF))
        )
    # bid (offset 12, u16 LE)
    entry.unsafe_offset(12).unsafe_write(UInt8(Int(bid) & 0xFF))
    entry.unsafe_offset(13).unsafe_write(UInt8((Int(bid) >> 8) & 0xFF))


@always_inline
def _pbuf_ring_get_tail(ring_addr: Int) -> UInt16:
    """Load the ring's tail field (kernel-shared u16 at offset 14 of slot[0]) with relaxed ordering.
    """
    var tail_ptr = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=ring_addr + 14
    )
    var lo = Int(tail_ptr.unsafe_load())
    var hi = Int(tail_ptr.unsafe_offset(1).unsafe_load())
    return UInt16((hi << 8) | lo)


@always_inline
def _pbuf_ring_set_tail(ring_addr: Int, new_tail: UInt16) -> None:
    var tail_ptr = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=ring_addr + 14
    )
    # barrier; on ARM it emits the proper release-store instruction.
    var typed = tail_ptr.unsafe_bitcast[Scalar[DType.uint16]]()
    Atomic[UInt16].store[ordering=Ordering.RELEASE](typed, new_tail)
