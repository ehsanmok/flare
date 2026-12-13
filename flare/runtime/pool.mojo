"""Typed heap-allocator wrapper."""

from std.memory import Layout, Pointer
from std.memory.alloc import unsafe_alloc
from std.sys.info import size_of


trait PoolableConn(Deinitable, Movable):
    """A client connection an idle-connection pool can hold: the pool calls :meth:`retire` on one it drops (cap reached, idle timeout,
    """

    def retire(mut self):
        """Close gracefully (GOAWAY / CONNECTION_CLOSE), best effort."""
        ...


struct Pool[T: Deinitable & Movable]:
    """Typed heap allocator over ``Pointer[T].alloc(1)``."""

    @staticmethod
    @always_inline
    def alloc_move(var value: Self.T) raises -> Int:
        """Heap-allocate one ``T``, move ``value`` into it, return the address.
        """

        comptime if size_of[Self.T]() > 0:
            var p = alloc(Layout[Self.T](count=1)).unsafe_leak()
            p.unsafe_write(value^)
            return Int(p)
        else:
            # ZST path: alloc a single placeholder byte and
            # bitcast. ``init_pointee_move`` writes 0 bytes
            # through the bitcast pointer; reads / dereferences
            # also touch 0 bytes.
            var raw = alloc(Layout[UInt8](count=1)).unsafe_leak()
            raw.unsafe_bitcast[Self.T]().unsafe_write(value^)
            return Int(raw)

    @staticmethod
    @always_inline
    def free(addr: Int) -> None:
        """Run ``T``'s destructor at ``addr`` and release the memory."""
        if addr == 0:
            return

        comptime if size_of[Self.T]() > 0:
            var ptr = Pointer[UInt8, MutUntrackedOrigin](
                unsafe_from_address=addr
            ).unsafe_bitcast[Self.T]()
            ptr.unsafe_deinit_pointee()
            ptr.unsafe_free()
        else:
            # ZST path: free as UInt8 since that's what was
            # allocated. Still run T's destructor for symmetry —
            # it touches 0 bytes for a zero-sized type but keeps
            # the contract identical to the non-ZST case.
            var raw = Pointer[UInt8, MutUntrackedOrigin](
                unsafe_from_address=addr
            )
            raw.unsafe_bitcast[Self.T]().unsafe_deinit_pointee()
            raw.unsafe_free()

    @staticmethod
    @always_inline
    def get_ptr(addr: Int) -> Pointer[Self.T, MutUntrackedOrigin]:
        """Re-materialise a typed pointer from an address."""
        return Pointer[UInt8, MutUntrackedOrigin](
            unsafe_from_address=addr
        ).unsafe_bitcast[Self.T]()
