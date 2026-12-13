"""Flat fd-indexed O(1) tables replacing ``Dict[Int, Int]`` / ``Dict[Int, UInt64]`` on the reactor hot path."""


struct FdMap[T: ImplicitlyCopyable & Deinitable & Equatable & Defaultable](
    Movable, Sized
):
    """Flat fd-indexed map whose absent sentinel is ``T()`` (zero).

    Provides 1-cycle direct array loads/stores for active socket descriptors
    without hash-table probing, tombstones, or bucket chains.
    """

    var _slots: List[Self.T]
    var _count: Int

    def __init__(out self, initial_cap: Int = 1024):
        """Pre-allocate ``initial_cap`` zero-initialized descriptor slots."""
        self._slots = List[Self.T](capacity=initial_cap)
        self._slots.resize(initial_cap, Self.T())
        self._count = 0

    @always_inline
    def _ensure(mut self, fd: Int):
        var cur = len(self._slots)
        if fd < cur:
            return
        var new_len = cur if cur > 0 else 1024
        while new_len <= fd:
            new_len *= 2
        self._slots.resize(new_len, Self.T())

    @always_inline
    def __len__(self) -> Int:
        return self._count

    @always_inline
    def __contains__(self, fd: Int) -> Bool:
        if fd < 0 or fd >= len(self._slots):
            return False
        return self._slots.unsafe_ptr()[unsafe_offset=fd] != Self.T()

    @always_inline
    def __getitem__(self, fd: Int) -> Self.T:
        if fd < 0 or fd >= len(self._slots):
            return Self.T()
        return self._slots.unsafe_ptr()[unsafe_offset=fd]

    @always_inline
    def get_or_zero(self, fd: Int) -> Self.T:
        """Return the slot value for ``fd``, or ``T()`` when absent."""
        if fd < 0 or fd >= len(self._slots):
            return Self.T()
        return self._slots.unsafe_ptr()[unsafe_offset=fd]

    @always_inline
    def get(self, fd: Int, default: Self.T) -> Self.T:
        """Return the slot value for ``fd``, or ``default`` when absent."""
        if fd < 0 or fd >= len(self._slots):
            return default
        var v = self._slots.unsafe_ptr()[unsafe_offset=fd]
        return v if v != Self.T() else default

    @always_inline
    def __setitem__(mut self, fd: Int, val: Self.T):
        if fd < 0:
            return
        self._ensure(fd)
        var p = self._slots.unsafe_ptr().unsafe_offset(fd)
        var prev = p[]
        var zero = Self.T()
        if prev == zero and val != zero:
            self._count += 1
        elif prev != zero and val == zero:
            self._count -= 1
        p[] = val

    @always_inline
    def pop(mut self, fd: Int) -> Self.T:
        """Remove and return the value stored at ``fd`` (or ``T()`` if absent).
        """
        if fd < 0 or fd >= len(self._slots):
            return Self.T()
        var p = self._slots.unsafe_ptr().unsafe_offset(fd)
        var prev = p[]
        var zero = Self.T()
        if prev != zero:
            p[] = zero
            self._count -= 1
        return prev

    def keys_into(self, mut out: List[Int]):
        """Append all live fds to ``out`` (shutdown/drain path)."""
        var zero = Self.T()
        var n = len(self._slots)
        var p = self._slots.unsafe_ptr()
        for fd in range(n):
            if p[unsafe_offset=fd] != zero:
                out.append(fd)
