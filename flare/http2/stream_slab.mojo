"""HTTP/2 per-connection stream slab."""

from std.collections import Dict, Optional


# Slots in the ring-indexed fast tier; a power of two. 256 slots
# cover 256 consecutive same-parity ids, which is the whole retained
# window at the default ``SETTINGS_MAX_CONCURRENT_STREAMS = 100``
# (closed streams are pruned once the table reaches 256 entries).
# shortcut: fixed ring size; above 128 concurrent streams, or while a
# long-lived stream pins a slot, part of the table sits in the Dict and
# spilled entries never move back. Size the ring from the limit if a
# profile shows overflow traffic.
comptime FAST_CAPACITY: Int = 256


trait SlabEntry:
    """What the slab tracks about each entry without scanning the table."""

    def slab_active(self) -> Bool:
        """Whether the entry counts toward the active total."""
        ...

    def slab_ready(self) -> Bool:
        """Whether the entry belongs in the ready list."""
        ...


struct StreamSlab[S: Copyable & Defaultable & Deinitable & SlabEntry](
    Copyable, Defaultable, Sized
):
    """Stream table parametric over the value type ``S``."""

    var fast: List[Self.S]

    var fast_sid: List[Int]

    var fast_count: Int

    var overflow: Dict[Int, Self.S]

    var overflow_count: Int
    var active: Int
    var ready: List[Int]
    var edit_sid: Int
    var edit_active: Bool
    var edit_ready: Bool

    def __init__(out self):
        comptime assert (
            FAST_CAPACITY > 0 and FAST_CAPACITY & (FAST_CAPACITY - 1) == 0
        ), "FAST_CAPACITY must be a power of two"
        self.fast = List[Self.S](capacity=FAST_CAPACITY)
        self.fast_sid = List[Int](capacity=FAST_CAPACITY)
        for _ in range(FAST_CAPACITY):
            self.fast.append(Self.S())
            self.fast_sid.append(-1)
        self.fast_count = 0
        self.overflow = Dict[Int, Self.S]()
        self.overflow_count = 0
        self.active = 0
        self.ready = List[Int]()
        self.edit_sid = -1
        self.edit_active = False
        self.edit_ready = False

    @staticmethod
    @always_inline
    def _slot(sid: Int) -> Int:
        return (sid >> 1) & (FAST_CAPACITY - 1)

    @always_inline
    def _in_fast(self, sid: Int) -> Bool:
        # ``sid >= 0`` keeps a negative id from matching the empty tag.
        return (
            sid >= 0
            and self.fast_sid.unsafe_ptr()[unsafe_offset=Self._slot(sid)] == sid
        )

    @always_inline
    def _in_overflow(self, sid: Int) -> Bool:
        return self.overflow_count > 0 and sid in self.overflow

    @always_inline
    def __contains__(self, sid: Int) -> Bool:
        return self._in_fast(sid) or self._in_overflow(sid)

    @always_inline
    def __getitem__(self, sid: Int) raises -> ref[self] Self.S:
        """Read-only view of the value at ``sid``."""
        if sid >= 0:
            var slot = Self._slot(sid)
            if self.fast_sid.unsafe_ptr()[unsafe_offset=slot] == sid:
                return (
                    self.fast.unsafe_ptr()
                    .unsafe_offset(slot)
                    .unsafe_origin_cast[origin_of(self)]()[]
                )
        if self.overflow_count == 0:
            raise Error("StreamSlab: unknown stream id")
        return Pointer(to=self.overflow[sid]).unsafe_origin_cast[
            origin_of(self)
        ]()[]

    @always_inline
    def _flags(self, sid: Int) -> Tuple[Bool, Bool]:
        if sid >= 0:
            var slot = Self._slot(sid)
            if self.fast_sid.unsafe_ptr()[unsafe_offset=slot] == sid:
                ref v = self.fast.unsafe_ptr().unsafe_offset(slot)[]
                return (v.slab_active(), v.slab_ready())
        try:
            if self._in_overflow(sid):
                ref v = self.overflow[sid]
                return (v.slab_active(), v.slab_ready())
        except:
            pass
        return (False, False)

    @always_inline
    def _forget(mut self, sid: Int, was_active: Bool, was_ready: Bool):
        if was_active:
            self.active -= 1
        if was_ready:
            var rp = self.ready.unsafe_ptr()
            var rn = len(self.ready)
            for i in range(rn):
                if rp[unsafe_offset=i] == sid:
                    _ = self.ready.pop(i)
                    break

    @always_inline
    def _remember(mut self, sid: Int, is_active: Bool, is_ready: Bool):
        if is_active:
            self.active += 1
        if is_ready:
            var i = len(self.ready)
            if i == 0 or self.ready.unsafe_ptr()[unsafe_offset=i - 1] <= sid:
                self.ready.append(sid)
                return
            var rp = self.ready.unsafe_ptr()
            while i > 0 and rp[unsafe_offset=i - 1] > sid:
                i -= 1
            self.ready.insert(i, sid)

    @always_inline
    def edit(mut self, sid: Int) raises -> ref[self] Self.S:
        """Mutable reference to the value at ``sid``, edited in place."""
        if self.edit_sid == sid and sid >= 0:
            var slot = Self._slot(sid)
            if self.fast_sid.unsafe_ptr()[unsafe_offset=slot] == sid:
                return (
                    self.fast.unsafe_ptr()
                    .unsafe_offset(slot)
                    .unsafe_origin_cast[origin_of(self)]()[]
                )
        self._settle()
        if sid >= 0:
            var slot = Self._slot(sid)
            if self.fast_sid.unsafe_ptr()[unsafe_offset=slot] == sid:
                var vp = self.fast.unsafe_ptr().unsafe_offset(slot)
                self.edit_sid = sid
                self.edit_active = vp[].slab_active()
                self.edit_ready = vp[].slab_ready()
                return vp.unsafe_origin_cast[origin_of(self)]()[]
        if not self._in_overflow(sid):
            raise Error("StreamSlab: unknown stream id")
        ref ov = self.overflow[sid]
        self.edit_sid = sid
        self.edit_active = ov.slab_active()
        self.edit_ready = ov.slab_ready()
        return Pointer(to=ov).unsafe_origin_cast[origin_of(self)]()[]

    @always_inline
    def try_open_fast(mut self, sid: Int, prune_threshold: Int) -> Int:
        """Claim ``fast[slot]`` in place for a new ``sid`` if empty or prunable.

        Returns the fast slot index (with ``edit_sid = sid`` armed) or ``-1``
        when the caller should fall back to ``_ensure_stream`` + ``_put_stream``.
        """
        if sid < 0 or self.overflow_count > 0:
            return -1
        self._settle()
        var slot = Self._slot(sid)
        var sid_p = self.fast_sid.unsafe_ptr()
        var cur = sid_p[unsafe_offset=slot]
        if cur == -1:
            sid_p[unsafe_offset=slot] = sid
            self.fast_count += 1
            self.edit_sid = sid
            self.edit_active = False
            self.edit_ready = False
            return slot
        if self.fast_count >= prune_threshold:
            ref existing = self.fast.unsafe_ptr().unsafe_offset(slot)[]
            if not existing.slab_active() and not existing.slab_ready():
                sid_p[unsafe_offset=slot] = sid
                self.edit_sid = sid
                self.edit_active = False
                self.edit_ready = False
                return slot
        return -1

    @always_inline
    def _settle(mut self):
        var sid = self.edit_sid
        if sid == -1:
            return
        self.edit_sid = -1
        var now_active: Bool
        var now_ready: Bool
        if sid >= 0:
            var slot = Self._slot(sid)
            if self.fast_sid.unsafe_ptr()[unsafe_offset=slot] == sid:
                ref v = self.fast.unsafe_ptr().unsafe_offset(slot)[]
                now_active = v.slab_active()
                now_ready = v.slab_ready()
            else:
                var now = self._flags(sid)
                now_active = now[0]
                now_ready = now[1]
        else:
            var now = self._flags(sid)
            now_active = now[0]
            now_ready = now[1]
        if now_active != self.edit_active or now_ready != self.edit_ready:
            self._forget(sid, self.edit_active, self.edit_ready)
            self._remember(sid, now_active, now_ready)

    @always_inline
    def __setitem__(mut self, sid: Int, var value: Self.S):
        self._settle()
        if sid >= 0:
            var slot = Self._slot(sid)
            var sid_p = self.fast_sid.unsafe_ptr()
            var cur = sid_p[unsafe_offset=slot]
            if cur == -1 and self.overflow_count == 0:
                sid_p[unsafe_offset=slot] = sid
                self.fast_count += 1
                self._remember(sid, value.slab_active(), value.slab_ready())
                self.fast.unsafe_ptr().unsafe_offset(slot)[] = value^
                return
            if cur == sid:
                var vp = self.fast.unsafe_ptr().unsafe_offset(slot)
                var old_a = vp[].slab_active()
                var old_r = vp[].slab_ready()
                var new_a = value.slab_active()
                var new_r = value.slab_ready()
                if old_a != new_a or old_r != new_r:
                    self._forget(sid, old_a, old_r)
                    self._remember(sid, new_a, new_r)
                self.fast.unsafe_ptr().unsafe_offset(slot)[] = value^
                return
        var prior = self._flags(sid)
        self._forget(sid, prior[0], prior[1])
        self._remember(sid, value.slab_active(), value.slab_ready())
        if not self._in_overflow(sid):
            var slot = Self._slot(sid)
            var sid_p = self.fast_sid.unsafe_ptr()
            if sid >= 0 and sid_p[unsafe_offset=slot] == -1:
                sid_p[unsafe_offset=slot] = sid
                self.fast.unsafe_ptr().unsafe_offset(slot)[] = value^
                self.fast_count += 1
                return
            self.overflow_count += 1
        self.overflow[sid] = value^

    @always_inline
    def pop(mut self, sid: Int) raises -> Self.S:
        """Remove and return the value at ``sid``."""
        self._settle()
        if sid >= 0:
            var slot = Self._slot(sid)
            var sid_p = self.fast_sid.unsafe_ptr()
            if sid_p[unsafe_offset=slot] == sid:
                var v = Self.S()
                swap(v, self.fast.unsafe_ptr().unsafe_offset(slot)[])
                sid_p[unsafe_offset=slot] = -1
                self.fast_count -= 1
                self._forget(sid, v.slab_active(), v.slab_ready())
                return v^
        if self.overflow_count == 0:
            raise Error("StreamSlab: pop on unknown stream id")
        var out = self.overflow.pop(sid)
        self.overflow_count -= 1
        self._forget(sid, out.slab_active(), out.slab_ready())
        return out^

    def get(self, sid: Int) -> Optional[Self.S]:
        """Non-raising read."""
        if self._in_fast(sid):
            return Optional[Self.S](self.fast[Self._slot(sid)].copy())
        if self.overflow_count == 0:
            return Optional[Self.S](None)
        return self.overflow.get(sid)

    @always_inline
    def __len__(self) -> Int:
        return self.fast_count + self.overflow_count

    @always_inline
    def active_count(self) -> Int:
        """Entries whose ``slab_active()`` holds."""
        if self.edit_sid == -1:
            return self.active
        var now = self._flags(self.edit_sid)[0]
        return self.active + Int(now) - Int(self.edit_active)

    @always_inline
    def ready_ids_into(self, mut out: List[Int]):
        """Populate ``out`` with ids whose ``slab_ready()`` holds, ascending."""
        out.clear()
        out.extend(Span[Int, _](self.ready))
        var sid = self.edit_sid
        if sid == -1:
            return
        var now = self._flags(sid)[1]
        if now == self.edit_ready:
            return
        if now:
            var i = len(out)
            if i == 0 or out.unsafe_ptr()[unsafe_offset=i - 1] <= sid:
                out.append(sid)
                return
            var op = out.unsafe_ptr()
            while i > 0 and op[unsafe_offset=i - 1] > sid:
                i -= 1
            out.insert(i, sid)
        else:
            var op = out.unsafe_ptr()
            var on = len(out)
            for i in range(on):
                if op[unsafe_offset=i] == sid:
                    _ = out.pop(i)
                    break

    def ready_ids(self) -> List[Int]:
        """Ids whose ``slab_ready()`` holds, ascending."""
        var out = List[Int]()
        self.ready_ids_into(out)
        return out^

    def ids(self) -> List[Int]:
        """Every id present, in unspecified order."""
        var out = List[Int](capacity=len(self))
        for slot in range(FAST_CAPACITY):
            if self.fast_sid[slot] != -1:
                out.append(self.fast_sid[slot])
        for entry in self.overflow.items():
            out.append(entry.key)
        return out^

    def items(self) -> List[Tuple[Int, Self.S]]:
        """Eager copy of every ``(sid, value)`` pair, in unspecified order."""
        var out = List[Tuple[Int, Self.S]](capacity=len(self))
        for slot in range(FAST_CAPACITY):
            if self.fast_sid[slot] != -1:
                out.append((self.fast_sid[slot], self.fast[slot].copy()))
        for entry in self.overflow.items():
            out.append((entry.key, entry.value.copy()))
        return out^
