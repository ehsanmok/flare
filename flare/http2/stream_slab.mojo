"""HTTP/2 per-connection stream slab.

The per-connection :class:`flare.http2.state.Connection` keeps a
table of every open / half-closed / recently-closed stream so the
state machine can resolve incoming frames against the right stream
in O(1). Stream IDs only increase and are never reused on a
connection (RFC 9113 §5.1.1), but the ids present at any instant
span a narrow recent window: ``SETTINGS_MAX_CONCURRENT_STREAMS`` is
typically 100 and closed streams are pruned once the table grows.

## Design

``StreamSlab`` is a two-tier container parametric over the stream
value type ``S``. The slab is defined in this leaf module so the
state machine module can depend on the slab without forcing the
slab to know the concrete ``Stream`` shape (which would create a
``state <-> stream_slab`` cycle).

The fast tier is a ring of ``FAST_CAPACITY`` slots. An id maps to
slot ``(sid >> 1) & (FAST_CAPACITY - 1)`` (halving first, so the
single parity a server or a client opens uses every slot), and
each slot records the id that owns it. A slot is read only when
its owner tag equals the requested id, so a reused slot never
returns another stream's state. As old streams are popped their
slots free up for the ids one lap later, so a long-lived
connection stays on the array path for its whole life.

An id whose slot is held by a different id, or a negative id,
goes to an overflow ``Dict[Int, S]`` with the same semantics. An
id never moves between tiers while present, and the overflow Dict
is consulted only while it holds entries, so the steady state
never hashes.

## API

Drop-in replacement for ``Dict[Int, S]`` at every call site in
:mod:`flare.http2.state` and the surrounding ``server`` /
``client`` modules. Specifically:

- ``slab[sid]`` -- read-only view of the value at ``sid``. Raises
  if absent (matches ``Dict.__getitem__``).
- ``slab[sid] = value`` -- insert or overwrite.
- ``slab.edit(sid)`` -- mutable reference to the value at ``sid``,
  edited in place. Raises if absent. The active count and ready list
  follow the edit: the next ``edit``, ``slab[sid] = v`` or ``pop``
  settles it, and ``active_count`` / ``ready_ids`` account for an
  edit still open.
- ``sid in slab`` -- O(1) membership check.
- ``slab.get(sid)`` -> ``Optional[S]`` -- non-raising read.
- ``len(slab)`` -- total count across both tiers.
- ``slab.ids()`` / ``slab.items()`` -- eager copies for callers
  that scan the table; the order is unspecified.
"""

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
    """Stream table parametric over the value type ``S``.

    Owns every per-stream ``S`` value the HTTP/2 connection has
    open. See module docstring for the design rationale.
    """

    var fast: List[Self.S]
    """``FAST_CAPACITY`` ring slots, indexed by :meth:`_slot`. An
    empty slot holds ``S()``; :attr:`fast_sid` says which are in
    use. Plain values rather than ``Optional[S]``: assigning an
    ``Optional`` of a large struct costs more than a Dict insert.
    Allocated once at construction; never resized."""

    var fast_sid: List[Int]
    """Owner id of each slot in :attr:`fast`, ``-1`` exactly when
    the slot is empty."""

    var fast_count: Int
    """Number of occupied slots in :attr:`fast`. Maintained on
    every write so :meth:`__len__` is O(1)."""

    var overflow: Dict[Int, Self.S]
    """Ids whose slot was held by another id when they were
    inserted, plus negative ids. Empty on most connections."""

    var overflow_count: Int
    """Count of entries in :attr:`overflow`. Lets lookups skip the
    Dict entirely while it is empty."""
    var active: Int
    """Entries whose ``slab_active()`` holds, kept exact by every write."""
    var ready: List[Int]
    """Ids whose ``slab_ready()`` holds, ascending. Like :attr:`active`,
    it leaves out the effect of an edit not yet settled."""
    var edit_sid: Int
    """Id handed out by the last :meth:`edit` and not yet settled,
    ``-1`` when none is open."""
    var edit_active: Bool
    """``slab_active()`` of the edited entry when the edit began."""
    var edit_ready: Bool
    """``slab_ready()`` of the edited entry when the edit began."""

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
        return sid >= 0 and self.fast_sid[Self._slot(sid)] == sid

    @always_inline
    def _in_overflow(self, sid: Int) -> Bool:
        return self.overflow_count > 0 and sid in self.overflow

    def __contains__(self, sid: Int) -> Bool:
        return self._in_fast(sid) or self._in_overflow(sid)

    def __getitem__(self, sid: Int) raises -> ref[self] Self.S:
        """Read-only view of the value at ``sid``.

        Raises if ``sid`` is not present, matching
        ``Dict.__getitem__`` semantics so existing call sites
        that gate on a prior ``sid in slab`` check don't change.
        Writes go through :meth:`edit`, ``__setitem__`` or ``pop`` so
        the tracked count and ready list stay exact.
        """
        # Both tiers are fields of ``self``, and any write needs ``mut
        # self``, so tying the view to ``self`` is what keeps it valid.
        if self._in_fast(sid):
            return Pointer(to=self.fast[Self._slot(sid)]).unsafe_origin_cast[
                origin_of(self)
            ]()[]
        if self.overflow_count == 0:
            raise Error("StreamSlab: unknown stream id")
        return Pointer(to=self.overflow[sid]).unsafe_origin_cast[
            origin_of(self)
        ]()[]

    def _flags(self, sid: Int) -> Tuple[Bool, Bool]:
        """``(active, ready)`` of the entry at ``sid``, read in place."""
        if self._in_fast(sid):
            ref v = self.fast[Self._slot(sid)]
            return (v.slab_active(), v.slab_ready())
        try:
            if self._in_overflow(sid):
                ref v = self.overflow[sid]
                return (v.slab_active(), v.slab_ready())
        except:
            pass
        return (False, False)

    def _forget(mut self, sid: Int, was_active: Bool, was_ready: Bool):
        if was_active:
            self.active -= 1
        if was_ready:
            for i in range(len(self.ready)):
                if self.ready[i] == sid:
                    _ = self.ready.pop(i)
                    break

    def _remember(mut self, sid: Int, is_active: Bool, is_ready: Bool):
        if is_active:
            self.active += 1
        if is_ready:
            var i = len(self.ready)
            while i > 0 and self.ready[i - 1] > sid:
                i -= 1
            self.ready.insert(i, sid)

    def edit(mut self, sid: Int) raises -> ref[self] Self.S:
        """Mutable reference to the value at ``sid``, edited in place.

        Raises if ``sid`` is absent. Replaces the copy and write-back of
        ``v = slab[sid].copy(); ...; slab[sid] = v^``. The entry's
        active and ready flags are re-read when the edit settles, at
        the next ``edit``, ``__setitem__`` or ``pop``. Until then
        :meth:`active_count` and :meth:`ready_ids` apply the pending
        difference, so both stay exact without a closing call.

        The reference is valid until the next slab call: a ``pop`` or
        an insert can free or move the entry, and the compiler does not
        reject a use after one, so keep each edit straight-line.
        """
        # shortcut: the reference's validity is by convention, as for
        # ``__getitem__``; switch to an update that takes a closure if an
        # edit ever needs a scope that is not straight-line.
        self._settle()
        if not self.__contains__(sid):
            raise Error("StreamSlab: unknown stream id")
        var flags = self._flags(sid)
        self.edit_sid = sid
        self.edit_active = flags[0]
        self.edit_ready = flags[1]
        if self._in_fast(sid):
            return Pointer(to=self.fast[Self._slot(sid)]).unsafe_origin_cast[
                origin_of(self)
            ]()[]
        return Pointer(to=self.overflow[sid]).unsafe_origin_cast[
            origin_of(self)
        ]()[]

    def _settle(mut self):
        """Fold the open edit's flag change into the tracked summaries."""
        var sid = self.edit_sid
        if sid == -1:
            return
        self.edit_sid = -1
        var now = self._flags(sid)
        if now[0] != self.edit_active or now[1] != self.edit_ready:
            self._forget(sid, self.edit_active, self.edit_ready)
            self._remember(sid, now[0], now[1])

    def __setitem__(mut self, sid: Int, var value: Self.S):
        self._settle()
        var prior = self._flags(sid)
        self._forget(sid, prior[0], prior[1])
        self._remember(sid, value.slab_active(), value.slab_ready())
        if self._in_fast(sid):
            self.fast[Self._slot(sid)] = value^
            return
        # An id already in the overflow tier stays there even if its
        # slot has since freed, so it is never present in both tiers.
        if not self._in_overflow(sid):
            var slot = Self._slot(sid)
            if sid >= 0 and self.fast_sid[slot] == -1:
                self.fast_sid[slot] = sid
                self.fast[slot] = value^
                self.fast_count += 1
                return
            self.overflow_count += 1
        self.overflow[sid] = value^

    def pop(mut self, sid: Int) raises -> Self.S:
        """Remove and return the value at ``sid``.

        Raises if absent, matching ``Dict.pop`` semantics. The
        slot is reset to ``S()`` and its owner tag cleared, so the
        id is gone and nothing of the old value stays in the slot.
        """
        self._settle()
        if self._in_fast(sid):
            var slot = Self._slot(sid)
            var v = Self.S()
            swap(v, self.fast[slot])
            self.fast_sid[slot] = -1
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
        """Non-raising read.

        Returns ``None`` if absent. The caller does its own
        copy; we return ``Optional[Self.S]`` so the slab keeps
        ownership of the slot.
        """
        if self._in_fast(sid):
            return Optional[Self.S](self.fast[Self._slot(sid)].copy())
        if self.overflow_count == 0:
            return Optional[Self.S](None)
        return self.overflow.get(sid)

    def __len__(self) -> Int:
        return self.fast_count + self.overflow_count

    def active_count(self) -> Int:
        """Entries whose ``slab_active()`` holds."""
        if self.edit_sid == -1:
            return self.active
        var now = self._flags(self.edit_sid)[0]
        return self.active + Int(now) - Int(self.edit_active)

    def ready_ids(self) -> List[Int]:
        """Ids whose ``slab_ready()`` holds, ascending."""
        var out = self.ready.copy()
        var sid = self.edit_sid
        if sid == -1:
            return out^
        var now = self._flags(sid)[1]
        if now == self.edit_ready:
            return out^
        if now:
            var i = len(out)
            while i > 0 and out[i - 1] > sid:
                i -= 1
            out.insert(i, sid)
        else:
            for i in range(len(out)):
                if out[i] == sid:
                    _ = out.pop(i)
                    break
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
        """Eager copy of every ``(sid, value)`` pair, in unspecified
        order."""
        var out = List[Tuple[Int, Self.S]](capacity=len(self))
        for slot in range(FAST_CAPACITY):
            if self.fast_sid[slot] != -1:
                out.append((self.fast_sid[slot], self.fast[slot].copy()))
        for entry in self.overflow.items():
            out.append((entry.key, entry.value.copy()))
        return out^
