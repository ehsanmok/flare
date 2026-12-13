"""Hashed timing wheel for the flare reactor."""

from std.collections import Dict


comptime _WHEEL_SLOTS: Int = 512
comptime _WHEEL_MASK: Int = 511


struct _TimerEntry(Copyable, ImplicitlyCopyable):
    """One timer bookkeeping entry."""

    var id: UInt64
    var fire_at_ms: UInt64
    var token: UInt64
    var active: Bool

    def __init__(
        out self,
        id: UInt64,
        fire_at_ms: UInt64,
        token: UInt64,
        active: Bool,
    ):
        """Construct a timer entry."""
        self.id = id
        self.fire_at_ms = fire_at_ms
        self.token = token
        self.active = active


struct TimerWheel(Movable):
    """Fixed-size hashed timing wheel with an overflow list."""

    var _wheel: List[List[UInt64]]

    var _overflow: List[UInt64]

    var _entries: Dict[UInt64, _TimerEntry]

    var _current_slot: Int

    var _current_tick_ms: UInt64

    var _next_id: UInt64

    var _live: Int

    var _scratch: List[UInt64]

    def __init__(out self, now_ms: UInt64 = 0):
        """Create a wheel anchored at the given monotonic time."""
        self._wheel = List[List[UInt64]]()
        for _ in range(_WHEEL_SLOTS):
            self._wheel.append(List[UInt64]())
        self._overflow = List[UInt64]()
        self._entries = Dict[UInt64, _TimerEntry]()
        self._current_slot = 0
        self._current_tick_ms = now_ms
        self._next_id = 0
        self._live = 0
        self._scratch = List[UInt64]()

    def schedule(mut self, after_ms: Int, token: UInt64) raises -> UInt64:
        """Schedule a timer to fire after ``after_ms`` milliseconds."""
        self._next_id += 1
        var id = self._next_id
        var delay = after_ms if after_ms >= 1 else 1
        var fire_at = self._current_tick_ms + UInt64(delay)
        self._entries[id] = _TimerEntry(id, fire_at, token, True)
        self._live += 1
        if delay < _WHEEL_SLOTS:
            var slot = (self._current_slot + delay) & _WHEEL_MASK
            self._wheel[slot].append(id)
        else:
            if (
                len(self._overflow) > 4096
                and len(self._overflow) > self._live * 2
            ):
                var compacted = List[UInt64](capacity=self._live + 64)
                for i in range(len(self._overflow)):
                    var oid = self._overflow[i]
                    if oid in self._entries:
                        compacted.append(oid)
                self._overflow = compacted^
            self._overflow.append(id)
        return id

    def cancel(mut self, id: UInt64) raises -> Bool:
        """Cancel a previously-scheduled timer."""
        if id in self._entries:
            var e = self._entries.pop(id)
            if e.active:
                self._live -= 1
                return True
        return False

    def advance(
        mut self, now_ms: UInt64, mut fired: List[UInt64]
    ) raises -> None:
        """Advance the wheel to ``now_ms``, appending fired tokens to ``fired``.
        """
        if now_ms <= self._current_tick_ms:
            return
        if self._live == 0 and len(self._entries) == 0:
            var delta = Int(now_ms - self._current_tick_ms)
            self._current_tick_ms = now_ms
            self._current_slot = (self._current_slot + delta) & _WHEEL_MASK
            return
        if now_ms - self._current_tick_ms > UInt64(_WHEEL_SLOTS):
            self._jump(now_ms, fired)
            return
        while self._current_tick_ms < now_ms:
            self._current_tick_ms += 1
            self._current_slot = (self._current_slot + 1) & _WHEEL_MASK

            if len(self._wheel[self._current_slot]) > 0:
                self._scratch.clear()
                swap(self._scratch, self._wheel[self._current_slot])
                for i in range(len(self._scratch)):
                    var eid = self._scratch[i]
                    if eid in self._entries:
                        var entry = self._entries[eid]
                        if entry.active:
                            fired.append(entry.token)
                            self._live -= 1
                        _ = self._entries.pop(eid)
                self._scratch.clear()

            if self._current_slot == 0 and len(self._overflow) > 0:
                var new_overflow = List[UInt64]()
                for i in range(len(self._overflow)):
                    var eid = self._overflow[i]
                    if eid not in self._entries:
                        continue  # already removed
                    var entry = self._entries[eid]
                    if not entry.active:
                        _ = self._entries.pop(eid)
                        continue
                    if entry.fire_at_ms <= self._current_tick_ms:
                        fired.append(entry.token)
                        self._live -= 1
                        _ = self._entries.pop(eid)
                    elif entry.fire_at_ms - self._current_tick_ms < UInt64(
                        _WHEEL_SLOTS
                    ):
                        var dt = Int(entry.fire_at_ms - self._current_tick_ms)
                        var target = (self._current_slot + dt) & _WHEEL_MASK
                        self._wheel[target].append(eid)
                    else:
                        new_overflow.append(eid)
                self._overflow = new_overflow^

    def _jump(mut self, now_ms: UInt64, mut fired: List[UInt64]) raises:
        """Move the clock straight to ``now_ms``: fire what is due, then re-bucket every live timer against the new tick.
        """
        var ids = List[UInt64]()
        for d in range(1, _WHEEL_SLOTS + 1):
            var slot = (self._current_slot + d) & _WHEEL_MASK
            if len(self._wheel[slot]) > 0:
                for i in range(len(self._wheel[slot])):
                    ids.append(self._wheel[slot][i])
                self._wheel[slot].clear()
        for i in range(len(self._overflow)):
            ids.append(self._overflow[i])
        self._overflow.clear()
        self._current_tick_ms = now_ms
        var later = List[UInt64]()
        for i in range(len(ids)):
            var eid = ids[i]
            if eid not in self._entries:
                continue
            var entry = self._entries[eid]
            if not entry.active:
                _ = self._entries.pop(eid)
            elif entry.fire_at_ms <= now_ms:
                fired.append(entry.token)
                self._live -= 1
                _ = self._entries.pop(eid)
            else:
                later.append(eid)
        for i in range(len(later)):
            var eid = later[i]
            var dt = self._entries[eid].fire_at_ms - now_ms
            if dt < UInt64(_WHEEL_SLOTS):
                var target = (self._current_slot + Int(dt)) & _WHEEL_MASK
                self._wheel[target].append(eid)
            else:
                self._overflow.append(eid)

    def now_ms(self) -> UInt64:
        """Return the current tick time tracked by the wheel."""
        return self._current_tick_ms

    def active_count(self) raises -> Int:
        """Return the number of scheduled-and-not-yet-cancelled timers."""
        return self._live

    def next_fire_ms(self) -> UInt64:
        """Absolute time of the soonest scheduled fire, or ``now_ms`` + 2^32 if no timers are scheduled.
        """
        if self._live == 0 and len(self._entries) == 0:
            return self._current_tick_ms + UInt64(0xFFFFFFFF)
        var limit = _WHEEL_SLOTS
        if len(self._overflow) > 0:
            limit = _WHEEL_SLOTS - self._current_slot
        for d in range(1, limit + 1):
            var slot = (self._current_slot + d) & _WHEEL_MASK
            if len(self._wheel[slot]) > 0:
                return self._current_tick_ms + UInt64(d)
        # Nothing in the wheel up to ``limit``; any overflow entry can
        # first fire at the slot-0 boundary, ``limit`` ticks away.
        if len(self._overflow) > 0:
            return self._current_tick_ms + UInt64(limit)
        return self._current_tick_ms + UInt64(0xFFFFFFFF)
