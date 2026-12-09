/-!
# Idle deadline of a keep-alive connection (http/_reactor/idle_deadline.mojo)

A busy keep-alive connection moves its idle deadline on every request. The
reactor used to follow it by cancelling the connection's wheel timer and
scheduling a new one each time. `IdleDeadline` keeps the deadline next to
the fire time of the timer that is already armed, and the reactor touches
the wheel only when it has to: when no timer is tracked, when the deadline
moves *before* the armed timer, and when the armed timer fires ahead of the
deadline (it is then armed again for exactly the remainder).

What must not change is when a connection is closed for being idle. The
theorems below say so per operation, and `Coupled` / `fire_agrees` say it for
a whole run against a caller that re-arms on every step.

Theorems:
* `extend_ok`, `onFire_ok`, `settle_ok`: what every operation guarantees.
* `wf_extend`, `wf_clear`, `wf_onFire`, `wf_settle`: a tracked timer is
  never due after the deadline.
* `coupled_step`, `fire_agrees`, `timer_not_late`: next to an eager caller
  on the same events, the lazy caller always holds a timer when the eager
  one does, never one due later, and a fire of it reports the connection
  expired exactly when the eager timer is due; otherwise the timer it arms
  is the eager timer.

Times are naturals: the Mojo fields are `UInt64` milliseconds of a monotonic
clock, which does not wrap.
-/
namespace Flare.Kernels.IdleDeadline

/-- mirrors flare/http/_reactor/idle_deadline.mojo#IdleDeadline sha=7503db3f3ef5 at=fa35843f -/
structure St where
  /-- when the connection becomes idle-expired -/
  deadline : Nat
  /-- fire time of the armed timer, 0 when none is tracked -/
  armed : Nat
  deriving DecidableEq, Repr

/-- mirrors flare/http/_reactor/idle_deadline.mojo#IdleDeadline.__init__ sha=85166fb4e2ba at=fa35843f -/
def St.init : St := ⟨0, 0⟩

/-- mirrors flare/http/_reactor/idle_deadline.mojo#IdleDeadline.extend sha=a8ef93db80b9 at=fa35843f -/
def St.extend (s : St) (now ms : Nat) : St × Bool :=
  if s.armed ≠ 0 ∧ s.armed ≤ now + ms then (⟨now + ms, s.armed⟩, false)
  else (⟨now + ms, now + ms⟩, true)

/-- mirrors flare/http/_reactor/idle_deadline.mojo#IdleDeadline.clear sha=6fcc2f25ff79 at=fa35843f -/
def St.clear (_ : St) : St := ⟨0, 0⟩

/-- mirrors flare/http/_reactor/idle_deadline.mojo#IdleDeadline.on_fire sha=d561cdb16ce5 at=fa35843f -/
def St.onFire (s : St) (now : Nat) : St × Nat :=
  if s.armed ≠ 0 ∧ now < s.deadline then (⟨s.deadline, s.deadline⟩, s.deadline - now)
  else (⟨s.deadline, 0⟩, 0)

/-- mirrors flare/http/_reactor/idle_deadline.mojo#IdleDeadline.settle sha=23880de4d0e0 at=fa35843f -/
def St.settle (s : St) (now : Nat) : St × Nat :=
  (⟨0, 0⟩,
    if s.armed ≠ 0 ∧ s.armed < s.deadline then (if now < s.deadline then s.deadline - now else 1)
    else 0)

/-! ## What each operation guarantees

The claims are the theorem statements, written from what the reactor needs
of each operation. -/

/-- A tracked timer is never due after the deadline. -/
structure WF (s : St) : Prop where
  le : s.armed = 0 ∨ s.armed ≤ s.deadline

theorem wf_init : WF St.init := ⟨.inl rfl⟩

/-- A step that gives the connection `ms` more milliseconds at `now`: the
deadline becomes `now + ms`. The caller is told to keep its timer only when
one is tracked and it is due at or before the new deadline; when told to
replace it, the replacement (due in `ms`) is what is tracked. -/
theorem extend_ok (s : St) (now ms : Nat) :
    (s.extend now ms).1.deadline = now + ms ∧
    ((s.extend now ms).2 = false →
      s.armed ≠ 0 ∧ s.armed ≤ now + ms ∧ (s.extend now ms).1.armed = s.armed) ∧
    ((s.extend now ms).2 = true → (s.extend now ms).1.armed = now + ms) := by
  unfold St.extend
  by_cases h : s.armed ≠ 0 ∧ s.armed ≤ now + ms
  · rw [if_pos h]; exact ⟨rfl, fun _ => ⟨h.1, h.2, rfl⟩, fun h' => (by cases h')⟩
  · rw [if_neg h]; exact ⟨rfl, fun h' => (by cases h'), fun _ => rfl⟩

theorem wf_extend (s : St) (now ms : Nat) : WF (s.extend now ms).1 := by
  refine ⟨?_⟩
  unfold St.extend
  by_cases h : s.armed ≠ 0 ∧ s.armed ≤ now + ms
  · rw [if_pos h]; exact .inr h.2
  · rw [if_neg h]; exact .inr (Nat.le_refl _)

theorem wf_clear (s : St) : WF s.clear := ⟨.inl rfl⟩

/-- The caller's timer fired at `now`. The connection is reported expired
(remainder 0) only when the deadline has passed or no timer was tracked (the
caller's timer was exact); then nothing is tracked any more. Otherwise the
remainder is exactly the time left to the deadline, and the timer the caller
arms for it, due on the deadline, is what is tracked. The deadline itself
never moves. -/
theorem onFire_ok (s : St) (now : Nat) :
    (s.onFire now).1.deadline = s.deadline ∧
    ((s.onFire now).2 = 0 → (s.armed = 0 ∨ s.deadline ≤ now) ∧ (s.onFire now).1.armed = 0) ∧
    (0 < (s.onFire now).2 →
      s.armed ≠ 0 ∧ now + (s.onFire now).2 = s.deadline ∧ (s.onFire now).1.armed = s.deadline) := by
  unfold St.onFire
  by_cases h : s.armed ≠ 0 ∧ now < s.deadline
  · rw [if_pos h]
    refine ⟨rfl, fun h0 => ?_, fun _ => ⟨h.1, ?_, rfl⟩⟩
    · have h0' : s.deadline - now = 0 := h0
      omega
    · show now + (s.deadline - now) = s.deadline
      omega
  · rw [if_neg h]
    refine ⟨rfl, fun _ => ⟨?_, rfl⟩, fun h0 => absurd h0 (Nat.lt_irrefl 0)⟩
    by_cases ha : s.armed = 0
    · exact .inl ha
    · exact .inr (Nat.le_of_not_lt (fun hlt => h ⟨ha, hlt⟩))

theorem wf_onFire (s : St) (now : Nat) : WF (s.onFire now).1 := by
  refine ⟨?_⟩
  unfold St.onFire
  by_cases h : s.armed ≠ 0 ∧ now < s.deadline
  · rw [if_pos h]; exact .inr (Nat.le_refl _)
  · rw [if_neg h]; exact .inl rfl

/-- Handing the timer to code that expects it exact: nothing is tracked
afterwards; the caller is told to replace its timer exactly when the tracked
one is due before the deadline, with one due on the deadline (or on the next
tick when the deadline has already passed). -/
theorem settle_ok (s : St) (now : Nat) :
    (s.settle now).1 = St.init ∧
    (0 < (s.settle now).2 ↔ s.armed ≠ 0 ∧ s.armed < s.deadline) ∧
    (0 < (s.settle now).2 → now < s.deadline → now + (s.settle now).2 = s.deadline) := by
  unfold St.settle
  by_cases hc : s.armed ≠ 0 ∧ s.armed < s.deadline
  · by_cases hlt : now < s.deadline
    · rw [if_pos hc, if_pos hlt]
      exact ⟨rfl, ⟨fun _ => hc, fun _ => by show 0 < s.deadline - now; omega⟩,
        fun _ _ => by show now + (s.deadline - now) = s.deadline; omega⟩
    · rw [if_pos hc, if_neg hlt]
      exact ⟨rfl, ⟨fun _ => hc, fun _ => Nat.one_pos⟩, fun _ h => absurd h hlt⟩
  · rw [if_neg hc]
    exact ⟨rfl, ⟨fun h => absurd h (Nat.lt_irrefl 0), fun h => absurd h hc⟩,
      fun h => absurd h (Nat.lt_irrefl 0)⟩

theorem wf_settle (s : St) (now : Nat) : WF (s.settle now).1 := ⟨.inl rfl⟩

/-- An early fire's remainder is positive, so the caller's new timer is due
strictly after `now`. -/
theorem onFire_pos_iff (s : St) (now : Nat) :
    0 < (s.onFire now).2 ↔ s.armed ≠ 0 ∧ now < s.deadline := by
  unfold St.onFire
  by_cases h : s.armed ≠ 0 ∧ now < s.deadline
  · rw [if_pos h]
    exact ⟨fun _ => h, fun _ => by show 0 < s.deadline - now; omega⟩
  · rw [if_neg h]
    exact ⟨fun h0 => absurd h0 (Nat.lt_irrefl 0), fun h' => absurd h' h⟩

/-! ## Against a caller that re-arms on every step

`Sys` is the kernel, the fire time of the one timer its caller holds, and
the timer an eager caller (cancel and schedule on every step) would hold on
the same events, which is always due on the deadline. -/

structure Sys where
  s : St
  timer : Option Nat
  eager : Option Nat
  deriving DecidableEq, Repr

inductive Ev where
  /-- a step with a positive idle timeout -/
  | extend (ms : Nat)
  /-- a step that clears the idle timer -/
  | clear
  /-- the caller's timer fires -/
  | fire
  deriving DecidableEq, Repr

/-- One event at time `now`; the Boolean says the lazy caller found the
connection idle-expired. -/
def sysStep (now : Nat) (y : Sys) : Ev → Sys × Bool
  | .extend ms =>
    let r := y.s.extend now ms
    (⟨r.1, if r.2 then some (now + ms) else y.timer, some (now + ms)⟩, false)
  | .clear => (⟨y.s.clear, none, none⟩, false)
  | .fire =>
    let r := y.s.onFire now
    if 0 < r.2 then (⟨r.1, some (now + r.2), y.eager⟩, false)
    else (⟨r.1, none, none⟩, true)

/-- The lazy caller holds a timer exactly when the eager one does (`both`);
without one it tracks nothing (`idle`); with one, it is the tracked timer,
and it is due no later than the eager timer, which is due on the deadline
(`held`). -/
structure Coupled (y : Sys) : Prop where
  both : y.timer = none ↔ y.eager = none
  idle : y.timer = none → y.s.armed = 0
  held : ∀ a d, y.timer = some a → y.eager = some d →
    a ≠ 0 ∧ y.s.armed = a ∧ y.s.deadline = d ∧ a ≤ d

theorem coupled_init : Coupled ⟨St.init, none, none⟩ :=
  ⟨Iff.rfl, fun _ => rfl, fun _ _ h => by cases h⟩

/-- `Coupled` is preserved by every event the reactor produces: a step with
a positive timeout, a clear, and a fire of a timer that is due. -/
theorem coupled_step (now : Nat) (y : Sys) (e : Ev) (h : Coupled y)
    (hms : ∀ ms, e = .extend ms → 0 < ms)
    (hfire : e = .fire → ∃ a, y.timer = some a ∧ a ≤ now) :
    Coupled (sysStep now y e).1 := by
  obtain ⟨s, timer, eager⟩ := y
  cases e with
  | extend ms =>
    have hpos : 0 < ms := hms ms rfl
    have hx := extend_ok s now ms
    show Coupled ⟨(s.extend now ms).1,
      if (s.extend now ms).2 = true then some (now + ms) else timer, some (now + ms)⟩
    cases hb : (s.extend now ms).2 with
    | true =>
      have ha := hx.2.2 hb
      rw [if_pos rfl]
      refine ⟨⟨fun h' => (by cases h'), fun h' => (by cases h')⟩, fun h' => (by cases h'), ?_⟩
      intro a d h1 h2
      cases h1; cases h2
      exact ⟨by omega, ha, hx.1, Nat.le_refl _⟩
    | false =>
      obtain ⟨hne, hle, hkeep⟩ := hx.2.1 hb
      rw [if_neg (by simp)]
      cases timer with
      | none => exact absurd (h.idle rfl) hne
      | some a =>
        refine ⟨⟨fun h' => (by cases h'), fun h' => (by cases h')⟩, fun h' => (by cases h'), ?_⟩
        intro a' d h1 h2
        cases h1; cases h2
        cases eager with
        | none => exact absurd (h.both.2 rfl) (by simp)
        | some d0 =>
          obtain ⟨ha, hs, _, _⟩ := h.held a d0 rfl rfl
          have hs' : s.armed = a := hs
          exact ⟨ha, hkeep.trans hs', hx.1, by omega⟩
  | clear => exact ⟨Iff.rfl, fun _ => rfl, fun _ _ h' => (by cases h')⟩
  | fire =>
    obtain ⟨a, hta, _⟩ := hfire rfl
    have hta' : timer = some a := hta
    subst hta'
    cases eager with
    | none => exact absurd (h.both.2 rfl) (by simp)
    | some d =>
      obtain ⟨ha, hs, hd, _⟩ := h.held a d rfl rfl
      have hs' : s.armed = a := hs
      have hd' : s.deadline = d := hd
      have hf := onFire_ok s now
      show Coupled (if 0 < (s.onFire now).2 then
        ((⟨(s.onFire now).1, some (now + (s.onFire now).2), some d⟩ : Sys), false)
        else (⟨(s.onFire now).1, none, none⟩, true)).1
      by_cases hp : 0 < (s.onFire now).2
      · rw [if_pos hp]
        obtain ⟨_, hrem, harm⟩ := hf.2.2 hp
        refine ⟨⟨fun h' => (by cases h'), fun h' => (by cases h')⟩, fun h' => (by cases h'), ?_⟩
        intro a' d' h1 h2
        cases h1; cases h2
        have hdl := hf.1
        exact ⟨by omega, show (s.onFire now).1.armed = now + (s.onFire now).2 by omega,
          show (s.onFire now).1.deadline = d by omega, by omega⟩
      · rw [if_neg hp]
        exact ⟨Iff.rfl, fun _ => (hf.2.1 (by omega)).2, fun _ _ h' => (by cases h')⟩

/-- **A fire expires the connection exactly when the eager timer is due**,
and otherwise arms the eager timer itself. -/
theorem fire_agrees (now : Nat) (y : Sys) (h : Coupled y)
    (he : ∃ a, y.timer = some a ∧ a ≤ now) :
    ∃ d, y.eager = some d ∧ ((sysStep now y .fire).2 = true ↔ d ≤ now) ∧
      ((sysStep now y .fire).2 = false → (sysStep now y .fire).1.timer = some d) := by
  obtain ⟨s, timer, eager⟩ := y
  obtain ⟨a, hta, _⟩ := he
  have hta' : timer = some a := hta
  subst hta'
  cases eager with
  | none => exact absurd (h.both.2 rfl) (by simp)
  | some d =>
    obtain ⟨ha, hs, hd, _⟩ := h.held a d rfl rfl
    have hs' : s.armed = a := hs
    have hd' : s.deadline = d := hd
    refine ⟨d, rfl, ?_⟩
    show ((if 0 < (s.onFire now).2 then
        ((⟨(s.onFire now).1, some (now + (s.onFire now).2), some d⟩ : Sys), false)
        else (⟨(s.onFire now).1, none, none⟩, true)).2 = true ↔ d ≤ now) ∧
      ((if 0 < (s.onFire now).2 then
        ((⟨(s.onFire now).1, some (now + (s.onFire now).2), some d⟩ : Sys), false)
        else (⟨(s.onFire now).1, none, none⟩, true)).2 = false →
       (if 0 < (s.onFire now).2 then
        ((⟨(s.onFire now).1, some (now + (s.onFire now).2), some d⟩ : Sys), false)
        else (⟨(s.onFire now).1, none, none⟩, true)).1.timer = some d)
    by_cases hp : 0 < (s.onFire now).2
    · rw [if_pos hp]
      have hlt := ((onFire_pos_iff s now).1 hp).2
      have hrem := ((onFire_ok s now).2.2 hp).2.1
      refine ⟨⟨fun h' => (by cases h'), fun h' => (by omega)⟩, fun _ => ?_⟩
      show some (now + (s.onFire now).2) = some d
      rw [hrem, hd']
    · rw [if_neg hp]
      have hn := mt (onFire_pos_iff s now).2 hp
      refine ⟨⟨fun _ => ?_, fun _ => rfl⟩, fun h' => (by cases h')⟩
      exact Nat.le_of_not_lt (fun hlt => hn ⟨by omega, by omega⟩)

/-- **The lazy timer is never late**: whenever the eager timer is due, so is
the lazy one. -/
theorem timer_not_late (now : Nat) (y : Sys) (h : Coupled y) (d : Nat)
    (hd : y.eager = some d) (hdue : d ≤ now) : ∃ a, y.timer = some a ∧ a ≤ now := by
  cases ht : y.timer with
  | none => rw [h.both.1 ht] at hd; cases hd
  | some a => exact ⟨a, rfl, Nat.le_trans (h.held a d ht hd).2.2.2 hdue⟩

end Flare.Kernels.IdleDeadline
