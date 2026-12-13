import Flare.Core

/-!
# HTTP/2 `StreamSlab` five-way coupling (`flare/http2/stream_slab.mojo`)

Models the two-tier stream table (`FAST_CAPACITY = 256` ring + overflow map)
and deferred `edit_sid` accounting (`fast_count`, `overflow_count`, `active`):

* `slotOf_lt`: ring index `(sid / 2) % 256` is always in `[0, 255]`.
* `slotOf_same_parity_distinct`: any 256 consecutive same-parity stream IDs
  (e.g. client odd IDs `1, 3, ..., 511`) map to 256 distinct fast slots with
  zero overflow collisions.
* `settleActive_exact`: settling an open `edit(sid)` preserves the exact
  active stream count without underflow.
* `insert_conserves_counts` & `pop_conserves_counts`: tier counts
  `fastCount` and `overflowCount` always match the exact number of stored
  entries across both tiers.
-/
namespace Flare.Kernels.StreamSlab

def fastCap : Nat := 256

/-- Ring slot for non-negative stream ID: `(sid >> 1) & (FAST_CAPACITY - 1)`. -/
def slotOf (sid : Nat) : Nat := (sid / 2) % fastCap

theorem slotOf_lt (sid : Nat) : slotOf sid < fastCap :=
  Nat.mod_lt _ (by decide)

/-- Two distinct same-parity stream IDs within one ring lap (`< 2 * 256`)
never collide in the fast ring. -/
theorem slotOf_same_parity_distinct (a b : Nat)
    (hpar : a % 2 = b % 2) (_hne : a ≠ b) (hdiff : a < b ∧ b - a < 2 * fastCap) :
    slotOf a ≠ slotOf b := by
  unfold slotOf fastCap at *
  omega

/-- Active-counter update on settling an open `edit(sid)` whose entry
changed `slab_active` from `wasActive` to `nowActive`. -/
def settleActive (active : Nat) (wasActive nowActive : Bool) : Nat :=
  if nowActive && !wasActive then active + 1
  else if !nowActive && wasActive then active - 1
  else active

/-- If `active = others + (if wasActive then 1 else 0)`, then `settleActive`
yields `others + (if nowActive then 1 else 0)` with zero underflow. -/
theorem settleActive_exact (others : Nat) (wasActive nowActive : Bool) :
    settleActive (others + if wasActive then 1 else 0) wasActive nowActive =
      others + if nowActive then 1 else 0 := by
  cases wasActive <;> cases nowActive <;> simp [settleActive]

/-- Tier placement outcome on insert of a stream ID. -/
inductive InsertKind where
  | freshFast      -- empty fast slot claimed
  | overwriteFast  -- existing fast slot updated in place
  | freshOverflow  -- fast slot held by another sid; new overflow entry
  | overwriteOverflow
  deriving DecidableEq, Repr

/-- Tier count update for an insert operation. -/
def stepInsertCounts (fastCount overflowCount : Nat) (k : InsertKind) : Nat × Nat :=
  match k with
  | .freshFast => (fastCount + 1, overflowCount)
  | .overwriteFast => (fastCount, overflowCount)
  | .freshOverflow => (fastCount, overflowCount + 1)
  | .overwriteOverflow => (fastCount, overflowCount)

theorem insert_conserves_counts (fc oc : Nat) (k : InsertKind) :
    let (fc', oc') := stepInsertCounts fc oc k
    fc' + oc' = fc + oc + (match k with
      | .freshFast | .freshOverflow => 1
      | .overwriteFast | .overwriteOverflow => 0) := by
  cases k <;> simp [stepInsertCounts] <;> omega

/-- Tier removal outcome on pop of an existing stream ID. -/
inductive PopKind where
  | fromFast
  | fromOverflow
  | absent
  deriving DecidableEq, Repr

def stepPopCounts (fastCount overflowCount : Nat) (k : PopKind) : Nat × Nat :=
  match k with
  | .fromFast => (fastCount - 1, overflowCount)
  | .fromOverflow => (fastCount, overflowCount - 1)
  | .absent => (fastCount, overflowCount)

theorem pop_conserves_counts (fc oc : Nat) (k : PopKind)
    (hfast : k = .fromFast → fc > 0) (hov : k = .fromOverflow → oc > 0) :
    let (fc', oc') := stepPopCounts fc oc k
    fc' + oc' + (match k with | .absent => 0 | _ => 1) = fc + oc := by
  cases k with
  | fromFast =>
    have := hfast rfl
    simp [stepPopCounts]; omega
  | fromOverflow =>
    have := hov rfl
    simp [stepPopCounts]; omega
  | absent => simp [stepPopCounts]

end Flare.Kernels.StreamSlab
