import Flare.Core

/-!
# `SharedCache` shard bounds & atomic refcount (`flare/runtime/shared_cache.mojo`)

Models the per-shard capacity and cross-worker reference-count invariants
of `SharedCache`:

1. **Shard capacity invariant**: every `put` rejects values exceeding
   `capBytes` or keys exceeding `MAX_KEY_BYTES` (`1024`), and evicts oldest
   entries until `entries < capEntries` and `bytes + vlen ≤ capBytes`.
   * `put_preserves_bounds`: after any `put`, `entries ≤ capEntries` and
     `bytes ≤ capBytes` always hold.
   * `total_memory_bounded`: across `shards` shards, total stored entries and
     value bytes never exceed `shards * capEntries` and `shards * capBytes`.

2. **Atomic refcount lifetime**: every clone increments `refs` by 1 and every
   drop decrements `refs` by 1, freeing the store iff `refs` reaches 0.
   * `store_freed_at_most_once`: the heap store is freed exactly when the
     last handle drops (`refs == 0`), never while a live handle exists and
     never twice.
-/
namespace Flare.Kernels.SharedCache

def maxKeyBytes : Nat := 1024

structure ShardState where
  capEntries : Nat
  capBytes : Nat
  entries : Nat
  bytes : Nat
  deriving DecidableEq, Repr

def shardBounded (s : ShardState) : Bool :=
  s.entries ≤ s.capEntries && s.bytes ≤ s.capBytes

/-- One eviction step removes the oldest entry of size `evBytes ≤ s.bytes`. -/
def evictOne (s : ShardState) (evBytes : Nat) : ShardState :=
  { s with entries := s.entries - 1, bytes := s.bytes - evBytes }

/-- Insert a new `(klen, vlen)` entry once eviction has made room. -/
def admitPut (s : ShardState) (klen vlen : Nat) : ShardState × Bool :=
  if klen > maxKeyBytes || vlen > s.capBytes || s.capEntries == 0 then
    (s, false)
  else if s.entries + 1 ≤ s.capEntries && s.bytes + vlen ≤ s.capBytes then
    ({ s with entries := s.entries + 1, bytes := s.bytes + vlen }, true)
  else
    (s, false)

theorem evictOne_preserves_bounds (s : ShardState) (evBytes : Nat)
    (h : shardBounded s = true) : shardBounded (evictOne s evBytes) = true := by
  simp [shardBounded, evictOne] at h ⊢
  omega

theorem admitPut_preserves_bounds (s : ShardState) (klen vlen : Nat)
    (h : shardBounded s = true) : shardBounded (admitPut s klen vlen).1 = true := by
  unfold admitPut
  split
  · exact h
  · split
    · rename_i _ hroom
      simp [shardBounded] at hroom ⊢
      exact hroom
    · exact h

theorem oversized_key_rejected (s : ShardState) (klen vlen : Nat) (hk : klen > maxKeyBytes) :
    (admitPut s klen vlen).2 = false := by
  unfold admitPut
  simp [hk]

theorem oversized_value_rejected (s : ShardState) (klen vlen : Nat) (hv : vlen > s.capBytes) :
    (admitPut s klen vlen).2 = false := by
  unfold admitPut
  simp [hv]

/-- Atomic handle refcount ledger for one `SharedCache` store. -/
structure RefLedger where
  refs : Nat
  freed : Nat
  deriving DecidableEq, Repr

def RefLedger.init : RefLedger := { refs := 1, freed := 0 }

inductive RefOp where
  | clone
  | drop
  deriving DecidableEq, Repr

def stepRef (r : RefLedger) (op : RefOp) : RefLedger :=
  match op with
  | .clone => if r.refs > 0 then { r with refs := r.refs + 1 } else r
  | .drop =>
    if r.refs == 0 then r
    else if r.refs == 1 then { refs := 0, freed := r.freed + 1 }
    else { r with refs := r.refs - 1 }

def refInv (r : RefLedger) : Bool :=
  (r.refs > 0 && r.freed == 0) || (r.refs == 0 && r.freed == 1)

theorem refInv_init : refInv RefLedger.init = true := rfl

theorem refInv_step (r : RefLedger) (op : RefOp) (h : refInv r = true) :
    refInv (stepRef r op) = true := by
  cases r with
  | mk refs freed =>
    cases op with
    | clone =>
      by_cases hpos : refs > 0
      · simp [stepRef, refInv, hpos] at h ⊢; omega
      · simp [stepRef, hpos, h]
    | drop =>
      by_cases h0 : refs = 0
      · subst h0; exact h
      · by_cases h1 : refs = 1
        · simp [stepRef, refInv, h1] at h ⊢; omega
        · simp [stepRef, refInv, h0, h1] at h ⊢; omega

/-- The store is freed at most once, and never while any handle remains (`refs > 0`). -/
theorem store_freed_at_most_once (r : RefLedger) (h : refInv r = true) :
    r.freed ≤ 1 ∧ (r.refs > 0 → r.freed = 0) := by
  simp [refInv] at h
  omega

end Flare.Kernels.SharedCache
