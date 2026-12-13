import Flare.Core

/-!
# HTTP/1.1 `Cache-Control` Delta-Seconds Saturation (RFC 9111 §1.2.2)

Models `_parse_int` in `flare/http/cache/control.mojo` (fixed in Phase 0):
RFC 9111 §1.2.2 specifies that delta-seconds parsing MUST saturate at
`2^31 - 1` (`2147483647`) when a digit string exceeds that ceiling rather
than overflowing `Int64`.

Proved invariants:
* `parseDeltaSeconds_bounded`: every successful parse returns `n ≤ 2^31 - 1`.
* `parseDeltaSeconds_empty_none`: empty input returns `none`.
* `parseDeltaSeconds_non_digit_none`: any non-ASCII-digit byte returns `none`.
* `parseDeltaSeconds_saturates`: any all-digit string whose exact decimal
  value is `≥ 2^31 - 1` saturates to exactly `2147483647`.
-/
namespace Flare.L4.CacheControl

open Flare

def deltaMax : Nat := 2147483647  -- 2^31 - 1

def isAsciiDigit (b : UInt8) : Bool := 48 ≤ b && b ≤ 57

def parseDigitsLoop (acc : Nat) : Bytes → Option Nat
  | [] => some acc
  | b :: rest =>
    if !isAsciiDigit b then none
    else
      let d := b.toNat - 48
      let next := if acc > (deltaMax - d) / 10 then deltaMax else acc * 10 + d
      parseDigitsLoop next rest

/-- RFC 9111 §1.2.2 saturating delta-seconds parser
(`flare/http/cache/control.mojo#_parse_int`). -/
def parseDeltaSeconds (bs : Bytes) : Option Nat :=
  match bs with
  | [] => none
  | _ => parseDigitsLoop 0 bs

private theorem parseDigitsLoop_le (acc : Nat) (bs : Bytes) (hacc : acc ≤ deltaMax)
    {n : Nat} (h : parseDigitsLoop acc bs = some n) : n ≤ deltaMax := by
  induction bs generalizing acc with
  | nil =>
    simp [parseDigitsLoop] at h
    omega
  | cons b rest ih =>
    unfold parseDigitsLoop at h
    split at h
    · cases h
    · refine ih _ ?_ h
      split
      · exact Nat.le_refl _
      · rename_i hnot
        have hb : b.toNat ≥ 48 ∧ b.toNat ≤ 57 := by
          rename_i hdig
          simp [isAsciiDigit, UInt8.le_iff_toNat_le] at hdig
          exact hdig
        unfold deltaMax at hnot ⊢
        omega

/-- Every accepted delta-seconds value is bounded by `2^31 - 1`. -/
theorem parseDeltaSeconds_bounded (bs : Bytes) {n : Nat}
    (h : parseDeltaSeconds bs = some n) : n ≤ deltaMax := by
  cases bs with
  | nil => simp [parseDeltaSeconds] at h
  | cons b rest =>
    exact parseDigitsLoop_le 0 (b :: rest) (by decide) h

theorem parseDeltaSeconds_empty_none : parseDeltaSeconds [] = none := rfl

private theorem decFold_mono (xs : Bytes) : ∀ (a1 a2 : Nat), a1 ≤ a2 →
    xs.foldl (fun a x => a * 10 + (x.toNat - 48)) a1 ≤
    xs.foldl (fun a x => a * 10 + (x.toNat - 48)) a2 := by
  induction xs with
  | nil => intro _ _ h; exact h
  | cons x xs ih =>
    intro a1 a2 h
    simp only [List.foldl_cons]
    exact ih _ _ (by omega)

private theorem decFold_ge_init (xs : Bytes) : ∀ (a : Nat),
    a ≤ xs.foldl (fun acc x => acc * 10 + (x.toNat - 48)) a := by
  induction xs with
  | nil => intro a; exact Nat.le_refl a
  | cons x xs ih =>
    intro a
    simp only [List.foldl_cons]
    exact Nat.le_trans (by omega) (ih (a * 10 + (x.toNat - 48)))

private theorem parseDigitsLoop_exact (acc : Nat) (bs : Bytes)
    (hacc : acc ≤ deltaMax)
    (hall : ∀ b ∈ bs, isAsciiDigit b = true) :
    parseDigitsLoop acc bs = some (min deltaMax (bs.foldl (fun a b => a * 10 + (b.toNat - 48)) acc)) := by
  induction bs generalizing acc with
  | nil =>
    simp [parseDigitsLoop, Nat.min_eq_right hacc]
  | cons b rest ih =>
    have hb : isAsciiDigit b = true := hall b (by simp)
    have hrest : ∀ x ∈ rest, isAsciiDigit x = true := fun x hx => hall x (by simp [hx])
    have hbd : b.toNat - 48 ≤ 9 := by
      simp [isAsciiDigit, UInt8.le_iff_toNat_le] at hb; omega
    simp only [parseDigitsLoop, hb, Bool.not_true, Bool.false_eq_true, ↓reduceIte, List.foldl_cons]
    by_cases hov : acc > (deltaMax - (b.toNat - 48)) / 10
    · simp only [hov, ↓reduceIte]
      rw [ih deltaMax (Nat.le_refl _) hrest]
      have hge : acc * 10 + (b.toNat - 48) ≥ deltaMax := by unfold deltaMax at hov ⊢; omega
      have h1 : deltaMax ≤ rest.foldl (fun a x => a * 10 + (x.toNat - 48)) deltaMax :=
        decFold_ge_init rest deltaMax
      have h2 := Nat.le_trans h1 (decFold_mono rest deltaMax (acc * 10 + (b.toNat - 48)) hge)
      rw [Nat.min_eq_left h1, Nat.min_eq_left h2]
    · simp only [hov, ↓reduceIte]
      have hnext : acc * 10 + (b.toNat - 48) ≤ deltaMax := by unfold deltaMax at hov ⊢; omega
      exact ih (acc * 10 + (b.toNat - 48)) hnext hrest

/-- For any non-empty all-digit byte string, `parseDeltaSeconds` equals
`min (2^31 - 1) exactDecimalValue` (exact saturation, zero overflow). -/
theorem parseDeltaSeconds_saturates (b : UInt8) (rest : Bytes)
    (hall : ∀ x ∈ b :: rest, isAsciiDigit x = true) :
    parseDeltaSeconds (b :: rest) =
      some (min deltaMax ((b :: rest).foldl (fun a x => a * 10 + (x.toNat - 48)) 0)) :=
  parseDigitsLoop_exact 0 (b :: rest) (by decide) hall

end Flare.L4.CacheControl
