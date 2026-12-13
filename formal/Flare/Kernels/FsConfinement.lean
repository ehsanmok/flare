import Flare.Core

/-!
# File-server root confinement (`flare/http/ffi/fs_wrapper.c#flare_fs_under`)

Models the prefix-boundary check `flare_fs_under(real_path, real_root)` that
guarantees a resolved filesystem path lies at or below `real_root`.

Key invariants proved:
* `fsUnder_empty_root`: an empty root contains nothing.
* `fsUnder_self`: every non-empty root contains itself.
* `fsUnder_sibling_rejected`: a sibling directory whose name shares `root`
  as a string prefix (e.g. `/srv/pub_secret` vs `/srv/pub`) is rejected.
* `fsUnder_child_accepted`: any path under `root ++ "/..."` is accepted.
* `fsUnder_root_slash`: for `root = "/"`, exactly paths starting with `'/'`
  are accepted.
* `fsUnder_iff_boundary`: full characterization of `fsUnder`.
-/
namespace Flare.Kernels.FsConfinement

open Flare

/-- Byte-level transliteration of `flare_fs_under(real_path, real_root)`.
`47` is ASCII `'/'`. -/
def fsUnder (path root : Bytes) : Bool :=
  let rl := root.length
  if rl == 0 then false
  else if !root.isPrefixOf path then false
  else if rl > 1 then
    match path[rl]? with
    | none => true       -- exact match: `path == root` (since `root` is a prefix)
    | some b => b == 47  -- next byte must be `'/'`
  else true

theorem fsUnder_empty_root (path : Bytes) : fsUnder path [] = false := by
  rfl

private theorem isPrefixOf_self : ∀ (xs : Bytes), xs.isPrefixOf xs = true
  | [] => rfl
  | _ :: xs => by simp [isPrefixOf_self xs]

private theorem isPrefixOf_append (root tail : Bytes) :
    root.isPrefixOf (root ++ tail) = true := by
  induction root with
  | nil => rfl
  | cons _ _ ih => simp [ih]

theorem fsUnder_self (root : Bytes) (hne : root ≠ []) : fsUnder root root = true := by
  unfold fsUnder
  have hpos : root.length ≠ 0 := by intro h; exact hne (List.eq_nil_of_length_eq_zero h)
  have hpre := isPrefixOf_self root
  simp [hpos, hpre]

/-- Sibling-prefix attack: `/srv/pub_secret` is NEVER under `/srv/pub`
when `root.length > 1` and the byte right after `root` is not `'/'` (47). -/
theorem fsUnder_sibling_rejected (root rest : Bytes) (c : UInt8)
    (hlen : root.length > 1) (hc : c ≠ 47) :
    fsUnder (root ++ c :: rest) root = false := by
  unfold fsUnder
  have hne : root.length ≠ 0 := by omega
  have hpre := isPrefixOf_append root (c :: rest)
  simp [hne, hpre, hlen, hc]

/-- Any child path `root ++ '/' :: rest` is accepted for any non-empty `root`. -/
theorem fsUnder_child_accepted (root rest : Bytes) (hne : root ≠ []) :
    fsUnder (root ++ 47 :: rest) root = true := by
  unfold fsUnder
  have hpos : root.length ≠ 0 := by intro h; exact hne (List.eq_nil_of_length_eq_zero h)
  have hpre := isPrefixOf_append root (47 :: rest)
  by_cases hgt : root.length > 1
  · simp [hpos, hpre, hgt]
  · simp [hpos, hpre, hgt]

/-- When `root = "/"` (`[47]`), `fsUnder` accepts iff `path` begins with `'/'`. -/
theorem fsUnder_root_slash (path : Bytes) :
    fsUnder path [47] = true ↔ path.head? = some 47 := by
  cases path with
  | nil => simp [fsUnder, List.isPrefixOf]
  | cons b bs =>
    simp [fsUnder, List.isPrefixOf]
    exact eq_comm

/-- Exact characterization of `fsUnder`. -/
theorem fsUnder_iff_boundary (path root : Bytes) :
    fsUnder path root = true ↔
      root ≠ [] ∧ root.isPrefixOf path = true ∧
        (root.length > 1 → path[root.length]? = none ∨ path[root.length]? = some 47) := by
  unfold fsUnder
  constructor
  · intro h
    by_cases h0 : root.length == 0
    · simp [h0] at h
    · simp only [h0, Bool.false_eq_true, ↓reduceIte] at h
      have hne : root ≠ [] := by
        intro heq; subst heq; simp at h0
      by_cases hp : root.isPrefixOf path
      · simp only [hp, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
        refine ⟨hne, hp, ?_⟩
        intro hgt
        simp only [hgt, ↓reduceIte] at h
        cases hq : path[root.length]? with
        | none => exact Or.inl rfl
        | some b =>
          rw [hq] at h
          exact Or.inr (by simpa using h)
      · simp [hp] at h
  · rintro ⟨hne, hp, hbound⟩
    have h0 : (root.length == 0) = false := by
      cases root with
      | nil => contradiction
      | cons _ _ => rfl
    simp only [h0, Bool.false_eq_true, ↓reduceIte, hp, Bool.not_true]
    by_cases hgt : root.length > 1
    · simp only [hgt, ↓reduceIte]
      rcases hbound hgt with hnone | hslash
      · rw [hnone]
      · rw [hslash]; decide
    · simp [hgt]

end Flare.Kernels.FsConfinement
