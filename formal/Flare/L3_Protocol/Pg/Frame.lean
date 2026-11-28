import Flare.Core

/-!
# PostgreSQL v3 backend frames (pg/wire.mojo)

Model of the frame splitter `split_message` and the DataRow decoder
`decode_data_row`: the two places where a length sent by the server decides
how many bytes the client reads.

Theorems:
* `split_frame_bounds`: an accepted frame starts right after its 5-byte
  header, ends inside the buffer, and its length field `L` satisfies
  `4 ≤ L ≤ max_len`.
* `cells_tile`: the cells of an accepted DataRow are exactly `ncols`, each
  starts right after its 4-byte length, and together they fill the body with
  no gap and no byte left over.

Both functions are total: every input gives a frame, "need more bytes" or a
rejection.

Not modelled: `decode_row_description`, `decode_error_fields` and
`decode_command_complete` (unit tests, `fuzz/fuzz_pg_wire.mojo`), and the
encoders (golden bytes in `tests/pg/test_pg_wire.mojo`).
-/
namespace Flare.L3.Pg.Frame
open Flare

def byte (b : Bytes) (i : Nat) : Nat := (Bytes.getD b i).toNat

/-- mirrors flare/pg/wire.mojo#get_i32 sha=601ddc091371 at=4bc47ea4 -/
def i32 (b : Bytes) (i : Nat) : Int :=
  let u : Int := ((byte b i * 16777216 + byte b (i + 1) * 65536
    + byte b (i + 2) * 256 + byte b (i + 3) : Nat) : Int)
  if 2147483648 ≤ u then u - 4294967296 else u

/-- mirrors flare/pg/wire.mojo#get_i16 sha=d5b7bf95f26b at=4bc47ea4 -/
def i16 (b : Bytes) (i : Nat) : Int :=
  let u : Int := ((byte b i * 256 + byte b (i + 1) : Nat) : Int)
  if 32768 ≤ u then u - 65536 else u

inductive Split where
  /-- Fewer than five bytes, or the body has not all arrived. -/
  | need
  | frame (tag : UInt8) (bodyStart bodyEnd : Nat)
  | protocol
  | limit
  deriving DecidableEq, Repr

/-- mirrors flare/pg/wire.mojo#split_message sha=403e846a68f0 at=4bc47ea4 -/
def split (buf : Bytes) (pos : Nat) (maxLen : Int) : Split :=
  if buf.length < pos + 5 then .need
  else if i32 buf (pos + 1) < 4 then .protocol
  else if maxLen < i32 buf (pos + 1) then .limit
  else if buf.length < pos + 1 + (i32 buf (pos + 1)).toNat then .need
  else .frame (Bytes.getD buf pos) (pos + 5) (pos + 1 + (i32 buf (pos + 1)).toNat)

theorem split_frame_bounds (buf : Bytes) (pos : Nat) (maxLen : Int) (t : UInt8)
    (bs be : Nat) (h : split buf pos maxLen = .frame t bs be) :
    bs = pos + 5 ∧ bs ≤ be ∧ be ≤ buf.length ∧
    4 ≤ (be : Int) - pos - 1 ∧ (be : Int) - pos - 1 ≤ maxLen := by
  unfold split at h
  repeat' split at h
  all_goals (cases h <;> omega)

/-- The cells of a DataRow from offset `i`, `n` of them: (offset, length)
pairs with length -1 for NULL. -/
def cells (body : Bytes) : Nat → Nat → Option (List (Nat × Int))
  | 0, i => if i = body.length then some [] else none
  | n + 1, i =>
    if body.length < i + 4 then none
    else if i32 body i = -1 then
      (cells body n (i + 4)).map fun r => (i + 4, -1) :: r
    else if i32 body i < 0 ∨ (body.length : Int) - (i + 4 : Nat) < i32 body i then none
    else (cells body n (i + 4 + (i32 body i).toNat)).map fun r => (i + 4, i32 body i) :: r

/-- mirrors flare/pg/wire.mojo#decode_data_row sha=8521ee75ee92 at=4bc47ea4 -/
def dataRow (body : Bytes) (ncols : Int) : Option (List (Nat × Int)) :=
  if body.length < 2 then none
  else if i16 body 0 < 0 ∨ i16 body 0 ≠ ncols then none
  else cells body (i16 body 0).toNat 2

/-- Checks that the cells start right after their length fields, one after
the other, each NULL (-1) or of non-negative length, and end exactly at the
end of the body. -/
def tiles (body : Bytes) : Nat → List (Nat × Int) → Bool
  | i, [] => decide (i = body.length)
  | i, (off, len) :: rest =>
    decide (off = i + 4) && (decide (len = -1) || decide (0 ≤ len)) &&
    tiles body (off + (if len < 0 then 0 else len.toNat)) rest

theorem cells_tile (body : Bytes) (n i : Nat) (cs : List (Nat × Int))
    (h : cells body n i = some cs) : cs.length = n ∧ tiles body i cs = true := by
  induction n generalizing i cs with
  | zero =>
    unfold cells at h
    split at h
    · cases h; rename_i hi; exact ⟨rfl, by simp [tiles, hi]⟩
    · cases h
  | succ n ih =>
    unfold cells at h
    split at h
    · cases h
    · split at h
      · rename_i hl
        cases hc : cells body n (i + 4) with
        | none => simp [hc] at h
        | some r =>
          simp only [hc, Option.map_some, Option.some.injEq] at h
          subst h
          obtain ⟨h1, h2⟩ := ih (i + 4) r hc
          refine ⟨by simp [h1], ?_⟩
          simpa [tiles] using h2
      · split at h
        · cases h
        · rename_i hl hb
          cases hc : cells body n (i + 4 + (i32 body i).toNat) with
          | none => simp [hc] at h
          | some r =>
            simp only [hc, Option.map_some, Option.some.injEq] at h
            subst h
            obtain ⟨h1, h2⟩ := ih _ r hc
            have hn : ¬ i32 body i < 0 := by omega
            have hp : 0 ≤ i32 body i := by omega
            refine ⟨by simp [h1], ?_⟩
            simpa [tiles, hn, hp] using h2

theorem dataRow_tiles (body : Bytes) (ncols : Int) (cs : List (Nat × Int))
    (h : dataRow body ncols = some cs) :
    (cs.length : Int) = ncols ∧ tiles body 2 cs = true := by
  unfold dataRow at h
  split at h
  · cases h
  · split at h
    · cases h
    · rename_i hn
      obtain ⟨h1, h2⟩ := cells_tile body _ 2 cs h
      exact ⟨by omega, h2⟩

end Flare.L3.Pg.Frame
