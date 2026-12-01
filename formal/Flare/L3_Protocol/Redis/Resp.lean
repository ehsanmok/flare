import Flare.Core

/-!
# RESP reply decoder (redis/resp.mojo)

Model of `decode_reply`: one scalar reply (`+`, `-`, `:`, `$n`, `$-1`, and
in RESP3 mode `_` and `!n`) decoded at an offset of the bytes read so far.
The decoder keeps no state; the driver runs it again from the same offset
after every read, so what matters is how its answer changes as bytes arrive.

Reply kinds: 1 simple string, 2 error, 3 integer, 4 bulk string, 5 nil.

Theorems:
* `decode_in_bounds`: an accepted reply consumes at least one byte and lies
  inside the buffer, with its payload inside the reply.
* `payload_bounded`: a bulk payload is at most `max_payload`; a line is at
  most 1024 bytes.
* `resp2_rejects_resp3`: without `resp3`, the RESP3-only types are refused.
* `decided_is_final`: once the decoder has answered with a reply or a
  refusal, more bytes never change the answer. In particular a `LIMIT`
  decided from a header stays `LIMIT` whatever follows (`limit_early`).
* `prefix_need_more`: every buffer that ends before a reply does asks for
  more: a truncated reply is never an error and never another reply.

The function is total: every input gives a reply, "need more bytes" or a
refusal.

Not modelled: a negative offset (refused as a caller error before any byte
is read) and the command encoders (`tests/redis/test_redis_client.mojo`,
`fuzz/prop_redis_resp.mojo`).
-/
namespace Flare.L3.Redis.Resp
open Flare

def byte (b : Bytes) (i : Nat) : Nat := (Bytes.getD b i).toNat

inductive Scan where
  /-- The line's CR is at `i`. -/
  | cr (i : Nat)
  /-- The buffer ended before a CR. -/
  | eof
  | protocol
  | limit
  deriving DecidableEq, Repr

/-- The header-line scan of `decode_reply`, from `i`, with `fuel` at least
the bytes left. -/
def scan (buf : Bytes) (start : Nat) : Nat → Nat → Scan
  | 0, _ => .eof
  | fuel + 1, i =>
    if buf.length ≤ i then .eof
    else if byte buf i = 13 then .cr i
    else if byte buf i = 10 then .protocol
    else if 1024 ≤ i - start then .limit
    else scan buf start fuel (i + 1)

/-- The digit loop of `_parse_int`. -/
def digitsVal : Bytes → Int → Option Int
  | [], v => some v
  | c :: cs, v =>
    if c.toNat < 48 ∨ 57 < c.toNat then none
    else if (9223372036854775807 - ((c.toNat : Int) - 48)) / 10 < v then none
    else digitsVal cs (v * 10 + ((c.toNat : Int) - 48))

/-- `_parse_int` on the bytes of the line: an optional `-`, then 1 to 19
digits with no leading zero and no `-0`. -/
def parseLine (line : Bytes) : Option Int :=
  let neg : Bool := decide (0 < line.length) && decide (byte line 0 = 45)
  let ds := if neg then line.drop 1 else line
  if ds.length < 1 ∨ 19 < ds.length then none
  else if byte ds 0 = 48 ∧ (1 < ds.length ∨ neg = true) then none
  else (digitsVal ds 0).map fun v => if neg then -v else v

/-- mirrors flare/redis/resp.mojo#_parse_int sha=9a90bb4d862d at=ea8bb10f -/
def parseInt (buf : Bytes) (start stop : Nat) : Option Int :=
  parseLine ((buf.drop start).take (stop - start))

/-- The type bytes `decode_reply` knows: `+ - : $`, and `_ !` in RESP3. -/
def known (t : Nat) (resp3 : Bool) : Bool :=
  t == 43 || t == 45 || t == 58 || t == 36 || (resp3 && (t == 95 || t == 33))

inductive Reply where
  | need
  | reply (kind : Int) (consumed payloadStart payloadEnd : Nat) (intValue : Int)
  | protocol
  | limit
  deriving DecidableEq, Repr

/-- The payload part of a bulk string or blob error of `v` bytes whose
header ends at `after`. -/
def bulk (buf : Bytes) (pos after : Nat) (v : Int) (blob : Bool) : Reply :=
  if 1 ≤ (buf.length : Int) - (after : Int) - v ∧ byte buf (after + v.toNat) ≠ 13 then .protocol
  else if (buf.length : Int) - (after : Int) - v < 2 then .need
  else if byte buf (after + v.toNat + 1) ≠ 10 then .protocol
  else .reply (if blob then 2 else 4) (after + v.toNat + 2 - pos) after (after + v.toNat) 0

/-- What follows a complete header line of type `t` whose CR is at `i`. -/
def afterLine (buf : Bytes) (pos : Nat) (maxPayload : Int) (t i : Nat) : Reply :=
  if t = 43 then .reply 1 (i + 2 - pos) (pos + 1) i 0
  else if t = 45 then .reply 2 (i + 2 - pos) (pos + 1) i 0
  else if t = 95 then
    (if i ≠ pos + 1 then .protocol else .reply 5 (i + 2 - pos) (i + 2) (i + 2) 0)
  else match parseInt buf (pos + 1) i with
    | none => .protocol
    | some v =>
      if t = 58 then .reply 3 (i + 2 - pos) (pos + 1) i v
      else if v = -1 ∧ t ≠ 33 then .reply 5 (i + 2 - pos) (i + 2) (i + 2) 0
      else if v < 0 then .protocol
      else if maxPayload < v then .limit
      else bulk buf pos (i + 2) v (decide (t = 33))

/-- mirrors flare/redis/resp.mojo#decode_reply sha=7dd31bee1e1a at=ea8bb10f -/
def decode (buf : Bytes) (pos : Nat) (maxPayload : Int) (resp3 : Bool) : Reply :=
  if buf.length ≤ pos then .need
  else if known (byte buf pos) resp3 = false then .protocol
  else match scan buf (pos + 1) (buf.length - pos) (pos + 1) with
    | .eof => .need
    | .protocol => .protocol
    | .limit => .limit
    | .cr i =>
      if buf.length ≤ i + 1 then .need
      else if byte buf (i + 1) ≠ 10 then .protocol
      else afterLine buf pos maxPayload (byte buf pos) i

/-! ## Bounds -/

theorem scan_cr (buf : Bytes) (start : Nat) : ∀ (fuel i j : Nat),
    scan buf start fuel i = .cr j →
    i ≤ j ∧ j < buf.length ∧ (i ≤ start + 1024 → j ≤ start + 1024) := by
  intro fuel
  induction fuel with
  | zero => intro i j h; simp [scan] at h
  | succ f ih =>
    intro i j h
    unfold scan at h
    split at h
    · cases h
    · split at h
      · cases h; omega
      · split at h
        · cases h
        · split at h
          · cases h
          · have := ih (i + 1) j h; omega

theorem bulk_bounds (buf : Bytes) (pos after : Nat) (v : Int) (blob : Bool)
    (k : Int) (c ps pe : Nat) (iv : Int) (hv : 0 ≤ v) (hp : pos < after)
    (h : bulk buf pos after v blob = .reply k c ps pe iv) :
    0 < c ∧ pos ≤ ps ∧ ps ≤ pe ∧ pe ≤ pos + c ∧ pos + c ≤ buf.length ∧
      (pe : Int) - ps = v ∧ (k = 2 ∨ k = 4) := by
  unfold bulk at h
  split at h
  · cases h
  · split at h
    · cases h
    · split at h
      · cases h
      · cases h
        refine ⟨by omega, by omega, by omega, by omega, by omega, by omega, ?_⟩
        cases blob <;> simp

theorem afterLine_bounds (buf : Bytes) (pos : Nat) (m : Int) (t i : Nat)
    (k : Int) (c ps pe : Nat) (iv : Int)
    (hi : pos < i) (hl : i + 1 < buf.length) (hline : i ≤ pos + 1 + 1024)
    (h : afterLine buf pos m t i = .reply k c ps pe iv) :
    0 < c ∧ pos ≤ ps ∧ ps ≤ pe ∧ pe ≤ pos + c ∧ pos + c ≤ buf.length ∧
      ((k = 4 → (pe : Int) - ps ≤ m) ∧ (k ≠ 4 → (pe : Int) - ps ≤ max m 1024)) := by
  unfold afterLine at h
  split at h
  · cases h; omega
  · split at h
    · cases h; omega
    · split at h
      · split at h
        · cases h
        · cases h; omega
      · split at h
        · cases h
        · rename_i v _
          split at h
          · cases h; omega
          · split at h
            · cases h; omega
            · split at h
              · cases h
              · split at h
                · cases h
                · have hb := bulk_bounds buf pos (i + 2) v _ k c ps pe iv
                    (by omega) (by omega) h
                  omega

theorem decode_reply_line (buf : Bytes) (pos : Nat) (m : Int) (r : Bool)
    (k : Int) (c ps pe : Nat) (iv : Int)
    (h : decode buf pos m r = .reply k c ps pe iv) :
    ∃ i, pos < i ∧ i + 1 < buf.length ∧ i ≤ pos + 1 + 1024 ∧
      afterLine buf pos m (byte buf pos) i = .reply k c ps pe iv := by
  unfold decode at h
  split at h
  · cases h
  · split at h
    · cases h
    · split at h
      · cases h
      · cases h
      · cases h
      · rename_i i hs
        have hc := scan_cr buf (pos + 1) _ _ _ hs
        split at h
        · cases h
        · split at h
          · cases h
          · exact ⟨i, by omega, by omega, by omega, h⟩

theorem decode_in_bounds (buf : Bytes) (pos : Nat) (m : Int) (r : Bool)
    (k : Int) (c ps pe : Nat) (iv : Int)
    (h : decode buf pos m r = .reply k c ps pe iv) :
    0 < c ∧ pos ≤ ps ∧ ps ≤ pe ∧ pe ≤ pos + c ∧ pos + c ≤ buf.length := by
  obtain ⟨i, h1, h2, h3, h4⟩ := decode_reply_line buf pos m r k c ps pe iv h
  have := afterLine_bounds buf pos m _ i k c ps pe iv h1 h2 h3 h4
  omega

theorem payload_bounded (buf : Bytes) (pos : Nat) (m : Int) (r : Bool)
    (k : Int) (c ps pe : Nat) (iv : Int)
    (h : decode buf pos m r = .reply k c ps pe iv) :
    (k = 4 → (pe : Int) - ps ≤ m) ∧ (k ≠ 4 → (pe : Int) - ps ≤ max m 1024) := by
  obtain ⟨i, h1, h2, h3, h4⟩ := decode_reply_line buf pos m r k c ps pe iv h
  exact (afterLine_bounds buf pos m _ i k c ps pe iv h1 h2 h3 h4).2.2.2.2.2

theorem resp2_rejects_resp3 (buf : Bytes) (pos : Nat) (m : Int)
    (hp : pos < buf.length) (ht : byte buf pos = 95 ∨ byte buf pos = 33) :
    decode buf pos m false = .protocol := by
  unfold decode
  rw [if_neg (by omega)]
  have hk : known (byte buf pos) false = false := by
    unfold known
    rcases ht with ht | ht <;> simp [ht]
  rw [if_pos hk]

/-! ## More bytes never change a decided answer -/

theorem byte_append (buf ext : Bytes) (i : Nat) (h : i < buf.length) :
    byte (buf ++ ext) i = byte buf i := by
  unfold byte Bytes.getD
  rw [List.getElem?_append_left h]

theorem scan_append (buf ext : Bytes) (start : Nat) : ∀ (fuel fuel' i : Nat),
    scan buf start fuel i ≠ .eof → fuel ≤ fuel' →
    scan (buf ++ ext) start fuel' i = scan buf start fuel i := by
  intro fuel
  induction fuel with
  | zero => intro f' i h; simp [scan] at h
  | succ f ih =>
    intro f' i h hf
    cases f' with
    | zero => omega
    | succ g =>
      have hl := List.length_append (as := buf) (bs := ext)
      unfold scan at h ⊢
      by_cases c0 : buf.length ≤ i
      · rw [if_pos c0] at h; exact absurd rfl h
      · have c0' : ¬ (buf ++ ext).length ≤ i := by omega
        have eb := byte_append buf ext i (by omega)
        simp only [if_neg c0, if_neg c0', eb] at h ⊢
        by_cases c1 : byte buf i = 13
        · simp only [if_pos c1]
        · by_cases c2 : byte buf i = 10
          · simp only [if_neg c1, if_pos c2]
          · by_cases c3 : 1024 ≤ i - start
            · simp only [if_neg c1, if_neg c2, if_pos c3]
            · simp only [if_neg c1, if_neg c2, if_neg c3] at h ⊢
              exact ih g (i + 1) h (by omega)

theorem parseInt_append (buf ext : Bytes) (start stop : Nat) (h : stop ≤ buf.length) :
    parseInt (buf ++ ext) start stop = parseInt buf start stop := by
  unfold parseInt
  by_cases hs : start ≤ buf.length
  · rw [List.drop_append_of_le_length hs,
      List.take_append_of_le_length (by rw [List.length_drop]; omega)]
  · have h0 : stop - start = 0 := by omega
    rw [h0, List.take_zero, List.take_zero]

theorem bulk_append (buf ext : Bytes) (pos after : Nat) (v : Int) (blob : Bool)
    (hv : 0 ≤ v) (h : bulk buf pos after v blob ≠ .need) :
    bulk (buf ++ ext) pos after v blob = bulk buf pos after v blob := by
  have hl := List.length_append (as := buf) (bs := ext)
  unfold bulk at h ⊢
  by_cases h1 : 1 ≤ (buf.length : Int) - (after : Int) - v
  · have e1 := byte_append buf ext (after + v.toNat) (by omega)
    have h1' : 1 ≤ ((buf ++ ext).length : Int) - (after : Int) - v := by omega
    rw [e1]
    by_cases c1 : byte buf (after + v.toNat) = 13
    · have nA : ¬ (1 ≤ (buf.length : Int) - (after : Int) - v ∧
          byte buf (after + v.toNat) ≠ 13) := fun hh => hh.2 c1
      have nA' : ¬ (1 ≤ ((buf ++ ext).length : Int) - (after : Int) - v ∧
          byte buf (after + v.toNat) ≠ 13) := fun hh => hh.2 c1
      rw [if_neg nA] at h
      rw [if_neg nA', if_neg nA]
      by_cases h2 : (buf.length : Int) - (after : Int) - v < 2
      · rw [if_pos h2] at h; exact absurd rfl h
      · have e2 := byte_append buf ext (after + v.toNat + 1) (by omega)
        have h2' : ¬ ((buf ++ ext).length : Int) - (after : Int) - v < 2 := by omega
        rw [if_neg h2', if_neg h2, e2]
    · rw [if_pos (And.intro h1' c1), if_pos (And.intro h1 c1)]
  · have nA : ¬ (1 ≤ (buf.length : Int) - (after : Int) - v ∧
        byte buf (after + v.toNat) ≠ 13) := fun hh => h1 hh.1
    have h2 : (buf.length : Int) - (after : Int) - v < 2 := by omega
    rw [if_neg nA, if_pos h2] at h
    exact absurd rfl h

theorem afterLine_append (buf ext : Bytes) (pos : Nat) (m : Int) (t i : Nat)
    (hl : i + 1 < buf.length) (h : afterLine buf pos m t i ≠ .need) :
    afterLine (buf ++ ext) pos m t i = afterLine buf pos m t i := by
  unfold afterLine at h ⊢
  rw [parseInt_append buf ext (pos + 1) i (by omega)]
  by_cases c1 : t = 43
  · simp only [if_pos c1]
  · by_cases c2 : t = 45
    · simp only [if_neg c1, if_pos c2]
    · by_cases c3 : t = 95
      · simp only [if_neg c1, if_neg c2, if_pos c3]
      · simp only [if_neg c1, if_neg c2, if_neg c3] at h ⊢
        revert h
        cases parseInt buf (pos + 1) i with
        | none => intro _; rfl
        | some v =>
          intro h
          simp only at h ⊢
          by_cases d1 : t = 58
          · simp only [if_pos d1]
          · by_cases d2 : v = -1 ∧ t ≠ 33
            · simp only [if_neg d1, if_pos d2]
            · by_cases d3 : v < 0
              · simp only [if_neg d1, if_neg d2, if_pos d3]
              · by_cases d4 : m < v
                · simp only [if_neg d1, if_neg d2, if_neg d3, if_pos d4]
                · simp only [if_neg d1, if_neg d2, if_neg d3, if_neg d4] at h ⊢
                  exact bulk_append buf ext pos (i + 2) v _ (by omega) h

theorem decided_is_final (buf ext : Bytes) (pos : Nat) (m : Int) (r : Bool)
    (h : decode buf pos m r ≠ .need) :
    decode (buf ++ ext) pos m r = decode buf pos m r := by
  have hl := List.length_append (as := buf) (bs := ext)
  unfold decode at h ⊢
  by_cases c0 : buf.length ≤ pos
  · rw [if_pos c0] at h; exact absurd rfl h
  · have c0' : ¬ (buf ++ ext).length ≤ pos := by omega
    have eb := byte_append buf ext pos (by omega)
    simp only [if_neg c0, if_neg c0', eb] at h ⊢
    by_cases c1 : known (byte buf pos) r = false
    · simp only [if_pos c1]
    · simp only [if_neg c1] at h ⊢
      cases hsc : scan buf (pos + 1) (buf.length - pos) (pos + 1) with
      | eof => rw [hsc] at h; exact absurd rfl h
      | protocol =>
        rw [scan_append buf ext (pos + 1) _ ((buf ++ ext).length - pos) _
          (by rw [hsc]; intro hh; cases hh) (by omega), hsc]
      | limit =>
        rw [scan_append buf ext (pos + 1) _ ((buf ++ ext).length - pos) _
          (by rw [hsc]; intro hh; cases hh) (by omega), hsc]
      | cr i =>
        have hc := scan_cr buf (pos + 1) _ _ _ hsc
        rw [scan_append buf ext (pos + 1) _ ((buf ++ ext).length - pos) _
          (by rw [hsc]; intro hh; cases hh) (by omega), hsc]
        rw [hsc] at h
        simp only at h ⊢
        by_cases e1 : buf.length ≤ i + 1
        · rw [if_pos e1] at h; exact absurd rfl h
        · have e1' : ¬ (buf ++ ext).length ≤ i + 1 := by omega
          have eb1 := byte_append buf ext (i + 1) (by omega)
          simp only [if_neg e1, if_neg e1', eb1] at h ⊢
          by_cases e2 : byte buf (i + 1) ≠ 10
          · simp only [if_pos e2]
          · simp only [if_neg e2] at h ⊢
            exact afterLine_append buf ext pos m _ i (by omega) h

theorem limit_early (buf ext : Bytes) (pos : Nat) (m : Int) (r : Bool)
    (h : decode buf pos m r = .limit) : decode (buf ++ ext) pos m r = .limit := by
  rw [decided_is_final buf ext pos m r (by rw [h]; intro hh; cases hh), h]

theorem prefix_need_more (buf ext : Bytes) (pos : Nat) (m : Int) (r : Bool)
    (k : Int) (c ps pe : Nat) (iv : Int)
    (h : decode (buf ++ ext) pos m r = .reply k c ps pe iv)
    (hlt : buf.length < pos + c) : decode buf pos m r = .need := by
  by_cases hn : decode buf pos m r = .need
  · exact hn
  · have hf := decided_is_final buf ext pos m r hn
    rw [h] at hf
    have := decode_in_bounds buf pos m r k c ps pe iv hf.symm
    omega

end Flare.L3.Redis.Resp
