import Flare.L4_App.RateLimit

/-!
# RateTable: the bounded per-client bucket table (flare/http/per_client_rate_limit.mojo)

`PerClientRateLimit` keeps one token bucket per client key in a table of
at most `max_keys` buckets that every worker shares under one mutex. One
request runs `_BucketTable.step_at` under the lock: find the key's bucket;
on a miss ask `table_decide` whether to insert into a free slot, replace
the least recently used bucket (only if it has fully refilled,
`bucket_is_full`), or refuse; then step the bucket with the
`RateLimit` arithmetic (`Flare.L4.RateLimit.step`; `bucket_step` is the
same refill, clock carry, clamp and spend as `RateLimit.serve`).

The model keeps the table as a list in recency order (head = least
recently used) of `(key, bucket)` pairs. Keys are abstract naturals; the
Mojo table compares the key bytes, and the hash chains only speed up the
lookup.

Results:
* `take_spec`: every request keeps the table within `maxKeys` buckets, at
  most one per key. (The claims are the theorem statements; there is no
  separate spec definition.)
* `take_refuse`: a refused request stores nothing and admits nothing.
* `refuse_only_when_full`: a refusal happens only when the key is new, the
  table is full, and its least recently used bucket has not refilled.
* `evict_full_unobservable`: stepping a bucket that has refilled gives
  exactly what stepping a fresh bucket stamped `now` gives, so evicting a
  refilled bucket never changes any client's future decisions.
* `take_admit_hit`, `take_admit_new`: the answer to a request that is not
  refused is the key's own bucket decision (`RateLimit.step`): its stored
  bucket on a hit, a fresh full bucket for a new key.

Not proved here: the end-to-end refinement over a whole trace against an
unbounded per-key table that never evicts (it follows from the lemmas above
plus monotonicity of the refill in `now`). The `rate_table.trace` difftest
checks it on every generated trace: its spec side compares each answer with
that unbounded table (`Oracle.rateTrace`).
-/
namespace Flare.Kernels.RateTable

open Flare.L4.RateLimit

/-- `table_decide` results (`TABLE_*`). -/
def HIT : Int := 0
def INSERT : Int := 1
def EVICT_INSERT : Int := 2
def REFUSE : Int := 3

/-- What the table does for one request.
mirrors flare/http/_token_bucket.mojo#table_decide+TABLE_HIT+TABLE_INSERT+TABLE_EVICT_INSERT+TABLE_REFUSE sha=e271498654e7 at=facdea69 -/
def tableDecide (found : Bool) (entries maxKeys : Int) (headFull : Bool) : Int :=
  if found then HIT
  else if entries < maxKeys then INSERT
  else if entries > 0 && headFull then EVICT_INSERT
  else REFUSE

/-- The refill half of `bucket_step` (`bucket_refill`): the token count
after crediting the clamped elapsed time, capped at the capacity. -/
def refillTokens (rate burst : Int) (s : State) (now : Int) : Int :=
  let e := elapsedOf s now
  let E := if e > maxElapsed rate burst then maxElapsed rate burst else e
  let cap := w (burst * 1000)
  let nt0 := w (s.tokens + fdivM (w (E * rate)) 1000000)
  if nt0 ≥ cap then cap else nt0

/-- Whether the bucket has fully refilled at `now`.
mirrors flare/http/_token_bucket.mojo#bucket_is_full+bucket_refill sha=b99aa3b26296 at=facdea69 -/
def isFull (rate burst : Int) (s : State) (now : Int) : Bool :=
  decide (refillTokens rate burst s now ≥ w (burst * 1000))

/-- The table: `(key, bucket)` pairs, least recently used first. -/
abbrev Table := List (Nat × State)

/-- Answer of one request: admitted, denied by the key's own bucket (429),
or refused because the table is full (503). -/
inductive Answer where
  | pass | deny | refuse
  deriving Repr, DecidableEq

def answerOf (allow : Bool) : Answer := if allow then .pass else .deny

/-- Whether the least recently used bucket (the eviction candidate) has
refilled; `false` for an empty table. -/
def headFull (rate burst : Int) (t : Table) (now : Int) : Bool :=
  match t.head? with
  | some (_, s) => isFull rate burst s now
  | none => false

/-- One request for key `k` at clock `now`, under the table lock.
mirrors flare/http/per_client_rate_limit.mojo#_BucketTable.step_at+_BucketTable._find+_BucketTable._evict+_BucketTable._lru_unlink+_BucketTable._lru_push sha=ab1b8595aae3 at=facdea69 -/
def take (rate burst maxKeys : Int) (t : Table) (k : Nat) (now : Int) : Table × Answer :=
  match t.find? (fun p => p.1 == k) with
  | some (_, s) =>
    let r := step rate burst s now
    (t.filter (fun p => p.1 != k) ++ [(k, r.1)], answerOf r.2)
  | none =>
    let d := tableDecide false t.length maxKeys (headFull rate burst t now)
    if d = REFUSE then (t, .refuse)
    else
      let t1 := if d = EVICT_INSERT then t.tail else t
      let r := step rate burst (init burst now) now
      (t1 ++ [(k, r.1)], answerOf r.2)

/-! ## The decision on a miss -/

theorem decide_miss (e m : Int) (hf : Bool) :
    (e < m ∧ tableDecide false e m hf = INSERT) ∨
    (m ≤ e ∧ 0 < e ∧ hf = true ∧ tableDecide false e m hf = EVICT_INSERT) ∨
    (m ≤ e ∧ (0 < e → hf = false) ∧ tableDecide false e m hf = REFUSE) := by
  unfold tableDecide
  by_cases h1 : e < m
  · exact Or.inl ⟨h1, by simp [h1]⟩
  · by_cases h2 : 0 < e ∧ hf = true
    · obtain ⟨a, b⟩ := h2
      subst b
      exact Or.inr (Or.inl ⟨by omega, a, rfl, by simp [h1, a]⟩)
    · refine Or.inr (Or.inr ⟨by omega, ?_, ?_⟩)
      · intro a; cases hf
        · rfl
        · exact absurd ⟨a, rfl⟩ h2
      · have : ¬ (decide (e > 0) && hf) = true := by
          intro hc; simp at hc; exact h2 hc
        simp only [Bool.false_eq_true, if_false, if_neg h1]
        rw [if_neg this]

theorem answerOf_ne_refuse (b : Bool) : answerOf b ≠ .refuse := by
  cases b <;> simp [answerOf]

/-! ## Table bounds -/

private theorem not_mem_of_find_none {t : Table} {k : Nat}
    (h : t.find? (fun p => p.1 == k) = none) : k ∉ t.map Prod.fst := by
  intro hm
  obtain ⟨p, hp, hpk⟩ := List.mem_map.mp hm
  have := List.find?_eq_none.mp h p hp
  simp [hpk] at this

private theorem nodup_filter_snoc (t : Table) (k : Nat) (s : State)
    (hn : (t.map Prod.fst).Nodup) :
    ((t.filter (fun p => p.1 != k) ++ [(k, s)]).map Prod.fst).Nodup := by
  rw [List.map_append, List.nodup_append]
  refine ⟨hn.sublist ((List.filter_sublist).map Prod.fst), by simp, ?_⟩
  intro a ha b hb
  simp only [List.map_cons, List.map_nil, List.mem_singleton] at hb
  obtain ⟨p, hp, rfl⟩ := List.mem_map.mp ha
  have := (List.mem_filter.mp hp).2
  subst hb
  intro hc
  simp [hc] at this

private theorem nodup_snoc_new (t : Table) (k : Nat) (s : State)
    (hn : (t.map Prod.fst).Nodup) (hk : k ∉ t.map Prod.fst) :
    ((t ++ [(k, s)]).map Prod.fst).Nodup := by
  rw [List.map_append, List.nodup_append]
  refine ⟨hn, by simp, ?_⟩
  intro a ha b hb
  simp only [List.map_cons, List.map_nil, List.mem_singleton] at hb
  subst hb
  intro hab; subst hab; exact hk ha

/-- **The cap holds and keys stay unique** after every request. -/
theorem take_spec (rate burst maxKeys : Int) (t : Table) (k : Nat) (now : Int)
    (hl : (t.length : Int) ≤ maxKeys) (hn : (t.map Prod.fst).Nodup) :
    ((take rate burst maxKeys t k now).1.length : Int) ≤ maxKeys ∧
      ((take rate burst maxKeys t k now).1.map Prod.fst).Nodup := by
  unfold take
  split
  · rename_i a s hf
    refine ⟨?_, nodup_filter_snoc t k _ hn⟩
    have hmem := List.mem_of_find?_eq_some hf
    have hk := List.find?_some hf
    have hlt : (t.filter (fun p => p.1 != k)).length < t.length :=
      List.length_filter_lt_length_iff_exists.mpr ⟨(a, s), hmem, by simpa using hk⟩
    simp only [List.length_append, List.length_singleton]
    omega
  · rename_i hf
    have hk := not_mem_of_find_none hf
    dsimp only
    rcases decide_miss t.length maxKeys (headFull rate burst t now) with
      ⟨hlt, hd⟩ | ⟨_, hpos, _, hd⟩ | ⟨_, _, hd⟩
    · rw [hd, if_neg (by decide), if_neg (by decide)]
      refine ⟨?_, nodup_snoc_new _ _ _ hn hk⟩
      simp only [List.length_append, List.length_singleton]
      omega
    · rw [hd, if_neg (by decide), if_pos rfl]
      refine ⟨?_, ?_⟩
      · simp only [List.length_append, List.length_tail, List.length_singleton]
        omega
      · apply nodup_snoc_new _ _ _ (by rw [List.map_tail]; exact hn.sublist (List.tail_sublist _))
        intro hm; apply hk; rw [List.map_tail] at hm; exact List.mem_of_mem_tail hm
    · rw [hd, if_pos rfl]
      exact ⟨hl, hn⟩

/-- **A refusal stores nothing and admits nothing.** -/
theorem take_refuse (rate burst maxKeys : Int) (t : Table) (k : Nat) (now : Int)
    (h : (take rate burst maxKeys t k now).2 = .refuse) :
    (take rate burst maxKeys t k now).1 = t := by
  unfold take at h ⊢
  split at h
  · exact absurd h (answerOf_ne_refuse _)
  · dsimp only at h ⊢
    generalize tableDecide false t.length maxKeys (headFull rate burst t now) = d at h ⊢
    by_cases hd : d = REFUSE
    · rw [if_pos hd]
    · rw [if_neg hd] at h; exact absurd h (answerOf_ne_refuse _)

/-- **Refusal only under pressure**: the key is new, the table is full, and
its least recently used bucket has not refilled. -/
theorem refuse_only_when_full (rate burst maxKeys : Int) (t : Table) (k : Nat) (now : Int)
    (h : (take rate burst maxKeys t k now).2 = .refuse) :
    t.find? (fun p => p.1 == k) = none ∧ maxKeys ≤ t.length ∧
      headFull rate burst t now = false := by
  unfold take at h
  split at h
  · exact absurd h (answerOf_ne_refuse _)
  · rename_i hf
    dsimp only at h
    rcases decide_miss t.length maxKeys (headFull rate burst t now) with
      ⟨_, hd⟩ | ⟨_, _, _, hd⟩ | ⟨hm, hpos, hd⟩
    · rw [hd, if_neg (by decide)] at h; exact absurd h (answerOf_ne_refuse _)
    · rw [hd, if_neg (by decide)] at h; exact absurd h (answerOf_ne_refuse _)
    · refine ⟨hf, hm, ?_⟩
      cases t with
      | nil => rfl
      | cons p rest => exact hpos (by simp)

/-! ## Evicting a refilled bucket is unobservable -/

/-- **A refilled bucket steps exactly like a fresh one**: same tokens, same
clock, same decision. So replacing the least recently used bucket once it
has refilled (`EVICT_INSERT`) never hands its key a second burst and never
withholds one. -/
theorem evict_full_unobservable (rate burst : Int) (s : State) (now : Int)
    (hr : 0 < rate) (hr2 : rate ≤ 2 ^ 62)
    (hc0 : 0 ≤ burst * 1000) (hc1 : burst * 1000 * 1000000 ≤ 2 ^ 62)
    (hfull : isFull rate burst s now = true) :
    step rate burst s now = step rate burst (init burst now) now := by
  have hcapw : w (burst * 1000) = burst * 1000 :=
    w_of_fits ⟨by unfold I64_MIN; omega, by unfold I64_MAX; omega⟩
  have hM := maxElapsed_eq rate burst hr hr2 hc0 hc1
  have hq0 : 0 ≤ burst * 1000 * 1000000 / rate := Int.ediv_nonneg (by omega) (by omega)
  have hw0 : w 0 = 0 := w_of_fits ⟨by unfold I64_MIN; omega, by unfold I64_MAX; omega⟩
  have hfresh_e : elapsedOf (init burst now) now = 0 := by
    simp [elapsedOf, init, hw0]
  have hz : fdivM (w (0 * rate)) 1000000 = 0 := by
    simp [fdivM, hw0, Int.fdiv]
  -- `core` forgets the bucket once the refill reaches the capacity.
  have key : ∀ (s' : State) (E : Int),
      w (s'.tokens + fdivM (w (E * rate)) 1000000) ≥ w (burst * 1000) →
      core rate burst s' now E = core rate burst (init burst now) now 0 := by
    intro s' E h
    have h0 : w ((init burst now).tokens + fdivM (w (0 * rate)) 1000000)
        ≥ w (burst * 1000) := by
      simp only [init, hz, hcapw, Int.add_zero]; exact Int.le_refl _
    simp only [core, if_pos h, if_pos h0]
  have hstep_fresh : step rate burst (init burst now) now
      = core rate burst (init burst now) now 0 := by
    unfold step; dsimp only; rw [hfresh_e, if_neg (by rw [hM]; omega)]
  rw [hstep_fresh]
  unfold step
  dsimp only
  apply key
  unfold isFull refillTokens at hfull
  dsimp only at hfull
  simp only [decide_eq_true_eq] at hfull
  generalize w (s.tokens + fdivM (w ((if elapsedOf s now > maxElapsed rate burst
    then maxElapsed rate burst else elapsedOf s now) * rate)) 1000000) = n at hfull ⊢
  by_cases hge : n ≥ w (burst * 1000)
  · exact hge
  · rw [if_neg hge] at hfull; exact absurd hfull hge

/-! ## Answers are the key's own bucket decisions -/

/-- On a hit, the answer is the key's stored bucket stepped by `RateLimit`. -/
theorem take_admit_hit (rate burst maxKeys : Int) (t : Table) (k a : Nat) (s : State)
    (now : Int) (hf : t.find? (fun p => p.1 == k) = some (a, s)) :
    (take rate burst maxKeys t k now).2 = answerOf (step rate burst s now).2 := by
  unfold take; rw [hf]

/-- For a new key that is not refused, the answer is a fresh full bucket
stepped by `RateLimit` (one token spent from `burst`). -/
theorem take_admit_new (rate burst maxKeys : Int) (t : Table) (k : Nat) (now : Int)
    (hf : t.find? (fun p => p.1 == k) = none)
    (hn : (take rate burst maxKeys t k now).2 ≠ .refuse) :
    (take rate burst maxKeys t k now).2 = answerOf (step rate burst (init burst now) now).2 := by
  unfold take at hn ⊢
  rw [hf] at hn ⊢
  dsimp only at hn ⊢
  generalize tableDecide false t.length maxKeys (headFull rate burst t now) = d at hn ⊢
  by_cases hd : d = REFUSE
  · rw [if_pos hd] at hn; exact absurd rfl hn
  · rw [if_neg hd]

end Flare.Kernels.RateTable
