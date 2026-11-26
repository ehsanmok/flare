/-!
# Park ledger for deferred responses (http/_park_ledger.mojo)

A handler may answer a request later: it returns `defer(p)` and the worker
*parks* the request until `p` completes or the request is released (peer
close, deadline, drain, error). `ParkLedger` is the per-worker accounting:
which slot a parked request holds, when it ends, and the counters behind
`HttpServer.park_stats()`. Every admit, terminal event and wake on the h1,
h2 and h3 paths goes through it (`flare/http/_park.mojo`).

A parked request is named by `(slot, generation)`. The generation is bumped
on every admit, so a handle kept from an earlier tenant of a slot never
matches the current one.

Theorems (all over the transliterated model below):
* `run_wf`: every trace from `init` keeps `WF`: the conservation identity
  `admitted = completed + released_* + parked`, the gauge and the
  per-connection counts equal the live slots they stand for, and both
  limits hold.
* `run_parked_le`, `run_conn_le`: the limits, stated on live slots.
* `admit_reject`: an admit at a limit changes nothing but `rejected`.
* `finish_once`, `wake_after_finish`: after its terminal event a
  `(slot, generation)` takes no second terminal, and a wake for it is a
  counted no-op.
* `finish_dead`, `wake_dead`: a terminal or a wake for a handle that is not
  live leaves the state unchanged (apart from `staleWakes`).

Not proved here (covered by `tests/http/test_park_ledger.mojo` and the
`park_ledger.trace` difftest): that an ended handle stays ended across later
events (generations only grow), and that `close_conn c` / `drain_deadline`
leave no live slot of `c` / at all.

Representation notes. The Mojo ledger keeps parallel arrays `live`, `gen`,
`conn`, `queued`; the model keeps one `Slot` per index. `free` is a stack:
the model's head is the Mojo list's last element. `per_conn` is a `Dict`
that drops a key when its count reaches zero; the model is the total
function "count, 0 when absent". `admit` takes a fresh index by first
pushing it on `free` (`grow`) and then popping, which is what the Mojo
`else` branch does in one step.
-/
namespace Flare.Kernels.ParkLedger

structure Slot where
  live : Bool
  gen : Int
  conn : Int
  queued : Bool
  deriving DecidableEq, Repr

def dead : Slot := ⟨false, 0, 0, false⟩

def nth : List Slot → Nat → Slot
  | [], _ => dead
  | s :: _, 0 => s
  | _ :: ss, i + 1 => nth ss i

def setAt : List Slot → Nat → Slot → List Slot
  | [], _, _ => []
  | _ :: ss, 0, x => x :: ss
  | s :: ss, i + 1, x => s :: setAt ss i x

def b2i (b : Bool) : Int := if b then 1 else 0

def cnt (p : Slot → Bool) : List Slot → Int
  | [] => 0
  | s :: ss => b2i (p s) + cnt p ss

theorem length_setAt (ss : List Slot) (i : Nat) (x : Slot) :
    (setAt ss i x).length = ss.length := by
  induction ss generalizing i with
  | nil => rfl
  | cons s ss ih =>
    cases i with
    | zero => rfl
    | succ i => simp [setAt, ih]

theorem nth_setAt (ss : List Slot) (i j : Nat) (x : Slot) :
    nth (setAt ss i x) j = if i = j ∧ i < ss.length then x else nth ss j := by
  induction ss generalizing i j with
  | nil => simp [setAt, nth]
  | cons s ss ih =>
    cases i with
    | zero =>
      cases j with
      | zero => simp [setAt, nth]
      | succ j => simp [setAt, nth]
    | succ i =>
      cases j with
      | zero => simp [setAt, nth]
      | succ j => simp [setAt, nth, ih]

theorem cnt_setAt (p : Slot → Bool) (ss : List Slot) (i : Nat) (x : Slot)
    (h : i < ss.length) :
    cnt p (setAt ss i x) = cnt p ss - b2i (p (nth ss i)) + b2i (p x) := by
  induction ss generalizing i with
  | nil => simp at h
  | cons s ss ih =>
    cases i with
    | zero => simp only [setAt, nth, cnt]; omega
    | succ i =>
      have := ih i (by simpa using h)
      simp only [setAt, nth, cnt, this]; omega

theorem b2i_nonneg (b : Bool) : 0 ≤ b2i b := by
  unfold b2i; split <;> omega

theorem b2i_le (b : Bool) : b2i b ≤ 1 := by
  unfold b2i; split <;> omega

theorem cnt_nonneg (p : Slot → Bool) (ss : List Slot) : 0 ≤ cnt p ss := by
  induction ss with
  | nil => simp [cnt]
  | cons s ss ih => have := b2i_nonneg (p s); simp only [cnt]; omega

theorem cnt_append1 (p : Slot → Bool) (ss : List Slot) (x : Slot) :
    cnt p (ss ++ [x]) = cnt p ss + b2i (p x) := by
  induction ss with
  | nil => simp [cnt]
  | cons s ss ih => simp only [List.cons_append, cnt, ih]; omega

theorem nth_append1 (ss : List Slot) (x : Slot) (j : Nat) :
    nth (ss ++ [x]) j =
      if j < ss.length then nth ss j else if j = ss.length then x else dead := by
  induction ss generalizing j with
  | nil =>
    cases j with
    | zero => simp [nth]
    | succ j => simp [nth]
  | cons s ss ih =>
    cases j with
    | zero => simp [nth]
    | succ j => simp [nth, ih]

/-- mirrors flare/http/_park_ledger.mojo#ParkLedger sha=1b0a341c9b99 at=c23181c4 -/
structure Ledger where
  maxWorker : Int
  maxConn : Int
  slots : List Slot
  free : List Nat
  perConn : Int → Int
  ready : List (Nat × Int)
  parked : Int
  admitted : Int
  completed : Int
  relPeer : Int
  relTimeout : Int
  relShutdown : Int
  relError : Int
  rejected : Int
  staleWakes : Int

/-- mirrors flare/http/_park_ledger.mojo#ParkLedger.__init__ sha=bce4eb07712d at=c23181c4 -/
def init (w c : Int) : Ledger :=
  { maxWorker := w, maxConn := c, slots := [], free := [], perConn := fun _ => 0,
    ready := [], parked := 0, admitted := 0, completed := 0, relPeer := 0,
    relTimeout := 0, relShutdown := 0, relError := 0, rejected := 0, staleWakes := 0 }

def upd (f : Int → Int) (c v : Int) : Int → Int := fun x => if x = c then v else f x

/-- mirrors flare/http/_park_ledger.mojo#ParkLedger.is_live sha=2c6744694923 at=c23181c4 -/
def Ledger.isLive (l : Ledger) (slot gen : Int) : Bool :=
  decide (0 ≤ slot) && decide (slot < (l.slots.length : Int))
    && (nth l.slots slot.toNat).live && decide ((nth l.slots slot.toNat).gen = gen)

/-- The fresh-index half of `admit`: with no free slot, append one and make
it the free one. -/
def grow (l : Ledger) : Ledger :=
  match l.free with
  | [] => { l with slots := l.slots ++ [dead], free := [l.slots.length] }
  | _ :: _ => l

/-- The bookkeeping half of `admit` for free slot `i` (`rest` is what stays
free): live, next generation, queued for its first poll. -/
def place (l : Ledger) (rest : List Nat) (i : Nat) (conn : Int) : Ledger :=
  let g := (nth l.slots i).gen + 1
  { l with slots := setAt l.slots i ⟨true, g, conn, true⟩, free := rest,
           ready := l.ready ++ [(i, g)],
           perConn := upd l.perConn conn (l.perConn conn + 1),
           parked := l.parked + 1, admitted := l.admitted + 1 }

/-- mirrors flare/http/_park_ledger.mojo#ParkLedger.admit+PARK_REJECT sha=ae8e6464664b at=c23181c4 -/
def admitReq (l : Ledger) (conn : Int) : Ledger × Int :=
  if l.maxWorker ≤ l.parked ∨ l.maxConn ≤ l.perConn conn then
    ({ l with rejected := l.rejected + 1 }, -1)
  else
    match (grow l).free with
    | i :: rest => (place (grow l) rest i conn, (i : Int))
    | [] => (l, -1)

/-- The reason's counter (`CancelReason` values 0..4; anything else counts
as an error). -/
def bump (l : Ledger) (reason : Int) : Ledger :=
  if reason = 0 then { l with completed := l.completed + 1 }
  else if reason = 1 then { l with relPeer := l.relPeer + 1 }
  else if reason = 2 then { l with relTimeout := l.relTimeout + 1 }
  else if reason = 3 then { l with relShutdown := l.relShutdown + 1 }
  else { l with relError := l.relError + 1 }

def endCore (l : Ledger) (i : Nat) : Ledger :=
  let s := nth l.slots i
  let held := l.perConn s.conn
  { l with slots := setAt l.slots i { s with live := false, queued := false },
           perConn := upd l.perConn s.conn (if held ≤ 1 then 0 else held - 1),
           parked := l.parked - 1, free := i :: l.free }

/-- mirrors flare/http/_park_ledger.mojo#ParkLedger._end+PARK_END_COMPLETED+PARK_END_PEER+PARK_END_TIMEOUT+PARK_END_SHUTDOWN+PARK_END_ERROR sha=11c3e7a9cfeb at=c23181c4 -/
def endSlot (l : Ledger) (i : Nat) (reason : Int) : Ledger := bump (endCore l i) reason

/-- mirrors flare/http/_park_ledger.mojo#ParkLedger.finish sha=63a4684f528f at=c23181c4 -/
def finish (l : Ledger) (slot gen reason : Int) : Ledger × Bool :=
  if l.isLive slot gen then (endSlot l slot.toNat reason, true) else (l, false)

def setQ (l : Ledger) (i : Nat) (b : Bool) : Ledger :=
  { l with slots := setAt l.slots i { nth l.slots i with queued := b } }

/-- mirrors flare/http/_park_ledger.mojo#ParkLedger.mark_ready sha=1661f26b95e0 at=c23181c4 -/
def markReady (l : Ledger) (slot gen : Int) : Ledger × Bool :=
  if l.isLive slot gen then
    if (nth l.slots slot.toNat).queued then (l, true)
    else ({ setQ l slot.toNat true with ready := l.ready ++ [(slot.toNat, gen)] }, true)
  else (l, false)

/-- mirrors flare/http/_park_ledger.mojo#ParkLedger.wake sha=58b1198f7edd at=c23181c4 -/
def wake (l : Ledger) (slot gen : Int) : Ledger × Bool :=
  if (markReady l slot gen).2 then ((markReady l slot gen).1, true)
  else ({ l with staleWakes := l.staleWakes + 1 }, false)

/-- mirrors flare/http/_park_ledger.mojo#ParkLedger.take_ready sha=8e08c5b94da3 at=c23181c4 -/
def takeReady (l : Ledger) : Ledger × List (Nat × Int) := ({ l with ready := [] }, l.ready)

/-- mirrors flare/http/_park_ledger.mojo#ParkLedger.begin_poll sha=ca28e5c5b0bb at=c23181c4 -/
def beginPoll (l : Ledger) (slot gen : Int) : Ledger × Bool :=
  if l.isLive slot gen && (nth l.slots slot.toNat).queued then
    (setQ l slot.toNat false, true)
  else (l, false)

/-- One iteration of the release loops: end slot `i` if it is live and
selected. -/
def sweepStep (p : Slot → Bool) (reason : Int) (acc : Ledger × List Nat) (i : Nat) :
    Ledger × List Nat :=
  if (nth acc.1.slots i).live && p (nth acc.1.slots i) then
    (endSlot acc.1 i reason, acc.2 ++ [i])
  else acc

def sweep (p : Slot → Bool) (reason : Int) (l : Ledger) : Ledger × List Nat :=
  (List.range l.slots.length).foldl (sweepStep p reason) (l, [])

/-- mirrors flare/http/_park_ledger.mojo#ParkLedger.close_conn sha=dcb076c89765 at=c23181c4 -/
def closeConn (l : Ledger) (conn : Int) : Ledger × List Nat :=
  if l.perConn conn = 0 then (l, [])
  else sweep (fun s => decide (s.conn = conn)) 1 l

/-- mirrors flare/http/_park_ledger.mojo#ParkLedger.drain_deadline sha=a82978653262 at=c23181c4 -/
def drainDeadline (l : Ledger) : Ledger × List Nat := sweep (fun _ => true) 3 l

/-! ## Invariant -/

def liveP : Slot → Bool := fun s => s.live

def onConn (c : Int) : Slot → Bool := fun s => s.live && decide (s.conn = c)

/-- What every reachable ledger satisfies.
* `conserved`: every admitted request is completed, released or still parked.
* `gauge`, `perc`: `parked` and the per-connection counts are the numbers of
  live slots they stand for.
* `free_ok`, `free_nodup`: free slots exist, are not live, and are listed once.
* `capW`, `capC`: the per-worker and per-connection limits. -/
structure WF (l : Ledger) : Prop where
  conserved : l.admitted =
    l.completed + l.relPeer + l.relTimeout + l.relShutdown + l.relError + l.parked
  gauge : l.parked = cnt liveP l.slots
  perc : ∀ c, l.perConn c = cnt (onConn c) l.slots
  free_ok : ∀ i ∈ l.free, i < l.slots.length ∧ (nth l.slots i).live = false
  free_nodup : l.free.Nodup
  capW : l.parked ≤ l.maxWorker ∨ l.parked ≤ 0
  capC : ∀ c, l.perConn c ≤ l.maxConn ∨ l.perConn c ≤ 0

theorem wf_init (w c : Int) : WF (init w c) := by
  constructor <;> simp [init, cnt]

theorem bump_spec (l : Ledger) (r : Int) :
    (bump l r).slots = l.slots ∧ (bump l r).free = l.free ∧
    (bump l r).perConn = l.perConn ∧ (bump l r).parked = l.parked ∧
    (bump l r).admitted = l.admitted ∧ (bump l r).maxWorker = l.maxWorker ∧
    (bump l r).maxConn = l.maxConn ∧ (bump l r).rejected = l.rejected ∧
    (bump l r).staleWakes = l.staleWakes ∧ (bump l r).ready = l.ready ∧
    (bump l r).completed + (bump l r).relPeer + (bump l r).relTimeout
        + (bump l r).relShutdown + (bump l r).relError
      = l.completed + l.relPeer + l.relTimeout + l.relShutdown + l.relError + 1 := by
  unfold bump
  repeat' split
  all_goals refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, ?_⟩
  all_goals (simp only []; omega)

theorem wf_endSlot (l : Ledger) (i : Nat) (r : Int) (h : WF l)
    (hi : i < l.slots.length) (hl : (nth l.slots i).live = true) : WF (endSlot l i r) := by
  obtain ⟨hc, hg, hp, hf, hn, hw, hcc⟩ := h
  obtain ⟨bs, bf, bp, bk, ba, bw, bc, -, -, -, bsum⟩ := bump_spec (endCore l i) r
  have es : (endCore l i).slots =
      setAt l.slots i { nth l.slots i with live := false, queued := false } := rfl
  have ef : (endCore l i).free = i :: l.free := rfl
  have ek : (endCore l i).parked = l.parked - 1 := rfl
  have ea : (endCore l i).admitted = l.admitted := rfl
  have emw : (endCore l i).maxWorker = l.maxWorker := rfl
  have emc : (endCore l i).maxConn = l.maxConn := rfl
  have esum : (endCore l i).completed + (endCore l i).relPeer + (endCore l i).relTimeout
      + (endCore l i).relShutdown + (endCore l i).relError
      = l.completed + l.relPeer + l.relTimeout + l.relShutdown + l.relError := rfl
  have ep : (endCore l i).perConn = upd l.perConn (nth l.slots i).conn
      (if l.perConn (nth l.slots i).conn ≤ 1 then 0
       else l.perConn (nth l.slots i).conn - 1) := rfl
  have hni : i ∉ l.free := fun hm => by
    have := (hf i hm).2; rw [hl] at this; cases this
  unfold endSlot
  constructor
  · omega
  · rw [bk, bs, ek, es, cnt_setAt _ _ _ _ hi]
    simp only [liveP, hl, b2i]; simp; omega
  · intro c
    rw [bp, bs, ep, es, cnt_setAt _ _ _ _ hi]
    have hpc := hp c
    have hps := hp (nth l.slots i).conn
    have hnn := cnt_nonneg (onConn (nth l.slots i).conn)
      (setAt l.slots i { nth l.slots i with live := false, queued := false })
    rw [cnt_setAt _ _ _ _ hi] at hnn
    simp only [onConn, hl, b2i, upd] at *
    by_cases hcc' : c = (nth l.slots i).conn
    · subst hcc'; simp at *; split <;> omega
    · have : ¬ (nth l.slots i).conn = c := fun e => hcc' e.symm
      simp [hcc', this] at *; omega
  · intro j hj
    rw [bs, es, length_setAt, nth_setAt]
    rw [bf, ef] at hj
    rcases List.mem_cons.1 hj with rfl | hj
    · exact ⟨hi, by simp [hi]⟩
    · refine ⟨(hf j hj).1, ?_⟩
      split
      · rfl
      · exact (hf j hj).2
  · rw [bf, ef]; exact List.nodup_cons.2 ⟨hni, hn⟩
  · rw [bk, bw, ek, emw]; omega
  · intro c
    rw [bp, bc, ep, emc]
    have := hcc c
    have hs := hcc (nth l.slots i).conn
    simp only [upd]
    split
    · split <;> omega
    · exact this

theorem wf_grow (l : Ledger) (h : WF l) : WF (grow l) := by
  obtain ⟨hc, hg, hp, hf, hn, hw, hcc⟩ := h
  unfold grow
  split
  · rename_i hfree
    constructor
    · exact hc
    · show l.parked = cnt liveP (l.slots ++ [dead])
      rw [cnt_append1]; simp [liveP, dead, b2i]; exact hg
    · intro c
      show l.perConn c = cnt (onConn c) (l.slots ++ [dead])
      rw [cnt_append1]; simp [onConn, dead, b2i]; exact hp c
    · intro j hj
      have : j = l.slots.length := by simpa using hj
      subst this
      refine ⟨by simp, ?_⟩
      show (nth (l.slots ++ [dead]) l.slots.length).live = false
      rw [nth_append1]; simp [dead]
    · show [l.slots.length].Nodup
      simp
    · exact hw
    · exact hcc
  · exact ⟨hc, hg, hp, hf, hn, hw, hcc⟩

theorem wf_place (l : Ledger) (rest : List Nat) (i : Nat) (c : Int) (h : WF l)
    (hfree : l.free = i :: rest) (hw' : l.parked < l.maxWorker)
    (hc' : l.perConn c < l.maxConn) : WF (place l rest i c) := by
  obtain ⟨hc, hg, hp, hf, hn, hw, hcc⟩ := h
  have hi := (hf i (by rw [hfree]; exact List.mem_cons_self)).1
  have hl := (hf i (by rw [hfree]; exact List.mem_cons_self)).2
  rw [hfree] at hn
  obtain ⟨hni, hnr⟩ := List.nodup_cons.1 hn
  unfold place
  constructor
  · show l.admitted + 1 = l.completed + l.relPeer + l.relTimeout + l.relShutdown
      + l.relError + (l.parked + 1)
    omega
  · show l.parked + 1 = cnt liveP (setAt l.slots i _)
    rw [cnt_setAt _ _ _ _ hi]; simp [liveP, hl, b2i]; omega
  · intro c2
    show upd l.perConn c (l.perConn c + 1) c2 = cnt (onConn c2) (setAt l.slots i _)
    rw [cnt_setAt _ _ _ _ hi]
    have := hp c2
    simp only [onConn, hl, b2i, upd]
    by_cases e : c2 = c
    · subst e; simp; omega
    · have : ¬ c = c2 := fun e' => e e'.symm
      simp [e, this]; omega
  · intro j hj
    show j < (setAt l.slots i _).length ∧ (nth (setAt l.slots i _) j).live = false
    have hjf : j ∈ l.free := by rw [hfree]; exact List.mem_cons_of_mem _ hj
    have hne : i ≠ j := fun e => hni (e ▸ hj)
    rw [length_setAt, nth_setAt]
    exact ⟨(hf j hjf).1, by simp [hne]; exact (hf j hjf).2⟩
  · exact hnr
  · show l.parked + 1 ≤ l.maxWorker ∨ l.parked + 1 ≤ 0; omega
  · intro c2
    show upd l.perConn c (l.perConn c + 1) c2 ≤ l.maxConn ∨ _ ≤ 0
    have := hcc c2
    simp only [upd]
    split
    · omega
    · exact this

theorem grow_free_ne (l : Ledger) : (grow l).free ≠ [] := by
  unfold grow; split
  · simp
  · rename_i h; simp [h]

theorem grow_fields (l : Ledger) :
    (grow l).parked = l.parked ∧ (grow l).perConn = l.perConn ∧
    (grow l).maxWorker = l.maxWorker ∧ (grow l).maxConn = l.maxConn := by
  unfold grow; split <;> exact ⟨rfl, rfl, rfl, rfl⟩

theorem wf_admit (l : Ledger) (c : Int) (h : WF l) : WF (admitReq l c).1 := by
  unfold admitReq
  split
  · obtain ⟨hc, hg, hp, hf, hn, hw, hcc⟩ := h
    exact ⟨hc, hg, hp, hf, hn, hw, hcc⟩
  · rename_i hacc
    obtain ⟨gk, gp, gw, gc⟩ := grow_fields l
    split
    · rename_i i rest hfree
      exact wf_place (grow l) rest i c (wf_grow l h) hfree (by rw [gk, gw]; omega)
        (by rw [gp, gc]; omega)
    · exact h

theorem isLive_spec (l : Ledger) (s g : Int) (h : l.isLive s g = true) :
    s.toNat < l.slots.length ∧ (nth l.slots s.toNat).live = true
      ∧ (nth l.slots s.toNat).gen = g := by
  simp [Ledger.isLive] at h
  obtain ⟨⟨⟨h0, h1⟩, h2⟩, h3⟩ := h
  exact ⟨by omega, h2, h3⟩

theorem wf_finish (l : Ledger) (s g r : Int) (h : WF l) : WF (finish l s g r).1 := by
  unfold finish
  split
  · rename_i hl
    obtain ⟨hi, hlive, -⟩ := isLive_spec l s g hl
    exact wf_endSlot l s.toNat r h hi hlive
  · exact h

theorem wf_setQ (l : Ledger) (i : Nat) (b : Bool) (h : WF l) (hi : i < l.slots.length) :
    WF (setQ l i b) := by
  obtain ⟨hc, hg, hp, hf, hn, hw, hcc⟩ := h
  unfold setQ
  constructor
  · exact hc
  · show l.parked = cnt liveP (setAt l.slots i _)
    rw [cnt_setAt _ _ _ _ hi]; simp only [liveP]; omega
  · intro c
    show l.perConn c = cnt (onConn c) (setAt l.slots i _)
    rw [cnt_setAt _ _ _ _ hi]; have := hp c; simp only [onConn]; omega
  · intro j hj
    show j < (setAt l.slots i _).length ∧ (nth (setAt l.slots i _) j).live = false
    rw [length_setAt, nth_setAt]
    refine ⟨(hf j hj).1, ?_⟩
    split
    · rename_i e; rw [e.1]; exact (hf j hj).2
    · exact (hf j hj).2
  · exact hn
  · exact hw
  · exact hcc

theorem wf_markReady (l : Ledger) (s g : Int) (h : WF l) : WF (markReady l s g).1 := by
  unfold markReady
  split
  · rename_i hl
    obtain ⟨hi, -, -⟩ := isLive_spec l s g hl
    split
    · exact h
    · obtain ⟨hc, hg, hp, hf, hn, hw, hcc⟩ := wf_setQ l s.toNat true h hi
      exact ⟨hc, hg, hp, hf, hn, hw, hcc⟩
  · exact h

theorem wf_wake (l : Ledger) (s g : Int) (h : WF l) : WF (wake l s g).1 := by
  unfold wake
  split
  · exact wf_markReady l s g h
  · obtain ⟨hc, hg, hp, hf, hn, hw, hcc⟩ := h
    exact ⟨hc, hg, hp, hf, hn, hw, hcc⟩

theorem wf_takeReady (l : Ledger) (h : WF l) : WF (takeReady l).1 := by
  obtain ⟨hc, hg, hp, hf, hn, hw, hcc⟩ := h
  exact ⟨hc, hg, hp, hf, hn, hw, hcc⟩

theorem wf_beginPoll (l : Ledger) (s g : Int) (h : WF l) : WF (beginPoll l s g).1 := by
  unfold beginPoll
  split
  · rename_i hl
    have hl' : l.isLive s g = true := by
      cases hq : l.isLive s g <;> simp [hq] at hl ⊢
    obtain ⟨hi, -, -⟩ := isLive_spec l s g hl'
    exact wf_setQ l s.toNat false h hi
  · exact h

theorem endSlot_length (l : Ledger) (i : Nat) (r : Int) :
    (endSlot l i r).slots.length = l.slots.length := by
  unfold endSlot
  rw [(bump_spec (endCore l i) r).1]
  show (setAt l.slots i _).length = _
  exact length_setAt _ _ _

theorem wf_sweepFold (p : Slot → Bool) (r : Int) :
    ∀ (is : List Nat) (acc : Ledger × List Nat), WF acc.1 →
      (∀ i ∈ is, i < acc.1.slots.length) →
      WF (is.foldl (sweepStep p r) acc).1 ∧
        (is.foldl (sweepStep p r) acc).1.slots.length = acc.1.slots.length
  | [], acc, h, _ => ⟨h, rfl⟩
  | i :: is, acc, h, hr => by
    have hi := hr i List.mem_cons_self
    have hstep : WF (sweepStep p r acc i).1 ∧
        (sweepStep p r acc i).1.slots.length = acc.1.slots.length := by
      unfold sweepStep
      split
      · rename_i hc
        have hl : (nth acc.1.slots i).live = true := by
          cases hq : (nth acc.1.slots i).live <;> simp [hq] at hc ⊢
        exact ⟨wf_endSlot acc.1 i r h hi hl, endSlot_length acc.1 i r⟩
      · exact ⟨h, rfl⟩
    have ih := wf_sweepFold p r is (sweepStep p r acc i) hstep.1
      (fun j hj => by rw [hstep.2]; exact hr j (List.mem_cons_of_mem _ hj))
    exact ⟨ih.1, by rw [List.foldl_cons, ih.2, hstep.2]⟩

theorem wf_sweep (p : Slot → Bool) (r : Int) (l : Ledger) (h : WF l) : WF (sweep p r l).1 :=
  (wf_sweepFold p r (List.range l.slots.length) (l, []) h
    (fun _ hi => List.mem_range.1 hi)).1

theorem wf_closeConn (l : Ledger) (c : Int) (h : WF l) : WF (closeConn l c).1 := by
  unfold closeConn
  split
  · exact h
  · exact wf_sweep _ _ l h

theorem wf_drainDeadline (l : Ledger) (h : WF l) : WF (drainDeadline l).1 :=
  wf_sweep _ _ l h

/-! ## Traces -/

inductive Event where
  | park (conn : Int)
  | finish (slot gen reason : Int)
  | wake (slot gen : Int)
  | ready (slot gen : Int)
  | take
  | poll (slot gen : Int)
  | close (conn : Int)
  | drain

def step (l : Ledger) : Event → Ledger
  | .park c => (admitReq l c).1
  | .finish s g r => (finish l s g r).1
  | .wake s g => (wake l s g).1
  | .ready s g => (markReady l s g).1
  | .take => (takeReady l).1
  | .poll s g => (beginPoll l s g).1
  | .close c => (closeConn l c).1
  | .drain => (drainDeadline l).1

def run (l : Ledger) (es : List Event) : Ledger := es.foldl step l

theorem wf_step (l : Ledger) (e : Event) (h : WF l) : WF (step l e) := by
  cases e with
  | park c => exact wf_admit l c h
  | finish s g r => exact wf_finish l s g r h
  | wake s g => exact wf_wake l s g h
  | ready s g => exact wf_markReady l s g h
  | take => exact wf_takeReady l h
  | poll s g => exact wf_beginPoll l s g h
  | close c => exact wf_closeConn l c h
  | drain => exact wf_drainDeadline l h

theorem wf_run (l : Ledger) (es : List Event) (h : WF l) : WF (run l es) := by
  induction es generalizing l with
  | nil => exact h
  | cons e es ih => exact ih (step l e) (wf_step l e h)

/-- Every trace from an empty ledger keeps the invariant. -/
theorem run_wf (w c : Int) (es : List Event) : WF (run (init w c) es) :=
  wf_run _ es (wf_init w c)

theorem step_maxWorker (l : Ledger) (e : Event) :
    (step l e).maxWorker = l.maxWorker ∧ (step l e).maxConn = l.maxConn := by
  have hend : ∀ (l : Ledger) (i : Nat) (r : Int),
      (endSlot l i r).maxWorker = l.maxWorker ∧ (endSlot l i r).maxConn = l.maxConn := by
    intro l i r
    obtain ⟨-, -, -, -, -, bw, bc, -⟩ := bump_spec (endCore l i) r
    exact ⟨bw, bc⟩
  have hsw : ∀ (p : Slot → Bool) (r : Int) (is : List Nat) (acc : Ledger × List Nat),
      (is.foldl (sweepStep p r) acc).1.maxWorker = acc.1.maxWorker ∧
      (is.foldl (sweepStep p r) acc).1.maxConn = acc.1.maxConn := by
    intro p r is
    induction is with
    | nil => intro acc; exact ⟨rfl, rfl⟩
    | cons i is ih =>
      intro acc
      have h1 : (sweepStep p r acc i).1.maxWorker = acc.1.maxWorker ∧
          (sweepStep p r acc i).1.maxConn = acc.1.maxConn := by
        unfold sweepStep; split
        · exact hend _ _ _
        · exact ⟨rfl, rfl⟩
      have h2 := ih (sweepStep p r acc i)
      exact ⟨by rw [List.foldl_cons, h2.1, h1.1], by rw [List.foldl_cons, h2.2, h1.2]⟩
  cases e with
  | park c =>
    simp only [step, admitReq]
    split
    · exact ⟨rfl, rfl⟩
    · split
      · obtain ⟨-, -, gw, gc⟩ := grow_fields l
        exact ⟨gw, gc⟩
      · exact ⟨rfl, rfl⟩
  | finish s g r =>
    simp only [step, finish]; split
    · exact hend _ _ _
    · exact ⟨rfl, rfl⟩
  | wake s g =>
    simp only [step, wake, markReady]
    repeat' split
    all_goals exact ⟨rfl, rfl⟩
  | ready s g =>
    simp only [step, markReady]
    repeat' split
    all_goals exact ⟨rfl, rfl⟩
  | take => exact ⟨rfl, rfl⟩
  | poll s g =>
    simp only [step, beginPoll]; split <;> exact ⟨rfl, rfl⟩
  | close c =>
    simp only [step, closeConn]; split
    · exact ⟨rfl, rfl⟩
    · exact hsw _ _ _ _
  | drain => exact hsw _ _ _ _

theorem run_max (l : Ledger) (es : List Event) :
    (run l es).maxWorker = l.maxWorker ∧ (run l es).maxConn = l.maxConn := by
  induction es generalizing l with
  | nil => exact ⟨rfl, rfl⟩
  | cons e es ih =>
    have h1 := step_maxWorker l e
    have h2 := ih (step l e)
    exact ⟨h2.1.trans h1.1, h2.2.trans h1.2⟩

/-- The per-worker limit, on live slots: never more parked requests than
`max_parked_per_worker` (none at all for a limit below 1). -/
theorem run_parked_le (w c : Int) (es : List Event) :
    cnt liveP (run (init w c) es).slots ≤ w ∨ cnt liveP (run (init w c) es).slots ≤ 0 := by
  have h := run_wf w c es
  have hm := (run_max (init w c) es).1
  have := h.capW
  rw [h.gauge, hm] at this
  exact this

/-- The per-connection limit, on live slots. -/
theorem run_conn_le (w c : Int) (es : List Event) (k : Int) :
    cnt (onConn k) (run (init w c) es).slots ≤ c
      ∨ cnt (onConn k) (run (init w c) es).slots ≤ 0 := by
  have h := run_wf w c es
  have hm := (run_max (init w c) es).2
  have := h.capC k
  rw [h.perc k, hm] at this
  exact this

/-- The conservation identity behind `ParkStats`. -/
theorem run_conserved (w c : Int) (es : List Event) :
    (run (init w c) es).admitted =
      (run (init w c) es).completed + (run (init w c) es).relPeer
        + (run (init w c) es).relTimeout + (run (init w c) es).relShutdown
        + (run (init w c) es).relError + (run (init w c) es).parked :=
  (run_wf w c es).conserved

/-! ## Limits and exactly-once -/

/-- An admit at either limit refuses the request and changes nothing but
`rejected`. -/
theorem admit_reject (l : Ledger) (c : Int)
    (h : l.maxWorker ≤ l.parked ∨ l.maxConn ≤ l.perConn c) :
    admitReq l c = ({ l with rejected := l.rejected + 1 }, -1) := by
  unfold admitReq; rw [if_pos h]

/-- A terminal event for a handle that is not live changes nothing. -/
theorem finish_dead (l : Ledger) (s g r : Int) (h : l.isLive s g = false) :
    finish l s g r = (l, false) := by
  unfold finish; simp [h]

/-- A wake for a handle that is not live only counts a stale wake. -/
theorem wake_dead (l : Ledger) (s g : Int) (h : l.isLive s g = false) :
    wake l s g = ({ l with staleWakes := l.staleWakes + 1 }, false) := by
  unfold wake markReady; simp [h]

theorem endSlot_not_live (l : Ledger) (s g r : Int) (h : l.isLive s g = true) :
    (endSlot l s.toNat r).isLive s g = false := by
  obtain ⟨hi, -, -⟩ := isLive_spec l s g h
  have hs : (endSlot l s.toNat r).slots =
      setAt l.slots s.toNat { nth l.slots s.toNat with live := false, queued := false } := by
    unfold endSlot; rw [(bump_spec (endCore l s.toNat) r).1]; rfl
  unfold Ledger.isLive
  rw [hs, nth_setAt]
  simp [hi]

/-- Exactly once: after its terminal event, a second one for the same
`(slot, generation)` is refused and changes nothing. -/
theorem finish_once (l : Ledger) (s g r r' : Int) (h : (finish l s g r).2 = true) :
    finish (finish l s g r).1 s g r' = ((finish l s g r).1, false) := by
  have hl : l.isLive s g = true := by
    cases hq : l.isLive s g
    · simp [finish, hq] at h
    · rfl
  have : (finish l s g r).1 = endSlot l s.toNat r := by simp [finish, hl]
  rw [this]
  exact finish_dead _ _ _ _ (endSlot_not_live l s g r hl)

/-- A wake that arrives after the terminal event is a counted no-op. -/
theorem wake_after_finish (l : Ledger) (s g r : Int) (h : (finish l s g r).2 = true) :
    (wake (finish l s g r).1 s g).2 = false := by
  have hl : l.isLive s g = true := by
    cases hq : l.isLive s g
    · simp [finish, hq] at h
    · rfl
  have : (finish l s g r).1 = endSlot l s.toNat r := by simp [finish, hl]
  rw [this, wake_dead _ _ _ (endSlot_not_live l s g r hl)]

end Flare.Kernels.ParkLedger
