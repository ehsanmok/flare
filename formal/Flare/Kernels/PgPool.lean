/-!
# Postgres pool ledger (pg/_pool_ledger.mojo)

Each worker thread has one sub-pool of at most `cap` connections to the
database. `PgPoolLedger` is its accounting: which call holds which slot,
which calls wait and in what order, when a waiter has waited too long, and
when a fresh connection may be attempted after a failure. Every lease,
return, close, wait, expiry and handoff of `flare/pg/pool.mojo` goes through
it; the sockets and wakers live there.

A slot is `free`, `idle` (it holds a reusable connection) or `leased` to one
call. Calls are named by ids the driver never reuses.

Theorems (all over the transliterated model below):
* `run_wf`: every trace from `init` keeps `WF`. From it:
  `run_bounded` (`open ≤ cap`), `run_conserves` (`open = idle + leased` and
  `opened - closed = open`), `run_no_idle_while_waiting` (with a call
  waiting there is no idle connection and no free slot) and
  `run_waiters_bounded` (`waiting ≤ max_waiters`).
* `finish_not_owner` (exactly once): `finish` by anyone but the slot's owner
  changes nothing and wakes nobody; `finish_ends_lease`: with nobody
  waiting, the owner's `finish` leaves the slot free or idle, so a second
  `finish` is a no-op; `finish_handoff`: with a call waiting, the slot is
  leased to that call.
* `finish_fifo`: the call a `finish` hands off to is the oldest waiter, and
  with nobody waiting nobody is woken (`finish_no_waiter`).
* `finish_live_only_clean` (reuse only clean, broken never kept): after the
  owner's `finish` the slot holds a reusable connection, idle or handed to
  the next waiter, only if the owner called it clean and the connection was
  not marked broken (`finish_idle_only_clean`, `finish_broken_not_live`).
* `leave_gone`, `expire_gone`, `expire_not_waiting`, `expire_head` (expired
  never lease): with distinct call ids in the queue, a call that left or
  expired is no longer in it; `expire` removes exactly a prefix of waiters
  whose deadline has passed, and whoever is then first has a later
  deadline. A `finish` hands off only to the head of the queue
  (`finish_fifo`), so a call that left or expired is never leased a slot.
* `acquire_backoff`: inside the backoff window an `acquire` that would need
  a new connection is refused and reserves nothing.

Representation notes. The Mojo ledger keeps parallel arrays `slot_state`,
`slot_owner`, `slot_live`, `slot_broken`; the model keeps one `Slot` per
index. `wait_call` / `wait_deadline` are one list of pairs. `finish` in Mojo
releases the slot and then leases or reserves it for the next waiter in
steps; the model writes the net effect of each of its four outcomes.

Not proved here (covered by `tests/pg/test_pg_pool_ledger.mojo`,
`fuzz/prop_pg_pool_ledger.mojo` and the `pg_pool.trace` difftest): that call
ids are never reused (the driver's counter), which is the distinct-ids
hypothesis of `leave_gone` and `expire_not_waiting`, and that the driver
calls `finish` clean only for an established connection outside a
transaction.
-/
namespace Flare.Kernels.PgPool

inductive St where
  | free | idle | leased
  deriving DecidableEq, Repr

structure Slot where
  st : St
  owner : Int
  live : Bool
  broken : Bool
  deriving DecidableEq, Repr

def vacant : Slot := ⟨.free, -1, false, false⟩

def nth : List Slot → Nat → Slot
  | [], _ => vacant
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

/-- The slot is in state `x`. -/
def is (x : St) : Slot → Bool := fun s => decide (s.st = x)

theorem length_setAt (ss : List Slot) (i : Nat) (x : Slot) :
    (setAt ss i x).length = ss.length := by
  induction ss generalizing i with
  | nil => rfl
  | cons s ss ih =>
    cases i with
    | zero => rfl
    | succ i => simp [setAt, ih]

theorem nth_setAt_same (ss : List Slot) (i : Nat) (x : Slot) (h : i < ss.length) :
    nth (setAt ss i x) i = x := by
  induction ss generalizing i with
  | nil => simp at h
  | cons s ss ih =>
    cases i with
    | zero => rfl
    | succ i => simpa [setAt, nth] using ih i (by simpa using h)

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

theorem cnt_nonneg (p : Slot → Bool) (ss : List Slot) : 0 ≤ cnt p ss := by
  induction ss with
  | nil => simp [cnt]
  | cons s ss ih => have := b2i_nonneg (p s); simp only [cnt]; omega

theorem cnt_partition (ss : List Slot) :
    cnt (is .free) ss + cnt (is .idle) ss + cnt (is .leased) ss = (ss.length : Int) := by
  induction ss with
  | nil => simp [cnt]
  | cons s ss ih =>
    have e : ∀ x : St, b2i (decide (x = St.free)) + b2i (decide (x = St.idle))
        + b2i (decide (x = St.leased)) = 1 := by
      intro x; cases x <;> simp [b2i]
    have := e s.st
    simp only [cnt, List.length_cons, is]
    omega

theorem cnt_pos (x : St) (ss : List Slot) (i : Nat) (hi : i < ss.length)
    (hs : (nth ss i).st = x) : 1 ≤ cnt (is x) ss := by
  induction ss generalizing i with
  | nil => simp at hi
  | cons s ss ih =>
    cases i with
    | zero =>
      have := cnt_nonneg (is x) ss
      simp only [nth] at hs
      simp only [cnt, is, hs, b2i]; simp; omega
    | succ i =>
      have := ih i (by simpa using hi) (by simpa [nth] using hs)
      have := b2i_nonneg (is x s)
      simp only [cnt]; omega

theorem cnt_setAt_same_st (x : St) (ss : List Slot) (i : Nat) (s : Slot)
    (h : i < ss.length) (hs : s.st = (nth ss i).st) :
    cnt (is x) (setAt ss i s) = cnt (is x) ss := by
  rw [cnt_setAt _ _ _ _ h]; simp [is, hs]

theorem cnt_replicate_vacant (x : St) (n : Nat) (hx : x ≠ .free) :
    cnt (is x) (List.replicate n vacant) = 0 := by
  induction n with
  | zero => simp [cnt]
  | succ n ih =>
    have hv : is x vacant = false := by
      cases x <;> simp [is, vacant] at hx ⊢
    simp [List.replicate_succ, cnt, hv, b2i, ih]

/-- mirrors flare/pg/_pool_ledger.mojo#PgPoolLedger._find sha=44f0c909a2e9 at=4bc47ea4 -/
def findSt (x : St) : List Slot → Option Nat
  | [] => none
  | s :: ss =>
    if s.st = x then some 0
    else match findSt x ss with
      | some i => some (i + 1)
      | none => none

theorem findSt_some (x : St) (ss : List Slot) (i : Nat) (h : findSt x ss = some i) :
    i < ss.length ∧ (nth ss i).st = x := by
  induction ss generalizing i with
  | nil => simp [findSt] at h
  | cons s ss ih =>
    unfold findSt at h
    by_cases hs : s.st = x
    · simp only [hs, if_true, Option.some.injEq] at h
      subst h
      exact ⟨by simp, hs⟩
    · simp only [hs, if_false] at h
      cases hf : findSt x ss with
      | none => simp [hf] at h
      | some j =>
        simp only [hf, Option.some.injEq] at h
        subst h
        have := ih j hf
        exact ⟨by simp; omega, by simpa [nth] using this.2⟩

theorem findSt_none (x : St) (ss : List Slot) (h : findSt x ss = none) :
    cnt (is x) ss = 0 := by
  induction ss with
  | nil => simp [cnt]
  | cons s ss ih =>
    unfold findSt at h
    by_cases hs : s.st = x
    · simp [hs] at h
    · simp only [hs, if_false] at h
      cases hf : findSt x ss with
      | none => simp [cnt, is, hs, b2i, ih hf]
      | some j => simp [hf] at h

/-- mirrors flare/pg/_pool_ledger.mojo#PgPoolLedger sha=04591fad19a0 at=4bc47ea4 -/
structure Ledger where
  cap : Int
  maxWaiters : Int
  maxWait : Int
  slots : List Slot
  /-- Waiting calls with their deadlines, oldest first. -/
  queue : List (Int × Int)
  retryAt : Int
  backoff : Int
  opn : Int
  idle : Int
  leased : Int
  broken : Int
  peakOpen : Int
  opened : Int
  closed : Int
  callsOk : Int
  callsFailed : Int

/-- mirrors flare/pg/_pool_ledger.mojo#PgPoolLedger.__init__ sha=e00180e56207 at=4bc47ea4 -/
def init (cap maxWaiters maxWait : Int) : Ledger :=
  { cap := cap, maxWaiters := maxWaiters, maxWait := maxWait,
    slots := List.replicate cap.toNat vacant, queue := [], retryAt := 0, backoff := 0,
    opn := 0, idle := 0, leased := 0, broken := 0, peakOpen := 0, opened := 0,
    closed := 0, callsOk := 0, callsFailed := 0 }

/-- mirrors flare/pg/_pool_ledger.mojo#PgPoolLedger._lease sha=b32db7a68c1b at=4bc47ea4 -/
def lease (l : Ledger) (i : Nat) (call : Int) : Ledger :=
  { l with slots := setAt l.slots i { nth l.slots i with st := .leased, owner := call },
           leased := l.leased + 1 }

/-- mirrors flare/pg/_pool_ledger.mojo#PgPoolLedger._reserve sha=c482ce3ab903 at=4bc47ea4 -/
def reserve (l : Ledger) (i : Nat) (call : Int) : Ledger :=
  { l with slots := setAt l.slots i
             { nth l.slots i with st := .leased, owner := call, live := false },
           leased := l.leased + 1, opn := l.opn + 1, opened := l.opened + 1,
           peakOpen := if l.peakOpen < l.opn + 1 then l.opn + 1 else l.peakOpen }

/-- mirrors flare/pg/_pool_ledger.mojo#PgPoolLedger.acquire+ACQ_QUEUED+ACQ_REFUSED sha=ad65f0678f97 at=4bc47ea4 -/
def acquire (l : Ledger) (call now : Int) : Ledger × Int :=
  match findSt .idle l.slots with
  | some i => (lease { l with idle := l.idle - 1 } i call, (i : Int))
  | none =>
    match findSt .free l.slots with
    | some i =>
      if now < l.retryAt then ({ l with callsFailed := l.callsFailed + 1 }, -2)
      else (reserve l i call, (i : Int))
    | none =>
      if l.maxWait ≤ 0 ∨ l.maxWaiters ≤ (l.queue.length : Int) then
        ({ l with callsFailed := l.callsFailed + 1 }, -2)
      else ({ l with queue := l.queue ++ [(call, now + l.maxWait)] }, -1)

/-- mirrors flare/pg/_pool_ledger.mojo#PgPoolLedger.owns sha=95e7e6e05c22 at=4bc47ea4 -/
def owns (l : Ledger) (slot call : Int) : Bool :=
  decide (0 ≤ slot) && decide (slot < (l.slots.length : Int))
    && is .leased (nth l.slots slot.toNat) && decide ((nth l.slots slot.toNat).owner = call)

/-- mirrors flare/pg/_pool_ledger.mojo#PgPoolLedger.mark_broken sha=e662aad76f47 at=4bc47ea4 -/
def markBroken (l : Ledger) (slot call : Int) : Ledger :=
  if owns l slot call && !(nth l.slots slot.toNat).broken then
    { l with slots := setAt l.slots slot.toNat { nth l.slots slot.toNat with broken := true },
             broken := l.broken + 1 }
  else l

/-- The call counter of an outcome (1 ok, 2 failed, anything else none). -/
def tally (l : Ledger) (outcome : Int) : Ledger :=
  if outcome = 1 then { l with callsOk := l.callsOk + 1 }
  else if outcome = 2 then { l with callsFailed := l.callsFailed + 1 }
  else l

/-- mirrors flare/pg/_pool_ledger.mojo#PgPoolLedger.finish+OUT_NONE+OUT_OK+OUT_FAILED+SLOT_FREE+SLOT_IDLE+SLOT_LEASED sha=33fa0581f8b7 at=4bc47ea4 -/
def finish (l : Ledger) (slot call : Int) (clean : Bool) (outcome : Int) : Ledger × Int :=
  if owns l slot call then
    let i := slot.toNat
    let wasBroken := (nth l.slots i).broken
    let keep := clean && !wasBroken
    let t := tally l outcome
    let b := if wasBroken then t.broken - 1 else t.broken
    match l.queue with
    | (next, _) :: rest =>
      if keep then
        ({ t with slots := setAt l.slots i ⟨.leased, next, true, false⟩, queue := rest,
                  broken := b }, next)
      else
        ({ t with slots := setAt l.slots i ⟨.leased, next, false, false⟩, queue := rest,
                  broken := b, closed := t.closed + 1, opened := t.opened + 1,
                  peakOpen := if t.peakOpen < t.opn then t.opn else t.peakOpen }, next)
    | [] =>
      if keep then
        ({ t with slots := setAt l.slots i ⟨.idle, -1, true, false⟩, broken := b,
                  leased := t.leased - 1, idle := t.idle + 1 }, -1)
      else
        ({ t with slots := setAt l.slots i ⟨.free, -1, false, false⟩, broken := b,
                  leased := t.leased - 1, opn := t.opn - 1, closed := t.closed + 1 }, -1)
  else (l, -1)

def dropCall (c : Int) : List (Int × Int) → Option (List (Int × Int))
  | [] => none
  | (x, d) :: rest =>
    if x = c then some rest
    else match dropCall c rest with
      | some r => some ((x, d) :: r)
      | none => none

/-- mirrors flare/pg/_pool_ledger.mojo#PgPoolLedger.leave sha=2e692599264e at=4bc47ea4 -/
def leave (l : Ledger) (call : Int) : Ledger × Bool :=
  match dropCall call l.queue with
  | some q => ({ l with queue := q, callsFailed := l.callsFailed + 1 }, true)
  | none => (l, false)

/-- The waiters whose deadline has passed (a prefix), and the rest. -/
def expireQ (now : Int) : List (Int × Int) → List Int × List (Int × Int)
  | [] => ([], [])
  | (c, d) :: rest =>
    if d ≤ now then ((c :: (expireQ now rest).1), (expireQ now rest).2)
    else ([], (c, d) :: rest)

/-- mirrors flare/pg/_pool_ledger.mojo#PgPoolLedger.expire sha=c0eba73f3bc5 at=4bc47ea4 -/
def expire (l : Ledger) (now : Int) : Ledger × List Int :=
  ({ l with queue := (expireQ now l.queue).2,
            callsFailed := l.callsFailed + ((expireQ now l.queue).1.length : Int) },
   (expireQ now l.queue).1)

/-- mirrors flare/pg/_pool_ledger.mojo#PgPoolLedger.connect_failed+BACKOFF_FIRST_MS+BACKOFF_MAX_MS sha=27fb906eb2b2 at=4bc47ea4 -/
def connectFailed (l : Ledger) (now : Int) : Ledger :=
  let b := if l.backoff = 0 then 50
           else if l.backoff < 1000 then (if l.backoff * 2 < 1000 then l.backoff * 2 else 1000)
           else l.backoff
  { l with backoff := b, retryAt := now + b }

/-- mirrors flare/pg/_pool_ledger.mojo#PgPoolLedger.connect_ok sha=b436cf92b864 at=4bc47ea4 -/
def connectOk (l : Ledger) : Ledger := { l with backoff := 0, retryAt := 0 }

/-! ## Invariant -/

/-- What every reachable ledger satisfies. -/
structure WF (l : Ledger) : Prop where
  len : (l.slots.length : Int) = l.cap
  idleC : l.idle = cnt (is .idle) l.slots
  leasedC : l.leased = cnt (is .leased) l.slots
  openC : l.opn = l.idle + l.leased
  flow : l.opened - l.closed = l.opn
  wait : l.queue ≠ [] → cnt (is .free) l.slots = 0 ∧ cnt (is .idle) l.slots = 0
  waitLe : l.queue = [] ∨ (l.queue.length : Int) ≤ l.maxWaiters

theorem wf_init (cap mw mt : Int) (h : 0 ≤ cap) : WF (init cap mw mt) := by
  constructor
  · simp [init]; omega
  · simp [init, cnt_replicate_vacant]
  · simp [init, cnt_replicate_vacant]
  · simp [init]
  · simp [init]
  · simp [init]
  · simp [init]

theorem wf_lease (l : Ledger) (i : Nat) (call : Int) (h : WF l) (hi : i < l.slots.length)
    (hs : (nth l.slots i).st = .idle) :
    WF (lease { l with idle := l.idle - 1 } i call) := by
  obtain ⟨hlen, hidle, hleased, hopen, hflow, hwait, hle⟩ := h
  have c1 := cnt_setAt (is .idle) l.slots i
    { nth l.slots i with st := .leased, owner := call } hi
  have c2 := cnt_setAt (is .leased) l.slots i
    { nth l.slots i with st := .leased, owner := call } hi
  simp only [is, hs, b2i] at c1 c2
  simp at c1 c2
  have hpos := cnt_pos .idle l.slots i hi hs
  have hq : l.queue = [] := by
    by_cases hq : l.queue = []
    · exact hq
    · have := (hwait hq).2; omega
  constructor
  · simp [lease, length_setAt]; exact hlen
  · simp only [lease]; omega
  · simp only [lease]; omega
  · simp only [lease]; omega
  · simp only [lease]; omega
  · intro hne; simp [lease, hq] at hne
  · left; simp [lease, hq]

theorem wf_reserve (l : Ledger) (i : Nat) (call : Int) (h : WF l) (hi : i < l.slots.length)
    (hs : (nth l.slots i).st = .free) : WF (reserve l i call) := by
  obtain ⟨hlen, hidle, hleased, hopen, hflow, hwait, hle⟩ := h
  have c0 := cnt_setAt (is .free) l.slots i
    { nth l.slots i with st := .leased, owner := call, live := false } hi
  have c1 := cnt_setAt (is .idle) l.slots i
    { nth l.slots i with st := .leased, owner := call, live := false } hi
  have c2 := cnt_setAt (is .leased) l.slots i
    { nth l.slots i with st := .leased, owner := call, live := false } hi
  simp only [is, hs, b2i] at c0 c1 c2
  simp at c0 c1 c2
  have hpos := cnt_pos .free l.slots i hi hs
  have hq : l.queue = [] := by
    by_cases hq : l.queue = []
    · exact hq
    · have := (hwait hq).1; omega
  constructor
  · simp [reserve, length_setAt]; exact hlen
  · simp only [reserve]; omega
  · simp only [reserve]; omega
  · simp only [reserve]; omega
  · simp only [reserve]; omega
  · intro hne; simp [reserve, hq] at hne
  · left; simp [reserve, hq]

theorem wf_acquire (l : Ledger) (call now : Int) (h : WF l) : WF (acquire l call now).1 := by
  unfold acquire
  cases hi : findSt .idle l.slots with
  | some i =>
    obtain ⟨hlt, hst⟩ := findSt_some _ _ _ hi
    exact wf_lease l i call h hlt hst
  | none =>
    cases hf : findSt .free l.slots with
    | some i =>
      obtain ⟨hlt, hst⟩ := findSt_some _ _ _ hf
      simp only
      split
      · exact ⟨h.len, h.idleC, h.leasedC, h.openC, h.flow, h.wait, h.waitLe⟩
      · exact wf_reserve l i call h hlt hst
    | none =>
      simp only
      split
      · exact ⟨h.len, h.idleC, h.leasedC, h.openC, h.flow, h.wait, h.waitLe⟩
      · rename_i hc
        refine ⟨h.len, h.idleC, h.leasedC, h.openC, h.flow, ?_, ?_⟩
        · intro _; exact ⟨findSt_none _ _ hf, findSt_none _ _ hi⟩
        · right; simp only [List.length_append, List.length_cons, List.length_nil]; omega

theorem owns_spec (l : Ledger) (slot call : Int) (h : owns l slot call = true) :
    slot.toNat < l.slots.length ∧ (nth l.slots slot.toNat).st = .leased ∧
    (nth l.slots slot.toNat).owner = call := by
  simp only [owns, is, Bool.and_eq_true, decide_eq_true_eq] at h
  obtain ⟨⟨⟨h0, h1⟩, h2⟩, h3⟩ := h
  exact ⟨by omega, h2, h3⟩

theorem tally_spec (l : Ledger) (o : Int) :
    (tally l o).slots = l.slots ∧ (tally l o).queue = l.queue ∧ (tally l o).cap = l.cap ∧
    (tally l o).maxWaiters = l.maxWaiters ∧ (tally l o).opn = l.opn ∧
    (tally l o).idle = l.idle ∧ (tally l o).leased = l.leased ∧
    (tally l o).opened = l.opened ∧ (tally l o).closed = l.closed := by
  unfold tally
  repeat' split
  all_goals exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

theorem wf_finish (l : Ledger) (slot call : Int) (clean : Bool) (o : Int) (h : WF l) :
    WF (finish l slot call clean o).1 := by
  unfold finish
  by_cases ho : owns l slot call = true
  · obtain ⟨hi, hst, -⟩ := owns_spec l slot call ho
    obtain ⟨hlen, hidle, hleased, hopen, hflow, hwait, hle⟩ := h
    obtain ⟨ts, tq, tc, tw, to, ti, tl, tod, tcl⟩ := tally_spec l o
    have c0 := fun x => cnt_setAt (is .free) l.slots slot.toNat x hi
    have c1 := fun x => cnt_setAt (is .idle) l.slots slot.toNat x hi
    have c2 := fun x => cnt_setAt (is .leased) l.slots slot.toNat x hi
    simp only [is, hst, b2i] at c0 c1 c2
    simp only [ho, if_true]
    cases hq : l.queue with
    | nil =>
      simp only
      split
      · have a0 := c0 ⟨.idle, -1, true, false⟩
        have a1 := c1 ⟨.idle, -1, true, false⟩
        have a2 := c2 ⟨.idle, -1, true, false⟩
        simp at a0 a1 a2
        constructor
        · simp [length_setAt]; omega
        · dsimp only; omega
        · dsimp only; omega
        · simp only; omega
        · simp only; omega
        · intro hne; simp [tq, hq] at hne
        · left; simp [tq, hq]
      · have a0 := c0 ⟨.free, -1, false, false⟩
        have a1 := c1 ⟨.free, -1, false, false⟩
        have a2 := c2 ⟨.free, -1, false, false⟩
        simp at a0 a1 a2
        constructor
        · simp [length_setAt]; omega
        · dsimp only; omega
        · dsimp only; omega
        · simp only; omega
        · simp only; omega
        · intro hne; simp [tq, hq] at hne
        · left; simp [tq, hq]
    | cons w rest =>
      obtain ⟨next, dl⟩ := w
      have hne : l.queue ≠ [] := by simp [hq]
      obtain ⟨w0, w1⟩ := hwait hne
      have hlen2 : l.queue = [] ∨ (l.queue.length : Int) ≤ l.maxWaiters := hle
      simp only [hq, List.length_cons] at hlen2
      simp only
      split
      · have a0 := c0 ⟨.leased, next, true, false⟩
        have a1 := c1 ⟨.leased, next, true, false⟩
        have a2 := c2 ⟨.leased, next, true, false⟩
        simp at a0 a1 a2
        constructor
        · simp [length_setAt]; omega
        · dsimp only; omega
        · dsimp only; omega
        · simp only; omega
        · simp only; omega
        · intro _; dsimp only; exact ⟨by omega, by omega⟩
        · right
          rcases hlen2 with h0 | h0
          · simp at h0
          · simp only; omega
      · have a0 := c0 ⟨.leased, next, false, false⟩
        have a1 := c1 ⟨.leased, next, false, false⟩
        have a2 := c2 ⟨.leased, next, false, false⟩
        simp at a0 a1 a2
        constructor
        · simp [length_setAt]; omega
        · dsimp only; omega
        · dsimp only; omega
        · simp only; omega
        · simp only; omega
        · intro _; dsimp only; exact ⟨by omega, by omega⟩
        · right
          rcases hlen2 with h0 | h0
          · simp at h0
          · simp only; omega
  · simp only [ho]; exact h

theorem dropCall_length (c : Int) (q r : List (Int × Int)) (h : dropCall c q = some r) :
    r.length + 1 = q.length := by
  induction q generalizing r with
  | nil => simp [dropCall] at h
  | cons x rest ih =>
    obtain ⟨a, d⟩ := x
    unfold dropCall at h
    by_cases hx : a = c
    · simp only [hx, if_true, Option.some.injEq] at h
      subst h; simp
    · simp only [hx, if_false] at h
      cases hd : dropCall c rest with
      | none => simp [hd] at h
      | some r' =>
        simp only [hd, Option.some.injEq] at h
        subst h
        have := ih r' hd
        simp; omega

theorem wf_leave (l : Ledger) (call : Int) (h : WF l) : WF (leave l call).1 := by
  unfold leave
  cases hd : dropCall call l.queue with
  | none => exact h
  | some q =>
    have hl := dropCall_length call l.queue q hd
    have hne : l.queue ≠ [] := by
      intro he; rw [he] at hl; simp at hl
    refine ⟨h.len, h.idleC, h.leasedC, h.openC, h.flow, fun _ => h.wait hne, ?_⟩
    rcases h.waitLe with h0 | h0
    · exact absurd h0 hne
    · right; simp only; omega

theorem expireQ_length (now : Int) (q : List (Int × Int)) :
    (expireQ now q).2.length ≤ q.length := by
  induction q with
  | nil => simp [expireQ]
  | cons x rest ih =>
    obtain ⟨c, d⟩ := x
    unfold expireQ
    split
    · simp only [List.length_cons]; omega
    · simp

theorem wf_expire (l : Ledger) (now : Int) (h : WF l) : WF (expire l now).1 := by
  have hl := expireQ_length now l.queue
  refine ⟨h.len, h.idleC, h.leasedC, h.openC, h.flow, ?_, ?_⟩
  · intro hne
    apply h.wait
    intro he
    simp only [expire, he, expireQ] at hne
    exact hne rfl
  · rcases h.waitLe with h0 | h0
    · left; simp [expire, h0, expireQ]
    · right; simp only [expire]; omega

/-- Rewriting a slot without changing its state keeps the invariant. -/
theorem wf_same_st (l : Ledger) (i : Nat) (s : Slot) (b : Int) (h : WF l)
    (hi : i < l.slots.length) (hs : s.st = (nth l.slots i).st) :
    WF { l with slots := setAt l.slots i s, broken := b } := by
  have e := fun x => cnt_setAt_same_st x l.slots i s hi hs
  obtain ⟨hlen, hidle, hleased, hopen, hflow, hwait, hle⟩ := h
  constructor
  · simp [length_setAt]; exact hlen
  · dsimp only; rw [e]; exact hidle
  · dsimp only; rw [e]; exact hleased
  · exact hopen
  · exact hflow
  · intro hne; dsimp only; rw [e, e]; exact hwait hne
  · exact hle

theorem wf_markBroken (l : Ledger) (slot call : Int) (h : WF l) :
    WF (markBroken l slot call) := by
  unfold markBroken
  split
  · rename_i hc
    simp only [Bool.and_eq_true] at hc
    obtain ⟨hi, -, -⟩ := owns_spec l slot call hc.1
    exact wf_same_st l slot.toNat _ _ h hi rfl
  · exact h

/-! ## Traces -/

inductive Event where
  | acquire (call now : Int)
  | finish (slot call : Int) (clean : Bool) (outcome : Int)
  | leave (call : Int)
  | expire (now : Int)
  | markBroken (slot call : Int)
  | connectFailed (now : Int)
  | connectOk

def step (l : Ledger) : Event → Ledger
  | .acquire c n => (acquire l c n).1
  | .finish s c cl o => (finish l s c cl o).1
  | .leave c => (leave l c).1
  | .expire n => (expire l n).1
  | .markBroken s c => markBroken l s c
  | .connectFailed n => connectFailed l n
  | .connectOk => connectOk l

def run (l : Ledger) : List Event → Ledger
  | [] => l
  | e :: es => run (step l e) es

theorem wf_step (l : Ledger) (e : Event) (h : WF l) : WF (step l e) := by
  cases e with
  | acquire c n => exact wf_acquire l c n h
  | finish s c cl o => exact wf_finish l s c cl o h
  | leave c => exact wf_leave l c h
  | expire n => exact wf_expire l n h
  | markBroken s c => exact wf_markBroken l s c h
  | connectFailed n => exact ⟨h.len, h.idleC, h.leasedC, h.openC, h.flow, h.wait, h.waitLe⟩
  | connectOk => exact ⟨h.len, h.idleC, h.leasedC, h.openC, h.flow, h.wait, h.waitLe⟩

theorem run_wf_of (l : Ledger) (es : List Event) (h : WF l) : WF (run l es) := by
  induction es generalizing l with
  | nil => exact h
  | cons e es ih => exact ih (step l e) (wf_step l e h)

theorem run_wf (cap mw mt : Int) (es : List Event) (h : 0 ≤ cap) :
    WF (run (init cap mw mt) es) :=
  run_wf_of _ es (wf_init cap mw mt h)

theorem wf_bounded (l : Ledger) (h : WF l) : l.opn ≤ l.cap := by
  have p := cnt_partition l.slots
  have n := cnt_nonneg (is .free) l.slots
  have := h.len; have := h.idleC; have := h.leasedC; have := h.openC
  omega

/-- The pool never holds more than `cap` connections. -/
theorem run_bounded (cap mw mt : Int) (es : List Event) (h : 0 ≤ cap) :
    (run (init cap mw mt) es).opn ≤ (run (init cap mw mt) es).cap :=
  wf_bounded _ (run_wf cap mw mt es h)

theorem run_conserves (cap mw mt : Int) (es : List Event) (h : 0 ≤ cap) :
    (run (init cap mw mt) es).opn
        = (run (init cap mw mt) es).idle + (run (init cap mw mt) es).leased ∧
    (run (init cap mw mt) es).opened - (run (init cap mw mt) es).closed
        = (run (init cap mw mt) es).opn :=
  ⟨(run_wf cap mw mt es h).openC, (run_wf cap mw mt es h).flow⟩

theorem wf_no_idle_while_waiting (l : Ledger) (h : WF l) (hq : l.queue ≠ []) :
    l.idle = 0 ∧ l.opn = l.cap := by
  obtain ⟨f0, i0⟩ := h.wait hq
  have p := cnt_partition l.slots
  have := h.len; have := h.idleC; have := h.leasedC; have := h.openC
  constructor <;> omega

/-- While a call waits there is no idle connection and no free slot. -/
theorem run_no_idle_while_waiting (cap mw mt : Int) (es : List Event) (h : 0 ≤ cap)
    (hq : (run (init cap mw mt) es).queue ≠ []) :
    (run (init cap mw mt) es).idle = 0 ∧
    (run (init cap mw mt) es).opn = (run (init cap mw mt) es).cap :=
  wf_no_idle_while_waiting _ (run_wf cap mw mt es h) hq

theorem run_waiters_bounded (cap mw mt : Int) (es : List Event) (h : 0 ≤ cap)
    (hq : (run (init cap mw mt) es).queue ≠ []) :
    ((run (init cap mw mt) es).queue.length : Int)
      ≤ (run (init cap mw mt) es).maxWaiters := by
  rcases (run_wf cap mw mt es h).waitLe with h0 | h0
  · exact absurd h0 hq
  · exact h0

/-! ## Leases end once, in order, and only clean connections are kept -/

/-- A `finish` by anyone but the slot's owner changes nothing. -/
theorem finish_not_owner (l : Ledger) (slot call : Int) (clean : Bool) (o : Int)
    (h : owns l slot call = false) : finish l slot call clean o = (l, -1) := by
  unfold finish; simp [h]

/-- The call a `finish` hands off to is the oldest waiter. -/
theorem finish_fifo (l : Ledger) (slot call : Int) (clean : Bool) (o : Int)
    (next d : Int) (rest : List (Int × Int))
    (ho : owns l slot call = true) (hq : l.queue = (next, d) :: rest) :
    (finish l slot call clean o).2 = next ∧ (finish l slot call clean o).1.queue = rest := by
  unfold finish
  simp only [ho, if_true, hq]
  split <;> exact ⟨rfl, rfl⟩

theorem finish_no_waiter (l : Ledger) (slot call : Int) (clean : Bool) (o : Int)
    (hq : l.queue = []) : (finish l slot call clean o).2 = -1 := by
  unfold finish
  split
  · simp only [hq]; split <;> rfl
  · rfl

/-- With nobody waiting, the owner's `finish` ends its lease: a second
`finish` by the same call is then a no-op (`finish_not_owner`). -/
theorem finish_ends_lease (l : Ledger) (slot call : Int) (clean : Bool) (o : Int)
    (ho : owns l slot call = true) (hq : l.queue = []) :
    owns (finish l slot call clean o).1 slot call = false := by
  obtain ⟨hi, -, -⟩ := owns_spec l slot call ho
  unfold finish
  simp only [ho, if_true, hq]
  split
  · simp [owns, is, nth_setAt_same _ _ _ hi]
  · simp [owns, is, nth_setAt_same _ _ _ hi]

/-- A slot is idle after `finish` only if its owner called it clean and the
connection was not marked broken. -/
theorem finish_idle_only_clean (l : Ledger) (slot call : Int) (clean : Bool) (o : Int)
    (ho : owns l slot call = true)
    (h : (nth (finish l slot call clean o).1.slots slot.toNat).st = .idle) :
    clean = true ∧ (nth l.slots slot.toNat).broken = false := by
  obtain ⟨hi, -, -⟩ := owns_spec l slot call ho
  unfold finish at h
  simp only [ho, if_true] at h
  cases hq : l.queue with
  | nil =>
    simp only [hq] at h
    split at h
    · rename_i hk; simpa using hk
    · simp [nth_setAt_same _ _ _ hi] at h
  | cons w rest =>
    simp only [hq] at h
    split at h <;> simp [nth_setAt_same _ _ _ hi] at h

/-- With a call waiting, the owner's `finish` leases the slot to it, with a
reusable connection exactly when the lease ended clean and unbroken. -/
theorem finish_handoff (l : Ledger) (slot call : Int) (clean : Bool) (o : Int)
    (next d : Int) (rest : List (Int × Int))
    (ho : owns l slot call = true) (hq : l.queue = (next, d) :: rest) :
    nth (finish l slot call clean o).1.slots slot.toNat
      = ⟨.leased, next, clean && !(nth l.slots slot.toNat).broken, false⟩ := by
  obtain ⟨hi, -, -⟩ := owns_spec l slot call ho
  unfold finish
  simp only [ho, if_true, hq]
  split
  · rename_i hk; simp [nth_setAt_same _ _ _ hi, hk]
  · rename_i hk; simp [nth_setAt_same _ _ _ hi, hk]

/-- After the owner's `finish` the slot holds a reusable connection only if
the owner called it clean and the connection was not marked broken. -/
theorem finish_live_only_clean (l : Ledger) (slot call : Int) (clean : Bool) (o : Int)
    (ho : owns l slot call = true)
    (h : (nth (finish l slot call clean o).1.slots slot.toNat).live = true) :
    clean = true ∧ (nth l.slots slot.toNat).broken = false := by
  obtain ⟨hi, -, -⟩ := owns_spec l slot call ho
  unfold finish at h
  simp only [ho, if_true] at h
  cases hq : l.queue with
  | nil =>
    simp only [hq] at h
    split at h
    · rename_i hk; simpa using hk
    · simp [nth_setAt_same _ _ _ hi] at h
  | cons w rest =>
    simp only [hq] at h
    split at h
    · rename_i hk; simpa using hk
    · simp [nth_setAt_same _ _ _ hi] at h

/-- A connection marked broken is never handed on or kept as reusable. -/
theorem finish_broken_not_live (l : Ledger) (slot call : Int) (clean : Bool) (o : Int)
    (ho : owns l slot call = true) (hb : (nth l.slots slot.toNat).broken = true) :
    (nth (finish l slot call clean o).1.slots slot.toNat).live = false := by
  obtain ⟨hi, -, -⟩ := owns_spec l slot call ho
  unfold finish
  simp only [ho, if_true, hb]
  cases hq : l.queue with
  | nil => simp [nth_setAt_same _ _ _ hi]
  | cons w rest => simp [nth_setAt_same _ _ _ hi]

/-! ## Waiters that left or expired -/

theorem leave_absent (l : Ledger) (call : Int) (h : dropCall call l.queue = none) :
    leave l call = (l, false) := by
  unfold leave; simp [h]

theorem dropCall_gone (c : Int) (q r : List (Int × Int)) (h : dropCall c q = some r)
    (hn : (q.map Prod.fst).Nodup) : c ∉ r.map Prod.fst := by
  induction q generalizing r with
  | nil => simp [dropCall] at h
  | cons y rest ih =>
    obtain ⟨a, d⟩ := y
    simp only [List.map_cons, List.nodup_cons] at hn
    unfold dropCall at h
    by_cases ha : a = c
    · simp only [ha, if_true, Option.some.injEq] at h
      subst h; subst ha; exact hn.1
    · simp only [ha, if_false] at h
      cases hd : dropCall c rest with
      | none => simp [hd] at h
      | some r' =>
        simp only [hd, Option.some.injEq] at h
        subst h
        simp only [List.map_cons, List.mem_cons, not_or]
        exact ⟨fun e => ha e.symm, ih r' hd hn.2⟩

theorem dropCall_none (c : Int) (q : List (Int × Int)) (h : dropCall c q = none) :
    c ∉ q.map Prod.fst := by
  induction q with
  | nil => simp
  | cons y rest ih =>
    obtain ⟨a, d⟩ := y
    unfold dropCall at h
    by_cases ha : a = c
    · simp [ha] at h
    · simp only [ha, if_false] at h
      cases hd : dropCall c rest with
      | some r => simp [hd] at h
      | none =>
        simp only [List.map_cons, List.mem_cons, not_or]
        exact ⟨fun e => ha e.symm, ih hd⟩

/-- With distinct call ids in the queue, a call that left is no longer
waiting, so no later `finish` hands a slot to it. -/
theorem leave_gone (l : Ledger) (call : Int) (hn : (l.queue.map Prod.fst).Nodup) :
    call ∉ (leave l call).1.queue.map Prod.fst := by
  unfold leave
  cases hd : dropCall call l.queue with
  | some q => exact dropCall_gone call l.queue q hd hn
  | none => exact dropCall_none call l.queue hd

theorem expireQ_sub (now : Int) (q : List (Int × Int)) (x : Int)
    (hx : x ∈ (expireQ now q).2.map Prod.fst) : x ∈ q.map Prod.fst := by
  induction q with
  | nil => simp [expireQ] at hx
  | cons y rest ih =>
    obtain ⟨a, d⟩ := y
    unfold expireQ at hx
    split at hx
    · simp only [List.map_cons, List.mem_cons]; exact Or.inr (ih hx)
    · exact hx

/-- With distinct call ids in the queue, an expired call is no longer
waiting, so no later `finish` hands a slot to it. -/
theorem expire_not_waiting (now : Int) (q : List (Int × Int)) (c : Int)
    (hn : (q.map Prod.fst).Nodup) (h : c ∈ (expireQ now q).1) :
    c ∉ (expireQ now q).2.map Prod.fst := by
  induction q with
  | nil => simp [expireQ] at h
  | cons y rest ih =>
    obtain ⟨a, d⟩ := y
    simp only [List.map_cons, List.nodup_cons] at hn
    unfold expireQ at h ⊢
    split at h
    · rename_i hd
      simp only [hd, if_true]
      simp only [List.mem_cons] at h
      rcases h with h | h
      · subst h; exact fun hm => hn.1 (expireQ_sub now rest c hm)
      · exact ih hn.2 h
    · simp at h

/-- Every expired waiter was in the queue with a deadline that has passed. -/
theorem expire_gone (now : Int) (q : List (Int × Int)) (c : Int)
    (h : c ∈ (expireQ now q).1) : ∃ d, (c, d) ∈ q ∧ d ≤ now := by
  induction q with
  | nil => simp [expireQ] at h
  | cons x rest ih =>
    obtain ⟨a, d⟩ := x
    unfold expireQ at h
    split at h
    · rename_i hd
      simp only [List.mem_cons] at h
      rcases h with h | h
      · exact ⟨d, by simp [h], hd⟩
      · obtain ⟨d', hm, hl⟩ := ih h
        exact ⟨d', by simp [hm], hl⟩
    · simp at h

/-- Whoever is first in line after `expire` has not reached its deadline. -/
theorem expire_head (now : Int) (q : List (Int × Int)) (c d : Int)
    (rest : List (Int × Int)) (h : (expireQ now q).2 = (c, d) :: rest) : now < d := by
  induction q with
  | nil => simp [expireQ] at h
  | cons x tl ih =>
    obtain ⟨a, b⟩ := x
    unfold expireQ at h
    split at h
    · exact ih h
    · rename_i hd
      simp only [List.cons.injEq, Prod.mk.injEq] at h
      omega

/-! ## Reconnect backoff -/

/-- Inside the backoff window, an `acquire` that would open a connection is
refused and reserves nothing. -/
theorem acquire_backoff (l : Ledger) (call now : Int) (i : Nat)
    (hi : findSt .idle l.slots = none) (hf : findSt .free l.slots = some i)
    (hb : now < l.retryAt) :
    (acquire l call now).2 = -2 ∧ (acquire l call now).1.slots = l.slots ∧
    (acquire l call now).1.opened = l.opened ∧ (acquire l call now).1.queue = l.queue := by
  unfold acquire
  simp [hi, hf, hb]

end Flare.Kernels.PgPool
