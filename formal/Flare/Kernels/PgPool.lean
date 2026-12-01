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
* Idle timeout and max lifetime (`setRetire`, `reap`, `take`, `giveBack`,
  which the driver uses in place of `acquire` and `finish`; 0 disables a
  limit). Because the limits are set by an event, `run_wf` and its
  corollaries cover them. `reap_only_idle`: `reap` leaves every slot that is
  not idle exactly as it was, so a leased connection is never closed
  mid-statement. `reap_counts`: each retired connection is counted once in
  `closed` and once in `closedIdle + closedLifetime`. `take_not_due`: a
  reusable connection `take` leases is inside both enabled limits.
  `giveBack_live_fresh`: after `giveBack` the slot is reusable only if it
  came back clean, unbroken and inside its lifetime;
  `giveBack_handoff_expired`: a waiter behind an expired connection gets a
  fresh one. `run_retired_le`: `closedIdle + closedLifetime ≤ closed` on
  every trace.

Representation notes. The Mojo ledger keeps parallel arrays `slot_state`,
`slot_owner`, `slot_live`, `slot_broken`; the model keeps one `Slot` per
index. `wait_call` / `wait_deadline` are one list of pairs. `finish` in Mojo
releases the slot and then leases or reserves it for the next waiter in
steps; the model writes the net effect of each of its four outcomes.
`slot_born` / `slot_idle_at` are the lists `born` / `idleAt`. `reap` loops
over `range(cap)` in Mojo and over the slot indices in the model; `WF.len`
makes them the same.

Not proved here (covered by `tests/pg/test_pg_pool_ledger.mojo`,
`fuzz/prop_pg_pool_ledger.mojo` and the `pg_pool.trace` difftest): that call
ids are never reused (the driver's counter), which is the distinct-ids
hypothesis of `leave_gone` and `expire_not_waiting`, and that the driver
calls `finish` clean only for an established connection outside a
transaction; that the driver writes Terminate on each retired connection,
and that something touches the sub-pool (a call or `stats()`) for an idle
connection to be reaped.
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

/-- mirrors flare/pg/_pool_ledger.mojo#PgPoolLedger sha=be20b2f2a89b at=0a5369c1 -/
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
  /-- 0: idle connections never expire. -/
  idleTimeout : Int
  /-- 0: connections never expire by age. -/
  maxLifetime : Int
  /-- Per slot: when it was reserved for its connection. -/
  born : List Int
  /-- Per slot: when it last went idle through `giveBack`. -/
  idleAt : List Int
  closedIdle : Int
  closedLifetime : Int

/-- mirrors flare/pg/_pool_ledger.mojo#PgPoolLedger.__init__ sha=bd58362298aa at=0a5369c1 -/
def init (cap maxWaiters maxWait : Int) : Ledger :=
  { cap := cap, maxWaiters := maxWaiters, maxWait := maxWait,
    slots := List.replicate cap.toNat vacant, queue := [], retryAt := 0, backoff := 0,
    opn := 0, idle := 0, leased := 0, broken := 0, peakOpen := 0, opened := 0,
    closed := 0, callsOk := 0, callsFailed := 0, idleTimeout := 0, maxLifetime := 0,
    born := List.replicate cap.toNat 0, idleAt := List.replicate cap.toNat 0,
    closedIdle := 0, closedLifetime := 0 }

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

/-! ## Idle timeout and max lifetime -/

/-- mirrors flare/pg/_pool_ledger.mojo#PgPoolLedger.set_retire sha=84e94c895cee at=0a5369c1 -/
def setRetire (l : Ledger) (idleTimeout maxLifetime : Int) : Ledger :=
  { l with idleTimeout := idleTimeout, maxLifetime := maxLifetime }

/-- mirrors flare/pg/_pool_ledger.mojo#PgPoolLedger._life_due sha=c378fb34337b at=0a5369c1 -/
def lifeDue (l : Ledger) (i : Nat) (now : Int) : Bool :=
  decide (0 < l.maxLifetime) && decide (l.maxLifetime ≤ now - l.born.getD i 0)

/-- The idle-timeout test of `PgPoolLedger.reap`. -/
def idleDue (l : Ledger) (i : Nat) (now : Int) : Bool :=
  decide (0 < l.idleTimeout) && decide (l.idleTimeout ≤ now - l.idleAt.getD i 0)

/-- An idle slot goes free; its connection is counted closed. -/
def retireAt (l : Ledger) (i : Nat) : Ledger :=
  { l with slots := setAt l.slots i { nth l.slots i with st := .free, live := false },
           idle := l.idle - 1, opn := l.opn - 1, closed := l.closed + 1 }

/-- One iteration of the loop in `PgPoolLedger.reap`: lifetime wins over the
idle timeout, and a retired slot is appended to the list. -/
def reapOne (now : Int) (p : Ledger × List Int) (i : Nat) : Ledger × List Int :=
  if (nth p.1.slots i).st = .idle then
    if lifeDue p.1 i now then
      (retireAt { p.1 with closedLifetime := p.1.closedLifetime + 1 } i, p.2 ++ [(i : Int)])
    else if idleDue p.1 i now then
      (retireAt { p.1 with closedIdle := p.1.closedIdle + 1 } i, p.2 ++ [(i : Int)])
    else p
  else p

/-- mirrors flare/pg/_pool_ledger.mojo#PgPoolLedger.reap sha=3c24d7235f05 at=0a5369c1 -/
def reap (l : Ledger) (now : Int) : Ledger × List Int :=
  if l.idle = 0 ∨ (l.idleTimeout ≤ 0 ∧ l.maxLifetime ≤ 0) then (l, [])
  else (List.range l.slots.length).foldl (reapOne now) (l, [])

/-- A freshly reserved slot is stamped born at `now`. -/
def stampBorn (l : Ledger) (r now : Int) : Ledger :=
  if 0 ≤ r ∧ (nth l.slots r.toNat).live = false then
    { l with born := l.born.set r.toNat now }
  else l

/-- mirrors flare/pg/_pool_ledger.mojo#PgPoolLedger.take sha=d6870d288b1f at=0a5369c1 -/
def take (l : Ledger) (call now : Int) : Ledger × Int × List Int :=
  let r := reap l now
  let a := acquire r.1 call now
  (stampBorn a.1 a.2 now, a.2, r.2)

/-- `give_back` keeps a clean, unbroken connection only inside its lifetime. -/
def retireLife (l : Ledger) (slot : Int) (clean : Bool) (now : Int) : Bool :=
  clean && !(nth l.slots slot.toNat).broken && lifeDue l slot.toNat now

def bumpLife (l : Ledger) (b : Bool) : Ledger :=
  if b then { l with closedLifetime := l.closedLifetime + 1 } else l

/-- After `finish`: an idle slot is stamped idle at `now`, a slot re-reserved
for a waiter is stamped born at `now`. -/
def stamp (l : Ledger) (i : Nat) (now : Int) : Ledger :=
  if (nth l.slots i).st = .idle then { l with idleAt := l.idleAt.set i now }
  else if (nth l.slots i).st = .leased ∧ (nth l.slots i).live = false then
    { l with born := l.born.set i now }
  else l

/-- mirrors flare/pg/_pool_ledger.mojo#PgPoolLedger.give_back sha=fc24b17e2ed5 at=0a5369c1 -/
def giveBack (l : Ledger) (slot call : Int) (clean : Bool) (outcome now : Int) : Ledger × Int :=
  if owns l slot call then
    let b := retireLife l slot clean now
    let r := finish (bumpLife l b) slot call (clean && !b) outcome
    (stamp r.1 slot.toNat now, r.2)
  else (l, -1)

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

/-! ## The invariant under idle timeout and max lifetime -/

/-- `WF` reads only the accounting fields: a ledger that agrees on them is
as well formed. -/
theorem wf_of_eq (l l' : Ledger) (h : WF l) (hs : l'.slots = l.slots)
    (hq : l'.queue = l.queue) (hc : l'.cap = l.cap) (hm : l'.maxWaiters = l.maxWaiters)
    (ho : l'.opn = l.opn) (hi : l'.idle = l.idle) (hl : l'.leased = l.leased)
    (hod : l'.opened = l.opened) (hcl : l'.closed = l.closed) : WF l' := by
  obtain ⟨a, b, c, d, e, f, g⟩ := h
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [hs, hc]; exact a
  · rw [hi, hs]; exact b
  · rw [hl, hs]; exact c
  · rw [ho, hi, hl]; exact d
  · rw [hod, hcl, ho]; exact e
  · rw [hq, hs]; exact f
  · rw [hq, hm]; exact g

theorem nth_ge (ss : List Slot) (i : Nat) (h : ss.length ≤ i) : nth ss i = vacant := by
  induction ss generalizing i with
  | nil => cases i <;> rfl
  | cons s ss ih =>
    cases i with
    | zero => simp at h
    | succ i => simp only [nth]; exact ih i (by simp at h; omega)

theorem nth_setAt_ne (ss : List Slot) (i j : Nat) (x : Slot) (h : i ≠ j) :
    nth (setAt ss j x) i = nth ss i := by
  induction ss generalizing i j with
  | nil => rfl
  | cons s ss ih =>
    cases j with
    | zero => cases i with
      | zero => exact absurd rfl h
      | succ i => rfl
    | succ j => cases i with
      | zero => rfl
      | succ i => simp only [setAt, nth]; exact ih i j (by omega)

theorem idle_lt (ss : List Slot) (i : Nat) (h : (nth ss i).st = .idle) : i < ss.length := by
  by_cases hi : i < ss.length
  · exact hi
  · rw [nth_ge ss i (by omega)] at h; simp [vacant] at h

theorem wf_retireAt (l : Ledger) (i : Nat) (h : WF l) (hs : (nth l.slots i).st = .idle) :
    WF (retireAt l i) := by
  have hi := idle_lt l.slots i hs
  obtain ⟨hlen, hidle, hleased, hopen, hflow, hwait, hle⟩ := h
  have c0 := cnt_setAt (is .free) l.slots i { nth l.slots i with st := .free, live := false } hi
  have c1 := cnt_setAt (is .idle) l.slots i { nth l.slots i with st := .free, live := false } hi
  have c2 := cnt_setAt (is .leased) l.slots i { nth l.slots i with st := .free, live := false } hi
  simp only [is, hs, b2i] at c0 c1 c2
  simp at c0 c1 c2
  have hpos := cnt_pos .idle l.slots i hi hs
  have hq : l.queue = [] := by
    by_cases hq : l.queue = []
    · exact hq
    · have := (hwait hq).2; omega
  constructor
  · simp [retireAt, length_setAt]; exact hlen
  · simp only [retireAt]; omega
  · simp only [retireAt]; omega
  · simp only [retireAt]; omega
  · simp only [retireAt]; omega
  · intro hne; simp [retireAt, hq] at hne
  · left; simp [retireAt, hq]

theorem wf_reapOne (now : Int) (p : Ledger × List Int) (i : Nat) (h : WF p.1) :
    WF (reapOne now p i).1 := by
  unfold reapOne
  by_cases hs : (nth p.1.slots i).st = .idle
  · rw [if_pos hs]
    split
    · exact wf_retireAt _ i (wf_of_eq _ _ h rfl rfl rfl rfl rfl rfl rfl rfl rfl) hs
    · split
      · exact wf_retireAt _ i (wf_of_eq _ _ h rfl rfl rfl rfl rfl rfl rfl rfl rfl) hs
      · exact h
  · rw [if_neg hs]; exact h

theorem wf_foldl_reapOne (now : Int) (xs : List Nat) (p : Ledger × List Int) (h : WF p.1) :
    WF (xs.foldl (reapOne now) p).1 := by
  induction xs generalizing p with
  | nil => exact h
  | cons i xs ih => simp only [List.foldl]; exact ih _ (wf_reapOne now p i h)

theorem wf_reap (l : Ledger) (now : Int) (h : WF l) : WF (reap l now).1 := by
  unfold reap
  split
  · exact h
  · exact wf_foldl_reapOne now _ (l, []) h

theorem stampBorn_slots (l : Ledger) (r now : Int) : (stampBorn l r now).slots = l.slots := by
  unfold stampBorn; split <;> rfl

theorem wf_stampBorn (l : Ledger) (r now : Int) (h : WF l) : WF (stampBorn l r now) := by
  unfold stampBorn
  split
  · exact wf_of_eq _ _ h rfl rfl rfl rfl rfl rfl rfl rfl rfl
  · exact h

theorem wf_take (l : Ledger) (call now : Int) (h : WF l) : WF (take l call now).1 :=
  wf_stampBorn _ _ _ (wf_acquire _ call now (wf_reap l now h))

theorem stamp_slots (l : Ledger) (i : Nat) (now : Int) : (stamp l i now).slots = l.slots := by
  unfold stamp; split
  · rfl
  · split <;> rfl

theorem wf_stamp (l : Ledger) (i : Nat) (now : Int) (h : WF l) : WF (stamp l i now) := by
  unfold stamp
  split
  · exact wf_of_eq _ _ h rfl rfl rfl rfl rfl rfl rfl rfl rfl
  · split
    · exact wf_of_eq _ _ h rfl rfl rfl rfl rfl rfl rfl rfl rfl
    · exact h

theorem bumpLife_slots (l : Ledger) (b : Bool) : (bumpLife l b).slots = l.slots := by
  unfold bumpLife; split <;> rfl

theorem wf_bumpLife (l : Ledger) (b : Bool) (h : WF l) : WF (bumpLife l b) := by
  unfold bumpLife
  split
  · exact wf_of_eq _ _ h rfl rfl rfl rfl rfl rfl rfl rfl rfl
  · exact h

theorem owns_bumpLife (l : Ledger) (b : Bool) (slot call : Int) :
    owns (bumpLife l b) slot call = owns l slot call := by
  unfold owns; rw [bumpLife_slots]

theorem wf_giveBack (l : Ledger) (slot call : Int) (clean : Bool) (o now : Int) (h : WF l) :
    WF (giveBack l slot call clean o now).1 := by
  unfold giveBack
  split
  · exact wf_stamp _ _ _ (wf_finish _ slot call _ o (wf_bumpLife l _ h))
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
  | setRetire (idleTimeout maxLifetime : Int)
  | reap (now : Int)
  | take (call now : Int)
  | giveBack (slot call : Int) (clean : Bool) (outcome now : Int)

def step (l : Ledger) : Event → Ledger
  | .acquire c n => (acquire l c n).1
  | .finish s c cl o => (finish l s c cl o).1
  | .leave c => (leave l c).1
  | .expire n => (expire l n).1
  | .markBroken s c => markBroken l s c
  | .connectFailed n => connectFailed l n
  | .connectOk => connectOk l
  | .setRetire it ml => setRetire l it ml
  | .reap n => (reap l n).1
  | .take c n => (take l c n).1
  | .giveBack s c cl o n => (giveBack l s c cl o n).1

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
  | setRetire it ml => exact wf_of_eq _ _ h rfl rfl rfl rfl rfl rfl rfl rfl rfl
  | reap n => exact wf_reap l n h
  | take c n => exact wf_take l c n h
  | giveBack s c cl o n => exact wf_giveBack l s c cl o n h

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

/-! ## Idle timeout and max lifetime -/

theorem reapOne_slot_ne (now : Int) (p : Ledger × List Int) (i j : Nat) (h : i ≠ j) :
    nth (reapOne now p j).1.slots i = nth p.1.slots i := by
  unfold reapOne
  split
  · split
    · simp [retireAt, nth_setAt_ne _ _ _ _ h]
    · split
      · simp [retireAt, nth_setAt_ne _ _ _ _ h]
      · rfl
  · rfl

theorem reapOne_keeps (now : Int) (p : Ledger × List Int) (j : Nat) :
    (reapOne now p j).1.born = p.1.born ∧ (reapOne now p j).1.idleAt = p.1.idleAt ∧
    (reapOne now p j).1.maxLifetime = p.1.maxLifetime ∧
    (reapOne now p j).1.idleTimeout = p.1.idleTimeout := by
  unfold reapOne
  split
  · split
    · exact ⟨rfl, rfl, rfl, rfl⟩
    · split
      · exact ⟨rfl, rfl, rfl, rfl⟩
      · exact ⟨rfl, rfl, rfl, rfl⟩
  · exact ⟨rfl, rfl, rfl, rfl⟩

theorem lifeDue_congr (l l' : Ledger) (i : Nat) (now : Int) (hb : l'.born = l.born)
    (hm : l'.maxLifetime = l.maxLifetime) : lifeDue l' i now = lifeDue l i now := by
  unfold lifeDue; rw [hb, hm]

theorem idleDue_congr (l l' : Ledger) (i : Nat) (now : Int) (ha : l'.idleAt = l.idleAt)
    (ht : l'.idleTimeout = l.idleTimeout) : idleDue l' i now = idleDue l i now := by
  unfold idleDue; rw [ha, ht]

/-- After `reapOne` at `j`, slot `j` is idle only if it was idle and due for
neither limit. -/
theorem reapOne_at (now : Int) (p : Ledger × List Int) (j : Nat)
    (h : (nth (reapOne now p j).1.slots j).st = .idle) :
    lifeDue p.1 j now = false ∧ idleDue p.1 j now = false := by
  unfold reapOne at h
  split at h
  · rename_i hs
    have hi := idle_lt p.1.slots j hs
    split at h
    · simp [retireAt, nth_setAt_same _ _ _ hi] at h
    · rename_i hl
      split at h
      · simp [retireAt, nth_setAt_same _ _ _ hi] at h
      · rename_i hd
        exact ⟨by simpa using hl, by simpa using hd⟩
  · rename_i hs; exact absurd h hs

theorem reapOne_counts (now : Int) (p : Ledger × List Int) (j : Nat) :
    (reapOne now p j).1.closed - p.1.closed = ((reapOne now p j).2.length : Int) - p.2.length ∧
    (reapOne now p j).1.closedIdle + (reapOne now p j).1.closedLifetime
      - (p.1.closedIdle + p.1.closedLifetime)
      = ((reapOne now p j).2.length : Int) - p.2.length ∧
    p.1.closedIdle ≤ (reapOne now p j).1.closedIdle ∧
    p.1.closedLifetime ≤ (reapOne now p j).1.closedLifetime := by
  unfold reapOne
  split
  · split
    · simp only [retireAt, List.length_append, List.length_cons, List.length_nil]; omega
    · split
      · simp only [retireAt, List.length_append, List.length_cons, List.length_nil]; omega
      · omega
  · omega

theorem foldl_reapOne_counts (now : Int) (xs : List Nat) (p : Ledger × List Int) :
    (xs.foldl (reapOne now) p).1.closed - p.1.closed
      = ((xs.foldl (reapOne now) p).2.length : Int) - p.2.length ∧
    (xs.foldl (reapOne now) p).1.closedIdle + (xs.foldl (reapOne now) p).1.closedLifetime
      - (p.1.closedIdle + p.1.closedLifetime)
      = ((xs.foldl (reapOne now) p).2.length : Int) - p.2.length ∧
    p.1.closedIdle ≤ (xs.foldl (reapOne now) p).1.closedIdle ∧
    p.1.closedLifetime ≤ (xs.foldl (reapOne now) p).1.closedLifetime := by
  induction xs generalizing p with
  | nil => simp
  | cons i xs ih =>
    simp only [List.foldl]
    have a := reapOne_counts now p i
    have b := ih (reapOne now p i)
    omega

/-- Every connection `reap` retires is counted once in `closed` and once in
`closedIdle + closedLifetime`, and the counters never go down. -/
theorem reap_counts (l : Ledger) (now : Int) :
    (reap l now).1.closed - l.closed = ((reap l now).2.length : Int) ∧
    (reap l now).1.closedIdle + (reap l now).1.closedLifetime - (l.closedIdle + l.closedLifetime)
      = ((reap l now).2.length : Int) ∧
    l.closedIdle ≤ (reap l now).1.closedIdle ∧
    l.closedLifetime ≤ (reap l now).1.closedLifetime := by
  unfold reap
  split
  · simp
  · have := foldl_reapOne_counts now (List.range l.slots.length) (l, [])
    simpa using this

theorem foldl_reapOne_keep (now : Int) (xs : List Nat) (p : Ledger × List Int) (i : Nat)
    (h : (nth p.1.slots i).st ≠ .idle) :
    nth (xs.foldl (reapOne now) p).1.slots i = nth p.1.slots i := by
  induction xs generalizing p with
  | nil => rfl
  | cons j xs ih =>
    simp only [List.foldl]
    have e : nth (reapOne now p j).1.slots i = nth p.1.slots i := by
      by_cases hij : i = j
      · subst hij
        unfold reapOne; rw [if_neg h]
      · exact reapOne_slot_ne now p i j hij
    rw [ih _ (by rw [e]; exact h), e]

/-- `reap` touches only idle slots: a leased connection (or a free slot) is
left exactly as it was, so nothing is closed in the middle of a statement. -/
theorem reap_only_idle (l : Ledger) (now : Int) (i : Nat) (h : (nth l.slots i).st ≠ .idle) :
    nth (reap l now).1.slots i = nth l.slots i := by
  unfold reap
  split
  · rfl
  · exact foldl_reapOne_keep now _ (l, []) i h

theorem foldl_reapOne_keeps (now : Int) (xs : List Nat) (p : Ledger × List Int) :
    (xs.foldl (reapOne now) p).1.born = p.1.born ∧
    (xs.foldl (reapOne now) p).1.idleAt = p.1.idleAt ∧
    (xs.foldl (reapOne now) p).1.maxLifetime = p.1.maxLifetime ∧
    (xs.foldl (reapOne now) p).1.idleTimeout = p.1.idleTimeout := by
  induction xs generalizing p with
  | nil => exact ⟨rfl, rfl, rfl, rfl⟩
  | cons j xs ih =>
    simp only [List.foldl]
    obtain ⟨a, b, c, d⟩ := ih (reapOne now p j)
    obtain ⟨a', b', c', d'⟩ := reapOne_keeps now p j
    exact ⟨a.trans a', b.trans b', c.trans c', d.trans d'⟩

theorem reap_keeps (l : Ledger) (now : Int) :
    (reap l now).1.born = l.born ∧ (reap l now).1.idleAt = l.idleAt ∧
    (reap l now).1.maxLifetime = l.maxLifetime ∧ (reap l now).1.idleTimeout = l.idleTimeout := by
  unfold reap
  split
  · exact ⟨rfl, rfl, rfl, rfl⟩
  · exact foldl_reapOne_keeps now _ (l, [])

theorem range_reap_not_due (now : Int) (l : Ledger) (n : Nat) (j : Nat) (hj : j < n)
    (h : (nth ((List.range n).foldl (reapOne now) (l, [])).1.slots j).st = .idle) :
    lifeDue ((List.range n).foldl (reapOne now) (l, [])).1 j now = false ∧
    idleDue ((List.range n).foldl (reapOne now) (l, [])).1 j now = false := by
  induction n generalizing j with
  | zero => omega
  | succ n ih =>
    rw [List.range_succ, List.foldl_append] at h ⊢
    simp only [List.foldl] at h ⊢
    obtain ⟨kb, ki, km, kt⟩ := reapOne_keeps now ((List.range n).foldl (reapOne now) (l, [])) n
    rw [lifeDue_congr _ _ _ _ kb km, idleDue_congr _ _ _ _ ki kt]
    by_cases hjn : j = n
    · subst hjn; exact reapOne_at now _ j h
    · rw [reapOne_slot_ne now _ j n hjn] at h
      exact ih j (by omega) h

theorem reapOne_len (now : Int) (p : Ledger × List Int) (j : Nat) :
    (reapOne now p j).1.slots.length = p.1.slots.length := by
  unfold reapOne
  split
  · split
    · simp [retireAt, length_setAt]
    · split
      · simp [retireAt, length_setAt]
      · rfl
  · rfl

theorem foldl_reapOne_len (now : Int) (xs : List Nat) (p : Ledger × List Int) :
    (xs.foldl (reapOne now) p).1.slots.length = p.1.slots.length := by
  induction xs generalizing p with
  | nil => rfl
  | cons j xs ih => simp only [List.foldl]; rw [ih, reapOne_len]

theorem cnt_idle_zero (ss : List Slot) (i : Nat) (h : cnt (is .idle) ss = 0) :
    (nth ss i).st ≠ .idle := by
  intro hs
  have := cnt_pos .idle ss i (idle_lt ss i hs) hs
  omega

/-- After `reap`, no idle slot is past either enabled limit. -/
theorem reap_not_due (l : Ledger) (now : Int) (h : WF l) (i : Nat)
    (hs : (nth (reap l now).1.slots i).st = .idle) :
    lifeDue (reap l now).1 i now = false ∧ idleDue (reap l now).1 i now = false := by
  unfold reap at hs ⊢
  split at hs
  · rename_i hg
    rw [if_pos hg]
    rcases hg with h0 | ⟨ht, hm⟩
    · exact absurd hs (cnt_idle_zero l.slots i (by rw [← h.idleC]; exact h0))
    · constructor
      · simp [lifeDue]; omega
      · simp [idleDue]; omega
  · rename_i hg
    rw [if_neg hg]
    have hi := idle_lt _ i hs
    rw [foldl_reapOne_len] at hi
    exact range_reap_not_due now l _ i (by simpa using hi) hs

theorem acquire_keeps (l : Ledger) (call now : Int) :
    (acquire l call now).1.born = l.born ∧ (acquire l call now).1.idleAt = l.idleAt ∧
    (acquire l call now).1.maxLifetime = l.maxLifetime ∧
    (acquire l call now).1.idleTimeout = l.idleTimeout ∧
    (acquire l call now).1.closed = l.closed ∧
    (acquire l call now).1.closedIdle = l.closedIdle ∧
    (acquire l call now).1.closedLifetime = l.closedLifetime := by
  unfold acquire
  split
  · exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  · split
    · split
      · exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
      · exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
    · split
      · exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
      · exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

/-- A slot `acquire` leases with a reusable connection was idle before. -/
theorem acquire_live_idle (l : Ledger) (call now : Int) (hr : 0 ≤ (acquire l call now).2)
    (hl : (nth (acquire l call now).1.slots (acquire l call now).2.toNat).live = true) :
    (nth l.slots (acquire l call now).2.toNat).st = .idle := by
  unfold acquire at hr hl ⊢
  cases hi : findSt .idle l.slots with
  | some i =>
    simpa using (findSt_some _ _ _ hi).2
  | none =>
    simp only [hi] at hr hl ⊢
    cases hf : findSt .free l.slots with
    | some i =>
      have hlt := (findSt_some _ _ _ hf).1
      simp only [hf] at hr hl ⊢
      by_cases hb : now < l.retryAt
      · simp only [hb, if_true] at hr; omega
      · simp only [hb, if_false] at hl
        simp [reserve, nth_setAt_same _ _ _ hlt] at hl
    | none =>
      simp only [hf] at hr
      split at hr <;> omega

theorem stampBorn_live (l : Ledger) (r now : Int) (h : (nth l.slots r.toNat).live = true) :
    stampBorn l r now = l := by
  unfold stampBorn; simp [h]

/-- `take` never leases a reusable connection that is past an enabled limit:
an expired idle connection is closed, not handed to a new call. -/
theorem take_not_due (l : Ledger) (call now : Int) (h : WF l)
    (hr : 0 ≤ (take l call now).2.1)
    (hl : (nth (take l call now).1.slots (take l call now).2.1.toNat).live = true) :
    lifeDue (take l call now).1 (take l call now).2.1.toNat now = false ∧
    idleDue (take l call now).1 (take l call now).2.1.toNat now = false := by
  unfold take at hr hl ⊢
  dsimp only at hr hl ⊢
  rw [stampBorn_slots] at hl
  rw [stampBorn_live _ _ _ hl]
  have hidle := acquire_live_idle _ call now hr hl
  obtain ⟨kb, ki, km, kt, -, -, -⟩ := acquire_keeps (reap l now).1 call now
  rw [lifeDue_congr _ _ _ _ kb km, idleDue_congr _ _ _ _ ki kt]
  exact reap_not_due l now h _ hidle

/-- After `giveBack` the slot holds a reusable connection only if it came
back clean, unbroken and inside its lifetime. -/
theorem giveBack_live_fresh (l : Ledger) (slot call : Int) (clean : Bool) (o now : Int)
    (ho : owns l slot call = true)
    (h : (nth (giveBack l slot call clean o now).1.slots slot.toNat).live = true) :
    clean = true ∧ (nth l.slots slot.toNat).broken = false ∧
    lifeDue l slot.toNat now = false := by
  unfold giveBack at h
  rw [if_pos ho] at h
  dsimp only at h
  rw [stamp_slots] at h
  have ho' : owns (bumpLife l (retireLife l slot clean now)) slot call = true := by
    rw [owns_bumpLife]; exact ho
  obtain ⟨hc, hb⟩ := finish_live_only_clean _ slot call _ o ho' h
  rw [bumpLife_slots] at hb
  have hc' : clean = true ∧ retireLife l slot clean now = false := by simpa using hc
  obtain ⟨hc1, hc2⟩ := hc'
  exact ⟨hc1, hb, by simpa [retireLife, hc1, hb] using hc2⟩

/-- A waiter behind a connection returned past its lifetime gets the slot
with a fresh connection, never the expired one. -/
theorem giveBack_handoff_expired (l : Ledger) (slot call : Int) (clean : Bool) (o now : Int)
    (next d : Int) (rest : List (Int × Int))
    (ho : owns l slot call = true) (hq : l.queue = (next, d) :: rest)
    (hc : clean = true) (hb : (nth l.slots slot.toNat).broken = false)
    (hd : lifeDue l slot.toNat now = true) :
    (giveBack l slot call clean o now).2 = next ∧
    nth (giveBack l slot call clean o now).1.slots slot.toNat = ⟨.leased, next, false, false⟩ := by
  have hr : retireLife l slot clean now = true := by simp [retireLife, hc, hb, hd]
  unfold giveBack
  rw [if_pos ho]
  dsimp only
  rw [stamp_slots, hr]
  have ho' : owns (bumpLife l true) slot call = true := by rw [owns_bumpLife]; exact ho
  have hq' : (bumpLife l true).queue = (next, d) :: rest := hq
  refine ⟨(finish_fifo _ slot call _ o next d rest ho' hq').1, ?_⟩
  rw [finish_handoff _ slot call _ o next d rest ho' hq']
  simp

/-! ## Retirements are counted in `closed` -/

theorem tally_counters (l : Ledger) (o : Int) :
    (tally l o).closed = l.closed ∧ (tally l o).closedIdle = l.closedIdle ∧
    (tally l o).closedLifetime = l.closedLifetime := by
  unfold tally
  repeat' split
  all_goals exact ⟨rfl, rfl, rfl⟩

theorem finish_counters (l : Ledger) (slot call : Int) (clean : Bool) (o : Int) :
    (finish l slot call clean o).1.closedIdle = l.closedIdle ∧
    (finish l slot call clean o).1.closedLifetime = l.closedLifetime ∧
    l.closed ≤ (finish l slot call clean o).1.closed := by
  obtain ⟨t1, t2, t3⟩ := tally_counters l o
  unfold finish
  split
  · cases hq : l.queue with
    | nil => simp only; split <;> (dsimp only; omega)
    | cons w rest =>
      obtain ⟨next, dl⟩ := w
      simp only; split <;> (dsimp only; omega)
  · exact ⟨rfl, rfl, Int.le_refl _⟩

/-- The owner's `finish` that does not keep the connection closes it once. -/
theorem finish_drop_closed (l : Ledger) (slot call : Int) (clean : Bool) (o : Int)
    (ho : owns l slot call = true)
    (hk : (clean && !(nth l.slots slot.toNat).broken) = false) :
    (finish l slot call clean o).1.closed = l.closed + 1 := by
  obtain ⟨t1, -, -⟩ := tally_counters l o
  unfold finish
  simp only [ho, if_true]
  cases hq : l.queue with
  | nil =>
    simp only
    split
    · rename_i hkk; rw [hk] at hkk; exact absurd hkk (by decide)
    · dsimp only; omega
  | cons w rest =>
    obtain ⟨next, dl⟩ := w
    simp only
    split
    · rename_i hkk; rw [hk] at hkk; exact absurd hkk (by decide)
    · dsimp only; omega

theorem stampBorn_counters (l : Ledger) (r now : Int) :
    (stampBorn l r now).closed = l.closed ∧ (stampBorn l r now).closedIdle = l.closedIdle ∧
    (stampBorn l r now).closedLifetime = l.closedLifetime := by
  unfold stampBorn; split <;> exact ⟨rfl, rfl, rfl⟩

theorem stamp_counters (l : Ledger) (i : Nat) (now : Int) :
    (stamp l i now).closed = l.closed ∧ (stamp l i now).closedIdle = l.closedIdle ∧
    (stamp l i now).closedLifetime = l.closedLifetime := by
  unfold stamp
  split
  · exact ⟨rfl, rfl, rfl⟩
  · split <;> exact ⟨rfl, rfl, rfl⟩

theorem take_retired (l : Ledger) (call now : Int)
    (h : 0 ≤ l.closedIdle ∧ 0 ≤ l.closedLifetime ∧ l.closedIdle + l.closedLifetime ≤ l.closed) :
    0 ≤ (take l call now).1.closedIdle ∧ 0 ≤ (take l call now).1.closedLifetime ∧
    (take l call now).1.closedIdle + (take l call now).1.closedLifetime
      ≤ (take l call now).1.closed := by
  obtain ⟨a, b, c, d⟩ := reap_counts l now
  obtain ⟨-, -, -, -, e, f, g⟩ := acquire_keeps (reap l now).1 call now
  obtain ⟨x, y, z⟩ := stampBorn_counters (acquire (reap l now).1 call now).1
    (acquire (reap l now).1 call now).2 now
  unfold take
  dsimp only
  omega

theorem giveBack_retired (l : Ledger) (slot call : Int) (clean : Bool) (o now : Int)
    (h : 0 ≤ l.closedIdle ∧ 0 ≤ l.closedLifetime ∧ l.closedIdle + l.closedLifetime ≤ l.closed) :
    0 ≤ (giveBack l slot call clean o now).1.closedIdle ∧
    0 ≤ (giveBack l slot call clean o now).1.closedLifetime ∧
    (giveBack l slot call clean o now).1.closedIdle
      + (giveBack l slot call clean o now).1.closedLifetime
      ≤ (giveBack l slot call clean o now).1.closed := by
  unfold giveBack
  split
  · rename_i ho
    dsimp only
    obtain ⟨x, y, z⟩ := stamp_counters
      (finish (bumpLife l (retireLife l slot clean now)) slot call
        (clean && !retireLife l slot clean now) o).1 slot.toNat now
    rw [x, y, z]
    cases hb : retireLife l slot clean now with
    | true =>
      have ho' : owns (bumpLife l true) slot call = true := by rw [owns_bumpLife]; exact ho
      have hd := finish_drop_closed (bumpLife l true) slot call (clean && !true) o ho'
        (by simp)
      obtain ⟨a, b, -⟩ := finish_counters (bumpLife l true) slot call (clean && !true) o
      have e1 : (bumpLife l true).closed = l.closed := rfl
      have e2 : (bumpLife l true).closedIdle = l.closedIdle := rfl
      have e3 : (bumpLife l true).closedLifetime = l.closedLifetime + 1 := rfl
      omega
    | false =>
      obtain ⟨a, b, c⟩ := finish_counters (bumpLife l false) slot call (clean && !false) o
      have e1 : (bumpLife l false).closed = l.closed := rfl
      have e2 : (bumpLife l false).closedIdle = l.closedIdle := rfl
      have e3 : (bumpLife l false).closedLifetime = l.closedLifetime := rfl
      omega
  · exact h

theorem step_retired (l : Ledger) (e : Event)
    (h : 0 ≤ l.closedIdle ∧ 0 ≤ l.closedLifetime ∧ l.closedIdle + l.closedLifetime ≤ l.closed) :
    0 ≤ (step l e).closedIdle ∧ 0 ≤ (step l e).closedLifetime ∧
    (step l e).closedIdle + (step l e).closedLifetime ≤ (step l e).closed := by
  cases e with
  | acquire c n =>
    obtain ⟨-, -, -, -, a, b, c'⟩ := acquire_keeps l c n
    simp only [step]; omega
  | finish s c cl o =>
    obtain ⟨a, b, c'⟩ := finish_counters l s c cl o
    simp only [step]; omega
  | leave c =>
    simp only [step]; unfold leave; split <;> exact h
  | expire n => exact h
  | markBroken s c =>
    simp only [step]; unfold markBroken; split <;> exact h
  | connectFailed n => exact h
  | connectOk => exact h
  | setRetire it ml => exact h
  | reap n =>
    obtain ⟨a, b, c', d⟩ := reap_counts l n
    simp only [step]; omega
  | take c n => exact take_retired l c n h
  | giveBack s c cl o n => exact giveBack_retired l s c cl o n h

theorem run_retired_of (l : Ledger) (es : List Event)
    (h : 0 ≤ l.closedIdle ∧ 0 ≤ l.closedLifetime ∧ l.closedIdle + l.closedLifetime ≤ l.closed) :
    0 ≤ (run l es).closedIdle ∧ 0 ≤ (run l es).closedLifetime ∧
    (run l es).closedIdle + (run l es).closedLifetime ≤ (run l es).closed := by
  induction es generalizing l with
  | nil => exact h
  | cons e es ih => exact ih (step l e) (step_retired l e h)

/-- Along every trace, idle-timeout and lifetime retirements are counted in
`closed` too, so `open = idle + leased` and `opened - closed = open` keep
holding with them (`run_conserves`). -/
theorem run_retired_le (cap mw mt : Int) (es : List Event) :
    0 ≤ (run (init cap mw mt) es).closedIdle ∧ 0 ≤ (run (init cap mw mt) es).closedLifetime ∧
    (run (init cap mw mt) es).closedIdle + (run (init cap mw mt) es).closedLifetime
      ≤ (run (init cap mw mt) es).closed :=
  run_retired_of _ es (by simp [init])

end Flare.Kernels.PgPool
