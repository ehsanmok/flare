import Oracle.Codec
import Flare.Kernels.PgPool
import Flare.Kernels.PgSession
import Flare.L3_Protocol.Pg.Frame

/-!
# Oracle targets for `flare.pg`

`pg_pool.trace`, `pg_session.trace` and `pg_frame.decode`. The input layouts
are repeated verbatim in formal/difftest/drivers/dt_pg.mojo.
-/
namespace Oracle.Pg

open Flare

/-! ## pg_pool.trace -/

open Flare.Kernels.PgPool in
/-- The slot leased to `call`, or -1 (`PgPoolLedger.granted`). -/
def granted (l : Ledger) (call : Int) : Int :=
  let rec go : List Slot → Nat → Int
    | [], _ => -1
    | s :: ss, i => if s.st = .leased ∧ s.owner = call then (i : Int) else go ss (i + 1)
  go l.slots 0

open Flare.Kernels.PgPool in
structure PoolSt where
  l : Ledger
  ids : List Int
  next : Int
  now : Int
  out : String
  ok : Bool

open Flare.Kernels.PgPool in
/-- The executable form of the ledger's invariant. -/
def poolOk (l : Ledger) : Bool :=
  decide (l.opn = l.idle + l.leased) && decide (l.opened - l.closed = l.opn)
    && decide (l.opn ≤ l.cap)
    && decide (0 ≤ l.closedIdle) && decide (0 ≤ l.closedLifetime)
    && decide (l.closedIdle + l.closedLifetime ≤ l.closed)
    && (l.queue.isEmpty ||
        (decide (l.idle = 0) && decide (l.opn = l.cap)
          && decide ((l.queue.length : Int) ≤ l.maxWaiters)))

def pick (ids : List Int) (k : Nat) : Int :=
  if ids.isEmpty then -1 else ids.getD (k % ids.length) (-1)

open Flare.Kernels.PgPool in
def poolStep (st : PoolSt) (b : UInt8) : PoolSt :=
  let op := b.toNat % 10
  let arg := b.toNat / 10
  let c := pick st.ids arg
  if op ≤ 1 then
    let r := take st.l st.next st.now
    let tok := if r.2.1 = -1 then "Q" else if r.2.1 = -2 then "R" else s!"{r.2.1}"
    { st with l := r.1, ids := st.ids ++ [st.next], next := st.next + 1,
              out := st.out ++ "A" ++ tok ++ s!"r{r.2.2.length}", ok := st.ok && poolOk r.1 }
  else if op = 2 then
    let r := giveBack st.l (granted st.l c) c true 1 st.now
    { st with l := r.1, out := st.out ++ s!"F{r.2}", ok := st.ok && poolOk r.1 }
  else if op = 3 then
    let r := giveBack st.l (granted st.l c) c false 2 st.now
    { st with l := r.1, out := st.out ++ s!"f{r.2}", ok := st.ok && poolOk r.1 }
  else if op = 4 then
    let r := leave st.l c
    { st with l := r.1, out := st.out ++ (if r.2 then "L1" else "L0"),
              ok := st.ok && poolOk r.1 }
  else if op = 5 then
    let now := st.now + ((arg * 5 : Nat) : Int)
    let r := expire st.l now
    { st with l := r.1, now := now, out := st.out ++ s!"E{r.2.length}",
              ok := st.ok && poolOk r.1 }
  else if op = 6 then
    let l := markBroken st.l (granted st.l c) c
    { st with l := l, out := st.out ++ "B", ok := st.ok && poolOk l }
  else if op = 7 then
    if arg % 2 = 1 then
      let l := connectFailed st.l st.now
      { st with l := l, out := st.out ++ "X", ok := st.ok && poolOk l }
    else
      let l := connectOk st.l
      { st with l := l, out := st.out ++ "O", ok := st.ok && poolOk l }
  else if op = 8 then
    let r := reap st.l st.now
    { st with l := r.1, out := st.out ++ s!"P{r.2.length}", ok := st.ok && poolOk r.1 }
  else
    { st with now := st.now + ((arg * 5 : Nat) : Int), out := st.out ++ "T" }

open Flare.Kernels.PgPool in
/-- byte 0: `cap = b % 3 + 1`. byte 1: `max_waiters = b % 4`, `max_wait_ms =
b / 4 % 3 * 40`. byte 2: `idle_timeout_ms = b % 4 * 20`, `max_lifetime_ms =
b / 4 % 4 * 30` (`set_retire`). Each later byte is one event, `op = b % 10`,
`arg = b / 10`, on call `c = ids[arg % len(ids)]` (-1 before the first
take), where `ids` are the calls taken so far: 0, 1 `take` a new call at
the current time; 2 `give_back(granted(c), c, clean, OK, now)`; 3
`give_back(granted(c), c, not clean, FAILED, now)`; 4 `leave(c)`; 5 advance
the clock by `arg * 5` and expire; 6 `mark_broken(granted(c), c)`; 7
`connect_failed` when `arg` is odd, else `connect_ok`; 8 `reap(now)`; 9
advance the clock by `arg * 5`. Output: one token per event (a take is
`A<slot|Q|R>r<retired>`, a reap `P<retired>`), then
`;open,idle,leased,waiting,broken,peak,opened,closed,ok,failed,retry_at,closed_idle,closed_lifetime`.
With `check`, a step that breaks `poolOk` turns the answer into
`VIOLATION`. -/
def poolTrace (check : Bool) : Bytes → String
  | a :: b :: r :: evs =>
    let cap : Int := ((a.toNat % 3 + 1 : Nat) : Int)
    let mw : Int := ((b.toNat % 4 : Nat) : Int)
    let mt : Int := ((b.toNat / 4 % 3 * 40 : Nat) : Int)
    let it : Int := ((r.toNat % 4 * 20 : Nat) : Int)
    let ml : Int := ((r.toNat / 4 % 4 * 30 : Nat) : Int)
    let st := evs.foldl poolStep ⟨setRetire (init cap mw mt) it ml, [], 1, 0, "", true⟩
    let l := st.l
    if check && !st.ok then "VIOLATION"
    else s!"OK:{st.out};{l.opn},{l.idle},{l.leased},{l.queue.length},{l.broken},{l.peakOpen},{l.opened},{l.closed},{l.callsOk},{l.callsFailed},{l.retryAt},{l.closedIdle},{l.closedLifetime}"
  | _ => "ERR"

/-! ## pg_session.trace -/

def tagOf (b : UInt8) : Int :=
  ([83, 78, 69, 82, 75, 90, 49, 50, 84, 110, 68, 67, 73, 88, 116, 65] : List Int).getD
    (b.toNat % 16) 0

def argOf (tag : Int) (b : UInt8) : Int :=
  if tag = 82 then ([0, 10, 11, 12, 3, 5] : List Int).getD (b.toNat % 6) 0
  else if tag = 90 then ([73, 84, 69, 88] : List Int).getD (b.toNat % 4) 0
  else if tag = 69 then ((b.toNat % 4 : Nat) : Int)
  else if tag = 75 then ([8, 12] : List Int).getD (b.toNat % 2) 0
  else ((b.toNat % 2 : Nat) : Int)

def sessionGo (trust : Bool) (node : Int) (out : String) : Bytes → String
  | t :: a :: rest =>
    let tag := tagOf t
    let next := Kernels.PgSession.accept trust node tag (argOf tag a)
    if next < 0 then sessionGo trust 9 (out ++ s!"!{-next}") rest
    else sessionGo trust next (out ++ s!",{next}") rest
  | _ => out

/-- byte 0: the starting node, `b % 17`, and `allow_trust`, `b / 17 % 2 = 1`
(every message goes through `session_accept`). Then pairs of bytes: a tag (index
`b % 16` into `S N E R K Z 1 2 T n D C I X t A`) and its argument (`R`: one
of 0, 10, 11, 12, 3, 5; `Z`: one of `I T E X`; `E`: `b % 4`; `K`: 8 or 12;
otherwise `b % 2`). Output: `,<node>` for an accepted message, `!<code>`
(1 PROTOCOL, 2 AUTH, 3 UNAVAILABLE) for a refused one, after which the
session is FAILED (node 9); then `;exchange_room(len(input), 100)`. -/
def sessionTrace : Bytes → String
  | [] => "ERR"
  | n :: evs =>
    let out := sessionGo (n.toNat / 17 % 2 == 1) ((n.toNat % 17 : Nat) : Int) "" evs
    s!"OK:{out};{Kernels.PgSession.room ((evs.length + 1 : Nat) : Int) 100}"

/-! ## pg_frame.decode -/

open Flare.L3.Pg.Frame in
/-- byte 0: `max_len = b % 64`. byte 1: `ncols = b % 4`. The rest is the
buffer, framed at offset 0. Output: `OK:need`; `ERR:P` / `ERR:L` for a
PROTOCOL / LIMIT rejection; or `OK:<tag>,<body_start>,<body_end>;` followed
by the body decoded as a DataRow of `ncols` columns: `x` when refused, else
`<offset>:<length>` per cell, each followed by a space. -/
def frameDecode : Bytes → String
  | a :: b :: buf =>
    match split buf 0 ((a.toNat % 64 : Nat) : Int) with
    | .need => "OK:need"
    | .protocol => "ERR:P"
    | .limit => "ERR:L"
    | .frame t bs be =>
      let body := (buf.drop bs).take (be - bs)
      let row := match dataRow body ((b.toNat % 4 : Nat) : Int) with
        | none => "x"
        | some cs => String.join (cs.map fun (c : Nat × Int) => s!"{c.1}:{c.2} ")
      s!"OK:{t.toNat},{bs},{be};{row}"
  | _ => "ERR"

end Oracle.Pg
