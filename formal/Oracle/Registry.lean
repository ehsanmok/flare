import Oracle.Codec
import Flare.L1_Encoding.HpackInt
import Flare.L1_Encoding.QuicVarint
import Flare.L1_Encoding.Utf8
import Flare.L1_Encoding.Huffman
import Flare.Kernels.BufLedger
import Flare.Kernels.ParkLedger
import Flare.Kernels.CStr
import Flare.Kernels.RateTable
import Flare.Kernels.IdleDeadline
import Flare.L3_Protocol.H1.Chunked
import Oracle.H2
import Oracle.Ws
import Oracle.Pg
import Oracle.Redis
import Oracle.ProtoQuicH3
/-!
# Oracle targets

Each target runs a Lean `impl` model (the transliteration of the Mojo code)
and, where the model has one, an executable `spec`, on the raw input bytes.
How a target reads its input bytes is fixed here and repeated verbatim in
its Mojo driver. The mapping from target to the anchored Mojo symbols, the
driver and the input generator lives in formal/difftest/targets.py.

To add a target: add an entry to `targets`, a branch to the family's Mojo
driver, and a row to targets.py. The runner refuses to run if the target
lists here and in targets.py disagree.
-/
namespace Oracle

open Flare
open Flare.L1

structure Target where
  name : String
  impl : Bytes → String
  spec : Option (Bytes → String) := none
  /-- Inputs longer than this skip the spec (it may be slow by design). -/
  specMax : Nat := 1 <<< 20

/-- byte 0 picks the prefix width `N = byte0 % 8 + 1`; the rest is the buffer. -/
def hpackIntDecode : Bytes → String
  | [] => "ERR"
  | n :: buf =>
    match HpackInt.decode buf 0 (n.toNat % 8 + 1) with
    | some (v, off) => s!"OK:{v},{off}"
    | none => "ERR"

/-- byte 0 picks `N`, byte 1 is the flag byte, bytes 2..5 are the value
(big-endian). -/
def hpackIntEncode : Bytes → String
  | n :: flags :: v => okHex (HpackInt.encode (beTake 4 v) (n.toNat % 8 + 1) flags)
  | _ => "ERR"

def quicDecode (b : Bytes) : String :=
  match QuicVarint.decode b with
  | some (v, n) => s!"OK:{v.toNat},{n}"
  | none => "ERR"

/-- bytes 0..7 are the value (big-endian). -/
def quicEncode (b : Bytes) : String :=
  match QuicVarint.encode (UInt64.ofNat (beTake 8 b)) with
  | some e => okHex e
  | none => "ERR"

def utf8Valid (b : Bytes) : String := if Utf8.isValidUtf8 b then "OK:1" else "OK:0"

def utf8Lossy (b : Bytes) : String := okHex (Utf8.lossy b)

/-- `max_body` for the chunked targets, picked by `byte0 % 8`. -/
def chunkMaxBody (sel : UInt8) : Nat :=
  [0, 1, 10, 255, 4096, 65536, 1 <<< 30, 1 <<< 40].getD (sel.toNat % 8) 0

/-- byte 0 picks `max_body` (`chunkMaxBody`), byte 1 the start cursor
(`byte1 % 8`, at most the buffer length); the rest is the buffer.
`scan_chunked_resume` from that cursor with `decoded_total = 0`:
`OK:<verdict>,<cursor>,<decoded_total>`, verdict -1 / -2 / end offset. -/
def chunkedResume : Bytes → String
  | sel :: cur :: buf =>
    let c := min (cur.toNat % 8) buf.length
    let (v, c', t) := Flare.L3.H1.Chunked.scanResume buf c 0 (chunkMaxBody sel)
    s!"OK:{v.toInt},{c'},{t}"
  | _ => "ERR"

section Ledger
open Flare.Kernels.BufLedger

/-- One trace byte as an event. Low two bits 0: the kernel fills a receive.
Otherwise the loop processes a completion: bit 2 = connection live, bits 3-4
pick the result (0, -105 = -ENOBUFS, 1, 8192), bit 5 = carries a buffer,
honoured only while a completion holds one. -/
def ledgerEvent (s : Ledger) (b : UInt8) : Event :=
  if b % 4 = 0 then .fill
  else
    let res : Int := match ((b >>> 3) &&& 3).toNat with
      | 0 => 0 | 1 => -105 | 2 => 1 | _ => 8192
    .complete ((b >>> 2) &&& 1 == 1) res ((b >>> 5) &&& 1 == 1 && 0 < s.inCq)

def actionTok : Action → String
  | .stage => "S" | .drop => "D" | .close => "C"

/-- Ledger, output so far, and whether every step met `RecvOk` and `Conserved`. -/
def ledgerStep (st : Ledger × String × Bool) (b : UInt8) : Ledger × String × Bool :=
  let (s, out, ok) := st
  match ledgerEvent s b with
  | .fill =>
    let (s', got) := s.onFill
    (s', out ++ (if got then "F" else "N"), ok && decide (Conserved s'))
  | .complete l r h =>
    let (s', d) := s.onComplete l r h
    (s', out ++ actionTok d.action ++ (if d.returnBuf then "r" else ""),
      ok && decide (RecvOk l r h d) && decide (Conserved s'))

/-- byte 0 picks the ring size `byte0 % 8 + 1`; each later byte is one event
(`ledgerEvent`). Output: one token per event (`F` fill, `N` -ENOBUFS,
`S`/`D`/`C` stage/drop/close, `r` when the buffer goes back), then
`;inRing,inCq,enobufs`. With `check`, any step that breaks the spec turns the
answer into `VIOLATION`. -/
def ledgerTrace (check : Bool) : Bytes → String
  | [] => "ERR"
  | n :: evs =>
    let (s, out, ok) := evs.foldl ledgerStep (Ledger.init (n.toNat % 8 + 1), "", true)
    if check && !ok then "VIOLATION"
    else s!"OK:{out};{s.inRing},{s.inCq},{s.enobufs}"

end Ledger

section Park
open Flare.Kernels.ParkLedger

structure ParkSt where
  l : Ledger
  handles : List (Int × Int)
  out : String
  ok : Bool

/-- The decidable part of `WF`: conservation, the gauge equals the live
slots, and the per-worker limit (always at least 1 in these traces). -/
def parkOk (l : Ledger) : Bool :=
  decide (l.admitted =
      l.completed + l.relPeer + l.relTimeout + l.relShutdown + l.relError + l.parked)
    && decide (l.parked = cnt liveP l.slots) && decide (l.parked ≤ l.maxWorker)

/-- The `k`-th handle issued so far (wrapping), or `(-1, 0)` before any. -/
def parkHandle (hs : List (Int × Int)) (k : Nat) : Int × Int :=
  if hs.isEmpty then (-1, 0) else hs.getD (k % hs.length) (-1, 0)

/-- One trace byte: `op = b % 8`, `arg = b / 8`.
0, 1: admit on connection `arg % 3` (`A<slot>` or `R`). 2: finish handle
`arg` with reason `arg / 4 % 5` (`F1`/`F0`). 3: wake handle `arg`
(`W1`/`W0`). 4: take the ready queue and begin each poll (`P<due>`).
5: close connection `arg % 3` (`C<released>`). 6: drain when `arg % 8 = 0`
(`D<released>`), else mark handle `arg` ready (`M1`/`M0`). 7: wake the raw
handle `(arg % 5 - 1, arg / 5 % 3)` (`w1`/`w0`). -/
def parkStep (st : ParkSt) (b : UInt8) : ParkSt :=
  let op := b.toNat % 8
  let arg := b.toNat / 8
  let h := parkHandle st.handles arg
  match op with
  | 0 | 1 =>
    let r := admitReq st.l ((arg % 3 : Nat) : Int)
    if r.2 < 0 then { st with l := r.1, out := st.out ++ "R", ok := st.ok && parkOk r.1 }
    else { l := r.1, handles := st.handles ++ [(r.2, (nth r.1.slots r.2.toNat).gen)],
           out := st.out ++ s!"A{r.2}", ok := st.ok && parkOk r.1 }
  | 2 =>
    let r := finish st.l h.1 h.2 ((arg / 4 % 5 : Nat) : Int)
    { st with l := r.1, out := st.out ++ (if r.2 then "F1" else "F0"),
              ok := st.ok && parkOk r.1 }
  | 3 =>
    let r := wake st.l h.1 h.2
    { st with l := r.1, out := st.out ++ (if r.2 then "W1" else "W0"),
              ok := st.ok && parkOk r.1 }
  | 4 =>
    let t := takeReady st.l
    let r := t.2.foldl (fun (acc : Ledger × Nat) e =>
      let p := beginPoll acc.1 (e.1 : Int) e.2
      (p.1, if p.2 then acc.2 + 1 else acc.2)) (t.1, 0)
    { st with l := r.1, out := st.out ++ s!"P{r.2}", ok := st.ok && parkOk r.1 }
  | 5 =>
    let r := closeConn st.l ((arg % 3 : Nat) : Int)
    { st with l := r.1, out := st.out ++ s!"C{r.2.length}", ok := st.ok && parkOk r.1 }
  | 6 =>
    if arg % 8 = 0 then
      let r := drainDeadline st.l
      { st with l := r.1, out := st.out ++ s!"D{r.2.length}", ok := st.ok && parkOk r.1 }
    else
      let r := markReady st.l h.1 h.2
      { st with l := r.1, out := st.out ++ (if r.2 then "M1" else "M0"),
                ok := st.ok && parkOk r.1 }
  | _ =>
    let r := wake st.l (((arg % 5 : Nat) : Int) - 1) ((arg / 5 % 3 : Nat) : Int)
    { st with l := r.1, out := st.out ++ (if r.2 then "w1" else "w0"),
              ok := st.ok && parkOk r.1 }

/-- byte 0 picks the limits: per worker `byte0 % 4 + 1`, per connection
`byte0 / 4 % 3 + 1`; each later byte is one event (`parkStep`). Output: one
token per event, then `;parked,admitted,completed,released_peer,
released_timeout,released_shutdown,released_error,rejected,stale_wakes`.
With `check`, any step that breaks `parkOk` turns the answer into
`VIOLATION`. -/
def parkTrace (check : Bool) : Bytes → String
  | [] => "ERR"
  | n :: evs =>
    let w : Int := ((n.toNat % 4 + 1 : Nat) : Int)
    let c : Int := ((n.toNat / 4 % 3 + 1 : Nat) : Int)
    let st := evs.foldl parkStep ⟨init w c, [], "", true⟩
    if check && !st.ok then "VIOLATION"
    else s!"OK:{st.out};{st.l.parked},{st.l.admitted},{st.l.completed},{st.l.relPeer},{st.l.relTimeout},{st.l.relShutdown},{st.l.relError},{st.l.rejected},{st.l.staleWakes}"

end Park

section RateTable
open Flare.Kernels.RateTable
open Flare.L4.RateLimit (step init)

/-- byte 0: `maxKeys = byte0 % 4 + 1`, `burst = byte0 / 4 % 3 + 1`; byte 1:
`rate = byte1 % 50 + 1`. Each later byte `b` is one request for key
`b % 6` after the clock (from 10^12 ns) advances `b / 6 * 5 ms`. Output:
per request `A` (admit), `D` (429) or `R` (503) followed by the bucket
count. With `check`, the answer turns into `VIOLATION` when the table goes
over `maxKeys` or repeats a key, a refusal changes the table, or a request
that is not refused gets a different answer from an unbounded table that
never evicts (each key's own `RateLimit` bucket, fed the same non-refused
requests): the end-to-end refinement the theorems state per step. -/
def rateTrace (check : Bool) : Bytes → String
  | b0 :: b1 :: evs =>
    let maxKeys : Int := ((b0.toNat % 4 + 1 : Nat) : Int)
    let burst : Int := ((b0.toNat / 4 % 3 + 1 : Nat) : Int)
    let rate : Int := ((b1.toNat % 50 + 1 : Nat) : Int)
    let st := evs.foldl (fun (acc : Table × Table × Int × String × Bool) b =>
      let (t, ideal, now0, out, ok0) := acc
      let now := now0 + ((b.toNat / 6 : Nat) : Int) * 5000000
      let k := b.toNat % 6
      let r := take rate burst maxKeys t k now
      let tok := match r.2 with | .pass => "A" | .deny => "D" | .refuse => "R"
      let s := match ideal.find? (fun p => p.1 == k) with
        | some (_, s) => s
        | none => init burst now
      let ir := step rate burst s now
      let ideal' := if r.2 == .refuse then ideal
        else ideal.filter (fun p => p.1 != k) ++ [(k, ir.1)]
      let ok := decide ((r.1.length : Int) ≤ maxKeys) && decide ((r.1.map Prod.fst).Nodup)
        && (if r.2 == .refuse then r.1 == t else r.2 == answerOf ir.2)
      (r.1, ideal', now, out ++ tok ++ toString r.1.length, ok0 && ok))
      ([], [], 1000000000000, "", true)
    let (_, _, _, out, ok) := st
    if check && !ok then "VIOLATION" else s!"OK:{out}"
  | _ => "ERR"

end RateTable

section IdleDeadline
open Flare.Kernels.IdleDeadline

/-- Each byte `b` is one event on one `IdleDeadline`, after the clock (from
1000 ms) advances `b / 4 % 8 * 50` ms: `b % 4` picks `extend` (0, with a
timeout of `(b / 32 + 1) * 100` ms), `on_fire` (1), `clear` (2) or `settle`
(3). Output per event: `E0`/`E1` (keep / replace the timer), `F<remainder>`,
`C` or `S<remainder>`, then `:<deadline>,<armed>;`. With `check`, the answer
turns into `VIOLATION` when an operation misses what `extend_ok`,
`onFire_ok` or `settle_ok` state of it, or leaves a tracked timer due after
the deadline (`WF`). -/
def idleTrace (check : Bool) (evs : Bytes) : String :=
  let st := evs.foldl (fun (acc : St × Nat × String × Bool) b =>
    let (s, now0, out, ok0) := acc
    let now := now0 + b.toNat / 4 % 8 * 50
    let (s', tok, ok) : St × String × Bool :=
      match b.toNat % 4 with
      | 0 =>
        let ms := (b.toNat / 32 + 1) * 100
        let r := s.extend now ms
        (r.1, if r.2 then "E1" else "E0",
          decide (r.1.deadline = now + ms) &&
          (if r.2 then decide (r.1.armed = now + ms)
           else decide (s.armed ≠ 0 ∧ s.armed ≤ now + ms ∧ r.1.armed = s.armed)))
      | 1 =>
        let r := s.onFire now
        (r.1, s!"F{r.2}",
          decide (r.1.deadline = s.deadline) &&
          (if r.2 = 0 then decide ((s.armed = 0 ∨ s.deadline ≤ now) ∧ r.1.armed = 0)
           else decide (s.armed ≠ 0 ∧ now + r.2 = s.deadline ∧ r.1.armed = s.deadline)))
      | 2 => (s.clear, "C", true)
      | _ =>
        let r := s.settle now
        (r.1, s!"S{r.2}",
          decide (r.1 = St.init) &&
          decide ((0 < r.2) = (s.armed ≠ 0 ∧ s.armed < s.deadline)) &&
          (decide (r.2 = 0) || decide (s.deadline ≤ now) || decide (now + r.2 = s.deadline)))
    (s', now, out ++ tok ++ s!":{s'.deadline},{s'.armed};",
      ok0 && ok && decide (s'.armed = 0 ∨ s'.armed ≤ s'.deadline)))
    (St.init, 1000, "", true)
  let (_, _, out, ok) := st
  if check && !ok then "VIOLATION" else s!"OK:{out}"

end IdleDeadline

/-- byte 0: bits 0-1 pick what an empty value means, `% 3` (refused, NULL,
`""`); bits 2-3 only change how the Mojo driver builds the string. The rest
is the string. Output: what C reads (`PASS:<hex>`), `NULL`, or `REJECT`. The
spec answers from `cRead` alone: pass exactly what C reads back unchanged. -/
def cstrCross (spec : Bool) : Bytes → String
  | [] => "ERR"
  | f :: s =>
    let empty := (f.toNat % 4) % 3
    if spec then
      if Kernels.CStr.cRead (s ++ [0]) == s && (!s.isEmpty || empty == 2) then
        "PASS:" ++ toHex s
      else if s.isEmpty && empty == 1 then "NULL" else "REJECT"
    else
      match Kernels.CStr.ofCode (Kernels.CStr.verdict s empty) with
      | .pass => "PASS:" ++ toHex (Kernels.CStr.cRead (s ++ [0]))
      | .null => "NULL"
      | .reject => "REJECT"

def targets : List Target := [
  { name := "hpack_int.decode", impl := hpackIntDecode },
  { name := "hpack_int.encode", impl := hpackIntEncode },
  { name := "quic_varint.decode", impl := quicDecode },
  { name := "quic_varint.encode", impl := quicEncode },
  { name := "utf8.valid", impl := utf8Valid },
  { name := "utf8.lossy", impl := utf8Lossy },
  { name := "huffman.decode", impl := fun b => errOr (Huffman.decodeImpl b),
    spec := some fun b => errOr (Huffman.decodeFull b), specMax := 24 },
  { name := "huffman.decode_simd", impl := fun b => errOr (Huffman.decodeSimdImpl b),
    spec := some fun b => errOr (Huffman.decodeFull b), specMax := 24 },
  { name := "huffman.encode", impl := fun b => okHex (Huffman.encodeImpl b),
    spec := some fun b => okHex (Huffman.encode b), specMax := 24 },
  { name := "huffman.length", impl := fun b => s!"OK:{Huffman.encodedLengthImpl b}",
    spec := some fun b => s!"OK:{(Huffman.encode b).length}", specMax := 24 },
  { name := "bufring_ledger.trace", impl := ledgerTrace false, spec := some (ledgerTrace true) },
  { name := "park_ledger.trace", impl := parkTrace false, spec := some (parkTrace true) },
  { name := "cstr.cross", impl := cstrCross false, spec := some (cstrCross true) },
  { name := "rate_table.trace", impl := rateTrace false, spec := some (rateTrace true) },
  { name := "idle_deadline.trace", impl := idleTrace false, spec := some (idleTrace true) },
  { name := "h1_chunked.resume", impl := chunkedResume },
  { name := "h2_conn.frames", impl := Oracle.H2.frames },
  { name := "ws_protocol.trace", impl := Oracle.Ws.trace },
  { name := "pg_pool.trace", impl := Oracle.Pg.poolTrace false,
    spec := some (Oracle.Pg.poolTrace true) },
  { name := "pg_session.trace", impl := Oracle.Pg.sessionTrace },
  { name := "pg_frame.decode", impl := Oracle.Pg.frameDecode },
  { name := "redis_session.accept", impl := Oracle.Redis.sessionAccept },
  { name := "redis_resp.decode", impl := Oracle.Redis.respDecode },
  { name := "proto_varint.encode", impl := Oracle.ProtoQuicH3.protoVarintEncode },
  { name := "proto_varint.decode", impl := Oracle.ProtoQuicH3.protoVarintDecode },
  { name := "h1_field_value.check", impl := Oracle.ProtoQuicH3.h1FieldValueCheck },
  { name := "quic_pn.decode", impl := Oracle.ProtoQuicH3.quicPnDecode false,
    spec := some (Oracle.ProtoQuicH3.quicPnDecode true) },
  { name := "quic_tp.decode", impl := Oracle.ProtoQuicH3.quicTpDecode false,
    spec := some (Oracle.ProtoQuicH3.quicTpDecode true) },
  { name := "h3_frame.decode", impl := Oracle.ProtoQuicH3.h3FrameDecode },
  { name := "ws_frame.decode", impl := Oracle.ProtoQuicH3.wsFrameDecode }
]

def find? (name : String) : Option Target := targets.find? (·.name == name)

def run (t : Target) (b : Bytes) : String :=
  let spec := match t.spec with
    | some f => if b.length ≤ t.specMax then f b else "-"
    | none => "-"
  t.impl b ++ "\t" ++ spec

end Oracle
