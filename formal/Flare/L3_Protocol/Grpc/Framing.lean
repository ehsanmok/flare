import Flare.Core

/-!
# gRPC Length-Prefixed Message Framing & Decompression Call Budget

Models gRPC over HTTP/2 wire framing and resource safety (`flare/grpc/`):
1. **LPM 5-byte frame header**: `[compressed_flag : u8, length : be32]` where
   `compressed_flag ∈ {0, 1}` and `length ≤ maxMsgSize`.
   * `lpm_header_roundtrip`: encoding a valid header and decoding it returns
     the exact `(compressed, length)` pair.
   * `lpm_bad_flag_rejected`: any compressed flag `> 1` is rejected.
2. **Per-call decompression budget**: cumulative decompressed bytes across
   all messages in a streaming RPC never exceed `callBudget`.
   * `budget_never_exceeded`: admitting a decompressed message preserves
     `used ≤ budget` on every step.
-/
namespace Flare.L3.Grpc.Framing

open Flare

def encodeLpmHeader (compressed : Bool) (len : Nat) : Bytes :=
  [if compressed then 1 else 0,
   UInt8.ofNat ((len / 16777216) % 256),
   UInt8.ofNat ((len / 65536) % 256),
   UInt8.ofNat ((len / 256) % 256),
   UInt8.ofNat (len % 256)]

def decodeLpmHeader (buf : Bytes) (maxMsgSize : Nat) : Option (Bool × Nat) :=
  match buf with
  | f :: b0 :: b1 :: b2 :: b3 :: _ =>
    if f > 1 then none
    else
      let len := b0.toNat * 16777216 + b1.toNat * 65536 + b2.toNat * 256 + b3.toNat
      if len > maxMsgSize then none
      else some (f == 1, len)
  | _ => none

theorem lpm_bad_flag_rejected (f b0 b1 b2 b3 : UInt8) (rest : Bytes)
    (maxMsg : Nat) (hbad : f > 1) :
    decodeLpmHeader (f :: b0 :: b1 :: b2 :: b3 :: rest) maxMsg = none := by
  unfold decodeLpmHeader
  simp [hbad]

theorem lpm_header_roundtrip (compressed : Bool) (len maxMsg : Nat) (rest : Bytes)
    (hlen : len ≤ maxMsg) (hu32 : len < 2 ^ 32) :
    decodeLpmHeader (encodeLpmHeader compressed len ++ rest) maxMsg = some (compressed, len) := by
  unfold encodeLpmHeader decodeLpmHeader
  cases compressed <;> (simp; omega)

/-- Per-call cumulative decompression budget (`flare/grpc/lpm.mojo`). -/
structure DecompBudget where
  used : Nat
  limit : Nat
  deriving DecidableEq, Repr

def DecompBudget.charge (b : DecompBudget) (n : Nat) : DecompBudget × Bool :=
  if b.used + n ≤ b.limit then ({ b with used := b.used + n }, true)
  else (b, false)

theorem budget_never_exceeded (b : DecompBudget) (n : Nat)
    (hinv : b.used ≤ b.limit) :
    (b.charge n).1.used ≤ b.limit := by
  unfold DecompBudget.charge
  split
  · rename_i hle; exact hle
  · exact hinv

theorem budget_rejects_overrun (b : DecompBudget) (n : Nat)
    (hover : b.used + n > b.limit) :
    (b.charge n).2 = false := by
  unfold DecompBudget.charge
  have : ¬ (b.used + n ≤ b.limit) := by omega
  simp [this]

end Flare.L3.Grpc.Framing
