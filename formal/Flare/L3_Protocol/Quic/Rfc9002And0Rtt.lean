import Flare.Core

/-!
# QUIC RFC 9000 §8.1 Anti-Amplification, 0-RTT Budget & RFC 9002 §6.1 Loss/PTO

Models three RFC-level QUIC safety invariants:
1. **RFC 9000 §8.1 3x anti-amplification**: before a peer's address is
   validated, the server may send at most `3 * bytesReceived` bytes.
2. **0-RTT anti-replay budget (`flare/quic/_server_0rtt.mojo`)**:
   admitting `add` bytes checks `add ≤ cap - used` (wrap-free in UInt64),
   so `used + add` never overflows and never exceeds `cap`.
3. **RFC 9002 §6.1.1 / §6.2.1 packet-threshold loss & PTO backoff**:
   a packet with `pn + 3 ≤ largestAcked` is declared lost (kPacketThreshold = 3),
   and PTO doubles on each consecutive probe (`basePto * 2^ptoCount`).
-/
namespace Flare.L3.Quic.Rfc9002And0Rtt

/-- RFC 9000 §8.1 anti-amplification gate before path validation. -/
structure AmpBudget where
  validated : Bool
  bytesRecv : Nat
  bytesSent : Nat
  deriving DecidableEq, Repr

def AmpBudget.canSend (b : AmpBudget) (n : Nat) : Bool :=
  b.validated || b.bytesSent + n ≤ 3 * b.bytesRecv

def AmpBudget.recordSend (b : AmpBudget) (n : Nat) : AmpBudget × Bool :=
  if b.canSend n then ({ b with bytesSent := b.bytesSent + n }, true)
  else (b, false)

theorem amp_enforces_3x_before_validation (b : AmpBudget) (n : Nat)
    (hunval : b.validated = false)
    (hinv : b.bytesSent ≤ 3 * b.bytesRecv) :
    (b.recordSend n).1.bytesSent ≤ 3 * (b.recordSend n).1.bytesRecv := by
  unfold AmpBudget.recordSend AmpBudget.canSend
  simp only [hunval, Bool.false_or]
  split
  · rename_i hle
    exact of_decide_eq_true hle
  · exact hinv

theorem amp_rejects_excess (b : AmpBudget) (n : Nat)
    (hunval : b.validated = false)
    (hover : b.bytesSent + n > 3 * b.bytesRecv) :
    (b.recordSend n).2 = false := by
  unfold AmpBudget.recordSend AmpBudget.canSend
  have hfalse : decide (b.bytesSent + n ≤ 3 * b.bytesRecv) = false := by
    simp; omega
  simp [hunval, hfalse]

/-- Wrap-free 0-RTT byte budget (`flare/quic/_server_0rtt.mojo#EarlyDataReplayGuard.admit`). -/
def admit0Rtt (used cap add : UInt64) : UInt64 × Bool :=
  if used > cap || add > cap - used then (used, false)
  else (used + add, true)

/-- Admission never wraps `UInt64` and always preserves `used' ≤ cap`. -/
theorem admit0Rtt_no_wrap (used cap add : UInt64) (hinv : used ≤ cap) :
    let (used', ok) := admit0Rtt used cap add
    used' ≤ cap ∧ (ok = true → used'.toNat = used.toNat + add.toNat) := by
  unfold admit0Rtt
  have hle := UInt64.le_iff_toNat_le.mp hinv
  have hnotgt : ¬ (used > cap) := by
    simp only [gt_iff_lt, UInt64.lt_iff_toNat_lt]; omega
  by_cases hadd : add > cap - used
  · simp [hnotgt, hadd, hinv]
  · simp only [hnotgt, hadd, decide_false, Bool.false_or, Bool.false_eq_true, ↓reduceIte]
    have hsub : (cap - used).toNat = cap.toNat - used.toNat :=
      UInt64.toNat_sub_of_le cap used hinv
    have hadd_le : add.toNat ≤ cap.toNat - used.toNat := by
      have : ¬ (cap - used).toNat < add.toNat := by
        simpa [gt_iff_lt, UInt64.lt_iff_toNat_lt] using hadd
      omega
    have hcap_lt : cap.toNat < 2 ^ 64 := cap.toNat_lt
    have hsum : (used + add).toNat = used.toNat + add.toNat := by
      rw [UInt64.toNat_add]
      exact Nat.mod_eq_of_lt (by omega)
    refine ⟨?_, fun _ => hsum⟩
    rw [UInt64.le_iff_toNat_le, hsum]
    omega

/-- RFC 9002 §6.1.1 packet-threshold loss (`kPacketThreshold = 3`). -/
def kPacketThreshold : Nat := 3

def isLostByPacketThreshold (pn largestAcked : Nat) : Bool :=
  pn + kPacketThreshold ≤ largestAcked

theorem loss_monotone_in_largest_acked (pn l1 l2 : Nat)
    (hle : l1 ≤ l2) (hlost : isLostByPacketThreshold pn l1 = true) :
    isLostByPacketThreshold pn l2 = true := by
  unfold isLostByPacketThreshold at *
  simp at hlost ⊢
  omega

/-- RFC 9002 §6.2.1 exponential PTO backoff: `basePto * 2^ptoCount`. -/
def ptoDuration (basePto ptoCount : Nat) : Nat :=
  basePto * (2 ^ ptoCount)

theorem pto_doubles_each_backoff (basePto ptoCount : Nat) :
    ptoDuration basePto (ptoCount + 1) = 2 * ptoDuration basePto ptoCount := by
  unfold ptoDuration
  rw [Nat.pow_succ, ← Nat.mul_assoc, Nat.mul_comm (basePto * 2 ^ ptoCount) 2]

theorem pto_monotone (basePto p1 p2 : Nat) (hle : p1 ≤ p2) :
    ptoDuration basePto p1 ≤ ptoDuration basePto p2 := by
  unfold ptoDuration
  exact Nat.mul_le_mul_left basePto (Nat.pow_le_pow_right (by decide) hle)

end Flare.L3.Quic.Rfc9002And0Rtt
