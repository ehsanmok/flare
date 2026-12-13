import Flare.Core

/-!
# WebSocket `permessage-deflate` Negotiation (RFC 7692 §7.1.2)

Models the parameter negotiation rules fixed in Phase 0
(`flare/ws/permessage_deflate.mojo`):
* `window_bits` MUST lie in `[8, 15]`.
* Because Flare's zlib wrapper uses fixed 15-bit sliding windows, any
  explicit peer-offered `server_max_window_bits < 15` or
  `client_max_window_bits < 15` MUST cause negotiation to decline the
  extension (returning `none`) rather than silently replying with 15.
* Valid offers (`none` or `some 15`) negotiate cleanly and echo
  `no_context_takeover` flags accurately.
-/
namespace Flare.L3.Ws.PermessageDeflate

structure PmdOffer where
  serverNoContextTakeover : Bool
  clientNoContextTakeover : Bool
  serverMaxWindowBits : Option Nat
  clientMaxWindowBits : Option Nat
  deriving DecidableEq, Repr

structure PmdNegotiated where
  serverNoContextTakeover : Bool
  clientNoContextTakeover : Bool
  serverMaxWindowBits : Nat
  clientMaxWindowBits : Nat
  deriving DecidableEq, Repr

def bitsSupported (opt : Option Nat) : Bool :=
  match opt with
  | none => true
  | some b => b == 15

/-- Negotiate one `permessage-deflate` offer against Flare's 15-bit compressor. -/
def negotiatePmd (offer : PmdOffer) : Option PmdNegotiated :=
  if bitsSupported offer.serverMaxWindowBits && bitsSupported offer.clientMaxWindowBits then
    some {
      serverNoContextTakeover := offer.serverNoContextTakeover,
      clientNoContextTakeover := offer.clientNoContextTakeover,
      serverMaxWindowBits := 15,
      clientMaxWindowBits := 15,
    }
  else none

/-- Any explicit `server_max_window_bits < 15` MUST be declined (RFC 7692 §7.1.2.1). -/
theorem decline_server_window_lt_15 (offer : PmdOffer) (b : Nat)
    (hs : offer.serverMaxWindowBits = some b) (hlt : b < 15) :
    negotiatePmd offer = none := by
  unfold negotiatePmd bitsSupported
  have hne : (b == 15) = false := by simp; omega
  simp [hs, hne]

/-- Any explicit `client_max_window_bits < 15` MUST be declined (RFC 7692 §7.1.2.2). -/
theorem decline_client_window_lt_15 (offer : PmdOffer) (b : Nat)
    (hc : offer.clientMaxWindowBits = some b) (hlt : b < 15) :
    negotiatePmd offer = none := by
  unfold negotiatePmd bitsSupported
  have hne : (b == 15) = false := by simp; omega
  simp [hc, hne]

/-- Whenever negotiation succeeds, both negotiated window bits equal 15 and
context-takeover flags match the offer. -/
theorem negotiate_ok_sound (offer : PmdOffer) (res : PmdNegotiated)
    (h : negotiatePmd offer = some res) :
    res.serverMaxWindowBits = 15 ∧
    res.clientMaxWindowBits = 15 ∧
    res.serverNoContextTakeover = offer.serverNoContextTakeover ∧
    res.clientNoContextTakeover = offer.clientNoContextTakeover := by
  unfold negotiatePmd at h
  split at h
  · cases h; exact ⟨rfl, rfl, rfl, rfl⟩
  · cases h

end Flare.L3.Ws.PermessageDeflate
