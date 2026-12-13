import Flare.Core

/-!
# HTTP/2 Post-GOAWAY Graceful Drain & Negative Send Window (RFC 9113 §6.8, §6.9.2)

Models two subtle RFC 9113 connection-level state invariants:
1. **Post-GOAWAY graceful drain (§6.8)**:
   * `lastStreamId` is monotonically non-increasing across repeated GOAWAYs.
   * Any new peer stream with `sid > lastStreamId` is rejected, while existing
     streams with `sid ≤ lastStreamId` continue draining cleanly.
2. **Signed send-window update on `SETTINGS_INITIAL_WINDOW_SIZE` (§6.9.2)**:
   * Changing `initialWindowSize` from `oldInit` to `newInit` shifts every
     open stream's send window by `delta = newInit - oldInit` (which can make
     the window temporarily negative), and `sendAllowed` requires `win > 0`.
-/
namespace Flare.L3.H2.GoawayDrain

structure GoawayState where
  goawaySent : Bool
  lastStreamId : Nat
  deriving DecidableEq, Repr

/-- Record an outgoing GOAWAY frame: RFC 9113 §6.8 forbids increasing
`last_stream_id` in subsequent GOAWAY frames. -/
def recordGoaway (s : GoawayState) (newLast : Nat) : GoawayState :=
  if s.goawaySent then
    { goawaySent := true, lastStreamId := min s.lastStreamId newLast }
  else
    { goawaySent := true, lastStreamId := newLast }

/-- Whether a peer-initiated stream `sid` is still permitted under `s`. -/
def streamAllowed (s : GoawayState) (sid : Nat) : Bool :=
  !s.goawaySent || sid ≤ s.lastStreamId

theorem goaway_last_id_nonincreasing (s : GoawayState) (n : Nat)
    (hsent : s.goawaySent = true) :
    (recordGoaway s n).lastStreamId ≤ s.lastStreamId := by
  simp [recordGoaway, hsent, Nat.min_le_left]

theorem goaway_rejects_higher_streams (s : GoawayState) (n sid : Nat)
    (hgt : sid > n) :
    streamAllowed (recordGoaway s n) sid = false := by
  unfold recordGoaway streamAllowed
  split <;> simp <;> omega

theorem goaway_allows_in_flight_streams (s : GoawayState) (n sid : Nat)
    (hsent : s.goawaySent = false) (hle : sid ≤ n) :
    streamAllowed (recordGoaway s n) sid = true := by
  simp [recordGoaway, streamAllowed, hsent, hle]

/-- RFC 9113 §6.9.2: apply `SETTINGS_INITIAL_WINDOW_SIZE` change to a signed
stream send window. -/
def applyInitialWindowChange (streamWin : Int) (oldInit newInit : Nat) : Int :=
  streamWin + ((newInit : Int) - (oldInit : Int))

/-- Whether sending `n > 0` DATA bytes is permitted by signed window `win`. -/
def canSendData (streamWin : Int) (n : Nat) : Bool :=
  (n : Int) ≤ streamWin

theorem window_reduction_blocks_send (w : Int) (oldInit newInit n : Nat)
    (hn : n > 0) (hneg : applyInitialWindowChange w oldInit newInit ≤ 0) :
    canSendData (applyInitialWindowChange w oldInit newInit) n = false := by
  unfold canSendData
  simp
  omega

theorem window_delta_composes (w : Int) (i1 i2 i3 : Nat) :
    applyInitialWindowChange (applyInitialWindowChange w i1 i2) i2 i3 =
      applyInitialWindowChange w i1 i3 := by
  unfold applyInitialWindowChange
  omega

end Flare.L3.H2.GoawayDrain
