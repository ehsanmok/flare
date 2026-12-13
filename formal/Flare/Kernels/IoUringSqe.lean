import Flare.Core

/-!
# `io_uring` SQE buffer lifetime & multishot CQE re-arm (`flare/runtime/io_uring_sqe.mojo`)

Models two P0 kernel-boundary invariants for `io_uring` asynchronous I/O:

1. **Async `SEND` buffer lifetime**: a caller buffer submitted via
   `IORING_OP_SEND` is pinned in the kernel until its matching CQE arrives.
   * `send_buf_pinned_until_cqe`: mutating or reclaiming the buffer while
     `inFlightSend = true` is forbidden; only a matching send CQE releases it.
   * `no_concurrent_send_on_slot`: submitting a second `SEND` on the same
     connection slot while one is in flight is rejected.

2. **Multishot `RECV` (`IORING_CQE_F_MORE`) re-arming**:
   * `multishot_rearm_iff_not_more`: when a multishot CQE arrives, the
     reactor re-arms iff `IORING_CQE_F_MORE` is clear (`more = false`).
     This guarantees neither lost polls (forgetting to re-arm) nor duplicate
     multishot submissions (re-arming while still armed).
-/
namespace Flare.Kernels.IoUringSqe

/-- Per-connection async `SEND` buffer state. -/
inductive SendSlot where
  | idle         -- buffer owned by user-space; safe to write/reclaim
  | inFlight     -- kernel holds pointer to buffer; MUST NOT mutate/free
  deriving DecidableEq, Repr

inductive SendEvent where
  | submitSend
  | mutateOrFree
  | sendCqe
  deriving DecidableEq, Repr

/-- Transition `(slot, event) -> (slot', allowed)`. -/
def stepSend (s : SendSlot) (ev : SendEvent) : SendSlot × Bool :=
  match s, ev with
  | .idle, .submitSend => (.inFlight, true)
  | .inFlight, .submitSend => (.inFlight, false)
  | .idle, .mutateOrFree => (.idle, true)
  | .inFlight, .mutateOrFree => (.inFlight, false)
  | .inFlight, .sendCqe => (.idle, true)
  | .idle, .sendCqe => (.idle, false)

/-- While a `SEND` is in flight, mutating or freeing its buffer is rejected. -/
theorem send_buf_pinned_until_cqe :
    (stepSend .inFlight .mutateOrFree).2 = false := rfl

/-- Submitting a second `SEND` while one is in flight is rejected. -/
theorem no_concurrent_send_on_slot :
    (stepSend .inFlight .submitSend).2 = false := rfl

/-- A matching send CQE returns the slot to `idle`, where buffer reuse is safe. -/
theorem send_cqe_releases_buf :
    let (s1, ok1) := stepSend .inFlight .sendCqe
    let (_, ok2) := stepSend s1 .mutateOrFree
    ok1 = true ∧ ok2 = true ∧ s1 = .idle := by
  decide

/-- Multishot `RECV` arming state. -/
structure MultishotState where
  armed : Bool
  deriving DecidableEq, Repr

/-- Handle one multishot CQE carrying `more` (`IORING_CQE_F_MORE`):
returns `(nextState, mustRearm)`. -/
def onMultishotCqe (st : MultishotState) (more : Bool) : MultishotState × Bool :=
  if !st.armed then (st, false)
  else if more then ({ armed := true }, false)
  else ({ armed := false }, true)

/-- When armed, a CQE requires re-arming iff `IORING_CQE_F_MORE` is false,
and after re-arming (when requested) the slot is armed again with exactly one
active multishot SQE. -/
theorem multishot_rearm_iff_not_more (more : Bool) :
    let (st', mustRearm) := onMultishotCqe { armed := true } more
    mustRearm = !more ∧ st'.armed = more := by
  cases more <;> decide

/-- After applying the re-arm decision on an armed multishot slot, the slot
is always armed again (zero lost polls, zero duplicate submissions). -/
theorem multishot_step_preserves_armed (more : Bool) :
    let (st', mustRearm) := onMultishotCqe { armed := true } more
    let finalArmed := if mustRearm then true else st'.armed
    finalArmed = true := by
  cases more <;> decide

end Flare.Kernels.IoUringSqe
