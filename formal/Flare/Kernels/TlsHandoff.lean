import Flare.Core

/-!
# TLS FFI `SSL*` ownership & edge-triggered drain (`flare/tls/`)

Models two critical implicit invariants at the Mojo <-> OpenSSL FFI boundary:

1. **`SSL*` pointer ownership** across `TlsTransport` (`owned` -> `released`
   on ALPN handoff via `release()`/`adopt()`, or `owned` -> `freed` on drop):
   * `handoff_no_double_free`: every allocated `SSL*` is freed at most once
     (`freedCount ≤ 1` and `activeOwners + freedCount = 1`).
   * `io_rejected_after_release`: read/write/shutdown after `release()` or
     `drop()` is always refused.
   * `release_then_adopt_unique`: releasing from one transport and adopting
     into another preserves `activeOwners = 1` and `freedCount = 0`.

2. **Edge-triggered `SSL_pending()` drain**:
   * `no_et_deadlock`: whenever OpenSSL has decrypted bytes buffered
     (`sslPending > 0`), the reactor MUST NOT park on `EPOLLIN` without
     draining them first.
-/
namespace Flare.Kernels.TlsHandoff

/-- Ownership state of one `TlsTransport` handle around a single `SSL*`. -/
inductive HandleState where
  | empty     -- never owned or already cleared
  | owned     -- this handle owns the `SSL*` and will free it on drop
  | released  -- ownership moved out via `release()`; drop is a no-op
  | freed     -- `SSL_free` already called by this handle
  deriving DecidableEq, Repr

/-- Ownership accounting for a single allocated `SSL*`. -/
structure PtrLedger where
  state : HandleState
  activeOwners : Nat
  freedCount : Nat
  deriving DecidableEq, Repr

def PtrLedger.init : PtrLedger :=
  { state := .owned, activeOwners := 1, freedCount := 0 }

inductive PtrOp where
  | ioCall    -- SSL_read / SSL_write / SSL_shutdown
  | release   -- TlsTransport.release() -> hands raw SSL* to caller
  | adopt     -- TlsTransport.adopt(raw) -> caller transfers SSL* back
  | drop      -- TlsTransport.__del__()
  deriving DecidableEq, Repr

/-- Execute one lifecycle operation; returns `(newLedger, allowed)`. -/
def stepPtr (s : PtrLedger) (op : PtrOp) : PtrLedger × Bool :=
  match op with
  | .ioCall =>
    match s.state with
    | .owned => (s, true)
    | _ => (s, false)
  | .release =>
    match s.state with
    | .owned =>
      ({ state := .released, activeOwners := s.activeOwners, freedCount := s.freedCount }, true)
    | _ => (s, false)
  | .adopt =>
    match s.state with
    | .released =>
      ({ state := .owned, activeOwners := s.activeOwners, freedCount := s.freedCount }, true)
    | _ => (s, false)
  | .drop =>
    match s.state with
    | .owned =>
      ({ state := .freed, activeOwners := s.activeOwners - 1, freedCount := s.freedCount + 1 }, true)
    | _ => (s, true)  -- drop of empty/released/freed is a safe no-op (no SSL_free)

/-- Conservation invariant: every allocated `SSL*` has `activeOwners + freedCount = 1`,
and `state = .freed ↔ freedCount = 1`. -/
def ptrConserved (s : PtrLedger) : Bool :=
  s.activeOwners + s.freedCount == 1 &&
    (match s.state with
     | .freed => s.freedCount == 1 && s.activeOwners == 0
     | .owned | .released => s.freedCount == 0 && s.activeOwners == 1
     | .empty => s.freedCount == 1 && s.activeOwners == 0)

theorem ptrConserved_init : ptrConserved PtrLedger.init = true := rfl

theorem ptrConserved_step (s : PtrLedger) (op : PtrOp)
    (h : ptrConserved s = true) : ptrConserved (stepPtr s op).1 = true := by
  cases op <;> cases hs : s.state <;> simp [ptrConserved, stepPtr, hs] at h ⊢ <;> omega

/-- Every reachable state frees the `SSL*` at most once (no double free). -/
theorem handoff_no_double_free (s : PtrLedger) (h : ptrConserved s = true) :
    s.freedCount ≤ 1 := by
  cases hs : s.state <;> simp [ptrConserved, hs] at h <;> omega

/-- Any I/O call after `release()` or `drop()` is rejected. -/
theorem io_rejected_after_release (s : PtrLedger)
    (h : s.state = .released ∨ s.state = .freed) :
    (stepPtr s .ioCall).2 = false := by
  rcases h with h | h <;> simp [stepPtr, h]

/-- `release()` followed by `adopt()` returns to `.owned` with unique ownership
and zero frees. -/
theorem release_then_adopt_unique :
    let (s1, ok1) := stepPtr PtrLedger.init .release
    let (s2, ok2) := stepPtr s1 .adopt
    ok1 = true ∧ ok2 = true ∧ s2 = PtrLedger.init := by
  decide

/-- Edge-triggered reactor drain gate: parking on `EPOLLIN` is allowed ONLY
when `SSL_pending() == 0` and the last SSL operation reported `WANT_READ`. -/
def canParkEpollIn (sslPending : Nat) (wantRead : Bool) : Bool :=
  (sslPending == 0) && wantRead

/-- Whenever OpenSSL holds buffered plaintext (`sslPending > 0`), the reactor
cannot park on `EPOLLIN` (prevents edge-triggered stalls). -/
theorem no_et_deadlock (sslPending : Nat) (wantRead : Bool) (hp : sslPending > 0) :
    canParkEpollIn sslPending wantRead = false := by
  unfold canParkEpollIn
  have : (sslPending == 0) = false := by simp; omega
  simp [this]

end Flare.Kernels.TlsHandoff
