/-!
# Postgres session: the accepted-message table (pg/session.mojo)

`PgSession` runs one PostgreSQL v3 connection: SSL negotiation, startup,
SCRAM-SHA-256, ReadyForQuery, and one extended-query exchange at a time.
Every server message is framed and then passed to `session_step`, which
decides from the current node, the message tag and one value of its body
whether the message is accepted and what the next node is. Anything it
refuses fails the session. `exchange_room` bounds the bytes of one exchange.

Nodes: 0 NEW, 1 SSL_WAIT, 2 TLS_HS, 3 STARTUP, 4 SASL_CONT, 5 SASL_FINAL,
6 AWAIT_OK, 7 AWAIT_READY, 8 IDLE, 9 FAILED, and the BUSY nodes 10 PARSE,
11 BIND, 12 DESC, 13 ROWS, 14 CMD, 15 READY, 16 ERR. Refusals: -1 PROTOCOL,
-2 AUTH, -3 UNAVAILABLE. Tags are ASCII codes (`'R'` = 82, `'Z'` = 90, ...).

Theorems (all over the transliterated `step` below):
* `absorbing`: NEW, TLS_HS, IDLE and FAILED accept no message.
* `ssl_wait_only_s`: the only way out of SSL_WAIT is `'S'` with no byte
  after it, into TLS_HS: no StartupMessage state is reachable from a
  refused or stripped TLS negotiation.
* `sasl_in_order`, `no_ok_without_proof`: AWAIT_READY is entered only from
  AWAIT_OK by AuthenticationOk, AWAIT_OK only from SASL_FINAL by
  SASLFinal, and so on back to STARTUP: an AuthenticationOk that skips the
  server signature is never accepted.
* `rows_only_busy`: RowDescription, DataRow and CommandComplete are accepted
  only at their place in a statement.
* `idle_after_rfq`: IDLE is entered only by ReadyForQuery.
* `err_only_ready`: after a statement error only notices, parameters and
  ReadyForQuery are accepted.
* `accepted_in_range`: an accepted message leads to a node of the table.
* `room_bound`: a message that fits `exchange_room` keeps the exchange
  within `max_result_bytes`.

The session runs `accept` (`session_accept`), which is `step` behind the
`allow_trust` opt-in: `accept_off` carries every theorem above to the
default config; `accept_differs_only_at_startup_ok`,
`accept_ok_needs_proof_or_opt_in`, `accept_no_ok_mid_sasl`,
`accept_refuses_password_methods` and `accept_in_range` bound the opt-in.

Representation note. The Mojo code tests the `'E'` argument with bit masks
(`arg & 1`, `arg & 2`); the model uses `arg % 2` and `arg / 2 % 2`, which
agree for the non-negative values the session passes (0..3).

Not modelled: the body checks `PgSession._message` runs on an accepted
message (decoders, SCRAM verification); a failing check fails the session
before the node changes. They are covered by `tests/pg/`, the fuzz harnesses
and the `pg_session.trace` difftest of this table.
-/
namespace Flare.Kernels.PgSession

/-- The auth code a SASL state waits for. -/
def want (node : Int) : Int :=
  if node = 4 then 11 else if node = 5 then 12 else if node = 6 then 0 else 10

/-- mirrors flare/pg/session.mojo#session_step sha=9b56b0c4ea76 at=4bc47ea4 -/
def step (node tag arg : Int) : Int :=
  if node = 1 then
    if tag = 83 then (if arg = 0 then 2 else -1)
    else if tag = 78 ∨ tag = 69 then -3
    else -1
  else if 3 ≤ node ∧ node ≤ 7 ∧ tag = 69 then
    (if arg / 2 % 2 = 1 then -2 else -3)
  else if 3 ≤ node ∧ node ≤ 6 then
    if tag = 82 then
      if arg = want node then node + 1
      else if arg = 10 ∨ arg = 11 ∨ arg = 12 then -1
      else -2
    else -1
  else if node = 7 then
    if tag = 83 ∨ tag = 78 then node
    else if tag = 75 then (if arg = 8 then node else -1)
    else if tag = 90 then (if arg = 73 then 8 else -1)
    else -1
  else if 10 ≤ node ∧ node ≤ 16 then
    if tag = 83 ∨ tag = 78 then node
    else if tag = 69 then
      (if arg % 2 = 1 then -3 else if node = 16 then -1 else 16)
    else if tag = 49 then (if node = 10 then 11 else -1)
    else if tag = 50 then (if node = 11 then 12 else -1)
    else if tag = 84 then (if node = 12 then 13 else -1)
    else if tag = 110 then (if node = 12 then 14 else -1)
    else if tag = 68 then (if node = 13 then node else -1)
    else if tag = 67 ∨ tag = 73 then (if node = 13 ∨ node = 14 then 15 else -1)
    else if tag = 90 then
      if arg = 73 ∨ arg = 84 ∨ arg = 69 then
        (if node = 15 then 8
         else if node = 16 then (if arg = 73 then 8 else 9)
         else -1)
      else -1
    else -1
  else -1

/-- mirrors flare/pg/session.mojo#exchange_room sha=f4f845d5ba90 at=4bc47ea4 -/
def room (used maxBytes : Int) : Int := maxBytes - used - 1

theorem absorbing (node tag arg : Int)
    (h : node = 0 ∨ node = 2 ∨ node = 8 ∨ node = 9) : step node tag arg = -1 := by
  unfold step
  repeat' split
  all_goals omega

theorem ssl_wait_only_s (tag arg : Int) :
    0 ≤ step 1 tag arg → step 1 tag arg = 2 ∧ tag = 83 ∧ arg = 0 := by
  unfold step
  repeat' split
  all_goals omega

theorem sasl_in_order (node tag arg : Int) (h : step node tag arg = node + 1)
    (hn : 3 ≤ node ∧ node ≤ 6) : tag = 82 ∧ arg = want node := by
  unfold step at h
  repeat' split at h
  all_goals omega

theorem no_ok_without_proof (node tag arg : Int) :
    (step node tag arg = 7 → node = 7 ∨ (node = 6 ∧ tag = 82 ∧ arg = 0)) ∧
    (step node tag arg = 6 → node = 5 ∧ tag = 82 ∧ arg = 12) ∧
    (step node tag arg = 5 → node = 4 ∧ tag = 82 ∧ arg = 11) ∧
    (step node tag arg = 4 → node = 3 ∧ tag = 82 ∧ arg = 10) := by
  unfold step want
  repeat' split
  all_goals omega

theorem rows_only_busy (node tag arg : Int) (h : 0 ≤ step node tag arg) :
    (tag = 84 → node = 12) ∧ (tag = 68 → node = 13) ∧
    (tag = 67 → node = 13 ∨ node = 14) := by
  unfold step at h
  repeat' split at h
  all_goals omega

theorem idle_after_rfq (node tag arg : Int) (h : step node tag arg = 8) :
    tag = 90 ∧ (node = 7 ∨ node = 15 ∨ node = 16) := by
  unfold step want at h
  repeat' split at h
  all_goals omega

theorem err_only_ready (tag arg : Int) (h : 0 ≤ step 16 tag arg) :
    tag = 83 ∨ tag = 78 ∨ tag = 90 := by
  unfold step at h
  repeat' split at h
  all_goals omega

theorem accepted_in_range (node tag arg : Int) :
    0 ≤ step node tag arg → step node tag arg ≤ 16 := by
  unfold step want
  repeat' split
  all_goals omega

theorem room_bound (used maxBytes len : Int) (h : len ≤ room used maxBytes) :
    used + (1 + len) ≤ maxBytes := by
  unfold room at h; omega

/-! ## The `allow_trust` gate

`PgSession` runs every message through `session_accept`, which is `step`
except, with the opt-in, at one triple: an AuthenticationOk at STARTUP
(a server that asks for no password). The theorems above hold of `step`,
so of the session with the opt-in off (`accept_off`); with it on, the
gate differs from `step` only there. -/

/-- mirrors flare/pg/session.mojo#session_accept sha=82ef6447243f at=bc155ce1 -/
def accept (trust : Bool) (node tag arg : Int) : Int :=
  if trust = true ∧ node = 3 ∧ tag = 82 ∧ arg = 0 then 7 else step node tag arg

theorem accept_off (node tag arg : Int) : accept false node tag arg = step node tag arg := by
  simp [accept]

theorem accept_differs_only_at_startup_ok (trust : Bool) (node tag arg : Int)
    (h : accept trust node tag arg ≠ step node tag arg) :
    trust = true ∧ node = 3 ∧ tag = 82 ∧ arg = 0 ∧ accept trust node tag arg = 7 := by
  by_cases hc : trust = true ∧ node = 3 ∧ tag = 82 ∧ arg = 0
  · exact ⟨hc.1, hc.2.1, hc.2.2.1, hc.2.2.2, by unfold accept; rw [if_pos hc]⟩
  · exact absurd (by unfold accept; rw [if_neg hc]) h

theorem accept_ok_needs_proof_or_opt_in (trust : Bool) (node tag arg : Int)
    (h : accept trust node tag arg = 7) :
    node = 7 ∨ (node = 6 ∧ tag = 82 ∧ arg = 0) ∨
      (trust = true ∧ node = 3 ∧ tag = 82 ∧ arg = 0) := by
  by_cases hc : trust = true ∧ node = 3 ∧ tag = 82 ∧ arg = 0
  · exact Or.inr (Or.inr hc)
  · unfold accept at h
    rw [if_neg hc] at h
    rcases (no_ok_without_proof node tag arg).1 h with h' | h'
    · exact Or.inl h'
    · exact Or.inr (Or.inl h')

theorem accept_no_ok_mid_sasl (trust : Bool) (node : Int) (hn : node = 4 ∨ node = 5) :
    accept trust node 82 0 = -2 := by
  have hc : ¬ (trust = true ∧ node = 3 ∧ (82 : Int) = 82 ∧ (0 : Int) = 0) :=
    fun h => by omega
  unfold accept
  rw [if_neg hc]
  unfold step want
  repeat' split
  all_goals omega

theorem accept_refuses_password_methods (trust : Bool) (node arg : Int)
    (hn : 3 ≤ node ∧ node ≤ 6) (ha : arg ≠ 0 ∧ arg ≠ 10 ∧ arg ≠ 11 ∧ arg ≠ 12) :
    accept trust node 82 arg = -2 := by
  have hc : ¬ (trust = true ∧ node = 3 ∧ (82 : Int) = 82 ∧ arg = 0) :=
    fun h => by omega
  unfold accept
  rw [if_neg hc]
  unfold step want
  repeat' split
  all_goals omega

theorem accept_in_range (trust : Bool) (node tag arg : Int) :
    0 ≤ accept trust node tag arg → accept trust node tag arg ≤ 16 := by
  unfold accept
  split
  · omega
  · exact accepted_in_range node tag arg

end Flare.Kernels.PgSession
