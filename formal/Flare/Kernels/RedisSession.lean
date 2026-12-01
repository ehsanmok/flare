/-!
# Redis session: the accepted-reply table (redis/session.mojo)

The Redis driver keeps one command in flight per connection, so its whole
session logic is two pure functions. `reply_accept` gives the verdict on the
one complete reply to a command, and `conn_end_clean` says whether the
connection may go back to the pool afterwards.

Commands: 1 AUTH, 2 GET, 3 SET, 4 DEL. Reply kinds (`flare.redis.resp`):
0 NEED_MORE, 1 simple string, 2 error, 3 integer, 4 bulk string, 5 nil.
Verdicts: 0 OK, 1 SERVER (an error reply to the command; the connection is
still in sync), 2 AUTH, 3 PROTOCOL.

Theorems (all over the transliterated `accept` and `endClean` below):
* `accepted_table`: the verdict is OK exactly on the cells of the legal-reply
  table, which the statement spells out.
* `set_only_ok`: SET accepts nothing but the simple string `OK`.
* `del_bounded`: DEL accepts nothing but the integers 0 and 1.
* `auth_gate`: AUTH accepts nothing but `OK`; an error reply to AUTH, and an
  error with an authentication code to any command, is AUTH and never
  SERVER.
* `server_only_error`: SERVER is given only to an error reply to GET, SET or
  DEL whose code is not an authentication code.
* `verdict_in_range`: the verdict is one of the four.
* `reuse_only_clean`: a connection is reused only when the command was
  written whole, the verdict is OK or SERVER, and no byte followed the reply.
* `no_reuse_after_refusal`: after a PROTOCOL or AUTH verdict the connection
  is never reused, whatever else holds.

Not modelled: how the driver computes the arguments (`is_ok_line`,
`is_auth_code`, the remainder of the read buffer) and that it calls
`_SubPool.end` with `conn_end_clean`'s answer. They are covered by
`tests/redis/`, `fuzz/prop_redis_pool.mojo` and the `redis_session.accept`
difftest of this table.
-/
namespace Flare.Kernels.RedisSession

/-- mirrors flare/redis/session.mojo#reply_accept sha=cc854e847f0b at=ea8bb10f -/
def accept (cmd kind : Int) (isOk : Bool) (iv : Int) (authCode : Bool) : Int :=
  if cmd ≠ 1 ∧ cmd ≠ 2 ∧ cmd ≠ 3 ∧ cmd ≠ 4 then 3
  else if kind = 2 then (if cmd = 1 ∨ authCode = true then 2 else 1)
  else if cmd = 2 then (if kind = 4 ∨ kind = 5 then 0 else 3)
  else if cmd = 4 then (if kind = 3 ∧ (iv = 0 ∨ iv = 1) then 0 else 3)
  else if kind = 1 ∧ isOk = true then 0 else 3

/-- mirrors flare/redis/session.mojo#conn_end_clean sha=c32fb373e132 at=ea8bb10f -/
def endClean (acc remainder : Int) (written : Bool) : Bool :=
  written && (decide (acc = 0) || decide (acc = 1)) && decide (remainder = 0)

/-- The replies a command accepts, from the Redis command reference: AUTH
and SET answer the simple string `OK`; GET answers a bulk string or nil; DEL
of one key answers the integer 0 or 1. Nothing else is OK. -/
theorem accepted_table (cmd kind : Int) (isOk : Bool) (iv : Int) (authCode : Bool) :
    accept cmd kind isOk iv authCode = 0 ↔
      ((cmd = 1 ∧ kind = 1 ∧ isOk = true) ∨
       (cmd = 2 ∧ (kind = 4 ∨ kind = 5)) ∨
       (cmd = 3 ∧ kind = 1 ∧ isOk = true) ∨
       (cmd = 4 ∧ kind = 3 ∧ (iv = 0 ∨ iv = 1))) := by
  unfold accept
  cases isOk <;> cases authCode <;> simp <;> omega

theorem set_only_ok (kind : Int) (isOk : Bool) (iv : Int) (authCode : Bool)
    (h : accept 3 kind isOk iv authCode = 0) : kind = 1 ∧ isOk = true := by
  unfold accept at h
  cases isOk <;> cases authCode <;> simp at h <;> simp <;> omega

theorem del_bounded (kind : Int) (isOk : Bool) (iv : Int) (authCode : Bool)
    (h : accept 4 kind isOk iv authCode = 0) : kind = 3 ∧ (iv = 0 ∨ iv = 1) := by
  unfold accept at h
  cases isOk <;> cases authCode <;> simp at h <;> omega

theorem auth_gate (cmd kind : Int) (isOk : Bool) (iv : Int) (authCode : Bool) :
    (accept 1 kind isOk iv authCode = 0 → kind = 1 ∧ isOk = true) ∧
    accept 1 2 isOk iv authCode = 2 ∧
    accept cmd 2 isOk iv true ≠ 1 := by
  unfold accept
  cases isOk <;> cases authCode <;> simp <;> omega

theorem server_only_error (cmd kind : Int) (isOk : Bool) (iv : Int) (authCode : Bool)
    (h : accept cmd kind isOk iv authCode = 1) :
    kind = 2 ∧ (cmd = 2 ∨ cmd = 3 ∨ cmd = 4) ∧ authCode = false := by
  unfold accept at h
  cases isOk <;> cases authCode <;> simp at h <;> simp <;> omega

theorem verdict_in_range (cmd kind : Int) (isOk : Bool) (iv : Int) (authCode : Bool) :
    0 ≤ accept cmd kind isOk iv authCode ∧ accept cmd kind isOk iv authCode ≤ 3 := by
  unfold accept
  repeat' split
  all_goals omega

theorem reuse_only_clean (acc remainder : Int) (written : Bool)
    (h : endClean acc remainder written = true) :
    written = true ∧ (acc = 0 ∨ acc = 1) ∧ remainder = 0 := by
  unfold endClean at h
  cases written <;> simp at h ⊢ <;> omega

theorem no_reuse_after_refusal (acc remainder : Int) (written : Bool)
    (h : acc = 2 ∨ acc = 3) : endClean acc remainder written = false := by
  unfold endClean
  rcases h with h | h <;> simp [h]

end Flare.Kernels.RedisSession
