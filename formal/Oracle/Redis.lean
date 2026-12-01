import Oracle.Codec
import Flare.Kernels.RedisSession
import Flare.L3_Protocol.Redis.Resp

/-!
# Oracle targets for `flare.redis`

`redis_session.accept` and `redis_resp.decode`. The input layouts are
repeated verbatim in formal/difftest/drivers/dt_redis.mojo.
-/
namespace Oracle.Redis

open Flare

/-- Five bytes. byte 0: the command, `b % 7` (1 AUTH, 2 GET, 3 SET, 4 DEL;
0, 5 and 6 are not commands). byte 1: the reply kind, `b % 7` (0 NEED_MORE,
1 simple, 2 error, 3 integer, 4 bulk, 5 nil; 6 is not a kind). byte 2:
`is_ok = b % 2 = 1`, `auth_code = b / 2 % 2 = 1`. byte 3: the integer value,
index `b % 8` into `-2 -1 0 1 2 7 2^63-1 -(2^63-1)`. byte 4: the remainder,
index `b % 3` into `0 1 5`, and `written = b / 3 % 2 = 1`. Output:
`OK:<verdict>,<1 when the connection may be reused, else 0>`. -/
def sessionAccept : Bytes → String
  | a :: b :: c :: d :: e :: _ =>
    let iv := ([-2, -1, 0, 1, 2, 7, 9223372036854775807, -9223372036854775807] : List Int).getD
      (d.toNat % 8) 0
    let rem := ([0, 1, 5] : List Int).getD (e.toNat % 3) 0
    let acc := Kernels.RedisSession.accept ((a.toNat % 7 : Nat) : Int) ((b.toNat % 7 : Nat) : Int)
      (c.toNat % 2 == 1) iv (c.toNat / 2 % 2 == 1)
    let clean := Kernels.RedisSession.endClean acc rem (e.toNat / 3 % 2 == 1)
    s!"OK:{acc},{if clean then 1 else 0}"
  | _ => "ERR"

open Flare.L3.Redis.Resp in
/-- byte 0: `resp3 = b % 2 = 1`, and the offset `pos = b / 2 % 4`. byte 1:
`max_payload = b % 32`. The rest is the buffer. Output: `OK:need`; `ERR:P` /
`ERR:L` for a PROTOCOL / LIMIT refusal; or
`OK:<kind>,<consumed>,<payload_start>,<payload_end>,<int_value>`. -/
def respDecode : Bytes → String
  | a :: b :: buf =>
    match decode buf (a.toNat / 2 % 4) ((b.toNat % 32 : Nat) : Int) (a.toNat % 2 == 1) with
    | .need => "OK:need"
    | .protocol => "ERR:P"
    | .limit => "ERR:L"
    | .reply k c ps pe iv => s!"OK:{k},{c},{ps},{pe},{iv}"
  | _ => "ERR"

end Oracle.Redis
