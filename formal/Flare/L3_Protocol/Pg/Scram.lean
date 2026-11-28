import Flare.Core

/-!
# SCRAM-SHA-256 client messages (pg/scram.mojo, RFC 5802 / RFC 7677)

Model of what `ScramClient.on_server_first` accepts and of the shape of the
client-final message. HMAC, SHA-256, PBKDF2 and base64 are not modelled:
`decode` stands for base64 decoding, and the proof bytes are an argument.

Theorems:
* `accepted_nonce_extends`: an accepted server-first carries a nonce that
  starts with the client nonce and is strictly longer, so a server cannot
  replay an exchange made for another client nonce.
* `accepted_iterations_bounded`: its iteration count is in
  `[4096, 100000]`, which bounds the PBKDF2 work one login can cost.
* `accepted_salt_bounded`: its salt decodes to 1..64 bytes.
* `client_final_shape`: client-final is exactly `c=biws,r=<nonce>,p=<proof>`
  (no channel binding, the server's full nonce).

Representation note. The Mojo code checks the message left to right and
raises at the first failure; every failure is the same `AUTH` error, so the
model states the accepted set as one conjunction over the parsed parts.

The RFC 7677 test vector and the server-signature check are Mojo tests
(`tests/pg/test_pg_scram.mojo`, `tests/pg/test_pg_client_acceptance.mojo`).
-/
namespace Flare.L3.Pg.Scram
open Flare

def comma : UInt8 := 44

/-- Bytes up to the first comma, and what follows it (comma included). -/
def field : Bytes → Bytes × Bytes
  | [] => ([], [])
  | b :: bs => if b = comma then ([], b :: bs) else ((b :: (field bs).1), (field bs).2)

def printable (b : Bytes) : Bool := b.all fun c => 0x21 ≤ c.toNat && c.toNat ≤ 0x7E

def digits (b : Bytes) : Bool := b.all fun c => 48 ≤ c.toNat && c.toNat ≤ 57

def number (b : Bytes) : Nat := b.foldl (fun a c => a * 10 + (c.toNat - 48)) 0

structure ServerFirst where
  nonce : Bytes
  salt : Bytes
  iterations : Nat
  deriving DecidableEq, Repr

/-- The three attributes of `r=<nonce>,s=<salt>,i=<digits>`, in that order
and with nothing else: the nonce, the decoded salt, the digits. -/
def parts (decode : Bytes → Option Bytes) (msg : Bytes) : Option (Bytes × Bytes × Bytes) :=
  match msg with
  | 114 :: 61 :: r1 =>  -- "r="
    match (field r1).2 with
    | 44 :: 115 :: 61 :: r2 =>  -- ",s="
      match decode (field r2).1, (field r2).2 with
      | some salt, 44 :: 105 :: 61 :: ds => some ((field r1).1, salt, ds)  -- ",i="
      | _, _ => none
    | _ => none
  | _ => none

/-- mirrors flare/pg/scram.mojo#ScramClient.on_server_first+MIN_ITERATIONS+MAX_ITERATIONS+MAX_SALT sha=24222c26d5a0 at=4bc47ea4 -/
def serverFirst (decode : Bytes → Option Bytes) (cnonce msg : Bytes) : Option ServerFirst :=
  match parts decode msg with
  | none => none
  | some (nonce, salt, ds) =>
    if printable msg ∧ cnonce.length < nonce.length ∧ nonce.take cnonce.length = cnonce
        ∧ 1 ≤ salt.length ∧ salt.length ≤ 64
        ∧ 1 ≤ ds.length ∧ ds.length ≤ 6 ∧ digits ds
        ∧ 4096 ≤ number ds ∧ number ds ≤ 100000 then
      some ⟨nonce, salt, number ds⟩
    else none

/-- mirrors flare/pg/scram.mojo#ScramClient.client_final sha=30cffe5af7cb at=4bc47ea4 -/
def clientFinal (nonce proofB64 : Bytes) : Bytes :=
  Bytes.ofString "c=biws,r=" ++ nonce ++ Bytes.ofString ",p=" ++ proofB64

theorem accepted (decode : Bytes → Option Bytes) (cnonce msg : Bytes) (sf : ServerFirst)
    (h : serverFirst decode cnonce msg = some sf) :
    (cnonce.length < sf.nonce.length ∧ sf.nonce.take cnonce.length = cnonce) ∧
    (4096 ≤ sf.iterations ∧ sf.iterations ≤ 100000) ∧
    (1 ≤ sf.salt.length ∧ sf.salt.length ≤ 64) := by
  unfold serverFirst at h
  cases hp : parts decode msg with
  | none => simp [hp] at h
  | some p =>
    obtain ⟨nonce, salt, ds⟩ := p
    simp only [hp] at h
    split at h
    · rename_i hc
      cases h
      obtain ⟨-, h1, h2, h3, h4, -, -, -, h5, h6⟩ := hc
      exact ⟨⟨h1, h2⟩, ⟨h5, h6⟩, ⟨h3, h4⟩⟩
    · cases h

theorem accepted_nonce_extends (decode : Bytes → Option Bytes) (cnonce msg : Bytes)
    (sf : ServerFirst) (h : serverFirst decode cnonce msg = some sf) :
    cnonce.length < sf.nonce.length ∧ sf.nonce.take cnonce.length = cnonce :=
  (accepted decode cnonce msg sf h).1

theorem accepted_iterations_bounded (decode : Bytes → Option Bytes) (cnonce msg : Bytes)
    (sf : ServerFirst) (h : serverFirst decode cnonce msg = some sf) :
    4096 ≤ sf.iterations ∧ sf.iterations ≤ 100000 :=
  (accepted decode cnonce msg sf h).2.1

theorem accepted_salt_bounded (decode : Bytes → Option Bytes) (cnonce msg : Bytes)
    (sf : ServerFirst) (h : serverFirst decode cnonce msg = some sf) :
    1 ≤ sf.salt.length ∧ sf.salt.length ≤ 64 :=
  (accepted decode cnonce msg sf h).2.2

theorem client_final_shape (nonce proofB64 : Bytes) :
    clientFinal nonce proofB64 =
      Bytes.ofString "c=biws,r=" ++ nonce ++ Bytes.ofString ",p=" ++ proofB64 := rfl

end Flare.L3.Pg.Scram
