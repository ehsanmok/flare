import Oracle.Codec
import Flare.L1_Encoding.ProtoVarint
import Flare.L1_Encoding.ByteCursor
import Flare.L3_Protocol.H1.FieldValue
import Flare.L3_Protocol.Quic.PacketNumber
import Flare.L3_Protocol.Quic.TransportParams
import Flare.L3_Protocol.H3.Frame
import Flare.L3_Protocol.Ws.Recv

/-!
# Oracle targets for ProtoVarint, H1 FieldValue, QUIC, HTTP/3, and WS Frame

Keeps `Oracle/Registry.lean` focused by grouping the byte-level codec targets
for protobuf varints, H1 field-value validation, QUIC packet numbers and
transport parameters, HTTP/3 frames, and WebSocket frame decoding.
-/
namespace Oracle.ProtoQuicH3

open Flare Oracle

/-- bytes 0..7 big-endian UInt64 -> `ProtoWriter._raw_varint` hex output. -/
def protoVarintEncode (b : Bytes) : String :=
  okHex (Flare.L1.ProtoVarint.writeVarint (UInt64.ofNat (beTake 8 b)))

/-- raw buffer -> `ProtoReader._raw_varint`: `OK:<val>,<consumed>` or `ERR`. -/
def protoVarintDecode (b : Bytes) : String :=
  match Flare.L1.ByteCursor.PReader.rawVarint { data := b, pos := 0 } with
  | some (v, r') => s!"OK:{v.toNat},{r'.pos.toInt}"
  | none => "ERR"

/-- byte 0 bit 0 selects `accept_obs_text`; rest is the field value bytes. -/
def h1FieldValueCheck : Bytes → String
  | [] => "ERR"
  | flags :: rest =>
    let obs := (flags &&& 1) == 1
    if Flare.L3.H1.FieldValue.valueAccepted obs rest then "OK:1" else "OK:0"

/-- byte 0 -> `pn_length = (b0 % 4) + 1`; bytes 1..4 -> `truncated_pn`
masked to `pn_length` bytes; bytes 5..12 -> `largest_pn` masked to 62 bits. -/
def quicPnDecode (spec : Bool) (b : Bytes) : String :=
  if b.length < 13 then "ERR"
  else
    let b0 : UInt8 := b.getD 0
    let pnLen := b0.toNat % 4 + 1
    let mask := (1 <<< (8 * pnLen)) - 1
    let tpn := beTake 4 (b.drop 1) % (mask + 1)
    let largest := beTake 8 (b.drop 5) % (1 <<< 62)
    if spec then
      s!"OK:{Flare.L3.Quic.PacketNumber.rfcDecode tpn pnLen largest}"
    else
      let v := Flare.L3.Quic.PacketNumber.decodePnImpl
        (UInt64.ofNat tpn) (Int64.ofInt pnLen) (UInt64.ofNat largest)
      s!"OK:{v.toNat}"

private def fmtOptNat : Option Nat → String
  | none => "-"
  | some n => toString n

private def fmtTp (tp : Flare.L3.Quic.TransportParams.TP) : String :=
  "OK:"
    ++ toHex tp.odcid ++ "|"
    ++ fmtOptNat tp.idle ++ "|"
    ++ toHex tp.token ++ "|"
    ++ fmtOptNat tp.maxUdp ++ "|"
    ++ fmtOptNat tp.maxData ++ "|"
    ++ fmtOptNat tp.sdBidiLocal ++ "|"
    ++ fmtOptNat tp.sdBidiRemote ++ "|"
    ++ fmtOptNat tp.sdUni ++ "|"
    ++ fmtOptNat tp.streamsBidi ++ "|"
    ++ fmtOptNat tp.streamsUni ++ "|"
    ++ fmtOptNat tp.ackExp ++ "|"
    ++ fmtOptNat tp.maxAckDelay ++ "|"
    ++ (if tp.disableMig then "1" else "0") ++ "|"
    ++ fmtOptNat tp.cidLimit ++ "|"
    ++ toHex tp.iscid ++ "|"
    ++ toHex tp.rscid ++ "|"
    ++ fmtOptNat tp.datagram ++ "|"
    ++ fmtOptNat tp.minAckDelay

/-- raw QUIC transport parameters wire buffer -> canonical field summary or `ERR`. -/
def quicTpDecode (spec : Bool) (b : Bytes) : String :=
  if spec then
    match Flare.L3.Quic.TransportParams.specDecode b with
    | some tp => fmtTp tp
    | none => "ERR"
  else
    match Flare.L3.Quic.TransportParams.decode b with
    | .ok tp => fmtTp tp
    | .error _ => "ERR"

/-- raw HTTP/3 frame bytes -> `OK:<type>:<payload_hex>` or `ERR`. -/
def h3FrameDecode (b : Bytes) : String :=
  match Flare.L3.H3.decodeFrame b with
  | some (t, p) => s!"OK:{t}:{toHex p}"
  | none => "ERR"

private def wsMaxTable : List Nat := [0, 4, 16, 125, 126, 256, 65536, 1 <<< 20]

/-- byte 0 bit 0 -> `allow_rsv1`, bits 1..3 -> index into `wsMaxTable`,
rest -> wire frame bytes. -/
def wsFrameDecode : Bytes → String
  | [] => "ERR"
  | cfg :: rest =>
    let allowRsv1 := (cfg &&& 1) == 1
    let maxP := wsMaxTable.getD ((cfg.toNat / 2) % 8) 256
    match Flare.L3.Ws.decodeKnown allowRsv1 maxP rest with
    | .ok f consumed =>
      let fin := if f.fin then "1" else "0"
      let rsv1 := if f.rsv1 then "1" else "0"
      let masked := if f.masked then "1" else "0"
      s!"OK:{fin},{rsv1},{f.opcode.toNat},{masked},{consumed},{toHex f.payload}"
    | .needMore => "ERR"
    | .error => "ERR"

end Oracle.ProtoQuicH3
