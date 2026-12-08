--  Omnid.Rpc — the W4.6.3 wire codec for privsep.rs's PrivReq/PrivRsp.
--  serde's externally tagged enum representation is preserved byte for
--  byte: unit variants are JSON strings; newtype/struct variants are a
--  one-member object whose value is the field object.  Decoding is
--  closed over Req_Kind and range-checks every numeric field before it
--  reaches Omnid.Privsep.Validate/Dispatch.
with Ada.Strings.Unbounded;
with Omnid.Privsep;

package Omnid.Rpc is
   package US renames Ada.Strings.Unbounded;
   package P renames Omnid.Privsep;

   type Req_Result is record
      Ok  : Boolean := False;
      Req : P.Req_T;
      Err : US.Unbounded_String;
   end record;
   type Rsp_Result is record
      Ok  : Boolean := False;
      Rsp : P.Rsp_T;
      Err : US.Unbounded_String;
   end record;

   function Encode_Req (R : P.Req_T) return String;
   function Decode_Req (Wire : String) return Req_Result;
   function Encode_Rsp (R : P.Rsp_T) return String;
   function Decode_Rsp (Wire : String) return Rsp_Result;
end Omnid.Rpc;
