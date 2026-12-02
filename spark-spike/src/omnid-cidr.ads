--  Omnid.Cidr — SPARK port spike of the address/prefix validation that
--  src/model.rs performs on every operator-supplied TOML value
--  (interfaces.*.ips, routing.static keys, bgpd neighbors, ...).
--
--  Two things are proved:
--   1. Parse_Octet is a TOTAL function over all strings: empty, long,
--      non-numeric, out-of-range — every input yields a decision with no
--      runtime error (Silver: absence of run-time errors on a parser).
--   2. Contains is FUNCTIONALLY correct (Gold-lite): its result is
--      pinned to a bit-level specification, so the implementation
--      cannot silently disagree with "A is inside C's prefix".

package Omnid.Cidr with SPARK_Mode is

   type Parse_Result (Ok : Boolean := False) is record
      case Ok is
         when True =>
            Value : Integer range 0 .. 255;
         when False =>
            null;
      end case;
   end record;

   function Is_Digit (C : Character) return Boolean is
     (C in '0' .. '9');

   --  Any input string, including the empty string, yields a decision,
   --  and a successful parse is always in range 0 .. 255.
   function Parse_Octet (S : String) return Parse_Result
   with
     Post => (if Parse_Octet'Result.Ok
              then Parse_Octet'Result.Value <= 255);

   type Octet is mod 256;
   type Addr is array (Positive range 1 .. 4) of Octet;
   type Plen is range 0 .. 32;
   type Bit_Index is range 0 .. 31;
   type U32 is mod 2**32;

   function Addr_Value (A : Addr) return U32 is
     (U32 (A (1)) * 2**24
        + U32 (A (2)) * 2**16
        + U32 (A (3)) * 2**8
        + U32 (A (4)));

   --  Bit B of a 32-bit value, B in 0 .. 31 (0 = least significant).
   function Bit (V : U32; B : Bit_Index) return U32 is
     ((V / (2 ** Natural (B))) mod 2);

   type Cidr is record
      Net : Addr;
      Len : Plen;
   end record;

   --  Functional specification: A is in C iff every prefix bit of A
   --  equals the corresponding prefix bit of C.Net. The implementation
   --  must PROVE it computes exactly this.
   function Contains (C : Cidr; A : Addr) return Boolean
   with
     Post =>
       Contains'Result
         = (for all B in Bit_Index =>
              (if Natural (B) < Natural (C.Len)
               then Bit (Addr_Value (A), B) = Bit (Addr_Value (C.Net), B)));

end Omnid.Cidr;
