--  Omnid.Net — SPARK port of the IPv4/CIDR validation slice of
--  src/model.rs (v1.0.4 bd1694b): parse_ipv4 (line 580),
--  parse_addr_prefix (567), ip_in_prefix (926).
--
--  Contracts:
--    * Parse_Octet: the ACCEPT LANGUAGE is proved (Gold-lite): an
--      accepted octet is ≤ 255, has no leading zero beyond one digit,
--      and contains only digits plus an optional single leading '+'
--      (Rust's u32::from_str accepts '+', and parse_ipv4's zero-check
--      only fires on '0' — so "+05" is valid; the corpus pins it).
--    * Ip_In_Prefix: the mask semantics is the proved spec (the
--      v0.10.2 kernel-verified match, definitional Gold).
--    * Parse_Ipv4 / Parse_Addr_Prefix: Silver (total over all inputs,
--      never a runtime error) — the oracle pins their behavior.
--
--  Fidelity notes (differential corpus enforces them):
--    * plen parse mirrors u8::from_str: optional '+', leading zeros
--      ALLOWED ("/024" valid), value ≤ 255 before the ≤ 32 check.
--    * split_once semantics: FIRST '/' ends the address; the rest of
--      the plen text must parse whole ("a.b.c.d/24/5" is rejected).

with Interfaces;
use type Interfaces.Unsigned_32;

package Omnid.Net with SPARK_Mode is

   subtype U32 is Interfaces.Unsigned_32;

   subtype Plen_T is Natural range 0 .. 32;

   Max_Input : constant := 2**27;

   type Ipv4_Result (Ok : Boolean := False) is record
      case Ok is
         when True =>
            Value : U32;
         when False =>
            null;
      end case;
   end record;

   type Prefix_Result (Ok : Boolean := False) is record
      case Ok is
         when True =>
            Addr : U32;
            Len  : Plen_T;
         when False =>
            null;
      end case;
   end record;

   function Is_Digit (C : Character) return Boolean is
     (C in '0' .. '9');

   --  One dotted-quad field under the v2.0 STRICT grammar (plan §1.5,
   --  liberty L1): decimal digits only (NO '+' sign forms — Rust's
   --  u32::from_str accepted "+1"/"+05"; those are now rejected),
   --  value <= 255, no leading zeros beyond a single digit.
   function Parse_Octet (S : String) return Ipv4_Result
   with
     Pre  => S'First >= 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1,
     Post =>
       (if Parse_Octet'Result.Ok
        then Parse_Octet'Result.Value <= 255
             and then (S'Length <= 1 or else S (S'First) /= '0')
             and then
             (for all J in S'Range =>
                (Is_Digit (S (J))
                 or else (J = S'First and then S (J) = '+'))));

   --  Plen text under the v2.0 STRICT grammar (liberty L1): digits
   --  only, value <= 255; leading zeros now REJECTED too (Rust's
   --  u8::from_str accepted "/024" — diverged deliberately).
   function Parse_Plain (S : String) return Ipv4_Result
   with
     Pre  => S'First >= 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1,
     Post =>
       (if Parse_Plain'Result.Ok
        then Parse_Plain'Result.Value <= 255
             and then
             (for all J in S'Range =>
                (Is_Digit (S (J))
                 or else (J = S'First and then S (J) = '+'))));

   --  Dotted quad -> u32.  Total over every input string (Silver);
   --  behavior pinned to the Rust original by the differential corpus.
   function Parse_Ipv4 (S : String) return Ipv4_Result
   with
     Pre  => S'First >= 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1,
     Post =>
       (if Parse_Ipv4'Result.Ok then Parse_Ipv4'Result.Value <= U32'Last);

   --  "a.b.c.d/n" (split at the FIRST '/'; addr must parse; plen is
   --  u8::from_str then <= 32).  Returns the semantic pair
   --  (addr-u32, plen) — the Rust AddrPrefix keeps the ORIGINAL addr
   --  text; the values are equal whenever both forms parse (the
   --  corpus covers the "+1.2.3.4" alias case).
   function Parse_Addr_Prefix (S : String) return Prefix_Result
   with
     Pre  => S'First >= 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1,
     Post =>
       (if Parse_Addr_Prefix'Result.Ok
        then Parse_Addr_Prefix'Result.Len <= 32);

   --  The mask semantics, as the proved spec (v0.10.2 note: this
   --  matches the kernel's exact-plen RTM_GET behavior).
   function Mask_Of (P : Plen_T) return U32 is
     (case P is
         when 0      => 0,
         when 1 .. 31 => U32'Last - (2 ** (32 - P) - 1),
         when 32     => U32'Last);

   --  Does addr fall inside net/plen?  Body mirrors the Rust shifts;
   --  the postcondition is the arithmetic spec.
   function Ip_In_Prefix (Addr, Net : U32; P : Plen_T) return Boolean
   with
     Post =>
       Ip_In_Prefix'Result
         = ((Addr and Mask_Of (P)) = (Net and Mask_Of (P)));

end Omnid.Net;
