--  Omnid.Net — SPARK port of the IPv4/CIDR validation slice of
--  src/model.rs (v1.0.4 bd1694b): parse_ipv4 (line 580),
--  parse_addr_prefix (567), ip_in_prefix (926).
--
--  v2 model-types upgrade (W1(a), liberty L2, 2026-12): the parsers
--  carry FUNCTIONAL Gold contracts.  An accepted string's VALUE is
--  pinned two ways:
--    * Parse_Octet / Parse_Plain: Ok = Grammar (an exact, total
--      predicate) with the positional decimal value formula;
--    * Parse_Ipv4 / Parse_Addr_Prefix: a LAYOUT contract — an
--      existential over dot/slash positions with a compositional
--      value (Quad_At).  Positions are pinned UNIQUELY by the
--      layout predicates (Lemma_Layout_Unique), so the value is a
--      function of the string — the foundation Omnid.Model needs
--      to prove the canonical-image round trip Parse (Image (V))
--      = V: "parse once, carry the value, never re-parse text"
--      (the src/model.rs:1400 unwrap_or(0) re-parse class dies at
--      the type level in v2.0).
--
--  Spec style: NO recursive ghost functions (recursive expression
--  functions get no usable contract axiom at call sites, and
--  recursive regular functions' axioms guard badly) — everything
--  is non-recursive predicates, inlined expression functions, and
--  plain quantifiers: the same machinery the rest of the core
--  (Redact/History/Ladder/Auth) already proves reliably.
--
--  Fidelity notes (differential corpus enforces them):
--    * L1 strict grammar (plan SS1.5): digits only, no '+' forms,
--      no leading zeros — v1.x Rust accepted "+05" and "/024";
--      both are deliberately REJECTED now (goldens pin the
--      divergence).
--    * split_once semantics: FIRST '/' ends the address; the rest
--      of the plen text must parse whole ("a.b.c.d/24/5" rejects).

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

   ------------------------------------------------------------------
   --  The strict decimal grammar (shared by octets and plens)
   ------------------------------------------------------------------

   --  Decimal value of a digit character (0 for non-digits).
   function Digit_Val (C : Character) return U32 is
     (if Is_Digit (C)
      then U32 (Character'Pos (C) - Character'Pos ('0'))
      else 0)
   with
     Ghost,
     Post => (if Is_Digit (C) then Digit_Val'Result <= 9);

   --  The v2.0 strict decimal accept language, as a total predicate:
   --  1..3 digits, no leading zero beyond one digit, value <= 255.
   --  (L1: v1.x u32::from_str took '+24' and '024' — both rejected
   --  now, deliberately; goldens pin the divergence.)
   function Grammar (S : String) return Boolean is
     ((S'Length = 1 and then Is_Digit (S (S'First)))
      or else
      (S'Length = 2
         and then S (S'First) in '1' .. '9'
         and then Is_Digit (S (S'Last)))
      or else
      (S'Length = 3
         and then S (S'First) in '1' .. '9'
         and then Is_Digit (S (S'First + 1))
         and then Is_Digit (S (S'First + 2))
         and then
         (100 * Digit_Val (S (S'First))
            + 10 * Digit_Val (S (S'First + 1))
            + Digit_Val (S (S'First + 2)) <= 255)))
   with
     Ghost;

   --  One dotted-quad field.  Ok is EXACTLY Grammar, and the
   --  accepted value is pinned positionally (functional Gold).
   function Parse_Octet (S : String) return Ipv4_Result
   with
     Pre  => S'First >= 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1,
     Post =>
       Parse_Octet'Result.Ok = Grammar (S)
       and then
       (if Parse_Octet'Result.Ok
        then Parse_Octet'Result.Value <= 255
             and then
             (case S'Length is
                 when 1 =>
                    Parse_Octet'Result.Value
                      = Digit_Val (S (S'First)),
                 when 2 =>
                    Parse_Octet'Result.Value
                      = 10 * Digit_Val (S (S'First))
                        + Digit_Val (S (S'Last)),
                 when 3 =>
                    Parse_Octet'Result.Value
                      = 100 * Digit_Val (S (S'First))
                        + 10 * Digit_Val (S (S'First + 1))
                        + Digit_Val (S (S'First + 2)),
                 when others => False));

   --  Plen text: the SAME language and value semantics as
   --  Parse_Octet (v1.x diverged: u8::from_str accepted '+24' and
   --  '024' — both deliberately rejected now).
   function Parse_Plain (S : String) return Ipv4_Result
   with
     Pre  => S'First >= 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1,
     Post =>
       Parse_Plain'Result.Ok = Grammar (S)
       and then
       (if Parse_Plain'Result.Ok
        then Parse_Plain'Result.Value <= 255
             and then
             (case S'Length is
                 when 1 =>
                    Parse_Plain'Result.Value
                      = Digit_Val (S (S'First)),
                 when 2 =>
                    Parse_Plain'Result.Value
                      = 10 * Digit_Val (S (S'First))
                        + Digit_Val (S (S'Last)),
                 when 3 =>
                    Parse_Plain'Result.Value
                      = 100 * Digit_Val (S (S'First))
                        + 10 * Digit_Val (S (S'First + 1))
                        + Digit_Val (S (S'First + 2)),
                 when others => False));

   --  Strict-decimal value of a whole field slice (0 when the
   --  slice is not a valid octet).  Parse_Octet and Parse_Plain
   --  share the same grammar in v2.0, so this is also the plen
   --  value.
   function Field_Value (S : String) return U32 is
     (if Parse_Octet (S).Ok then Parse_Octet (S).Value else 0)
   with
     Ghost,
     Pre => S'First >= 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1,
     Post => (if Parse_Octet (S).Ok
              then Field_Value'Result = Parse_Octet (S).Value
              else Field_Value'Result = 0);

   ------------------------------------------------------------------
   --  Layout predicates (non-recursive; positional contracts)
   ------------------------------------------------------------------

   --  S contains EXACTLY three dots, at P1 < P2 < P3 (and nothing
   --  else that is a dot).  The layout pins the positions
   --  uniquely (see Lemma_Layout_Unique).
   function Quad_Layout (S : String; P1, P2, P3 : Natural)
     return Boolean is
     (P1 in S'Range and then P2 in S'Range and then P3 in S'Range
      and then P1 < P2 and then P2 < P3
      and then S (P1) = '.' and then S (P2) = '.'
      and then S (P3) = '.'
      and then
      (for all K in S'Range =>
         (if S (K) = '.'
          then K = P1 or else K = P2 or else K = P3)))
   with
     Ghost;

   --  The four fields of the layout at P1<P2<P3, ending at Stop,
   --  all parse as strict octets.  (Stop is S'Last for a plain
   --  quad, or Q - 1 for the address part of a prefix.)
   function Quad_Fields_Ok (S : String; P1, P2, P3, Stop : Natural)
     return Boolean is
     (P1 in S'Range and then P2 in S'Range and then P3 in S'Range
      and then P1 < P2 and then P2 < P3 and then P3 <= Stop
      and then Stop <= S'Last
      and then Parse_Octet (S (S'First .. P1 - 1)).Ok
      and then Parse_Octet (S (P1 + 1 .. P2 - 1)).Ok
      and then Parse_Octet (S (P2 + 1 .. P3 - 1)).Ok
      and then Parse_Octet (S (P3 + 1 .. Stop)).Ok)
   with
     Ghost,
     Pre => S'First >= 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1;

   --  The compositional value of a laid-out quad: the same
   --  v = (v << 8) | n fold as the Rust original.
   function Quad_At (S : String; P1, P2, P3, Stop : Natural)
     return U32 is
     (((Field_Value (S (S'First .. P1 - 1)) * 256
        + Field_Value (S (P1 + 1 .. P2 - 1))) * 256
       + Field_Value (S (P2 + 1 .. P3 - 1))) * 256
      + Field_Value (S (P3 + 1 .. Stop)))
   with
     Ghost,
     Pre => S'First >= 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1
            and then P1 in S'Range and then P2 in S'Range
            and then P3 in S'Range
            and then P1 < P2 and then P2 < P3 and then P3 <= Stop
            and then Stop <= S'Last;

   --  Q is the FIRST '/' of S (nothing before it is a slash).
   function Slash_Layout (S : String; Q : Natural)
     return Boolean is
     (Q in S'Range and then S (Q) = '/'
      and then (for all K in S'First .. Q - 1 => S (K) /= '/'))
   with
     Ghost;

   ------------------------------------------------------------------
   --  Parsers
   ------------------------------------------------------------------

   --  Dotted quad -> u32.  Total over every input string (Silver);
   --  value pinned by the layout contract (Gold): Ok forces a
   --  unique 3-dot layout whose four valid octets fold to the
   --  result, and any such layout forces Ok.  Behavior is
   --  byte-pinned to the v1.x Rust original by the differential
   --  corpus (the 4-field rewrite of the body is behavior-
   --  identical — same dot count, same field order, same reject
   --  points).
   function Parse_Ipv4 (S : String) return Ipv4_Result
   with
     Pre  => S'First >= 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1,
     Post =>
       (if Parse_Ipv4'Result.Ok
        then (for some P1 in 1 .. Max_Input =>
                (for some P2 in 1 .. Max_Input =>
                   (for some P3 in 1 .. Max_Input =>
                      Quad_Layout (S, P1, P2, P3)
                      and then Quad_Fields_Ok (S, P1, P2, P3, S'Last)
                      and then Parse_Ipv4'Result.Value
                        = Quad_At (S, P1, P2, P3, S'Last)))))
       and then
       (if (for some P1 in 1 .. Max_Input =>
              (for some P2 in 1 .. Max_Input =>
                 (for some P3 in 1 .. Max_Input =>
                    Quad_Layout (S, P1, P2, P3)
                    and then Quad_Fields_Ok (S, P1, P2, P3, S'Last))))
        then Parse_Ipv4'Result.Ok);

   --  "a.b.c.d/n" (split at the FIRST '/'; addr must parse; plen
   --  is strict-decimal then <= 32).  Returns the semantic pair
   --  (addr-u32, plen) — the v1.x AddrPrefix kept the ORIGINAL addr
   --  text; the values are equal whenever both forms parse (the
   --  corpus covers the "+1.2.3.4" alias case).  Layout contract:
   --  Ok forces a unique first-slash Q with a valid quad before
   --  it and a valid plen after it, and that layout forces Ok.
   function Parse_Addr_Prefix (S : String) return Prefix_Result
   with
     Pre  => S'First >= 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1,
     Post =>
       (if Parse_Addr_Prefix'Result.Ok
        then (for some Q in 1 .. Max_Input =>
                Slash_Layout (S, Q)
                and then
                (for some P1 in 1 .. Max_Input =>
                   (for some P2 in 1 .. Max_Input =>
                      (for some P3 in 1 .. Max_Input =>
                         P3 < Q
                         and then Quad_Layout (S, P1, P2, P3)
                         and then
                         Quad_Fields_Ok (S, P1, P2, P3, Q - 1)
                         and then Parse_Addr_Prefix'Result.Addr
                           = Quad_At (S, P1, P2, P3, Q - 1))))
                and then Parse_Plain (S (Q + 1 .. S'Last)).Ok
                and then Parse_Addr_Prefix'Result.Len
                  = Natural
                      (Field_Value (S (Q + 1 .. S'Last)))
                and then Parse_Addr_Prefix'Result.Len <= 32
                --  SKOLEM-FREE Len pinning: the first slash is
                --  unique, so the equation holds at EVERY layout
                --  position — callers instantiate this at their
                --  concrete, asserted Q instead of pinning the
                --  existential's witness (which is E-matching
                --  fragile under load).
                and then
                (for all Q in 1 .. Max_Input =>
                   (if Slash_Layout (S, Q)
                    then Parse_Addr_Prefix'Result.Len
                         = Natural
                             (Field_Value (S (Q + 1 .. S'Last)))))))
       and then
       (if (for some Q in 1 .. Max_Input =>
              Slash_Layout (S, Q)
              and then
              Omnid.Net.Parse_Ipv4 (S (S'First .. Q - 1)).Ok
              and then Parse_Plain (S (Q + 1 .. S'Last)).Ok
              and then Field_Value (S (Q + 1 .. S'Last)) <= 32)
        then Parse_Addr_Prefix'Result.Ok);

   ------------------------------------------------------------------
   --  Prefix membership
   ------------------------------------------------------------------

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

   ------------------------------------------------------------------
   --  Uniqueness lemmas (public: callers use them to pin skolemized
   --  layout witnesses to the concrete positions they compute)
   ------------------------------------------------------------------

   --  Layouts pin positions uniquely: P1 and Q1 are both the
   --  smallest dot, P2/Q2 the next, P3/Q3 the largest.
   procedure Lemma_Layout_Unique
     (S : String;
      P1, P2, P3, Q1, Q2, Q3 : Natural)
   with
     Ghost,
     Pre => Quad_Layout (S, P1, P2, P3)
            and then Quad_Layout (S, Q1, Q2, Q3),
     Post => P1 = Q1 and then P2 = Q2 and then P3 = Q3;

   --  The first slash is unique.
   procedure Lemma_Slash_Unique
     (S : String;
      Q, R : Natural)
   with
     Ghost,
     Pre => Slash_Layout (S, Q) and then Slash_Layout (S, R),
     Post => Q = R;

end Omnid.Net;
