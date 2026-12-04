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

   ------------------------------------------------------------------
   --  The std-Ipv6Addr leaf (model.rs:620 parse_ipv6: s.parse().ok()
   --  — the std Ipv6Addr FromStr).  Validation-only slice: the typed
   --  address VALUE has no consumer in the model (bgpd keys
   --  neighbors by the original remote text), so Parse_Ipv6 returns
   --  the decision only.
   --
   --  The std accept language (library/core/src/net/parser.rs,
   --  read_ipv6_addr), stated declaratively below:
   --    * full form: 8 colon-separated hex groups, or 6 hex groups
   --      + a trailing dotted-quad tail;
   --    * compressed form: head groups, ONE '::', tail groups, with
   --      head_slots + tail_slots <= 7 (the '::' stands for at
   --      least one zero group); a v4 part before the '::' rejects;
   --    * groups: 1..4 hex digits, leading zeros allowed (std
   --      read_radix_max_digits (16, 4, True));
   --    * the v4 tail (std read_ipv4_addr: 1..3 decimal digits, no
   --      leading zeros, <= 255) is legal only at the very end and
   --      occupies two slots — IDENTICAL to the core's strict
   --      Grammar octets, so this leaf carries no L1 divergence;
   --    * whole-input consumption (no scope zones, no trailing
   --      junk; std parse_with checks state emptiness).
   ------------------------------------------------------------------

   function Is_Hex_Digit (C : Character) return Boolean is
     (Is_Digit (C)
      or else C in 'a' .. 'f'
      or else C in 'A' .. 'F');

   --  One hex group starting at P within the region 1 .. Limit: a
   --  run of 1..4 hex digits terminated by ':' or by the end of
   --  the region.  The same enumeration style as Grammar — total,
   --  pointwise, non-recursive; exactly one arm can hold.
   function Hex_Group_At (S : String; P, Limit : Natural)
     return Boolean is
     (P in 1 .. Limit
      and then Is_Hex_Digit (S (P))
      and then
      ((P + 1 > Limit or else S (P + 1) = ':')
       or else
       (P + 1 <= Limit and then Is_Hex_Digit (S (P + 1))
        and then (P + 2 > Limit or else S (P + 2) = ':'))
       or else
       (P + 2 <= Limit and then Is_Hex_Digit (S (P + 1))
        and then Is_Hex_Digit (S (P + 2))
        and then (P + 3 > Limit or else S (P + 3) = ':'))
       or else
       (P + 3 <= Limit and then Is_Hex_Digit (S (P + 1))
        and then Is_Hex_Digit (S (P + 2))
        and then Is_Hex_Digit (S (P + 3))
        and then (P + 4 > Limit or else S (P + 4) = ':'))))
   with
     Ghost,
     Pre => S'First = 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1
            and then Limit <= S'Last;

   --  The dotted-quad tail within P .. Q: three dots at unique
   --  positions, four strict decimal octets.  The octet grammar is
   --  the core's strict Grammar — byte-identical to std's
   --  read_radix_max_digits (10, 3, allow_zero_prefix => False).
   function V4_Quad_Layout (S : String; P, Q : Natural;
                            D1, D2, D3 : Natural) return Boolean is
     (P >= 1 and then P <= Q and then Q <= S'Last
      and then D1 in P + 1 .. Q - 1
      and then D2 in P + 1 .. Q - 1
      and then D3 in P + 1 .. Q - 1
      and then D1 < D2 and then D2 < D3
      and then S (D1) = '.' and then S (D2) = '.'
      and then S (D3) = '.'
      and then
      (for all K in P .. Q =>
         (if S (K) = '.'
          then K = D1 or else K = D2 or else K = D3)))
   with
     Ghost,
     Pre => S'First = 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1;

   function V4_Quad_Fields (S : String; P, Q, D1, D2, D3 : Natural)
     return Boolean is
     (V4_Quad_Layout (S, P, Q, D1, D2, D3)
      and then Grammar (S (P .. D1 - 1))
      and then Grammar (S (D1 + 1 .. D2 - 1))
      and then Grammar (S (D2 + 1 .. D3 - 1))
      and then Grammar (S (D3 + 1 .. Q)))
   with
     Ghost,
     Pre => S'First = 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1;

   --  The region P .. Q is a std v4 quad.  (Any ':' inside P .. Q
   --  necessarily lands in an octet slice and breaks its Grammar —
   --  so this predicate also pins the region colon-free.)
   function Is_V4_Quad (S : String; P, Q : Natural) return Boolean is
     ((if P <= Q then
         (for some D1 in P .. Q =>
            (for some D2 in P .. Q =>
               (for some D3 in P .. Q =>
                  V4_Quad_Fields (S, P, Q, D1, D2, D3))))))
   with
     Ghost,
     Pre => S'First = 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1
            and then P >= 1 and then Q <= S'Last;

   --  Every segment start within 1 .. E is a hex group (segment
   --  starts: position 1, or right after a ':').  Colon structure
   --  and tiling are implied: a Hex_Group_At run always ends at
   --  the NEXT colon or at E, so segments tile 1 .. E exactly.
   function Hex_Segments (S : String; E : Natural) return Boolean is
     ((if E >= 1 then
         (for all P in 1 .. E =>
            (if P = 1 or else S (P - 1) = ':'
             then Hex_Group_At (S, P, E)))))
   with
     Ghost,
     Pre => S'First = 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1
            and then E <= S'Last;

   --  The compressed-form tail within B .. S'Last: every segment
   --  start is a hex group, or (only the last segment — implied by
   --  Is_V4_Quad reaching S'Last) a v4 quad.  Null when B >
   --  S'Last (the empty tail of "x::").
   function Tail_Segments (S : String; B : Natural) return Boolean is
     ((if B <= S'Last then
         (for all P in B .. S'Last =>
            (if P = B or else S (P - 1) = ':'
             then Hex_Group_At (S, P, S'Last)
                  or else Is_V4_Quad (S, P, S'Last)))))
   with
     Ghost,
     Pre => S'First = 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1
            and then B >= 1;

   --  The compression marker: S (C) and S (C + 1) are the two
   --  colons of the (single) '::'.
   function Colon_Pair (S : String; C : Natural) return Boolean is
     (C in 1 .. S'Last
      and then S (C) = ':'
      and then (C + 1 <= S'Last and then S (C + 1) = ':'))
   with
     Ghost,
     Pre => S'First = 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1;

   --  The tail's last segment is a v4 quad (used only to select
   --  the slot-count case; the segment grammar is Tail_Segments).
   function Tail_Is_V4 (S : String; C : Natural) return Boolean is
     ((for some P in C + 2 .. S'Last =>
         (P = C + 2 or else S (P - 1) = ':')
         and then Is_V4_Quad (S, P, S'Last)))
   with
     Ghost,
     Pre => S'First = 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1
            and then C >= 1
            and then C <= S'Last;

   --  Every ':' in S (A1 .. B1) or in S (A2 .. B2) is one of the
   --  six U positions (0 = unused sentinel; positions are >= 1 in
   --  any live range, so a zero sentinel covers nothing).  Null
   --  ranges are vacuous.  "At most R colons in the union" is a
   --  cover with 6 - R zero sentinels.
   function Colon_Cover2 (S : String; A1, B1, A2, B2 : Natural;
                          U1, U2, U3, U4, U5, U6 : Natural)
     return Boolean is
     ((for all K in A1 .. B1 =>
         (if S (K) = ':'
          then K = U1 or else K = U2 or else K = U3
               or else K = U4 or else K = U5 or else K = U6))
      and then
      (for all K in A2 .. B2 =>
         (if S (K) = ':'
          then K = U1 or else K = U2 or else K = U3
               or else K = U4 or else K = U5 or else K = U6)))
   with
     Ghost,
     Pre => S'First = 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1
            and then (if A1 <= B1 then A1 >= 1 and then B1 <= S'Last)
            and then (if A2 <= B2 then A2 >= 1 and then B2 <= S'Last);

   --  The slot-count law of the compressed form, in std's own
   --  terms (read_groups limits): with k head groups (a = k - 1
   --  head colons, a = 0 when the head is empty) and t tail slots
   --  (t = b + 1 pure hex, t = b + 2 with a v4 tail, t = 0 when
   --  the tail is empty), k + t <= 7 — the '::' stands for at
   --  least ONE zero group:
   --    head empty:  tail empty OK;  pure t <= 7 (b <= 6);
   --                 v4    t <= 7 (b <= 5)
   --    head set:    tail empty k <= 7 (a <= 6);
   --                 pure   k+t <= 7 (a + b <= 5);
   --                 v4     k+t <= 7 (a + b <= 4)
   --  (a + b bounds are the combined covers below; the v4 cases
   --  lose one slot to the quad's second half.)
   function Counts_Ok (S : String; C : Natural) return Boolean is
     ((if C = 1 then
         (if C + 2 > S'Last then True
          elsif Tail_Is_V4 (S, C) then
            (for some U1 in 0 .. Max_Input =>
(for some U2 in 0 .. Max_Input =>
(for some U3 in 0 .. Max_Input =>
(for some U4 in 0 .. Max_Input =>
(for some U5 in 0 .. Max_Input =>
(for some U6 in 0 .. Max_Input =>
Colon_Cover2 (S, C + 2, S'Last, 1, 0,
                              U1, U2, U3, U4, U5, U6)
                              and then U6 = 0))))))
          else
            (for some U1 in 0 .. Max_Input =>
(for some U2 in 0 .. Max_Input =>
(for some U3 in 0 .. Max_Input =>
(for some U4 in 0 .. Max_Input =>
(for some U5 in 0 .. Max_Input =>
(for some U6 in 0 .. Max_Input =>
Colon_Cover2 (S, C + 2, S'Last, 1, 0,
                              U1, U2, U3, U4, U5, U6))))))))
      else
        (if C + 2 > S'Last then
           (for some H1 in 0 .. Max_Input =>
(for some H2 in 0 .. Max_Input =>
(for some H3 in 0 .. Max_Input =>
(for some H4 in 0 .. Max_Input =>
(for some H5 in 0 .. Max_Input =>
(for some H6 in 0 .. Max_Input =>
Colon_Cover2 (S, 1, C - 1, 1, 0,
                              H1, H2, H3, H4, H5, H6)))))))
         elsif Tail_Is_V4 (S, C) then
           (for some U1 in 0 .. Max_Input =>
(for some U2 in 0 .. Max_Input =>
(for some U3 in 0 .. Max_Input =>
(for some U4 in 0 .. Max_Input =>
(for some U5 in 0 .. Max_Input =>
(for some U6 in 0 .. Max_Input =>
Colon_Cover2 (S, 1, C - 1, C + 2, S'Last,
                              U1, U2, U3, U4, U5, U6)
                              and then U5 = 0 and then U6 = 0))))))
         else
           (for some U1 in 0 .. Max_Input =>
(for some U2 in 0 .. Max_Input =>
(for some U3 in 0 .. Max_Input =>
(for some U4 in 0 .. Max_Input =>
(for some U5 in 0 .. Max_Input =>
(for some U6 in 0 .. Max_Input =>
Colon_Cover2 (S, 1, C - 1, C + 2, S'Last,
                              U1, U2, U3, U4, U5, U6)
                              and then U6 = 0)))))))))
   with
     Ghost,
     Pre => S'First = 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1
            and then C >= 1
            and then C <= S'Last;

   --  The FULL form: exactly seven colons, eight hex groups; or
   --  exactly six colons, six hex groups + a v4-quad tail.
   function Ipv6_Full (S : String) return Boolean is
     ((for some P1 in 1 .. S'Last =>
         (for some P2 in P1 + 1 .. S'Last =>
            (for some P3 in P2 + 1 .. S'Last =>
               (for some P4 in P3 + 1 .. S'Last =>
                  (for some P5 in P4 + 1 .. S'Last =>
                     (for some P6 in P5 + 1 .. S'Last =>
                        (for some P7 in P6 + 1 .. S'Last =>
                           S (P1) = ':' and then S (P2) = ':'
                           and then S (P3) = ':' and then S (P4) = ':'
                           and then S (P5) = ':' and then S (P6) = ':'
                           and then S (P7) = ':'
                           and then
                           (for all K in S'Range =>
                              (if S (K) = ':'
                               then K = P1 or else K = P2
                                    or else K = P3 or else K = P4
                                    or else K = P5 or else K = P6
                                    or else K = P7))
                           and then Hex_Segments (S, S'Last))))))))
      or else
      (for some P1 in 1 .. S'Last =>
         (for some P2 in P1 + 1 .. S'Last =>
            (for some P3 in P2 + 1 .. S'Last =>
               (for some P4 in P3 + 1 .. S'Last =>
                  (for some P5 in P4 + 1 .. S'Last =>
                     (for some P6 in P5 + 1 .. S'Last =>
                        S (P1) = ':' and then S (P2) = ':'
                        and then S (P3) = ':' and then S (P4) = ':'
                        and then S (P5) = ':' and then S (P6) = ':'
                        and then
                        (for all K in S'Range =>
                           (if S (K) = ':'
                            then K = P1 or else K = P2
                                 or else K = P3 or else K = P4
                                 or else K = P5 or else K = P6))
                        and then Hex_Segments (S, P6)
                        and then Is_V4_Quad (S, P6 + 1, S'Last))))))))
   with
     Ghost,
     Pre => S'First = 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1;

   --  The COMPRESSED form: head hex segments (none when C = 1),
   --  no colon right before the '::' (kills ":::"), the tail
   --  segment list, and the slot-count law.
   function Ipv6_Compressed (S : String) return Boolean is
     ((for some C in 1 .. S'Last =>
         Colon_Pair (S, C)
         and then (C = 1
                   or else (S (C - 1) /= ':'
                            and then Hex_Segments (S, C - 1)))
         and then Tail_Segments (S, C + 2)
         and then Counts_Ok (S, C)))
   with
     Ghost,
     Pre => S'First = 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1;

   --  The exact std Ipv6Addr accept language (declarative).
   function Ipv6_Accept (S : String) return Boolean is
     (Ipv6_Full (S) or else Ipv6_Compressed (S))
   with
     Ghost,
     Pre => S'First = 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1;

   --  The std Ipv6Addr decision, mirrored exactly (read_ipv6_addr
   --  + whole-input consumption).  Gold: SOUNDNESS — every
   --  acceptance lies inside the exact std accept language (the
   --  security direction for bgpd: nothing outside the language
   --  can reach a neighbor address).  The completeness half
   --  (Ipv6_Accept ⇒ Ok) is carried by the differential against
   --  the VERBATIM std parser — the strongest available oracle —
   --  and recorded as future Gold (the Sha256 marker-witness
   --  precedent).
   function Parse_Ipv6 (S : String) return Boolean
   with
     Pre  => S'First = 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1,
     Post => (if Parse_Ipv6'Result then Ipv6_Accept (S));

   --  model.rs:625 valid_ip46 — an IPv4 or IPv6 literal (bgpd(8)
   --  accepts both as neighbor addresses).  L1 strict-grammar
   --  divergence, recorded: v1.x model.rs parse_ipv4 took
   --  '+1.2.3.4' (u32::from_str '+' forms) — the core's strict
   --  Parse_Ipv4 rejects (goldens pin the divergence; the std v6
   --  grammar has no such forms).
   function Valid_Ip46 (S : String) return Boolean is
     (Parse_Ipv4 (S).Ok or else Parse_Ipv6 (S))
   with
     Pre  => S'First = 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1;

end Omnid.Net;
