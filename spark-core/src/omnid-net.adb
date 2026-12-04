package body Omnid.Net with SPARK_Mode is

   use type U32;

   ------------------------
   -- Lemma_Layout_Unique --
   ------------------------

   --  P1/Q1 are both the smallest dot of S (a layout's first
   --  position is a dot and every dot is one of the three, so it
   --  is minimal); P2/Q2 the smallest dot above it; P3/Q3 the
   --  largest dot.
   procedure Lemma_Layout_Unique
     (S : String;
      P1, P2, P3, Q1, Q2, Q3 : Natural)
   is
   begin
      pragma Assert
        (for all K in S'Range =>
           (if S (K) = '.' then K = P1 or else K = P2 or else K = P3));
      pragma Assert
        (for all K in S'Range =>
           (if S (K) = '.' then K = Q1 or else K = Q2 or else K = Q3));

      --  first position: smallest dot, from both layouts
      pragma Assert (S (Q1) = '.' and then Q1 >= P1);
      pragma Assert (S (P1) = '.' and then P1 >= Q1);
      pragma Assert (P1 = Q1);

      --  second position: smallest dot strictly above the first
      pragma Assert
        (for all K in S'Range =>
           (if S (K) = '.' and then K > P1
            then K = P2 or else K = P3));
      pragma Assert (S (Q2) = '.' and then Q2 > Q1 and then Q2 >= P2);
      pragma Assert
        (for all K in S'Range =>
           (if S (K) = '.' and then K > Q1
            then K = Q2 or else K = Q3));
      pragma Assert (S (P2) = '.' and then P2 > P1 and then P2 >= Q2);
      pragma Assert (P2 = Q2);

      --  third position: the largest dot
      pragma Assert (P3 = Q3);
   end Lemma_Layout_Unique;

   ------------------------
   -- Lemma_Slash_Unique --
   ------------------------

   procedure Lemma_Slash_Unique
     (S : String;
      Q, R : Natural)
   is
   begin
      --  nothing before Q is a slash, and R is a slash
      pragma Assert (R >= Q);
      --  nothing before R is a slash, and Q is a slash
      pragma Assert (Q >= R);
      pragma Assert (Q = R);
   end Lemma_Slash_Unique;

   ----------------
   -- Parse_Octet --
   ----------------

   --  The case-fold invariant pins V positionally after 0..3
   --  completed digits; the survival invariant excludes length >= 4
   --  with a nonzero lead (V >= 100 before the 4th digit update,
   --  which the > 255 check rejects inside the loop).  Together
   --  they prove Ok = Grammar and the per-length value formulas.
   function Parse_Octet (S : String) return Ipv4_Result is
      V    : U32 := 0;
   begin
      if S'Length = 0 then
         return (Ok => False);
      end if;

      --  Accumulate; any intermediate > 255 rejects (this also makes
      --  over-long digit strings fail exactly like u32 overflow).
      for J in S'Range loop
         pragma Loop_Invariant (V <= 255);
         pragma Loop_Invariant
           (for all K in S'First .. J - 1 => Is_Digit (S (K)));
         pragma Loop_Invariant
           (case J - S'First is
               when 0 =>
                  V = 0,
               when 1 =>
                  V = Digit_Val (S (S'First)),
               when 2 =>
                  V = 10 * Digit_Val (S (S'First))
                      + Digit_Val (S (S'First + 1)),
               when 3 =>
                  V = 100 * Digit_Val (S (S'First))
                      + 10 * Digit_Val (S (S'First + 1))
                      + Digit_Val (S (S'First + 2)),
               when others =>
                  True);
         pragma Loop_Invariant
           --  survival: passing the 4th digit means the lead is '0'
           --  (a lead of '1'..'9' forces V >= 100 at the 4th update,
           --  which the > 255 check rejects inside the loop).  This
           --  is what excludes length >= 4 at the Ok return.
           (if J - S'First >= 4 then S (S'First) = '0');
         if Is_Digit (S (J)) then
            V := V * 10 + (Character'Pos (S (J)) - Character'Pos ('0'));
            if V > 255 then
               return (Ok => False);
            end if;
         else
            return (Ok => False);
         end if;
      end loop;

      --  Rust: p.starts_with('0') && p.len() > 1  ->  reject
      if S'Length > 1 and then S (S'First) = '0' then
         return (Ok => False);
      end if;
      return (Ok => True, Value => V);
   end Parse_Octet;

   -----------------
   -- Parse_Plain --
   -----------------

   --  Identical grammar and value semantics to Parse_Octet (L1 made
   --  plens strict the same way; v1.x took '+24'/'024' here).
   function Parse_Plain (S : String) return Ipv4_Result is
      V    : U32 := 0;
   begin
      if S'Length = 0 then
         return (Ok => False);
      end if;
      for J in S'Range loop
         pragma Loop_Invariant (V <= 255);
         pragma Loop_Invariant
           (for all K in S'First .. J - 1 => Is_Digit (S (K)));
         pragma Loop_Invariant
           (case J - S'First is
               when 0 =>
                  V = 0,
               when 1 =>
                  V = Digit_Val (S (S'First)),
               when 2 =>
                  V = 10 * Digit_Val (S (S'First))
                      + Digit_Val (S (S'First + 1)),
               when 3 =>
                  V = 100 * Digit_Val (S (S'First))
                      + 10 * Digit_Val (S (S'First + 1))
                      + Digit_Val (S (S'First + 2)),
               when others =>
                  True);
         pragma Loop_Invariant
           --  survival: passing the 4th digit means the lead is '0'
           --  (same argument as Parse_Octet).
           (if J - S'First >= 4 then S (S'First) = '0');
         if Is_Digit (S (J)) then
            V := V * 10 + (Character'Pos (S (J)) - Character'Pos ('0'));
            if V > 255 then
               return (Ok => False);
            end if;
         else
            return (Ok => False);
         end if;
      end loop;
      --  L1 strict grammar: plen leading zeros are rejected like
      --  octets ("/024" was valid in v1.x Rust; diverged deliberately).
      if S'Length > 1 and then S (S'First) = '0' then
         return (Ok => False);
      end if;
      return (Ok => True, Value => V);
   end Parse_Plain;

   ----------------
   -- Parse_Ipv4 --
   ----------------

   --  Exactly 4 dot-separated fields (3 dots), each a valid octet;
   --  v = (v << 8) | n per field.  Behavior-identical rewrite of
   --  the v1.x while-loop scan (same dot count, same left-to-right
   --  field order and reject points — the differential corpus
   --  byte-pins it), in a straight-line shape: find the three
   --  dots, parse the four slices, witness the layout.
   function Parse_Ipv4 (S : String) return Ipv4_Result is
      D1 : Natural := 0;
      D2 : Natural := 0;
      D3 : Natural := 0;
   begin
      if S'Length = 0 then
         return (Ok => False);
      end if;

      --  one scan: record the first three dot positions (in
      --  order); a fourth dot rejects (split('.').count() == 4)
      for J in S'Range loop
         pragma Loop_Invariant
           (for all K in S'First .. J - 1 =>
              (if S (K) = '.'
               then K = D1 or else K = D2 or else K = D3));
         pragma Loop_Invariant
           ((D1 = 0 or else (D1 >= S'First and then D1 < J
                             and then S (D1) = '.'))
            and then (D2 = 0
                      or else (D1 /= 0 and then D2 > D1
                               and then D2 < J
                               and then S (D2) = '.'))
            and then (D3 = 0
                      or else (D2 /= 0 and then D3 > D2
                               and then D3 < J
                               and then S (D3) = '.')));
         if S (J) = '.' then
            if D1 = 0 then
               D1 := J;
            elsif D2 = 0 then
               D2 := J;
            elsif D3 = 0 then
               D3 := J;
            else
               --  a fourth dot: no 3-dot layout can cover S
               --  (D1, D2, D3, J are four distinct dots)
               return (Ok => False);
            end if;
         end if;
      end loop;

      if D3 = 0 then
         --  fewer than three dots: no 3-dot layout exists
         return (Ok => False);
      end if;
      pragma Assert
        (D1 >= S'First and then D2 > D1 and then D3 > D2);
      pragma Assert (D3 <= S'Last);
      --  the scan found THE three dots of S:
      pragma Assert (Quad_Layout (S, D1, D2, D3));

      declare
         O1 : constant Ipv4_Result :=
                Parse_Octet (S (S'First .. D1 - 1));
         O2 : constant Ipv4_Result :=
                Parse_Octet (S (D1 + 1 .. D2 - 1));
         O3 : constant Ipv4_Result :=
                Parse_Octet (S (D2 + 1 .. D3 - 1));
         O4 : constant Ipv4_Result :=
                Parse_Octet (S (D3 + 1 .. S'Last));
      begin
         if not O1.Ok or else not O2.Ok or else not O3.Ok
           or else not O4.Ok
         then
            --  the (unique) layout's fields do not all parse: any
            --  layout witness must be (D1, D2, D3) —
            --  Lemma_Layout_Unique — so Quad_Fields_Ok fails
            return (Ok => False);
         end if;

         --  witness block: (D1, D2, D3) satisfies the Post's exists
         pragma Assert (Quad_Fields_Ok (S, D1, D2, D3, S'Last));
         pragma Assert
           (Quad_At (S, D1, D2, D3, S'Last)
              = ((O1.Value * 256 + O2.Value) * 256
                   + O3.Value) * 256 + O4.Value);
         return
           (Ok => True,
            Value => ((O1.Value * 256 + O2.Value) * 256
                        + O3.Value) * 256 + O4.Value);
      end;
   end Parse_Ipv4;

   -----------------------
   -- Parse_Addr_Prefix --
   -----------------------

   --  Behavior identical to calling Parse_Ipv4 on the address part:
   --  scan the first three dots, parse the four fields left to
   --  right — but with CONCRETE local witnesses, so the Post's
   --  existential assembles from asserted facts (a callee's Post
   --  skolems cannot be named at this level).
   function Parse_Addr_Prefix (S : String) return Prefix_Result is
      Slash : Natural := 0;
   begin
      if S'Length = 0 then
         return (Ok => False);
      end if;

      --  split_once('/'): position of the FIRST slash, or nothing
      for J in S'Range loop
         pragma Loop_Invariant (Slash <= J - 1);
         pragma Loop_Invariant
           (Slash = 0
            or else (Slash >= S'First and then S (Slash) = '/'));
         pragma Loop_Invariant
           ((Slash = 0
             and then (for all K in S'First .. J - 1 => S (K) /= '/'))
            or else
            (Slash >= S'First
             and then
             (for all K in S'First .. Slash - 1 => S (K) /= '/')));
         exit when Slash > 0;
         if S (J) = '/' then
            Slash := J;
         end if;
      end loop;

      if Slash = 0 then
         --  no slash: no Slash_Layout witness exists
         return (Ok => False);
      end if;

      --  the scan found THE first slash:
      pragma Assert (Slash_Layout (S, Slash));

      --  the plen tail (Grammar rejects empty tails and non-digits;
      --  a trailing '/' means the tail is empty)
      if Slash = S'Last then
         return (Ok => False);
      end if;

      declare
         Len_R : constant Ipv4_Result :=
                   Parse_Plain (S (Slash + 1 .. S'Last));
      begin
         if not Len_R.Ok or else Len_R.Value > 32 then
            --  the (unique) tail fails the plen grammar or the
            --  <= 32 bound
            return (Ok => False);
         end if;

         --  Parse_Plain and Parse_Octet share the grammar and
         --  the value formulas, so Field_Value of the tail is
         --  the accepted plen value.
         pragma Assert
           (Field_Value (S (Slash + 1 .. S'Last)) = Len_R.Value);
         --  the tail is all digits (Grammar): no dot at or after
         --  the slash
         pragma Assert
           (for all K in Slash + 1 .. S'Last => Is_Digit (S (K)));

         --  the first slash is unique (the scan's no-slash-before
         --  facts), so the plen equation holds at EVERY layout
         --  position — this is the Post's skolem-free for-all
         --  conjunct, proved once here.
         pragma Assert
           (for all K in 1 .. Max_Input =>
              (if Slash_Layout (S, K)
               then Natural (Len_R.Value)
                    = Natural
                        (Field_Value (S (K + 1 .. S'Last)))));

         --  the address part: exactly three dots, four fields
         declare
            D1, D2, D3 : Natural := 0;
         begin
            for J in S'First .. Slash - 1 loop
               pragma Loop_Invariant
                 (for all K in S'First .. J - 1 =>
                    (if S (K) = '.'
                     then K = D1 or else K = D2 or else K = D3));
               pragma Loop_Invariant
                 ((D1 = 0 or else (D1 >= S'First and then D1 < J
                                   and then S (D1) = '.'))
                  and then (D2 = 0
                            or else (D1 /= 0 and then D2 > D1
                                     and then D2 < J
                                     and then S (D2) = '.'))
                  and then (D3 = 0
                            or else (D2 /= 0 and then D3 > D2
                                     and then D3 < J
                                     and then S (D3) = '.')));
               if S (J) = '.' then
                  if D1 = 0 then
                     D1 := J;
                  elsif D2 = 0 then
                     D2 := J;
                  elsif D3 = 0 then
                     D3 := J;
                  else
                     --  a fourth dot before the slash
                     return (Ok => False);
                  end if;
               end if;
            end loop;

            if D3 = 0 then
               --  fewer than three dots in the address part
               return (Ok => False);
            end if;
            pragma Assert
              (D1 >= S'First and then D2 > D1 and then D3 > D2);
            pragma Assert (D3 <= Slash - 1);

            --  the whole-string layout: dots before the slash are
            --  exactly D1, D2, D3; the slash and the digit tail
            --  contribute none
            pragma Assert (Quad_Layout (S, D1, D2, D3));

            declare
               O1 : constant Ipv4_Result :=
                      Parse_Octet (S (S'First .. D1 - 1));
               O2 : constant Ipv4_Result :=
                      Parse_Octet (S (D1 + 1 .. D2 - 1));
               O3 : constant Ipv4_Result :=
                      Parse_Octet (S (D2 + 1 .. D3 - 1));
               O4 : constant Ipv4_Result :=
                      Parse_Octet (S (D3 + 1 .. Slash - 1));
            begin
               if not O1.Ok or else not O2.Ok or else not O3.Ok
                 or else not O4.Ok
               then
                  --  the (unique) layout's fields do not all parse
                  return (Ok => False);
               end if;

               --  witness block: (Slash, D1, D2, D3) satisfies the
               --  Post's existentials
               pragma Assert
                 (Quad_Fields_Ok (S, D1, D2, D3, Slash - 1));
               pragma Assert
                 (Quad_At (S, D1, D2, D3, Slash - 1)
                    = ((O1.Value * 256 + O2.Value) * 256
                         + O3.Value) * 256 + O4.Value);
               return
                 (Ok => True,
                  Addr => ((O1.Value * 256 + O2.Value) * 256
                             + O3.Value) * 256 + O4.Value,
                  Len  => Natural (Len_R.Value));
            end;
         end;
      end;
   end Parse_Addr_Prefix;

   ------------------
   -- Ip_In_Prefix --
   ------------------

   function Ip_In_Prefix (Addr, Net : U32; P : Plen_T) return Boolean is
      use type Interfaces.Unsigned_32;
      Mask : constant Interfaces.Unsigned_32 :=
        (case P is
            when 0       => 0,
            when 1 .. 31 => Interfaces.Shift_Left
                               (Interfaces.Unsigned_32'Last, 32 - P),
            when 32      => Interfaces.Unsigned_32'Last);
   begin
      return (Addr and Mask) = (Net and Mask);
   end Ip_In_Prefix;

   ----------------
   -- Parse_Ipv6 --
   ----------------
   --  Mirrors std read_ipv6_addr + the whole-input consumption
   --  check, with ghost bookkeeping (group starts/lengths and
   --  separator positions) so each accept path witnesses the
   --  declarative Ipv6_Accept grammar directly at concrete terms
   --  (no skolem pinning — pitfall 23's durable shape).

   --  Length of the hex-digit run at P (1..4; 0 when there is no
   --  hex digit at P or P is past the end).
   procedure Scan_Hex_Run (S : String; P : Natural; D : out Natural)
   with
     Pre  => S'First = 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1
             and then P <= Max_Input,
     Post => D <= 4
             and then
             (if D >= 1
              then P >= 1
                and then P + D - 1 <= S'Last
                and then
                (for all X in P .. P + D - 1 => Is_Hex_Digit (S (X)))
                and then
                (if D < 4 and then P + D <= S'Last
                 then not Is_Hex_Digit (S (P + D))))
             and then
             (if D = 0
              then P > S'Last
                or else P < 1
                or else not Is_Hex_Digit (S (P)))
   is
   begin
      D := 0;
      if P < 1 or else P > S'Last then
         return;
      end if;
      while D < 4
        and then P + D <= S'Last
        and then Is_Hex_Digit (S (P + D))
      loop
         pragma Loop_Invariant
           (D in 0 .. 3
            and then P + D - 1 <= S'Last
            and then
            (for all X in P .. P + D - 1 => Is_Hex_Digit (S (X))));
         D := D + 1;
      end loop;
   end Scan_Hex_Run;

   --  The std v4 tail at P: four strict octets sep by '.' (std
   --  read_ipv4_addr / read_radix_max_digits (10, 3, False)).
   --  EndP = first unconsumed position.  The Post pins the
   --  V4_Quad_Fields layout at EndP - 1 plus the per-position
   --  charset (digits-or-the-three-dots — hence colon-free), so
   --  the whole-address grammar asserts need no call congruence
   --  on the accept path (EndP - 1 = S'Last there).
   --  Note-procedures (assumption-side existentials): the
   --  grammar's existential forms are discharged ONCE in these
   --  tiny bodies with the witnesses as parameters; callers get
   --  the fact as an assumption, which E-matches directly (the
   --  goal-side existential search is the load-fragile shape).


   type V4_At_Result (Ok : Boolean := False) is record
      case Ok is
         when True =>
            EndP : Natural;
            D1 : Natural;
            D2 : Natural;
            D3 : Natural;
         when False =>
            null;
      end case;
   end record;

   function Parse_V4_At (S : String; P : Natural) return V4_At_Result
   with
     Pre  => S'First = 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1,
     Post =>
       (if Parse_V4_At'Result.Ok
        then P >= 1
          and then Parse_V4_At'Result.EndP <= S'Last + 1
          and then Parse_V4_At'Result.D1 in P + 1
                                      .. Parse_V4_At'Result.EndP - 2
          and then Parse_V4_At'Result.D2 in Parse_V4_At'Result.D1 + 1
                                      .. Parse_V4_At'Result.EndP - 2
          and then Parse_V4_At'Result.D3 in Parse_V4_At'Result.D2 + 1
                                      .. Parse_V4_At'Result.EndP - 2
          and then V4_Quad_Fields
                     (S, P, Parse_V4_At'Result.EndP - 1,
                      Parse_V4_At'Result.D1,
                      Parse_V4_At'Result.D2,
                      Parse_V4_At'Result.D3)
          and then
          (for all X in P .. Parse_V4_At'Result.EndP - 1 =>
             (if X = Parse_V4_At'Result.D1
                  or else X = Parse_V4_At'Result.D2
                  or else X = Parse_V4_At'Result.D3
              then S (X) = '.'
              else Is_Digit (S (X)))))
   is
      J : Natural := P;

      --  One strict octet at J: 1..3 digits, no leading zero,
      --  value <= 255 (the Grammar len-N arms exactly).
      procedure Scan_Octet (P0 : Natural; J : in out Natural;
                            Ok : out Boolean)
      with
        Pre  => S'First = 1
                and then S'Last <= Max_Input
                and then S'Last >= S'First - 1
                and then P0 >= 1
                and then J = P0
                and then J <= S'Last + 1,
        Post => J >= P0
                and then J <= S'Last + 1
                and then
                (if Ok
                 then J - P0 in 1 .. 3
                   and then
                   (for all X in P0 .. J - 1 => Is_Digit (S (X)))
                   and then
                   (if J - P0 > 1 then S (P0) in '1' .. '9')
                   and then
                   (if J - P0 = 3
                    then 100 * Digit_Val (S (P0))
                           + 10 * Digit_Val (S (P0 + 1))
                           + Digit_Val (S (P0 + 2)) <= 255)
                   and then
                   (if J <= S'Last then not Is_Digit (S (J))))
      is
         D : Natural := 0;
         W : Natural := 0;
      begin
         Ok := False;
         while D < 3
           and then J <= S'Last
           and then Is_Digit (S (J))
         loop
            pragma Loop_Invariant
              (D in 0 .. 2
               and then J = P0 + D
               and then
               (for all X in P0 .. J - 1 => Is_Digit (S (X)))
               and then
               (case D is
                   when 0 => W = 0,
                   when 1 =>
                      W = Natural (Digit_Val (S (P0))),
                   when 2 =>
                      W = 10 * Natural (Digit_Val (S (P0)))
                          + Natural (Digit_Val (S (P0 + 1))),
                   when others => True));
            W := W * 10
                   + Natural (Character'Pos (S (J))
                                - Character'Pos ('0'));
            D := D + 1;
            J := J + 1;
         end loop;
         if D = 0 then
            return;
         end if;
         if D > 1 and then S (P0) = '0' then
            return;
         end if;
         if D = 3 then
            pragma Assert
              (100 * Digit_Val (S (P0))
                 + 10 * Digit_Val (S (P0 + 1))
                 + Digit_Val (S (P0 + 2)) = U32 (W));
            if W > 255 then
               return;
            end if;
         end if;
         if J <= S'Last and then Is_Digit (S (J)) then
            --  a fourth digit: read_radix_max_digits fails
            return;
         end if;
         Ok := True;
      end Scan_Octet;

      Dot1 : Natural := 0;
      Dot2 : Natural := 0;
      Dot3 : Natural := 0;
      Ok   : Boolean := False;
      P0   : Natural;
   begin
      if P < 1 or else P > S'Last then
         return (Ok => False);
      end if;

      --  octet 1
      P0 := J;
      Scan_Octet (P0, J, Ok);
      if not Ok then
         return (Ok => False);
      end if;
      if J > S'Last or else S (J) /= '.' then
         return (Ok => False);
      end if;
      Dot1 := J;
      J := J + 1;

      --  octet 2
      P0 := J;
      Scan_Octet (P0, J, Ok);
      if not Ok then
         return (Ok => False);
      end if;
      if J > S'Last or else S (J) /= '.' then
         return (Ok => False);
      end if;
      Dot2 := J;
      J := J + 1;

      --  octet 3
      P0 := J;
      Scan_Octet (P0, J, Ok);
      if not Ok then
         return (Ok => False);
      end if;
      if J > S'Last or else S (J) /= '.' then
         return (Ok => False);
      end if;
      Dot3 := J;
      J := J + 1;

      --  octet 4
      P0 := J;
      Scan_Octet (P0, J, Ok);
      if not Ok then
         return (Ok => False);
      end if;

      --  assemble the quad layout at the recorded dots
      pragma Assert (Dot1 > P and then Dot2 > Dot1
                     and then Dot3 > Dot2 and then Dot3 < J - 1);
      pragma Assert (Dot2 >= Dot1 + 2 and then Dot3 >= Dot2 + 2);
      pragma Assert (J >= Dot3 + 2);
      pragma Assert (P + 6 <= J - 1);
      pragma Assert
        (Grammar (S (P .. Dot1 - 1))
         and then Grammar (S (Dot1 + 1 .. Dot2 - 1))
         and then Grammar (S (Dot2 + 1 .. Dot3 - 1))
         and then Grammar (S (Dot3 + 1 .. J - 1)));
      pragma Assert
        (for all X in P .. J - 1 =>
           (if X = Dot1 or else X = Dot2 or else X = Dot3
            then S (X) = '.'
            else Is_Digit (S (X))));
      pragma Assert (V4_Quad_Fields (S, P, J - 1, Dot1, Dot2, Dot3));
      return (Ok => True, EndP => J,
              D1 => Dot1, D2 => Dot2, D3 => Dot3);
   end Parse_V4_At;

   --  Hex_Group_At from a concrete scan: the arm case split, as a
   --  small-context ghost lemma (pitfall 47).
   procedure Lemma_Hex_Group (S : String; P, D, Limit : Natural)
   with
     Ghost,
     Pre  => S'First = 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1
             and then Limit <= S'Last
             and then P in 1 .. Limit
             and then D in 1 .. 4
             and then P + D - 1 <= Limit
             and then
             (for all X in P .. P + D - 1 => Is_Hex_Digit (S (X)))
             and then (P + D > Limit or else S (P + D) = ':'),
     Post => Hex_Group_At (S, P, Limit)
   is
   begin
      case D is
         when 1 =>
            pragma Assert (Hex_Group_At (S, P, Limit));
         when 2 =>
            pragma Assert (Hex_Group_At (S, P, Limit));
         when 3 =>
            pragma Assert (Hex_Group_At (S, P, Limit));
         when 4 =>
            pragma Assert (Hex_Group_At (S, P, Limit));
         when others =>
            --  unreachable: the Pre pins D in 1 .. 4
            null;
      end case;
   end Lemma_Hex_Group;

   --  Small-context ghost lemmas (pitfall 47): the whole-address
   --  grammar asserts carry existential witnesses (the recorded
   --  scan positions); their inline forms are load-fragile under
   --  -j8, so each derivation lives in a lemma whose parameters
   --  ARE the witnesses.

   subtype Scan_Pos_T is Natural range 0 .. Max_Input;
   type Slot_Pos_Array is array (1 .. 8) of Scan_Pos_T;
   type Tail_Pos_Array is array (1 .. 7) of Scan_Pos_T;

   --  Hex_Segments from the recorded head scan: colons before E
   --  are exactly the recorded separators, each sitting right
   --  before its group.
   procedure Lemma_Head_Segments
     (S : String; E : Natural;
      GStart, GLen, Sep : Slot_Pos_Array;
      K : Natural)
   with
     Ghost,
     Pre  => S'First = 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1
             and then E <= S'Last
             and then K <= 8
             and then (if E >= 1 then K >= 1)
             and then (if K >= 1 then GStart (1) = 1)
             and then
             (for all Y in 1 .. K =>
                GStart (Y) >= 1
                and then GLen (Y) in 1 .. 4
                and then GStart (Y) + GLen (Y) - 1 <= E
                and then Hex_Group_At (S, GStart (Y), E))
             and then
             (for all Y in 1 .. K - 1 =>
                Sep (Y) = GStart (Y) + GLen (Y)
                and then Sep (Y) + 1 = GStart (Y + 1)
                and then S (Sep (Y)) = ':')
             and then
             (for all X in 1 .. E - 1 =>
                (if S (X) = ':'
                 then (for some Y in 1 .. K - 1 => Sep (Y) = X))),
     Post => Hex_Segments (S, E);

   procedure Lemma_Head_Segments
     (S : String; E : Natural;
      GStart, GLen, Sep : Slot_Pos_Array;
      K : Natural)
   is
   begin
      --  the for-all as an incremental loop: one tiny VC per P
      for P in 1 .. E loop
         pragma Loop_Invariant
           (for all Z in 1 .. P - 1 =>
              (if Z = 1 or else S (Z - 1) = ':'
               then Hex_Group_At (S, Z, E)));
         if P > 1 and then S (P - 1) = ':' then
            pragma Assert
              (for some Y in 1 .. K - 1 => Sep (Y) = P - 1);
            pragma Assert
              (for some Y in 1 .. K - 1 => GStart (Y + 1) = P);
            pragma Assert (Hex_Group_At (S, P, E));
         end if;
      end loop;
   end Lemma_Head_Segments;

   --  Tail_Segments (and the Tail_Is_V4 case fact) from the
   --  recorded tail scan: the RAW scan facts as parameters, the
   --  derivation in this small context.
   procedure Lemma_Tail_Segments
     (S : String; C : Natural;
      TGStart, TGLen, TSep : Tail_Pos_Array;
      TK : Natural;
      Has_V4 : Boolean;
      VStart, VSep : Natural)
   with
     Ghost,
     Pre  => S'First = 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1
             and then C >= 1 and then C <= S'Last
             and then TK <= 7
             and then (if TK >= 1 then TGStart (1) = C + 2)
             and then
             (for all Y in 1 .. TK =>
                TGStart (Y) >= C + 2
                and then TGLen (Y) in 1 .. 4
                and then TGStart (Y) + TGLen (Y) - 1 <= S'Last
                and then Hex_Group_At (S, TGStart (Y), S'Last))
             and then
             (for all Y in 1 .. TK - 1 =>
                TSep (Y) = TGStart (Y) + TGLen (Y)
                and then TSep (Y) + 1 = TGStart (Y + 1)
                and then S (TSep (Y)) = ':')
             and then
             (if not Has_V4 and then C + 2 <= S'Last then
                TK >= 1
                and then
                (for all X in C + 2 .. S'Last =>
                   (if S (X) = ':'
                    then (for some Y in 1 .. TK - 1 => TSep (Y) = X)
                    else Is_Hex_Digit (S (X)))))
             and then
             (if Has_V4 then
                VStart >= C + 2
                and then VStart <= S'Last
                and then (if TK = 0 then VStart = C + 2)
                and then VSep <= S'Last
                and then
                (if TK >= 1
                 then VSep + 1 = VStart and then S (VSep) = ':')
                and then (VStart = C + 2
                          or else (VStart - 1 >= 1
                                   and then S (VStart - 1) = ':'))
                and then Is_V4_Quad (S, VStart, S'Last)
                and then
                (for all X in VStart .. S'Last =>
                   (Is_Digit (S (X)) or else S (X) = '.'))
                and then
                (if TK >= 1 then
                   (for all X in C + 2 .. VSep - 1 =>
                      (if S (X) = ':'
                       then (for some Y in 1 .. TK - 1 =>
                               TSep (Y) = X)
                       else Is_Hex_Digit (S (X)))))),
     Post => Tail_Segments (S, C + 2)
             and then (if Has_V4 then Tail_Is_V4 (S, C))
             and then
             (if not Has_V4 and then C + 2 <= S'Last
              then (for all P in C + 2 .. S'Last =>
                      (if P = C + 2 or else S (P - 1) = ':'
                       then not Is_V4_Quad (S, P, S'Last))));

   procedure Lemma_Tail_Segments
     (S : String; C : Natural;
      TGStart, TGLen, TSep : Tail_Pos_Array;
      TK : Natural;
      Has_V4 : Boolean;
      VStart, VSep : Natural)
   is
   begin
      --  the for-all as an incremental loop: one tiny VC per P
      if C + 2 <= S'Last then
         for P in C + 2 .. S'Last loop
            pragma Loop_Invariant
              (for all Z in C + 2 .. P - 1 =>
                 (if Z = C + 2 or else S (Z - 1) = ':'
                  then Hex_Group_At (S, Z, S'Last)
                       or else Is_V4_Quad (S, Z, S'Last)));
            if P = C + 2 then
               if Has_V4 and then VStart = C + 2 then
                  pragma Assert (Is_V4_Quad (S, P, S'Last));
               else
                  pragma Assert (TK >= 1);
                  pragma Assert (TGStart (1) = C + 2);
                  pragma Assert (Hex_Group_At (S, TGStart (1), S'Last));
                  pragma Assert (Hex_Group_At (S, P, S'Last));
               end if;
            elsif S (P - 1) = ':' then
               if Has_V4 and then TK >= 1 and then P - 1 = VSep then
                  pragma Assert (P = VStart);
                  pragma Assert (Is_V4_Quad (S, P, S'Last));
               else
                  pragma Assert
                    (for some Y in 1 .. TK - 1 => TSep (Y) = P - 1);
                  pragma Assert
                    (for some Y in 1 .. TK - 1 => TGStart (Y + 1) = P);
                  pragma Assert (Hex_Group_At (S, P, S'Last));
               end if;
            end if;
         end loop;
      end if;
   end Lemma_Tail_Segments;


   --  Counts_Ok's V4 arms from concrete cover witnesses: the
   --  parameters ARE the existential witnesses, so the Post-check
   --  below runs in this tiny context instead of the caller's.
   procedure Note_Counts_V4
     (S : String; C : Natural;
      U1, U2, U3, U4, U5, U6 : Natural)
   with
     Ghost,
     Pre  => S'First = 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1
             and then C >= 1 and then C <= S'Last
             and then C + 2 <= S'Last
             and then Tail_Is_V4 (S, C)
             and then U1 <= Max_Input and then U2 <= Max_Input
             and then U3 <= Max_Input and then U4 <= Max_Input
             and then U5 <= Max_Input and then U6 <= Max_Input
             and then (if C >= 2 then U5 = 0)
             and then U6 = 0
             and then
             (if C >= 2
              then Colon_Cover2 (S, 1, C - 1, C + 2, S'Last,
                                 U1, U2, U3, U4, U5, U6)
              else Colon_Cover2 (S, C + 2, S'Last, 1, 0,
                                 U1, U2, U3, U4, U5, U6)),
     Post => Counts_Ok (S, C)
   is
   begin
      pragma Assert (Counts_Ok (S, C));
   end Note_Counts_V4;

   --  Counts_Ok's five cover cases: the coverages arrive in the
   --  GROUND-DISJUNCTIVE form (from the scan loops' invariants) and
   --  the fill arrays' facts are restated as GROUND per-slot
   --  equations — every derivation below is pure ground congruence,
   --  no quantifier matching anywhere.
   procedure Lemma_Counts_Empty
     (S : String; C : Natural;
      Sep : Slot_Pos_Array; K : Natural)
   with
     Ghost,
     Pre  => S'First = 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1
             and then C >= 1 and then C <= S'Last
             and then C >= 2 and then C + 2 > S'Last
             and then K <= 7
             and then (for all Y in 1 .. 8 => (if Y >= K then Sep (Y) = 0))
             and then
             (for all X in 1 .. C - 1 =>
                (if S (X) = ':'
                 then X = Sep (1) or else X = Sep (2)
                      or else X = Sep (3) or else X = Sep (4)
                      or else X = Sep (5) or else X = Sep (6))),
     Post => Counts_Ok (S, C);

   procedure Lemma_Counts_C2_Pure
     (S : String; C : Natural;
      Sep : Slot_Pos_Array; K : Natural;
      TSep : Tail_Pos_Array; TK : Natural)
   with
     Ghost,
     Pre  => S'First = 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1
             and then C >= 1 and then C <= S'Last
             and then C >= 2 and then C + 2 <= S'Last
             and then not Tail_Is_V4 (S, C)
             and then K >= 1
             and then K <= 7
             and then TK >= 1
             and then TK <= 7 - K
             and then (for all Y in 1 .. 8 => (if Y >= K then Sep (Y) = 0))
             and then (for all Y in 1 .. 7 => (if Y >= TK then TSep (Y) = 0))
             and then
             (for all X in 1 .. C - 1 =>
                (if S (X) = ':'
                 then X = Sep (1) or else X = Sep (2)
                      or else X = Sep (3) or else X = Sep (4)
                      or else X = Sep (5) or else X = Sep (6)))
             and then
             (for all X in C + 2 .. S'Last =>
                (if S (X) = ':'
                 then X = TSep (1) or else X = TSep (2)
                      or else X = TSep (3) or else X = TSep (4)
                      or else X = TSep (5) or else X = TSep (6))),
     Post => Counts_Ok (S, C);

   procedure Lemma_Counts_C2_V4
     (S : String; C : Natural;
      Sep : Slot_Pos_Array; K : Natural;
      TSep : Tail_Pos_Array; TK : Natural;
      VSep : Natural)
   with
     Ghost,
     Pre  => S'First = 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1
             and then C >= 1 and then C <= S'Last
             and then C >= 2 and then C + 2 <= S'Last
             and then Tail_Is_V4 (S, C)
             and then K >= 1
             and then K <= 7
             and then TK <= 7
             and then K + TK <= 5
             and then (for all Y in 1 .. 8 => (if Y >= K then Sep (Y) = 0))
             and then (for all Y in 1 .. 7 => (if Y >= TK then TSep (Y) = 0))
             and then (if TK = 0 then VSep = 0)
             and then (if TK >= 1 then VSep <= S'Last)
             and then
             (for all X in 1 .. C - 1 =>
                (if S (X) = ':'
                 then X = Sep (1) or else X = Sep (2)
                      or else X = Sep (3) or else X = Sep (4)
                      or else X = Sep (5) or else X = Sep (6)))
             and then
             (for all X in C + 2 .. S'Last =>
                (if S (X) = ':'
                 then X = TSep (1) or else X = TSep (2)
                      or else X = TSep (3) or else X = TSep (4)
                      or else X = TSep (5) or else X = TSep (6)
                      or else X = VSep)),
     Post => Counts_Ok (S, C);

   procedure Lemma_Counts_C1_Pure
     (S : String; C : Natural;
      TSep : Tail_Pos_Array; TK : Natural)
   with
     Ghost,
     Pre  => S'First = 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1
             and then C >= 1 and then C <= S'Last
             and then C = 1 and then C + 2 <= S'Last
             and then not Tail_Is_V4 (S, C)
             and then TK >= 1
             and then TK <= 7
             and then (for all Y in 1 .. 7 => (if Y >= TK then TSep (Y) = 0))
             and then
             (for all X in C + 2 .. S'Last =>
                (if S (X) = ':'
                 then X = TSep (1) or else X = TSep (2)
                      or else X = TSep (3) or else X = TSep (4)
                      or else X = TSep (5) or else X = TSep (6))),
     Post => Counts_Ok (S, C);

   procedure Lemma_Counts_C1_V4
     (S : String; C : Natural;
      TSep : Tail_Pos_Array; TK : Natural;
      VSep : Natural)
   with
     Ghost,
     Pre  => S'First = 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1
             and then C >= 1 and then C <= S'Last
             and then C = 1 and then C + 2 <= S'Last
             and then Tail_Is_V4 (S, C)
             and then TK <= 5
             and then (for all Y in 1 .. 7 => (if Y >= TK then TSep (Y) = 0))
             and then (if TK = 0 then VSep = 0)
             and then (if TK >= 1 then VSep <= S'Last)
             and then
             (for all X in C + 2 .. S'Last =>
                (if S (X) = ':'
                 then X = TSep (1) or else X = TSep (2)
                      or else X = TSep (3) or else X = TSep (4)
                      or else X = TSep (5) or else X = TSep (6)
                      or else X = VSep)),
     Post => Counts_Ok (S, C);

   --  Each body: fill HC, restate the fill as GROUND per-slot
   --  equations (unreached slots are zero on both sides), then
   --  locate every colon's cover slot by explicit control flow —
   --  the fall-through paths contradict the disjunctive Pre on
   --  the ground, needing no existential matching.

   procedure Lemma_Counts_Empty
     (S : String; C : Natural;
      Sep : Slot_Pos_Array; K : Natural)
   is
      HC : array (1 .. 6) of Scan_Pos_T := (others => 0);
   begin
      for Y in 1 .. K - 1 loop
         pragma Loop_Invariant
           ((for all Z in 1 .. Y - 1 => HC (Z) = Sep (Z))
            and then (for all W in Y .. 6 => HC (W) = 0));
         HC (Y) := Sep (Y);
      end loop;
      pragma Assert (HC (1) = Sep (1));
      pragma Assert (HC (2) = Sep (2));
      pragma Assert (HC (3) = Sep (3));
      pragma Assert (HC (4) = Sep (4));
      pragma Assert (HC (5) = Sep (5));
      pragma Assert (HC (6) = Sep (6));
      for X in 1 .. C - 1 loop
         pragma Loop_Invariant
           (for all Z in 1 .. X - 1 =>
              (if S (Z) = ':'
               then Z = HC (1) or else Z = HC (2) or else Z = HC (3)
                    or else Z = HC (4) or else Z = HC (5)
                    or else Z = HC (6)));
         if S (X) = ':' then
            if X = Sep (1) then
               pragma Assert (X = HC (1));
            elsif X = Sep (2) then
               pragma Assert (X = HC (2));
            elsif X = Sep (3) then
               pragma Assert (X = HC (3));
            elsif X = Sep (4) then
               pragma Assert (X = HC (4));
            elsif X = Sep (5) then
               pragma Assert (X = HC (5));
            elsif X = Sep (6) then
               pragma Assert (X = HC (6));
            end if;
         end if;
      end loop;
      pragma Assert
        (for all X in 1 .. C - 1 =>
           (if S (X) = ':'
            then X = HC (1) or else X = HC (2) or else X = HC (3)
                 or else X = HC (4) or else X = HC (5)
                 or else X = HC (6)));
      pragma Assert
        (Colon_Cover2 (S, 1, C - 1, 1, 0,
                       HC (1), HC (2), HC (3),
                       HC (4), HC (5), HC (6)));
      pragma Assert (Counts_Ok (S, C));
   end Lemma_Counts_Empty;

   procedure Lemma_Counts_C2_Pure
     (S : String; C : Natural;
      Sep : Slot_Pos_Array; K : Natural;
      TSep : Tail_Pos_Array; TK : Natural)
   is
      HC : array (1 .. 6) of Scan_Pos_T := (others => 0);
   begin
      pragma Assert ((K - 1) + (TK - 1) <= 5);
      declare
         Last : constant Natural := (if TK >= 2 then K + TK - 2 else K - 1);
      begin
      for W in 1 .. Last loop
         pragma Loop_Invariant
           (W <= Last + 1
            and then Last <= 6
            and then (for all Z in 1 .. W - 1 =>
               (if Z <= K - 1
                then HC (Z) = Sep (Z)
                else HC (Z) = TSep (Z - K + 1)))
            and then (for all V in W .. 6 => HC (V) = 0));
         if W <= K - 1 then
            HC (W) := Sep (W);
         else
            HC (W) := TSep (W - K + 1);
         end if;
      end loop;
      end;
      pragma Assert (if K >= 2 then HC (1) = Sep (1));
      pragma Assert (if K >= 3 then HC (2) = Sep (2));
      pragma Assert (if K >= 4 then HC (3) = Sep (3));
      pragma Assert (if K >= 5 then HC (4) = Sep (4));
      pragma Assert (if K >= 6 then HC (5) = Sep (5));
      pragma Assert (HC (6) = Sep (6));
      pragma Assert (if K <= 5 then HC (K) = TSep (1));
      pragma Assert (if K <= 4 then HC (K + 1) = TSep (2));
      pragma Assert (if K <= 3 then HC (K + 2) = TSep (3));
      pragma Assert (if K <= 2 then HC (K + 3) = TSep (4));
      pragma Assert (if K <= 1 then HC (K + 4) = TSep (5));
      pragma Assert (HC (6) = 0);
      for X in 1 .. C - 1 loop
         pragma Loop_Invariant
           (for all Z in 1 .. X - 1 =>
              (if S (Z) = ':'
               then Z = HC (1) or else Z = HC (2) or else Z = HC (3)
                    or else Z = HC (4) or else Z = HC (5)
                    or else Z = HC (6)));
         if S (X) = ':' then
            if X = Sep (1) then
               pragma Assert (X = HC (1));
            elsif X = Sep (2) then
               pragma Assert (X = HC (2));
            elsif X = Sep (3) then
               pragma Assert (X = HC (3));
            elsif X = Sep (4) then
               pragma Assert (X = HC (4));
            elsif X = Sep (5) then
               pragma Assert (X = HC (5));
            elsif X = Sep (6) then
               pragma Assert (X = HC (6));
            end if;
         end if;
      end loop;
      for X in C + 2 .. S'Last loop
         pragma Loop_Invariant
           (for all Z in C + 2 .. X - 1 =>
              (if S (Z) = ':'
               then Z = HC (1) or else Z = HC (2) or else Z = HC (3)
                    or else Z = HC (4) or else Z = HC (5)
                    or else Z = HC (6)));
         if S (X) = ':' then
            if X = TSep (1) then
               pragma Assert (X = HC (K));
            elsif X = TSep (2) then
               pragma Assert (X = HC (K + 1));
            elsif X = TSep (3) then
               pragma Assert (X = HC (K + 2));
            elsif X = TSep (4) then
               pragma Assert (X = HC (K + 3));
            elsif X = TSep (5) then
               pragma Assert (X = HC (K + 4));
            elsif X = TSep (6) then
               pragma Assert (X = HC (K + 5));
            end if;
         end if;
      end loop;
      pragma Assert
        (for all X in 1 .. C - 1 =>
           (if S (X) = ':'
            then X = HC (1) or else X = HC (2) or else X = HC (3)
                 or else X = HC (4) or else X = HC (5)
                 or else X = HC (6)));
      pragma Assert
        (for all X in C + 2 .. S'Last =>
           (if S (X) = ':'
            then X = HC (1) or else X = HC (2) or else X = HC (3)
                 or else X = HC (4) or else X = HC (5)
                 or else X = HC (6)));
      pragma Assert
        (Colon_Cover2 (S, 1, C - 1, C + 2, S'Last,
                       HC (1), HC (2), HC (3),
                       HC (4), HC (5), HC (6)));
      pragma Assert (Counts_Ok (S, C));
   end Lemma_Counts_C2_Pure;

   procedure Lemma_Counts_C2_V4
     (S : String; C : Natural;
      Sep : Slot_Pos_Array; K : Natural;
      TSep : Tail_Pos_Array; TK : Natural;
      VSep : Natural)
   is
      HC : array (1 .. 6) of Scan_Pos_T := (others => 0);
   begin
      pragma Assert ((K - 1) + TK <= 4);
      declare
         Last : constant Natural := (if TK >= 2 then K + TK - 2 else K - 1);
      begin
      for W in 1 .. Last loop
         pragma Loop_Invariant
           (W <= Last + 1
            and then Last <= 6
            and then (for all Z in 1 .. W - 1 =>
               (if Z <= K - 1
                then HC (Z) = Sep (Z)
                else HC (Z) = TSep (Z - K + 1)))
            and then (for all V in W .. 6 => HC (V) = 0));
         if W <= K - 1 then
            HC (W) := Sep (W);
         else
            HC (W) := TSep (W - K + 1);
         end if;
      end loop;
      end;
      pragma Assert (if K >= 2 then HC (1) = Sep (1));
      pragma Assert (if K >= 3 then HC (2) = Sep (2));
      pragma Assert (if K >= 4 then HC (3) = Sep (3));
      pragma Assert (if K >= 5 then HC (4) = Sep (4));
      pragma Assert (if K >= 6 then HC (5) = Sep (5));
      pragma Assert (HC (6) = Sep (6));
      pragma Assert (if K <= 4 then HC (K) = TSep (1));
      pragma Assert (if K <= 3 then HC (K + 1) = TSep (2));
      pragma Assert (if K <= 2 then HC (K + 2) = TSep (3));
      pragma Assert (if K <= 1 then HC (K + 3) = TSep (4));
      if TK > 0 then
         HC (K - 1 + TK) := VSep;
      end if;
      pragma Assert (if TK >= 1 then HC (K - 1 + TK) = VSep);
      pragma Assert (HC (5) = 0 and then HC (6) = 0);
      for X in 1 .. C - 1 loop
         pragma Loop_Invariant
           (for all Z in 1 .. X - 1 =>
              (if S (Z) = ':'
               then Z = HC (1) or else Z = HC (2) or else Z = HC (3)
                    or else Z = HC (4) or else Z = HC (5)
                    or else Z = HC (6)));
         if S (X) = ':' then
            if X = Sep (1) then
               pragma Assert (X = HC (1));
            elsif X = Sep (2) then
               pragma Assert (X = HC (2));
            elsif X = Sep (3) then
               pragma Assert (X = HC (3));
            elsif X = Sep (4) then
               pragma Assert (X = HC (4));
            elsif X = Sep (5) then
               pragma Assert (X = HC (5));
            elsif X = Sep (6) then
               pragma Assert (X = HC (6));
            end if;
         end if;
      end loop;
      for X in C + 2 .. S'Last loop
         pragma Loop_Invariant
           (for all Z in C + 2 .. X - 1 =>
              (if S (Z) = ':'
               then Z = HC (1) or else Z = HC (2) or else Z = HC (3)
                    or else Z = HC (4) or else Z = HC (5)
                    or else Z = HC (6)));
         if S (X) = ':' then
            if X = TSep (1) then
               pragma Assert (X = HC (K));
            elsif X = TSep (2) then
               pragma Assert (X = HC (K + 1));
            elsif X = TSep (3) then
               pragma Assert (X = HC (K + 2));
            elsif X = TSep (4) then
               pragma Assert (X = HC (K + 3));
            else
               pragma Assert (X = VSep);
               pragma Assert (X = HC (K - 1 + TK));
            end if;
         end if;
      end loop;
      pragma Assert
        (for all X in 1 .. C - 1 =>
           (if S (X) = ':'
            then X = HC (1) or else X = HC (2) or else X = HC (3)
                 or else X = HC (4) or else X = HC (5)
                 or else X = HC (6)));
      pragma Assert
        (for all X in C + 2 .. S'Last =>
           (if S (X) = ':'
            then X = HC (1) or else X = HC (2) or else X = HC (3)
                 or else X = HC (4) or else X = HC (5)
                 or else X = HC (6)));
      pragma Assert
        (Colon_Cover2 (S, 1, C - 1, C + 2, S'Last,
                       HC (1), HC (2), HC (3),
                       HC (4), HC (5), HC (6)));
      pragma Assert (HC (1) <= Max_Input);
      pragma Assert (HC (2) <= Max_Input);
      pragma Assert (HC (3) <= Max_Input);
      pragma Assert (HC (4) <= Max_Input);
      pragma Assert (HC (5) <= Max_Input);
      pragma Assert (HC (6) <= Max_Input);
      Note_Counts_V4 (S, C,
                      HC (1), HC (2), HC (3),
                      HC (4), HC (5), HC (6));
   end Lemma_Counts_C2_V4;

   procedure Lemma_Counts_C1_Pure
     (S : String; C : Natural;
      TSep : Tail_Pos_Array; TK : Natural)
   is
      HC : array (1 .. 6) of Scan_Pos_T := (others => 0);
   begin
      for Y in 1 .. TK - 1 loop
         pragma Loop_Invariant
           ((for all Z in 1 .. Y - 1 => HC (Z) = TSep (Z))
            and then (for all W in Y .. 6 => HC (W) = 0));
         HC (Y) := TSep (Y);
      end loop;
      pragma Assert (HC (1) = TSep (1));
      pragma Assert (HC (2) = TSep (2));
      pragma Assert (HC (3) = TSep (3));
      pragma Assert (HC (4) = TSep (4));
      pragma Assert (HC (5) = TSep (5));
      pragma Assert (HC (6) = TSep (6));
      for X in C + 2 .. S'Last loop
         pragma Loop_Invariant
           (for all Z in C + 2 .. X - 1 =>
              (if S (Z) = ':'
               then Z = HC (1) or else Z = HC (2) or else Z = HC (3)
                    or else Z = HC (4) or else Z = HC (5)
                    or else Z = HC (6)));
         if S (X) = ':' then
            if X = TSep (1) then
               pragma Assert (X = HC (1));
            elsif X = TSep (2) then
               pragma Assert (X = HC (2));
            elsif X = TSep (3) then
               pragma Assert (X = HC (3));
            elsif X = TSep (4) then
               pragma Assert (X = HC (4));
            elsif X = TSep (5) then
               pragma Assert (X = HC (5));
            elsif X = TSep (6) then
               pragma Assert (X = HC (6));
            end if;
         end if;
      end loop;
      pragma Assert
        (for all X in C + 2 .. S'Last =>
           (if S (X) = ':'
            then X = HC (1) or else X = HC (2) or else X = HC (3)
                 or else X = HC (4) or else X = HC (5)
                 or else X = HC (6)));
      pragma Assert
        (Colon_Cover2 (S, C + 2, S'Last, 1, 0,
                       HC (1), HC (2), HC (3),
                       HC (4), HC (5), HC (6)));
      pragma Assert (Counts_Ok (S, C));
   end Lemma_Counts_C1_Pure;

   procedure Lemma_Counts_C1_V4
     (S : String; C : Natural;
      TSep : Tail_Pos_Array; TK : Natural;
      VSep : Natural)
   is
      HC : array (1 .. 6) of Scan_Pos_T := (others => 0);
   begin
      for Y in 1 .. TK - 1 loop
         pragma Loop_Invariant
           ((for all Z in 1 .. Y - 1 => HC (Z) = TSep (Z))
            and then (for all W in Y .. 6 => HC (W) = 0));
         HC (Y) := TSep (Y);
      end loop;
      pragma Assert (HC (1) = TSep (1));
      pragma Assert (HC (2) = TSep (2));
      pragma Assert (HC (3) = TSep (3));
      pragma Assert (HC (4) = TSep (4));
      pragma Assert (HC (5) = TSep (5));
      if TK > 0 then
         HC (TK) := VSep;
      end if;
      pragma Assert (if TK >= 1 then HC (TK) = VSep);
      pragma Assert (HC (6) = 0);
      for X in C + 2 .. S'Last loop
         pragma Loop_Invariant
           (for all Z in C + 2 .. X - 1 =>
              (if S (Z) = ':'
               then Z = HC (1) or else Z = HC (2) or else Z = HC (3)
                    or else Z = HC (4) or else Z = HC (5)
                    or else Z = HC (6)));
         if S (X) = ':' then
            if X = TSep (1) then
               pragma Assert (X = HC (1));
            elsif X = TSep (2) then
               pragma Assert (X = HC (2));
            elsif X = TSep (3) then
               pragma Assert (X = HC (3));
            elsif X = TSep (4) then
               pragma Assert (X = HC (4));
            elsif X = TSep (5) then
               pragma Assert (X = HC (5));
            else
               pragma Assert (X = VSep);
               pragma Assert (X = HC (TK));
            end if;
         end if;
      end loop;
      pragma Assert
        (for all X in C + 2 .. S'Last =>
           (if S (X) = ':'
            then X = HC (1) or else X = HC (2) or else X = HC (3)
                 or else X = HC (4) or else X = HC (5)
                 or else X = HC (6)));
      pragma Assert
        (Colon_Cover2 (S, C + 2, S'Last, 1, 0,
                       HC (1), HC (2), HC (3),
                       HC (4), HC (5), HC (6)));
      pragma Assert (HC (1) <= Max_Input);
      pragma Assert (HC (2) <= Max_Input);
      pragma Assert (HC (3) <= Max_Input);
      pragma Assert (HC (4) <= Max_Input);
      pragma Assert (HC (5) <= Max_Input);
      pragma Assert (HC (6) <= Max_Input);
      Note_Counts_V4 (S, C,
                      HC (1), HC (2), HC (3),
                      HC (4), HC (5), HC (6));
   end Lemma_Counts_C1_V4;

   procedure Note_Ipv6_Full8
     (S : String; Sep : Slot_Pos_Array)
   with
     Ghost,
     Pre  => S'First = 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1
             and then
             (for all Y in 1 .. 7 =>
                Sep (Y) in 1 .. S'Last
                and then S (Sep (Y)) = ':')
             and then
             (for all Y in 1 .. 6 => Sep (Y) < Sep (Y + 1))
             and then
             (for all K in S'Range =>
                (if S (K) = ':'
                 then (for some Y in 1 .. 7 => Sep (Y) = K)))
             and then Hex_Segments (S, S'Last),
     Post => Ipv6_Full (S);

   procedure Note_Ipv6_Full8
     (S : String; Sep : Slot_Pos_Array)
   is
   begin
      pragma Assert
        (for all K in S'Range =>
           (if S (K) = ':'
            then K = Sep (1) or else K = Sep (2) or else K = Sep (3)
                 or else K = Sep (4) or else K = Sep (5)
                 or else K = Sep (6) or else K = Sep (7)));
      --  the 7-deep existential as a 1-deep fact at the ground
      --  witnesses P1..P6 (the goal-side search is the fragile
      --  shape; this gives the refutation a direct instance)
      pragma Assert
        (for some P7 in Sep (6) + 1 .. S'Last =>
           S (Sep (1)) = ':' and then S (Sep (2)) = ':'
           and then S (Sep (3)) = ':' and then S (Sep (4)) = ':'
           and then S (Sep (5)) = ':' and then S (Sep (6)) = ':'
           and then S (P7) = ':'
           and then
           (for all K in S'Range =>
              (if S (K) = ':'
               then K = Sep (1) or else K = Sep (2) or else K = Sep (3)
                    or else K = Sep (4) or else K = Sep (5)
                    or else K = Sep (6) or else K = P7))
           and then Hex_Segments (S, S'Last));
      pragma Assert (Ipv6_Full (S));
   end Note_Ipv6_Full8;

   procedure Note_Ipv6_Full6_V4
     (S : String; Sep : Slot_Pos_Array; P6 : Natural)
   with
     Ghost,
     Pre  => S'First = 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1
             and then
             (for all Y in 1 .. 5 =>
                Sep (Y) in 1 .. S'Last
                and then S (Sep (Y)) = ':')
             and then
             (for all Y in 1 .. 4 => Sep (Y) < Sep (Y + 1))
             and then
             (for all Y in 1 .. 5 => Sep (Y) < P6)
             and then P6 in 1 .. S'Last
             and then S (P6) = ':'
             and then
             (for all K in S'Range =>
                (if S (K) = ':'
                 then (for some Y in 1 .. 5 => Sep (Y) = K)
                      or else K = P6))
             and then Hex_Segments (S, P6)
             and then Is_V4_Quad (S, P6 + 1, S'Last),
     Post => Ipv6_Full (S);

   procedure Note_Ipv6_Full6_V4
     (S : String; Sep : Slot_Pos_Array; P6 : Natural)
   is
   begin
      pragma Assert
        (for all K in S'Range =>
           (if S (K) = ':'
            then K = Sep (1) or else K = Sep (2) or else K = Sep (3)
                 or else K = Sep (4) or else K = Sep (5)
                 or else K = P6));
      pragma Assert (Ipv6_Full (S));
   end Note_Ipv6_Full6_V4;

   function Parse_Ipv6 (S : String) return Boolean
   is
      J : Natural := 1;
      K : Natural := 0;

      GStart : Slot_Pos_Array := (others => 0);
      GLen   : Slot_Pos_Array := (others => 0);
      Sep    : Slot_Pos_Array := (others => 0);

      C : Natural := 0;

      --  tail state
      TGStart : Tail_Pos_Array := (others => 0);
      TGLen   : Tail_Pos_Array := (others => 0);
      TSep    : Tail_Pos_Array := (others => 0);
      TK      : Natural := 0;
      L       : Natural := 0;
      Tail_V4 : Boolean := False;
      V4_Sep  : Natural := 0;
      V4_Pos  : Natural := 0;
   begin
      ----------------------------------------------------------------
      --  HEAD: up to 8 slots; at each slot first try a v4 tail
      --  (std read_separator + read_ipv4_addr, needing two slots),
      --  then a separator (slots > 0) + a 1..4 hex-digit group.
      ----------------------------------------------------------------
      Head_Loop :
      loop
         pragma Loop_Invariant
           (J in 1 .. S'Last + 1
            and then K in 0 .. 8
            and then
            (for all Y in 1 .. K =>
               GStart (Y) >= 1
               and then GLen (Y) in 1 .. 4
               and then GStart (Y) + GLen (Y) - 1 <= S'Last)
            and then
            (for all Y in 1 .. K - 1 =>
               Sep (Y) = GStart (Y) + GLen (Y)
               and then Sep (Y) + 1 = GStart (Y + 1)
               and then S (Sep (Y)) = ':')
            and then (if K > 0 then J = GStart (K) + GLen (K))
            and then (if K = 0 then J = 1)
            and then (if K >= 1 then GStart (1) = 1)
            and then (for all Y in 1 .. 8 => (if Y >= K then Sep (Y) = 0))
            and then
            (for all Y in 1 .. K =>
               (for all X in GStart (Y) .. GStart (Y) + GLen (Y) - 1 =>
                  Is_Hex_Digit (S (X))))
            and then
            (for all X in 1 .. J - 1 =>
               (if S (X) = ':'
                then X = Sep (1) or else X = Sep (2)
                     or else X = Sep (3) or else X = Sep (4)
                     or else X = Sep (5) or else X = Sep (6)
                     or else X = Sep (7)
                else Is_Hex_Digit (S (X)))));

         exit Head_Loop when K = 8;

         --  v4-tail try at slot K (needs two free slots: K <= 6)
         if K <= 6 then
            declare
               Need_Sep : constant Boolean := K > 0;
               VStart   : constant Natural := (if K = 0 then J else J + 1);
            begin
               if not Need_Sep
                 or else (J <= S'Last and then S (J) = ':')
               then
                  declare
                     R : constant V4_At_Result := Parse_V4_At (S, VStart);
                  begin
                     if R.Ok then
                        if K = 6 and then R.EndP > S'Last then
                           --  Full6V4 accept: six hex groups + the
                           --  quad; the 6th colon is the separator
                           --  just consumed at J.
                           pragma Assert (S (J) = ':');
                           pragma Assert
                             (for all X in 1 .. J - 1 =>
                                (if S (X) = ':'
                                 then X = Sep (1) or else X = Sep (2)
                                      or else X = Sep (3)
                                      or else X = Sep (4)
                                      or else X = Sep (5)
                                 else Is_Hex_Digit (S (X))));
                           for Y in 1 .. 6 loop
                              pragma Loop_Invariant
                                (for all Z in 1 .. Y - 1 =>
                                   Hex_Group_At (S, GStart (Z), J));
                              Lemma_Hex_Group (S, GStart (Y), GLen (Y), J);
                           end loop;
                           Lemma_Head_Segments (S, J, GStart, GLen, Sep, 6);
                           pragma Assert (Is_V4_Quad (S, J + 1, S'Last));
                           Note_Ipv6_Full6_V4 (S, Sep, J);
                           return True;
                        else
                           --  v4 before the '::' (std bans it), or
                           --  trailing junk after the quad
                           return False;
                        end if;
                     end if;
                  end;
               end if;
            end;
         end if;

         --  hex-group try at slot K
         declare
            Need_Sep : constant Boolean := K > 0;
            P        : constant Natural := (if K = 0 then J else J + 1);
            D        : Natural := 0;
         begin
            exit Head_Loop when Need_Sep
              and then (J > S'Last or else S (J) /= ':');
            exit Head_Loop when P > S'Last
              or else not Is_Hex_Digit (S (P));

            Scan_Hex_Run (S, P, D);
            pragma Assert (D in 1 .. 4);
            if K > 0 then
               Sep (K) := J;
            end if;
            GStart (K + 1) := P;
            GLen (K + 1) := D;
            J := P + D;
            K := K + 1;
         end;
      end loop Head_Loop;

      --  8 hex groups read: the FULL-8 form (whole-input
      --  consumption required)
      if K = 8 then
         pragma Assert (J = GStart (8) + GLen (8));
         if J > S'Last then
            pragma Assert
              (for all X in 1 .. J - 1 =>
                 (if S (X) = ':'
                  then X = Sep (1) or else X = Sep (2)
                       or else X = Sep (3) or else X = Sep (4)
                       or else X = Sep (5) or else X = Sep (6)
                       or else X = Sep (7)
                  else Is_Hex_Digit (S (X))));
            for Y in 1 .. 8 loop
               pragma Loop_Invariant
                 (for all Z in 1 .. Y - 1 =>
                    Hex_Group_At (S, GStart (Z), S'Last));
               Lemma_Hex_Group (S, GStart (Y), GLen (Y), S'Last);
            end loop;
            Lemma_Head_Segments (S, S'Last, GStart, GLen, Sep, 8);
            Note_Ipv6_Full8 (S, Sep);
            return True;
         else
            return False;
         end if;
      end if;

      ----------------------------------------------------------------
      --  '::' phase (K <= 7 here)
      ----------------------------------------------------------------
      pragma Assert (K <= 7);
      if J + 1 > S'Last
        or else S (J) /= ':'
        or else S (J + 1) /= ':'
      then
         return False;
      end if;
      C := J;
      J := J + 2;

      pragma Assert (Colon_Pair (S, C));
      --  re-state the head coverage at the C term
      pragma Assert (for all Y in 1 .. 8 => (if Y >= K then Sep (Y) = 0));
      pragma Assert
        (for all X in 1 .. C - 1 =>
           (if S (X) = ':'
            then X = Sep (1) or else X = Sep (2)
                 or else X = Sep (3) or else X = Sep (4)
                 or else X = Sep (5) or else X = Sep (6)
            else Is_Hex_Digit (S (X))));

      --  head facts for the compressed accept
      if C >= 2 then
         pragma Assert (Is_Hex_Digit (S (C - 1)));
         for Y in 1 .. K loop
            pragma Loop_Invariant
              (for all Z in 1 .. Y - 1 =>
                 Hex_Group_At (S, GStart (Z), C - 1));
            Lemma_Hex_Group (S, GStart (Y), GLen (Y), C - 1);
         end loop;
         Lemma_Head_Segments (S, C - 1, GStart, GLen, Sep, K);
      end if;

      ----------------------------------------------------------------
      --  TAIL: at most L = 7 - K slots
      ----------------------------------------------------------------
      L := 7 - K;
      TK := 0;
      Tail_V4 := False;

      Tail_Loop :
      loop
         pragma Loop_Invariant
           (J in C + 2 .. S'Last + 1
            and then TK in 0 .. L
            and then L = 7 - K
            and then
            (for all Y in 1 .. TK =>
               TGStart (Y) >= C + 2
               and then TGLen (Y) in 1 .. 4
               and then TGStart (Y) + TGLen (Y) - 1 <= S'Last)
            and then
            (for all Y in 1 .. TK - 1 =>
               TSep (Y) = TGStart (Y) + TGLen (Y)
               and then TSep (Y) + 1 = TGStart (Y + 1)
               and then S (TSep (Y)) = ':')
            and then (if TK > 0 then J = TGStart (TK) + TGLen (TK))
            and then (if TK = 0 then J = C + 2)
            and then (if TK >= 1 then TGStart (1) = C + 2)
            and then (for all Y in 1 .. 7 => (if Y >= TK then TSep (Y) = 0))
            and then
            (for all Y in 1 .. TK =>
               (for all X in TGStart (Y) .. TGStart (Y) + TGLen (Y) - 1 =>
                  Is_Hex_Digit (S (X))))
            and then
            (for all X in C + 2 .. J - 1 =>
               (if S (X) = ':'
                then X = TSep (1) or else X = TSep (2)
                     or else X = TSep (3) or else X = TSep (4)
                     or else X = TSep (5) or else X = TSep (6)
                else Is_Hex_Digit (S (X))))
            and then not Tail_V4);

         exit Tail_Loop when TK = L;

         --  v4-tail try at slot TK (needs two free slots)
         if TK + 2 <= L then
            declare
               Need_Sep : constant Boolean := TK > 0;
               VStart   : constant Natural :=
                            (if TK = 0 then J else J + 1);
            begin
               if not Need_Sep
                 or else (J <= S'Last and then S (J) = ':')
               then
                  declare
                     R : constant V4_At_Result :=
                           Parse_V4_At (S, VStart);
                  begin
                     if R.Ok then
                        --  std read_groups RETURNS here: the quad
                        --  is the last thing read; acceptance is
                        --  the whole-input consumption check.
                        V4_Pos := VStart;
                        V4_Sep := (if TK > 0 then J else 0);
                        J := R.EndP;
                        Tail_V4 := True;
                        exit Tail_Loop;
                     end if;
                  end;
               end if;
            end;
         end if;

         --  hex-group try at slot TK
         declare
            Need_Sep : constant Boolean := TK > 0;
            P        : constant Natural :=
                          (if TK = 0 then J else J + 1);
            D        : Natural := 0;
         begin
            exit Tail_Loop when Need_Sep
              and then (J > S'Last or else S (J) /= ':');
            exit Tail_Loop when P > S'Last
              or else not Is_Hex_Digit (S (P));

            Scan_Hex_Run (S, P, D);
            pragma Assert (D in 1 .. 4);
            if TK > 0 then
               TSep (TK) := J;
            end if;
            TGStart (TK + 1) := P;
            TGLen (TK + 1) := D;
            J := P + D;
            TK := TK + 1;
         end;
      end loop Tail_Loop;

      ----------------------------------------------------------------
      --  Accept gate: whole-input consumption
      ----------------------------------------------------------------
      if J <= S'Last then
         return False;
      end if;

      --  ACCEPT — the compressed form, witnessed at the concrete C
      pragma Assert (Colon_Pair (S, C));

      --  tail segments: the raw scan facts into the
      --  small-context tail lemma
      for Y in 1 .. TK loop
         pragma Loop_Invariant
           (for all Z in 1 .. Y - 1 =>
              Hex_Group_At (S, TGStart (Z), S'Last));
         Lemma_Hex_Group (S, TGStart (Y), TGLen (Y), S'Last);
      end loop;

      if Tail_V4 then
         pragma Assert (V4_Pos >= C + 2 and then V4_Pos <= S'Last);
         pragma Assert (if TK = 0 then V4_Pos = C + 2);
         pragma Assert (if TK >= 1 then TGStart (1) = C + 2);
         pragma Assert (Is_V4_Quad (S, V4_Pos, S'Last));
         pragma Assert (V4_Sep <= S'Last);
         pragma Assert
           (if TK >= 1
            then V4_Sep + 1 = V4_Pos and then S (V4_Sep) = ':');
         pragma Assert
           (V4_Pos = C + 2 or else S (V4_Pos - 1) = ':');
         pragma Assert
           (for all X in V4_Pos .. S'Last =>
              (Is_Digit (S (X)) or else S (X) = '.'));
         pragma Assert
           (for all X in C + 2 .. S'Last =>
              (if S (X) = ':'
               then (for some Y in 1 .. TK - 1 => TSep (Y) = X)
                    or else X = V4_Sep));
         pragma Assert
           (if TK >= 1 then
              (for all X in C + 2 .. V4_Sep - 1 =>
                 (if S (X) = ':'
                  then (for some Y in 1 .. TK - 1 => TSep (Y) = X)
                  else Is_Hex_Digit (S (X)))));
         pragma Assert (for all Y in 1 .. 7 => (if Y >= TK then TSep (Y) = 0));
         pragma Assert (if TK = 0 then V4_Sep = 0);
         pragma Assert (if TK >= 1 then V4_Sep <= S'Last);
         pragma Assert
           (for all X in C + 2 .. S'Last =>
              (if S (X) = ':'
               then X = TSep (1) or else X = TSep (2)
                    or else X = TSep (3) or else X = TSep (4)
                    or else X = TSep (5) or else X = TSep (6)
                    or else X = V4_Sep));
         Lemma_Tail_Segments
           (S, C, TGStart, TGLen, TSep, TK, True, V4_Pos, V4_Sep);
      else
         if C + 2 <= S'Last then
            pragma Assert
              (for all X in C + 2 .. S'Last =>
                 (if S (X) = ':'
                  then (for some Y in 1 .. TK - 1 => TSep (Y) = X)
                  else Is_Hex_Digit (S (X))));
            pragma Assert (if TK >= 1 then TGStart (1) = C + 2);
            pragma Assert (for all Y in 1 .. 7 => (if Y >= TK then TSep (Y) = 0));
            pragma Assert (if TK >= 1 then TSep (TK) <= S'Last);
            pragma Assert
              (for all X in C + 2 .. S'Last =>
                 (if S (X) = ':'
                  then X = TSep (1) or else X = TSep (2)
                       or else X = TSep (3) or else X = TSep (4)
                       or else X = TSep (5) or else X = TSep (6)));
         end if;
         Lemma_Tail_Segments
           (S, C, TGStart, TGLen, TSep, TK, False, 0, 0);
      end if;
      pragma Assert (Tail_Segments (S, C + 2));

      --  the slot-count law: the raw scan facts into the
      --  small-context counts lemmas
      pragma Assert (K <= 7);
      if C + 2 > S'Last then
         if C >= 2 then
            Lemma_Counts_Empty (S, C, Sep, K);
         else
            --  "::" — the True arm of the count law
            pragma Assert (Counts_Ok (S, C));
         end if;
      elsif C >= 2 and then Tail_V4 then
         pragma Assert (TK + 2 <= L and then L = 7 - K);
         Lemma_Counts_C2_V4 (S, C, Sep, K, TSep, TK, V4_Sep);
      elsif C >= 2 then
         pragma Assert (TK <= L and then L = 7 - K);
         Lemma_Counts_C2_Pure (S, C, Sep, K, TSep, TK);
      elsif Tail_V4 then
         pragma Assert (TK + 2 <= L and then L = 7 - K
                        and then K = 0);
         Lemma_Counts_C1_V4 (S, C, TSep, TK, V4_Sep);
      else
         pragma Assert (TK <= L and then L = 7 - K
                        and then K = 0);
         Lemma_Counts_C1_Pure (S, C, TSep, TK);
      end if;

      pragma Assert (Ipv6_Compressed (S));

      return True;
   end Parse_Ipv6;

end Omnid.Net;
