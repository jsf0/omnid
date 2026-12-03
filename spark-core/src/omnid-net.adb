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

end Omnid.Net;
