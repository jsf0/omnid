package body Omnid.Model with SPARK_Mode is

   use type Omnid.Net.U32;

   -------------------
   -- Image_Decimal --
   -------------------

   function Image_Decimal (N : U32) return String is
   begin
      if N <= 9 then
         return String'(1 => Digit_Char (Natural (N)));
      elsif N <= 99 then
         return String'(Digit_Char (Natural (N / 10)),
                        Digit_Char (Natural (N mod 10)));
      else
         return String'(Digit_Char (Natural (N / 100)),
                        Digit_Char (Natural ((N / 10) mod 10)),
                        Digit_Char (Natural (N mod 10)));
      end if;
   end Image_Decimal;

   ----------------
   -- Image_Ipv4 --
   ----------------

   --  Staged concatenation: every seam is a ONE-LEVEL concat fact,
   --  which the SMT solvers discharge directly (deep nestings do
   --  not reliably chain through the Get axioms).
   function Image_Ipv4 (V : U32) return String is
      A : constant U32 := V / 2 ** 24;
      B : constant U32 := (V / 2 ** 16) mod 256;
      C : constant U32 := (V / 2 ** 8) mod 256;
      D : constant U32 := V mod 256;
   begin
      pragma Assert
        (A <= 255 and then B <= 255
         and then C <= 255 and then D <= 255);
      pragma Assert (((A * 256 + B) * 256 + C) * 256 + D = V);

      declare
         FA : constant String := Image_Decimal (A);
         FB : constant String := Image_Decimal (B);
         FC : constant String := Image_Decimal (C);
         FD : constant String := Image_Decimal (D);
         T1 : constant String := FA & ".";
         T2 : constant String := T1 & FB;
         T3 : constant String := T2 & ".";
         T4 : constant String := T3 & FC;
         T5 : constant String := T4 & ".";
         S  : constant String := T5 & FD;
         P1 : constant Natural := FA'Last + 1;
         P2 : constant Natural := T2'Last + 1;
         P3 : constant Natural := T4'Last + 1;
      begin
         --  seam facts, one concat level each
         pragma Assert (T1 (FA'Last + 1) = '.');
         pragma Assert (T3 (T2'Last + 1) = '.');
         pragma Assert (T5 (T4'Last + 1) = '.');
         --  the seams land in S at P1, P2, P3
         pragma Assert
           (P1 = T1'Last and then P2 = T3'Last and then P3 = T5'Last);
         pragma Assert (S (P1) = '.' and then S (P2) = '.'
                        and then S (P3) = '.');
         --  the field slices are exactly the octet images
         pragma Assert (S (1 .. P1 - 1) = FA);
         pragma Assert (S (P1 + 1 .. P2 - 1) = FB);
         pragma Assert (S (P2 + 1 .. P3 - 1) = FC);
         pragma Assert (S (P3 + 1 .. S'Last) = FD);
         --  digit runs: no dot outside the seams (every field is a
         --  digit string, by Image_Decimal's Post)
         pragma Assert
           (for all K in 1 .. P1 - 1 => S (K) /= '.');
         pragma Assert
           (for all K in P1 + 1 .. P2 - 1 => S (K) /= '.');
         pragma Assert
           (for all K in P2 + 1 .. P3 - 1 => S (K) /= '.');
         pragma Assert
           (for all K in P3 + 1 .. S'Last => S (K) /= '.');
         pragma Assert
           (for all K in S'Range =>
              (if S (K) = '.'
               then K = P1 or else K = P2 or else K = P3));
         --  positive charset: every char is a digit or a seam dot
         pragma Assert
           (for all K in 1 .. P1 - 1 => S (K) in '0' .. '9');
         pragma Assert
           (for all K in P1 + 1 .. P2 - 1 => S (K) in '0' .. '9');
         pragma Assert
           (for all K in P2 + 1 .. P3 - 1 => S (K) in '0' .. '9');
         pragma Assert
           (for all K in P3 + 1 .. S'Last => S (K) in '0' .. '9');
         pragma Assert
           (for all K in S'Range => S (K) in '0' .. '9' | '.');
         --  the layout witness, at the EXPOSED dot positions
         pragma Assert (FA'Last = Image_Decimal_Len (A));
         pragma Assert (FB'Last = Image_Decimal_Len (B));
         pragma Assert (FC'Last = Image_Decimal_Len (C));
         pragma Assert (FD'Last = Image_Decimal_Len (D));
         pragma Assert (Image_Ipv4_Dot1 (V) - 1 = FA'Last);
         pragma Assert
           (Image_Ipv4_Dot2 (V) - Image_Ipv4_Dot1 (V) - 1 = FB'Last);
         pragma Assert
           (Image_Ipv4_Dot3 (V) - Image_Ipv4_Dot2 (V) - 1 = FC'Last);
         --  the per-position formula, scoped per field (each a
         --  small 3-way case on the octet value), then the dots,
         --  then the partition hint, then the combined
         pragma Assert
           (for all J in 1 .. Image_Ipv4_Dot1 (V) - 1 =>
              S (J) = Image_Ipv4_Char (V, J));
         pragma Assert
           (for all J in Image_Ipv4_Dot1 (V) + 1
                     .. Image_Ipv4_Dot2 (V) - 1 =>
              S (J) = Image_Ipv4_Char (V, J));
         pragma Assert
           (for all J in Image_Ipv4_Dot2 (V) + 1
                     .. Image_Ipv4_Dot3 (V) - 1 =>
              S (J) = Image_Ipv4_Char (V, J));
         pragma Assert
           (for all J in Image_Ipv4_Dot3 (V) + 1 .. S'Last =>
              S (J) = Image_Ipv4_Char (V, J));
         pragma Assert
           (for all J in S'Range =>
              (if J = Image_Ipv4_Dot1 (V)
                   or else J = Image_Ipv4_Dot2 (V)
                   or else J = Image_Ipv4_Dot3 (V)
               then S (J) = '.'));
         pragma Assert
           (for all J in S'Range =>
              (J = Image_Ipv4_Dot1 (V)
               or else J = Image_Ipv4_Dot2 (V)
               or else J = Image_Ipv4_Dot3 (V)
               or else J < Image_Ipv4_Dot1 (V)
               or else J < Image_Ipv4_Dot2 (V)
               or else J < Image_Ipv4_Dot3 (V)
               or else J > Image_Ipv4_Dot3 (V)));
         pragma Assert
           (for all J in S'Range =>
              S (J) = Image_Ipv4_Char (V, J));
                  pragma Assert
           (P1 = Image_Ipv4_Dot1 (V)
            and then P2 = Image_Ipv4_Dot2 (V)
            and then P3 = Image_Ipv4_Dot3 (V));
         pragma Assert
           (P1 in S'Range and then P2 in S'Range
            and then P3 in S'Range
            and then P1 < P2 and then P2 < P3);
         pragma Assert (Omnid.Net.Quad_Layout (S, P1, P2, P3));
         pragma Assert
           (Omnid.Net.Quad_Fields_Ok (S, P1, P2, P3, S'Last));
         pragma Assert
           (Omnid.Net.Quad_At (S, P1, P2, P3, S'Last) = V);
         --  accept direction gives Ok; the (unique) layout gives
         --  the value
         pragma Assert (Omnid.Net.Parse_Ipv4 (S).Ok);
         pragma Assert (Omnid.Net.Parse_Ipv4 (S).Value = V);
         return S;
      end;
   end Image_Ipv4;

   ------------------
   -- Image_Prefix --
   ------------------

   --  Same staged structure as Image_Ipv4 plus the "/plen" tail,
   --  so all layout witnesses are concrete (the differential
   --  corpus cross-checks it against the std-canonical rendering).
   function Image_Prefix (Addr : U32; Len : Plen_T) return String is
      A : constant U32 := Addr / 2 ** 24;
      B : constant U32 := (Addr / 2 ** 16) mod 256;
      C : constant U32 := (Addr / 2 ** 8) mod 256;
      D : constant U32 := Addr mod 256;
   begin
      pragma Assert
        (A <= 255 and then B <= 255
         and then C <= 255 and then D <= 255);
      pragma Assert (((A * 256 + B) * 256 + C) * 256 + D = Addr);

      declare
         FA : constant String := Image_Decimal (A);
         FB : constant String := Image_Decimal (B);
         FC : constant String := Image_Decimal (C);
         FD : constant String := Image_Decimal (D);
         FL : constant String := Image_Decimal (U32 (Len));
         T1 : constant String := FA & ".";
         T2 : constant String := T1 & FB;
         T3 : constant String := T2 & ".";
         T4 : constant String := T3 & FC;
         T5 : constant String := T4 & ".";
         T6 : constant String := T5 & FD;
         T7 : constant String := T6 & "/";
         S  : constant String := T7 & FL;
         P1 : constant Natural := FA'Last + 1;
         P2 : constant Natural := T2'Last + 1;
         P3 : constant Natural := T4'Last + 1;
         Q  : constant Natural := T6'Last + 1;
      begin
         --  seam facts, one concat level each
         pragma Assert (T1 (FA'Last + 1) = '.');
         pragma Assert (T3 (T2'Last + 1) = '.');
         pragma Assert (T5 (T4'Last + 1) = '.');
         pragma Assert (T7 (T6'Last + 1) = '/');
         --  the seams land in S
         pragma Assert
           (P1 = T1'Last and then P2 = T3'Last and then P3 = T5'Last
            and then Q = T7'Last);
         pragma Assert (S (P1) = '.' and then S (P2) = '.'
                        and then S (P3) = '.');
         pragma Assert (S (Q) = '/');
         --  the field slices are exactly the octet images
         pragma Assert (S (1 .. P1 - 1) = FA);
         pragma Assert (S (P1 + 1 .. P2 - 1) = FB);
         pragma Assert (S (P2 + 1 .. P3 - 1) = FC);
         pragma Assert (S (P3 + 1 .. Q - 1) = FD);
         pragma Assert (S (Q + 1 .. S'Last) = FL);
         --  digit runs: nothing but the seams is a dot or slash
         pragma Assert
           (for all K in 1 .. P1 - 1 => S (K) /= '.');
         pragma Assert
           (for all K in P1 + 1 .. P2 - 1 => S (K) /= '.');
         pragma Assert
           (for all K in P2 + 1 .. P3 - 1 => S (K) /= '.');
         pragma Assert
           (for all K in P3 + 1 .. Q - 1 => S (K) /= '.');
         pragma Assert
           (for all K in S'Range =>
              (if S (K) = '.'
               then K = P1 or else K = P2 or else K = P3));
         pragma Assert
           (for all K in 1 .. Q - 1 => S (K) /= '/');
         --  the layout witnesses
         pragma Assert
           (P1 in S'Range and then P2 in S'Range
            and then P3 in S'Range
            and then P1 < P2 and then P2 < P3 and then P3 < Q);
         pragma Assert (Q in S'Range and then Q < S'Last);
         pragma Assert (Omnid.Net.Quad_Layout (S, P1, P2, P3));
         pragma Assert (Omnid.Net.Slash_Layout (S, Q));
         pragma Assert
           (Omnid.Net.Quad_Fields_Ok (S, P1, P2, P3, Q - 1));
         pragma Assert
           (Omnid.Net.Quad_At (S, P1, P2, P3, Q - 1) = Addr);
         --  the plen tail
         pragma Assert
           (Omnid.Net.Parse_Plain (S (Q + 1 .. S'Last)).Ok);
         pragma Assert
           (Omnid.Net.Field_Value (S (Q + 1 .. S'Last)) = U32 (Len));
         --  the address slice is the staged quad T6: establish its
         --  parse via its own (flat, concrete) layout facts.
         --  The middle segment (FB) is lifted through ONE-LEVEL
         --  prefix facts (deep one-shot extensionality flakes
         --  under prover load).
         pragma Assert (S (1 .. Q - 1) = T6);
         pragma Assert (T6 (P1) = '.' and then T6 (P2) = '.'
                        and then T6 (P3) = '.');
         pragma Assert (T6 (1 .. P1 - 1) = FA);
         pragma Assert (T2 (P1 + 1 .. P2 - 1) = FB);
         pragma Assert (T6 (1 .. T5'Last) = T5);
         pragma Assert (T5 (1 .. T4'Last) = T4);
         pragma Assert (T4 (1 .. T3'Last) = T3);
         pragma Assert (T3 (1 .. T2'Last) = T2);
         pragma Assert (T6 (1 .. T2'Last) = T2);
         pragma Assert (T6 (P1 + 1 .. P2 - 1) = FB);
         pragma Assert (T6 (P2 + 1 .. P3 - 1) = FC);
         pragma Assert (T6 (P3 + 1 .. Q - 1) = FD);
         pragma Assert (Omnid.Net.Quad_Layout (T6, P1, P2, P3));
         pragma Assert
           (Omnid.Net.Quad_Fields_Ok (T6, P1, P2, P3, Q - 1));
         pragma Assert
           (Omnid.Net.Quad_At (T6, P1, P2, P3, Q - 1) = Addr);
         pragma Assert (Omnid.Net.Parse_Ipv4 (T6).Ok);
         --  the layout facts stated about the EXACT slice term the
         --  accept direction quantifies over (no congruence
         --  transfer through T6 needed)
         pragma Assert
           (Omnid.Net.Quad_Layout (S (S'First .. Q - 1), P1, P2, P3));
         pragma Assert
           (Omnid.Net.Quad_Fields_Ok
              (S (S'First .. Q - 1), P1, P2, P3, Q - 1));
         pragma Assert
           (Omnid.Net.Quad_At (S (S'First .. Q - 1), P1, P2, P3,
                               Q - 1) = Addr);
         pragma Assert
           (Omnid.Net.Parse_Ipv4 (S (S'First .. Q - 1)).Ok);
         --  accept direction (single exists over Q)
         pragma Assert (Omnid.Net.Parse_Addr_Prefix (S).Ok);
         pragma Assert
           (Omnid.Net.Parse_Addr_Prefix (S).Addr = Addr);
         --  the first slash is unique: any layout witness must sit
         --  at Q (this quantified fact is the E-matching bridge
         --  that pins the Post's skolemized Q to the concrete Q)
         pragma Assert
           (for all K in S'Range =>
              (if Omnid.Net.Slash_Layout (S, K) then K = Q));
         --  bisect: the skolem-fact shape at the concrete Q
         pragma Assert
           (Omnid.Net.Parse_Addr_Prefix (S).Len
              = Natural (Omnid.Net.Field_Value (S (Q + 1 .. S'Last))));
         pragma Assert
           (Omnid.Net.Parse_Addr_Prefix (S).Len = Len);
         return S;
      end;
   end Image_Prefix;

   --------------------
   -- Normalize_Ipv4 --
   --------------------

   function Normalize_Ipv4 (S : String) return Key_Result is
      P : constant Omnid.Net.Ipv4_Result := Omnid.Net.Parse_Ipv4 (S);
   begin
      if not P.Ok then
         return (Ok => False, Len => 0);
      end if;
      declare
         Img : constant String := Image_Ipv4 (P.Value);
      begin
         return (Ok => True, Len => Img'Last, Text => Img);
      end;
   end Normalize_Ipv4;

   ----------------------
   -- Normalize_Prefix --
   ----------------------

   function Normalize_Prefix (S : String) return Key_Result is
      P : constant Omnid.Net.Prefix_Result :=
            Omnid.Net.Parse_Addr_Prefix (S);
   begin
      if not P.Ok then
         return (Ok => False, Len => 0);
      end if;
      declare
         Img : constant String := Image_Prefix (P.Addr, P.Len);
      begin
         return (Ok => True, Len => Img'Last, Text => Img);
      end;
   end Normalize_Prefix;

   ---------------------------------
   -- Lemma_Normalize_Idempotent_* --
   ---------------------------------

   --  The canonical key re-parses to the same value and re-images
   --  to the same text, so the second normalization is the identity.
   --  Component-wise asserts first (the prover chains those more
   --  reliably than the direct record equality).
   procedure Lemma_Normalize_Idempotent_Ipv4 (S : String) is
      R : constant Key_Result := Normalize_Ipv4 (S);
   begin
      if not R.Ok then
         return;
      end if;
      pragma Assert
        (Omnid.Net.Parse_Ipv4 (R.Text)
           = (Ok => True, Value => Omnid.Net.Parse_Ipv4 (S).Value));
      pragma Assert
        (R.Text = Image_Ipv4 (Omnid.Net.Parse_Ipv4 (S).Value));
      pragma Assert (Normalize_Ipv4 (R.Text).Ok);
      pragma Assert
        (Normalize_Ipv4 (R.Text).Text
           = Image_Ipv4 (Omnid.Net.Parse_Ipv4 (R.Text).Value));
      pragma Assert
        (Normalize_Ipv4 (R.Text).Text = R.Text);
      pragma Assert (Normalize_Ipv4 (R.Text).Len = R.Len);
      pragma Assert (Normalize_Ipv4 (R.Text) = R);
   end Lemma_Normalize_Idempotent_Ipv4;

   procedure Lemma_Normalize_Idempotent_Prefix (S : String) is
      R : constant Key_Result := Normalize_Prefix (S);
   begin
      if not R.Ok then
         return;
      end if;
      pragma Assert
        (Omnid.Net.Parse_Addr_Prefix (R.Text)
           = (Ok => True,
              Addr => Omnid.Net.Parse_Addr_Prefix (S).Addr,
              Len  => Omnid.Net.Parse_Addr_Prefix (S).Len));
      pragma Assert
        (R.Text
           = Image_Prefix (Omnid.Net.Parse_Addr_Prefix (S).Addr,
                           Omnid.Net.Parse_Addr_Prefix (S).Len));
      pragma Assert (Normalize_Prefix (R.Text).Ok);
      pragma Assert
        (Normalize_Prefix (R.Text).Text
           = Image_Prefix (Omnid.Net.Parse_Addr_Prefix (R.Text).Addr,
                           Omnid.Net.Parse_Addr_Prefix (R.Text).Len));
      pragma Assert
        (Normalize_Prefix (R.Text).Text = R.Text);
      pragma Assert (Normalize_Prefix (R.Text).Len = R.Len);
      pragma Assert (Normalize_Prefix (R.Text) = R);
   end Lemma_Normalize_Idempotent_Prefix;

   ------------------------------------------------------------------
   --  MAC leaf type
   ------------------------------------------------------------------

   -------------
   -- Hex_Val --
   -------------

   function Hex_Val (C : Character) return U32 is
   begin
      if C in '0' .. '9' then
         return U32 (Character'Pos (C) - Character'Pos ('0'));
      elsif C in 'a' .. 'f' then
         return U32 (Character'Pos (C) - Character'Pos ('a')) + 10;
      elsif C in 'A' .. 'F' then
         return U32 (Character'Pos (C) - Character'Pos ('A')) + 10;
      else
         return 0;
      end if;
   end Hex_Val;

   --------------
   -- Hex_Char --
   --------------

   function Hex_Char (V : U32) return Character is
   begin
      if V <= 9 then
         return Character'Val (Character'Pos ('0') + Natural (V));
      else
         return Character'Val
           (Character'Pos ('a') + Natural (V) - 10);
      end if;
   end Hex_Char;

   ---------------
   -- Parse_Mac --
   ---------------

   function Parse_Mac (S : String) return Mac_Value_Result is
      R : constant Omnid.Valid.Mac_Result := Omnid.Valid.Valid_Mac (S);
   begin
      if not R.Ok then
         return (Ok => False);
      end if;
      --  R.Ok = Mac_Layout (S) (Valid_Mac's Post), so the layout
      --  fixes the length and the hex charset at the pair positions.
      pragma Assert (S'Length = Max_Mac_Image);
      pragma Assert (S'Last = S'First + 16);
      declare
         M : Mac_T := (others => 0);
      begin
         for K in 1 .. 6 loop
            M (K) := 16 * Hex_Val (S (S'First + 3 * (K - 1)))
                       + Hex_Val (S (S'First + 3 * (K - 1) + 1));
            pragma Loop_Invariant
              (for all J in 1 .. K =>
                 M (J)
                   = 16 * Hex_Val (S (S'First + 3 * (J - 1)))
                     + Hex_Val (S (S'First + 3 * (J - 1) + 1)));
            pragma Loop_Invariant
              (for all J in 1 .. K => M (J) <= 255);
         end loop;
         return (Ok => True, Mac => M);
      end;
   end Parse_Mac;

   ---------------
   -- Image_Mac --
   ---------------

   --  Flat 17-element aggregate: every position fact is DIRECT
   --  (probe-proven: slice/concat term transfers are flaky in
   --  GNATprove 13.2 — same-bounds literal-1 slices transfer,
   --  staged-concat chains and S'First-forms do not).
   function Image_Mac (M : Mac_T) return String is
      S : constant String :=
            String'(Hex_Char (M (1) / 16), Hex_Char (M (1) mod 16), ':',
                    Hex_Char (M (2) / 16), Hex_Char (M (2) mod 16), ':',
                    Hex_Char (M (3) / 16), Hex_Char (M (3) mod 16), ':',
                    Hex_Char (M (4) / 16), Hex_Char (M (4) mod 16), ':',
                    Hex_Char (M (5) / 16), Hex_Char (M (5) mod 16), ':',
                    Hex_Char (M (6) / 16), Hex_Char (M (6) mod 16));
   begin
      --  bounds + direct element facts (nibble images)
      pragma Assert (S'First = 1 and then S'Last = 17);
      pragma Assert
        (S (1) = Hex_Char (M (1) / 16)
         and then S (2) = Hex_Char (M (1) mod 16)
         and then S (4) = Hex_Char (M (2) / 16)
         and then S (5) = Hex_Char (M (2) mod 16)
         and then S (7) = Hex_Char (M (3) / 16)
         and then S (8) = Hex_Char (M (3) mod 16)
         and then S (10) = Hex_Char (M (4) / 16)
         and then S (11) = Hex_Char (M (4) mod 16)
         and then S (13) = Hex_Char (M (5) / 16)
         and then S (14) = Hex_Char (M (5) mod 16)
         and then S (16) = Hex_Char (M (6) / 16)
         and then S (17) = Hex_Char (M (6) mod 16));
      pragma Assert
        (S (3) = ':' and then S (6) = ':' and then S (9) = ':'
         and then S (12) = ':' and then S (15) = ':');
      --  the per-position OUTPUT formula (the Post conjuncts), in
      --  CHOICE-LIST form: enumerable case analysis, no mod
      --  arithmetic at the proof site
      pragma Assert
        (for all J in 1 .. Max_Mac_Image =>
           (if J in 3 | 6 | 9 | 12 | 15 then S (J) = ':'));
      pragma Assert
        (for all J in 1 .. Max_Mac_Image =>
           (if J in 1 | 4 | 7 | 10 | 13 | 16
            then S (J) = Hex_Char (M ((J + 2) / 3) / 16)));
      pragma Assert
        (for all J in 1 .. Max_Mac_Image =>
           (if J in 2 | 5 | 8 | 11 | 14 | 17
            then S (J) = Hex_Char (M ((J + 2) / 3) mod 16)));
      pragma Assert
        (for all J in S'Range =>
           (J in 3 | 6 | 9 | 12 | 15
            or else J in 1 | 4 | 7 | 10 | 13 | 16
            or else J in 2 | 5 | 8 | 11 | 14 | 17));
      pragma Assert
        (for all J in S'Range =>
           (if J in 3 | 6 | 9 | 12 | 15
            then S (J) = ':'
            else S (J)
                 = (if J mod 3 = 1
                    then Hex_Char (M ((J + 2) / 3) / 16)
                    else Hex_Char (M ((J + 2) / 3) mod 16))));
      --  the charset, per position first (the combined if/else
      --  quantifier stalls even with direct element facts), then
      --  the combined form for Mac_Layout's needs
      pragma Assert (Omnid.Valid.Is_Hex (S (1)));
      pragma Assert (Omnid.Valid.Is_Hex (S (2)));
      pragma Assert (Omnid.Valid.Is_Hex (S (4)));
      pragma Assert (Omnid.Valid.Is_Hex (S (5)));
      pragma Assert (Omnid.Valid.Is_Hex (S (7)));
      pragma Assert (Omnid.Valid.Is_Hex (S (8)));
      pragma Assert (Omnid.Valid.Is_Hex (S (10)));
      pragma Assert (Omnid.Valid.Is_Hex (S (11)));
      pragma Assert (Omnid.Valid.Is_Hex (S (13)));
      pragma Assert (Omnid.Valid.Is_Hex (S (14)));
      pragma Assert (Omnid.Valid.Is_Hex (S (16)));
      pragma Assert (Omnid.Valid.Is_Hex (S (17)));
      pragma Assert
        (for all K in S'Range =>
           (if K in 3 | 6 | 9 | 12 | 15
            then S (K) = ':'
            else Omnid.Valid.Is_Hex (S (K))));
      pragma Assert
        (for all K in S'Range => S (K) not in 'A' .. 'F');
      --  the layout predicate over the final term
      pragma Assert (Omnid.Valid.Mac_Layout (S));
      pragma Assert (Omnid.Valid.Valid_Mac (S).Ok);
      pragma Assert (Parse_Mac (S).Ok);
      --  the VALUE round trip, unrolled per byte (Hex_Char's Post
      --  is the inverse of the pair positions' Hex_Val)
      pragma Assert (16 * Hex_Val (S (1)) + Hex_Val (S (2))
                     = M (1));
      pragma Assert (16 * Hex_Val (S (4)) + Hex_Val (S (5))
                     = M (2));
      pragma Assert (16 * Hex_Val (S (7)) + Hex_Val (S (8))
                     = M (3));
      pragma Assert (16 * Hex_Val (S (10)) + Hex_Val (S (11))
                     = M (4));
      pragma Assert (16 * Hex_Val (S (13)) + Hex_Val (S (14))
                     = M (5));
      pragma Assert (16 * Hex_Val (S (16)) + Hex_Val (S (17))
                     = M (6));
      pragma Assert
        (for all K in 1 .. 6 =>
           Parse_Mac (S).Mac (K)
             = 16 * Hex_Val (S (1 + 3 * (K - 1)))
               + Hex_Val (S (1 + 3 * (K - 1) + 1)));
      pragma Assert
        (for all K in 1 .. 6 => Parse_Mac (S).Mac (K) = M (K));
      pragma Assert (Parse_Mac (S).Mac = M);
      return S;
   end Image_Mac;

   ------------------
   -- Normalize_Mac --
   ------------------

   function Normalize_Mac (S : String) return Key_Result is
      R : constant Omnid.Valid.Mac_Result := Omnid.Valid.Valid_Mac (S);
   begin
      if not R.Ok then
         return (Ok => False, Len => 0);
      end if;
      declare
         V   : constant Mac_Value_Result := Parse_Mac (S);
         Img : constant String := Image_Mac (V.Mac);
      begin
         pragma Assert (V.Ok);
         pragma Assert (V.Mac = Parse_Mac (S).Mac);
         pragma Assert (Img = Image_Mac (Parse_Mac (S).Mac));
         return (Ok => True, Len => Img'Last, Text => Img);
      end;
   end Normalize_Mac;

   ----------------------------------
   -- Lemma_Normalize_Idempotent_Mac --
   ----------------------------------

   procedure Lemma_Normalize_Idempotent_Mac (S : String) is
      R : constant Key_Result := Normalize_Mac (S);
   begin
      if not R.Ok then
         return;
      end if;
      pragma Assert
        (R.Text'First = 1 and then R.Text'Last = Max_Mac_Image);
      --  the canonical key re-parses to the same value ...
      pragma Assert (Parse_Mac (R.Text).Ok);
      pragma Assert (Parse_Mac (R.Text).Mac = Parse_Mac (S).Mac);
      --  ... so the MAC accept language holds for it ...
      pragma Assert (Omnid.Valid.Mac_Layout (R.Text));
      pragma Assert (Omnid.Valid.Valid_Mac (R.Text).Ok);
      --  ... and the second normalization re-images the same value.
      --  Componentwise byte equality first (array equality does not
      --  transfer), then the per-position text formulas of the SAME
      --  parsed value (no call-congruence exists in GNATprove 13.2).
      pragma Assert
        (for all K in 1 .. 6 =>
           Parse_Mac (R.Text).Mac (K) = Parse_Mac (S).Mac (K));
      pragma Assert
        (Parse_Mac (R.Text).Mac = Parse_Mac (S).Mac);
      pragma Assert (Normalize_Mac (R.Text).Ok);
      Lemma_Normalize_Mac_Image (R.Text);
      pragma Assert
        (for all J in 1 .. Max_Mac_Image =>
           Normalize_Mac (R.Text).Text (J)
             = (if J in 3 | 6 | 9 | 12 | 15
                then ':'
                elsif J mod 3 = 1
                then Hex_Char (Parse_Mac (R.Text).Mac ((J + 2) / 3) / 16)
                else Hex_Char (Parse_Mac (R.Text).Mac ((J + 2) / 3) mod 16)));
      pragma Assert
        (for all J in 1 .. Max_Mac_Image =>
           (if J in 3 | 6 | 9 | 12 | 15
            then Normalize_Mac (R.Text).Text (J) = ':'
            else Normalize_Mac (R.Text).Text (J)
                 = (if J mod 3 = 1
                    then Hex_Char (Parse_Mac (S).Mac ((J + 2) / 3) / 16)
                    else Hex_Char (Parse_Mac (S).Mac ((J + 2) / 3) mod 16))));
      pragma Assert
        (Normalize_Mac (R.Text).Text
           = Image_Mac (Parse_Mac (S).Mac));
      pragma Assert (Normalize_Mac (R.Text).Text = R.Text);
      pragma Assert (Normalize_Mac (R.Text).Len = Max_Mac_Image);
      pragma Assert (Normalize_Mac (R.Text).Len = R.Len);
      pragma Assert (Normalize_Mac (R.Text) = R);
   end Lemma_Normalize_Idempotent_Mac;

   ------------------------------------------------------------------
   --  Endpoint leaf type
   ------------------------------------------------------------------

   ---------------
   -- Image_Port --
   ---------------

   function Image_Port (P : Omnid.Valid.Port_T) return String is
   begin
      if P <= 9 then
         declare
            S : constant String :=
                  String'(1 => Digit_Char (Natural (P)));
         begin
            pragma Assert (S'First = 1 and then S'Last = 1);
            pragma Assert (S (1) in '1' .. '9');
            pragma Assert
              (for all J in S'Range => S (J) in '0' .. '9');
            pragma Assert (Omnid.Valid.Port_Layout (S));
            pragma Assert (Omnid.Valid.Parse_Port (S).Ok);
            pragma Assert
              (for all J in S'Range =>
                 S (J) = Image_Port_Char (P, S'Last, J));
            pragma Assert
              (for all J in S'Range =>
                 S (J) = Image_Port_Char (P, S'Last, J));
            pragma Assert
              (for all J in S'Range =>
                 S (J) = Image_Port_Char (P, S'Last, J));
            pragma Assert
              (for all J in S'Range =>
                 S (J) = Image_Port_Char (P, S'Last, J));
            pragma Assert
              (for all J in S'Range =>
                 S (J) = Image_Port_Char (P, S'Last, J));
            pragma Assert
              (Omnid.Net.Digit_Val (S (S'First)) = U32 (P));
            pragma Assert
              (Omnid.Valid.Parse_Port (S).Value = U32 (P));
            return S;
         end;
      elsif P <= 99 then
         declare
            S : constant String :=
                  String'(Digit_Char (Natural (P / 10)),
                          Digit_Char (Natural (P mod 10)));
         begin
            pragma Assert (S'First = 1 and then S'Last = 2);
            pragma Assert (S (1) in '1' .. '9');
            pragma Assert
              (for all J in S'Range => S (J) in '0' .. '9');
            pragma Assert (Omnid.Valid.Port_Layout (S));
            pragma Assert (Omnid.Valid.Parse_Port (S).Ok);
            pragma Assert
              (Omnid.Net.Digit_Val (S (S'First)) = U32 (P / 10)
               and then Omnid.Net.Digit_Val (S (S'Last))
                 = U32 (P mod 10));
            pragma Assert
              (Omnid.Valid.Parse_Port (S).Value = U32 (P));
            return S;
         end;
      elsif P <= 999 then
         declare
            S : constant String :=
                  String'(Digit_Char (Natural (P / 100)),
                          Digit_Char (Natural (P / 10 mod 10)),
                          Digit_Char (Natural (P mod 10)));
         begin
            pragma Assert (S'First = 1 and then S'Last = 3);
            pragma Assert (S (1) in '1' .. '9');
            pragma Assert
              (for all J in S'Range => S (J) in '0' .. '9');
            pragma Assert (Omnid.Valid.Port_Layout (S));
            pragma Assert (Omnid.Valid.Parse_Port (S).Ok);
            pragma Assert
              (Omnid.Net.Digit_Val (S (S'First)) = U32 (P / 100)
               and then Omnid.Net.Digit_Val (S (S'First + 1))
                 = U32 (P / 10 mod 10)
               and then Omnid.Net.Digit_Val (S (S'Last))
                 = U32 (P mod 10));
            pragma Assert
              (100 * Omnid.Net.Digit_Val (S (S'First))
                 + 10 * Omnid.Net.Digit_Val (S (S'First + 1))
                 + Omnid.Net.Digit_Val (S (S'Last))
               = U32 (P));
            pragma Assert
              (Omnid.Valid.Parse_Port (S).Value = U32 (P));
            return S;
         end;
      elsif P <= 9999 then
         declare
            S : constant String :=
                  String'(Digit_Char (Natural (P / 1000)),
                          Digit_Char (Natural (P / 100 mod 10)),
                          Digit_Char (Natural (P / 10 mod 10)),
                          Digit_Char (Natural (P mod 10)));
         begin
            pragma Assert (S'First = 1 and then S'Last = 4);
            pragma Assert (S (1) in '1' .. '9');
            pragma Assert
              (for all J in S'Range => S (J) in '0' .. '9');
            pragma Assert (Omnid.Valid.Port_Layout (S));
            pragma Assert (Omnid.Valid.Parse_Port (S).Ok);
            pragma Assert
              (Omnid.Net.Digit_Val (S (S'First)) = U32 (P / 1000)
               and then Omnid.Net.Digit_Val (S (S'First + 1))
                 = U32 (P / 100 mod 10)
               and then Omnid.Net.Digit_Val (S (S'First + 2))
                 = U32 (P / 10 mod 10)
               and then Omnid.Net.Digit_Val (S (S'Last))
                 = U32 (P mod 10));
            pragma Assert
              (1000 * (P / 1000) + 100 * (P / 100 mod 10)
                 + 10 * (P / 10 mod 10) + (P mod 10)
               = P);
            pragma Assert
              (1000 * Omnid.Net.Digit_Val (S (S'First))
                 + 100 * Omnid.Net.Digit_Val (S (S'First + 1))
                 + 10 * Omnid.Net.Digit_Val (S (S'First + 2))
                 + Omnid.Net.Digit_Val (S (S'Last))
               = U32 (P));
            pragma Assert
              (Omnid.Valid.Parse_Port (S).Value = U32 (P));
            return S;
         end;
      else
         --  5 digits: P in 10000 .. 65535 (the Port_T range cap)
         declare
            S : constant String :=
                  String'(Digit_Char (Natural (P / 10000)),
                          Digit_Char (Natural (P / 1000 mod 10)),
                          Digit_Char (Natural (P / 100 mod 10)),
                          Digit_Char (Natural (P / 10 mod 10)),
                          Digit_Char (Natural (P mod 10)));
         begin
            pragma Assert (S'First = 1 and then S'Last = 5);
            pragma Assert (Natural (P / 10000) in 1 .. 6);
            pragma Assert (S (1) in '1' .. '9');
            pragma Assert
              (for all J in S'Range => S (J) in '0' .. '9');
            pragma Assert (Omnid.Valid.Port_Layout (S));
            pragma Assert (Omnid.Valid.Parse_Port (S).Ok);
            pragma Assert
              (Omnid.Net.Digit_Val (S (S'First)) = U32 (P / 10000)
               and then Omnid.Net.Digit_Val (S (S'First + 1))
                 = U32 (P / 1000 mod 10)
               and then Omnid.Net.Digit_Val (S (S'First + 2))
                 = U32 (P / 100 mod 10)
               and then Omnid.Net.Digit_Val (S (S'First + 3))
                 = U32 (P / 10 mod 10)
               and then Omnid.Net.Digit_Val (S (S'Last))
                 = U32 (P mod 10));
            pragma Assert
              (10000 * (P / 10000) + 1000 * (P / 1000 mod 10)
                 + 100 * (P / 100 mod 10) + 10 * (P / 10 mod 10)
                 + (P mod 10)
               = P);
            pragma Assert
              (10000 * Omnid.Net.Digit_Val (S (S'First))
                 + 1000 * Omnid.Net.Digit_Val (S (S'First + 1))
                 + 100 * Omnid.Net.Digit_Val (S (S'First + 2))
                 + 10 * Omnid.Net.Digit_Val (S (S'First + 3))
                 + Omnid.Net.Digit_Val (S (S'Last))
               = U32 (P));
            pragma Assert
              (Omnid.Valid.Parse_Port (S).Value = U32 (P));
            return S;
         end;
      end if;
   end Image_Port;

   -------------------------------------------
   --  Small-context transfer lemma bodies --
   -------------------------------------------

   procedure Lemma_Port_Tail_Facts
     (S : String; Q : Natural; Img : String;
      P : Omnid.Valid.Port_T) is
      pragma Unreferenced (Img);
   begin
      --  Port_Layout: unfoldable grammar; components via the
      --  slice axioms and the Pre's bridge
      pragma Assert
        (Omnid.Valid.Port_Layout (S (Q + 1 .. S'Last)));
      --  the value: Parse_Port's positional case formulas read
      --  Digit_Val at the tail's positions; the bridge maps them
      --  to the image's positions, whose formula is pinned by the
      --  Pre's value fact
      pragma Assert
        (Omnid.Valid.Parse_Port (S (Q + 1 .. S'Last)).Value
           = U32 (P));
   end Lemma_Port_Tail_Facts;

   procedure Lemma_Hostname_At_Slice
     (S : String; Q : Natural; B : String) is
      pragma Unreferenced (B);
   begin
      --  Valid_Hostname's Post unfolds the grammar at the slice;
      --  the Pre's bridge maps the components to B, whose grammar
      --  holds by the Pre
      pragma Assert
        (Omnid.Valid.Valid_Hostname (S (1 .. Q - 1)));
   end Lemma_Hostname_At_Slice;

   procedure Lemma_Not_Ip4_At_Slice
     (S : String; Q : Natural; B : String) is
      pragma Unreferenced (B);
   begin
      --  Any quad witness for the slice is a witness for B (the
      --  components agree via the Pre's bridge), contradicting
      --  the Pre's not-Ok at B.  The bridge is stated as an
      --  explicit quantified transfer over the witness positions.
      pragma Assert
        (for all D1 in 1 .. Q - 1 =>
           (for all D2 in 1 .. Q - 1 =>
              (for all D3 in 1 .. Q - 1 =>
                 (if Omnid.Net.Quad_Layout
                       (S (1 .. Q - 1), D1, D2, D3)
                     and then
                    Omnid.Net.Quad_Fields_Ok
                      (S (1 .. Q - 1), D1, D2, D3, Q - 1)
                  then Omnid.Net.Quad_Layout (B, D1, D2, D3)
                       and then
                       Omnid.Net.Quad_Fields_Ok
                         (B, D1, D2, D3, Q - 1)))));
      pragma Assert
        (not Omnid.Net.Parse_Ipv4 (S (1 .. Q - 1)).Ok);
   end Lemma_Not_Ip4_At_Slice;

   ------------------------------------
   --  Post-instantiation helpers --
   ------------------------------------

   procedure Lemma_Normalize_Mac_Image (S : String) is
   begin
      pragma Assert (Normalize_Mac (S).Ok);
      pragma Assert
        (Normalize_Mac (S).Text
           = Image_Mac (Parse_Mac (S).Mac));
   end Lemma_Normalize_Mac_Image;

   procedure Lemma_Normalize_Endpoint_Image (S : String) is
   begin
      pragma Assert (Normalize_Endpoint (S).Ok);
      pragma Assert
        (Normalize_Endpoint (S).Text
           = Image_Endpoint (Parse_Endpoint (S)).Text);
      pragma Assert
        (Normalize_Endpoint (S).Len
           = Image_Endpoint (Parse_Endpoint (S)).Len);
   end Lemma_Normalize_Endpoint_Image;

   --------------------
   -- Parse_Endpoint --
   --------------------

   function Parse_Endpoint (S : String) return Endpoint_Result is
      V : constant Omnid.Valid.Endpoint_Result :=
            Omnid.Valid.Parse_Endpoint (S);
   begin
      if not V.Ok then
         return (Ok => False, Kind => Host_Ip4, Name_Len => 0);
      end if;
      --  V.Ok gives the accept conjuncts: the colon is a concrete,
      --  in-range position and the host/port languages hold.
      pragma Assert (V.Colon in S'Range);
      --  S'First = 1 (the Pre), so the literal-1 slice IS the
      --  contract's term — same-bounds, no slide (probe-proven
      --  transferable shape).
      declare
         Host : constant String := S (1 .. V.Colon - 1);
         P4   : constant Omnid.Net.Ipv4_Result :=
                  Omnid.Net.Parse_Ipv4 (S (1 .. V.Colon - 1));
      begin
         if P4.Ok then
            return (Ok       => True,
                    Kind     => Host_Ip4,
                    Name_Len => 0,
                    Port     => V.Port,
                    Addr     => P4.Value,
                    Name     => "");
         else
            pragma Assert (Host'Length in 1 .. Max_Hostname);
            pragma Assert (Omnid.Valid.Valid_Hostname (S (1 .. V.Colon - 1)));
            pragma Assert (not P4.Ok);
            pragma Assert (Host = S (1 .. V.Colon - 1));
            pragma Assert (Omnid.Valid.Valid_Hostname (Host));
            return (Ok       => True,
                    Kind     => Host_Name,
                    Name_Len => Host'Length,
                    Port     => V.Port,
                    Addr     => 0,
                    Name     => Host);
         end if;
      end;
   end Parse_Endpoint;

   ---------------------
   -- Image_Endpoint --
   ---------------------

   function Image_Endpoint (E : Endpoint_Result) return Key_Result is
   begin
      if E.Kind = Host_Ip4 then
         declare
            T1 : constant String := Image_Ipv4 (E.Addr) & ":";
            S  : constant String := T1 & Image_Port (E.Port);
            Q  : constant Natural := Image_Ipv4 (E.Addr)'Last + 1;
         begin
            --  All facts live AT THE CALL TERMS (GNATprove 13.2 has
            --  no call-congruence: never alias them to intermediate
            --  constants).
            pragma Assert (Image_Ipv4 (E.Addr)'First = 1);
            pragma Assert
              (Image_Ipv4 (E.Addr)'Last <= Max_Ipv4_Image);
            pragma Assert (Image_Port (E.Port)'First = 1);
            pragma Assert
              (Image_Port (E.Port)'Last <= Max_Port_Image);
            pragma Assert (T1'First = 1 and then T1'Last = Q);
            pragma Assert (S'First = 1);
            pragma Assert
              (S'Last = T1'Last + Image_Port (E.Port)'Last);
            pragma Assert (S'Last <= Max_Endpoint_Key);
            pragma Assert (Q - 1 = Image_Ipv4 (E.Addr)'Last);
            --  slice facts (component form; the array-equality
            --  spelling stalls in this VC)
            pragma Assert (S (Q) = ':');
            pragma Assert
              (S'Last - Q = Image_Port (E.Port)'Last);
            --  COMPONENT bridges from the concat chains
            pragma Assert
              (for all K in Image_Ipv4 (E.Addr)'Range =>
                 S (K) = Image_Ipv4 (E.Addr) (K));
            pragma Assert
              (for all K in Image_Port (E.Port)'Range =>
                 S (Q + K) = Image_Port (E.Port) (K));
            --  colon uniqueness
            pragma Assert
              (for all K in S'Range =>
                 (if S (K) = ':' then K = Q));
            --  the accept language at the seam, via the CONCRETE dot
            --  positions (explicit-witness discipline; Image_Ipv4's
            --  Post exposes the layout at exactly these positions)
            pragma Assert
              (Omnid.Net.Quad_Layout
                 (S (1 .. Q - 1),
                  Image_Ipv4_Dot1 (E.Addr),
                  Image_Ipv4_Dot2 (E.Addr),
                  Image_Ipv4_Dot3 (E.Addr)));
            pragma Assert
              (Omnid.Net.Quad_Fields_Ok
                 (S (1 .. Q - 1),
                  Image_Ipv4_Dot1 (E.Addr),
                  Image_Ipv4_Dot2 (E.Addr),
                  Image_Ipv4_Dot3 (E.Addr), Q - 1));
            pragma Assert
              (Omnid.Net.Quad_At
                 (S (1 .. Q - 1),
                  Image_Ipv4_Dot1 (E.Addr),
                  Image_Ipv4_Dot2 (E.Addr),
                  Image_Ipv4_Dot3 (E.Addr), Q - 1)
               = E.Addr);
            pragma Assert (Omnid.Net.Parse_Ipv4 (S (1 .. Q - 1)).Ok);
            pragma Assert
              (Omnid.Net.Parse_Ipv4 (S (1 .. Q - 1)).Value = E.Addr);
            --  the port tail's grammar and value, via the
            --  small-context lemma (call-term actuals)
            Lemma_Port_Tail_Facts
              (S, Q, Image_Port (E.Port), E.Port);
            pragma Assert
              (Omnid.Valid.Port_Layout (S (Q + 1 .. S'Last)));
            --  the reject direction of Valid's Post is vacuous at
            --  the only colon; the accept direction pins the
            --  witness to Q
            pragma Assert (Omnid.Valid.Parse_Endpoint (S).Ok);
            pragma Assert (Omnid.Valid.Parse_Endpoint (S).Colon = Q);
            pragma Assert
              (Omnid.Valid.Parse_Endpoint (S).Port = E.Port);
            --  the typed round trip (all conjuncts at literal-1
            --  terms, matching the Model Post's spelling)
            pragma Assert (Parse_Endpoint (S).Ok);
            pragma Assert (Parse_Endpoint (S).Kind = Host_Ip4);
            pragma Assert (Parse_Endpoint (S).Addr = E.Addr);
            pragma Assert (Parse_Endpoint (S).Port = E.Port);
            pragma Assert (Parse_Endpoint (S).Name_Len = 0);
            pragma Assert (Parse_Endpoint (S) = E);
            --  the per-position output formula (the new Post
            --  conjuncts) and the exact length
            pragma Assert
              (Endpoint_Host_Last (E) = Image_Ipv4 (E.Addr)'Last);
            pragma Assert
              (for all J in 1 .. S'Last =>
                 S (J)
                 = (if J = Q then ':'
                    elsif J <= Q - 1
                    then Image_Ipv4_Char (E.Addr, J)
                    else Image_Port_Char
                           (E.Port, Image_Port (E.Port)'Last, J - Q)));
            pragma Assert
              (S'Last
                 = Endpoint_Host_Last (E) + 1
                   + Image_Port (E.Port)'Last);
            return (Ok => True, Len => S'Last, Text => S);
         end;
      else
         declare
            T1 : constant String := E.Name & ":";
            S  : constant String := T1 & Image_Port (E.Port);
            Q  : constant Natural := E.Name'Last + 1;
         begin
            pragma Assert (E.Name'First = 1);
            pragma Assert (E.Name'Last <= Max_Hostname);
            pragma Assert (Image_Port (E.Port)'First = 1);
            pragma Assert
              (Image_Port (E.Port)'Last <= Max_Port_Image);
            pragma Assert (T1'First = 1 and then T1'Last = Q);
            pragma Assert (S'First = 1);
            pragma Assert
              (S'Last = T1'Last + Image_Port (E.Port)'Last);
            pragma Assert (S'Last <= Max_Endpoint_Key);
            pragma Assert (Q - 1 = E.Name'Last);
            pragma Assert (S (Q) = ':');
            pragma Assert
              (S'Last - Q = Image_Port (E.Port)'Last);
            --  COMPONENT bridges
            pragma Assert
              (for all K in E.Name'Range => S (K) = E.Name (K));
            pragma Assert
              (for all K in Image_Port (E.Port)'Range =>
                 S (Q + K) = Image_Port (E.Port) (K));
            --  a hostname contains no ':'
            pragma Assert
              (for all K in E.Name'Range => E.Name (K) /= ':');
            pragma Assert
              (for all K in S'Range =>
                 (if S (K) = ':' then K = Q));
            --  hostname accept, ip-negation, and port tail via the
            --  small-context lemmas (E.Name and the port image call
            --  term as actuals)
            Lemma_Hostname_At_Slice (S, Q, E.Name);
            pragma Assert
              (Omnid.Valid.Valid_Hostname (S (1 .. Q - 1)));
            Lemma_Not_Ip4_At_Slice (S, Q, E.Name);
            pragma Assert
              (not Omnid.Net.Parse_Ipv4 (S (1 .. Q - 1)).Ok);
            Lemma_Port_Tail_Facts
              (S, Q, Image_Port (E.Port), E.Port);
            pragma Assert
              (Omnid.Valid.Port_Layout (S (Q + 1 .. S'Last)));
            pragma Assert (Omnid.Valid.Parse_Endpoint (S).Ok);
            pragma Assert (Omnid.Valid.Parse_Endpoint (S).Colon = Q);
            pragma Assert
              (Omnid.Valid.Parse_Endpoint (S).Port = E.Port);
            --  the typed round trip
            pragma Assert (Parse_Endpoint (S).Ok);
            pragma Assert (Parse_Endpoint (S).Kind = Host_Name);
            pragma Assert (Parse_Endpoint (S).Name = E.Name);
            pragma Assert
              (Parse_Endpoint (S).Name_Len = E.Name_Len);
            pragma Assert (Parse_Endpoint (S).Addr = 0);
            pragma Assert (Parse_Endpoint (S).Port = E.Port);
            pragma Assert (Parse_Endpoint (S) = E);
            --  the per-position output formula (the new Post
            --  conjuncts) and the exact length
            pragma Assert (Endpoint_Host_Last (E) = E.Name_Len);
            pragma Assert
              (for all J in 1 .. S'Last =>
                 S (J)
                 = (if J = Q then ':'
                    elsif J <= Q - 1
                    then E.Name (J)
                    else Image_Port_Char
                           (E.Port, Image_Port (E.Port)'Last, J - Q)));
            pragma Assert
              (S'Last
                 = Endpoint_Host_Last (E) + 1
                   + Image_Port (E.Port)'Last);
            return (Ok => True, Len => S'Last, Text => S);
         end;
      end if;
   end Image_Endpoint;

   -----------------------
   -- Normalize_Endpoint --
   -----------------------

   function Normalize_Endpoint (S : String) return Key_Result is
      V : constant Omnid.Valid.Endpoint_Result :=
            Omnid.Valid.Parse_Endpoint (S);
   begin
      if not V.Ok then
         return (Ok => False, Len => 0);
      end if;
      declare
         E   : constant Endpoint_Result := Parse_Endpoint (S);
         Img : constant Key_Result := Image_Endpoint (E);
      begin
         pragma Assert (E.Ok);
         pragma Assert (Img = Image_Endpoint (Parse_Endpoint (S)));
         return Img;
      end;
   end Normalize_Endpoint;

   ------------------------------------------
   -- Lemma_Normalize_Idempotent_Endpoint --
   ------------------------------------------

   procedure Lemma_Normalize_Idempotent_Endpoint (S : String) is
      R : constant Key_Result := Normalize_Endpoint (S);
   begin
      if not R.Ok then
         return;
      end if;
      pragma Assert
        (R.Text'First = 1 and then R.Text'Last = R.Len);
      --  the canonical key re-parses to the same typed value ...
      pragma Assert (Parse_Endpoint (R.Text).Ok);
      pragma Assert
        (Parse_Endpoint (R.Text) = Parse_Endpoint (S));
      pragma Assert (Omnid.Valid.Parse_Endpoint (R.Text).Ok);
      --  ... so the second normalization is the identity.
      --  per-position text formulas of the SAME typed value (no
      --  call-congruence exists; the formulas are keyed on the
      --  components of the record-equal parses)
      pragma Assert (Normalize_Endpoint (R.Text).Ok);
      pragma Assert
        (Endpoint_Host_Last (Parse_Endpoint (R.Text))
           = Endpoint_Host_Last (Parse_Endpoint (S)));
      pragma Assert
        (for all J in 1 .. Normalize_Endpoint (R.Text).Len =>
           Normalize_Endpoint (R.Text).Text (J)
             = (if J = Endpoint_Host_Last (Parse_Endpoint (S)) + 1
                then ':'
                elsif J <= Endpoint_Host_Last (Parse_Endpoint (S))
                then (case Parse_Endpoint (S).Kind is
                         when Host_Ip4 =>
                           Image_Ipv4_Char
                             (Parse_Endpoint (S).Addr, J),
                         when Host_Name =>
                           Parse_Endpoint (S).Name (J))
                else Image_Port_Char
                       (Parse_Endpoint (S).Port,
                        Image_Port (Parse_Endpoint (S).Port)'Last,
                        J
                        - (Endpoint_Host_Last
                             (Parse_Endpoint (S))
                           + 1))));
      pragma Assert
        (Normalize_Endpoint (R.Text).Len
           = Image_Endpoint (Parse_Endpoint (S)).Len);
      pragma Assert
        (Normalize_Endpoint (R.Text).Text
           = Image_Endpoint (Parse_Endpoint (S)).Text);
      pragma Assert (Normalize_Endpoint (R.Text).Text = R.Text);
      pragma Assert
        (Normalize_Endpoint (R.Text).Len
           = Image_Endpoint (Parse_Endpoint (R.Text)).Len);
      pragma Assert
        (Normalize_Endpoint (R.Text).Len
           = Image_Endpoint (Parse_Endpoint (S)).Len);
      pragma Assert (Normalize_Endpoint (R.Text).Len = R.Len);
      pragma Assert (Normalize_Endpoint (R.Text) = R);
   end Lemma_Normalize_Idempotent_Endpoint;

end Omnid.Model;
