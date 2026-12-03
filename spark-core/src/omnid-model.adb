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
         --  the layout witness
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
         --  parse via its own (flat, concrete) layout facts
         pragma Assert (S (1 .. Q - 1) = T6);
         pragma Assert (T6 (P1) = '.' and then T6 (P2) = '.'
                        and then T6 (P3) = '.');
         pragma Assert (T6 (1 .. P1 - 1) = FA);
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

end Omnid.Model;
