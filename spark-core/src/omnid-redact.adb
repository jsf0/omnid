package body Omnid.Redact with SPARK_Mode is

   LF_String : constant String := (1 => ASCII.LF);

   --------------------
   -- First_Non_Delim --
   --------------------

   function First_Non_Delim (S : String; From : Natural) return Natural is
      J : Natural := From;
   begin
      while J <= S'Last and then Is_Delim (S (J)) loop
         pragma Loop_Invariant (J >= From and then J <= S'Last + 1);
         pragma Loop_Invariant
           (for all K in From .. J - 1 => Is_Delim (S (K)));
         J := J + 1;
      end loop;
      if J <= S'Last then
         return J;
      else
         return S'Last + 1;
      end if;
   end First_Non_Delim;

   function Hex_Val (C : Character) return Integer is
     (case C is
        when '0' .. '9' => Character'Pos (C) - Character'Pos ('0'),
        when 'a' .. 'f' => Character'Pos (C) - Character'Pos ('a') + 10,
        when 'A' .. 'F' => Character'Pos (C) - Character'Pos ('A') + 10,
        when others => -1);

   --  Compare a key token with its semantic ASCII spelling.  E is the
   --  closing quote/delimiter position (not part of the token).  Basic
   --  quoted TOML keys may encode any expected byte as \uXXXX or
   --  \UXXXXXXXX; compare hexadecimal digits to the expected code point
   --  rather than accumulating an attacker-sized integer.
   function Decoded_Key_Is
     (L : String; K, E : Natural; Decode : Boolean; Expected : String)
      return Boolean
   with Pre =>
     L'First >= 1
     and then L'Last <= Max_Input
     and then K >= L'First
     and then K <= E
     and then E <= L'Last + 1
     and then Expected'First = 1
     and then Expected'Length >= 1
     and then Expected'Length <= 13
   is
      I : Natural := K;
      J : Natural := 1;
   begin
      while I < E loop
         pragma Loop_Invariant (I >= K and then I <= E);
         pragma Loop_Invariant (J >= 1 and then J <= Expected'Length + 1);
         if J > Expected'Length then
            return False;
         end if;
         if Decode and then L (I) = '\' then
            if I + 1 >= E then
               return False;
            end if;
            declare
               Nibbles : constant Natural :=
                 (case L (I + 1) is
                     when 'u' => 4,
                     when 'U' => 8,
                     when others => 0);
               Wanted : constant Natural :=
                 Character'Pos (Expected (Expected'First + J - 1));
            begin
               if Nibbles = 0 or else I + 2 + Nibbles > E then
                  return False;
               end if;
               for H in 0 .. Nibbles - 1 loop
                  declare
                     Shift : constant Natural := 4 * (Nibbles - 1 - H);
                     Nibble : constant Natural :=
                       (Wanted / 2 ** Shift) mod 16;
                  begin
                     if Hex_Val (L (I + 2 + H)) /= Integer (Nibble) then
                        return False;
                     end if;
                  end;
               end loop;
               I := I + 2 + Nibbles;
            end;
         else
            if L (I) /= Expected (Expected'First + J - 1) then
               return False;
            end if;
            I := I + 1;
         end if;
         J := J + 1;
      end loop;
      return J = Expected'Length + 1;
   end Decoded_Key_Is;

   --------------
   -- Is_Secret --
   --------------

   function Is_Secret (L : String) return Boolean is
      C : constant Natural := First_Non_Delim (L, L'First);
      E : Natural;
   begin
      if C > L'Last then
         return False;
      end if;
      declare
         Quoted : constant Boolean := L (C) = '"' or else L (C) = ''';
         Quote  : constant Character := (if Quoted then L (C) else ASCII.NUL);
         K      : constant Natural := (if Quoted then C + 1 else C);
      begin
         --  v2.0 (L3): the key token runs to the first space/tab/'='.
         --  Quoted TOML keys instead run to their required closing quote;
         --  only horizontal whitespace may follow it before '='.
         E := K;
         while E <= L'Last
           and then L (E) /= ' '
           and then L (E) /= ASCII.HT
           and then L (E) /= '='
           and then (not Quoted or else L (E) /= Quote)
         loop
            pragma Loop_Invariant (E >= K and then E <= L'Last + 1);
            E := E + 1;
         end loop;

         if Quoted then
            if E > L'Last or else L (E) /= Quote then
               return False;
            end if;
            declare
               J : Natural := E + 1;
            begin
               while J <= L'Last
                 and then (L (J) = ' ' or else L (J) = ASCII.HT)
               loop
                  pragma Loop_Invariant (J >= E + 1 and then J <= L'Last + 1);
                  J := J + 1;
               end loop;
               if J > L'Last or else L (J) /= '=' then
                  return False;
               end if;
            end;
         end if;

         --  Exact decoded token match against the three secret key names.
         return Decoded_Key_Is
           (L, K, E, Quoted and then Quote = '"', "private_key")
           or else Decoded_Key_Is
             (L, K, E, Quoted and then Quote = '"', "preshared_key")
           or else Decoded_Key_Is
             (L, K, E, Quoted and then Quote = '"', "wpakey");
      end;
   end Is_Secret;

   ------------
   -- Eq_Pos --
   ------------

   function Eq_Pos (L : String) return Natural is
      J : Natural := L'First;
   begin
      while J <= L'Last and then L (J) /= '=' loop
         pragma Loop_Invariant (J >= L'First and then J <= L'Last + 1);
         pragma Loop_Invariant
           (for all K in L'First .. J - 1 => L (K) /= '=');
         J := J + 1;
      end loop;
      if J <= L'Last then
         return J;
      else
         return 0;
      end if;
   end Eq_Pos;

   -----------------
   -- Redact_Line --
   -----------------

   function Redact_Line (L : String) return String is
      E : constant Natural := Eq_Pos (L);
   begin
      if Is_Secret (L) and then E > 0 then
         return L (L'First .. E) & Redaction_Suffix;
      else
         return L;
      end if;
   end Redact_Line;

   ---------
   -- Put --
   ---------

   --  Append S at position P of B; Fits says whether it fit.  On
   --  overflow P (and the caller's progress state) is left untouched.
   procedure Put
     (B    : in out String;
      P    : in out Natural;
      S    : String;
      Fits : out Boolean)
   with
     Pre  => B'First >= 1
             and then B'Last <= Max_Input
             and then B'Last >= B'First - 1
             and then P >= B'First
             and then P <= B'Last + 1
             and then S'Length <= Max_Input + 16,
     Post =>
       Fits = (P'Old + S'Length <= B'Last + 1)
       and then P = (if Fits then P'Old + S'Length else P'Old)
       and then P <= B'Last + 1
       and then
       (if Fits and then S'Length > 0
        then B (P'Old .. P'Old + S'Length - 1) = S);

   procedure Put
     (B    : in out String;
      P    : in out Natural;
      S    : String;
      Fits : out Boolean)
   is
   begin
      if P + S'Length <= B'Last + 1 then
         Fits := True;
         if S'Length > 0 then
            B (P .. P + S'Length - 1) := S;
         end if;
         P := P + S'Length;
      else
         Fits := False;
      end if;
   end Put;

   ----------------
   -- Redact_Text --
   ----------------

   procedure Redact_Text
     (Input   : String;
      Output  : in out String;
      Out_Len : out Natural;
      Status  : out Status_Kind)
   is
      I        : Natural := 1;          --  next input char to read
      P        : Natural := 1;          --  next output slot to write
      L_Count  : Natural := 0;          --  lines processed
      Overflow : Boolean := False;
      E        : Natural;               --  scan cursor
      Line_Last : Natural;              --  last char of current line
      Fits     : Boolean;
      Cap      : constant Integer := Output'Last;
   begin
      --  Rust text.lines(): iterate LF-terminated segments (final
      --  segment optional), strip one trailing CR, emit line + LF.
      while I <= Input'Last loop
         pragma Loop_Invariant (I >= 1 and then I <= Input'Last);
         pragma Loop_Invariant (P >= 1 and then P <= Cap + 1);
         pragma Loop_Invariant
           (P <= (I - 1) + 14 * L_Count + 1);
         pragma Loop_Invariant
           (L_Count <= (I - 1) + 1);

         --  E := index of the LF ending this line, or Input'Last + 1.
         E := I;
         while E <= Input'Last and then Input (E) /= ASCII.LF loop
            pragma Loop_Invariant (E >= I and then E <= Input'Last + 1);
            pragma Loop_Invariant
              (for all J in I .. E - 1 => Input (J) /= ASCII.LF);
            E := E + 1;
         end loop;

         --  Line content is Input (I .. Line_Last), one CR stripped.
         Line_Last := E - 1;
         if Line_Last >= I and then Input (Line_Last) = ASCII.CR then
            Line_Last := Line_Last - 1;
         end if;

         if Line_Last >= I then
            pragma Assert (Line_Last <= Input'Last);
            --  Note: the redacted line is created fresh here; declaring
            --  it as a `String := ""` variable would fix its actual
            --  subtype to a null string (a real Constraint_Error bug
            --  GNATprove caught in the previous draft).
            declare
               Line : constant String := Input (I .. Line_Last);
               RL   : constant String := Redact_Line (Line);
            begin
               --  Bridge for the capacity invariant (bisection asserts:
               --  pin each Post conjunct explicitly, then combine).
               pragma Assert (Line'Length = Line_Last - I + 1);
               if not Is_Secret (Line) or else Eq_Pos (Line) = 0 then
                  pragma Assert (RL'Length = Line'Length);
               else
                  pragma Assert (Eq_Pos (Line) <= Line'Last);
                  pragma Assert
                    (RL'Length
                       = (Eq_Pos (Line) - Line'First + 1)
                           + Redaction_Suffix'Length);
               end if;
               pragma Assert
                 (RL'Length <= Line'Length + Redaction_Suffix'Length);
               Put (Output, P, RL, Fits);
               Overflow := Overflow or not Fits;
            end;
         else
            null;  --  empty line, nothing to copy
         end if;
         Put (Output, P, LF_String, Fits);
         Overflow := Overflow or not Fits;

         L_Count := L_Count + 1;
         exit when Overflow;

         --  Consume the LF (or stop at EOF).
         if E <= Input'Last then
            I := E + 1;
         else
            I := E;
         end if;
      end loop;

      if Overflow then
         Out_Len := 0;
         Status  := Status_Overflow;
      else
         Out_Len := P - 1;
         Status  := Status_OK;
      end if;
   end Redact_Text;

end Omnid.Redact;
