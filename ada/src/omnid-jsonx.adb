with Ada.Strings.Unbounded;
with Ada.Unchecked_Deallocation;
with Interfaces;
with Omnid.Boundary.Text;

package body Omnid.Jsonx is

   function Jstr (S : String) return String is
      Acc : US.Unbounded_String;
   begin
      US.Append (Acc, """");
      for I in S'Range loop
         declare
            C : constant Character := S (I);
         begin
            case C is
               when '"' =>
                  US.Append (Acc, '\');
                  US.Append (Acc, '"');   --  backslash + quote
               when ASCII.SO =>
                  US.Append (Acc, "\b");
               when ASCII.FF =>
                  US.Append (Acc, "\f");
               when ASCII.LF =>
                  US.Append (Acc, "\n");
               when ASCII.CR =>
                  US.Append (Acc, "\r");
               when ASCII.HT =>
                  US.Append (Acc, "\t");
               when '\' =>
                  US.Append (Acc, '\');
                  US.Append (Acc, '\');
               when others =>
                  if Character'Pos (C) < 16#20# then
                     US.Append (Acc,
                       "\u00" & Hex2 (Character'Pos (C)));
                  else
                     US.Append (Acc, (1 => C));
                  end if;
            end case;
         end;
      end loop;
      US.Append (Acc, """");
      return US.To_String (Acc);
   end Jstr;

   function Hex2 (V : Natural) return String is
      Hex : constant String := "0123456789abcdef";
   begin
      return (1 => Hex (V / 16 + 1), 2 => Hex (V mod 16 + 1));
   end Hex2;

   ----------------------------------------------------------------
   --  the value model: constructors
   ----------------------------------------------------------------
   function Jnullv return Json_Value is
     (Kind => J_Null);

   function Jboolv (B : Boolean) return Json_Value is
     (Kind => J_Bool, B => B);

   function Jintv (N : Interfaces.Unsigned_64) return Json_Value is
     (Kind => J_Int, N => N);

   function Jsintv (N : Interfaces.Integer_64) return Json_Value is
     (Kind => J_Sint, SN => N);

   function Jstrv (S : String) return Json_Value is
     (Kind => J_Str, S => US.To_Unbounded_String (S));

   function Jfloat_Img (Img : String) return Json_Value is
     (Kind => J_Float, Img => US.To_Unbounded_String (Img));

   function Jarrv return Json_Value is
     (Kind => J_Arr, A => <>);

   function Jobjv return Json_Value is
     (Kind => J_Obj, O => <>);

   procedure Append (A : in out Json_Value; V : Json_Value) is
   begin
      if A.Kind = J_Arr then
         declare
            Ref : constant Json_Ref := new Json_Value'(V);
         begin
            Json_Vectors.Append (A.A, Ref);
         end;
      end if;
   end Append;

   procedure Set (O : in out Json_Value; Key : String;
                 V : Json_Value)
   is
      procedure Release is new Ada.Unchecked_Deallocation
        (Json_Value, Json_Ref);
   begin
      if O.Kind = J_Obj then
         declare
            Ref : constant Json_Ref := new Json_Value'(V);
         begin
            if Json_Object_Maps.Contains (O.O, Key) then
               declare
                  Old : Json_Ref := Json_Object_Maps.Element (O.O, Key);
               begin
                  Free_Json (Old.all);
                  Release (Old);
               end;
            end if;
            Json_Object_Maps.Include (O.O, Key, Ref);
         end;
      end if;
   end Set;

   ----------------------------------------------------------------
   --  renderers
   ----------------------------------------------------------------
   --  a member's flat text (compact form); strings through Jstr
   function Compact_One (V : Json_Value) return String;

   function U64_Img (N : Interfaces.Unsigned_64) return String is
      use type Interfaces.Unsigned_64;
      Buf : String (1 .. 24);
      Pos : Natural := 0;
      X   : Interfaces.Unsigned_64 := N;
   begin
      if X = 0 then
         return "0";
      end if;
      while X > 0 loop
         Pos := Pos + 1;
         Buf (Pos) :=
           Character'Val (48 + Natural (X mod 10));
         X := X / 10;
      end loop;
      return Buf (1 .. Pos);
   end U64_Img;

   function Rev (S : String) return String is
      R : String (S'Range);
   begin
      for I in S'Range loop
         R (S'Last - (I - S'First)) := S (I);
      end loop;
      return R;
   end Rev;

   function Compact_One (V : Json_Value) return String is
      Acc  : US.Unbounded_String;
      C, N : Json_Object_Maps.Cursor;
      use type Json_Object_Maps.Cursor;
      I    : Natural := 0;
      VC   : Json_Vectors.Cursor;
      use type Json_Vectors.Cursor;
   begin
      case V.Kind is
         when J_Null =>
            return "null";
         when J_Bool =>
            if V.B then
               return "true";
            else
               return "false";
            end if;
         when J_Int =>
            return Rev (U64_Img (V.N));
         when J_Sint =>
            declare
               S : constant String := Interfaces.Integer_64'Image (V.SN);
            begin
               if S (S'First) = ' ' then
                  return S (S'First + 1 .. S'Last);
               end if;
               return S;
            end;
         when J_Float =>
            return US.To_String (V.Img);
         when J_Str =>
            return Jstr (US.To_String (V.S));
         when J_Arr =>
            US.Append (Acc, "[");
            VC := Json_Vectors.First (V.A);
            while VC /= Json_Vectors.No_Element loop
               US.Append (Acc,
                 Compact_One (Json_Vectors.Element (VC).all));
               if Json_Vectors.Has_Element
                    (Json_Vectors.Next (VC))
               then
                  US.Append (Acc, ",");
               end if;
               VC := Json_Vectors.Next (VC);
            end loop;
            US.Append (Acc, "]");
            return US.To_String (Acc);
         when J_Obj =>
            US.Append (Acc, "{");
            C := Json_Object_Maps.First (V.O);
            while C /= Json_Object_Maps.No_Element loop
               N := Json_Object_Maps.Next (C);
               I := I + 1;
               US.Append (Acc,
                 Jstr (Json_Object_Maps.Key (C)) & ":"
                 & Compact_One
                     (Json_Object_Maps.Element (C).all));
               if N /= Json_Object_Maps.No_Element then
                  US.Append (Acc, ",");
               end if;
               C := N;
            end loop;
            US.Append (Acc, "}");
            return US.To_String (Acc);
      end case;
   end Compact_One;

   function To_Compact (V : Json_Value) return String is
   begin
      return Compact_One (V);
   end To_Compact;

   --  pretty: 2-space indent, one member per line; empty
   --  containers collapse ({}/[]) exactly like serde_json
   procedure Pretty_One (V : Json_Value; Ind : Natural;
                         Acc : in out US.Unbounded_String);

   procedure Indent (Acc : in out US.Unbounded_String;
                     N : Natural) is
   begin
      for I in 1 .. N loop
         US.Append (Acc, "  ");
      end loop;
   end Indent;

   procedure Pretty_One (V : Json_Value; Ind : Natural;
                         Acc : in out US.Unbounded_String) is
      C, N : Json_Object_Maps.Cursor;
      use type Json_Object_Maps.Cursor;
      VC, VN : Json_Vectors.Cursor;
      use type Json_Vectors.Cursor;
   begin
      case V.Kind is
         when J_Null | J_Bool | J_Int | J_Sint | J_Float | J_Str =>
            US.Append (Acc, Compact_One (V));
         when J_Arr =>
            if Json_Vectors.Is_Empty (V.A) then
               US.Append (Acc, "[]");
               return;
            end if;
            US.Append (Acc, "[");
            VC := Json_Vectors.First (V.A);
            while VC /= Json_Vectors.No_Element loop
               VN := Json_Vectors.Next (VC);
               US.Append (Acc, ASCII.LF);
               Indent (Acc, Ind + 1);
               Pretty_One (Json_Vectors.Element (VC).all,
                           Ind + 1, Acc);
               if VN /= Json_Vectors.No_Element then
                  US.Append (Acc, ",");
               end if;
               VC := VN;
            end loop;
            US.Append (Acc, ASCII.LF);
            Indent (Acc, Ind);
            US.Append (Acc, "]");
         when J_Obj =>
            if Json_Object_Maps.Is_Empty (V.O) then
               US.Append (Acc, "{}");
               return;
            end if;
            US.Append (Acc, "{");
            C := Json_Object_Maps.First (V.O);
            while C /= Json_Object_Maps.No_Element loop
               N := Json_Object_Maps.Next (C);
               US.Append (Acc, ASCII.LF);
               Indent (Acc, Ind + 1);
               US.Append (Acc, Jstr (Json_Object_Maps.Key (C)));
               US.Append (Acc, ": ");
               Pretty_One (Json_Object_Maps.Element (C).all,
                           Ind + 1, Acc);
               if N /= Json_Object_Maps.No_Element then
                  US.Append (Acc, ",");
               end if;
               C := N;
            end loop;
            US.Append (Acc, ASCII.LF);
            Indent (Acc, Ind);
            US.Append (Acc, "}");
      end case;
   end Pretty_One;

   function To_Pretty (V : Json_Value) return String is
      Acc : US.Unbounded_String;
   begin
      Pretty_One (V, 0, Acc);
      return US.To_String (Acc);
   end To_Pretty;

   ----------------------------------------------------------------
   --  Parse
   ----------------------------------------------------------------
   type Json_String_Ref is access all String;

   type P_State is record
      S     : Json_String_Ref := null;  -- one heap-owned input copy
      Pos   : Natural := 0;              -- cursor (1-based index)
      Nodes : Natural := 0;              -- aggregate structure budget
      Bad   : Boolean := False;
   end record;

   procedure Skip_WS (P : in out P_State) is
      T : String renames P.S.all;
   begin
      while P.Pos < T'Last
        and then (T (P.Pos + 1) = ' '
                  or else T (P.Pos + 1) = ASCII.HT
                  or else T (P.Pos + 1) = ASCII.LF
                  or else T (P.Pos + 1) = ASCII.CR)
      loop
         P.Pos := P.Pos + 1;
      end loop;
   end Skip_WS;

   function Parse_One (P : in out P_State; Depth : Natural) return Json_Value;

   function Hex4 (P : in out P_State) return Natural is
      T : String renames P.S.all;
      V : Natural := 0;
   begin
      if P.Pos + 4 > T'Last then
         P.Bad := True;
         return 0;
      end if;
      for I in 1 .. 4 loop
         declare
            C : constant Character := T (P.Pos + I);
            D : Natural;
         begin
            case C is
               when '0' .. '9' =>
                  D := Character'Pos (C) - 48;
               when 'a' .. 'f' =>
                  D := Character'Pos (C) - 87;
               when 'A' .. 'F' =>
                  D := Character'Pos (C) - 55;
               when others =>
                  P.Bad := True;
                  return 0;
            end case;
            V := V * 16 + D;
         end;
      end loop;
      P.Pos := P.Pos + 4;
      return V;
   end Hex4;

   function Parse_String_Body (P : in out P_State)
     return US.Unbounded_String is
      T : String renames P.S.all;
      Acc : US.Unbounded_String;

      procedure Append_Utf8
        (Acc : in out US.Unbounded_String; V : Natural)
      is
      begin
         if V <= 16#7F# then
            US.Append (Acc, Character'Val (V));
         elsif V <= 16#7FF# then
            US.Append (Acc, Character'Val (16#C0# + V / 64));
            US.Append (Acc, Character'Val (16#80# + (V mod 64)));
         elsif V <= 16#FFFF# then
            US.Append (Acc, Character'Val (16#E0# + V / 4096));
            US.Append (Acc, Character'Val
              (16#80# + ((V / 64) mod 64)));
            US.Append (Acc, Character'Val (16#80# + (V mod 64)));
         else
            US.Append (Acc, Character'Val (16#F0# + V / 16#40000#));
            US.Append (Acc, Character'Val
              (16#80# + ((V / 16#1000#) mod 64)));
            US.Append (Acc, Character'Val
              (16#80# + ((V / 64) mod 64)));
            US.Append (Acc, Character'Val (16#80# + (V mod 64)));
         end if;
      end Append_Utf8;
   begin
      --  On entry P.Pos is immediately before the opening quote.  Thereafter
      --  it denotes the current byte: each branch consumes exactly its own
      --  character or escape and leaves P.Pos on the next unconsumed byte.
      P.Pos := P.Pos + 2;
      while P.Pos <= T'Last loop
         declare
            C : constant Character := T (P.Pos);
         begin
            if C = '"' then
               return Acc;
            elsif C = '\' then
               if P.Pos >= T'Last then
                  P.Bad := True;
                  return Acc;
               end if;
               declare
                  E : constant Character := T (P.Pos + 1);
               begin
                  case E is
                     when '"' =>
                        US.Append (Acc, '"');
                        P.Pos := P.Pos + 2;
                     when '\' =>
                        US.Append (Acc, '\');
                        P.Pos := P.Pos + 2;
                     when '/' =>
                        US.Append (Acc, '/');
                        P.Pos := P.Pos + 2;
                     when 'b' =>
                        US.Append (Acc, ASCII.BS);
                        P.Pos := P.Pos + 2;
                     when 'f' =>
                        US.Append (Acc, ASCII.FF);
                        P.Pos := P.Pos + 2;
                     when 'n' =>
                        US.Append (Acc, ASCII.LF);
                        P.Pos := P.Pos + 2;
                     when 'r' =>
                        US.Append (Acc, ASCII.CR);
                        P.Pos := P.Pos + 2;
                     when 't' =>
                        US.Append (Acc, ASCII.HT);
                        P.Pos := P.Pos + 2;
                     when 'u' =>
                        --  Hex4 expects P.Pos on the 'u' and leaves it on
                        --  the fourth hex digit.
                        P.Pos := P.Pos + 1;
                        declare
                           V : constant Natural := Hex4 (P);
                        begin
                           if P.Bad then
                              return Acc;
                           end if;
                           if V in 16#D800# .. 16#DBFF# then
                              --  A high surrogate must be immediately
                              --  followed by a complete low-surrogate escape.
                              if P.Pos + 6 > T'Last
                                or else T (P.Pos + 1) /= '\'
                                or else T (P.Pos + 2) /= 'u'
                              then
                                 P.Bad := True;
                                 return Acc;
                              end if;
                              P.Pos := P.Pos + 2;
                              declare
                                 Low : constant Natural := Hex4 (P);
                                 Codepoint : Natural;
                              begin
                                 if P.Bad
                                   or else Low not in 16#DC00# .. 16#DFFF#
                                 then
                                    P.Bad := True;
                                    return Acc;
                                 end if;
                                 Codepoint := 16#10000#
                                   + (V - 16#D800#) * 16#400#
                                   + (Low - 16#DC00#);
                                 Append_Utf8 (Acc, Codepoint);
                              end;
                           elsif V in 16#DC00# .. 16#DFFF# then
                              P.Bad := True;
                              return Acc;
                           else
                              Append_Utf8 (Acc, V);
                           end if;
                           --  Hex4 leaves P.Pos on the last digit; move to
                           --  the byte after the complete escape.
                           P.Pos := P.Pos + 1;
                        end;
                     when others =>
                        P.Bad := True;
                        return Acc;
                  end case;
               end;
            elsif Character'Pos (C) < 16#20# then
               --  JSON forbids raw control characters in strings.
               P.Bad := True;
               return Acc;
            else
               US.Append (Acc, C);
               P.Pos := P.Pos + 1;
            end if;
         end;
      end loop;
      P.Bad := True;
      return Acc;
   end Parse_String_Body;

   function Parse_Number (P : in out P_State)
     return Json_Value is
      use type Interfaces.Unsigned_64;
      use type Interfaces.Integer_64;
      T       : String renames P.S.all;
      First   : constant Natural := P.Pos + 1;
      J       : Natural := First;
      Neg     : Boolean := False;
      Is_Int  : Boolean := True;
   begin
      --  Strict JSON number grammar.  P.Pos remains on the LAST byte
      --  of the token, the cursor convention used by the other readers.
      if J <= T'Last and then T (J) = '-' then
         Neg := True;
         J := J + 1;
      end if;
      if J > T'Last or else T (J) not in '0' .. '9' then
         P.Bad := True;
         return Jnullv;
      end if;
      if T (J) = '0' then
         J := J + 1;
         if J <= T'Last and then T (J) in '0' .. '9' then
            P.Bad := True;
            return Jnullv;
         end if;
      else
         while J <= T'Last and then T (J) in '0' .. '9' loop
            J := J + 1;
         end loop;
      end if;
      if J <= T'Last and then T (J) = '.' then
         Is_Int := False;
         J := J + 1;
         if J > T'Last or else T (J) not in '0' .. '9' then
            P.Bad := True;
            return Jnullv;
         end if;
         while J <= T'Last and then T (J) in '0' .. '9' loop
            J := J + 1;
         end loop;
      end if;
      if J <= T'Last and then T (J) in 'e' | 'E' then
         Is_Int := False;
         J := J + 1;
         if J <= T'Last and then T (J) in '+' | '-' then
            J := J + 1;
         end if;
         if J > T'Last or else T (J) not in '0' .. '9' then
            P.Bad := True;
            return Jnullv;
         end if;
         while J <= T'Last and then T (J) in '0' .. '9' loop
            J := J + 1;
         end loop;
      end if;
      if J <= T'Last
        and then T (J) not in ',' | '}' | ']' | ' '
        and then T (J) /= ASCII.LF and then T (J) /= ASCII.CR
        and then T (J) /= ASCII.HT
      then
         P.Bad := True;
         return Jnullv;
      end if;
      P.Pos := J - 1;
      declare
         Txt_N : constant String := T (First .. J - 1);
      begin
         if not Is_Int then
            return Jfloat_Img (Txt_N);
         end if;
         declare
            Mag : constant String :=
              (if Neg then Txt_N (Txt_N'First + 1 .. Txt_N'Last)
               else Txt_N);
            V   : Interfaces.Unsigned_64 := 0;
         begin
            --  Never multiply before the range is known: wire input is
            --  untrusted and must not turn a large JSON integer into a
            --  Constraint_Error in a root process.
            if Mag'Length > 20
              or else (Mag'Length = 20
                       and then Mag > "18446744073709551615")
            then
               return Jfloat_Img (Txt_N);
            end if;
            for I in Mag'Range loop
               V := V * 10
                 + Interfaces.Unsigned_64
                     (Character'Pos (Mag (I)) - 48);
            end loop;
            if Neg then
               if V > 9_223_372_036_854_775_808 then
                  return Jfloat_Img (Txt_N);
               elsif V = 9_223_372_036_854_775_808 then
                  return Jsintv (Interfaces.Integer_64'First);
               else
                  return Jsintv (-Interfaces.Integer_64 (V));
               end if;
            end if;
            return Jintv (V);
         end;
      end;
   end Parse_Number;

   function Parse_Fail
     (P : in out P_State; V : in out Json_Value) return Json_Value
   is
   begin
      P.Bad := True;
      Free_Json (V);
      return Jnullv;
   end Parse_Fail;

   function Parse_One (P : in out P_State; Depth : Natural) return Json_Value is
      T : String renames P.S.all;
   begin
      Skip_WS (P);
      if P.Pos >= T'Last then
         P.Bad := True;
         return Jnullv;
      end if;
      --  N8: depth alone does not bound a wide document's heap tree. The
      --  budget includes the root and permits exactly 100,000 array members.
      if P.Nodes >= Max_Parse_Nodes then
         P.Bad := True;
         return Jnullv;
      end if;
      P.Nodes := P.Nodes + 1;
      declare
         C : constant Character := T (P.Pos + 1);
      begin
         if (C = '{' or else C = '[') and then Depth >= 64 then
            P.Bad := True;
            return Jnullv;
         end if;
         if C = '{' then
            P.Pos := P.Pos + 1;
            declare
               O : Json_Value := Jobjv;
            begin
               Skip_WS (P);
               if P.Pos < T'Last and then T (P.Pos + 1) = '}' then
                  P.Pos := P.Pos + 1;
                  return O;
               end if;
               loop
                  Skip_WS (P);
                  if P.Pos >= T'Last or else T (P.Pos + 1) /= '"' then
                     return Parse_Fail (P, O);
                  end if;
                  declare
                     K : constant US.Unbounded_String := Parse_String_Body (P);
                     V : Json_Value;
                  begin
                     if P.Bad then
                        return Parse_Fail (P, O);
                     end if;
                     Skip_WS (P);
                     if P.Pos >= T'Last or else T (P.Pos + 1) /= ':' then
                        return Parse_Fail (P, O);
                     end if;
                     P.Pos := P.Pos + 1;
                     V := Parse_One (P, Depth + 1);
                     if P.Bad then
                        Free_Json (V);
                        return Parse_Fail (P, O);
                     end if;
                     declare
                        Key : constant String := US.To_String (K);
                     begin
                        if Json_Object_Maps.Contains (O.O, Key) then
                           Free_Json (V);
                           return Parse_Fail (P, O);
                        end if;
                        Set (O, Key, V);
                     end;
                  end;
                  Skip_WS (P);
                  if P.Pos >= T'Last then
                     return Parse_Fail (P, O);
                  end if;
                  if T (P.Pos + 1) = ',' then
                     P.Pos := P.Pos + 1;
                  elsif T (P.Pos + 1) = '}' then
                     P.Pos := P.Pos + 1;
                     return O;
                  else
                     return Parse_Fail (P, O);
                  end if;
               end loop;
            end;
         elsif C = '[' then
            P.Pos := P.Pos + 1;
            declare
               A : Json_Value := Jarrv;
            begin
               Skip_WS (P);
               if P.Pos < T'Last and then T (P.Pos + 1) = ']' then
                  P.Pos := P.Pos + 1;
                  return A;
               end if;
               loop
                  declare
                     V : Json_Value := Parse_One (P, Depth + 1);
                  begin
                     if P.Bad then
                        Free_Json (V);
                        return Parse_Fail (P, A);
                     end if;
                     Append (A, V);
                  end;
                  Skip_WS (P);
                  if P.Pos >= T'Last then
                     return Parse_Fail (P, A);
                  end if;
                  if T (P.Pos + 1) = ',' then
                     P.Pos := P.Pos + 1;
                  elsif T (P.Pos + 1) = ']' then
                     P.Pos := P.Pos + 1;
                     return A;
                  else
                     return Parse_Fail (P, A);
                  end if;
               end loop;
            end;
         elsif C = '"' then
            return Jstrv (US.To_String (Parse_String_Body (P)));
         elsif C = 't' then
            if P.Pos + 4 <= T'Last
              and then T (P.Pos + 1 .. P.Pos + 4) = "true"
            then
               P.Pos := P.Pos + 4;
               return Jboolv (True);
            end if;
            P.Bad := True;
            return Jnullv;
         elsif C = 'f' then
            if P.Pos + 5 <= T'Last
              and then T (P.Pos + 1 .. P.Pos + 5) = "false"
            then
               P.Pos := P.Pos + 5;
               return Jboolv (False);
            end if;
            P.Bad := True;
            return Jnullv;
         elsif C = 'n' then
            if P.Pos + 4 <= T'Last
              and then T (P.Pos + 1 .. P.Pos + 4) = "null"
            then
               P.Pos := P.Pos + 4;
               return Jnullv;
            end if;
            P.Bad := True;
            return Jnullv;
         elsif C = '-' or else C in '0' .. '9' then
            return Parse_Number (P);
         else
            P.Bad := True;
            return Jnullv;
         end if;
      end;
   end Parse_One;

   function Parse_Ok (S : String) return Parse_Result is
      procedure Free_Text is new Ada.Unchecked_Deallocation
        (String, Json_String_Ref);
      P : P_State;
   begin
      --  JSON text is UTF-8.  Validate the original bytes once, before the
      --  input copy, so malformed raw sequences cannot be hidden by escapes.
      if not Omnid.Boundary.Text.Valid_Utf8 (S) then
         return (Ok => False, Value => Jnullv);
      end if;
      --  Exactly one 1-based input copy; every reader renames this string
      --  rather than copying the whole document at each token.
      P.S := new String(1 .. S'Length);
      P.S.all := S;
      P.Pos := 0;
      declare
         V : Json_Value := Parse_One (P, 0);
      begin
         if P.Bad then
            Free_Json (V);
            Free_Text (P.S);
            return (Ok => False, Value => Jnullv);
         end if;
         Skip_WS (P);
         if P.Pos < P.S.all'Length then
            Free_Json (V);
            Free_Text (P.S);
            return (Ok => False, Value => Jnullv);
         end if;
         Free_Text (P.S);
         return (Ok => True, Value => V);
      exception
         when others =>
            Free_Json (V);
            Free_Text (P.S);
            raise;
      end;
   end Parse_Ok;

   function Parse (S : String) return Json_Value is
      R : constant Parse_Result := Parse_Ok (S);
   begin
      if R.Ok then
         return R.Value;
      end if;
      return Jnullv;
   end Parse;

   ----------------------------------------------------------------
   --  release
   ----------------------------------------------------------------
   procedure Free_Json (V : in out Json_Value) is
      procedure Release is new Ada.Unchecked_Deallocation
        (Json_Value, Json_Ref);
      VC : Json_Vectors.Cursor;
      C  : Json_Object_Maps.Cursor;
      R  : Json_Ref;
   begin
      case V.Kind is
         when J_Arr =>
            VC := Json_Vectors.First (V.A);
            while Json_Vectors.Has_Element (VC) loop
               R := Json_Vectors.Element (VC);
               Free_Json (R.all);
               Json_Vectors.Next (VC);
               Release (R);
            end loop;
            Json_Vectors.Clear (V.A);
         when J_Obj =>
            C := Json_Object_Maps.First (V.O);
            while Json_Object_Maps.Has_Element (C) loop
               R := Json_Object_Maps.Element (C);
               Free_Json (R.all);
               Json_Object_Maps.Next (C);
               Release (R);
            end loop;
            Json_Object_Maps.Clear (V.O);
         when others =>
            null;
      end case;
   end Free_Json;

end Omnid.Jsonx;
