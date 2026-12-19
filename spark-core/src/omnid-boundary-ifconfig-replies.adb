package body Omnid.Boundary.Ifconfig.Replies with SPARK_Mode is
   use type Interfaces.Unsigned_32;
   subtype U32 is Interfaces.Unsigned_32;
   function No_Device (Name, Diagnostic : String) return Boolean is
   begin
      if not Valid_Name (Name) then return False; end if;
      declare
         --  A short name is not necessarily low-based. Rebase before concat.
         N : constant String (1 .. Name'Length) := Name;
         Message : constant String := N & ": no such interface";
      begin
         return Diagnostic = Message & ASCII.LF or else Diagnostic = Message;
      end;
   end No_Device;

   function Space (C : Character) return Boolean is (C in ' ' | ASCII.HT | ASCII.CR);
   function Hex (C : Character) return Boolean is
     (C in '0' .. '9' | 'a' .. 'f' | 'A' .. 'F');
   function Hex_Value (C : Character) return U32 is
     (if C in '0' .. '9' then U32 (Character'Pos (C) - 48)
      elsif C in 'a' .. 'f' then U32 (Character'Pos (C) - 97 + 10)
      elsif C in 'A' .. 'F' then U32 (Character'Pos (C) - 65 + 10) else 0);

   --  A .. Z is empty at end of line. Nonempty words strictly advance P.
   procedure Word (S : String; P : in out Positive; A : out Positive; Z : out Natural)
     with Pre => S'Last in 0 .. Integer'Last - 128 and then P in S'First .. S'Last + 1,
          Post => P in P'Old .. S'Last + 1 and then A in P'Old .. P
                  and then Z = P - 1 and then (if A <= Z then P > P'Old)
   is
   begin
      while P <= S'Last and then Space (S (P)) loop
         pragma Loop_Invariant (P >= P'Loop_Entry);
         P := P + 1;
      end loop;
      A := P;
      while P <= S'Last and then not Space (S (P)) loop
         pragma Loop_Invariant (P >= A);
         P := P + 1;
      end loop;
      Z := P - 1;
   end Word;

   function Decode_Inet (Line : String) return Inet_Row is
      Bad : constant Inet_Row := (others => <>);
      R : Inet_Row := (K => Inet, others => <>);
      P : Positive;
      A : Positive;
      Z : Natural;
      Found : Boolean := False;
      Mask : U32 := 0;
   begin
      if Line'Length = 0 then return (K => Other, others => <>); end if;
      if Line'First < 1 or else Line'Last > Integer'Last - 128 then return Bad; end if;
      P := Line'First;
      Word (Line, P, A, Z);
      if Line (A .. Z) /= "inet" then return (K => Other, others => <>); end if;
      Word (Line, P, A, Z);
      if Z - A + 1 not in 7 .. 15 then return Bad; end if;
      R.Len := Z - A + 1;
      R.Buf (1 .. R.Len) := Line (A .. Z);
      loop
         pragma Loop_Invariant (P in Line'First .. Line'Last + 1);
         Word (Line, P, A, Z);
         exit when A > Z;
         if Line (A .. Z) = "netmask" then
            if Found then return Bad; end if;
            Found := True;
            Word (Line, P, A, Z);
            if Z - A + 1 not in 3 .. 10 or else Line (A .. A + 1) /= "0x" then return Bad; end if;
            for J in A + 2 .. Z loop
               if not Hex (Line (J)) then return Bad; end if;
               Mask := 16 * Mask + Hex_Value (Line (J));
            end loop;
         end if;
      end loop;
      if not Found then return Bad; end if;
      --  All one bits precede all zero bits in a prefix mask (including /0).
      for J in 1 .. 32 loop
         pragma Loop_Invariant (R.Plen < J);
         if (Mask and 16#8000_0000#) = 0 then
            if Mask /= 0 then return Bad; end if;
            exit;
         end if;
         R.Plen := R.Plen + 1;
         Mask := Interfaces.Shift_Left (Mask, 1);
      end loop;
      if not Valid_Address (Address (R)) then return Bad; end if;
      return R;
   end Decode_Inet;

   function Inspect (Name : String; Transport_Ok : Boolean; Code : Integer;
                     Output, Diagnostic : String) return Evidence is
      Bad : constant Evidence := (others => <>);
      E : Evidence := (others => <>);
      P, Last, Stop, Start : Positive;
      A : Positive;
      Z : Natural;
      N : U32;
   begin
      if Transport_Ok and then Code = 1 and then Output'Length = 0
        and then No_Device (Name, Diagnostic) then
         return (K => Absent, others => <>);
      end if;
      if not Transport_Ok or else Code /= 0 or else Diagnostic'Length /= 0
        or else not Named_Header (Name, Output) then return Bad; end if;
      --  Stop is the LF or one-past-end, never a different interface's line.
      P := Output'First + Name'Length + 8;
      Stop := P;
      while Stop <= Output'Last and then Output (Stop) /= ASCII.LF loop
         pragma Loop_Invariant (Stop >= P);
         if Stop - Output'First >= 1024 then return Bad; end if;
         Stop := Stop + 1;
      end loop;
      Last := Stop - 1;
      Start := P;
      while P <= Last and then Hex (Output (P)) loop
         pragma Loop_Invariant (P >= Start);
         P := P + 1;
      end loop;
      if P - Start not in 1 .. 8 then return Bad; end if;
      if P <= Last and then Output (P) = '<' then
         P := P + 1;
         loop
            pragma Loop_Invariant (P in Output'First .. Last + 1);
            Start := P;
            while P <= Last and then Output (P) in 'A' .. 'Z' | '0' .. '9' | '_' | '-' loop
               pragma Loop_Invariant (P >= Start);
               P := P + 1;
            end loop;
            if P > Last then return Bad; end if;
            if Output (Start .. P - 1) = "UP" then E.Up := True;
            elsif Output (Start .. P - 1) = "AUTOCONF4" then E.Auto := True; end if;
            if Output (P) = '>' then P := P + 1; exit; end if;
            if Output (P) /= ',' or else P = Start then return Bad; end if;
            P := P + 1;
            if P > Last or else Output (P) = '>' then return Bad; end if;
         end loop;
      end if;
      if P <= Last and then not Space (Output (P)) then return Bad; end if;
      while P <= Last loop
         pragma Loop_Invariant (P in Output'First .. Last + 1);
         Word (Output (Output'First .. Last), P, A, Z);
         exit when A > Z;
         if Output (A .. Z) = "mtu" then
            if E.Mtu_Set then return Bad; end if;
            Word (Output (Output'First .. Last), P, A, Z);
            if A > Z then return Bad; end if;
            N := 0;
            for J in A .. Z loop
               if Output (J) not in '0' .. '9' then return Bad; end if;
               declare D : constant U32 := U32 (Character'Pos (Output (J)) - 48); begin
                  if N > (U32'Last - D) / 10 then return Bad; end if;
                  N := N * 10 + D;
               end;
            end loop;
            E.Mtu_Set := True; E.M := N;
         end if;
      end loop;
      E.Next := (if Stop <= Output'Last then Stop + 1 else Stop);
      P := E.Next;
      while P <= Output'Last loop
         pragma Loop_Invariant (P in Output'First .. Output'Last + 1);
         Start := P;
         while P <= Output'Last and then Output (P) /= ASCII.LF loop
            pragma Loop_Invariant (P >= Start);
            P := P + 1;
         end loop;
         if Start < P then
            if not Space (Output (Start)) or else
              Row_Status (Decode_Inet (Output (Start .. P - 1))) = Malformed then return Bad; end if;
         end if;
         exit when P > Output'Last;
         P := P + 1;
      end loop;
      E.K := Present;
      return E;
   end Inspect;
end Omnid.Boundary.Ifconfig.Replies;
