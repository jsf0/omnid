package body Omnid.Boundary.Observations with SPARK_Mode is
   function Named_Missing_Knob (Name, Error : String) return Boolean is
      function Level (N : Positive) return String is
        (case N is when 1 => "top", when 2 => "second", when 3 => "third", when others => "fourth");
   begin
      if not Paths.Allowed (Paths.Knob, Name) or else Error'Length not in 1 .. 256 then return False; end if;
      declare K : constant String (1 .. Name'Length) := Name; Start, L : Positive := 1; begin
         for I in 1 .. K'Length + 1 loop
            pragma Loop_Invariant (Start in 1 .. I and then L in 1 .. 4);
            if I > K'Length or else K (I) = '.' then
               if Error = "sysctl: " & Level (L) & " level name " & K (Start .. I - 1) & " in " & K & " is invalid" & ASCII.LF then return True; end if;
               if L = 4 then return False; end if;
               Start := I + 1; L := L + 1;
            end if;
         end loop;
         return False;
      end;
   end Named_Missing_Knob;
   function Pid_List (S : String) return Boolean is
      Digits_Seen : Natural range 0 .. 10 := 0;
   begin
      if S'Length = 0 or else S'Length > 16 * 2**20 then return False; end if;
      for C of S loop
         if C = ASCII.LF then
            if Digits_Seen = 0 then return False; end if; Digits_Seen := 0;
         elsif C not in '0' .. '9' or else (Digits_Seen = 0 and then C = '0') or else Digits_Seen = 10 then return False;
         else Digits_Seen := Digits_Seen + 1;
         end if;
      end loop;
      return True;
   end Pid_List;
end Omnid.Boundary.Observations;
