package body Omnid.Boundary.Paths with SPARK_Mode is
   function Alnum (C : Character) return Boolean is (C in 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9');
   function Allowed (K : Role; S : String) return Boolean is
      Root : constant String := "/var/omnid/";
   begin
      if S'Length not in 1 .. 128 then return False; end if;
      declare V : constant String (1 .. S'Length) := S; begin
         case K is
            when Managed_File =>
               return V'Length in Root'Length .. 127 and then V (1 .. Root'Length) = Root
                 and then (for all I in V'Range => (Alnum (V (I)) or else V (I) in '/' | '.' | '_' | '-')
                   and then (if I > 1 and then V (I) = '.' then V (I - 1) /= '.'));
            when Resource =>
               return V'Length <= 64 and then Alnum (V (1)) and then
                 (for all C of V => Alnum (C) or else C in '.' | '_' | '-');
            when Knob =>
               return V'Length <= 64 and then V (1) /= '.' and then V (V'Last) /= '.' and then
                 (for some C of V => C = '.') and then (for all I in V'Range =>
                   V (I) in 'a' .. 'z' | '0' .. '9' | '_' | '.' and then
                   (if I > 1 and then V (I) = '.' then V (I - 1) /= '.'));
            when Knob_Value =>
               return V (1) /= '-' and then (for all C of V => C in '!' .. '~' and then C /= '=');
            when Description =>
               return V (1) /= '-' and then (for all C of V => C in ' ' .. '~');
         end case;
      end;
   end Allowed;
   function Admit (K : Role; S : String) return Admission is
   begin
      if not Allowed (K, S) then return (Ok => False); end if;
      declare R : Admission (True) := (True, S'Length, (others => ' ')); begin
         R.Buf (1 .. R.Last) := S; return R;
      end;
   end Admit;
end Omnid.Boundary.Paths;
