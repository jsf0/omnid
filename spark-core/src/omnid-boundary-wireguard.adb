package body Omnid.Boundary.Wireguard with SPARK_Mode is
   use type Interfaces.Unsigned_32;
   function Valid_Decimal (S : String; Maximum : Interfaces.Unsigned_32) return Boolean is
      Acc : Interfaces.Unsigned_32 := 0;
      Digit : Interfaces.Unsigned_32;
   begin
      if S'Length = 0 or else S'Length > 10 then return False; end if;
      for C of S loop
         if C not in '0' .. '9' then return False; end if;
         Digit := Character'Pos (C) - Character'Pos ('0');
         if Digit > Maximum or else Acc > (Maximum - Digit) / 10 then return False; end if;
         Acc := Acc * 10 + Digit;
      end loop;
      return True;
   end Valid_Decimal;
end Omnid.Boundary.Wireguard;