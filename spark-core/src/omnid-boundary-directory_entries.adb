package body Omnid.Boundary.Directory_Entries with SPARK_Mode is
   function Temp_Name (S : String) return Boolean is
      Tail : constant String := ".tmpnew-";
      V : constant String (1 .. S'Length) := S;
      Dash : Natural := 0;
   begin
      if V'Length < Tail'Length + 4 or else V'Length > 128 then return False; end if;
      for I in 1 .. V'Length - Tail'Length + 1 loop
         pragma Loop_Invariant (Dash = 0 or else Dash <= V'Length - Tail'Length + 1);
         if V (I .. I + Tail'Length - 1) = Tail then
            if Dash /= 0 then return False; end if;
            Dash := I;
         end if;
      end loop;
      if Dash = 0 then return False; end if;
      for I in 1 .. Dash - 1 loop
         if V (I) not in 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '.' | '_' | '-' then return False; end if;
      end loop;
      for I in Dash + Tail'Length .. V'Last - 1 loop
         if V (I) = '-' then return Decimal (V (Dash + Tail'Length .. I - 1)) and then Decimal (V (I + 1 .. V'Last));
         elsif V (I) not in '0' .. '9' then return False; end if;
      end loop;
      return False;
   end Temp_Name;

   function Classify (R : Rule; Name : String; Object : Object_Kind) return Decision is
      Valid_Secret : constant Boolean := Fields.Allowed (Fields.Secret_Name, Name);
   begin
      if Name in "." | ".." then return Ignore; end if;
      case R is
         when Secret_Listing =>
            if Valid_Secret and then Object = Regular then return Include;
            elsif Temp_Name (Name) then return Ignore; else return Refuse; end if;
         when Wal_Recovery =>
            if Wal_Name (Name) and then Object = Regular then return Include; else return Refuse; end if;
         when Temporary_Cleanup =>
            if not Temp_Name (Name) and then not Sweep_Name ("wg-key-", Name) and then not Sweep_Name ("wg-psk-", Name) then return Ignore; end if;
            if Object = Regular then return Delete_Regular; elsif Object = Symlink then return Delete_Link; else return Refuse; end if;
      end case;
   end Classify;
end Omnid.Boundary.Directory_Entries;