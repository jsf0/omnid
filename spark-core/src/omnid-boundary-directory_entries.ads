with Omnid.Boundary.Fields;
package Omnid.Boundary.Directory_Entries with SPARK_Mode is
   type Rule is (Secret_Listing, Wal_Recovery, Temporary_Cleanup);
   type Object_Kind is (Regular, Symlink, Other);
   type Decision is (Include, Ignore, Delete_Regular, Delete_Link, Refuse);
   function Decimal (S : String) return Boolean is
     (S'Length in 1 .. 20 and then (for all C of S => C in '0' .. '9'));
   function Wal_Name (S : String) return Boolean is
     (S'Length = 18 and then S (S'First) = 't' and then S (S'Last - 4 .. S'Last) = ".json"
      and then (for all I in S'First + 1 .. S'Last - 5 => S (I) in '0' .. '9' | 'a' .. 'f'));
   function Temp_Name (S : String) return Boolean;
   function Sweep_Name (Prefix : String; S : String) return Boolean is
     (S'Length > Prefix'Length and then S'Length <= 64 and then
      S (S'First .. S'First + Prefix'Length - 1) = Prefix and then Decimal (S (S'First + Prefix'Length .. S'Last)));
   function Classify (R : Rule; Name : String; Object : Object_Kind) return Decision with
     Pre => Name'Length <= 255,
     Post => (if Classify'Result = Include then Object = Regular and then R /= Temporary_Cleanup)
       and then (if Classify'Result in Delete_Regular | Delete_Link then R = Temporary_Cleanup);
end Omnid.Boundary.Directory_Entries;
