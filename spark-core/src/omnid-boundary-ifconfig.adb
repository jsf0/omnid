with Omnid.Net;
package body Omnid.Boundary.Ifconfig with SPARK_Mode is
   function Valid_Address (Address : String) return Boolean is
   begin
      if Address'Length not in 7 .. 15 then
         return False;
      end if;
      declare
         Bytes : constant String (1 .. Address'Length) := Address;
      begin
         return Omnid.Net.Parse_Ipv4 (Bytes).Ok;
      end;
   end Valid_Address;

   function Show (Name : String) return Decision is
   begin
      if not Valid_Name (Name) then return (Ok => False); end if;
      declare
         P : Exec_Plan := (False, Name'Length, (others => ' '), 0, (others => ' '), 0);
      begin
         P.Name_Buf (1 .. P.Name_Len) := Name;
         return (Ok => True, Plan => P);
      end;
   end Show;

   function Add_Alias (Name, Address : String; Prefix : Natural) return Decision is
   begin
      if not Valid_Name (Name) or else not Valid_Address (Address)
        or else Prefix > Prefix_Length'Last then
         return (Ok => False);
      end if;
      declare
         P : Exec_Plan := (True, Name'Length, (others => ' '),
                           Address'Length, (others => ' '), Prefix);
      begin
         P.Name_Buf (1 .. P.Name_Len) := Name;
         P.Addr_Buf (1 .. P.Addr_Len) := Address;
         return (Ok => True, Plan => P);
      end;
   end Add_Alias;
end Omnid.Boundary.Ifconfig;
