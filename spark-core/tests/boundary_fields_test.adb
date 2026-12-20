with Ada.Text_IO; use Ada.Text_IO;
with Interfaces; use type Interfaces.Unsigned_32;
with Omnid.Boundary.Fields;
procedure Boundary_Fields_Test is
   package F renames Omnid.Boundary.Fields;
   High : constant String (Integer'Last - 2 .. Integer'Last) := "wg0";
   Huge : constant String (1 .. 100_000) := (others => '1');
   procedure Check (Pass : Boolean; Label_Text : String) is
   begin if not Pass then raise Program_Error with Label_Text; end if; end Check;
begin
   Check (F.Allowed (F.Wg_Name, High), "slid interface name");
   Check (not F.Allowed (F.Secret_Name, "") and then not F.Allowed (F.Secret_Name, Huge), "name bounds");
   declare R : constant F.Admission := F.Admit (F.Secret_Path, "/var/omnid/secrets/peer1"); begin
      Check (F.Accepted (R) and then F.Bytes (R) = "/var/omnid/secrets/peer1", "owned secret reference");
   end;
   Check (F.Parse_Ipv4 ("192.0.2.1").Value = 16#C0000201#, "IPv4 value");
   Check (not F.Parse_Ipv4 (Huge).Ok and then not F.Parse_Addr_Prefix (Huge).Ok, "oversize scalar");
   Check (F.Parse_Addr_Prefix ("192.0.2.0/24").Len = 24, "network prefix");
   Check (F.Mac_Image ("0A:0B:0C:0D:0E:0F") = "0a:0b:0c:0d:0e:0f" and then F.Mac_Image ("") = "", "MAC image");
   declare E : constant F.Endpoint_Result := F.Parse_Endpoint ("Foo.example:51820"); begin
      Check (E.Ok and then F.Host (E) = "Foo.example" and then Natural (E.Port) = 51820, "endpoint projection");
   end;
   Check (not F.Parse_Endpoint (Huge).Ok, "endpoint bound");
   Put_Line ("PASS bounded model fields and private approved bytes");
end Boundary_Fields_Test;
