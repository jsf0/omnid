with Ada.Text_IO; use Ada.Text_IO;
with Omnid.Boundary.Files;
procedure Boundary_File_Test is
   package F renames Omnid.Boundary.Files;
   Path : String := "/var/omnid/test";
   P : constant F.Plan := F.Authorize (F.Wg_Private, Path);
   U : constant F.Plan := F.Authorize (F.Unbound_Publish, "trust.pem");
   Bad : constant F.Plan := F.Authorize (F.Unbound_Delete, "wrong/name");
   I : constant F.Plan := F.Authorize (F.Ike_Write, "");
   Out_Buf : String (1 .. 4); Good : Boolean; N : Natural;
begin
   Path := (others => 'x');
   if not F.Accepted (P) or else F.Source (P) /= "/var/omnid/test" or else F.Leaf (P) /= "wg-private.key"
     or else F.Budget (P) /= 4096 or else F.Accepted (Bad) or else F.Destination (Bad) /= "" then raise Program_Error; end if;
   if F.Source (U) /= "/var/omnid/artifacts/unbound-file-trust.pem" or else
     F.Destination (U) /= "/var/unbound/etc/unbound-file-trust.pem" or else F.Mode (U) /= 8#644# then raise Program_Error; end if;
   F.Payload (I, "test", Out_Buf, N, Good); if not Good or else N /= 4 or else Out_Buf /= "test" then raise Program_Error; end if;
   F.Payload (P, "test", Out_Buf, N, Good); if Good or else N /= 0 then raise Program_Error; end if;
   Put_Line ("PASS scoped file capabilities and exact admitted payload");
end Boundary_File_Test;
