with Ada.Text_IO; use Ada.Text_IO;
with Interfaces; use type Interfaces.Unsigned_64;
with Omnid.Boundary.Transactions;
procedure Boundary_Transactions_Test is
   package T renames Omnid.Boundary.Transactions;
   A : constant String (1 .. 64) := (others => 'a');
   B : constant String (1 .. 64) := (others => 'b');
   Id : constant String := "t0123456789ab";
   R : T.Run := T.Start (Id, A);
begin
   if T.Index_Of (10, 0).Item /= 10 or else T.Index_Of (10, 9).Item /= 1
     or else T.Index_Of (10, 10).Ok or else T.Index_Of (0, 0).Ok
     or else T.Index_Of (Interfaces.Unsigned_64'Last, 0).Ok then raise Program_Error; end if;
   if T.Permitted (T.Publish (R, B, False, "")) then raise Program_Error with "early publish"; end if;
   T.Validated (R, True); T.Applied (R, True);
   if T.Permitted (T.Publish (R, B, False, "")) then raise Program_Error with "missing verify"; end if;
   T.Verified (R, True);
   if T.Permitted (T.Publish (R, B, True, A)) then raise Program_Error with "wrong readback"; end if;
   declare D : constant T.Permission := T.Publish (R, B, True, B); begin
      if not T.Permitted (D) or else T.Transaction_Id (T.Value (D)) /= Id or else
        T.Blob_Id (T.Value (D)) /= A or else T.Live_Id (T.Value (D)) /= B then raise Program_Error; end if;
   end;
   declare Bad : T.Run := T.Start (Id, A); begin
      T.Applied (Bad, True); T.Verified (Bad, True);
      if T.Permitted (T.Publish (Bad, B, False, "")) then raise Program_Error with "out of order"; end if;
   end;
   Put_Line ("PASS bounded rollback index and same-transaction publication tickets");
end Boundary_Transactions_Test;
