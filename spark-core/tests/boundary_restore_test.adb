with Ada.Text_IO; use Ada.Text_IO;
with Omnid.Boundary.Digests;
with Omnid.Boundary.Restore;
procedure Boundary_Restore_Test is
   package R renames Omnid.Boundary.Restore;
   use type R.Status; use type R.U64;
   H : constant String := Omnid.Boundary.Digests.Hash ("").Hex;
   S : R.Snapshot (1);
   Good : R.Snapshot (0);
   procedure Check (Seq : R.U64; Name, Expected, Payload : String; Available : Boolean; Want : R.Status) is
      X : R.Snapshot (Payload'Length);
   begin
      R.Admit (Seq, Name, Expected, Payload, Available, X);
      if R.Kind (X) /= Want then raise Program_Error with "wrong restore verdict"; end if;
      if Want = R.Historical and then (R.Bytes (X) /= Payload or else R.Sequence (X) /= Seq) then
         raise Program_Error with "historical bytes/sequence not bound";
      elsif Want /= R.Historical and then R.Bytes (X)'Length /= 0 then raise Program_Error with "rejected payload exposed"; end if;
   end Check;
begin
   Check (1, "1.conf", H, "", True, R.Historical);
   Check (1, "01.conf", H, "", True, R.Invalid_Record);
   Check (1, "1.conf", H, "x", True, R.Identity_Mismatch);
   Check (1, "1.conf", H, "", False, R.Unreadable);
   Check (0, "0.conf", H, "", True, R.Invalid_Record);
   Check (R.U64'Last, "18446744073709551615.conf", H, "", True, R.Invalid_Record);
   R.Admit (1, "1.conf", H, "x", True, S);
   if R.Kind (S) /= R.Identity_Mismatch or else R.Bytes (S)'Length /= 0 then raise Program_Error; end if;
   R.Admit (1, "1.conf", H, "", True, Good);
   if R.Kind (Good) /= R.Historical or else R.Bytes (Good) /= "" then raise Program_Error; end if;
   Put_Line ("PASS exact history filename, sequence, digest and owned rollback bytes");
end Boundary_Restore_Test;