with Ada.Text_IO;
with Omnid.History;

procedure Smoke is
   use type Omnid.History.Seq;
   R : Omnid.History.Rollback_Result;
begin
   --  v1.0.1 attack values: the wrap that panicked the Rust handler
   R := Omnid.History.Rollback_Index (Len => 5, N => 18446744073709551615);
   if R.Ok then
      Ada.Text_IO.Put_Line ("FAIL: u64::MAX wrapped");
   else
      Ada.Text_IO.Put_Line ("OK: 5/MAX rejected (v1.0.1 class dead)");
   end if;

   R := Omnid.History.Rollback_Index (Len => 5, N => 2);
   if R.Ok and then R.Target_Index = 2 then
      Ada.Text_IO.Put_Line ("OK: 5/2 -> index 2");
   else
      Ada.Text_IO.Put_Line ("FAIL: 5/2 wrong");
   end if;

   R := Omnid.History.Rollback_Index (Len => 0, N => 0);
   if not R.Ok then
      Ada.Text_IO.Put_Line ("OK: empty history rejected");
   else
      Ada.Text_IO.Put_Line ("FAIL: empty history accepted");
   end if;
end Smoke;
