with Ada.Command_Line;
with Ada.Text_IO;
with Omnid.Jsonx;
with Omnid.Store;
with Omnid.Txn;

procedure Operator_Diff_Test is
   package St renames Omnid.Store;
   package Jx renames Omnid.Jsonx;

   S : constant St.Store_T := St.At_Root (Ada.Command_Line.Argument (1));
   R : Jx.Json_Value := Omnid.Txn.Diff (S);
begin
   Ada.Text_IO.Put_Line (Jx.To_Compact (R));
   Jx.Free_Json (R);
end Operator_Diff_Test;