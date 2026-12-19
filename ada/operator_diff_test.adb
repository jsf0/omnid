with Ada.Command_Line;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Omnid.Jsonx;
with Omnid.Store;
with Omnid.Sys;
with Omnid.Txn;

procedure Operator_Diff_Test is
   package St renames Omnid.Store;
   package Jx renames Omnid.Jsonx;

   S : constant St.Store_T := St.At_Root (Ada.Command_Line.Argument (1));
   R : Jx.Json_Value;
   use type Omnid.Sys.Read_Kind;
begin
   if Ada.Command_Line.Argument_Count = 2 then
      declare
         F : constant Omnid.Sys.Read_Result := Omnid.Sys.Read_Regfile_Capped
           (Ada.Command_Line.Argument (2), Omnid.Sys.Config_Read_Cap);
      begin
         if F.Kind /= Omnid.Sys.Read_Ok then
            raise Program_Error with "unreadable load fixture";
         end if;
         St.Ensure (S);
         R := Omnid.Txn.Load (S, Ada.Strings.Unbounded.To_String (F.Content));
      end;
   else
      R := Omnid.Txn.Diff (S);
   end if;
   Ada.Text_IO.Put_Line (Jx.To_Compact (R));
   Jx.Free_Json (R);
end Operator_Diff_Test;