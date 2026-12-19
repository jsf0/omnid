--  Exercise the review-output budget directly, without any daemon or files.
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Omnid.Diff;

procedure Operator_Diff_Budget_Test is
   package D renames Omnid.Diff;
   package US renames Ada.Strings.Unbounded;
   Rows : constant := 2_048;
   --  Each added line receives a four-byte marker before its contents.
   Width : constant := D.Max_Review_Bytes / Rows - 4;
   Text : constant access String := new String'(1 .. Rows * Width + 1 => 'a');
begin
   for I in 1 .. Rows loop
      Text (I * Width) := ASCII.LF;
   end loop;
   declare
      Fit : constant D.Str_Result := D.Unified ("", Text (1 .. Text'Last - 1));
      Over : constant D.Str_Result := D.Unified ("", Text.all);
   begin
      if not Fit.Ok or else not Fit.Changed or else
        US.Length (Fit.Text) /= D.Max_Review_Bytes or else Over.Ok or else
        US.Index (Over.Text, "2 MiB") = 0 or else US.Length (Over.Text) > 128
      then
         raise Program_Error with "review cap must fail explicitly, without partial output";
      end if;
   end;
   Ada.Text_IO.Put_Line ("ok operator review byte budget");
end Operator_Diff_Budget_Test;