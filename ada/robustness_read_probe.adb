with Ada.Command_Line;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Omnid.Sys;

procedure Robustness_Read_Probe is
   package Sys renames Omnid.Sys;
   use type Interfaces.Unsigned_64;
   Cap : constant Interfaces.Unsigned_64 := 2 * 1024 * 1024;
begin
   if Ada.Command_Line.Argument_Count /= 2 then
      Ada.Text_IO.Put_Line ("usage: robustness_read_probe file|regfile|priv|allutf8 PATH");
      Ada.Command_Line.Set_Exit_Status (2);
      return;
   end if;
   declare
      Api : constant String := Ada.Command_Line.Argument (1);
      Path : constant String := Ada.Command_Line.Argument (2);
      R : Sys.Read_Result;
   begin
      if Api = "file" then
         R := Sys.Read_File_Capped (Path, Cap);
      elsif Api = "regfile" then
         R := Sys.Read_Regfile_Capped (Path, Cap);
      elsif Api = "priv" then
         R := Sys.Read_Privileged_Capped (Path, Cap, False);
      elsif Api = "allutf8" then
         R := Sys.Read_All_Utf8_Capped (Path, Cap);
      else
         Ada.Command_Line.Set_Exit_Status (2);
         return;
      end if;
      Ada.Text_IO.Put_Line
        (Api & " kind=" & Sys.Read_Kind'Image (R.Kind)
         & " bytes=" & Natural'Image (Ada.Strings.Unbounded.Length (R.Content)));
   end;
end Robustness_Read_Probe;
