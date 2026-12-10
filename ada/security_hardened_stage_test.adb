with Ada.Command_Line;
with Ada.Directories;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Omnid.Sys;

procedure Security_Hardened_Stage_Test is
   package US renames Ada.Strings.Unbounded;
   use type Omnid.Sys.Read_Kind;
   Failures : Natural := 0;

   procedure Check (Condition : Boolean; Name : String) is
   begin
      if Condition then
         Ada.Text_IO.Put_Line ("PASS " & Name);
      else
         Ada.Text_IO.Put_Line ("FAIL " & Name);
         Failures := Failures + 1;
      end if;
   end Check;

begin
   declare
      H : constant Omnid.Sys.Op_Status := Omnid.Sys.Harden_Parent;
   begin
      Check (H.Ok, "hardened-stage-parent-hardening");
   end;
   declare
      S : constant Omnid.Sys.Stage_Result :=
        Omnid.Sys.Stage_Privileged
          (Ada.Command_Line.Argument (1), "hardened-stage.conf", 64);
   begin
      Check (S.Ok, "hardened-stage-openat-under-frozen-unveil");
      if S.Ok then
         declare
            R : constant Omnid.Sys.Read_Result :=
              Omnid.Sys.Read_Privileged_Capped
                (US.To_String (S.Path), 64, False);
         begin
            Check
              (R.Kind = Omnid.Sys.Read_Ok
               and then US.To_String (R.Content) =
                 ("stage-content" & ASCII.LF),
               "hardened-stage-content-roundtrip");
            Ada.Directories.Delete_File (US.To_String (S.Path));
         end;
      end if;
   end;
   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Security_Hardened_Stage_Test;
