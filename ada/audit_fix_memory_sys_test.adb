with Ada.Command_Line;
with Ada.Strings.Fixed;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Interfaces.C;
with Omnid.Csys;
with Omnid.Sys;

procedure Audit_Fix_Memory_Sys_Test is
   package IC renames Interfaces.C;
   package US renames Ada.Strings.Unbounded;
   package Sys renames Omnid.Sys;
   package Csys renames Omnid.Csys;
   use type IC.int;
   use type Interfaces.Unsigned_64;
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

   function Img (N : IC.int) return String is
     (Ada.Strings.Fixed.Trim (IC.int'Image (N), Ada.Strings.Both));

   Helper : constant String := Ada.Command_Line.Argument (1);
   Extra  : IC.int := Csys.C_Open
     (IC.To_C ("/dev/null"), Csys.O_Rdonly, 0);
begin
   Check (Extra >= 0, "sentinel-open");
   if Extra >= 0 then
      declare
         Args : Sys.String_Vector;
         R    : Sys.Run_Result;
      begin
         Args.Append (Img (Extra));
         R := Sys.Run_With_Limits
           (Helper, Args, 5000, 1024 * 1024, Require_Utf8 => True);
         Ada.Text_IO.Put_Line ("helper-ok=" & Boolean'Image (R.Ok));
         if R.Ok then
            Ada.Text_IO.Put_Line ("helper-stdout=" & US.To_String (R.Stdout));
         else
            Ada.Text_IO.Put_Line ("helper-error=" & US.To_String (R.Err));
         end if;
         Check
           (R.Ok and then R.Code = 0
            and then US.To_String (R.Stdout) = "sentinel=absent" & ASCII.LF,
            "helper-closes-inherited-sentinel");
      end;
      declare
         Empty : Sys.String_Vector;
         Bad   : constant Sys.Run_Result := Sys.Run_With_Limits
           ("/no/such/omnid-helper", Empty, 5000, 1024);
      begin
         Check (not Bad.Ok, "exec-status-channel-preserved");
         if not Bad.Ok then
            Ada.Text_IO.Put_Line ("exec-error=" & US.To_String (Bad.Err));
            Check
              (Ada.Strings.Fixed.Index (US.To_String (Bad.Err), "errno") > 0
               and then
                 Ada.Strings.Fixed.Index (US.To_String (Bad.Err), "timed out") = 0,
               "exec-error-is-not-timeout");
         end if;
      end;
      Csys.C_Close (Extra);
   end if;
   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Audit_Fix_Memory_Sys_Test;
