with Ada.Command_Line;
with Ada.Directories;
with Ada.Strings.Fixed;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Omnid;
with Omnid.Privsep;
with Omnid.Sys;

procedure Security_Dispatch_Test is
   package US renames Ada.Strings.Unbounded;
   package SF renames Ada.Strings.Fixed;
   use type Omnid.Privsep.Rsp_Kind;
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

   function Dispatch (Path : String) return Omnid.Privsep.Rsp_T is
      R : Omnid.Privsep.Req_T;
   begin
      R.Kind := Omnid.Privsep.Rq_PfValidate;
      R.Path := US.To_Unbounded_String (Path);
      return Omnid.Privsep.Dispatch (R, 0, 0);
   end Dispatch;

   Good_Path : constant String := Ada.Command_Line.Argument (1);
   Link_Path : constant String := Ada.Command_Line.Argument (2);
begin
   declare
      R : constant Omnid.Privsep.Rsp_T := Dispatch (Good_Path);
   begin
      Check (R.Kind = Omnid.Privsep.Rsp_Output, "pfvalidate-response-output");
      if R.Kind = Omnid.Privsep.Rsp_Output then
         Check (SF.Index (US.To_String (R.Stderr), "/var/omnid-priv/pf.conf") > 0,
           "pfvalidate-helper-received-staged-path");
      end if;
   end;
   Check (not Ada.Directories.Exists ("/var/omnid-priv/pf.conf"),
     "pfvalidate-stage-cleaned");
   declare
      R : constant Omnid.Privsep.Rsp_T := Dispatch (Link_Path);
   begin
      Check (R.Kind = Omnid.Privsep.Rsp_Error, "pfvalidate-symlink-rejected");
   end;
   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Security_Dispatch_Test;
