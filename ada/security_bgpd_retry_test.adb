--  F27 regression: a reloaded MD5 rotation whose session reset fails
--  must restore the previous artifact and remain retryable.  All service
--  operations are recording callbacks; the artifact uses real file I/O.
with Ada.Command_Line;
with Ada.Directories;
with Ada.Text_IO;
with Ada.Strings.Unbounded;
with Interfaces;
with Omnid.Cfg;
with Omnid.Bgpd;
with Omnid.Sys;

procedure Security_Bgpd_Retry_Test is
   package US  renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;
   package Bg  renames Omnid.Bgpd;
   package Sys renames Omnid.Sys;

   use type Interfaces.Unsigned_32;
   use type US.Unbounded_String;

   Root : constant String := Ada.Command_Line.Argument (1);

   function Fixture_Validator (Path, Content : String) return Bg.Run_R is
      pragma Unreferenced (Path, Content);
   begin return (Ok => True, Code => 0, others => <>); end Fixture_Validator;
   function Prepare_Fixture (C : Cfg.Config_T) return Bg.Prepared is
     (Bg.Prepare (C, Root, Fixture_Validator'Access));
   Art  : constant String := Root & "/bgpd-artifact.conf";

   Fail_Resets : Boolean := True;
   Reloads     : Natural := 0;
   Resets      : Natural := 0;

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   procedure Check (Tag : String; Value : Boolean) is
   begin
      Ada.Text_IO.Put_Line
        (Tag & "=" & (if Value then "true" else "false"));
   end Check;

   function Cfg_Md5 (Key_Path : String) return Cfg.Config_T is
      C : Cfg.Config_T := Cfg.Empty_Config;
      N : Cfg.Bgpd_Neighbor_T;
   begin
      N.Remote := +"127.0.0.2";
      N.Remote_As := 65002;
      N.Md5_Key_File_Present := True;
      N.Md5_Key_File := +Key_Path;
      C.Bgpd.Present := True;
      C.Bgpd.Enabled := True;
      C.Bgpd.Router_Id := +"127.0.0.1";
      C.Bgpd.Local_As := 65001;
      C.Bgpd.Fib_Update := False;
      C.Bgpd.Neighbors.Append (N);
      return C;
   end Cfg_Md5;

   function H_Running return Bg.Bool_R is
   begin
      return (Ok => True, Value => True,
              Err => US.Null_Unbounded_String);
   end H_Running;

   function H_Stop return Bg.Run_R is
   begin
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Stop;

   function H_Start return Bg.Run_R is
   begin
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Start;

   function H_Reload return Bg.Run_R is
   begin
      Reloads := Reloads + 1;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Reload;

   function H_Neighbor_Reset (Peer : String) return Bg.Run_R is
      pragma Unreferenced (Peer);
   begin
      Resets := Resets + 1;
      if Fail_Resets then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"scripted reset outage",
                 Rpc => US.Null_Unbounded_String);
      end if;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Neighbor_Reset;

   function Apply (C : Cfg.Config_T) return Bg.Str_Result is
   begin
      return Bg.Apply
        (Prepare_Fixture (C), Cfg.Empty_Config, Art,
         H_Running'Access, H_Stop'Access, H_Start'Access,
         H_Reload'Access, H_Neighbor_Reset'Access);
   end Apply;

   CA : constant Cfg.Config_T :=
     Cfg_Md5 ("/var/omnid/secrets/omnid-bgpd-retry-a");
   CB : constant Cfg.Config_T :=
     Cfg_Md5 ("/var/omnid/secrets/omnid-bgpd-retry-b");

begin
   Ada.Directories.Create_Path (Root);
   declare
      Old_Text : constant US.Unbounded_String := Bg.Generate (CA).Err;
      New_Text : constant US.Unbounded_String := Bg.Generate (CB).Err;
      Seed     : constant Sys.Op_Status :=
        Sys.Atomic_Write (Art, US.To_String (Old_Text), 8#600#);
   begin
      Check ("seed_ok", Seed.Ok);
      declare
         R : constant Bg.Str_Result := Apply (CB);
      begin
         Check ("first_error", not R.Ok);
         Check ("first_old_artifact",
                Sys.Read_File_Or_Default (Art) = Old_Text);
         Check ("first_old_reload", Reloads = 2);
         Check ("first_old_reset", Resets = 2);
      end;
      declare
         R : constant Bg.Str_Result := Apply (CB);
      begin
         Check ("second_error", not R.Ok);
         Check ("second_old_artifact",
                Sys.Read_File_Or_Default (Art) = Old_Text);
         Check ("second_old_reload", Reloads = 4);
         Check ("second_old_reset", Resets = 4);
      end;
      Fail_Resets := False;
      declare
         R : constant Bg.Str_Result := Apply (CB);
      begin
         Check ("recovery_ok", R.Ok);
         Check ("recovery_new_artifact",
                Sys.Read_File_Or_Default (Art) = New_Text);
         Check ("recovery_new_reload", Reloads = 5);
         Check ("recovery_new_reset", Resets = 5);
      end;
   end;
end Security_Bgpd_Retry_Test;
