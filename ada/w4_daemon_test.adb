--  w4_daemon_test — non-live dispatch and secret-store checks.
with Ada.Command_Line;
with Ada.Directories;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Omnid.Daemon;
with Omnid.Event;
with Omnid.Jsonx;
with Omnid.Store;
with Omnid.Sys;

procedure W4_Daemon_Test is
   package Jx renames Omnid.Jsonx;
   package US renames Ada.Strings.Unbounded;
   Root : constant String := Ada.Command_Line.Argument (1);
   S    : constant Omnid.Store.Store_T := Omnid.Store.At_Root (Root);
   LF   : constant Character := ASCII.LF;
   Native_Doc : constant String :=
     "AS 65010" & LF
     & "neighbor 203.0.113.10 {" & LF
     & "    tcp md5sig key deadbeef" & LF
     & "}" & LF;
   Native_Header : constant String :=
     "[bgpd]" & LF & "mode = ""native""" & LF;

   procedure Seed (Path : US.Unbounded_String; Content : String) is
      W : constant Omnid.Sys.Op_Status := Omnid.Sys.Atomic_Write
        (US.To_String (Path), Content, 8#600#);
   begin
      if not W.Ok then
         raise Program_Error with "cannot seed fixture: " & US.To_String (W.Err);
      end if;
   end Seed;

   procedure Check (Tag, Wire : String) is
      Parsed : constant Jx.Parse_Result := Jx.Parse_Ok (Wire);
   begin
      if not Parsed.Ok then
         Ada.Text_IO.Put_Line (Tag & "=HARNESS-BAD-JSON");
         return;
      end if;
      declare
         V : Jx.Json_Value := Omnid.Daemon.Dispatch (Parsed.Value, S);
      begin
         Ada.Text_IO.Put_Line (Tag & "=" & Jx.To_Compact (V));
         Jx.Free_Json (V);
      end;
   end Check;
begin
   Omnid.Store.Ensure (S);
   Omnid.Event.Set_Log_Path (Root & "/log/events.jsonl");
   Check ("rollback.string", "{""op"":""rollback"",""n"":""1""}");
   Check ("rollback.negative", "{""op"":""rollback"",""n"":-1}");
   Check ("rollback.float", "{""op"":""rollback"",""n"":1e30}");
   Check ("rollback.bool", "{""op"":""rollback"",""n"":true}");
   Check ("confirm.string", "{""op"":""commit"",""confirm_secs"":""10""}");
   Check ("unknown", "{""op"":""frobnicate""}");
   Check ("secrets.empty", "{""op"":""secret_ls""}");
   declare
      W1 : constant Omnid.Sys.Op_Status := Omnid.Sys.Atomic_Write
        (US.To_String (S.Secrets) & "/zeta", "abc", 8#600#);
      W2 : constant Omnid.Sys.Op_Status := Omnid.Sys.Atomic_Write
        (US.To_String (S.Secrets) & "/alpha", "12345", 8#600#);
      pragma Unreferenced (W1, W2);
   begin
      Check ("secrets.two", "{""op"":""secret_ls""}");
   end;
   Check ("secret.badname", "{""op"":""secret_rm"",""name"":""../x""}");
   declare
      W : constant Omnid.Sys.Op_Status := Omnid.Sys.Atomic_Write
        (US.To_String (S.Committed),
         "private_key = ""SECRET-MUST-NOT-PRINT""" & ASCII.LF, 8#600#);
      pragma Unreferenced (W);
   begin
      Check ("config.redacted", "{""op"":""config""}");
   end;
   Seed (S.Committed, Native_Header & "config = '''" & LF & Native_Doc
         & "'''" & LF);
   Seed (S.Candidate, Native_Header & "config = '''" & LF & Native_Doc
         & "# candidate-only native comment" & LF & "'''" & LF);
   Check ("config.native", "{""op"":""config""}");
   Check ("diff.native", "{""op"":""diff""}");

   Seed (S.Candidate, Native_Header & "config = 7 # invalid fixture" & LF);
   Check ("config.invalid", "{""op"":""config""}");
   Check ("diff.invalid", "{""op"":""diff""}");
   Ada.Directories.Delete_File (US.To_String (S.Candidate));
   Ada.Directories.Create_Directory (US.To_String (S.Candidate));
   Check ("config.unreadable", "{""op"":""config""}");
end W4_Daemon_Test;
