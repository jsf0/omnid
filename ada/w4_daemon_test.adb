--  w4_daemon_test — non-live dispatch and secret-store checks.
with Ada.Command_Line;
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
end W4_Daemon_Test;
