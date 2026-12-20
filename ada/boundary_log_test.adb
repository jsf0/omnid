with Ada.Command_Line; with Ada.Text_IO; with Ada.Strings.Unbounded;
with Omnid.Event; with Omnid.Sys;
procedure Boundary_Log_Test is
   package US renames Ada.Strings.Unbounded;
   package Sys renames Omnid.Sys;
   package Event renames Omnid.Event;
   Root : constant String := Ada.Command_Line.Argument (1);
   Path : constant String := Root & "/events.jsonl";
   procedure Require (B : Boolean; M : String) is begin if not B then raise Program_Error with M; end if; end Require;
   function Q (S : String) return String is (Character'Val (34) & S & Character'Val (34));
   function Record_Line (Sev, Msg, Data : String) return String is
     ("{" & Q ("data") & ":" & Data & "," & Q ("ev") & ":" & Q ("COMMIT_OK") & ","
      & Q ("msg") & ":" & Q (Msg) & "," & Q ("sev") & ":" & Q (Sev) & ","
      & Q ("ts") & ":" & Q ("2026-12-20T00:00:00Z") & "}");
   procedure Put (Line : String) is
   begin Require (Sys.Atomic_Write (Path, Line & ASCII.LF, 8#600#).Ok, "fixture log write"); end Put;
   procedure Reject (Line, Label : String) is
   begin
      Put (Line);
      Require (not Event.Tail (5, Event.Debug, False).Ok, Label);
   end Reject;
begin
   Event.Set_Log_Path (Root & "/missing.jsonl");
   Require (Event.Tail (5, Event.Debug, False).Ok and then US.Length (Event.Tail (5, Event.Debug, False).Lines) = 0,
            "genuine absent log is not empty");
   Event.Set_Log_Path (Path);
   Event.Emit ("COMMIT_OK", "ready", "{}", Event.Info);
   declare T : constant Event.Tail_Result := Event.Tail (5, Event.Debug, False); begin
      Require (T.Ok and then US.Index (T.Lines, " COMMIT_OK ready") > 0 and then US.Index (T.Lines, " info ") > 0,
               "valid emitted record did not tail");
   end;
   declare T : constant Event.Tail_Result := Event.Tail (5, Event.Err, False); begin
      Require (T.Ok and then US.Length (T.Lines) = 0, "severity filtering");
   end;
   Put (Record_Line ("info", "fourth", "{" & Q ("x") & ":" & Q ("") & "}"));
   declare
      T : constant Event.Tail_Result := Event.Tail (5, Event.Debug, False);
      S : constant String := US.To_String (T.Lines);
   begin
      Require (T.Ok and then S'Length >= 2 and then S (S'Last - 1) /= ' ',
               "empty compact-data suffix left a trailing space");
   end;
   Reject (Record_Line ("nonsense", "ready", "{}"), "unknown severity became debug");
   Reject (Record_Line ("info", "bad" & ASCII.ESC, "{}"), "terminal control admitted");
   Reject (Record_Line ("info", "ready", "{" & Q ("private_key") & ":" & Q ("x") & "}"), "secret-bearing data admitted");
   Reject ("{", "torn record silently skipped");
   Require (Sys.Atomic_Write (Path, "", 8#600#).Ok and then Event.Tail (5, Event.Debug, False).Ok, "empty regular log");
   Event.Set_Log_Path (Root);
   Require (not Event.Tail (5, Event.Debug, False).Ok, "directory treated as empty log");
   Ada.Text_IO.Put_Line ("PASS complete event records, public text, severity and unreadable-log distinction");
end Boundary_Log_Test;
