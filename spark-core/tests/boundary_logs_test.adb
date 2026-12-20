with Ada.Text_IO; use Ada.Text_IO;
with Omnid.Boundary.Logs;
procedure Boundary_Logs_Test is
   package L renames Omnid.Boundary.Logs;
   use type L.Verdict; use type L.Read_Status;
   procedure Check (Complete, Data_Public : Boolean; Tag, Msg, Sev, Ts : String; Want : L.Verdict) is
   begin
      if L.Admit (Complete, Data_Public, Tag, Msg, Sev, Ts) /= Want then raise Program_Error with "log admission"; end if;
   end Check;
begin
   Check (True, True, "COMMIT_OK", "ready", "info", "2026-12-20T00:00:00Z", L.Accepted);
   Check (False, True, "COMMIT_OK", "ready", "info", "2026-12-20T00:00:00Z", L.Malformed);
   Check (True, False, "COMMIT_OK", "ready", "info", "2026-12-20T00:00:00Z", L.Malformed);
   Check (True, True, "COMMIT_OK", "ready", "nonsense", "2026-12-20T00:00:00Z", L.Malformed);
   Check (True, True, "COMMIT_OK", "bad" & ASCII.ESC, "info", "2026-12-20T00:00:00Z", L.Malformed);
   if L.File_Policy (L.Absent) /= L.Empty or else L.File_Policy (L.Unreadable) /= L.Unreadable
      or else L.File_Policy (L.Available) /= L.Accepted then raise Program_Error; end if;
   if not L.Passes ("err", L.Error) or else L.Passes ("info", L.Error) or else L.Passes ("unknown", L.Debug) then raise Program_Error; end if;
   Put_Line ("PASS complete public log records, severity grammar and absent-only empty policy");
end Boundary_Logs_Test;