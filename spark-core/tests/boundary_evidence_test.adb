with Ada.Text_IO; use Ada.Text_IO;
with Omnid.Boundary.Observations;
procedure Boundary_Evidence_Test is
   package O renames Omnid.Boundary.Observations;
   use type O.Status;
begin
   if O.Pgrep (True, 0, "214" & ASCII.LF & "971" & ASCII.LF, "") /= O.Present or else
      O.Pgrep (True, 1, "", "") /= O.Absent or else O.Pgrep (True, 2, "", "") /= O.Unknown or else
      O.Pgrep (False, 1, "", "") /= O.Unknown or else O.Pgrep (True, 0, "no PID", "") /= O.Unknown or else
      O.Pgrep (True, 1, "", "error") /= O.Unknown or else O.Pgrep (True, 1, "99", "") /= O.Unknown or else
      O.Usable (O.Unknown, O.Absent) or else O.Usable (O.Absent, O.Unknown) then raise Program_Error; end if;
   if O.Knob_Status ("net.example", True, 0, "", "sysctl: second level name example in net.example is invalid" & ASCII.LF) /= O.Absent
      or else O.Knob_Status ("net.example", True, 0, "", "unrelated diagnostic") /= O.Unknown
      or else O.Knob_Status ("net.example", True, 0, "1" & ASCII.LF, "") /= O.Present then raise Program_Error; end if;
   Put_Line ("PASS service evidence: positive process identity, explicit absence and unknown refusal");
end Boundary_Evidence_Test;
