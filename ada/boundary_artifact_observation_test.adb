with Ada.Command_Line; with Ada.Text_IO; with Ada.Strings.Unbounded;
with Omnid.Sys; with Omnid.Artifact_Read;
procedure Boundary_Artifact_Observation_Test is
   package A renames Omnid.Artifact_Read; package US renames Ada.Strings.Unbounded;
   package Sys renames Omnid.Sys;
   use type A.Status; use type A.Comparison; use type US.Unbounded_String;
   Root : constant String := Ada.Command_Line.Argument (1);
   Path : constant String := Root & "/artifact";
   procedure Require (B : Boolean; M : String) is begin if not B then raise Program_Error with M; end if; end Require;
begin
   Require (A.Read (Path).State = A.Absent and then A.Compare (Path, "") = A.Same, "absent artifact");
   Require (Sys.Atomic_Write (Path, "wanted", 8#600#).Ok, "fixture write");
   Require (A.Read (Path).State = A.Present and then A.Read (Path).Text = "wanted", "present artifact");
   Require (A.Compare (Path, "wanted") = A.Same and then A.Compare (Path, "other") = A.Differs, "artifact comparison");
   Require (A.Read (Root).State = A.Unreadable and then A.Compare (Root, "") = A.Unknown, "directory became absent");
   Ada.Text_IO.Put_Line ("PASS present, absent and unreadable artifact observations");
end Boundary_Artifact_Observation_Test;
