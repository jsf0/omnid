with Ada.Text_IO; use Ada.Text_IO;
with Omnid.Boundary.Artifacts;
procedure Boundary_Artifact_Test is
   package A renames Omnid.Boundary.Artifacts;
   B : String (1 .. 512) := (others => ' '); N : Natural; Ok : Boolean;
   S : constant String := "AS 65001" & ASCII.LF & "# native syntax is opaque";
begin
   A.Render_Bgp (S, B, N, Ok);
   if not Ok or else B (1 .. N) /= A.Bgp_Banner & S & ASCII.LF then raise Program_Error; end if;
   A.Render_Bgp (S & ASCII.LF, B, N, Ok);
   if not Ok or else B (1 .. N) /= A.Bgp_Banner & S & ASCII.LF then raise Program_Error; end if;
   A.Render_Bgp ("", B, N, Ok); if Ok or else N /= 0 then raise Program_Error; end if;
   A.Render_Bgp (S, B (1 .. 2), N, Ok); if Ok or else N /= 0 then raise Program_Error; end if;
   if A.Bgp_Size (A.Max_Bytes - A.Bgp_Banner'Length, False) /= 0 or else
     A.Bgp_Size (A.Max_Bytes - A.Bgp_Banner'Length, True) /= A.Max_Bytes then raise Program_Error; end if;
   Put_Line ("PASS exact opaque native BGP bytes, final LF and whole-artifact budget");
end Boundary_Artifact_Test;
