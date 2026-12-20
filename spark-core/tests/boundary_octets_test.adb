with Ada.Text_IO; use Ada.Text_IO;
with Omnid.Boundary.Abi;
with Omnid.Boundary.Digests;
with Omnid.Boundary.Disclosure;
procedure Boundary_Octets_Test is
   package A renames Omnid.Boundary.Abi;
   package D renames Omnid.Boundary.Digests;
   package V renames Omnid.Boundary.Disclosure;
   Outp : String (1 .. 80) := (others => ' ');
   N : Natural; Ok : Boolean;
   High : constant String (Integer'Last - 2 .. Integer'Last) := "abc";
begin
   if A.Read_Count (12, 10).Ok or else not A.Write_Count (1, 2).Ok then raise Program_Error; end if;
   if D.Hash (High).Hex /= "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" then
      raise Program_Error with "high-based SHA input"; end if;
   V.Emit_Line ("private_key = sample", Outp, N, Ok);
   if not Ok or else Outp (1 .. N) /= "private_key = ""<redacted>""" then raise Program_Error with "visible secret line"; end if;
   V.Emit_Line ("other = sample", Outp (1 .. 3), N, Ok);
   if Ok or else N /= 0 then raise Program_Error with "partial public output"; end if;
   V.Emit_Line ("other = sample", Outp, N, Ok);
   if not Ok or else Outp (1 .. N) /= "other = sample" then raise Program_Error with "plain line changed"; end if;
   Put_Line ("PASS bounded ABI, digest and public-line projection");
end Boundary_Octets_Test;
