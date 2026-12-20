with Ada.Text_IO; use Ada.Text_IO;
with Interfaces; use type Interfaces.Unsigned_64;
with Omnid.Boundary.Control;
procedure Boundary_Control_Test is
   package B renames Omnid.Boundary.Control;
   use type B.Decision_Kind; use type B.Operation;
   Token : constant String := "abcdefghijklmnop";
   K : constant B.Credential := B.Credential_From (Token);
   Q : B.Request (512);
   Frame : String := "OMNID/1" & ASCII.LF & "16:" & Token & ",6:commit,2:17,4:note,END" & ASCII.LF;
begin
   B.Decode (Frame, K, Q); Frame := (others => 'x');
   if B.Verdict (Q) /= B.Accepted or else B.Verb (Q) /= B.Op_Commit or else
     not B.Has_Number (Q) or else B.Number (Q) /= 17 or else B.Arg (Q, 2) /= "note" then
      raise Program_Error with "request did not own admitted payload/scalars"; end if;
   B.Decode ("OMNID/1" & ASCII.LF & "16:" & Token & ",5:audit,1:1,1:0,END" & ASCII.LF, K, Q);
   if B.Verdict (Q) /= B.Accepted or else not B.Flag (Q, 1) or else B.Flag (Q, 2) then raise Program_Error; end if;
   B.Decode ("OMNID/1" & ASCII.LF & "16:xxxxxxxxxxxxxxxx,6:status,END" & ASCII.LF, K, Q);
   if B.Verdict (Q) /= B.Denied or else B.Arg (Q, 2) /= "" or else B.Has_Number (Q) or else B.Flag (Q, 1) then
      raise Program_Error with "invalid credential exposed previous fields"; end if;
   B.Decode ("OMNID/1" & ASCII.LF & "16:" & Token & ",4:load,1:" & Character'Val (255) & ",END" & ASCII.LF, K, Q);
   if B.Verdict (Q) /= B.Rejected or else not B.Bad_Text (Q) then raise Program_Error with "invalid UTF-8 admitted"; end if;
   Put_Line ("PASS owned authenticated request, flags, scalars, UTF-8 and denied-state reset");
end Boundary_Control_Test;
