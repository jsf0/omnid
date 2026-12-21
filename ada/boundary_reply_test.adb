with Ada.Text_IO; use Ada.Text_IO;
with Omnid.Jsonx; with Omnid.Public_Wire; with Omnid.Boundary.Commands; with Omnid.Boundary.Public_Output;
procedure Boundary_Reply_Test is
   package J renames Omnid.Jsonx; package W renames Omnid.Public_Wire;
   package B renames Omnid.Boundary.Commands; package O renames Omnid.Boundary.Public_Output;
   procedure Check (K : B.Verb; S : String; Want : Boolean) is
      V : J.Parse_Result := J.Parse_Ok (S);
   begin
      if not V.Ok or else W.Valid_Reply (K, V.Value) /= Want then raise Program_Error with "reply shape " & B.Wire (K); end if;
      J.Free_Json (V.Value);
   end Check;
begin
   Check (B.V_Log, "{""ok"":true,""lines"":[""ready""]}", True);
   Check (B.V_Log, "{""ok"":true,""entries"":[]}", False);
   Check (B.V_Log, "{""ok"":true,""lines"":[false]}", False);
   Check (B.V_Audit, "{""ok"":true}", False);
   Check (B.V_Audit, "{""ok"":true,""adapters"":{""bgpd"":[""bgpd stopped""]}, ""bgpd_drift"":true}", True);
   Check (B.V_Audit, "{""ok"":true,""adapters"":{""bgpd"":[{""private_key"":""not public""}]}, ""bgpd_drift"":true}", False);
   Check (B.V_Check, "{""ok"":false,""stage"":""check"",""detail"":""bad""}", True);
   Check (B.V_Check, "{""ok"":false,""stage"":""check"",""detail"":false}", False);
   Check (B.V_Status, "{""ok"":true,""candidate_differs"":false,""state_matches_live"":true,""history_status"":""present"",""history_len"":2}", True);
   Check (B.V_Status, "{""ok"":true,""candidate_differs"":false,""state_matches_live"":true,""history_status"":""absent"",""history_len"":0}", True);
   Check (B.V_Status, "{""ok"":true,""candidate_differs"":false,""state_matches_live"":true,""history_status"":""unreadable"",""history_len"":null}", True);
   Check (B.V_Status, "{""ok"":true,""candidate_differs"":false,""state_matches_live"":true,""history_status"":""present"",""history_len"":null}", False);
   Check (B.V_Status, "{""ok"":true,""candidate_differs"":false,""state_matches_live"":true,""history_status"":""absent"",""history_len"":1}", False);
   Check (B.V_Status, "{""ok"":true,""candidate_differs"":false,""state_matches_live"":true,""history_status"":""unreadable"",""history_len"":0}", False);
   Check (B.V_Status, "{""ok"":true,""candidate_differs"":false,""state_matches_live"":true,""history_status"":""unknown"",""history_len"":null}", False);
   Check (B.V_Status, "{""ok"":true,""candidate_differs"":false,""state_matches_live"":true,""history_len"":0}", False);
   Check (B.V_Secret_Ls, "{""ok"":true,""secrets"":[{""name"":""one"",""bytes"":4,""content"":""never public""}]}", False);
   if not O.Printable ("first" & ASCII.LF & "second", O.Report) or else
     O.Printable ("first" & ASCII.LF & "second", O.Field) or else
     O.Printable ("bad" & ASCII.ESC, O.Report) or else O.Printable ("bad" & ASCII.DEL, O.Report) or else
     O.Valid_Frame (O.Deny, 0, "", "") then raise Program_Error with "presentation bounds"; end if;
   Put_Line ("PASS operation-specific public replies, nested fields and output destinations");
end Boundary_Reply_Test;
