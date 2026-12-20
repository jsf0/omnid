with Ada.Text_IO; use Ada.Text_IO;
with Ada.Strings.Unbounded; use Ada.Strings.Unbounded;
with Omnid.Cli; with Omnid.Jsonx; with Omnid.Operator_Wire;
procedure Boundary_Operator_Test is
   package J renames Omnid.Jsonx; package W renames Omnid.Operator_Wire;
   procedure Check (Wire : String; Ok : Boolean; Canonical : String := "") is
      V : J.Parse_Result := J.Parse_Ok (Wire);
   begin
      if not V.Ok then raise Program_Error with "bad fixture"; end if;
      declare Q : constant W.Command := W.Decode (V.Value); begin
         J.Free_Json (V.Value);
         if W.Accepted (Q) /= Ok then raise Program_Error with "wrong local protocol verdict"; end if;
         if Ok then
            declare R : J.Json_Value := W.Encode (Q); begin
               if J.To_Compact (R) /= Canonical then raise Program_Error with "command did not own canonical fields"; end if;
               J.Free_Json (R);
            end;
         end if;
      end;
   end Check;
begin
   Check ("{""op"":""commit"",""confirm_secs"":17,""comment"":""hello""}", True,
          "{""comment"":""hello"",""confirm_secs"":17,""op"":""commit""}");
   Check ("{""op"":""commit"",""comment"":false}", False);
   Check ("{""op"":""audit"",""fix"":""false""}", False);
   Check ("{""op"":""confirm"",""n"":0}", False);
   Check ("{""op"":""rollback"",""extra"":1}", False);
   Check ("{""op"":""rollback"",""n"":null}", True, "{""op"":""rollback""}");
   Check ("{""op"":""load""}", False);
   Check ("{""op"":""secret_set"",""name"":""alpha"",""content"":"" ""}", False);
   Check ("{""op"":""log"",""min_sev"":""invalid""}", False);
   Check ("{""op"":""config""}", True, "{""op"":""config""}");
   declare
      V : J.Json_Value := J.Jobjv;
      C : Omnid.Cli.Call_R;
   begin
      J.Set (V, "ok", J.Jboolv (False)); J.Set (V, "stage", J.Jstrv ("store"));
      J.Set (V, "detail", J.Jstrv ("first" & ASCII.LF & "second"));
      C := (Ok => True, Value => V, others => <>);
      declare R : constant Omnid.Cli.Render_Result := Omnid.Cli.Render_Response ("commit", False, C);
              Msg : constant String := To_String (R.Stderr);
      begin
         if R.Code /= 1 or else (for some I in Msg'First .. Msg'Last - 1 => Msg (I) = ASCII.LF) then
            raise Program_Error with "unescaped terminal error field";
         end if;
      end;
      J.Free_Json (C.Value);
   end;
   declare
      Raw : constant String := "real" & ASCII.LF & "forged" & ASCII.CR & "seq" & ASCII.ESC & "[2J" & Character'Val (16#C2#) & Character'Val (16#9B#) & "HIDDEN";
      D : constant String := Omnid.Cli.Display_Text (Raw);
   begin
      if D'Length <= Raw'Length or else (for some C of D => C in ASCII.LF | ASCII.CR | ASCII.ESC) then
         raise Program_Error with "comment data was not escaped at the terminal sink";
      end if;
   end;
   Put_Line ("PASS local typed requests, field grammar, canonical bytes and ownership");
end Boundary_Operator_Test;
