--  Focused conformance tests for Unbound whole-document native mode.
--  These intentionally sit outside the pre-v2 golden differential: the
--  oracle predates this feature and must remain an unchanged legacy control.
with Ada.Command_Line;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Omnid.Cfg;
with Omnid.Toml;
with Omnid.Unbound;

procedure Unbound_Native_Test is
   package US renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;
   package Ub renames Omnid.Unbound;

   LF : constant Character := ASCII.LF;
   Failures : Natural := 0;

   function Contains (Text, Needle : String) return Boolean is
   begin
      if Needle'Length = 0 then
         return True;
      end if;
      if Text'Length < Needle'Length then
         return False;
      end if;
      for I in Text'First .. Text'Last - Needle'Length + 1 loop
         if Text (I .. I + Needle'Length - 1) = Needle then
            return True;
         end if;
      end loop;
      return False;
   end Contains;

   procedure Fail (Detail : String) is
   begin
      Failures := Failures + 1;
      Ada.Text_IO.Put_Line ("FAIL " & Detail);
      Ada.Command_Line.Set_Exit_Status (1);
   end Fail;

   procedure Expect_Reject (Name, Input, Needle : String) is
      P : constant Omnid.Toml.Parse_Result_T := Omnid.Toml.Parse (Input);
   begin
      if not P.Ok then
         if not Contains (US.To_String (P.Err), Needle) then
            Fail (Name & ": wrong parse rejection: " & US.To_String (P.Err));
         end if;
         return;
      end if;
      declare
         V : constant Cfg.Check_Result_T := Cfg.Check (P.Conf);
      begin
         if V.Ok then
            Fail (Name & ": invalid mode combination was accepted");
         elsif not Contains (US.To_String (V.Err), Needle) then
            Fail (Name & ": wrong model rejection: " & US.To_String (V.Err));
         end if;
      end;
   end Expect_Reject;

   Input : constant String :=
     "[unbound]" & LF
     & "enabled = true" & LF
     & "mode = ""native""" & LF
     & "config = '''" & LF
     & "# include: /this/is/a/comment/not/a/directive" & LF
     & "# a comment may contain three double quotes: """"""" & LF
     & "server:" & LF
     & "    interface: 127.0.0.1" & LF
     & "    do-ip6: yes" & LF
     & "    access-control: 127.0.0.0/8 allow" & LF
     & "    local-zone: ""edge.lan."" static" & LF
     & "    local-data: ""printer.edge.lan. 86400 IN AAAA 2001:db8::50""" & LF
     & "stub-zone:" & LF
     & "    name: ""internal.example.""" & LF
     & "    stub-addr: 10.0.0.53" & LF
     & "'''" & LF;

begin
   declare
      P : constant Omnid.Toml.Parse_Result_T := Omnid.Toml.Parse (Input);
   begin
      if not P.Ok then
         Fail ("native document parse: " & US.To_String (P.Err));
         return;
      end if;
      declare
         V : constant Cfg.Check_Result_T := Cfg.Check (P.Conf);
      begin
         if not V.Ok then
            Fail ("native document model check: " & US.To_String (V.Err));
            return;
         end if;
      end;
      declare
         G : constant Ub.Str_Result := Ub.Generate (P.Conf);
      begin
         if not G.Ok then
            Fail ("native document generation: " & US.To_String (G.Err));
            return;
         end if;
         declare
            Text : constant String := US.To_String (G.Err);
         begin
            if not Contains (Text, "do-ip6: yes")
              or else not Contains (Text, "IN AAAA 2001:db8::50")
              or else not Contains (Text, "stub-zone:")
              or else not Contains (Text, "stub-addr: 10.0.0.53")
            then
               Fail ("native directives were not preserved");
               return;
            end if;
            if Contains (Text, "do-ip6: no")
              or else Contains (Text, "forward-first:")
            then
               Fail ("typed renderer directives leaked into native mode");
               return;
            end if;
            if Text'Length = 0 or else Text (Text'Last) /= LF then
               Fail ("native artifact lacks a final newline");
               return;
            end if;
         end;
      end;
      declare
         Rendered : constant String := Omnid.Toml.Render (P.Conf);
         Q        : constant Omnid.Toml.Parse_Result_T :=
           Omnid.Toml.Parse (Rendered);
      begin
         if not Q.Ok then
            Fail ("canonical native TOML reparse: " & US.To_String (Q.Err));
            return;
         end if;
         declare
            Want : constant Ub.Str_Result := Ub.Generate (P.Conf);
            Got  : constant Ub.Str_Result := Ub.Generate (Q.Conf);
         begin
            if not Got.Ok
              or else US.To_String (Got.Err) /= US.To_String (Want.Err)
            then
               Fail ("canonical TOML round-trip changed the native artifact");
               return;
            end if;
         end;
      end;
   end;
   Expect_Reject
     ("native/typed conflict",
      "[unbound]" & LF
      & "mode = ""native""" & LF
      & "forwarders = [""9.9.9.9""]" & LF
      & "config = ""server:""" & LF,
      "mutually exclusive");
   Expect_Reject
     ("native/empty typed conflict",
      "[unbound]" & LF
      & "mode = ""native""" & LF
      & "listen = []" & LF
      & "config = ""server:""" & LF,
      "mutually exclusive");
   Expect_Reject
     ("native/records conflict",
      "[unbound]" & LF
      & "mode = ""native""" & LF
      & "config = ""server:""" & LF
      & "[unbound.records]" & LF,
      "mutually exclusive");
   Expect_Reject
     ("native missing config",
      "[unbound]" & LF
      & "mode = ""native""" & LF,
      "requires config");
   Expect_Reject
     ("config without native mode",
      "[unbound]" & LF
      & "forwarders = [""9.9.9.9""]" & LF
      & "config = ""server:""" & LF,
      "requires native mode");
   Expect_Reject
     ("unknown unbound mode",
      "[unbound]" & LF
      & "mode = ""bogus""" & LF
      & "forwarders = [""9.9.9.9""]" & LF,
      "mode must be");
   Expect_Reject
     ("unmanaged include",
      "[unbound]" & LF
      & "mode = ""native""" & LF
      & "config = '''" & LF
      & "server:" & LF
      & "  include : /etc/unbound.conf" & LF
      & "'''" & LF,
      "include is not supported");
   declare
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C.Management.Protect := False;
      C.Unbound.Present := True;
      C.Unbound.Enabled := False;
      C.Unbound.Native_Config := US.To_Unbounded_String ("server:");
      declare
         V : constant Cfg.Check_Result_T := Cfg.Check (C);
      begin
         if V.Ok then
            Fail ("direct model: typed mode accepted attached native text");
         elsif not Contains (US.To_String (V.Err), "requires native mode") then
            Fail ("direct model: wrong rejection: " & US.To_String (V.Err));
         end if;
      end;
   end;
   if Failures = 0 then
      Ada.Text_IO.Put_Line
        ("PASS unbound native rendering, round-trip, and mode validation");
   end if;
end Unbound_Native_Test;
