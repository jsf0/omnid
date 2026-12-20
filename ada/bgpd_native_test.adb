--  Focused conformance tests for bgpd whole-document native mode.
--  The legacy typed differential remains a separate, unchanged oracle.
with Ada.Command_Line;
with Ada.Directories;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Omnid.Bgpd;
with Omnid.Cfg;
with Omnid.Toml;
with Omnid.Sys;

procedure Bgpd_Native_Test is
   package US renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;
   package Bg renames Omnid.Bgpd;

   use type US.Unbounded_String;
   use type Interfaces.Unsigned_32;

   LF : constant Character := ASCII.LF;
   Dq : constant String := """";
   Failures : Natural := 0;

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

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
            Fail (Name & ": invalid configuration was accepted");
         elsif not Contains (US.To_String (V.Err), Needle) then
            Fail (Name & ": wrong model rejection: " & US.To_String (V.Err));
         end if;
      end;
   end Expect_Reject;

   function Native_Config
     (Enabled : Boolean; Document : String) return Cfg.Config_T;

   procedure Expect_Native_Round_Trip (Name, Document : String) is
      C  : constant Cfg.Config_T := Native_Config (False, Document);
      R1 : constant String := Omnid.Toml.Render (C);
      P  : constant Omnid.Toml.Parse_Result_T := Omnid.Toml.Parse (R1);
   begin
      if not P.Ok then
         Fail (Name & ": canonical TOML parse: " & US.To_String (P.Err));
         return;
      end if;
      if US.To_String (P.Conf.Bgpd.Native_Config) /= Document then
         Fail (Name & ": canonical TOML changed native content");
      end if;
      declare
         R2 : constant String := Omnid.Toml.Render (P.Conf);
         G1 : constant Bg.Str_Result := Bg.Generate (C);
         G2 : constant Bg.Str_Result := Bg.Generate (P.Conf);
      begin
         if R2 /= R1 then
            Fail (Name & ": Render-Parse-Render was not canonical");
         end if;
         if not G1.Ok then
            Fail (Name & ": original native generation: "
                  & US.To_String (G1.Err));
         elsif not G2.Ok or else G2.Err /= G1.Err then
            Fail (Name & ": canonical round-trip changed Generate bytes");
         end if;
      end;
   end Expect_Native_Round_Trip;

   function Native_Config
     (Enabled : Boolean; Document : String) return Cfg.Config_T
   is
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C.Management.Protect := False;
      C.Bgpd.Present := True;
      C.Bgpd.Enabled := Enabled;
      C.Bgpd.Mode_Native := True;
      C.Bgpd.Native_Config := +Document;
      return C;
   end Native_Config;

   function Typed_Config return Cfg.Config_T is
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C.Management.Protect := False;
      C.Bgpd.Present := True;
      C.Bgpd.Enabled := True;
      C.Bgpd.Router_Id := +"192.0.2.1";
      C.Bgpd.Local_As := 65010;
      C.Bgpd.Fib_Update := True;
      return C;
   end Typed_Config;

   Root : constant String := Ada.Command_Line.Argument (1);

   function Fixture_Validator (Path, Content : String) return Bg.Run_R is
      pragma Unreferenced (Path, Content);
   begin return (Ok => True, Code => 0, others => <>); end Fixture_Validator;
   function Prepare_Fixture (C : Cfg.Config_T) return Bg.Prepared is
     (Bg.Prepare (C, Root, Fixture_Validator'Access));
   Art  : constant String := Root & "/bgpd.conf";
   Is_Running : Boolean := True;
   Stop_Code : Integer := 0;
   Start_Code : Integer := 0;
   Validate_Code : Integer := 0;
   Private_Diagnostic : constant String := "native-fixture-diagnostic";
   Ops : US.Unbounded_String;
   Validate_Text : US.Unbounded_String;

   procedure Seed (Path, Content : String) is
      W : constant Omnid.Sys.Op_Status :=
        Omnid.Sys.Atomic_Write (Path, Content, 8#600#);
   begin
      if not W.Ok then
         Fail ("test fixture write failed: " & US.To_String (W.Err));
      end if;
   end Seed;

   procedure Clear_Ops is
   begin
      Ops := US.Null_Unbounded_String;
   end Clear_Ops;

   function H_Running return Bg.Bool_R is
   begin
      return (Ok => True, Value => Is_Running,
              Err => US.Null_Unbounded_String);
   end H_Running;

   function H_Stop return Bg.Run_R is
   begin
      US.Append (Ops, "stop;");
      if Stop_Code = 0 then
         Is_Running := False;
      end if;
      return (Ok => True, Code => Stop_Code, Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Stop;

   function H_Start return Bg.Run_R is
   begin
      US.Append (Ops, "start;");
      Is_Running := Start_Code = 0;
      return (Ok => True, Code => Start_Code, Outp => US.Null_Unbounded_String,
              Err => (if Start_Code = 0 then US.Null_Unbounded_String
                      else +Private_Diagnostic),
              Rpc => US.Null_Unbounded_String);
   end H_Start;

   function H_Reload return Bg.Run_R is
   begin
      US.Append (Ops, "reload;");
      return (Ok => True, Code => 0, Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Reload;

   function H_Reset (Peer : String) return Bg.Run_R is
   begin
      US.Append (Ops, "reset:" & Peer & ";");
      return (Ok => True, Code => 0, Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Reset;

   function H_Test (Path, Content : String) return Bg.Run_R is
      pragma Unreferenced (Content);
   begin
      Validate_Text := Omnid.Sys.Read_File_Or_Default (Path);
      return
        (Ok => True, Code => Validate_Code,
         Outp => US.Null_Unbounded_String,
         Err => (if Validate_Code = 0 then US.Null_Unbounded_String
                 else +Private_Diagnostic),
         Rpc => US.Null_Unbounded_String);
   end H_Test;

   procedure Apply_Config (C, Old : Cfg.Config_T) is
      R : constant Bg.Str_Result :=
        Bg.Apply (Prepare_Fixture (C), Old, Art, H_Running'Access, H_Stop'Access,
                  H_Start'Access, H_Reload'Access, H_Reset'Access);
   begin
      if not R.Ok then
         Fail ("apply failed: " & US.To_String (R.Err));
      end if;
   end Apply_Config;

   procedure Expect_Ops (Name, Want : String) is
   begin
      if Ops /= +Want then
         Fail (Name & ": wanted operations '" & Want & "', got '"
               & US.To_String (Ops) & "'");
      end if;
   end Expect_Ops;

   Banner : constant String :=
     "# GENERATED BY omnid -- DO NOT EDIT. Hand edits are detected by" & LF
     & "# `omnid audit` and reverted with `omnid audit --fix`." & LF;

   Native_Doc : constant String :=
     "# include md5sig ipsec socket dump and """""" are comments" & LF
     & "AS 65010" & LF
     & "router-id 192.0.2.1" & LF
     & "fib-update no" & LF
     & "rtr 203.0.113.20 {" & LF
     & "    descr ""socket and include are descriptive text""" & LF
     & "}" & LF
     & "neighbor 203.0.113.10 {" & LF
     & "    descr ""md5sig ipsec dump are also descriptive""" & LF
     & "    remote-as 65020" & LF
     & "}" & LF;

   Input : constant String :=
     "[bgpd]" & LF
     & "enabled = false" & LF
     & "mode = ""native""" & LF
     & "config = '''" & LF
     & Native_Doc
     & "'''" & LF;
   Verbatim_Doc : constant String :=
     "peer_as = ""65020""" & LF
     & "AS 65010" & LF
     & "router-id 127.0.0.1" & LF
     & "fib-update no" & LF
     & "listen on 127.0.0.1 port 11790" & LF
     & "socket ""/var/run/bgpd.sock.0""" & LF
     & "dump all in ""/var/omnid/tmp/bgpd-mrt-%H%M"" 300" & LF
     & "include ""/var/omnid/tmp/bgpd-verbatim-extra.conf""" & LF
     & "neighbor 203.0.113.10 {" & LF
     & "    remote-as $peer_as" & LF
     & "    tcp md5sig key deadbeef" & LF
     & "}" & LF;


begin
   declare
      P : constant Omnid.Toml.Parse_Result_T := Omnid.Toml.Parse (Input);
   begin
      if not P.Ok then
         Fail ("native document parse: " & US.To_String (P.Err));
      else
         if not P.Conf.Bgpd.Mode_Native
           or else US.To_String (P.Conf.Bgpd.Native_Config) /= Native_Doc
         then
            Fail ("native mode/document did not map into the semantic model");
         end if;
         declare
            V : constant Cfg.Check_Result_T := Cfg.Check (P.Conf);
         begin
            if not V.Ok then
               Fail ("native document model check: " & US.To_String (V.Err));
            end if;
         end;
         declare
            G : constant Bg.Str_Result := Bg.Generate (P.Conf);
         begin
            if not G.Ok then
               Fail ("native document generation: " & US.To_String (G.Err));
            elsif US.To_String (G.Err) /= Banner & Native_Doc then
               Fail ("native generation is not exactly banner plus native bytes");
            end if;
         end;
         declare
            Rendered : constant String := Omnid.Toml.Render (P.Conf);
            Q : constant Omnid.Toml.Parse_Result_T :=
              Omnid.Toml.Parse (Rendered);
         begin
            if Contains (Rendered, "router_id =")
              or else Contains (Rendered, "local_as =")
              or else Contains (Rendered, "fib_update =")
              or else Contains (Rendered, "neighbors =")
              or else Contains (Rendered, "networks =")
              or else Contains (Rendered, "[bgpd.policy]")
              or else not Contains (Rendered, "mode = ""native""")
              or else not Contains (Rendered, "config = ")
            then
               Fail ("canonical native TOML emitted typed fields or omitted native fields");
            end if;
            if not Q.Ok then
               Fail ("canonical native TOML reparse: " & US.To_String (Q.Err));
            else
               declare
                  Want : constant Bg.Str_Result := Bg.Generate (P.Conf);
                  Got  : constant Bg.Str_Result := Bg.Generate (Q.Conf);
               begin
                  if not Got.Ok or else Got.Err /= Want.Err then
                     Fail ("canonical round-trip changed the native artifact");
                  end if;
               end;
            end if;
         end;
      end if;
   end;

   declare
      C : constant Cfg.Config_T := Native_Config (False, "AS 65010");
      G : constant Bg.Str_Result := Bg.Generate (C);
   begin
      if not G.Ok or else US.To_String (G.Err) /= Banner & "AS 65010" & LF then
         Fail ("native generation did not add exactly one missing final LF");
      end if;
   end;

   declare
      C : constant Cfg.Config_T := Native_Config (False, Verbatim_Doc);
      V : constant Cfg.Check_Result_T := Cfg.Check (C);
      G : constant Bg.Str_Result := Bg.Generate (C);
   begin
      if not V.Ok then
         Fail ("verbatim native model check: " & US.To_String (V.Err));
      end if;
      if not G.Ok then
         Fail ("verbatim native generation: " & US.To_String (G.Err));
      elsif US.To_String (G.Err) /= Banner & Verbatim_Doc then
         Fail ("verbatim native bytes changed during generation");
      end if;
   end;

   declare
      C : constant Cfg.Config_T := Native_Config (False, Verbatim_Doc);
      D : constant Cfg.Text_Result_T := Omnid.Toml.Render_For_Display (C);
      H : constant Omnid.Sys.Hash_Result := Omnid.Sys.Sha256_Hex (Verbatim_Doc);
   begin
      if not D.Ok then
         Fail ("native display rendering failed: " & US.To_String (D.Err));
      elsif not H.Ok or else not Contains (US.To_String (D.Text), H.Hex) then
         Fail ("native display omitted the source SHA-256 fingerprint");
      elsif Contains (US.To_String (D.Text), "deadbeef")
        or else Contains (US.To_String (D.Text), "bgpd-verbatim-extra")
        or else Contains (US.To_String (D.Text), "$peer_as")
      then
         Fail ("native display leaked verbatim document content");
      end if;
      if not Contains (Omnid.Toml.Render (C), Verbatim_Doc) then
         Fail ("canonical storage rendering stopped preserving native content");
      end if;
      declare
         T : constant Cfg.Text_Result_T :=
           Omnid.Toml.Render_For_Display (Typed_Config);
      begin
         if not T.Ok or else US.To_String (T.Text) /=
           Omnid.Toml.Render (Typed_Config)
         then
            Fail ("typed display rendering diverged from canonical TOML");
         end if;
      end;
   end;

   Expect_Native_Round_Trip
     ("one trailing quote without final LF",
      "AS 65010" & LF & "# one trailing quote " & Dq);
   Expect_Native_Round_Trip
     ("two trailing quotes without final LF",
      "AS 65010" & LF & "# two trailing quotes " & Dq & Dq);
   Expect_Native_Round_Trip
     ("one trailing quote with final LF",
      "AS 65010" & LF & "# one trailing quote " & Dq & LF);
   Expect_Native_Round_Trip
     ("two trailing quotes with final LF",
      "AS 65010" & LF & "# two trailing quotes " & Dq & Dq & LF);

   declare
      C : constant Cfg.Config_T := Native_Config (False, "AS 65010" & LF);
      V : constant Cfg.Check_Result_T := Cfg.Check (C);
   begin
      if not V.Ok then
         Fail ("legacy Fib_Update=True default was treated as native conflict: "
               & US.To_String (V.Err));
      end if;
   end;

   declare
      P : constant Omnid.Toml.Parse_Result_T :=
        Omnid.Toml.Parse
          ("bgpd = [true, ""192.0.2.1"", 65010]" & LF);
   begin
      if not P.Ok then
         Fail ("legacy positional bgpd parse: " & US.To_String (P.Err));
      elsif not P.Conf.Bgpd.Enabled
        or else US.To_String (P.Conf.Bgpd.Router_Id) /= "192.0.2.1"
        or else P.Conf.Bgpd.Local_As /= 65010
        or else P.Conf.Bgpd.Mode_Native
        or else US.Length (P.Conf.Bgpd.Native_Config) /= 0
      then
         Fail ("legacy positional bgpd fields changed");
      else
         declare
            V : constant Cfg.Check_Result_T := Cfg.Check (P.Conf);
         begin
            if not V.Ok then
               Fail ("legacy positional bgpd model check: "
                     & US.To_String (V.Err));
            end if;
         end;
      end if;
   end;

   declare
      C : constant Cfg.Config_T := Typed_Config;
      V : constant Cfg.Check_Result_T := Cfg.Check (C);
      R : constant String := Omnid.Toml.Render (C);
      Typed_Block : constant String :=
        "[bgpd]" & LF
        & "enabled = true" & LF
        & "router_id = ""192.0.2.1""" & LF
        & "local_as = 65010" & LF
        & "fib_update = true" & LF
        & "neighbors = []" & LF
        & "networks = []" & LF
        & LF
        & "[bgpd.policy]" & LF
        & "defines = []" & LF
        & "rules = []" & LF;
   begin
      if not V.Ok then
         Fail ("typed control model check: " & US.To_String (V.Err));
      end if;
      if not Contains (R, Typed_Block) then
         Fail ("typed Put_Bgpd canonical bytes changed");
      end if;
   end;

   Expect_Reject
     ("composed bgpd resources are not verbatim native",
      "[bgpd]" & LF & "mode = ""native""" & LF
      & "config = ""AS 65010""" & LF
      & "[bgpd.resources]" & LF & "peer = ""AS 65020""" & LF,
      "resources");

   Expect_Reject
     ("native router_id conflict",
      "[bgpd]" & LF & "mode = ""native""" & LF
      & "router_id = ""192.0.2.1""" & LF & "config = ""AS 65010""" & LF,
      "mutually exclusive");
   Expect_Reject
     ("native local_as conflict",
      "[bgpd]" & LF & "mode = ""native""" & LF
      & "local_as = 0" & LF & "config = ""AS 65010""" & LF,
      "mutually exclusive");
   Expect_Reject
     ("native explicit fib_update conflict",
      "[bgpd]" & LF & "mode = ""native""" & LF
      & "fib_update = true" & LF & "config = ""AS 65010""" & LF,
      "mutually exclusive");
   Expect_Reject
     ("native empty neighbors conflict",
      "[bgpd]" & LF & "mode = ""native""" & LF
      & "neighbors = []" & LF & "config = ""AS 65010""" & LF,
      "mutually exclusive");
   Expect_Reject
     ("native empty networks conflict",
      "[bgpd]" & LF & "mode = ""native""" & LF
      & "networks = []" & LF & "config = ""AS 65010""" & LF,
      "mutually exclusive");
   Expect_Reject
     ("native nested neighbor conflict",
      "[bgpd]" & LF & "mode = ""native""" & LF
      & "config = ""AS 65010""" & LF
      & "[[bgpd.neighbors]]" & LF
      & "remote = ""203.0.113.10""" & LF & "remote_as = 65020" & LF
      & "extra = []" & LF,
      "mutually exclusive");
   Expect_Reject
     ("native nested empty neighbor conflict",
      "[bgpd]" & LF & "config = ""AS 65010""" & LF
      & "mode = ""native""" & LF
      & "[[bgpd.neighbors]]" & LF,
      "mutually exclusive");
   Expect_Reject
     ("native nested empty policy conflict",
      "[bgpd]" & LF & "mode = ""native""" & LF
      & "config = ""AS 65010""" & LF & "[bgpd.policy]" & LF,
      "mutually exclusive");
   Expect_Reject
     ("native nested policy lists conflict",
      "[bgpd]" & LF & "mode = ""native""" & LF
      & "config = ""AS 65010""" & LF & "[bgpd.policy]" & LF
      & "defines = []" & LF & "rules = []" & LF,
      "mutually exclusive");
   Expect_Reject
     ("native missing config",
      "[bgpd]" & LF & "mode = ""native""" & LF,
      "requires config");
   Expect_Reject
     ("native empty config",
      "[bgpd]" & LF & "mode = ""native""" & LF & "config = """"" & LF,
      "requires config");
   Expect_Reject
     ("config without native",
      "[bgpd]" & LF & "router_id = ""192.0.2.1""" & LF
      & "local_as = 65010" & LF & "config = ""AS 65010""" & LF,
      "requires native mode");
   Expect_Reject
     ("config with explicit typed mode",
      "[bgpd]" & LF & "mode = ""typed""" & LF
      & "router_id = ""192.0.2.1""" & LF
      & "local_as = 65010" & LF & "config = ""AS 65010""" & LF,
      "requires native mode");
   Expect_Reject
     ("unknown bgpd mode",
      "[bgpd]" & LF & "mode = ""bogus""" & LF
      & "router_id = ""192.0.2.1""" & LF & "local_as = 65010" & LF,
      "mode must be");

   declare
      C : Cfg.Config_T := Native_Config (False, "AS 65010");
   begin
      C.Bgpd.Router_Id := +"192.0.2.1";
      declare
         V : constant Cfg.Check_Result_T := Cfg.Check (C);
      begin
         if V.Ok or else not Contains (US.To_String (V.Err), "mutually exclusive") then
            Fail ("direct model native/typed conflict was not rejected");
         end if;
      end;
   end;
   declare
      C : Cfg.Config_T := Typed_Config;
   begin
      C.Bgpd.Native_Config := +"AS 65010";
      declare
         V : constant Cfg.Check_Result_T := Cfg.Check (C);
      begin
         if V.Ok or else not Contains (US.To_String (V.Err), "requires native mode") then
            Fail ("direct model typed mode accepted native text");
         end if;
      end;
   end;
   declare
      C : constant Cfg.Config_T := Native_Config (False, "");
      V : constant Cfg.Check_Result_T := Cfg.Check (C);
      G : constant Bg.Str_Result := Bg.Generate (C);
   begin
      if V.Ok or else not Contains (US.To_String (V.Err), "requires config") then
         Fail ("direct model native mode accepted missing config");
      end if;
      if G.Ok or else not Contains (US.To_String (G.Err), "requires config") then
         Fail ("direct native generation accepted missing config");
      end if;
   end;

   Ada.Directories.Create_Path (Root);
   declare
      --  At the hash input limit the final LF must already be present.
      Doc : String (1 .. Omnid.Sys.Max_Hash_Input - Banner'Length) :=
        (others => ' ');
   begin
      Doc (1 .. 9) := "AS 65010" & LF;
      Doc (10) := '#';
      Doc (Doc'Last) := LF;
      declare
         C : constant Cfg.Config_T := Native_Config (False, Doc);
         V : constant Cfg.Check_Result_T := Cfg.Check (C);
         G : constant Bg.Str_Result := Bg.Generate (C);
      begin
         if not V.Ok or else not G.Ok
           or else US.Length (G.Err) /= Omnid.Sys.Max_Hash_Input
         then
            Fail ("native artifact at the exact hash limit was rejected");
         else
            Seed (Art, US.To_String (G.Err));
            Is_Running := False;
            if not Bg.Verify (C, Art, H_Running'Access).Ok
              or else Contains (Bg.State_Line (Art, H_Running'Access), "<none>")
            then
               Fail ("exact-limit native artifact did not verify and hash");
            end if;
         end if;
      end;

      Doc (Doc'Last) := ' ';
      declare
         C : constant Cfg.Config_T := Native_Config (False, Doc);
         V : constant Cfg.Check_Result_T := Cfg.Check (C);
         G : constant Bg.Str_Result := Bg.Generate (C);
      begin
         if V.Ok or else G.Ok then
            Fail ("native artifact beyond the hash limit was accepted");
         end if;
      end;
   end;
   declare
      Old_C : constant Cfg.Config_T := Native_Config (True, "AS 65010" & LF);
      New_C : constant Cfg.Config_T := Native_Config (True, "AS 65020" & LF);
      G_Old : constant Bg.Str_Result := Bg.Generate (Old_C);
      G_New : constant Bg.Str_Result := Bg.Generate (New_C);
      V : Bg.Str_Result;
      D : US.Unbounded_String;
   begin
      Is_Running := True;
      Seed (Art, US.To_String (G_Old.Err));
      Clear_Ops;
      Apply_Config (New_C, Old_C);
      Expect_Ops ("changed native artifact", "stop;start;");
      if Omnid.Sys.Read_File_Or_Default (Art) /= G_New.Err then
         Fail ("native apply did not install the new artifact");
      end if;
      V := Bg.Verify (New_C, Art, H_Running'Access);
      if not V.Ok then
         Fail ("native verify after apply: " & US.To_String (V.Err));
      end if;
      D := +Bg.Drift (New_C, Old_C, Art, H_Running'Access);
      if D /= +"[]" then
         Fail ("converged native config reported drift: " & US.To_String (D));
      end if;

      Clear_Ops;
      Apply_Config (New_C, New_C);
      Expect_Ops ("unchanged native artifact", "");

      Seed (Art, "operator drift" & LF);
      D := +Bg.Drift (New_C, Old_C, Art, H_Running'Access);
      if not Contains (US.To_String (D), "bgpd.conf")
        or else not Contains (US.To_String (D), "mismatch")
      then
         Fail ("native artifact tamper was not reported as drift");
      end if;
      Clear_Ops;
      Apply_Config (New_C, Old_C);
      Expect_Ops ("native drift repair", "stop;start;");
      D := +Bg.Drift (New_C, Old_C, Art, H_Running'Access);
      if D /= +"[]" then
         Fail ("native drift remained after repair: " & US.To_String (D));
      end if;
   end;

   declare
      C : constant Cfg.Config_T := Native_Config (True, "AS 65010" & LF);
      Old_Bytes : constant String := "previous artifact" & LF;
      R : Bg.Str_Result;
   begin
      Seed (Art, Old_Bytes);
      Is_Running := True;
      Stop_Code := 1;
      Clear_Ops;
      R := Bg.Apply (Prepare_Fixture (C), C, Art, H_Running'Access, H_Stop'Access,
                     H_Start'Access, H_Reload'Access, H_Reset'Access);
      Expect_Ops ("native repair with unsuccessful stop", "stop;");
      if R.Ok or else not Is_Running
        or else Omnid.Sys.Read_File_Or_Default (Art) /= +Old_Bytes
        or else Bg.Drift (C, C, Art, H_Running'Access) = "[]"
      then
         Fail ("failed native stop did not preserve retryable artifact drift");
      end if;
      Stop_Code := 0;
      Clear_Ops;
      Apply_Config (C, C);
      Expect_Ops ("native repair retries after failed stop", "stop;start;");
   end;

   declare
      C : constant Cfg.Config_T := Native_Config (True, "AS 65010" & LF);
      R : Bg.Str_Result;
   begin
      Is_Running := False;
      Start_Code := 1;
      Clear_Ops;
      R := Bg.Apply (Prepare_Fixture (C), C, Art, H_Running'Access, H_Stop'Access,
                     H_Start'Access, H_Reload'Access, H_Reset'Access);
      Expect_Ops ("unsuccessful native start", "start;");
      if R.Ok or else not Contains (US.To_String (R.Err), "bgpd start")
        or else Contains (US.To_String (R.Err), Private_Diagnostic)
      then
         Fail ("native start did not report failure with opaque diagnostics");
      end if;
      Start_Code := 0;
   end;

   declare
      Old_C : constant Cfg.Config_T := Native_Config (True, "AS 65020" & LF);
      Disabled_C : constant Cfg.Config_T := Native_Config (False, "AS 65030" & LF);
      V : Bg.Str_Result;
   begin
      Is_Running := True;
      Clear_Ops;
      Apply_Config (Disabled_C, Old_C);
      Expect_Ops ("disabled native artifact", "stop;");
      V := Bg.Verify (Disabled_C, Art, H_Running'Access);
      if not V.Ok then
         Fail ("disabled native verify: " & US.To_String (V.Err));
      end if;
      Clear_Ops;
      Apply_Config (Old_C, Disabled_C);
      Expect_Ops ("stopped enabled native artifact", "start;");
   end;

   declare
      Old_C : constant Cfg.Config_T := Typed_Config;
      New_C : Cfg.Config_T := Typed_Config;
   begin
      New_C.Bgpd.Local_As := 65020;
      Is_Running := True;
      Seed (Art, US.To_String (Bg.Generate (Old_C).Err));
      Clear_Ops;
      Apply_Config (New_C, Old_C);
      Expect_Ops ("typed-to-typed control", "reload;");
   end;

   declare
      Old_C : Cfg.Config_T := Typed_Config;
      New_C : constant Cfg.Config_T := Native_Config (True, "AS 65030" & LF);
      N : Cfg.Bgpd_Neighbor_T;
   begin
      N.Remote := +"203.0.113.10";
      N.Remote_As := 65020;
      N.Md5_Key_File_Present := True;
      N.Md5_Key_File := +"/var/omnid/secrets/not-read-by-this-test";
      Cfg.Bgpd_Neighbor_Vector.Append (Old_C.Bgpd.Neighbors, N);
      Is_Running := True;
      Seed (Art,
            "neighbor 203.0.113.10 {" & LF
            & "    tcp md5sig key ""deadbeef""" & LF & "}" & LF);
      Clear_Ops;
      Apply_Config (New_C, Old_C);
      Expect_Ops ("typed MD5 to native transition", "stop;start;");
   end;

   declare
      Old_C : constant Cfg.Config_T := Native_Config (True, "AS 65030" & LF);
      New_C : constant Cfg.Config_T := Typed_Config;
   begin
      Is_Running := True;
      Clear_Ops;
      Apply_Config (New_C, Old_C);
      Expect_Ops ("native-to-typed transition", "stop;start;");
   end;

   declare
      C : constant Cfg.Config_T := Native_Config (False, "AS 65010");
      G : constant Bg.Str_Result := Bg.Generate (C);
      V : Bg.Str_Result;
   begin
      Validate_Code := 0;
      V := Bg.Validate (C, Root, H_Test'Access);
      if not V.Ok then
         Fail ("native Validate rejected staged bytes: " & US.To_String (V.Err));
      end if;
      if Validate_Text /= G.Err then
         Fail ("Validate did not stage the exact native Generate bytes");
      end if;
   end;
   declare
      C : constant Cfg.Config_T := Native_Config (False, "invalid native text");
      V : Bg.Str_Result;
   begin
      Validate_Code := 1;
      V := Bg.Validate (C, Root, H_Test'Access);
      Validate_Code := 0;
      if V.Ok or else not Contains
        (US.To_String (V.Err), "bgpd -n rejected the config")
        or else Contains (US.To_String (V.Err), Private_Diagnostic)
      then
         Fail ("native Validate did not report an opaque bgpd -n rejection");
      end if;
   end;

   if Failures = 0 then
      Ada.Text_IO.Put_Line
        ("PASS bgpd native parsing, model guards, rendering, and generation");
   end if;
end Bgpd_Native_Test;
