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
   Sentinel_Err : constant String :=
     "bgpd native config: expansion sentinel bytes are not supported";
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

   procedure Expect_Restricted (Token, Document : String) is
      C : constant Cfg.Config_T := Native_Config (False, Document);
      V : constant Cfg.Check_Result_T := Cfg.Check (C);
      G : constant Bg.Str_Result := Bg.Generate (C);
   begin
      if V.Ok then
         Fail ("Cfg.Check accepted restricted native token " & Token);
      elsif not Contains (US.To_String (V.Err), Token)
        or else not Contains (US.To_String (V.Err), "not supported")
      then
         Fail ("restricted " & Token & " model error is unclear: "
               & US.To_String (V.Err));
      end if;
      if G.Ok then
         Fail ("Generate accepted restricted native token " & Token);
      elsif not Contains (US.To_String (G.Err), Token)
        or else not Contains (US.To_String (G.Err), "not supported")
      then
         Fail ("restricted " & Token & " generation error is unclear: "
               & US.To_String (G.Err));
      end if;
   end Expect_Restricted;

   procedure Expect_Sentinel_Config_Reject
     (Name, Stage : String; C : Cfg.Config_T)
   is
      V : constant Cfg.Check_Result_T := Cfg.Check (C);
      G : constant Bg.Str_Result := Bg.Generate (C);
   begin
      if V.Ok then
         Fail (Name & " " & Stage & ": Cfg.Check accepted expansion sentinel");
      elsif US.To_String (V.Err) /= Sentinel_Err then
         Fail (Name & " " & Stage & ": wrong model sentinel error: "
               & US.To_String (V.Err));
      end if;
      if G.Ok then
         Fail (Name & " " & Stage & ": Generate accepted expansion sentinel");
      elsif US.To_String (G.Err) /= Sentinel_Err then
         Fail (Name & " " & Stage & ": wrong generation sentinel error: "
               & US.To_String (G.Err));
      end if;
   end Expect_Sentinel_Config_Reject;

   procedure Expect_Sentinel_Reject (Name, Document : String) is
      C : constant Cfg.Config_T := Native_Config (False, Document);
   begin
      Expect_Sentinel_Config_Reject (Name, "direct", C);
   end Expect_Sentinel_Reject;

   procedure Expect_Sentinel_Toml_Reject
     (Name, Input, Document, Canonical_Escape : String)
   is
      P : constant Omnid.Toml.Parse_Result_T := Omnid.Toml.Parse (Input);
   begin
      if not P.Ok then
         Fail (Name & ": handwritten escaped TOML parse: "
               & US.To_String (P.Err));
         return;
      end if;
      if US.To_String (P.Conf.Bgpd.Native_Config) /= Document then
         Fail (Name & ": handwritten TOML did not decode the sentinel byte");
      end if;
      Expect_Sentinel_Config_Reject
        (Name, "handwritten escaped TOML", P.Conf);
      declare
         Rendered : constant String := Omnid.Toml.Render (P.Conf);
         Q : constant Omnid.Toml.Parse_Result_T :=
           Omnid.Toml.Parse (Rendered);
      begin
         if not Contains (Rendered, Canonical_Escape) then
            Fail (Name & ": canonical TOML omitted " & Canonical_Escape);
         end if;
         if not Q.Ok then
            Fail (Name & ": canonical TOML parse: " & US.To_String (Q.Err));
            return;
         end if;
         if US.To_String (Q.Conf.Bgpd.Native_Config) /= Document then
            Fail (Name & ": canonical TOML changed the sentinel byte");
         end if;
         Expect_Sentinel_Config_Reject (Name, "canonical TOML", Q.Conf);
      end;
   end Expect_Sentinel_Toml_Reject;

   procedure Expect_Macro_Reject (Name, Document : String) is
      C : constant Cfg.Config_T := Native_Config (False, Document);
      V : constant Cfg.Check_Result_T := Cfg.Check (C);
      G : constant Bg.Str_Result := Bg.Generate (C);
   begin
      if V.Ok then
         Fail (Name & ": Cfg.Check accepted an unquoted macro reference");
      elsif not Contains (US.To_String (V.Err), "macro references are deferred")
      then
         Fail (Name & ": unclear model macro error: "
               & US.To_String (V.Err));
      end if;
      if G.Ok then
         Fail (Name & ": Generate accepted an unquoted macro reference");
      elsif not Contains (US.To_String (G.Err), "macro references are deferred")
      then
         Fail (Name & ": unclear generation macro error: "
               & US.To_String (G.Err));
      end if;
   end Expect_Macro_Reject;

   procedure Expect_Native_Accept (Name, Document : String) is
      C : constant Cfg.Config_T := Native_Config (False, Document);
      V : constant Cfg.Check_Result_T := Cfg.Check (C);
      G : constant Bg.Str_Result := Bg.Generate (C);
   begin
      if not V.Ok then
         Fail (Name & " model control: " & US.To_String (V.Err));
      end if;
      if not G.Ok then
         Fail (Name & " generation control: " & US.To_String (G.Err));
      end if;
   end Expect_Native_Accept;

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

   Root : constant String := "/tmp/omnid-bgpd-native-test";
   Art  : constant String := Root & "/bgpd.conf";
   Is_Running : Boolean := True;
   Validate_Code : Integer := 0;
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
      Is_Running := False;
      return (Ok => True, Code => 0, Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Stop;

   function H_Start return Bg.Run_R is
   begin
      US.Append (Ops, "start;");
      Is_Running := True;
      return (Ok => True, Code => 0, Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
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

   function H_Test (Path : String) return Bg.Run_R is
   begin
      Validate_Text := Omnid.Sys.Read_File_Or_Default (Path);
      return
        (Ok => True, Code => Validate_Code,
         Outp => US.Null_Unbounded_String,
         Err => (if Validate_Code = 0 then US.Null_Unbounded_String
                 else +"staged native syntax error"),
         Rpc => US.Null_Unbounded_String);
   end H_Test;

   procedure Apply_Config (C, Old : Cfg.Config_T) is
      R : constant Bg.Str_Result :=
        Bg.Apply (C, Old, Art, H_Running'Access, H_Stop'Access,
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

   Native_Include_Doc : constant String :=
     "AS 65010" & LF
     & "include ""{{resource:peer}}""" & LF
     & "fib-update no" & LF;

   Native_Include_Resource : constant String :=
     "# """""" and include are comment text in a resource" & LF
     & "neighbor 203.0.113.10 {" & LF
     & "    descr ""managed peer""" & LF
     & "    remote-as 65020" & LF
     & "}" & LF;

   Include_Input : constant String :=
     "[bgpd]" & LF
     & "enabled = false" & LF
     & "mode = ""native""" & LF
     & "config = '''" & LF
     & Native_Include_Doc
     & "'''" & LF
     & "[bgpd.resources]" & LF
     & "peer = '''" & LF
     & Native_Include_Resource
     & "'''" & LF;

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
      P : constant Omnid.Toml.Parse_Result_T :=
        Omnid.Toml.Parse (Include_Input);
   begin
      if not P.Ok then
         Fail ("managed include parse: " & US.To_String (P.Err));
      else
         declare
            V : constant Cfg.Check_Result_T := Cfg.Check (P.Conf);
            G : constant Bg.Str_Result := Bg.Generate (P.Conf);
            Want : constant String :=
              Banner & "AS 65010" & LF & Native_Include_Resource
              & "fib-update no" & LF;
         begin
            if not V.Ok then
               Fail ("managed include model check: " & US.To_String (V.Err));
            end if;
            if not G.Ok then
               Fail ("managed include generation: " & US.To_String (G.Err));
            elsif US.To_String (G.Err) /= Want then
               Fail ("managed include was not expanded to exact inline bytes");
            end if;
            declare
               R : constant String := Omnid.Toml.Render (P.Conf);
               Q : constant Omnid.Toml.Parse_Result_T := Omnid.Toml.Parse (R);
            begin
               if not Q.Ok then
                  Fail ("managed include canonical reparse: "
                        & US.To_String (Q.Err));
               elsif not Cfg.Rec_Maps.Contains
                 (Q.Conf.Bgpd.Native_Resources, "peer")
               then
                  Fail ("managed include resource did not survive TOML round-trip");
               else
                  declare
                     Got : constant Bg.Str_Result := Bg.Generate (Q.Conf);
                  begin
                     if not Got.Ok or else Got.Err /= G.Err then
                        Fail ("managed include changed during canonical round-trip");
                     end if;
                  end;
               end if;
            end;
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
      Doc : constant String :=
        "include ""{{resource:network}}""" & LF
        & "include '{{resource:network}}'";
      Resource : constant String := "network 192.0.2.0/24";
      C : Cfg.Config_T := Native_Config (False, Doc);
   begin
      Cfg.Rec_Maps.Insert (C.Bgpd.Native_Resources, "network", Resource);
      declare
         V : constant Cfg.Check_Result_T := Cfg.Check (C);
         G : constant Bg.Str_Result := Bg.Generate (C);
      begin
         if not V.Ok then
            Fail ("repeated managed include model check: "
                  & US.To_String (V.Err));
         end if;
         if not G.Ok then
            Fail ("repeated managed include generation: "
                  & US.To_String (G.Err));
         elsif US.To_String (G.Err) /=
           Banner & Resource & LF & Resource & LF
         then
            Fail ("repeated include or missing-resource-LF expansion differs");
         end if;
      end;
   end;

   declare
      Doc : constant String :=
        "AS 65010" & LF
        & "# a spliced comment \" & LF
        & "continues here" & LF
        & "descr foo\bar" & LF
        & "descr 'single\quote'" & LF;
      C : constant Cfg.Config_T := Native_Config (False, Doc);
      G : constant Bg.Str_Result := Bg.Generate (C);
   begin
      if not G.Ok then
         Fail ("escaped native document generation: " & US.To_String (G.Err));
      elsif US.To_String (G.Err) /= Banner & Doc then
         Fail ("native bytes changed without a managed include");
      end if;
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

   Expect_Reject
     ("unmanaged bgpd include path",
      "[bgpd]" & LF & "mode = ""native""" & LF
      & "config = '''" & LF
      & "include ""/etc/bgpd.extra""" & LF
      & "'''" & LF,
      "include is not supported");
   Expect_Reject
     ("unquoted bgpd resource reference",
      "[bgpd]" & LF & "mode = ""native""" & LF
      & "config = ""include {{resource:peer}}""" & LF
      & "[bgpd.resources]" & LF & "peer = ""AS 65020""" & LF,
      "include is not supported");
   Expect_Reject
     ("unknown managed bgpd resource",
      "[bgpd]" & LF & "mode = ""native""" & LF
      & "config = 'include ""{{resource:missing}}""'" & LF,
      "unknown managed resource");
   Expect_Reject
     ("nested managed bgpd include",
      "[bgpd]" & LF & "mode = ""native""" & LF
      & "config = 'include ""{{resource:outer}}""'" & LF
      & "[bgpd.resources]" & LF
      & "outer = 'include ""{{resource:inner}}""'" & LF
      & "inner = ""AS 65020""" & LF,
      "nested include is not supported");
   Expect_Reject
     ("escaped nested managed bgpd include",
      "[bgpd]" & LF & "mode = ""native""" & LF
      & "config = 'include ""{{resource:outer}}""'" & LF
      & "[bgpd.resources]" & LF
      & "outer = '''in\clude ""/etc/bgpd.extra""'''" & LF,
      "nested include is not supported");
   Expect_Reject
     ("invalid declared bgpd resource name",
      "[bgpd]" & LF & "mode = ""native""" & LF
      & "config = ""AS 65010""" & LF
      & "[bgpd.resources]" & LF
      & """bad name"" = ""AS 65020""" & LF,
      "bad resource name");
   Expect_Reject
     ("typed bgpd resource block",
      "[bgpd]" & LF & "enabled = false" & LF
      & "[bgpd.resources]" & LF & "foo = ""AS 65020""" & LF,
      "requires native mode");
   Expect_Reject
     ("typed empty bgpd resource block",
      "[bgpd]" & LF & "enabled = false" & LF
      & "[bgpd.resources]" & LF,
      "requires native mode");
   Expect_Reject
     ("non-initial bgpd include directive",
      "[bgpd]" & LF & "mode = ""native""" & LF
      & "config = 'AS 65010 include ""{{resource:peer}}""'" & LF
      & "[bgpd.resources]" & LF & "peer = ""AS 65020""" & LF,
      "include is not supported");
   Expect_Reject
     ("restricted token inside bgpd resource",
      "[bgpd]" & LF & "mode = ""native""" & LF
      & "config = 'include ""{{resource:peer}}""'" & LF
      & "[bgpd.resources]" & LF
      & "peer = 'socket ""/var/run/bgpd.sock""'" & LF,
      "not supported");
   Expect_Reject
     ("macro inside bgpd resource",
      "[bgpd]" & LF & "mode = ""native""" & LF
      & "config = 'include ""{{resource:peer}}""'" & LF
      & "[bgpd.resources]" & LF & "peer = ""$x""" & LF,
      "macro references are deferred");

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
      C : Cfg.Config_T := Typed_Config;
   begin
      Cfg.Rec_Maps.Insert (C.Bgpd.Native_Resources, "peer", "AS 65020");
      declare
         V : constant Cfg.Check_Result_T := Cfg.Check (C);
      begin
         if V.Ok or else not Contains
           (US.To_String (V.Err), "requires native mode")
         then
            Fail ("direct model typed mode accepted native resources");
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

   declare
      C     : Cfg.Config_T := Cfg.Empty_Config;
      Chunk : US.Unbounded_String;
      Big   : US.Unbounded_String;
      Doc   : US.Unbounded_String;
   begin
      for I in 1 .. 1024 loop
         US.Append (Chunk, "x");
      end loop;
      for I in 1 .. 1024 loop
         US.Append (Big, Chunk);
      end loop;
      for I in 1 .. 16 loop
         US.Append (Doc, "include ""{{resource:big}}""" & LF);
      end loop;
      C.Management.Protect := False;
      C.Bgpd.Present := True;
      C.Bgpd.Enabled := False;
      C.Bgpd.Mode_Native := True;
      C.Bgpd.Native_Config := Doc;
      Cfg.Rec_Maps.Insert
        (C.Bgpd.Native_Resources, "big", US.To_String (Big));
      declare
         V : constant Cfg.Check_Result_T := Cfg.Check (C);
         G : constant Bg.Str_Result := Bg.Generate (C);
      begin
         if V.Ok then
            Fail ("expanded native bgpd artifact has no model size cap");
         elsif not Contains
           (US.To_String (V.Err),
            "expanded native bgpd config exceeds 15728640 bytes")
         then
            Fail ("expanded bgpd cap: wrong model rejection: "
                  & US.To_String (V.Err));
         end if;
         if G.Ok then
            Fail ("expanded native bgpd artifact has no generation size cap");
         elsif not Contains
           (US.To_String (G.Err),
            "expanded native bgpd config exceeds 15728640 bytes")
         then
            Fail ("expanded bgpd cap: wrong generation rejection: "
                  & US.To_String (G.Err));
         end if;
      end;
   end;

   Ada.Directories.Create_Path (Root);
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
      Doc : constant String := "include ""{{resource:network}}""" & LF;
      Old_C : Cfg.Config_T := Native_Config (True, Doc);
      New_C : Cfg.Config_T := Native_Config (True, Doc);
   begin
      Cfg.Rec_Maps.Insert
        (Old_C.Bgpd.Native_Resources, "network", "network 192.0.2.0/24");
      Cfg.Rec_Maps.Insert
        (New_C.Bgpd.Native_Resources, "network", "network 198.51.100.0/24");
      declare
         G_Old : constant Bg.Str_Result := Bg.Generate (Old_C);
         G_New : constant Bg.Str_Result := Bg.Generate (New_C);
      begin
         Is_Running := True;
         Seed (Art, US.To_String (G_Old.Err));
         Clear_Ops;
         Apply_Config (New_C, Old_C);
         Expect_Ops ("resource-only native artifact change", "stop;start;");
         if Omnid.Sys.Read_File_Or_Default (Art) /= G_New.Err then
            Fail ("resource-only native apply installed stale bytes");
         end if;
         Clear_Ops;
         Apply_Config (New_C, New_C);
         Expect_Ops ("unchanged native resource map", "");
      end;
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
      then
         Fail ("native Validate did not preserve the bgpd -n rejection");
      end if;
   end;

   Expect_Restricted
     ("include", "include ""/etc/bgpd.extra""" & LF);
   Expect_Restricted
     ("md5sig",
      "neighbor 203.0.113.10 {" & LF
      & "    tcp md5sig key ""deadbeef""" & LF & "}" & LF);
   Expect_Restricted
     ("ipsec", "ipsec 203.0.113.10" & LF);
   Expect_Restricted
     ("socket", "socket ""/var/run/bgpd.sock""" & LF);
   Expect_Restricted
     ("dump", "dump ""/tmp/bgpd.dump""" & LF);
   Expect_Restricted
     ("include", "in\clude ""/etc/bgpd.extra""" & LF);
   Expect_Restricted
     ("include", "in\" & LF & "clude ""/etc/bgpd.extra""" & LF);
   Expect_Restricted
     ("md5sig", "tcp md5\sig key ""deadbeef""" & LF);
   Expect_Restricted
     ("md5sig", "tcp md5\" & LF & "sig key ""deadbeef""" & LF);
   Expect_Restricted
     ("ipsec", "ip\sec 203.0.113.10" & LF);
   Expect_Restricted
     ("socket", "so\cket ""/var/run/bgpd.sock""" & LF);
   Expect_Restricted
     ("dump", "du\mp ""/tmp/bgpd.dump""" & LF);
   Expect_Restricted
     ("include", "# two backslashes leave a real newline \\" & LF
      & "include ""/etc/bgpd.extra""" & LF);

   Expect_Sentinel_Reject
     ("include 0x01", "in" & ASCII.SOH & "clude /etc/bgpd.extra" & LF);
   Expect_Sentinel_Reject
     ("md5sig 0x01", "tcp md5" & ASCII.SOH & "sig key deadbeef" & LF);
   Expect_Sentinel_Reject
     ("ipsec 0x01", "ip" & ASCII.SOH & "sec 203.0.113.10" & LF);
   Expect_Sentinel_Reject
     ("socket 0x01", "so" & ASCII.SOH & "cket /var/run/bgpd.sock" & LF);
   Expect_Sentinel_Reject
     ("dump 0x01", "du" & ASCII.SOH & "mp /tmp/bgpd.dump" & LF);
   Expect_Sentinel_Reject
     ("include 0x02", "in" & ASCII.STX & "clude /etc/bgpd.extra" & LF);
   Expect_Sentinel_Reject
     ("md5sig 0x02", "tcp md5" & ASCII.STX & "sig key deadbeef" & LF);
   Expect_Sentinel_Reject
     ("ipsec 0x02", "ip" & ASCII.STX & "sec 203.0.113.10" & LF);
   Expect_Sentinel_Reject
     ("socket 0x02", "so" & ASCII.STX & "cket /var/run/bgpd.sock" & LF);
   Expect_Sentinel_Reject
     ("dump 0x02", "du" & ASCII.STX & "mp /tmp/bgpd.dump" & LF);
   Expect_Sentinel_Reject
     ("comment 0x01", "# sentinel " & ASCII.SOH & " in a comment" & LF
      & "AS 65010" & LF);
   Expect_Sentinel_Reject
     ("quote 0x02", "descr " & Dq & "sentinel " & ASCII.STX
      & " in a quote" & Dq & LF);

   Expect_Sentinel_Toml_Reject
     ("escaped TOML include 0x01",
      "[bgpd]" & LF & "enabled = false" & LF & "mode = ""native""" & LF
      & "config = ""in\u0001clude /etc/bgpd.extra""" & LF,
      "in" & ASCII.SOH & "clude /etc/bgpd.extra", "\u0001");
   Expect_Sentinel_Toml_Reject
     ("escaped TOML md5sig 0x02",
      "[bgpd]" & LF & "enabled = false" & LF & "mode = ""native""" & LF
      & "config = ""tcp md5\u0002sig key deadbeef""" & LF,
      "tcp md5" & ASCII.STX & "sig key deadbeef", "\u0002");

   Expect_Native_Accept
     ("commented restricted tokens",
      "# include md5sig ipsec socket dump" & LF
      & "AS 65010 # include md5sig ipsec socket dump" & LF);
   Expect_Native_Accept
     ("comment backslash-LF continuation",
      "# this comment continues \" & LF
      & "include md5sig ipsec socket dump are still comment text" & LF
      & "AS 65010" & LF);
   Expect_Native_Accept
     ("double-quoted restricted tokens and escaped quote",
      "neighbor 203.0.113.10 {" & LF
      & "    descr ""escaped \"" quote; include md5sig ipsec socket dump""" & LF
      & "    remote-as 65020" & LF & "}" & LF);
   Expect_Native_Accept
     ("single-quoted restricted tokens",
      "neighbor 203.0.113.10 {" & LF
      & "    descr 'include md5sig ipsec socket dump'" & LF
      & "    remote-as 65020" & LF & "}" & LF);
   Expect_Native_Accept
     ("one backslash before quoted quote",
      "descr " & Dq & "one\" & Dq
      & " include md5sig ipsec socket dump" & Dq & LF);
   Expect_Native_Accept
     ("two backslashes before quoted quote",
      "descr " & Dq & "two\\" & Dq
      & " include md5sig ipsec socket dump" & Dq & LF);
   Expect_Native_Accept
     ("three backslashes before quoted quote",
      "descr " & Dq & "three\\\" & Dq
      & " include md5sig ipsec socket dump" & Dq & LF);
   Expect_Native_Accept
     ("four backslashes before quoted quote",
      "descr " & Dq & "four\\\\" & Dq
      & " include md5sig ipsec socket dump" & Dq & LF);

   Expect_Macro_Reject
     ("macro-generated include",
      "x = ""include""" & LF & "$x ""/etc/bgpd.extra""" & LF);
   Expect_Macro_Reject
     ("embedded macro reference", "prefix$x" & LF);
   Expect_Macro_Reject
     ("escaped macro reference", "\$x ""/etc/bgpd.extra""" & LF);
   Expect_Native_Accept
     ("quoted and commented macro references",
      "# $x include" & LF
      & "descr " & Dq & "$x include" & Dq & LF
      & "descr '$x md5sig'" & LF);
   Expect_Native_Accept
     ("continued comment macro reference",
      "# continued \" & LF & "$x include" & LF & "AS 65010" & LF);

   if Failures = 0 then
      Ada.Text_IO.Put_Line
        ("PASS bgpd native parsing, model guards, rendering, and generation");
   end if;
end Bgpd_Native_Test;
