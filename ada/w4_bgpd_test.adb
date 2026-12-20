--  w4_bgpd_test — the W4.5.7 differential harness (Ada side).
--
--  Usage: w4_bgpd_test <fixture-root>
--
--  Seams: running is the <root>/svc-down flag; `bgpd -n` results
--  come from <root>/checkconf-result.txt (ok | fail:<stderr> |
--  failout:<stdout> | err:<rpc>); the artifact is DIRECT file I/O
--  at <root>/bgpd-artifact.conf (the child may touch this one);
--  stop/start/reload/neighbor-reset RECORD (never execute) with
--  the <root>/stop-fail / start-fail / no-come-up / reload-fail /
--  reset-fail / reset-err script arms; start flips svc-down
--  away (the daemon came up) unless no-come-up is present.  The
--  md5 rotation syslog goes through the REAL Sys.Syslog on both
--  sides (identical messages; not part of the compared
--  transcript).  md5 secrets live at the REAL /var/omnid/secrets
--  paths (the path grammar is fixed); the run_bgpd.sh driver
--  seeds them — this harness only READS.
with Ada.Command_Line;
with Ada.Directories;
with Ada.Text_IO;
with Ada.Strings.Unbounded;
with Interfaces;
with Omnid.Cfg;
with Omnid.Bgpd;
with Omnid.Sys;

procedure W4_Bgpd_Test is

   package US  renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;
   package Bg  renames Omnid.Bgpd;
   package Sys renames Omnid.Sys;

   Root  : constant String := Ada.Command_Line.Argument (1);
   Tmpd  : constant String := Root & "/tmpb";

   function Fixture_Validator (Path, Content : String) return Bg.Run_R is
      pragma Unreferenced (Path, Content);
   begin return (Ok => True, Code => 0, others => <>); end Fixture_Validator;
   function Prepare_Fixture (C : Cfg.Config_T) return Bg.Prepared is
     (Bg.Prepare (C, Tmpd, Fixture_Validator'Access));
   Art   : constant String := Root & "/bgpd-artifact.conf";

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   -------------------
   --  case helpers  --
   -------------------
   procedure P (Line : String) is
   begin
      Ada.Text_IO.Put_Line (Line);
   end P;

   function Escape (S : String) return String is
      Acc : US.Unbounded_String;
   begin
      for I in S'Range loop
         if S (I) = ASCII.LF then
            US.Append (Acc, "\n");
         elsif S (I) = '\' then
            US.Append (Acc, "\\");
         elsif S (I) = ASCII.HT then
            US.Append (Acc, "\t");
         else
            US.Append (Acc, S (I));
         end if;
      end loop;
      return US.To_String (Acc);
   end Escape;

   procedure Report (Tag : String; R : Bg.Str_Result) is
   begin
      if R.Ok then
         P (Tag & "=ok");
      else
         P (Tag & "=err:" & US.To_String (R.Err));
      end if;
   end Report;

   procedure Report_Text (Tag : String; R : Bg.Str_Result) is
   begin
      if R.Ok then
         P (Tag & "=" & Escape (US.To_String (R.Err)));
      else
         P (Tag & "=err:" & US.To_String (R.Err));
      end if;
   end Report_Text;

   procedure Seed (Path : String; Content : String) is
      W : constant Sys.Op_Status :=
        Sys.Atomic_Write (Path, Content, 8#600#);
      pragma Unreferenced (W);
   begin
      null;
   end Seed;

   procedure Quiet_Delete (Path : String) is
   begin
      begin
         Ada.Directories.Delete_File (Path);
      exception
         when others => null;
      end;
   end Quiet_Delete;

   ----------------------------
   --  the ops seam (harness) --
   ----------------------------
   function H_Running return Bg.Bool_R is
   begin
      return Bg.Bool_R'
        (Ok    => True,
         Value => not Ada.Directories.Exists (Root & "/svc-down"),
         Err   => US.Null_Unbounded_String);
   end H_Running;

   function H_Test (Path, Content : String) return Bg.Run_R is
      pragma Unreferenced (Content);
      pragma Unreferenced (Path);
      Text : constant String :=
        US.To_String
          (Sys.Read_File_Or_Default (Root & "/checkconf-result.txt"));
   begin
      if Text'Length >= 4
        and then Text (Text'First .. Text'First + 3) = "err:"
      then
         return Bg.Run_R'
           (Ok   => False, Code => 0,
            Outp => US.Null_Unbounded_String,
            Err  => US.Null_Unbounded_String,
            Rpc  => +(Text (Text'First + 4 .. Text'Last)));
      elsif Text'Length >= 7
        and then Text (Text'First .. Text'First + 6) = "failout"
      then
         return Bg.Run_R'
           (Ok   => True, Code => 1,
            Outp => +(Text (Text'First + 8 .. Text'Last)),
            Err  => US.Null_Unbounded_String,
            Rpc  => US.Null_Unbounded_String);
      elsif Text'Length >= 4
        and then Text (Text'First .. Text'First + 3) = "fail"
      then
         return Bg.Run_R'
           (Ok   => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +(Text (Text'First + 5 .. Text'Last)),
            Rpc  => US.Null_Unbounded_String);
      else
         return Bg.Run_R'
           (Ok   => True, Code => 0,
            Outp => US.Null_Unbounded_String,
            Err  => US.Null_Unbounded_String,
            Rpc  => US.Null_Unbounded_String);
      end if;
   end H_Test;

   function H_Stop return Bg.Run_R is
   begin
      Ada.Text_IO.Put_Line ("a.svc_stop bgpd");
      if Ada.Directories.Exists (Root & "/stop-fail") then
         return Bg.Run_R'
           (Ok   => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +"harness-scripted failure",
            Rpc  => US.Null_Unbounded_String);
      end if;
      return Bg.Run_R'
        (Ok   => True, Code => 0,
         Outp => US.Null_Unbounded_String,
         Err  => US.Null_Unbounded_String,
         Rpc  => US.Null_Unbounded_String);
   end H_Stop;

   function H_Start return Bg.Run_R is
   begin
      Ada.Text_IO.Put_Line ("a.svc_start bgpd");
      if Ada.Directories.Exists (Root & "/start-fail") then
         return Bg.Run_R'
           (Ok   => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +"harness-scripted failure",
            Rpc  => US.Null_Unbounded_String);
      end if;
      --  the daemon came up: flip the running flag away, unless
      --  the no-come-up arm is scripted
      if not Ada.Directories.Exists (Root & "/no-come-up") then
         Quiet_Delete (Root & "/svc-down");
      end if;
      return Bg.Run_R'
        (Ok   => True, Code => 0,
         Outp => US.Null_Unbounded_String,
         Err  => US.Null_Unbounded_String,
         Rpc  => US.Null_Unbounded_String);
   end H_Start;

   function H_Reload return Bg.Run_R is
   begin
      Ada.Text_IO.Put_Line ("a.svc_reload bgpd");
      if Ada.Directories.Exists (Root & "/reload-fail") then
         return Bg.Run_R'
           (Ok   => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +"harness-scripted failure",
            Rpc  => US.Null_Unbounded_String);
      end if;
      return Bg.Run_R'
        (Ok   => True, Code => 0,
         Outp => US.Null_Unbounded_String,
         Err  => US.Null_Unbounded_String,
         Rpc  => US.Null_Unbounded_String);
   end H_Reload;

   function H_Neighbor_Reset (Peer : String) return Bg.Run_R is
   begin
      Ada.Text_IO.Put_Line ("a.neighbor_reset " & Peer);
      if Ada.Directories.Exists (Root & "/reset-err") then
         return Bg.Run_R'
           (Ok   => False, Code => 0,
            Outp => US.Null_Unbounded_String,
            Err  => US.Null_Unbounded_String,
            Rpc  => +"stub refused by harness");
      end if;
      if Ada.Directories.Exists (Root & "/reset-fail") then
         return Bg.Run_R'
           (Ok   => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +"harness-scripted failure",
            Rpc  => US.Null_Unbounded_String);
      end if;
      return Bg.Run_R'
        (Ok   => True, Code => 0,
         Outp => US.Null_Unbounded_String,
         Err  => US.Null_Unbounded_String,
         Rpc  => US.Null_Unbounded_String);
   end H_Neighbor_Reset;

   -------------------
   --  config builders (field-for-field the oracle's TOML
   --  configs; parse-only cases marked below)
   -------------------
   function Base_N
     (Remote   : String;
      Remote_As : Interfaces.Unsigned_32)
      return Cfg.Bgpd_Neighbor_T
   is
      N : Cfg.Bgpd_Neighbor_T;
   begin
      N.Remote    := +Remote;
      N.Remote_As := Remote_As;
      return N;
   end Base_N;

   procedure Set_Section
     (B        : in out Cfg.Bgpd_Section_T;
      Enabled  : Boolean;
      Router   : String;
      Local_As : Interfaces.Unsigned_32;
      Fib      : Boolean)
   is
   begin
      B.Present    := True;
      B.Enabled    := Enabled;
      B.Router_Id  := +Router;
      B.Local_As  := Local_As;
      B.Fib_Update := Fib;
   end Set_Section;

   --  the full config (the bgpd.rs unit test): two neighbors,
   --  a network, defines + rules
   function Cfg_Full (Enabled : Boolean) return Cfg.Config_T is
      C  : Cfg.Config_T := Cfg.Empty_Config;
      N1 : Cfg.Bgpd_Neighbor_T := Base_N ("203.0.113.10", 65010);
      N2 : Cfg.Bgpd_Neighbor_T := Base_N ("198.51.100.7", 65020);
   begin
      N1.Description_Present := True;
      N1.Description := +"transit A";
      N1.Multihop_Present := True;
      N1.Multihop := 2;
      N1.Local_Address_Present := True;
      N1.Local_Address := +"192.0.2.1";
      Set_Section (C.Bgpd, Enabled, "192.0.2.1", 65000, False);
      C.Bgpd.Networks.Append ("203.0.113.0/24");
      C.Bgpd.Policy.Defines.Append
        ("prefix-set my-imports { 203.0.113.0/24, 198.51.100.0/24 }");
      C.Bgpd.Policy.Defines.Append ("rtr 192.0.2.10 port 3323");
      C.Bgpd.Policy.Rules.Append
        ("allow from 203.0.113.10 prefix-set my-imports");
      C.Bgpd.Policy.Rules.Append ("deny from any AS 65020*");
      C.Bgpd.Neighbors.Append (N1);
      C.Bgpd.Neighbors.Append (N2);
      return C;
   end Cfg_Full;

   --  route-reflector both arms, v6 neighbor, extras
   function Cfg_RR return Cfg.Config_T is
      C  : Cfg.Config_T := Cfg.Empty_Config;
      N1 : Cfg.Bgpd_Neighbor_T := Base_N ("203.0.113.10", 65010);
      N2 : Cfg.Bgpd_Neighbor_T := Base_N ("2001:db8::10", 65010);
      N3 : Cfg.Bgpd_Neighbor_T := Base_N ("198.51.100.7", 65000);
   begin
      N1.Route_Reflector := True;
      N1.Extra.Append ("max-prefix 1000 restart 5");
      N2.Extra.Append ("allow from any");
      N3.Local_Address_Present := True;
      N3.Local_Address := +"192.0.2.1";
      N3.Route_Reflector := True;
      N3.Cluster_Id_Present := True;
      N3.Cluster_Id := +"192.0.2.99";
      Set_Section (C.Bgpd, True, "192.0.2.1", 65000, True);
      C.Bgpd.Neighbors.Append (N1);
      C.Bgpd.Neighbors.Append (N2);
      C.Bgpd.Neighbors.Append (N3);
      return C;
   end Cfg_RR;

   --  one md5 neighbor; which secret reference varies per case
   function Cfg_Md5_N (Key_Path : String) return Cfg.Config_T is
      C : Cfg.Config_T := Cfg.Empty_Config;
      N : Cfg.Bgpd_Neighbor_T := Base_N ("203.0.113.10", 65010);
   begin
      N.Md5_Key_File_Present := True;
      N.Md5_Key_File := +Key_Path;
      Set_Section (C.Bgpd, True, "192.0.2.1", 65000, True);
      C.Bgpd.Neighbors.Append (N);
      return C;
   end Cfg_Md5_N;

   function Cfg_Md5_P (Pass_Path : String) return Cfg.Config_T is
      C : Cfg.Config_T := Cfg.Empty_Config;
      N : Cfg.Bgpd_Neighbor_T := Base_N ("203.0.113.10", 65010);
   begin
      N.Md5_Password_File_Present := True;
      N.Md5_Password_File := +Pass_Path;
      Set_Section (C.Bgpd, True, "192.0.2.1", 65000, True);
      C.Bgpd.Neighbors.Append (N);
      return C;
   end Cfg_Md5_P;

   --  parse-ONLY parity (check() rejects both-set): the
   --  adapter's `_ => None` arm — no clause, no error
   function Cfg_Both_Md5 return Cfg.Config_T is
      C : Cfg.Config_T := Cfg.Empty_Config;
      N : Cfg.Bgpd_Neighbor_T := Base_N ("203.0.113.10", 65010);
   begin
      N.Md5_Key_File_Present := True;
      N.Md5_Key_File := +"/var/omnid/secrets/omnid-bgpd-key";
      N.Md5_Password_File_Present := True;
      N.Md5_Password_File := +"/var/omnid/secrets/omnid-bgpd-pass";
      Set_Section (C.Bgpd, False, "192.0.2.1", 65000, True);
      C.Bgpd.Neighbors.Append (N);
      return C;
   end Cfg_Both_Md5;

   --  parse-ONLY parity: the bad md5 reference path
   function Cfg_Bad_Path return Cfg.Config_T is
   begin
      return Cfg_Md5_N ("/etc/key");
   end Cfg_Bad_Path;

   Sec : constant String := "/var/omnid/secrets/";

begin
   Ada.Directories.Create_Path (Tmpd);
   Seed (Root & "/checkconf-result.txt", "ok");

   --  g.* : generate ---------------------------------------------
   Report_Text ("g.empty", Bg.Generate (Cfg.Empty_Config));
   Report_Text ("g.full", Bg.Generate (Cfg_Full (True)));
   Report_Text ("g.stopped", Bg.Generate (Cfg_Full (False)));
   Report_Text ("g.rr", Bg.Generate (Cfg_RR));
   Report_Text ("g.md5key",
     Bg.Generate (Cfg_Md5_N (Sec & "omnid-bgpd-key")));
   Report_Text ("g.md5pass",
     Bg.Generate (Cfg_Md5_P (Sec & "omnid-bgpd-pass")));
   Report_Text ("g.md5pass_bad",
     Bg.Generate (Cfg_Md5_P (Sec & "omnid-bgpd-pwbad")));
   Report_Text ("g.md5pass_long",
     Bg.Generate (Cfg_Md5_P (Sec & "omnid-bgpd-pwlong")));
   Report_Text ("g.md5key_odd",
     Bg.Generate (Cfg_Md5_N (Sec & "omnid-bgpd-odd")));
   Report_Text ("g.md5key_nonhex",
     Bg.Generate (Cfg_Md5_N (Sec & "omnid-bgpd-nonhex")));
   Report_Text ("g.md5key_long",
     Bg.Generate (Cfg_Md5_N (Sec & "omnid-bgpd-keylong")));
   Report_Text ("g.md5key_empty",
     Bg.Generate (Cfg_Md5_N (Sec & "omnid-bgpd-keyempty")));
   Report_Text ("g.md5key_missing",
     Bg.Generate (Cfg_Md5_N (Sec & "omnid-bgpd-keymiss")));
   Report_Text ("g.both_md5", Bg.Generate (Cfg_Both_Md5));
   Report_Text ("g.badpath", Bg.Generate (Cfg_Bad_Path));

   --  v.md5.* : valid_md5_content (pure) ------------------------
   Report ("v.md5.ok", Bg.Valid_Md5_Content ("deadbeefcafe0102"));
   Report ("v.md5.odd", Bg.Valid_Md5_Content ("ABCDE"));
   Report ("v.md5.nonhex", Bg.Valid_Md5_Content ("deadbeffzz"));
   Report ("v.md5.empty", Bg.Valid_Md5_Content (""));
   declare
      Long : constant String (1 .. 130) := (others => 'a');
   begin
      Report ("v.md5.long", Bg.Valid_Md5_Content (Long));
   end;

   --  val.* : validate -------------------------------------------
   Report ("val.ok", Bg.Validate (Cfg_Full (True), Tmpd,
                                   H_Test'Access));
   Report ("val.unmanaged", Bg.Validate (Cfg.Empty_Config, Tmpd,
                                          H_Test'Access));
   Seed (Root & "/checkconf-result.txt",
     "fail:bgpd: line 1: syntax error");
   Report ("val.fail", Bg.Validate (Cfg_Full (True), Tmpd,
                                    H_Test'Access));
   Seed (Root & "/checkconf-result.txt", "failout:stdout cfg error");
   Report ("val.failout", Bg.Validate (Cfg_Full (True), Tmpd,
                                        H_Test'Access));
   Seed (Root & "/checkconf-result.txt",
     "err:stub refused by harness");
   Report ("val.rpc", Bg.Validate (Cfg_Full (True), Tmpd,
                                   H_Test'Access));
   Seed (Root & "/checkconf-result.txt", "ok");
   Report ("val.md5fail",
     Bg.Validate (Cfg_Md5_N (Sec & "omnid-bgpd-keymiss"), Tmpd,
                  H_Test'Access));

   --  a.* : apply ------------------------------------------------
   --  a.changed: artifact differs + running -> SIGHUP reload
   Seed (Art, "OLD");
   Quiet_Delete (Root & "/svc-down");
   Report ("a.changed",
     Bg.Apply (Prepare_Fixture (Cfg_Full (True)), Cfg.Empty_Config, Art,
               H_Running'Access, H_Stop'Access, H_Start'Access,
               H_Reload'Access, H_Neighbor_Reset'Access));

   --  a.unchanged: artifact same + running -> nothing
   Report ("a.unchanged",
     Bg.Apply (Prepare_Fixture (Cfg_Full (True)), Cfg.Empty_Config, Art,
               H_Running'Access, H_Stop'Access, H_Start'Access,
               H_Reload'Access, H_Neighbor_Reset'Access));

   --  a.not_running: stopped -> start (flips the flag) -> ok
   Seed (Root & "/svc-down", "down");
   Report ("a.not_running",
     Bg.Apply (Prepare_Fixture (Cfg_Full (True)), Cfg.Empty_Config, Art,
               H_Running'Access, H_Stop'Access, H_Start'Access,
               H_Reload'Access, H_Neighbor_Reset'Access));

   --  a.reload_fail: the reload's nonzero code is IGNORED
   --  (`let _ =` — verify catches the mismatch); still ok
   Seed (Art, "OLD");
   Seed (Root & "/reload-fail", "x");
   Report ("a.reload_fail",
     Bg.Apply (Prepare_Fixture (Cfg_Full (True)), Cfg.Empty_Config, Art,
               H_Running'Access, H_Stop'Access, H_Start'Access,
               H_Reload'Access, H_Neighbor_Reset'Access));
   Quiet_Delete (Root & "/reload-fail");

   --  a.md5_rotation: old artifact carries key A, new text key B
   --  -> reload + the peer session reset
   Seed (Art, US.To_String
     (Bg.Generate (Cfg_Md5_N (Sec & "omnid-bgpd-key")).Err));
   Report ("a.md5_rotation",
     Bg.Apply (Prepare_Fixture (Cfg_Md5_N (Sec & "omnid-bgpd-key2")), Cfg.Empty_Config,
               Art, H_Running'Access, H_Stop'Access, H_Start'Access,
               H_Reload'Access, H_Neighbor_Reset'Access));

   --  a.md5_removed: clause gone from the new text -> reset
   declare
      C : Cfg.Config_T := Cfg_Md5_N (Sec & "omnid-bgpd-key2");
      N : Cfg.Bgpd_Neighbor_T :=
        Cfg.Bgpd_Neighbor_Vector.Element (C.Bgpd.Neighbors, 1);
   begin
      N.Md5_Key_File_Present := False;
      N.Md5_Key_File := US.Null_Unbounded_String;
      Cfg.Bgpd_Neighbor_Vector.Replace_Element
        (C.Bgpd.Neighbors, 1, N);
      Report ("a.md5_removed",
        Bg.Apply (Prepare_Fixture (C), Cfg.Empty_Config, Art,
                  H_Running'Access, H_Stop'Access, H_Start'Access,
                  H_Reload'Access, H_Neighbor_Reset'Access));
   end;

   --  a.md5_form: password form replaces the key form -> reset
   Report ("a.md5_form",
     Bg.Apply (Prepare_Fixture (Cfg_Md5_P (Sec & "omnid-bgpd-pass")), Cfg.Empty_Config,
               Art, H_Running'Access, H_Stop'Access, H_Start'Access,
               H_Reload'Access, H_Neighbor_Reset'Access));

   --  a.md5_reset_fail: reset exits nonzero -> logged, not fatal
   Seed (Art, US.To_String
     (Bg.Generate (Cfg_Md5_P (Sec & "omnid-bgpd-pass")).Err));
   Seed (Root & "/reset-fail", "x");
   Report ("a.md5_reset_fail",
     Bg.Apply (Prepare_Fixture (Cfg_Md5_N (Sec & "omnid-bgpd-key")), Cfg.Empty_Config,
               Art, H_Running'Access, H_Stop'Access, H_Start'Access,
               H_Reload'Access, H_Neighbor_Reset'Access));
   Quiet_Delete (Root & "/reset-fail");

   --  a.md5_reset_err: the RPC errors -> logged, not fatal
   Seed (Root & "/reset-err", "x");
   Report ("a.md5_reset_err",
     Bg.Apply (Prepare_Fixture (Cfg_Md5_N (Sec & "omnid-bgpd-key2")),
               Cfg.Empty_Config, Art,
               H_Running'Access, H_Stop'Access, H_Start'Access,
               H_Reload'Access, H_Neighbor_Reset'Access));
   Quiet_Delete (Root & "/reset-err");

   --  a.disabled: enabled=false + running -> stop
   Report ("a.disabled",
     Bg.Apply (Prepare_Fixture (Cfg_Full (False)), Cfg.Empty_Config, Art,
               H_Running'Access, H_Stop'Access, H_Start'Access,
               H_Reload'Access, H_Neighbor_Reset'Access));

   --  a.teardown: section removed, was managed, running -> stop
   Report ("a.teardown",
     Bg.Apply (Prepare_Fixture (Cfg.Empty_Config), Cfg_Full (True), Art,
               H_Running'Access, H_Stop'Access, H_Start'Access,
               H_Reload'Access, H_Neighbor_Reset'Access));

   --  a.teardown_silent: not running -> nothing
   Seed (Root & "/svc-down", "down");
   Report ("a.teardown_silent",
     Bg.Apply (Prepare_Fixture (Cfg.Empty_Config), Cfg_Full (True), Art,
               H_Running'Access, H_Stop'Access, H_Start'Access,
               H_Reload'Access, H_Neighbor_Reset'Access));
   Quiet_Delete (Root & "/svc-down");

   --  a.start_fail
   Seed (Root & "/svc-down", "down");
   Seed (Root & "/start-fail", "x");
   Report ("a.start_fail",
     Bg.Apply (Prepare_Fixture (Cfg_Full (True)), Cfg.Empty_Config, Art,
               H_Running'Access, H_Stop'Access, H_Start'Access,
               H_Reload'Access, H_Neighbor_Reset'Access));
   Quiet_Delete (Root & "/start-fail");
   Quiet_Delete (Root & "/svc-down");

   --  a.no_come_up: start ok but running stays false (2s)
   Seed (Root & "/svc-down", "down");
   Seed (Root & "/no-come-up", "x");
   Report ("a.no_come_up",
     Bg.Apply (Prepare_Fixture (Cfg_Full (True)), Cfg.Empty_Config, Art,
               H_Running'Access, H_Stop'Access, H_Start'Access,
               H_Reload'Access, H_Neighbor_Reset'Access));
   Quiet_Delete (Root & "/no-come-up");
   Quiet_Delete (Root & "/svc-down");

   --  a.stop_fail
   Seed (Root & "/stop-fail", "x");
   Report ("a.stop_fail",
     Bg.Apply (Prepare_Fixture (Cfg_Full (False)), Cfg.Empty_Config, Art,
               H_Running'Access, H_Stop'Access, H_Start'Access,
               H_Reload'Access, H_Neighbor_Reset'Access));
   Quiet_Delete (Root & "/stop-fail");

   --  a.md5gen_fail: generate fails before any artifact op
   Report ("a.md5gen_fail",
     Bg.Apply (Prepare_Fixture (Cfg_Md5_N (Sec & "omnid-bgpd-keymiss")),
               Cfg.Empty_Config, Art,
               H_Running'Access, H_Stop'Access, H_Start'Access,
               H_Reload'Access, H_Neighbor_Reset'Access));

   --  ver.* : verify ----------------------------------------------
   Seed (Art, US.To_String (Bg.Generate (Cfg_Full (True)).Err));
   Report ("ver.ok",
     Bg.Verify (Cfg_Full (True), Art, H_Running'Access));
   Seed (Root & "/svc-down", "down");
   Report ("ver.enabled_stopped",
     Bg.Verify (Cfg_Full (True), Art, H_Running'Access));
   Quiet_Delete (Root & "/svc-down");
   Report ("ver.disabled_running",
     Bg.Verify (Cfg_Full (False), Art, H_Running'Access));
   Seed (Art, "TAMPER");
   Report ("ver.artifact",
     Bg.Verify (Cfg_Full (True), Art, H_Running'Access));
   Report ("ver.md5_fail",
     Bg.Verify (Cfg_Md5_N (Sec & "omnid-bgpd-keymiss"),
                Art, H_Running'Access));

   --  sl.* : state_line -------------------------------------------
   Seed (Art, "AS 65000" & ASCII.LF);
   P ("sl.present=" & Bg.State_Line (Art, H_Running'Access));
   Quiet_Delete (Art);
   P ("sl.none=" & Bg.State_Line (Art, H_Running'Access));

   --  d.* : drift --------------------------------------------------
   P ("d.both_absent=" & Bg.Drift (Cfg.Empty_Config,
     Cfg.Empty_Config, Art, H_Running'Access));
   Seed (Root & "/svc-down", "down");
   Seed (Art, US.To_String (Bg.Generate (Cfg_Full (True)).Err));
   P ("d.service=" & Bg.Drift (Cfg_Full (True),
     Cfg.Empty_Config, Art, H_Running'Access));
   Seed (Art, "TAMPER");
   P ("d.svc_artifact=" & Bg.Drift (Cfg_Full (True),
     Cfg.Empty_Config, Art, H_Running'Access));
   Quiet_Delete (Root & "/svc-down");
   Seed (Art, US.To_String (Bg.Generate (Cfg_Full (True)).Err));
   P ("d.insync=" & Bg.Drift (Cfg_Full (True),
     Cfg.Empty_Config, Art, H_Running'Access));
   P ("d.teardown_watch=" & Bg.Drift (Cfg.Empty_Config,
     Cfg_Full (True), Art, H_Running'Access));
   P ("d.md5_error=" & Bg.Drift
     (Cfg_Md5_N (Sec & "omnid-bgpd-keymiss"),
      Cfg.Empty_Config, Art, H_Running'Access));
end W4_Bgpd_Test;
