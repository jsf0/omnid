--  w4_iked_test — the W4.5.6 differential harness (Ada side).
--
--  Usage: w4_iked_test <fixture-root>
--
--  Seams: running is the <root>/svc-down flag; `iked -n` results
--  come from <root>/checkconf-result.txt (ok | fail:<stderr> |
--  failout:<stdout> | err:<rpc>); the parent-RPC artifact show
--  reads <root>/iked-artifact.conf (missing = None) and deploy
--  WRITES it (recording "a.iked_deploy", the live deploy's
--  fixture analog); stop/start/reload RECORD (never execute)
--  with the <root>/stop-fail / start-fail / reload-fail /
--  deploy-fail script arms; start flips svc-down away (the
--  daemon came up) unless <root>/no-come-up is present.
--  PSK secrets live at the REAL /var/omnid/secrets paths (the
--  path grammar is fixed); the run_iked.sh driver seeds them —
--  this harness only READS.
with Ada.Command_Line;
with Ada.Directories;
with Ada.Text_IO;
with Ada.Strings.Unbounded;
with Omnid.Cfg;
with Omnid.Iked;
with Omnid.Sys;

procedure W4_Iked_Test is

   package US  renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;
   package Ik  renames Omnid.Iked;
   package Sys renames Omnid.Sys;

   Root  : constant String := Ada.Command_Line.Argument (1);
   Art   : constant String := Root & "/iked-artifact.conf";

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

   procedure Report (Tag : String; R : Ik.Str_Result) is
   begin
      if R.Ok then
         P (Tag & "=ok");
      else
         P (Tag & "=err:" & US.To_String (R.Err));
      end if;
   end Report;

   procedure Report_Text (Tag : String; R : Ik.Str_Result) is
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

   function Read (Path : String) return String is
   begin
      return US.To_String (Sys.Read_File_Or_Default (Path));
   end Read;
   ----------------------------
   --  the ops seam (harness) --
   ----------------------------
   function H_Running return Ik.Bool_R is
   begin
      return Ik.Bool_R'
        (Ok    => True,
         Value => not Ada.Directories.Exists (Root & "/svc-down"),
         Err   => US.Null_Unbounded_String);
   end H_Running;

   function H_Test (Text : String) return Ik.Run_R is
      pragma Unreferenced (Text);
      Text2 : constant String :=
        US.To_String
          (Sys.Read_File_Or_Default (Root & "/checkconf-result.txt"));
   begin
      if Text2'Length >= 4
        and then Text2 (Text2'First .. Text2'First + 3) = "err:"
      then
         --  the RPC-error arm (Result::Err): the adapter
         --  propagates the ops error text
         return Ik.Run_R'
           (Ok   => False,
            Code => 0,
            Outp => US.Null_Unbounded_String,
            Err  => US.Null_Unbounded_String,
            Rpc  => +(Text2 (Text2'First + 4 .. Text2'Last)));
      elsif Text2'Length >= 7
        and then Text2 (Text2'First .. Text2'First + 6) = "failout"
      then
         return Ik.Run_R'
           (Ok   => True, Code => 1,
            Outp => +(Text2 (Text2'First + 8 .. Text2'Last)),
            Err  => US.Null_Unbounded_String,
            Rpc  => US.Null_Unbounded_String);
      elsif Text2'Length >= 4
        and then Text2 (Text2'First .. Text2'First + 3) = "fail"
      then
         return Ik.Run_R'
           (Ok   => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +(Text2 (Text2'First + 5 .. Text2'Last)),
            Rpc  => US.Null_Unbounded_String);
      else
         return Ik.Run_R'
           (Ok   => True, Code => 0,
            Outp => US.Null_Unbounded_String,
            Err  => US.Null_Unbounded_String,
            Rpc  => US.Null_Unbounded_String);
      end if;
   end H_Test;

   function H_Show return Ik.Show_R is
   begin
      if not Ada.Directories.Exists (Art) then
         return Ik.Show_R'
           (Ok      => True,
            Present => False,
            Content => US.Null_Unbounded_String,
            Err     => US.Null_Unbounded_String,
            Rpc     => US.Null_Unbounded_String);
      end if;
      return Ik.Show_R'
        (Ok      => True,
         Present => True,
         Content => Sys.Read_File_Or_Default (Art),
         Err     => US.Null_Unbounded_String,
         Rpc     => US.Null_Unbounded_String);
   end H_Show;

   function H_Deploy (Text : String) return Ik.Run_R is
   begin
      Ada.Text_IO.Put_Line ("a.iked_deploy");
      if Ada.Directories.Exists (Root & "/deploy-fail") then
         return Ik.Run_R'
           (Ok   => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +"harness-scripted failure",
            Rpc  => US.Null_Unbounded_String);
      end if;
      --  the live deploy's fixture analog: the parent installs
      --  the artifact in place
      declare
         W : constant Sys.Op_Status :=
           Sys.Atomic_Write (Art, Text, 8#600#);
      begin
         if not W.Ok then
            return Ik.Run_R'
              (Ok   => True, Code => 1,
               Outp => US.Null_Unbounded_String,
               Err  => W.Err,
               Rpc  => US.Null_Unbounded_String);
         end if;
      end;
      return Ik.Run_R'
        (Ok   => True, Code => 0,
         Outp => US.Null_Unbounded_String,
         Err  => US.Null_Unbounded_String,
         Rpc  => US.Null_Unbounded_String);
   end H_Deploy;

   function H_Stop return Ik.Run_R is
   begin
      Ada.Text_IO.Put_Line ("a.svc_stop iked");
      if Ada.Directories.Exists (Root & "/stop-fail") then
         return Ik.Run_R'
           (Ok   => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +"harness-scripted failure",
            Rpc  => US.Null_Unbounded_String);
      end if;
      return Ik.Run_R'
        (Ok   => True, Code => 0,
         Outp => US.Null_Unbounded_String,
         Err  => US.Null_Unbounded_String,
         Rpc  => US.Null_Unbounded_String);
   end H_Stop;

   function H_Start return Ik.Run_R is
   begin
      Ada.Text_IO.Put_Line ("a.svc_start iked");
      if Ada.Directories.Exists (Root & "/start-fail") then
         return Ik.Run_R'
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
      return Ik.Run_R'
        (Ok   => True, Code => 0,
         Outp => US.Null_Unbounded_String,
         Err  => US.Null_Unbounded_String,
         Rpc  => US.Null_Unbounded_String);
   end H_Start;

   function H_Reload return Ik.Run_R is
   begin
      Ada.Text_IO.Put_Line ("a.svc_reload iked");
      if Ada.Directories.Exists (Root & "/reload-fail") then
         return Ik.Run_R'
           (Ok   => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +"harness-scripted failure",
            Rpc  => US.Null_Unbounded_String);
      end if;
      return Ik.Run_R'
        (Ok   => True, Code => 0,
         Outp => US.Null_Unbounded_String,
         Err  => US.Null_Unbounded_String,
         Rpc  => US.Null_Unbounded_String);
   end H_Reload;


   --  config builders (field-for-field the oracle's TOML
   --  configs; parse-only cases marked below)
   function Base_Policy
     (Name, From_S, To_S : String) return Cfg.Iked_Policy_T
   is
      P : Cfg.Iked_Policy_T;
   begin
      P.Name     := +Name;
      P.From_Sel := +From_S;
      P.To_Sel   := +To_S;
      return P;
   end Base_Policy;

   function Cfg_Full (Enabled : Boolean) return Cfg.Config_T is
      C : Cfg.Config_T := Cfg.Empty_Config;
      S1 : Cfg.Iked_Policy_T := Base_Policy
        ("site1", "10.99.0.0/24", "10.88.0.0/24");
      S2 : Cfg.Iked_Policy_T := Base_Policy
        ("site2", "lan", "dynamic");
   begin
      S1.Peer_Present := True;
      S1.Peer := +"203.0.113.10";
      S2.Proto_Present := True;
      S2.Proto := +"esp";
      S2.Local_Present := True;
      S2.Local := +"192.0.2.1";
      S2.Srcid_Present := True;
      S2.Srcid := +"gw1.example.com";
      S2.Dstid_Present := True;
      S2.Dstid := +"gw2.example.com";
      S2.Extra.Append ("tag ipsec-site2");
      S2.Extra.Append ("childsa enc aes-256-gcm");
      C.Iked.Present := True;
      C.Iked.Enabled := Enabled;
      C.Iked.Globals.Append ("set couple");
      C.Iked.Globals.Append ("set fragmentation");
      C.Iked.Policies.Append (S1);
      C.Iked.Policies.Append (S2);
      return C;
   end Cfg_Full;

   function Cfg_Psk (Path : String) return Cfg.Config_T is
      C : Cfg.Config_T := Cfg.Empty_Config;
      Pn : Cfg.Iked_Policy_T := Base_Policy
        ("n", "10.0.0.0/8", "10.1.0.0/8");
   begin
      Pn.Psk_File_Present := True;
      Pn.Psk_File := +Path;
      C.Iked.Present := True;
      C.Iked.Enabled := False;
      C.Iked.Policies.Append (Pn);
      return C;
   end Cfg_Psk;

   function Cfg_Order return Cfg.Config_T is
      C : Cfg.Config_T := Cfg.Empty_Config;
      P : Cfg.Iked_Policy_T := Base_Policy
        ("ord", "any", "any");
   begin
      --  scrambled buckets: the adapter must re-order by grammar
      --  position regardless of TOML order
      P.Extra.Append ("tag t1");
      P.Extra.Append ("config address 10.0.0.1");
      P.Extra.Append ("childsa quick");
      P.Extra.Append ("iface em0");
      P.Extra.Append ("lifetime 3600");
      P.Extra.Append ("tap tap0");
      P.Extra.Append ("ikesa enc aes-256");
      C.Iked.Present := True;
      C.Iked.Enabled := False;
      C.Iked.Policies.Append (P);
      return C;
   end Cfg_Order;

   function Cfg_Bad_Extra (Clause : String) return Cfg.Config_T is
      C : Cfg.Config_T := Cfg.Empty_Config;
      P : Cfg.Iked_Policy_T := Base_Policy
        ("x", "10.0.0.0/8", "10.1.0.0/8");
   begin
      --  parse-ONLY parity in the oracle (check() rejects these):
      --  the adapter's own unknown-position arm
      P.Extra.Append (Clause);
      C.Iked.Present := True;
      C.Iked.Enabled := False;
      C.Iked.Policies.Append (P);
      return C;
   end Cfg_Bad_Extra;

   Good_Psk : constant String := "/var/omnid/secrets/omnid-iked-psk";

begin
   Ada.Directories.Create_Path (Root);
   Seed (Root & "/checkconf-result.txt", "ok");

   --  g.* : generate ---------------------------------------------
   Report_Text ("g.empty", Ik.Generate (Cfg.Empty_Config));
   Report_Text ("g.full", Ik.Generate (Cfg_Full (True)));
   Report_Text ("g.stopped", Ik.Generate (Cfg_Full (False)));
   Report_Text ("g.order", Ik.Generate (Cfg_Order));
   Report_Text ("g.psk", Ik.Generate (Cfg_Psk (Good_Psk)));
   Report_Text ("g.psk_odd",
     Ik.Generate (Cfg_Psk ("/var/omnid/secrets/omnid-iked-odd")));
   Report_Text ("g.psk_nonhex",
     Ik.Generate (Cfg_Psk ("/var/omnid/secrets/omnid-iked-nonhex")));
   Report_Text ("g.psk_toolong",
     Ik.Generate (Cfg_Psk ("/var/omnid/secrets/omnid-iked-toolong")));
   Report_Text ("g.psk_bound",
     Ik.Generate (Cfg_Psk ("/var/omnid/secrets/omnid-iked-bound")));
   Report_Text ("g.psk_missing",
     Ik.Generate (Cfg_Psk ("/var/omnid/secrets/omnid-iked-missing")));
   Report_Text ("g.psk_empty",
     Ik.Generate (Cfg_Psk ("/var/omnid/secrets/omnid-iked-empty")));
   Report_Text ("g.psk_huge",
     Ik.Generate (Cfg_Psk ("/var/omnid/secrets/omnid-iked-huge")));
   Report_Text ("g.bad_path",
     Ik.Generate (Cfg_Psk ("/etc/psk")));
   Report_Text ("g.bad_name",
     Ik.Generate (Cfg_Psk ("/var/omnid/secrets/../x")));
   Report_Text ("g.trail_slash",
     Ik.Generate (Cfg_Psk ("/var/omnid/secrets/")));
   Report_Text ("g.almost_prefix",
     Ik.Generate (Cfg_Psk ("/var/omnid/secretsX")));
   Report_Text ("g.bad_extra",
     Ik.Generate (Cfg_Bad_Extra ("frobnicate x")));
   Report_Text ("g.bad_empty",
     Ik.Generate (Cfg_Bad_Extra ("")));
   Report_Text ("g.lead_space",
     Ik.Generate (Cfg_Bad_Extra (" tag x")));

   --  val.* : validate -------------------------------------------
   Report ("val.ok", Ik.Validate (Cfg_Full (True),
                                   H_Test'Access));
   Report ("val.unmanaged", Ik.Validate (Cfg.Empty_Config,
                                         H_Test'Access));
   Seed (Root & "/checkconf-result.txt",
     "fail:iked: line 1: syntax error");
   Report ("val.fail", Ik.Validate (Cfg_Full (True),
                                    H_Test'Access));
   Seed (Root & "/checkconf-result.txt", "failout:stdout cfg error");
   Report ("val.failout", Ik.Validate (Cfg_Full (True),
                                       H_Test'Access));
   Seed (Root & "/checkconf-result.txt",
     "err:stub refused by harness");
   Report ("val.rpc", Ik.Validate (Cfg_Full (True),
                                    H_Test'Access));
   Seed (Root & "/checkconf-result.txt", "ok");
   Report ("val.psk_fail",
     Ik.Validate (Cfg_Psk ("/var/omnid/secrets/omnid-iked-missing"),
                  H_Test'Access));

   --  a.* : apply ------------------------------------------------
   --  a.changed: artifact differs + running -> ikectl reload
   Seed (Art, "OLD");
   Quiet_Delete (Root & "/svc-down");
   Report ("a.changed",
     Ik.Apply (Cfg_Full (True), Cfg.Empty_Config, Art,
               H_Running'Access, H_Show'Access, H_Deploy'Access,
               H_Stop'Access, H_Start'Access, H_Reload'Access));

   --  a.unchanged: artifact same + running -> nothing
   Report ("a.unchanged",
     Ik.Apply (Cfg_Full (True), Cfg.Empty_Config, Art,
               H_Running'Access, H_Show'Access, H_Deploy'Access,
               H_Stop'Access, H_Start'Access, H_Reload'Access));

   --  a.not_running: stopped -> start (flips the flag) -> ok
   Seed (Root & "/svc-down", "down");
   Report ("a.not_running",
     Ik.Apply (Cfg_Full (True), Cfg.Empty_Config, Art,
               H_Running'Access, H_Show'Access, H_Deploy'Access,
               H_Stop'Access, H_Start'Access, H_Reload'Access));

   --  a.reload_fail
   Seed (Art, "OLD");
   Seed (Root & "/reload-fail", "x");
   Report ("a.reload_fail",
     Ik.Apply (Cfg_Full (True), Cfg.Empty_Config, Art,
               H_Running'Access, H_Show'Access, H_Deploy'Access,
               H_Stop'Access, H_Start'Access, H_Reload'Access));
   Quiet_Delete (Root & "/reload-fail");

   --  a.disabled: enabled=false + running -> stop
   Report ("a.disabled",
     Ik.Apply (Cfg_Full (False), Cfg.Empty_Config, Art,
               H_Running'Access, H_Show'Access, H_Deploy'Access,
               H_Stop'Access, H_Start'Access, H_Reload'Access));

   --  a.teardown: section removed, was managed, running -> stop
   Report ("a.teardown",
     Ik.Apply (Cfg.Empty_Config, Cfg_Full (True), Art,
               H_Running'Access, H_Show'Access, H_Deploy'Access,
               H_Stop'Access, H_Start'Access, H_Reload'Access));

   --  a.teardown_silent: not running -> nothing
   Seed (Root & "/svc-down", "down");
   Report ("a.teardown_silent",
     Ik.Apply (Cfg.Empty_Config, Cfg_Full (True), Art,
               H_Running'Access, H_Show'Access, H_Deploy'Access,
               H_Stop'Access, H_Start'Access, H_Reload'Access));
   Quiet_Delete (Root & "/svc-down");

   --  a.start_fail
   Seed (Root & "/svc-down", "down");
   Seed (Root & "/start-fail", "x");
   Report ("a.start_fail",
     Ik.Apply (Cfg_Full (True), Cfg.Empty_Config, Art,
               H_Running'Access, H_Show'Access, H_Deploy'Access,
               H_Stop'Access, H_Start'Access, H_Reload'Access));
   Quiet_Delete (Root & "/start-fail");
   Quiet_Delete (Root & "/svc-down");

   --  a.no_come_up: start ok but running stays false (2s)
   Seed (Root & "/svc-down", "down");
   Seed (Root & "/no-come-up", "x");
   Report ("a.no_come_up",
     Ik.Apply (Cfg_Full (True), Cfg.Empty_Config, Art,
               H_Running'Access, H_Show'Access, H_Deploy'Access,
               H_Stop'Access, H_Start'Access, H_Reload'Access));
   Quiet_Delete (Root & "/no-come-up");
   Quiet_Delete (Root & "/svc-down");

   --  a.stop_fail
   Seed (Root & "/stop-fail", "x");
   Report ("a.stop_fail",
     Ik.Apply (Cfg_Full (False), Cfg.Empty_Config, Art,
               H_Running'Access, H_Show'Access, H_Deploy'Access,
               H_Stop'Access, H_Start'Access, H_Reload'Access));
   Quiet_Delete (Root & "/stop-fail");

   --  a.deploy_fail
   Seed (Art, "OLD");
   Seed (Root & "/deploy-fail", "x");
   Report ("a.deploy_fail",
     Ik.Apply (Cfg_Full (True), Cfg.Empty_Config, Art,
               H_Running'Access, H_Show'Access, H_Deploy'Access,
               H_Stop'Access, H_Start'Access, H_Reload'Access));
   Quiet_Delete (Root & "/deploy-fail");

   --  a.psk_fail: generate fails before any deploy
   Report ("a.psk_fail",
     Ik.Apply (Cfg_Psk ("/var/omnid/secrets/omnid-iked-missing"),
               Cfg.Empty_Config, Art,
               H_Running'Access, H_Show'Access, H_Deploy'Access,
               H_Stop'Access, H_Start'Access, H_Reload'Access));

   --  ver.* : verify ----------------------------------------------
   Seed (Art, US.To_String (Ik.Generate (Cfg_Full (True)).Err));
   Report ("ver.ok",
     Ik.Verify (Cfg_Full (True), Art,
                H_Running'Access, H_Show'Access));
   Seed (Root & "/svc-down", "down");
   Report ("ver.enabled_stopped",
     Ik.Verify (Cfg_Full (True), Art,
                H_Running'Access, H_Show'Access));
   Quiet_Delete (Root & "/svc-down");
   Report ("ver.disabled_running",
     Ik.Verify (Cfg_Full (False), Art,
                H_Running'Access, H_Show'Access));
   Seed (Art, "TAMPER");
   Report ("ver.artifact",
     Ik.Verify (Cfg_Full (True), Art,
                H_Running'Access, H_Show'Access));
   Seed (Root & "/svc-down", "down");
   Report ("ver.psk_fail",
     Ik.Verify (Cfg_Psk ("/var/omnid/secrets/omnid-iked-missing"),
                Art, H_Running'Access, H_Show'Access));
   Quiet_Delete (Root & "/svc-down");

   --  sl.* : state_line -------------------------------------------
   Seed (Art, "set couple" & ASCII.LF);
   P ("sl.present=" & Ik.State_Line (Art, H_Running'Access,
                                      H_Show'Access));
   Quiet_Delete (Art);
   P ("sl.none=" & Ik.State_Line (Art, H_Running'Access,
                                   H_Show'Access));

   --  d.* : drift --------------------------------------------------
   P ("d.both_absent=" & Ik.Drift (Cfg.Empty_Config,
     Cfg.Empty_Config, Art, H_Running'Access, H_Show'Access));
   Seed (Root & "/svc-down", "down");
   Seed (Art, US.To_String (Ik.Generate (Cfg_Full (True)).Err));
   P ("d.service=" & Ik.Drift (Cfg_Full (True),
     Cfg.Empty_Config, Art, H_Running'Access, H_Show'Access));
   Seed (Art, "TAMPER");
   P ("d.svc_artifact=" & Ik.Drift (Cfg_Full (True),
     Cfg.Empty_Config, Art, H_Running'Access, H_Show'Access));
   Quiet_Delete (Root & "/svc-down");
   Seed (Art, US.To_String (Ik.Generate (Cfg_Full (True)).Err));
   P ("d.insync=" & Ik.Drift (Cfg_Full (True),
     Cfg.Empty_Config, Art, H_Running'Access, H_Show'Access));
   P ("d.teardown_watch=" & Ik.Drift (Cfg.Empty_Config,
     Cfg_Full (True), Art, H_Running'Access, H_Show'Access));
   P ("d.psk_error=" & Ik.Drift
     (Cfg_Psk ("/var/omnid/secrets/omnid-iked-missing"),
      Cfg.Empty_Config, Art, H_Running'Access, H_Show'Access));
end W4_Iked_Test;
