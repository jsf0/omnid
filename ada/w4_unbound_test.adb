--  w4_unbound_test — the W4.5.4 differential harness (Ada side).
--
--  Usage: w4_unbound_test <fixture-root>
--
--  Seams: running is the <root>/svc-down flag; checkconf results
--  come from <root>/checkconf-result.txt (ok | fail:<stderr> |
--  failout:<stdout>); stop/start RECORD (never execute) with
--  <root>/stop-fail and <root>/start-fail script arms; iface
--  state reads <root>/ifaces/<name>.txt (missing = does not
--  exist).
with Ada.Command_Line;
with Ada.Directories;
with Ada.Text_IO;
with Ada.Strings.Unbounded;
with Omnid.Cfg;
with Omnid.Unbound;
with Omnid.Sys;

procedure W4_Unbound_Test is

   package US  renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;
   package Ub  renames Omnid.Unbound;
   package Sys renames Omnid.Sys;

   Root  : constant String := Ada.Command_Line.Argument (1);
   Tmpd  : constant String := Root & "/tmpu";
   Art   : constant String := Root & "/unbound-artifact.conf";

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   ----------------------------
   --  the ops seam (harness) --
   ----------------------------
   function H_Running return Ub.Bool_R is
   begin
      return Ub.Bool_R'
        (Ok    => True,
         Value => not Ada.Directories.Exists (Root & "/svc-down"),
         Err   => US.Null_Unbounded_String);
   end H_Running;

   function H_Test (Path : String) return Ub.Run_R is
      Text : constant String :=
        US.To_String
          (Sys.Read_File_Or_Default (Root & "/checkconf-result.txt"));
   begin
      if Text'Length >= 7
        and then Text (Text'First .. Text'First + 6) = "failout"
      then
         return Ub.Run_R'
           (Ok => True, Code => 1,
            Outp => +(Text (Text'First + 8 .. Text'Last)),
            Err  => US.Null_Unbounded_String,
            Rpc  => US.Null_Unbounded_String);
      elsif Text'Length >= 4
        and then Text (Text'First .. Text'First + 3) = "fail"
      then
         return Ub.Run_R'
           (Ok => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +(Text (Text'First + 5 .. Text'Last)),
            Rpc  => US.Null_Unbounded_String);
      else
         return Ub.Run_R'
           (Ok => True, Code => 0,
            Outp => US.Null_Unbounded_String,
            Err  => US.Null_Unbounded_String,
            Rpc  => US.Null_Unbounded_String);
      end if;
   end H_Test;

   function H_Stop return Ub.Run_R is
   begin
      Ada.Text_IO.Put_Line ("a.svc_stop unbound");
      if Ada.Directories.Exists (Root & "/stop-fail") then
         return Ub.Run_R'
           (Ok => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +"harness-scripted failure",
            Rpc  => US.Null_Unbounded_String);
      end if;
      return Ub.Run_R'
        (Ok => True, Code => 0,
         Outp => US.Null_Unbounded_String,
         Err  => US.Null_Unbounded_String,
         Rpc  => US.Null_Unbounded_String);
   end H_Stop;

   function H_Start return Ub.Run_R is
   begin
      Ada.Text_IO.Put_Line ("a.svc_start unbound");
      if Ada.Directories.Exists (Root & "/start-fail") then
         return Ub.Run_R'
           (Ok => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +"harness-scripted failure",
            Rpc  => US.Null_Unbounded_String);
      end if;
      return Ub.Run_R'
        (Ok => True, Code => 0,
         Outp => US.Null_Unbounded_String,
         Err  => US.Null_Unbounded_String,
         Rpc  => US.Null_Unbounded_String);
   end H_Start;

   function H_Iface_State (Ifn : String) return Ub.Iface_R is
      Path : constant String :=
        Root & "/ifaces/" & Ifn & ".txt";
   begin
      if not Ada.Directories.Exists (Path) then
         return Ub.Iface_R'
           (Ok    => False,
            Addrs => Cfg.Str_Vector.Empty_Vector,
            Err   => +("ifconfig " & Ifn
              & ": device not found"));
      end if;
      return Ub.Iface_R'
        (Ok    => True,
         Addrs => Cfg.Str_Vector.Empty_Vector,
         Err   => US.Null_Unbounded_String);
   end H_Iface_State;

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
            US.Append (Acc, "\");
         elsif S (I) = ASCII.HT then
            US.Append (Acc, "\t");
         else
            US.Append (Acc, (1 => S (I)));
         end if;
      end loop;
      return US.To_String (Acc);
   end Escape;

   procedure Report (Tag : String; R : Ub.Str_Result) is
   begin
      if R.Ok then
         P (Tag & "=ok");
      else
         P (Tag & "=err:" & US.To_String (R.Err));
      end if;
   end Report;

   procedure Report_Text (Tag : String; R : Ub.Str_Result) is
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

   --  config builders
   function Cfg_Full (Enabled : Boolean) return Cfg.Config_T is
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C.Unbound := (Present  => True,
                    Mode_Native => False,
                    Native_Config => US.Null_Unbounded_String,
                    Native_Resources => Cfg.Rec_Maps.Empty_Map,
                    Native_Files => Cfg.Rec_Maps.Empty_Map,
                    Enabled  => Enabled,
                    Dnssec   => False,
                    Tls_Upstream => False,
                    Listen   => Cfg.Str_Vector.To_Vector ("vether0", 1),
                    Access_Nets   => Cfg.Str_Vector.Empty_Vector,
                    Forwarders =>
                      Cfg.Str_Vector.To_Vector ("9.9.9.9", 1),
                    Records  => Cfg.Rec_Maps.Empty_Map);
      C.Unbound.Access_Nets.Append ("10.10.0.0/24");
      C.Unbound.Access_Nets.Append ("10.99.0.0/16");
      C.Unbound.Forwarders.Append ("1.1.1.1");
      C.Unbound.Records.Insert ("printer.edge.lan", "10.10.0.50");
      C.Unbound.Records.Insert ("nas.edge.lan", "10.10.0.51");
      C.Unbound.Records.Insert ("gw.other.lan", "192.168.50.1");
      return C;
   end Cfg_Full;

   function Cfg_Dot return Cfg.Config_T is
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C.Unbound := (Present  => True,
                    Mode_Native => False,
                    Native_Config => US.Null_Unbounded_String,
                    Native_Resources => Cfg.Rec_Maps.Empty_Map,
                    Native_Files => Cfg.Rec_Maps.Empty_Map,
                    Enabled  => True,
                    Dnssec   => True,
                    Tls_Upstream => True,
                    Listen   => Cfg.Str_Vector.Empty_Vector,
                    Access_Nets   => Cfg.Str_Vector.Empty_Vector,
                    Forwarders => Cfg.Str_Vector.Empty_Vector,
                    Records  => Cfg.Rec_Maps.Empty_Map);
      C.Unbound.Forwarders.Append ("9.9.9.9#dns.quad9.net");
      C.Unbound.Forwarders.Append
        ("149.112.112.112#dns.quad9.net");
      return C;
   end Cfg_Dot;

   function Cfg_Listen (Names : String) return Cfg.Config_T is
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C.Unbound := (Present  => True,
                    Mode_Native => False,
                    Native_Config => US.Null_Unbounded_String,
                    Native_Resources => Cfg.Rec_Maps.Empty_Map,
                    Native_Files => Cfg.Rec_Maps.Empty_Map,
                    Enabled  => True,
                    Dnssec   => False,
                    Tls_Upstream => False,
                    Listen   => Cfg.Str_Vector.Empty_Vector,
                    Access_Nets   => Cfg.Str_Vector.Empty_Vector,
                    Forwarders => Cfg.Str_Vector.Empty_Vector,
                    Records  => Cfg.Rec_Maps.Empty_Map);
      C.Unbound.Forwarders.Append ("9.9.9.9");
      declare
         Pos : Positive := Names'First;
      begin
         if Names'Length > 0 then
            loop
               declare
                  Semi : Natural := Pos;
                  Done : Boolean := False;
               begin
                  while Semi <= Names'Last
                    and then Names (Semi) /= ','
                  loop
                     Semi := Semi + 1;
                  end loop;
                  if Semi > Names'Last then
                     Done := True;
                  end if;
                  C.Unbound.Listen.Append
                    (Names (Pos ..
                       (if Done then Names'Last else Semi - 1)));
                  exit when Done;
                  Pos := Semi + 1;
               end;
            end loop;
         end if;
      end;
      return C;
   end Cfg_Listen;

begin
   Ada.Directories.Create_Path (Tmpd);
   Ada.Directories.Create_Path (Root & "/ifaces");

   --  g.* : generate ---------------------------------------------
   Report_Text ("g.empty", Ub.Generate (Cfg.Empty_Config));
   Report_Text ("g.full", Ub.Generate (Cfg_Full (True)));
   Report_Text ("g.dot", Ub.Generate (Cfg_Dot));
   Report_Text ("g.stopped", Ub.Generate (Cfg_Full (False)));

   --  iface fixtures: vether0 exists
   Seed (Root & "/ifaces/vether0.txt", "addr 10.10.0.1" & ASCII.LF);
   Seed (Root & "/checkconf-result.txt", "ok");

   Report_Text ("g.listen", Ub.Generate (Cfg_Listen ("vether0,wgnew")));
   --  val.ok: all listen ifaces exist; the checkconf text equals
   --  the generate output (no omit)
   Report ("val.ok",
     Ub.Validate (Cfg_Full (True), Tmpd,
                  H_Test'Access, H_Iface_State'Access));
   Report_Text ("val.artifact",
     (Ok => True,
      Err => +Read (Tmpd & "/unbound-validate.conf")));

   --  val.omit: wg-new missing but declared create = true ->
   --  omitted from the checkconf variant
   declare
      C : Cfg.Config_T := Cfg_Listen ("vether0,wgnew");
   begin
      C.Interfaces.Insert ("wgnew",
        (Dhcp => False, Create => True, others => <>));
      Report ("val.omit",
        Ub.Validate (C, Tmpd,
                     H_Test'Access, H_Iface_State'Access));
      Report_Text ("val.omitart",
        (Ok => True,
         Err => +Read (Tmpd & "/unbound-validate.conf")));
   end;

   --  val.nosuch: missing + undeclared
   declare
      C : constant Cfg.Config_T := Cfg_Listen ("wgmiss");
   begin
      Report ("val.nosuch",
        Ub.Validate (C, Tmpd,
                     H_Test'Access, H_Iface_State'Access));
   end;

   --  val.fail (stderr) / val.failout (stdout)
   Seed (Root & "/checkconf-result.txt",
     "fail:cfg error: syntax error in line 3");
   Report ("val.fail",
     Ub.Validate (Cfg_Full (True), Tmpd,
                  H_Test'Access, H_Iface_State'Access));
   Seed (Root & "/checkconf-result.txt",
     "failout:stdout cfg error");
   Report ("val.failout",
     Ub.Validate (Cfg_Full (True), Tmpd,
                  H_Test'Access, H_Iface_State'Access));
   Seed (Root & "/checkconf-result.txt", "ok");

   --  a.* : apply ------------------------------------------------
   --  a.changed: artifact differs + running -> stop + start
   Seed (Art, "OLD");
   Quiet_Delete (Root & "/svc-down");
   Report ("a.changed",
     Ub.Apply (Cfg_Full (True), Cfg.Empty_Config,
               Art, H_Running'Access, H_Stop'Access,
               H_Start'Access));

   --  a.unchanged: artifact same + running -> nothing
   Report ("a.unchanged",
     Ub.Apply (Cfg_Full (True), Cfg.Empty_Config,
               Art, H_Running'Access, H_Stop'Access,
               H_Start'Access));

   --  a.not_running: stopped -> start only
   Seed (Root & "/svc-down", "down");
   Report ("a.not_running",
     Ub.Apply (Cfg_Full (True), Cfg.Empty_Config,
               Art, H_Running'Access, H_Stop'Access,
               H_Start'Access));
   Quiet_Delete (Root & "/svc-down");

   --  a.disabled: enabled=false + running -> stop only
   Report ("a.disabled",
     Ub.Apply (Cfg_Full (False), Cfg.Empty_Config,
               Art, H_Running'Access, H_Stop'Access,
               H_Start'Access));

   --  a.teardown: section removed, was managed, running -> stop
   Report ("a.teardown",
     Ub.Apply (Cfg.Empty_Config, Cfg_Full (True),
               Art, H_Running'Access, H_Stop'Access,
               H_Start'Access));

   --  a.teardown_silent: not running -> nothing
   Seed (Root & "/svc-down", "down");
   Report ("a.teardown_silent",
     Ub.Apply (Cfg.Empty_Config, Cfg_Full (True),
               Art, H_Running'Access, H_Stop'Access,
               H_Start'Access));
   Quiet_Delete (Root & "/svc-down");

   --  a.start_fail
   Seed (Art, "OLD");
   Seed (Root & "/start-fail", "x");
   Report ("a.start_fail",
     Ub.Apply (Cfg_Full (True), Cfg.Empty_Config,
               Art, H_Running'Access, H_Stop'Access,
               H_Start'Access));
   Quiet_Delete (Root & "/start-fail");

   --  a.no_come_up: start ok but running stays false (2s)
   Seed (Root & "/svc-down", "down");
   Report ("a.no_come_up",
     Ub.Apply (Cfg_Full (True), Cfg.Empty_Config,
               Art, H_Running'Access, H_Stop'Access,
               H_Start'Access));
   Quiet_Delete (Root & "/svc-down");

   --  a.stop_fail
   Seed (Root & "/stop-fail", "x");
   Report ("a.stop_fail",
     Ub.Apply (Cfg_Full (False), Cfg.Empty_Config,
               Art, H_Running'Access, H_Stop'Access,
               H_Start'Access));
   Quiet_Delete (Root & "/stop-fail");

   --  ver.* : verify ----------------------------------------------
   Seed (Art, US.To_String (Ub.Generate (Cfg_Full (True)).Err));
   Report ("ver.ok",
     Ub.Verify (Cfg_Full (True), Art, H_Running'Access));
   Seed (Root & "/svc-down", "down");
   Report ("ver.enabled_stopped",
     Ub.Verify (Cfg_Full (True), Art, H_Running'Access));
   Quiet_Delete (Root & "/svc-down");
   Report ("ver.disabled_running",
     Ub.Verify (Cfg_Full (False), Art, H_Running'Access));
   Seed (Art, "TAMPER");
   Report ("ver.artifact",
     Ub.Verify (Cfg_Full (True), Art, H_Running'Access));

   --  sl.* : state_line -------------------------------------------
   Seed (Art, "nameserver 127.0.0.1" & ASCII.LF);
   P ("sl.present=" & Ub.State_Line (Art, H_Running'Access));
   P ("sl.none=" & Ub.State_Line (Root & "/no-such", H_Running'Access));

   --  d.* : drift ---------------------------------------------------
   P ("d.both_absent=" & Ub.Drift (Cfg.Empty_Config,
                                    Cfg.Empty_Config, Art,
                                    H_Running'Access));
   Seed (Root & "/svc-down", "down");
   P ("d.service=" & Ub.Drift (Cfg_Full (True),
                                Cfg.Empty_Config, Art,
                                H_Running'Access));
   Seed (Art, "TAMPER");
   P ("d.svc_artifact=" & Ub.Drift (Cfg_Full (True),
                                     Cfg.Empty_Config, Art,
                                     H_Running'Access));
   Seed (Art, US.To_String (Ub.Generate (Cfg_Full (True)).Err));
   Quiet_Delete (Root & "/svc-down");
   P ("d.insync=" & Ub.Drift (Cfg_Full (True),
                               Cfg.Empty_Config, Art,
                               H_Running'Access));
   P ("d.teardown_watch=" & Ub.Drift (Cfg.Empty_Config,
                                       Cfg_Full (True), Art,
                                       H_Running'Access));
end W4_Unbound_Test;
