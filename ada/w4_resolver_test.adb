--  w4_resolver_test — the W4.5.2 differential harness (Ada side).
--
--  Usage: w4_resolver_test <fixture-root>
--
--  Same case script as the oracle's resolver mode; prints
--  "case=value" lines diffed by run_resolver.sh.  The ops seams:
--  Show reads the FIXTURE live-resolv.conf (recorded liberty —
--  the live-file convergence logic gets deterministic case
--  coverage instead of depending on r1's actual resolv.conf);
--  Running is flag-file controlled; Deploy records (never touches
--  /etc/resolv.conf) with a scripted failure arm.
with Ada.Command_Line;
with Ada.Directories;
with Ada.Text_IO;
with Ada.Strings.Unbounded;
with Omnid.Cfg;
with Omnid.Resolver;
with Omnid.Sys;

procedure W4_Resolver_Test is

   package US  renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;
   package Rs  renames Omnid.Resolver;
   package Sys renames Omnid.Sys;

   Root : constant String := Ada.Command_Line.Argument (1);

   function "+" (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   Live_Path  : constant String := Root & "/live-resolv.conf";
   Flag_Path  : constant String := Root & "/dhcpleased-down";
   Dhcp_Art   : constant String := Root & "/dhcpleased-artifact.conf";
   Resolv_Art : constant String := Root & "/resolv-artifact.conf";
   Fail_Art   : constant String := Root & "/resolv-artifact-stub-fail.conf";
   Seed_Path  : constant String := Root & "/resolv-seed";

   ----------------------------
   --  the ops seam (harness) --
   ----------------------------
   function H_Show return Rs.Show_R is
   begin
      return Rs.Show_R'
        (Ok    => True,
         Found => True,
         Value => +US.To_String (Sys.Read_File_Or_Default (Live_Path)),
         Err   => US.Null_Unbounded_String);
   end H_Show;

   function H_Running return Rs.Bool_R is
      Down : constant Boolean :=
        Ada.Directories.Exists (Flag_Path);
   begin
      --  the flag means running = false — an Ok(false), NOT an
      --  RPC error (the stub never errs)
      return Rs.Bool_R'
        (Ok    => True,
         Value => not Down,
         Err   => US.Null_Unbounded_String);
   end H_Running;

   function H_Deploy (Path : String) return Rs.Deploy_R is
      Has_Fail : Boolean := False;
   begin
      for I in Path'First .. Path'Last - 9 loop
         if Path (I .. I + 9) = "stub-fail." then
            Has_Fail := True;
         end if;
      end loop;
      Ada.Text_IO.Put_Line ("a.deploy " & Path);
      if Has_Fail then
         return Rs.Deploy_R'
           (Ok   => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +"harness-scripted failure",
            Rpc  => US.Null_Unbounded_String);
      end if;
      return Rs.Deploy_R'
        (Ok   => True, Code => 0,
         Outp => US.Null_Unbounded_String,
         Err  => US.Null_Unbounded_String,
         Rpc  => US.Null_Unbounded_String);
   end H_Deploy;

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
         else
            US.Append (Acc, (1 => S (I)));
         end if;
      end loop;
      return US.To_String (Acc);
   end Escape;

   procedure Report (Tag : String; R : Rs.Str_Result) is
   begin
      if R.Ok then
         P (Tag & "=ok");
      else
         P (Tag & "=err:" & US.To_String (R.Err));
      end if;
   end Report;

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

   --  config builders (mirror the oracle's Config::parse inputs)
   function Cfg_Dhcp (Names : String) return Cfg.Config_T is
      --  "em0,em1" -> interfaces with dhcp = true
      C : Cfg.Config_T := Cfg.Empty_Config;
      Pos : Positive := Names'First;
   begin
      if Names'Length = 0 then
         return C;
      end if;
      loop
         declare
            Comma : Natural := Pos;
            Done  : Boolean := False;
         begin
            while Comma <= Names'Last and then Names (Comma) /= ',' loop
               Comma := Comma + 1;
            end loop;
            if Comma > Names'Last then
               Done := True;
            end if;
            C.Interfaces.Insert
              (Names (Pos .. (if Done then Names'Last else Comma - 1)),
               (Dhcp => True, others => <>));
            exit when Done;
            Pos := Comma + 1;
         end;
      end loop;
      return C;
   end Cfg_Dhcp;

   function Cfg_Dhcp_Unbound (Names : String) return Cfg.Config_T is
      C : constant Cfg.Config_T := Cfg_Dhcp (Names);
   begin
      return (Sysctl     => C.Sysctl,
              Interfaces => C.Interfaces,
              Unbound    => (Present => True, Enabled => True),
              Routing    => (Static_Routes => Cfg.Route_Maps.Empty_Map));
   end Cfg_Dhcp_Unbound;

   function Cfg_Unbound_Enabled return Cfg.Config_T is
   begin
      return (Sysctl     => Cfg.Knob_Maps.Empty_Map,
              Interfaces => Cfg.Iface_Maps.Empty_Map,
              Unbound    => (Present => True, Enabled => True),
              Routing    => (Static_Routes => Cfg.Route_Maps.Empty_Map));
   end Cfg_Unbound_Enabled;

begin
   --  g.* : generate_dhcpleased ------------------------------------
   P ("g.empty=" & Escape
        (Rs.Generate_Dhcpleased (Cfg.Empty_Config)));
   declare
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C.Interfaces.Insert ("em1", (Dhcp => True, others => <>));   --  out of order
      C.Interfaces.Insert ("em0", (Dhcp => True, others => <>));
      C.Interfaces.Insert ("lo9", (Dhcp => False, others => <>));
      P ("g.two=" & Escape (Rs.Generate_Dhcpleased (C)));
   end;

   --  dr.* : desired_resolv ---------------------------------------
   declare
      R : constant Rs.Opt_R := Rs.Desired_Resolv (Cfg.Empty_Config);
   begin
      if R.Present then
         P ("dr.absent=present");
      else
         P ("dr.absent=none");
      end if;
   end;
   declare
      C : constant Cfg.Config_T :=
        (Sysctl     => Cfg.Knob_Maps.Empty_Map,
         Interfaces => Cfg.Iface_Maps.Empty_Map,
         Unbound    => (Present => True, Enabled => False),
         Routing    => (Static_Routes => Cfg.Route_Maps.Empty_Map));
      R : constant Rs.Opt_R := Rs.Desired_Resolv (C);
   begin
      if R.Present then
         P ("dr.disabled=present");
      else
         P ("dr.disabled=none");
      end if;
   end;
   declare
      R : constant Rs.Opt_R :=
        Rs.Desired_Resolv (Cfg_Unbound_Enabled);
   begin
      P ("dr.managed=" & Escape (US.To_String (R.Text)));
   end;

   --  v.* : validate ------------------------------------------------
   Seed (Live_Path, "# resolvd: em0" & ASCII.LF
         & "nameserver 1.2.3.4" & ASCII.LF);
   Quiet_Delete (Flag_Path);
   Report ("v.ok",
     Rs.Validate (Cfg_Dhcp_Unbound ("em0"), H_Show'Access,
                  H_Running'Access));

   Seed (Live_Path, "# resolvd: veb0 veb1" & ASCII.LF);
   Report ("v.war",
     Rs.Validate (Cfg_Dhcp_Unbound ("em0"), H_Show'Access,
                  H_Running'Access));

   Seed (Flag_Path, "down");
   Report ("v.down",
     Rs.Validate (Cfg_Dhcp ("em0,em1"), H_Show'Access,
                  H_Running'Access));
   Quiet_Delete (Flag_Path);

   --  a.* : apply ---------------------------------------------------
   --  a.dhcp: dhcpleased artifact install (resolv untouched: live
   --  has no 127.0.0.1 and no seed exists)
   Seed (Live_Path, "nameserver 1.2.3.4" & ASCII.LF);
   Quiet_Delete (Seed_Path);
   Seed (Dhcp_Art, "OLD");
   Report ("a.dhcp",
     Rs.Apply (Cfg_Dhcp ("em0,em1"), Cfg.Empty_Config,
               Dhcp_Art, Resolv_Art, Seed_Path,
               H_Show'Access, H_Running'Access, H_Deploy'Access));
   P ("a.dhcpart=" & Escape (Read (Dhcp_Art)));

   --  a.managed: live lacks the prefix -> write + deploy
   Seed (Live_Path, "nameserver 1.2.3.4" & ASCII.LF);
   Quiet_Delete (Resolv_Art);
   Report ("a.managed",
     Rs.Apply (Cfg_Unbound_Enabled, Cfg.Empty_Config,
               Dhcp_Art, Resolv_Art, Seed_Path,
               H_Show'Access, H_Running'Access, H_Deploy'Access));
   P ("a.resolvart=" & Escape (Read (Resolv_Art)));

   --  a.converged: live leads with want + trailing lines -> no
   --  deploy (no a.deploy line between the two prints)
   Seed (Live_Path, "nameserver 127.0.0.1" & ASCII.LF
         & "lookup file bind" & ASCII.LF
         & "nameserver 9.9.9.9" & ASCII.LF);
   Report ("a.converged",
     Rs.Apply (Cfg_Unbound_Enabled, Cfg.Empty_Config,
               Dhcp_Art, Resolv_Art, Seed_Path,
               H_Show'Access, H_Running'Access, H_Deploy'Access));

   --  a.restore: unmanaged now, seed exists, live points at the
   --  local resolver -> seed restored + deploy
   Seed (Live_Path, "nameserver 127.0.0.1" & ASCII.LF
         & "lookup file bind" & ASCII.LF);
   Seed (Seed_Path, "operator content" & ASCII.LF);
   Report ("a.restore",
     Rs.Apply (Cfg.Empty_Config, Cfg.Empty_Config,
               Dhcp_Art, Resolv_Art, Seed_Path,
               H_Show'Access, H_Running'Access, H_Deploy'Access));
   P ("a.restored=" & Escape (Read (Resolv_Art)));

   --  a.no_restore: live has no 127.0.0.1 -> no deploy
   Seed (Live_Path, "nameserver 1.2.3.4" & ASCII.LF);
   Report ("a.no_restore",
     Rs.Apply (Cfg.Empty_Config, Cfg.Empty_Config,
               Dhcp_Art, Resolv_Art, Seed_Path,
               H_Show'Access, H_Running'Access, H_Deploy'Access));

   --  a.deploy_fail: the scripted resolv_deploy failure
   Seed (Live_Path, "nameserver 1.2.3.4" & ASCII.LF);
   Report ("a.deploy_fail",
     Rs.Apply (Cfg_Unbound_Enabled, Cfg.Empty_Config,
               Dhcp_Art, Fail_Art, Seed_Path,
               H_Show'Access, H_Running'Access, H_Deploy'Access));

   --  ver.* : verify --------------------------------------------------
   Seed (Live_Path, "nameserver 127.0.0.1" & ASCII.LF
         & "lookup file bind" & ASCII.LF);
   Seed (Dhcp_Art, Rs.Generate_Dhcpleased (Cfg_Dhcp ("em0,em1")));
   Report ("ver.ok",
     Rs.Verify (Cfg_Dhcp_Unbound ("em0,em1"), Dhcp_Art, Seed_Path,
                H_Show'Access, H_Running'Access));

   Seed (Flag_Path, "down");
   Report ("ver.down",
     Rs.Verify (Cfg_Dhcp ("em0"), Dhcp_Art, Seed_Path,
                H_Show'Access, H_Running'Access));
   Quiet_Delete (Flag_Path);

   Seed (Dhcp_Art, "TAMPER");
   Report ("ver.artifact",
     Rs.Verify (Cfg_Dhcp ("em0"), Dhcp_Art, Seed_Path,
                H_Show'Access, H_Running'Access));

   Seed (Dhcp_Art, Rs.Generate_Dhcpleased (Cfg_Dhcp ("em0")));
   Seed (Live_Path, "nameserver 1.2.3.4" & ASCII.LF);
   Report ("ver.prefix",
     Rs.Verify (Cfg_Dhcp_Unbound ("em0"), Dhcp_Art, Seed_Path,
                H_Show'Access, H_Running'Access));

   --  sl.* : state_line ------------------------------------------------
   Seed (Resolv_Art, "nameserver 127.0.0.1" & ASCII.LF
         & "lookup file bind" & ASCII.LF);
   P ("sl.present=" & Rs.State_Line (Resolv_Art,
                                      H_Running'Access));
   P ("sl.none=" & Rs.State_Line (Root & "/no-such-artifact",
                                   H_Running'Access));
   Seed (Flag_Path, "down");
   P ("sl.down=" & Rs.State_Line (Resolv_Art, H_Running'Access));
   Quiet_Delete (Flag_Path);

   --  d.* : drift -------------------------------------------------------
   P ("d.empty=" & Rs.Drift (Cfg.Empty_Config, Dhcp_Art, Seed_Path,
                             H_Show'Access, H_Running'Access));

   Seed (Dhcp_Art, "TAMPER");
   Seed (Live_Path, "nameserver 1.2.3.4" & ASCII.LF);
   Seed (Flag_Path, "down");
   P ("d.combined=" & Rs.Drift (Cfg_Dhcp_Unbound ("em0,em1"),
                                Dhcp_Art, Seed_Path,
                                H_Show'Access, H_Running'Access));
   Quiet_Delete (Flag_Path);
end W4_Resolver_Test;
