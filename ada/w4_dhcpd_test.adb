--  w4_dhcpd_test — the W4.5.5 differential harness (Ada side).
--
--  Usage: w4_dhcpd_test <fixture-root>
--
--  Seams: running is the <root>/svc-down flag; dhcpd -n results
--  from <root>/checkconf-result.txt (ok | fail:<stderr> |
--  failout:<stdout>); stop/start RECORD (start logs the listen
--  set) with <root>/stop-fail and <root>/start-fail script arms.
with Ada.Command_Line;
with Ada.Directories;
with Ada.Text_IO;
with Ada.Strings.Unbounded;
with Omnid.Cfg;
with Omnid.Dhcpd;
with Omnid.Sys;

procedure W4_Dhcpd_Test is

   package US  renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;
   package Dh  renames Omnid.Dhcpd;
   package Sys renames Omnid.Sys;

   Root : constant String := Ada.Command_Line.Argument (1);
   Tmpd : constant String := Root & "/tmpd";
   Art  : constant String := Root & "/dhcpd-artifact.conf";

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   ----------------------------
   --  the ops seam (harness) --
   ----------------------------
   function H_Running return Dh.Bool_R is
   begin
      return Dh.Bool_R'
        (Ok    => True,
         Value => not Ada.Directories.Exists (Root & "/svc-down"),
         Err   => US.Null_Unbounded_String);
   end H_Running;

   function H_Test (Path : String) return Dh.Run_R is
      pragma Unreferenced (Path);
      Text : constant String :=
        US.To_String
          (Sys.Read_File_Or_Default (Root & "/checkconf-result.txt"));
   begin
      if Text'Length >= 7
        and then Text (Text'First .. Text'First + 6) = "failout"
      then
         return Dh.Run_R'
           (Ok => True, Code => 1,
            Outp => +(Text (Text'First + 8 .. Text'Last)),
            Err  => US.Null_Unbounded_String,
            Rpc  => US.Null_Unbounded_String);
      elsif Text'Length >= 4
        and then Text (Text'First .. Text'First + 3) = "fail"
      then
         return Dh.Run_R'
           (Ok => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +(Text (Text'First + 5 .. Text'Last)),
            Rpc  => US.Null_Unbounded_String);
      else
         return Dh.Run_R'
           (Ok => True, Code => 0,
            Outp => US.Null_Unbounded_String,
            Err  => US.Null_Unbounded_String,
            Rpc  => US.Null_Unbounded_String);
      end if;
   end H_Test;

   function H_Stop return Dh.Run_R is
   begin
      Ada.Text_IO.Put_Line ("a.svc_stop dhcpd");
      if Ada.Directories.Exists (Root & "/stop-fail") then
         return Dh.Run_R'
           (Ok => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +"harness-scripted failure",
            Rpc  => US.Null_Unbounded_String);
      end if;
      return Dh.Run_R'
        (Ok => True, Code => 0,
         Outp => US.Null_Unbounded_String,
         Err  => US.Null_Unbounded_String,
         Rpc  => US.Null_Unbounded_String);
   end H_Stop;

   function H_Start (Listen : Cfg.Str_Vector.Vector)
     return Dh.Run_R is
   begin
      Ada.Text_IO.Put ("a.svc_start dhcpd listen=");
      for I in 1 .. Natural (Cfg.Str_Vector.Length (Listen)) loop
         if I > 1 then
            Ada.Text_IO.Put (",");
         end if;
         Ada.Text_IO.Put (Cfg.Str_Vector.Element (Listen, I));
      end loop;
      Ada.Text_IO.New_Line;
      if Ada.Directories.Exists (Root & "/start-fail") then
         return Dh.Run_R'
           (Ok => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +"harness-scripted failure",
            Rpc  => US.Null_Unbounded_String);
      end if;
      return Dh.Run_R'
        (Ok => True, Code => 0,
         Outp => US.Null_Unbounded_String,
         Err  => US.Null_Unbounded_String,
         Rpc  => US.Null_Unbounded_String);
   end H_Start;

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

   procedure Report (Tag : String; R : Dh.Str_Result) is
   begin
      if R.Ok then
         P (Tag & "=ok");
      else
         P (Tag & "=err:" & US.To_String (R.Err));
      end if;
   end Report;

   procedure Report_Text (Tag : String; R : Dh.Str_Result) is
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
   function Cfg_Full (Enabled : Boolean;
                      Listen : String) return Cfg.Config_T is
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C.Dhcpd := (Present  => True,
                  Enabled  => Enabled,
                  Listen   => Cfg.Str_Vector.Empty_Vector,
                  Domain_Present => True,
                  Domain   => +"edge.test",
                  Dns      => Cfg.Str_Vector.Empty_Vector,
                  Default_Lease_Present => True,
                  Default_Lease => 86400,
                  Max_Lease_Present => True,
                  Max_Lease  => 172800,
                  Subnets   => Cfg.Subnet_Maps.Empty_Map,
                  Hosts     => Cfg.Host_Maps.Empty_Map);
      C.Dhcpd.Listen.Append (Listen);
      C.Dhcpd.Dns.Append ("10.10.0.1");
      C.Dhcpd.Subnets.Insert ("10.10.0.0/24",
        (Router_Present => True,
         Router         => +"10.10.0.1",
         Dns            => Cfg.Str_Vector.Empty_Vector,
         Range_Pair          => Cfg.Str_Vector.Empty_Vector,
         Shared_Present => False,
         Shared         => US.Null_Unbounded_String));
      declare
         Sub : Cfg.Dhcpd_Subnet_T :=
           Cfg.Subnet_Maps.Element (C.Dhcpd.Subnets, "10.10.0.0/24");
      begin
         Sub.Dns.Append ("10.10.0.1");
         Sub.Dns.Append ("10.10.0.2");
         Sub.Range_Pair.Append ("10.10.0.100");
         Sub.Range_Pair.Append ("10.10.0.200");
         C.Dhcpd.Subnets.Replace_Element
           (C.Dhcpd.Subnets.Find ("10.10.0.0/24"), Sub);
      end;
      return C;
   end Cfg_Full;

   function Cfg_Shared return Cfg.Config_T is
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C.Dhcpd := (Present  => True,
                  Enabled  => True,
                  Listen   => Cfg.Str_Vector.To_Vector ("vether0", 1),
                  Domain_Present => False,
                  Domain   => US.Null_Unbounded_String,
                  Dns      => Cfg.Str_Vector.Empty_Vector,
                  Default_Lease_Present => False,
                  Default_Lease => 0,
                  Max_Lease_Present => False,
                  Max_Lease  => 0,
                  Subnets   => Cfg.Subnet_Maps.Empty_Map,
                  Hosts     => Cfg.Host_Maps.Empty_Map);
      C.Dhcpd.Subnets.Insert ("10.10.0.0/24",
        (Router_Present => True, Router => +"10.10.0.1",
         Dns => Cfg.Str_Vector.Empty_Vector,
         Range_Pair => Cfg.Str_Vector.Empty_Vector,
         Shared_Present => True, Shared => +"lan"));
      C.Dhcpd.Subnets.Insert ("10.10.1.0/24",
        (Router_Present => True, Router => +"10.10.1.1",
         Dns => Cfg.Str_Vector.Empty_Vector,
         Range_Pair => Cfg.Str_Vector.Empty_Vector,
         Shared_Present => True, Shared => +"lan"));
      C.Dhcpd.Subnets.Insert ("192.168.50.0/24",
        (Router_Present => True, Router => +"192.168.50.1",
         Dns => Cfg.Str_Vector.Empty_Vector,
         Range_Pair => Cfg.Str_Vector.Empty_Vector,
         Shared_Present => False,
         Shared => US.Null_Unbounded_String));
      return C;
   end Cfg_Shared;

   function Cfg_Hosts return Cfg.Config_T is
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C.Dhcpd := (Present  => True,
                  Enabled  => True,
                  Listen   => Cfg.Str_Vector.To_Vector ("vether0", 1),
                  Domain_Present => False,
                  Domain   => US.Null_Unbounded_String,
                  Dns      => Cfg.Str_Vector.Empty_Vector,
                  Default_Lease_Present => False,
                  Default_Lease => 0,
                  Max_Lease_Present => False,
                  Max_Lease  => 0,
                  Subnets   => Cfg.Subnet_Maps.Empty_Map,
                  Hosts     => Cfg.Host_Maps.Empty_Map);
      C.Dhcpd.Subnets.Insert ("10.10.0.0/24",
        (Router_Present => True, Router => +"10.10.0.1",
         Dns => Cfg.Str_Vector.Empty_Vector,
         Range_Pair => Cfg.Str_Vector.Empty_Vector,
         Shared_Present => False,
         Shared => US.Null_Unbounded_String));
      C.Dhcpd.Hosts.Insert ("printer",
        (Mac => +"AA:BB:CC:DD:EE:FF", Address => +"10.10.0.50"));
      C.Dhcpd.Hosts.Insert ("nas-1",
        (Mac => +"aa:bb:cc:dd:ee:01", Address => +"10.10.0.51"));
      return C;
   end Cfg_Hosts;

   function Cfg_Netmasks return Cfg.Config_T is
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C.Dhcpd := (Present  => True,
                  Enabled  => True,
                  Listen   => Cfg.Str_Vector.To_Vector ("vether0", 1),
                  Domain_Present => False,
                  Domain   => US.Null_Unbounded_String,
                  Dns      => Cfg.Str_Vector.Empty_Vector,
                  Default_Lease_Present => False,
                  Default_Lease => 0,
                  Max_Lease_Present => False,
                  Max_Lease  => 0,
                  Subnets   => Cfg.Subnet_Maps.Empty_Map,
                  Hosts     => Cfg.Host_Maps.Empty_Map);
      C.Dhcpd.Subnets.Insert ("10.10.0.0/20",
        (Router_Present => False,
         Router => US.Null_Unbounded_String,
         Dns => Cfg.Str_Vector.Empty_Vector,
         Range_Pair => Cfg.Str_Vector.Empty_Vector,
         Shared_Present => False,
         Shared => US.Null_Unbounded_String));
      C.Dhcpd.Subnets.Insert ("10.10.8.0/23",
        (Router_Present => False,
         Router => US.Null_Unbounded_String,
         Dns => Cfg.Str_Vector.Empty_Vector,
         Range_Pair => Cfg.Str_Vector.Empty_Vector,
         Shared_Present => False,
         Shared => US.Null_Unbounded_String));
      return C;
   end Cfg_Netmasks;

begin
   Ada.Directories.Create_Path (Tmpd);

   --  g.* : generate ---------------------------------------------
   Report_Text ("g.empty", Dh.Generate (Cfg.Empty_Config));
   Report_Text ("g.full", Dh.Generate (Cfg_Full (True, "vether0")));
   Report_Text ("g.shared", Dh.Generate (Cfg_Shared));
   Report_Text ("g.hosts", Dh.Generate (Cfg_Hosts));
   Report_Text ("g.netmasks", Dh.Generate (Cfg_Netmasks));

   --  val.* : validate --------------------------------------------
   Seed (Root & "/checkconf-result.txt", "ok");
   Report ("val.ok",
     Dh.Validate (Cfg_Full (True, "vether0"), Tmpd,
                  H_Test'Access));
   Seed (Root & "/checkconf-result.txt",
     "fail:Configuration file errors encountered");
   Report ("val.fail",
     Dh.Validate (Cfg_Full (True, "vether0"), Tmpd,
                  H_Test'Access));
   Seed (Root & "/checkconf-result.txt", "ok");

   --  a.* : apply ---------------------------------------------------
   --  a.changed: artifact differs + running -> stop + start
   Seed (Art, "OLD");
   Quiet_Delete (Root & "/svc-down");
   Report ("a.changed",
     Dh.Apply (Cfg_Full (True, "vether0"), Cfg.Empty_Config,
               Art, H_Running'Access, H_Stop'Access,
               H_Start'Access));

   --  a.unchanged: same artifact, same listen, running -> nothing
   Report ("a.unchanged",
     Dh.Apply (Cfg_Full (True, "vether0"), Cfg_Full (True, "vether0"),
               Art, H_Running'Access, H_Stop'Access,
               H_Start'Access));

   --  a.listen_changed: artifact SAME but old.listen differs ->
   --  restart (the dhcpd-specific rule)
   Report ("a.listen_changed",
     Dh.Apply (Cfg_Full (True, "vether1"),
               Cfg_Full (True, "vether0"),
               Art, H_Running'Access, H_Stop'Access,
               H_Start'Access));

   --  a.disabled: enabled=false + running -> stop only
   Report ("a.disabled",
     Dh.Apply (Cfg_Full (False, "vether0"), Cfg.Empty_Config,
               Art, H_Running'Access, H_Stop'Access,
               H_Start'Access));

   --  a.teardown / a.teardown_silent
   Report ("a.teardown",
     Dh.Apply (Cfg.Empty_Config, Cfg_Full (True, "vether0"),
               Art, H_Running'Access, H_Stop'Access,
               H_Start'Access));
   Seed (Root & "/svc-down", "down");
   Report ("a.teardown_silent",
     Dh.Apply (Cfg.Empty_Config, Cfg_Full (True, "vether0"),
               Art, H_Running'Access, H_Stop'Access,
               H_Start'Access));
   Quiet_Delete (Root & "/svc-down");

   --  a.start_fail / a.no_come_up
   Seed (Art, "OLD");
   Seed (Root & "/start-fail", "x");
   Report ("a.start_fail",
     Dh.Apply (Cfg_Full (True, "vether0"), Cfg.Empty_Config,
               Art, H_Running'Access, H_Stop'Access,
               H_Start'Access));
   Quiet_Delete (Root & "/start-fail");
   Seed (Root & "/svc-down", "down");
   Report ("a.no_come_up",
     Dh.Apply (Cfg_Full (True, "vether0"), Cfg.Empty_Config,
               Art, H_Running'Access, H_Stop'Access,
               H_Start'Access));
   Quiet_Delete (Root & "/svc-down");

   --  ver.* : verify ----------------------------------------------
   Seed (Art, US.To_String
     (Dh.Generate (Cfg_Full (True, "vether0")).Err));
   Report ("ver.ok",
     Dh.Verify (Cfg_Full (True, "vether0"), Art,
                H_Running'Access));
   Seed (Root & "/svc-down", "down");
   Report ("ver.enabled_stopped",
     Dh.Verify (Cfg_Full (True, "vether0"), Art,
                H_Running'Access));
   Quiet_Delete (Root & "/svc-down");
   Report ("ver.disabled_running",
     Dh.Verify (Cfg_Full (False, "vether0"), Art,
                H_Running'Access));
   Seed (Art, "TAMPER");
   Report ("ver.artifact",
     Dh.Verify (Cfg_Full (True, "vether0"), Art,
                H_Running'Access));

   --  sl.* : state_line -------------------------------------------
   Seed (Art, "option domain-name " & '"' & "x" & '"' & ";" & ASCII.LF);
   P ("sl.present=" & Dh.State_Line (Art, H_Running'Access));
   P ("sl.none=" & Dh.State_Line (Root & "/no-such",
                                   H_Running'Access));

   --  d.* : drift ---------------------------------------------------
   P ("d.both_absent=" & Dh.Drift (Cfg.Empty_Config,
                                    Cfg.Empty_Config, Art,
                                    H_Running'Access));
   Seed (Root & "/svc-down", "down");
   P ("d.service=" & Dh.Drift (Cfg_Full (True, "vether0"),
                                Cfg.Empty_Config, Art,
                                H_Running'Access));
   Seed (Art, "TAMPER");
   P ("d.svc_artifact=" & Dh.Drift (Cfg_Full (True, "vether0"),
                                     Cfg.Empty_Config, Art,
                                     H_Running'Access));
   Seed (Art, US.To_String
     (Dh.Generate (Cfg_Full (True, "vether0")).Err));
   Quiet_Delete (Root & "/svc-down");
   P ("d.insync=" & Dh.Drift (Cfg_Full (True, "vether0"),
                               Cfg.Empty_Config, Art,
                               H_Running'Access));
end W4_Dhcpd_Test;
