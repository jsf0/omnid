--  w4_privsep_test — the W4.2 differential harness (Ada side).
--  Run on r1 (root).  Every line must be byte-identical to the
--  oracle's privsep mode (tests/sys_oracle), EXCEPT the lines
--  prefixed "DIV." — the asserted L1 divergences (the strict proved
--  grammar rejecting the v1.x-liberal '+' octet and '/024' plen
--  forms), which run_privsep.sh checks per side.
--
--  Safety on the production router: dispatch exercises ONLY the
--  read-only requests (pgrep probes, pfctl -n / bgpd -n on fixture
--  files, ifconfig lo0, resolv/iked READS).  The mutating halves
--  (PfLoad, if/route/wg mutations, daemon start/stop, ResolvDeploy,
--  stop_service with real names) are ported but never executed here;
--  their argv reach the same validated-builder + Run composition.
--  Fixtures live under /var/omnid/tmp/w42-<pid>-* and are removed.
with Ada.Strings.Fixed;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Interfaces.C;
with Omnid.Csys;
with Omnid.Privsep;
with Omnid.Sys;

procedure W4_Privsep_Test is

   package IC   renames Interfaces.C;
   package US   renames Ada.Strings.Unbounded;
   package SF   renames Ada.Strings.Fixed;
   package Sys  renames Omnid.Sys;
   package Csys renames Omnid.Csys;
   package P    renames Omnid.Privsep;

   use type Interfaces.Unsigned_32;

   use type IC.int;
   use type IC.long;
   use type IC.unsigned;
   use type Csys.Open_Flags_T;
   use type P.Req_Kind;
   use type P.Rsp_Kind;

   function U (S : US.Unbounded_String) return String
     renames US.To_String;

   function "+" (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   procedure PP (S : String) renames Ada.Text_IO.Put_Line;

   function Dec (N : Integer) return String is
      S : constant String := Integer'Image (N);
   begin
      if S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end Dec;

   function B (Ok : Boolean) return String is
   begin
      if Ok then
         return "ok";
      end if;
      return "err";
   end B;

   procedure V (Tag : String; Ok : Boolean) is
   begin
      PP (Tag & "=" & B (Ok));
   end V;

   --  the wg peer key from the Rust tests
   K : constant String :=
     "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXd7ulHbksK=";

   --  fixture paths (under the daemon's own tmp tree; each binary
   --  uses its own pid namespace)
   Dir : constant String :=
     "/var/omnid/tmp/w42-" & Dec (Integer (Csys.C_Getpid));

   procedure W (Fd : IC.int; S : String) is
      Done : Natural := 0;
      N    : IC.long;
   begin
      while Done < S'Length loop
         N := Csys.C_Write
           (Fd, S (S'First + Done)'Address,
            IC.size_t (S'Length - Done));
         exit when N <= 0;
         Done := Done + Integer (N);
      end loop;
   end W;

   procedure Write_File_Raw (Path, Content : String) is
      Fd : IC.int;
   begin
      Fd := Csys.C_Open
        (IC.To_C (Path),
         Csys.O_Wronly or Csys.O_Creat or Csys.O_Trunc, 8#600#);
      if Fd < 0 then
         return;
      end if;
      W (Fd, Content);
      Csys.C_Close (Fd);
   end Write_File_Raw;

   procedure Unlink_Quiet (Path : String) is
   begin
      Csys.C_Unlink (IC.To_C (Path));
   end Unlink_Quiet;

   function Argv_Line (V : P.String_Vector) return String is
      Acc : US.Unbounded_String;
   begin
      for I in 1 .. Natural (V.Length) loop
         if I > 1 then
            US.Append (Acc, "|");
         end if;
         US.Append (Acc, V.Element (I));
      end loop;
      return U (Acc);
   end Argv_Line;

   procedure DV (Tag : String; R : P.Rsp_T) is
      --  dispatch print helper
   begin
      case R.Kind is
         when P.Rsp_Bootstrap =>
            PP (Tag & "=bootstrap," & Dec (Integer (R.Uid))
               & "," & Dec (Integer (R.Gid)));
         when P.Rsp_Ok =>
            PP (Tag & "=ok");
         when P.Rsp_Output =>
            PP (Tag & "=output,code=" & Dec (R.Code));
         when P.Rsp_Error =>
            PP (Tag & "=err");
      end case;
   end DV;

   function Req (Kind : P.Req_Kind) return P.Req_T is
     (P.Req_T'(Kind => Kind, others => <>));

   use type P.Req_Kind;
   use type P.Rsp_Kind;

begin
   PP ("start=privsep");

   ----------------------------------------------------------------
   --  A. validators
   ----------------------------------------------------------------
   V ("vif.1", P.Valid_Iface ("vio0"));
   V ("vif.2", P.Valid_Iface ("lo1"));
   V ("vif.3", P.Valid_Iface (""));
   V ("vif.4", P.Valid_Iface ("Vio0"));
   V ("vif.5", P.Valid_Iface ("eth0;rm -rf"));
   V ("vif.6", P.Valid_Iface ((1 .. 16 => 'a')));
   V ("vif.7", P.Valid_Iface ("wg0"));

   V ("vpath.1",
     P.Valid_Path ("/var/omnid/artifacts/pf-boot.conf"));
   V ("vpath.2", P.Valid_Path ("/var/omnid/tmp/validate.conf"));
   V ("vpath.3", P.Valid_Path ("/etc/pf.conf"));
   V ("vpath.4", P.Valid_Path ("/var/omnid/../../etc/passwd"));
   V ("vpath.5", P.Valid_Path ("/var/omnid/x;ls"));
   V ("vpath.6", P.Valid_Path ("/var/omnid/tmp/w42-a/b_c.d-e"));
   V ("vpath.7",
     P.Valid_Path ("/var/omnid/" & (1 .. 117 => 'x')));

   V ("vaddr.1", P.Valid_Addr ("127.0.1.1"));
   V ("vaddr.2", P.Valid_Addr ("127.0.1.1;reboot"));
   V ("vaddr.3", P.Valid_Addr ("10.0.0.256"));
   V ("vaddr.4", P.Valid_Addr ("banana"));
   V ("vaddr.5", P.Valid_Addr ("1.2.3.4"));
   V ("vaddr.6", P.Valid_Addr ("05.1.2.3"));
   V ("vaddr.7", P.Valid_Addr ("1.2.3.04"));
   V ("vaddr.8", P.Valid_Addr ("255.255.255.255"));
   V ("DIV.vaddr.1", P.Valid_Addr ("+1.2.3.4"));

   V ("vprefix.1", P.Valid_Prefix ("10.99.0.0/24"));
   V ("vprefix.2", P.Valid_Prefix ("10.99.0.1/32"));
   V ("vprefix.3", P.Valid_Prefix ("banana/24"));
   V ("vprefix.4", P.Valid_Prefix ("10.0.0.0/33"));
   V ("vprefix.5", P.Valid_Prefix ("10.0.0.1/8"));
   V ("DIV.vprefix.1", P.Valid_Prefix ("10.0.0.0/024"));
   V ("DIV.vprefix.2", P.Valid_Prefix ("+1.2.3.4/8"));

   V ("vaip.1", P.Valid_Aip ("10.99.1.1/32"));
   V ("vaip.2", P.Valid_Aip ("10.0.0.0/8"));
   V ("vaip.3", P.Valid_Aip ("banana/24"));

   V ("vwgkey.1", P.Valid_Wg_B64_Key (K));
   V ("vwgkey.2", P.Valid_Wg_B64_Key ("bogus"));
   V ("vwgkey.3", P.Valid_Wg_B64_Key ((1 .. 43 => 'A') & "="));
   V ("vwgkey.4", P.Valid_Wg_B64_Key ((1 .. 44 => 'A')));
   V ("vwgkey.5", P.Valid_Wg_B64_Key ((1 .. 43 => 'A') & "=="));

   V ("vsname.1", P.Valid_Sysctl_Name ("net.inet.ip.forwarding"));
   V ("vsname.2", P.Valid_Sysctl_Name ("hw.setperf"));
   V ("vsname.3", P.Valid_Sysctl_Name ("kern"));
   V ("vsname.4", P.Valid_Sysctl_Name ("net.inet..forwarding"));
   V ("vsname.5",
     P.Valid_Sysctl_Name ("net.inet.ip.forwarding;reboot"));
   V ("vsname.6", P.Valid_Sysctl_Name ("Kern.Time"));
   V ("vsname.7", P.Valid_Sysctl_Name ("a_b.c_d"));
   V ("vsname.8", P.Valid_Sysctl_Name ("a." & (1 .. 63 => 'x')));

   V ("vsvalue.1", P.Valid_Sysctl_Value ("1"));
   V ("vsvalue.2", P.Valid_Sysctl_Value ("512"));
   V ("vsvalue.3", P.Valid_Sysctl_Value ("yes"));
   V ("vsvalue.4", P.Valid_Sysctl_Value ("r1.example.com"));
   V ("vsvalue.5", P.Valid_Sysctl_Value ("-1"));
   V ("vsvalue.6", P.Valid_Sysctl_Value ("a=b"));
   V ("vsvalue.7", P.Valid_Sysctl_Value ("a b"));
   V ("vsvalue.8",
     P.Valid_Sysctl_Value ("a" & ASCII.HT & "b"));
   V ("vsvalue.9", P.Valid_Sysctl_Value (""));
   V ("vsvalue.10", P.Valid_Sysctl_Value ((1 .. 129 => 'v')));

   V ("vdesc.1", P.Valid_Desc ("uplink to dc1"));
   V ("vdesc.2", P.Valid_Desc ("-F /etc/passwd"));
   V ("vdesc.3", P.Valid_Desc (""));
   V ("vdesc.4", P.Valid_Desc ("x" & ASCII.LF & "y"));

   ----------------------------------------------------------------
   --  B. validate() over the request corpus
   ----------------------------------------------------------------
   V ("val.1",
     P.Validate
       (P.Req_T'(Kind => P.Rq_WgSetKey,
                 Iface => +"wg0",
                 Path  => +"/var/omnid/tmp/wg-key-t123",
                 others => <>)));
   V ("val.2",
     P.Validate
       (P.Req_T'(Kind => P.Rq_WgSetKey, Iface => +"wg0",
                 Path => +"/etc/wg0.key", others => <>)));
   V ("val.3",
     P.Validate
       (P.Req_T'(Kind => P.Rq_WgSetKey, Iface => +"wg0",
                 Path => +"/var/omnid/tmp/../etc/master.passwd",
                 others => <>)));
   V ("val.4",
     P.Validate
       (P.Req_T'(Kind => P.Rq_WgSetKey, Iface => +"wg0;rm",
                 Path => +"/var/omnid/tmp/wg-key-t123",
                 others => <>)));
   V ("val.5",
     P.Validate
       (P.Req_T'(Kind => P.Rq_WgSetPort, Iface => +"wg0",
                 Port => 51820, others => <>)));
   V ("val.6",
     P.Validate
       (P.Req_T'(Kind => P.Rq_WgSetPort, Iface => +"wg0",
                 Port => 0, others => <>)));

   declare
      Aips : P.String_Vector;
   begin
      Aips.Append ("10.99.0.0/24");
      Aips.Append ("10.99.9.9/32");
      V ("val.7",
        P.Validate
          (P.Req_T'
             (Kind => P.Rq_WgSetPeer, Iface => +"wg0",
              Peer => +K, Has_Psk => True,
              Psk_Path => +"/var/omnid/tmp/wg-psk-t123",
              Has_Endpoint => True, Ep_Host => +"203.0.113.9",
              Port => 51820, Aips => Aips, Has_Pka => True,
              Pka => 25, others => <>)));
   end;
   V ("val.8",
     P.Validate
       (P.Req_T'(Kind => P.Rq_WgSetPeer, Iface => +"wg0",
                 Peer => +K, Has_Psk => True,
                 Psk_Path => +"/root/psk", others => <>)));
   V ("val.9",
     P.Validate
       (P.Req_T'(Kind => P.Rq_WgSetPeer, Iface => +"wg0",
                 Peer => +K, Has_Psk => True,
                 Psk_Path => +"/var/omnid/tmp/wg-psk-t123",
                 others => <>)));
   declare
      Aips : P.String_Vector;
   begin
      Aips.Append ("10.99.1.1/32");
      V ("val.10",
        P.Validate
          (P.Req_T'(Kind => P.Rq_WgSetPeer, Iface => +"wg0",
                    Peer => +K, Has_Psk => True,
                    Psk_Path => +"/var/omnid/tmp/wg-psk-t123",
                    Aips => Aips, others => <>)));
   end;
   declare
      Aips : P.String_Vector;
   begin
      Aips.Append ("10.0.0.0/8");
      V ("val.11",
        P.Validate
          (P.Req_T'(Kind => P.Rq_WgSetPeer, Iface => +"wg0",
                    Peer => +K, Has_Psk => True,
                    Psk_Path => +"/var/omnid/tmp/wg-psk-t123",
                    Has_Endpoint => True,
                    Ep_Host => +"vpn.example.com;rm",
                    Port => 51820, Aips => Aips, others => <>)));
      V ("val.12",
        P.Validate
          (P.Req_T'(Kind => P.Rq_WgSetPeer, Iface => +"wg0",
                    Peer => +K, Has_Psk => True,
                    Psk_Path => +"/var/omnid/tmp/wg-psk-t123",
                    Has_Endpoint => True, Ep_Host => +"203.0.113.9",
                    Port => 0, Aips => Aips, others => <>)));
      V ("val.13",
        P.Validate
          (P.Req_T'(Kind => P.Rq_WgSetPeer, Iface => +"wg0",
                    Peer => +K, Aips => Aips, others => <>)));
      V ("val.14",
        P.Validate
          (P.Req_T'(Kind => P.Rq_WgSetPeer, Iface => +"wg0",
                    Peer => +K, Has_Psk => True,
                    Psk_Path => +"/var/omnid/tmp/wg-psk-t123",
                    Has_Endpoint => True,
                    Ep_Host => +"upstream.example.org",
                    Port => 51820, Aips => Aips, others => <>)));
      V ("val.15",
        P.Validate
          (P.Req_T'(Kind => P.Rq_WgSetPeer, Iface => +"wg0",
                    Peer => +K, Has_Psk => True,
                    Psk_Path => +"/var/omnid/tmp/wg-psk-t123",
                    Has_Endpoint => True,
                    Ep_Host => +"example.org;rm -rf",
                    Port => 51820, Aips => Aips, others => <>)));
      V ("val.16",
        P.Validate
          (P.Req_T'(Kind => P.Rq_WgSetPeer, Iface => +"wg0",
                    Peer => +K, Has_Psk => True,
                    Psk_Path => +"/var/omnid/tmp/wg-psk-t123",
                    Has_Endpoint => True, Ep_Host => +"-F",
                    Port => 51820, Aips => Aips, others => <>)));
      V ("val.17",
        P.Validate
          (P.Req_T'(Kind => P.Rq_WgSetPeer, Iface => +"wg0",
                    Peer => +K, Has_Psk => True,
                    Psk_Path => +"/var/omnid/tmp/wg-psk-t123",
                    Has_Pka => True, Pka => 4000,
                    Aips => Aips, others => <>)));
      Aips.Clear;
      Aips.Append ("banana/24");
      V ("val.18",
        P.Validate
          (P.Req_T'(Kind => P.Rq_WgSetPeer, Iface => +"wg0",
                    Peer => +K, Has_Psk => True,
                    Psk_Path => +"/var/omnid/tmp/wg-psk-t123",
                    Aips => Aips, others => <>)));
   end;

   V ("val.19",
     P.Validate
       (P.Req_T'(Kind => P.Rq_WgPeerRemove, Iface => +"wg0",
                 Peer => +K, others => <>)));
   V ("val.20",
     P.Validate
       (P.Req_T'(Kind => P.Rq_WgPeerRemove, Iface => +"wg0",
                 Peer => +"bogus", others => <>)));
   V ("val.21",
     P.Validate
       (P.Req_T'(Kind => P.Rq_WgSetDescr, Iface => +"wg0",
                 Peer => +K, Descr => +"dc1 uplink",
                 others => <>)));
   V ("val.22",
     P.Validate
       (P.Req_T'(Kind => P.Rq_WgSetDescr, Iface => +"wg0",
                 Peer => +K, Descr => +"-F /etc/passwd",
                 others => <>)));
   V ("val.23",
     P.Validate
       (P.Req_T'(Kind => P.Rq_WgSetDescr, Iface => +"wg0",
                 Peer => +"bogus", Descr => +"x", others => <>)));

   V ("val.24",
     P.Validate
       (P.Req_T'(Kind => P.Rq_RouteAdd, Addr => +"10.99.0.0/24",
                 Gw => +"127.0.1.1", Has_Gw => True,
                 others => <>)));
   V ("val.25",
     P.Validate
       (P.Req_T'(Kind => P.Rq_RouteAdd, Addr => +"10.99.0.5/32",
                 Gw => +"127.0.1.1", Has_Gw => True,
                 others => <>)));
   V ("val.26",
     P.Validate
       (P.Req_T'(Kind => P.Rq_RouteAdd, Addr => +"10.99.0.5/32",
                 Gw => +"bogus", Has_Gw => True, others => <>)));
   V ("val.27",
     P.Validate
       (P.Req_T'(Kind => P.Rq_RouteGet, Addr => +"10.99.0.5/32",
                 others => <>)));
   V ("val.28",
     P.Validate
       (P.Req_T'(Kind => P.Rq_RouteGet, Addr => +"10.99.0.0/33",
                 others => <>)));
   V ("val.29",
     P.Validate
       (P.Req_T'(Kind => P.Rq_RouteDelete, Addr => +"10.99.0.5/32",
                 others => <>)));
   V ("val.30",
     P.Validate
       (P.Req_T'(Kind => P.Rq_IfMtu, Iface => +"lo1",
                 Mtu => 8000, others => <>)));
   V ("val.31",
     P.Validate
       (P.Req_T'(Kind => P.Rq_IfMtu, Iface => +"lo1",
                 Mtu => 0, others => <>)));
   V ("val.32",
     P.Validate
       (P.Req_T'(Kind => P.Rq_IfMtu, Iface => +"lo1",
                 Mtu => 9_999_999, others => <>)));
   V ("val.33",
     P.Validate
       (P.Req_T'(Kind => P.Rq_IfAlias, Iface => +"lo1",
                 Addr => +"10.0.0.1", Prefix_Len => 33,
                 others => <>)));
   V ("val.34",
     P.Validate
       (P.Req_T'(Kind => P.Rq_IfAlias, Iface => +"lo1",
                 Addr => +"10.0.0.1", Prefix_Len => 24,
                 others => <>)));

   V ("val.35",
     P.Validate
       (P.Req_T'(Kind => P.Rq_DhcpdTest,
                 Path => +"/var/omnid/tmp/v.conf", others => <>)));
   V ("val.36",
     P.Validate
       (P.Req_T'(Kind => P.Rq_DhcpdTest,
                 Path => +"/etc/dhcpd.conf", others => <>)));
   V ("val.37", P.Validate (Req (P.Rq_DhcpdRunning)));
   V ("val.38", P.Validate (Req (P.Rq_DhcpdStop)));
   declare
      Ifs : P.String_Vector;
   begin
      Ifs.Append ("vether0");
      V ("val.39",
        P.Validate
          (P.Req_T'(Kind => P.Rq_DhcpdStart, Ifaces => Ifs,
                    others => <>)));
      V ("val.40",
        P.Validate
          (P.Req_T'(Kind => P.Rq_DhcpdStart, others => <>)));
      Ifs.Append ("vether0");
      V ("val.41",
        P.Validate
          (P.Req_T'(Kind => P.Rq_DhcpdStart, Ifaces => Ifs,
                    others => <>)));
      Ifs.Clear;
      Ifs.Append ("x;rm");
      V ("val.42",
        P.Validate
          (P.Req_T'(Kind => P.Rq_DhcpdStart, Ifaces => Ifs,
                    others => <>)));
   end;

   V ("val.43",
     P.Validate
       (P.Req_T'(Kind => P.Rq_UnboundTest,
                 Path => +"/var/omnid/tmp/v.conf", others => <>)));
   V ("val.44",
     P.Validate
       (P.Req_T'(Kind => P.Rq_UnboundTest,
                 Path => +"/etc/unbound.conf", others => <>)));
   V ("val.45", P.Validate (Req (P.Rq_UnboundRunning)));
   V ("val.46", P.Validate (Req (P.Rq_UnboundStop)));
   V ("val.47", P.Validate (Req (P.Rq_UnboundStart)));

   V ("val.48",
     P.Validate
       (P.Req_T'(Kind => P.Rq_SysctlSet,
                 Name => +"net.inet.ip.forwarding",
                 Value => +"1", others => <>)));
   V ("val.49",
     P.Validate
       (P.Req_T'(Kind => P.Rq_SysctlSet, Name => +"kern.somaxconn",
                 Value => +"512", others => <>)));
   V ("val.50",
     P.Validate
       (P.Req_T'(Kind => P.Rq_SysctlSet, Name => +"kern.hostname",
                 Value => +"r1.example.com", others => <>)));
   V ("val.51",
     P.Validate
       (P.Req_T'(Kind => P.Rq_SysctlSet,
                 Name => +"net.inet.ip.forwarding",
                 Value => +"yes", others => <>)));
   V ("val.52",
     P.Validate
       (P.Req_T'(Kind => P.Rq_SysctlSet,
                 Name => +"net.inet.ip.forwarding;reboot",
                 Value => +"1", others => <>)));
   V ("val.53",
     P.Validate
       (P.Req_T'(Kind => P.Rq_SysctlSet,
                 Name => +"net.inet.ip.forwarding",
                 Value => +"-1", others => <>)));
   V ("val.54",
     P.Validate
       (P.Req_T'(Kind => P.Rq_SysctlSet,
                 Name => +"net.inet.ip.forwarding",
                 Value => +"a=b", others => <>)));
   V ("val.55",
     P.Validate
       (P.Req_T'(Kind => P.Rq_SysctlSet,
                 Name => +"net.inet.ip.forwarding",
                 Value => +"a b", others => <>)));
   V ("val.56",
     P.Validate
       (P.Req_T'(Kind => P.Rq_SysctlSet, Name => +"kern",
                 Value => +"1", others => <>)));
   V ("val.57",
     P.Validate
       (P.Req_T'(Kind => P.Rq_SysctlSet,
                 Name => +"net.inet..forwarding",
                 Value => +"1", others => <>)));
   V ("val.58",
     P.Validate
       (P.Req_T'(Kind => P.Rq_SysctlShow,
                 Name => +"net.inet.icmp.rediraccept",
                 others => <>)));
   V ("val.59",
     P.Validate
       (P.Req_T'(Kind => P.Rq_SysctlShow, Name => +"hw.setperf",
                 others => <>)));

   V ("val.60",
     P.Validate
       (P.Req_T'(Kind => P.Rq_IfAutoconf, Iface => +"em0",
                 On => True, others => <>)));
   V ("val.61",
     P.Validate
       (P.Req_T'(Kind => P.Rq_IfAutoconf, Iface => +"em0;rm",
                 On => True, others => <>)));
   V ("val.62",
     P.Validate
       (P.Req_T'(Kind => P.Rq_IfWlanApply, Iface => +"athn0",
                 Path => +"/var/omnid/artifacts/hostname.athn0",
                 others => <>)));
   V ("val.63",
     P.Validate
       (P.Req_T'(Kind => P.Rq_IfWlanApply, Iface => +"athn0",
                 Path => +"/etc/hostname.athn0", others => <>)));

   V ("val.64", P.Validate (Req (P.Rq_DhcpLeasedRunning)));
   V ("val.65",
     P.Validate
       (P.Req_T'(Kind => P.Rq_ResolvDeploy,
                 Path => +"/var/omnid/artifacts/resolv.conf",
                 others => <>)));
   V ("val.66",
     P.Validate
       (P.Req_T'(Kind => P.Rq_ResolvDeploy,
                 Path => +"/etc/resolv.conf", others => <>)));
   V ("val.67", P.Validate (Req (P.Rq_ResolvShow)));

   V ("val.68",
     P.Validate
       (P.Req_T'(Kind => P.Rq_BgpdNeighborReset,
                 Addr => +"1.2.3.4", others => <>)));
   V ("val.69",
     P.Validate
       (P.Req_T'(Kind => P.Rq_BgpdNeighborReset,
                 Addr => +"fd00::1", others => <>)));
   V ("val.70",
     P.Validate
       (P.Req_T'(Kind => P.Rq_BgpdNeighborReset,
                 Addr => +"bogus", others => <>)));
   V ("DIV.val.1",
     P.Validate
       (P.Req_T'(Kind => P.Rq_BgpdNeighborReset,
                 Addr => +"+1.2.3.4", others => <>)));

   V ("val.71",
     P.Validate
       (P.Req_T'(Kind => P.Rq_IkedTest, Content => +"ikev2 cfg",
                 others => <>)));
   V ("val.72",
     P.Validate
       (P.Req_T'(Kind => P.Rq_IkedTest,
                 Content => +(1 .. 64 * 1024 + 1 => 'x'),
                 others => <>)));

   ----------------------------------------------------------------
   --  C. live regfile cases (the v0.13.3 pentest class)
   ----------------------------------------------------------------
   declare
      Sock : constant String := Dir & "-sock";
      Real : constant String := Dir & "-real";
      Link : constant String := Dir & "-link";
      Sa   : Csys.Sockaddr_Un_T;
      Fd   : IC.int;
   begin
      Sa.Len    := IC.unsigned_char
        (Csys.Sockaddr_Un_T'Size / 8);
      Sa.Family := IC.unsigned_char (Csys.Af_Unix);
      Sa.Path   := (others => ASCII.NUL);
      Sa.Path (1 .. Sock'Length) := Sock;
      Fd := Csys.C_Socket (Csys.Af_Unix, Csys.Sock_Stream, 0);
      if Fd >= 0 then
         if Csys.C_Bind
           (Fd, Sa'Address, Csys.Sockaddr_Un_T'Size / 8) /= 0
         then
            null;
         end if;
         Csys.C_Close (Fd);
      end if;
      V ("reg.socket", P.Valid_Regfile (Sock));

      V ("reg.dir", P.Valid_Regfile ("/var/omnid/tmp"));

      Write_File_Raw (Real, "x");
      if Csys.C_Symlink (IC.To_C (Real), IC.To_C (Link)) < 0 then
         null;
      end if;
      V ("reg.symlink", P.Valid_Regfile (Link));

      V ("reg.regular", P.Valid_Regfile (Real));
      V ("reg.missing",
        P.Valid_Regfile (Dir & "-nonexistent"));

      Unlink_Quiet (Sock);
      Unlink_Quiet (Real);
      Unlink_Quiet (Link);
   end;

   ----------------------------------------------------------------
   --  D. argv builders (exact vectors)
   ----------------------------------------------------------------
   PP ("rargv.1=" & Argv_Line
       (P.Route_Argv ("add", "10.99.0.0/24", "127.0.1.1",
                      True, False)));
   PP ("rargv.2=" & Argv_Line
       (P.Route_Argv ("add", "10.99.0.5/32", "127.0.1.1",
                      True, False)));
   PP ("rargv.3=" & Argv_Line
       (P.Route_Argv ("get", "10.99.0.5/32", "", False, False)));
   PP ("rargv.4=" & Argv_Line
       (P.Route_Argv ("add", "10.99.1.0/24", "10.99.9.1",
                      True, True)));
   PP ("rargv.5=" & Argv_Line
       (P.Route_Argv ("add", "10.99.3.7/32", "10.99.9.1",
                      True, True)));
   PP ("rargv.6=" & Argv_Line
       (P.Route_Argv ("delete", "10.99.0.5/32", "", False, False)));

   declare
      Aips : P.String_Vector;
   begin
      Aips.Append ("10.99.0.0/24");
      Aips.Append ("10.99.9.7/32");
      PP ("wargv.1=" & Argv_Line
          (P.Wg_Set_Peer_Argv
             ("wg0", K, "/var/omnid/tmp/wg-psk-t123", True,
              "203.0.113.10", 51820, True, Aips, 25, True)));
      Aips.Clear;
      Aips.Append ("10.0.0.0/8");
      PP ("wargv.2=" & Argv_Line
          (P.Wg_Set_Peer_Argv
             ("wg0", K, "", False, "", 0, False, Aips, 0, False)));
   end;

   declare
      Art : constant String :=
        "# GENERATED BY omnid -- DO NOT EDIT." & ASCII.LF
        & "# line two" & ASCII.LF
        & "nwid AP wpakey 12345678 chan 6 media autoselect"
        & " mode 11n mediaopt hostap up" & ASCII.LF;
      R : constant P.Argv_Result :=
        P.Wlan_Apply_Argv (Art, "athn0");
   begin
      if R.Ok then
         PP ("wlan.1=" & Argv_Line (R.Argv));
      else
         PP ("wlan.1=err");
      end if;
   end;
   declare
      R : constant P.Argv_Result :=
        P.Wlan_Apply_Argv
          ("# only comments" & ASCII.LF & ASCII.LF, "athn0");
   begin
      if R.Ok then
         PP ("wlan.2=" & Argv_Line (R.Argv));
      else
         PP ("wlan.2=err");
      end if;
   end;
   declare
      R : constant P.Argv_Result := P.Wlan_Apply_Argv ("", "athn0");
   begin
      if R.Ok then
         PP ("wlan.3=" & Argv_Line (R.Argv));
      else
         PP ("wlan.3=err");
      end if;
   end;
   declare
      R : constant P.Argv_Result :=
        P.Wlan_Apply_Argv ("nwid -F /etc/passwd" & ASCII.LF,
                           "athn0");
   begin
      if R.Ok then
         PP ("wlan.4=" & Argv_Line (R.Argv));
      else
         PP ("wlan.4=err");
      end if;
   end;
   declare
      --  a non-graphic token (UTF-8 multibyte: 0xC3 0xA9)
      R : constant P.Argv_Result :=
        P.Wlan_Apply_Argv
          ("nwid a" & Character'Val (16#C3#)
           & Character'Val (16#A9#) & "b" & ASCII.LF, "athn0");
   begin
      if R.Ok then
         PP ("wlan.5=" & Argv_Line (R.Argv));
      else
         PP ("wlan.5=err");
      end if;
   end;

   ----------------------------------------------------------------
   --  E. dispatch — the SAFE subset only (see the header)
   ----------------------------------------------------------------
   DV ("d.bootstrap",
       P.Dispatch (Req (P.Rq_Bootstrap), 1234, 1235));
   DV ("d.ping", P.Dispatch (Req (P.Rq_Ping), 1234, 1235));

   --  read-only pfctl probes; stdout hashed via the PROVED core
   declare
      R : constant P.Rsp_T :=
        P.Dispatch (Req (P.Rq_PfRules), 1234, 1235);
      H : constant Sys.Hash_Result :=
        Sys.Sha256_Hex (U (R.Stdout));
   begin
      if R.Kind = P.Rsp_Output and then H.Ok then
         PP ("d.pfrules=output,code=" & Dec (R.Code)
            & ",sha=" & H.Hex);
      else
         PP ("d.pfrules=err");
      end if;
   end;
   declare
      R : constant P.Rsp_T :=
        P.Dispatch (Req (P.Rq_PfInfo), 1234, 1235);
   begin
      if R.Kind = P.Rsp_Output then
         PP ("d.pfinfo=output,code=" & Dec (R.Code));
      else
         PP ("d.pfinfo=err");
      end if;
   end;

   declare
      R : constant P.Rsp_T :=
        P.Dispatch
          (P.Req_T'(Kind => P.Rq_IfShow, Iface => +"lo0",
                    others => <>),
           1234, 1235);
      H : constant Sys.Hash_Result := Sys.Sha256_Hex (U (R.Stdout));
   begin
      if R.Kind = P.Rsp_Output and then H.Ok then
         PP ("d.ifshow.lo0=output,code=" & Dec (R.Code)
            & ",sha=" & H.Hex);
      else
         PP ("d.ifshow.lo0=err");
      end if;
   end;

   --  pfctl -n / bgpd -n on FIXTURE files (parse-only, no load)
   declare
      Fix  : constant String := Dir & "-pf.conf";
      R    : P.Rsp_T;
      Fix2 : constant String := Dir & "-bgpd.conf";
   begin
      Write_File_Raw (Fix, "pass all" & ASCII.LF);
      R := P.Dispatch
        (P.Req_T'(Kind => P.Rq_PfValidate, Path => +Fix,
                  others => <>), 1234, 1235);
      if R.Kind = P.Rsp_Output then
         PP ("d.pfvalidate=output,code=" & Dec (R.Code)
            & ",err_empty=" & (if U (R.Stderr) = ""
                               then "yes" else "no"));
      else
         PP ("d.pfvalidate=err");
      end if;

      Write_File_Raw (Fix2,
                      "AS 65001" & ASCII.LF & "router-id 1.2.3.4"
                      & ASCII.LF);
      R := P.Dispatch
        (P.Req_T'(Kind => P.Rq_BgpdTest, Path => +Fix2,
                  others => <>), 1234, 1235);
      if R.Kind = P.Rsp_Output then
         PP ("d.bgpdtest=output,code=" & Dec (R.Code)
            & ",err_empty=" & (if U (R.Stderr) = ""
                               then "yes" else "no"));
      else
         PP ("d.bgpdtest=err");
      end if;

      Unlink_Quiet (Fix);
      Unlink_Quiet (Fix2);
   end;

   --  rejected requests (validation fires before anything execs)
   DV ("d.reject.path",
       P.Dispatch
         (P.Req_T'(Kind => P.Rq_PfValidate,
                   Path => +"/etc/pf.conf", others => <>),
          1234, 1235));
   DV ("d.reject.iface",
       P.Dispatch
         (P.Req_T'(Kind => P.Rq_IfShow, Iface => +"em0;rm",
                   others => <>), 1234, 1235));
   DV ("d.reject.sysctlset",
       P.Dispatch
         (P.Req_T'(Kind => P.Rq_SysctlSet,
                   Name => +"net.inet.ip.forwarding;reboot",
                   Value => +"1", others => <>), 1234, 1235));
   DV ("d.reject.wgport0",
       P.Dispatch
         (P.Req_T'(Kind => P.Rq_WgSetPort, Iface => +"wg0",
                   Port => 0, others => <>), 1234, 1235));

   --  the sysctl-setter refusal (constant, compared verbatim)
   declare
      R : constant P.Rsp_T :=
        P.Dispatch
          (P.Req_T'(Kind => P.Rq_SysctlShow,
                    Name => +"hw.setperf", others => <>),
           1234, 1235);
   begin
      if R.Kind = P.Rsp_Error
        and then U (R.Detail) = P.Sysctl_Served_By_Setter
      then
         PP ("d.sysctlshow=refused");
      else
         PP ("d.sysctlshow=OTHER");
      end if;
   end;

   --  read-only process probes (pgrep codes, stable seconds apart)
   DV ("d.dhcpdrunning",
       P.Dispatch (Req (P.Rq_DhcpdRunning), 1234, 1235));
   DV ("d.unboundrunning",
       P.Dispatch (Req (P.Rq_UnboundRunning), 1234, 1235));
   DV ("d.bgpdrunning",
       P.Dispatch (Req (P.Rq_BgpdRunning), 1234, 1235));
   DV ("d.dhcpleasedrunning",
       P.Dispatch (Req (P.Rq_DhcpLeasedRunning), 1234, 1235));

   --  read-only file probes
   declare
      R : constant P.Rsp_T :=
        P.Dispatch (Req (P.Rq_ResolvShow), 1234, 1235);
      H : constant Sys.Hash_Result := Sys.Sha256_Hex (U (R.Stdout));
   begin
      if R.Kind = P.Rsp_Output and then H.Ok then
         PP ("d.resolvshow=output,code=" & Dec (R.Code)
            & ",sha=" & H.Hex);
      else
         PP ("d.resolvshow=output,code=" & Dec (R.Code));
      end if;
   end;
   DV ("d.ikedshow", P.Dispatch (Req (P.Rq_IkedShow), 1234, 1235));

   PP ("end=privsep");
end W4_Privsep_Test;
