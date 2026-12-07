--  w4_toml_test — the W4.7a TOML RENDER differential (Ada side).
--
--  Mirrors ada/tests/sys_oracle/src/toml_mode.rs case for case:
--  the same Config_T records, the same "=== <case> NORM<<<" framing,
--  byte-identical output.  The driver (ada/tests/run_toml.sh) diffs
--  the two transcripts directly (pure text: no fixture roots, no
--  timestamps — nothing to scrub).
with Ada.Command_Line;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Omnid.Cfg;
with Omnid.Toml;

procedure W4_Toml_Test is

   package TIO renames Ada.Text_IO;
   package US renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;

   --  the W4.7b parse corpus reader (mirrors toml_mode.rs corpus()):
   --  reads the same ada/tests/toml_corpus.txt (argv[1]), "### "
   --  labels, "@@@" terminators, "!nonl" labels keep the input
   --  without a trailing LF.
   procedure Run_Corpus (Path : String) is
      File   : TIO.File_Type;
      Line_B : String (1 .. 16384);
      Last   : Natural;
      Label  : US.Unbounded_String;
      Input  : US.Unbounded_String;
      Any    : Boolean;

      function Next_Line return Boolean is
      begin
         if TIO.End_Of_File (File) then
            return False;
         end if;
         TIO.Get_Line (File, Line_B, Last);
         return True;
      end Next_Line;

      procedure Flush_Case is
         Text : constant String := US.To_String (Input);
         R    : constant Omnid.Toml.Parse_Result_T :=
           Omnid.Toml.Parse (Text);
      begin
         TIO.Put_Line ("=== " & US.To_String (Label));
         if R.Ok then
            TIO.Put_Line ("PARSE-OK<<<");
            TIO.Put (Omnid.Toml.Render (R.Conf));
            TIO.Put_Line (">>>OK");
         else
            TIO.Put_Line ("PARSE-ERR<<<");
            --  Err already ends with a trailing LF (toml Display
            --  parity) — Put, not Put_Line
            TIO.Put (US.To_String (R.Err));
            TIO.Put_Line (">>>ERR");
         end if;
      end Flush_Case;

   begin
      TIO.Open (File, TIO.In_File, Path);
      Outer : loop
         --  find the next "### label" line (or EOF)
         loop
            exit Outer when not Next_Line;
            exit when Last >= 4 and then Line_B (1 .. 4) = "### ";
         end loop;
         Label := US.To_Unbounded_String (Line_B (1 .. Last));
         Input := US.Null_Unbounded_String;
         Any := False;
         loop
            exit Outer when not Next_Line;
            exit when Last = 3 and then Line_B (1 .. 3) = "@@@";
            if Any then
               US.Append (Input, ASCII.LF);
            end if;
            US.Append (Input, Line_B (1 .. Last));
            Any := True;
         end loop;
         --  trailing LF unless the label ends with "!nonl"
         declare
            L : constant String := US.To_String (Label);
         begin
            if Any and then
              (L'Length < 5
                 or else L (L'Last - 4 .. L'Last) /= "!nonl")
            then
               US.Append (Input, ASCII.LF);
            end if;
         end;
         Flush_Case;
      end loop Outer;
      TIO.Close (File);
   exception
      when TIO.Name_Error =>
         TIO.Put_Line ("corpus file not found: " & Path);
   end Run_Corpus;

   use type Interfaces.Unsigned_16;
   use type Interfaces.Unsigned_32;

   function U (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   --  model.rs Config::empty() carries the serde management
   --  defaults (protect = true, ports = [22], nets = ["0.0.0.0/0",
   --  "::/0"]); Cfg.Empty_Config leaves the lists empty (the
   --  W4.5 harnesses seed explicitly), so THIS harness seeds them
   --  to match the oracle record-for-record.
   function Empty_Defaults return Cfg.Config_T is
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      Cfg.U16_Vector.Append (C.Management.Ports, 22);
      Cfg.Str_Vector.Append (C.Management.Nets, "0.0.0.0/0");
      Cfg.Str_Vector.Append (C.Management.Nets, "::/0");
      return C;
   end Empty_Defaults;

   procedure Show (Label : String; C : Cfg.Config_T) is
   begin
      TIO.Put_Line ("=== " & Label & " NORM<<<");
      TIO.Put (Omnid.Toml.Render (C));
      TIO.Put_Line (">>>");
   end Show;

   procedure Q (Label : String; Content : String) is
      C : Cfg.Config_T := Empty_Defaults;
   begin
      Cfg.Str_Vector.Append (C.Firewall.Rules, Content);
      Show (Label, C);
   end Q;

   --  the maximal corpus record (mirrors toml_mode.rs maximal())
   function Maximal return Cfg.Config_T is
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      --  [management]
      C.Management.Protect := True;
      Cfg.U16_Vector.Append (C.Management.Ports, 22);
      Cfg.U16_Vector.Append (C.Management.Ports, 2222);
      Cfg.U16_Vector.Append (C.Management.Ports, 65535);
      Cfg.Str_Vector.Append (C.Management.Nets, "10.0.0.0/8");
      Cfg.Str_Vector.Append (C.Management.Nets, "192.168.1.0/24");

      --  [firewall]
      Cfg.Str_Vector.Append (C.Firewall.Rules, "block log all");
      Cfg.Str_Vector.Append (C.Firewall.Rules, "pass out keep state");
      Cfg.Str_Vector.Append
        (C.Firewall.Rules, "pass in on egress proto tcp to any");
      declare
         Martians : Cfg.Str_Vector.Vector;
      begin
         Cfg.Str_Vector.Append (Martians, "0.0.0.0/8");
         Cfg.Str_Vector.Append (Martians, "10.0.0.0/8");
         Cfg.Table_Maps.Insert
           (C.Firewall.Tables, "martians", Martians);
         Cfg.Table_Maps.Insert
           (C.Firewall.Tables, "with-dash", Cfg.Str_Vector.Empty_Vector);
      end;

      --  [interfaces]
      declare
         Lo1 : Cfg.Iface_T;
      begin
         Cfg.Str_Vector.Append (Lo1.Ips, "127.0.1.1/32");
         Lo1.Description_Present := True;
         Lo1.Description := U ("has ""quotes"" and \ backslash");
         Lo1.Mtu_Present := True;
         Lo1.Mtu := 9000;
         Lo1.Up_Present := True;
         Lo1.Up := True;
         Lo1.Create := True;
         Cfg.Iface_Maps.Insert (C.Interfaces, "lo1", Lo1);
      end;
      declare
         Wlan : Cfg.Iface_T;
      begin
         Wlan.Description_Present := True;
         Wlan.Description := U ("");
         Wlan.Wireless_Present := True;
         Wlan.Wireless.Nwid := U ("ssid with spaces");
         Wlan.Wireless.Wpakey_File_Present := True;
         Wlan.Wireless.Wpakey_File := U ("wlan-secret");
         Wlan.Wireless.Chan := 6;
         Wlan.Wireless.Mode_Present := True;
         Wlan.Wireless.Mode := U ("11ac");
         Wlan.Wireless.Hostap := True;
         Cfg.Iface_Maps.Insert (C.Interfaces, "wlan0-dash", Wlan);
      end;
      declare
         Xvl : Cfg.Iface_T;
      begin
         Cfg.Str_Vector.Append (Xvl.Ips, "10.9.9.9/32");
         Xvl.Mtu_Present := True;
         Xvl.Mtu := 4294967295;
         Xvl.Up_Present := True;
         Xvl.Up := False;
         Xvl.Strict := True;
         Xvl.Dhcp := True;
         Cfg.Iface_Maps.Insert (C.Interfaces, "xvlan9", Xvl);
      end;

      --  [routing.static]
      declare
         R1 : Cfg.Static_Route_T;
      begin
         R1.Gateway_Present := True;
         R1.Gateway := U ("127.0.1.1");
         Cfg.Route_Maps.Insert
           (C.Routing.Static_Routes, "10.99.0.0/24", R1);
      end;
      declare
         R2 : Cfg.Static_Route_T;
      begin
         R2.Interface_Present := True;
         R2.Ifn := U ("vio0");
         Cfg.Route_Maps.Insert
           (C.Routing.Static_Routes, "0.0.0.0/0", R2);
      end;

      --  [wireguard]
      declare
         P1 : Cfg.Wg_Peer_T;
      begin
         P1.Public_Key := U (String'(1 .. 44 => 'p'));
         Cfg.Str_Vector.Append (P1.Allowed_Ips, "10.10.0.2/32");
         P1.Endpoint_Present := True;
         P1.Endpoint := U ("1.2.3.4:51820");
         P1.Keepalive_Present := True;
         P1.Keepalive := 25;
         P1.Description_Present := True;
         P1.Description := U ("peer one");
         declare
            Wg : Cfg.Wg_Section_T;
         begin
            Wg.Private_Key_Present := True;
            Wg.Private_Key := U (String'(1 .. 44 => 'k'));
            Wg.Listen_Port_Present := True;
            Wg.Listen_Port := 51820;
            Wg.Strict := True;
            Cfg.Wg_Peer_Vector.Append (Wg.Peers, P1);
            declare
               P2 : Cfg.Wg_Peer_T;
            begin
               P2.Public_Key := U (String'(1 .. 44 => 'q'));
               Cfg.Str_Vector.Append (P2.Allowed_Ips, "10.10.0.3/32");
               Cfg.Str_Vector.Append (P2.Allowed_Ips, "10.10.0.4/32");
               P2.Preshared_Key_File_Present := True;
               P2.Preshared_Key_File := U ("psk-file");
               Cfg.Wg_Peer_Vector.Append (Wg.Peers, P2);
            end;
            Cfg.Wg_Maps.Insert (C.Wireguard, "wg0", Wg);
         end;
      end;
      declare
         Wg9 : Cfg.Wg_Section_T;
      begin
         Wg9.Private_Key_File_Present := True;
         Wg9.Private_Key_File := U ("sec-key");
         Cfg.Wg_Maps.Insert (C.Wireguard, "wg9", Wg9);
      end;

      --  [dhcpd]
      C.Dhcpd.Present := True;
      C.Dhcpd.Enabled := True;
      Cfg.Str_Vector.Append (C.Dhcpd.Listen, "vether0");
      C.Dhcpd.Domain_Present := True;
      C.Dhcpd.Domain := U ("edge.test");
      Cfg.Str_Vector.Append (C.Dhcpd.Dns, "10.10.0.1");
      C.Dhcpd.Default_Lease_Present := True;
      C.Dhcpd.Default_Lease := 86400;
      C.Dhcpd.Max_Lease_Present := True;
      C.Dhcpd.Max_Lease := 172800;
      declare
         Sn : Cfg.Dhcpd_Subnet_T;
      begin
         Sn.Router_Present := True;
         Sn.Router := U ("10.10.0.1");
         Cfg.Str_Vector.Append (Sn.Range_Pair, "10.10.0.100");
         Cfg.Str_Vector.Append (Sn.Range_Pair, "10.10.0.200");
         Cfg.Subnet_Maps.Insert
           (C.Dhcpd.Subnets, "10.10.0.0/24", Sn);
      end;
      declare
         H : Cfg.Dhcpd_Host_T;
      begin
         H.Mac := U ("aa:bb:cc:dd:ee:ff");
         H.Address := U ("10.10.0.50");
         Cfg.Host_Maps.Insert (C.Dhcpd.Hosts, "printer", H);
      end;

      --  [unbound]
      C.Unbound.Present := True;
      C.Unbound.Enabled := False;
      Cfg.Str_Vector.Append (C.Unbound.Listen, "127.0.0.1");
      Cfg.Str_Vector.Append (C.Unbound.Access_Nets, "127.0.0.0/8");
      Cfg.Str_Vector.Append (C.Unbound.Forwarders, "9.9.9.9");
      C.Unbound.Dnssec := True;
      C.Unbound.Tls_Upstream := False;
      Cfg.Rec_Maps.Insert
        (C.Unbound.Records, "box.edge.test", "10.10.0.1");

      --  [bgpd]
      C.Bgpd.Present := True;
      C.Bgpd.Enabled := True;
      C.Bgpd.Router_Id := U ("192.0.2.1");
      C.Bgpd.Local_As := 65000;
      C.Bgpd.Fib_Update := False;
      Cfg.Str_Vector.Append (C.Bgpd.Networks, "203.0.113.0/24");
      declare
         N : Cfg.Bgpd_Neighbor_T;
      begin
         N.Remote := U ("203.0.113.1");
         N.Remote_As := 65001;
         N.Description_Present := True;
         N.Description := U ("upstream");
         N.Multihop_Present := True;
         N.Multihop := 2;
         N.Route_Reflector := False;
         Cfg.Str_Vector.Append (N.Extra, "set localpref 200");
         Cfg.Bgpd_Neighbor_Vector.Append (C.Bgpd.Neighbors, N);
      end;
      Cfg.Str_Vector.Append (C.Bgpd.Policy.Defines, "UPSTREAM");
      Cfg.Str_Vector.Append
        (C.Bgpd.Policy.Rules, "match from neighbor UPSTREAM");

      --  [iked]
      C.Iked.Present := True;
      C.Iked.Enabled := True;
      Cfg.Str_Vector.Append (C.Iked.Globals, "set fragmentation yes");
      declare
         P : Cfg.Iked_Policy_T;
      begin
         P.Name := U ("tunnel");
         P.Proto_Present := True;
         P.Proto := U ("esp");
         P.From_Sel := U ("any");
         P.To_Sel := U ("any");
         P.Local_Present := True;
         P.Local := U ("10.10.0.1");
         P.Peer_Present := True;
         P.Peer := U ("10.20.0.1");
         P.Psk_File_Present := True;
         P.Psk_File := U ("ike-psk");
         Cfg.Policy_Vector.Append (C.Iked.Policies, P);
      end;

      --  [sysctl]
      Cfg.Knob_Maps.Insert
        (C.Sysctl, "net.inet.ip.forwarding", "1");
      Cfg.Knob_Maps.Insert (C.Sysctl, "empty", "");

      return C;
   end Maximal;

   --  rescue: model.rs rescue_blob() (rendered; the blob itself)
   function Rescue return Cfg.Config_T is
      C : Cfg.Config_T := Empty_Defaults;
   begin
      Cfg.Str_Vector.Append (C.Firewall.Rules, "block log all");
      return C;
   end Rescue;

begin
   Show ("rescue", Rescue);
   Show ("empty", Empty_Defaults);
   Show ("maximal", Maximal);

   declare
      NoSections : Cfg.Config_T := Maximal;
   begin
      NoSections.Dhcpd.Present := False;
      NoSections.Unbound.Present := False;
      NoSections.Bgpd.Present := False;
      NoSections.Iked.Present := False;
      Cfg.Wg_Maps.Clear (NoSections.Wireguard);
      Show ("nosections", NoSections);
   end;

   declare
      S : Cfg.Config_T := Maximal;
   begin
      Cfg.U16_Vector.Clear (S.Management.Ports);
      Cfg.U16_Vector.Append (S.Management.Ports, 22);
      Cfg.Str_Vector.Clear (S.Management.Nets);
      Cfg.Str_Vector.Append (S.Management.Nets, "10.0.0.0/8");
      Show ("singletons", S);
   end;

   --  the string-quoting tree
   Q ("q:plain", "plain ascii");
   Q ("q:apos-only", "it's fine");
   Q ("q:dq-only", "has ""dq""");
   Q ("q:dq-bs", "has ""quotes"" and \ backslash");
   Q ("q:bs-only", "back\slash");
   Q ("q:tab-only", "a" & ASCII.HT & "b");
   Q ("q:tab-dq", "a" & ASCII.HT & """b");
   Q ("q:triple-dq", "a""""""b");
   Q ("q:ends-dq", "ends with """);
   Q ("q:ctrl-1", "a" & Character'Val (16#01#) & "b");
   Q ("q:cr", "a" & ASCII.CR & "b");
   Q ("q:del-mid", "a" & Character'Val (16#7F#) & "b");
   Q ("q:unicode", "é-unicode");
   Q ("q:empty-str", "");
   Q ("q:nl", "nl" & ASCII.LF & "here");
   Q ("q:trailing-lf", "a" & ASCII.LF);
   Q ("q:leading-lf", ASCII.LF & "a");
   Q ("q:lf-dq", "nl" & ASCII.LF & "with ""q""");
   Q ("q:lf-apos", "nl" & ASCII.LF & "it's");
   Q ("q:lf-tab", "nl" & ASCII.LF & "tab" & ASCII.HT & "here");
   Q ("q:lf-both", "nl" & ASCII.LF & """dq"" and 'sq'");
   Q ("q:dq-sq", "has ""dq"" and 'sq'");
   Q ("q:dq-sq-tab", "a" & ASCII.HT & "b""c'd");
   Q ("q:triple-apos", "a""""""b'c");

   --  map keys needing quoting
   declare
      Qk : Cfg.Config_T := Empty_Defaults;
   begin
      declare
         One_A : Cfg.Str_Vector.Vector;
      begin
         Cfg.Str_Vector.Append (One_A, "a");
         Cfg.Table_Maps.Insert
           (Qk.Firewall.Tables, "key.with.dots", One_A);
         Cfg.Table_Maps.Insert
           (Qk.Firewall.Tables, "with-dash",
            Cfg.Str_Vector.Empty_Vector);
         declare
            V : Cfg.Str_Vector.Vector;
         begin
            Cfg.Str_Vector.Append (V, "x""y");
            Cfg.Table_Maps.Insert
              (Qk.Firewall.Tables, "with ""quote""", V);
         end;
         Cfg.Table_Maps.Insert
           (Qk.Firewall.Tables, "with space",
            Cfg.Str_Vector.Empty_Vector);
         Cfg.Table_Maps.Insert
           (Qk.Firewall.Tables, "", Cfg.Str_Vector.Empty_Vector);
         Cfg.Table_Maps.Insert (Qk.Firewall.Tables, "it's ""x""", One_A);
         Cfg.Table_Maps.Insert (Qk.Firewall.Tables, "a.b", One_A);
         Show ("quotedkeys", Qk);
      end;
   end;

   --  the escapes batch (multiline array, mixed styles)
   declare
      Esc : Cfg.Config_T := Empty_Defaults;
   begin
      Cfg.Str_Vector.Append
        (Esc.Firewall.Rules, "tab" & ASCII.HT & "here");
      Cfg.Str_Vector.Append
        (Esc.Firewall.Rules, "nl" & ASCII.LF & "here");
      Cfg.Str_Vector.Append (Esc.Firewall.Rules, "é-unicode");
      Cfg.Str_Vector.Append (Esc.Firewall.Rules, "back\slash");
      Cfg.Str_Vector.Append
        (Esc.Firewall.Rules, "del" & Character'Val (16#7F#));
      Show ("escapes", Esc);
   end;

   --  W4.7b: the parse corpus (the SAME file the oracle reads)
   if Ada.Command_Line.Argument_Count >= 1 then
      Run_Corpus (Ada.Command_Line.Argument (1));
   end if;
end W4_Toml_Test;
