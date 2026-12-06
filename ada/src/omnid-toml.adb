--  Omnid.Toml (body) — the to_string_pretty byte-parity renderer.
--
--  All rules below are ORACLE-PINNED (toml 0.8.23 / toml_edit
--  0.22.27; probes 2026-12-06; corpus in w4_toml_test.adb):
--
--  * blocks: struct fields in DECLARATION order, scalars before
--    sub-tables; BTreeMap keys sorted; EVERY map/struct table gets
--    a header even when empty ([firewall.tables], [routing.static],
--    [wireguard], [sysctl], [interfaces] bare when the map is
--    empty); Option sections (dhcpd/unbound/bgpd/iked) emit NOTHING
--    when absent; one blank line between blocks, none trailing.
--  * arrays: [] when empty, [x] inline when one element, else one
--    element per line with 4-space indent and a trailing comma.
--  * string values, priority order (probe-pinned):
--      1. contains LF     -> """ multiline basic, leading LF after
--                            the delimiter; LFs raw, tab escaped
--                            \t, dq/sq raw
--      2. (contains " or \) and no ' and no control chars other
--         than tab       -> 'literal' (raw, incl. raw tab)
--      3. contains ' and a run of 3+ " and no control chars at
--                            all -> ''' multiline literal
--      4. contains both " and ' -> """ single-line triple, quotes
--                            raw, tab escaped
--      5. otherwise       -> "basic" with escapes
--    escapes: \b \t \f \r \" \\ and \uXXXX (UPPERCASE hex) for the
--    remaining < 0x20 and 0x7F; non-ASCII UTF-8 stays raw.
--  * keys: bare [A-Za-z0-9_-]+ when non-empty; else the same tree
--    minus the multiline styles ('' disallowed: TOML keys) — the
--    both-kinds key goes BASIC with an escaped ".
with Ada.Strings.Unbounded;
with Ada.Strings.Maps.Constants;
with Ada.Containers;
with Interfaces;
with Omnid.Cfg;

package body Omnid.Toml is

   package US renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;

   use type Ada.Containers.Count_Type;

   HT : constant Character := ASCII.HT;
   LF : constant Character := ASCII.LF;

   --  ======================= string helpers =====================

   function Has_Char (S : String; C : Character) return Boolean is
   begin
      for K in S'Range loop
         if S (K) = C then
            return True;
         end if;
      end loop;
      return False;
   end Has_Char;

   function Is_Bare_Key (S : String) return Boolean is
   begin
      if S'Length = 0 then
         return False;
      end if;
      for K in S'Range loop
         declare
            C : constant Character := S (K);
         begin
            if not ((C in 'A' .. 'Z') or else (C in 'a' .. 'z')
                    or else (C in '0' .. '9') or else C = '_'
                    or else C = '-')
            then
               return False;
            end if;
         end;
      end loop;
      return True;
   end Is_Bare_Key;

   function Is_Control (C : Character) return Boolean is
     (Character'Pos (C) < 32 or else Character'Pos (C) = 16#7F#);

   function Has_Control (S : String) return Boolean is
   begin
      for K in S'Range loop
         if Is_Control (S (K)) then
            return True;
         end if;
      end loop;
      return False;
   end Has_Control;

   --  control chars present, but ONLY tab (no LF, no 0x7F, ...)
   function Control_Only_Tab (S : String) return Boolean is
   begin
      for K in S'Range loop
         if Is_Control (S (K)) and then S (K) /= HT then
            return False;
         end if;
      end loop;
      return True;
   end Control_Only_Tab;

   function Has_No_Control (S : String) return Boolean is
   begin
      for K in S'Range loop
         if Is_Control (S (K)) then
            return False;
         end if;
      end loop;
      return True;
   end Has_No_Control;

   --  a run of 3+ double quotes anywhere
   function Has_Triple_Dq (S : String) return Boolean is
      Run : Natural := 0;
   begin
      for K in S'Range loop
         if S (K) = '"' then
            Run := Run + 1;
            if Run >= 3 then
               return True;
            end if;
         else
            Run := 0;
         end if;
      end loop;
      return False;
   end Has_Triple_Dq;

   function Hex4 (C : Character) return String is
      N : constant Natural := Character'Pos (C);
      H : constant String := "0123456789ABCDEF";
   begin
      --  four uppercase hex digits (probe-pinned: "\u007F")
      return "\u"
        & (H (N / 16#1000# + 1),
           H ((N / 16#100#) mod 16 + 1),
           H ((N / 16#10#) mod 16 + 1),
           H (N mod 16#10# + 1));
   end Hex4;

   --  the escape body of a BASIC string: every control char, the
   --  backslash and (when Esc_Dq) the double quote get escapes
   procedure Put_Escaped
     (B      : in out US.Unbounded_String;
      S      : String;
      Esc_Dq : Boolean)
   is
   begin
      for K in S'Range loop
         declare
            C : constant Character := S (K);
         begin
            case C is
               when ASCII.BS =>
                  US.Append (B, "\b");
               when HT =>
                  US.Append (B, "\t");
               when ASCII.LF =>
                  US.Append (B, "\n");
               when ASCII.FF =>
                  US.Append (B, "\f");
               when ASCII.CR =>
                  US.Append (B, "\r");
               when '"' =>
                  if Esc_Dq then
                     US.Append (B, "\""");
                  else
                     US.Append (B, """");
                  end if;
               when '\' =>
                  US.Append (B, "\\");
               when others =>
                  if Is_Control (C) then
                     US.Append (B, Hex4 (C));
                  else
                     US.Append (B, (1 => C));
                  end if;
            end case;
         end;
      end loop;
   end Put_Escaped;

   --  the body of a MULTILINE basic string: LFs raw, quotes raw,
   --  everything else as Put_Escaped (tab escaped: probe-pinned)
   procedure Put_Ml_Body (B : in out US.Unbounded_String; S : String) is
   begin
      for K in S'Range loop
         declare
            C : constant Character := S (K);
         begin
            if C = LF or else C = '"' or else C = ''' then
               US.Append (B, (1 => C));
            else
               Put_Escaped (B, (1 => C), Esc_Dq => False);
            end if;
         end;
      end loop;
   end Put_Ml_Body;

   --  NOTE: the three-quote delimiter is spelled with EIGHT
   --  double quotes in Ada source (""" -> """""""").
   Dq_Delim : constant String := """""""";

   --  Render_Value: the full string-quoting tree (see header rules)
   function Render_Value (S : String) return String is
      B : US.Unbounded_String;
   begin
      if Has_Char (S, LF) then
         --  rule 1: multiline basic, leading LF
         US.Append (B, Dq_Delim);
         US.Append (B, (1 => LF));
         Put_Ml_Body (B, S);
         US.Append (B, Dq_Delim);
      elsif (Has_Char (S, '"') or else Has_Char (S, '\'))
        and then not Has_Char (S, ''')
        and then Control_Only_Tab (S)
      then
         --  rule 2: single-quoted literal, raw
         US.Append (B, "'");
         US.Append (B, S);
         US.Append (B, "'");
      elsif Has_Char (S, ''') and then Has_Triple_Dq (S)
        and then Has_No_Control (S)
      then
         --  rule 3: multiline literal
         US.Append (B, "'''");
         US.Append (B, S);
         US.Append (B, "'''");
      elsif Has_Char (S, '"') and then Has_Char (S, ''') then
         --  rule 4: single-line triple basic, quotes raw, tab esc.
         US.Append (B, Dq_Delim);
         for K in S'Range loop
            declare
               C : constant Character := S (K);
            begin
               if C = '"' or else C = ''' then
                  US.Append (B, (1 => C));
               else
                  Put_Escaped (B, (1 => C), Esc_Dq => False);
               end if;
            end;
         end loop;
         US.Append (B, Dq_Delim);
      else
         --  rule 5: plain basic
         US.Append (B, """");
         Put_Escaped (B, S, Esc_Dq => True);
         US.Append (B, """");
      end if;
      return US.To_String (B);
   end Render_Value;

   --  Render_Key: bare, else basic, else literal (probe-pinned:
   --  'both-kinds' keys go BASIC with escaped ")
   function Render_Key (S : String) return String is
   begin
      if Is_Bare_Key (S) then
         return S;
      elsif Has_Char (S, '"') and then not Has_Char (S, ''')
        and then Control_Only_Tab (S) and then not Has_Char (S, '\')
      then
         return "'" & S & "'";
      else
         declare
            B : US.Unbounded_String;
         begin
            US.Append (B, """");
            Put_Escaped (B, S, Esc_Dq => True);
            US.Append (B, """");
            return US.To_String (B);
         end;
      end if;
   end Render_Key;

   --  ===================== scalar emitters ======================

   --  decimal image without the leading space; Long_Long_Integer so
   --  u32's full range is safe (Natural is 31-bit even on 64-bit)
   function Img (V : Interfaces.Unsigned_16) return String is
      S : constant String :=
        Long_Long_Integer'Image (Long_Long_Integer (V));
   begin
      return S (2 .. S'Last);
   end Img;

   function Img32 (V : Interfaces.Unsigned_32) return String is
      S : constant String :=
        Long_Long_Integer'Image (Long_Long_Integer (V));
   begin
      return S (2 .. S'Last);
   end Img32;

   function Img_Bool (V : Boolean) return String is
     (if V then "true" else "false");

   procedure Put_Line (B : in out US.Unbounded_String; S : String) is
   begin
      US.Append (B, S);
      US.Append (B, (1 => LF));
   end Put_Line;

   procedure Put_Str_Array
     (B : in out US.Unbounded_String; Name : String; V : Cfg.Str_Vector.Vector)
   is
      use Cfg.Str_Vector;
      C : Cursor := First (V);
   begin
      if Length (V) = 0 then
         Put_Line (B, Name & " = []");
      elsif Length (V) = 1 then
         Put_Line (B, Name & " = [" & Render_Value (Element (First (V)))
                     & "]");
      else
         Put_Line (B, Name & " = [");
         while Has_Element (C) loop
            Put_Line (B, "    " & Render_Value (Element (C)) & ",");
            Next (C);
         end loop;
         Put_Line (B, "]");
      end if;
   end Put_Str_Array;

   procedure Put_U16_Array
     (B : in out US.Unbounded_String; Name : String; V : Cfg.U16_Vector.Vector)
   is
      use Cfg.U16_Vector;
      C : Cursor := First (V);
   begin
      if Length (V) = 0 then
         Put_Line (B, Name & " = []");
      elsif Length (V) = 1 then
         Put_Line (B, Name & " = [" & Img (Element (First (V))) & "]");
      else
         Put_Line (B, Name & " = [");
         while Has_Element (C) loop
            Put_Line (B, "    " & Img (Element (C)) & ",");
            Next (C);
         end loop;
         Put_Line (B, "]");
      end if;
   end Put_U16_Array;

   procedure Put_Str_Field
     (B : in out US.Unbounded_String; Name : String; V : String) is
   begin
      Put_Line (B, Name & " = " & Render_Value (V));
   end Put_Str_Field;

   procedure Put_Str_Opt
     (B      : in out US.Unbounded_String;
      Name   : String;
      Present : Boolean;
      V      : Ada.Strings.Unbounded.Unbounded_String)
   is
   begin
      if Present then
         Put_Str_Field (B, Name, Ada.Strings.Unbounded.To_String (V));
      end if;
   end Put_Str_Opt;

   --  blank-line separator between blocks
   procedure Sep (B : in out US.Unbounded_String) is
   begin
      US.Append (B, (1 => LF));
   end Sep;

   --  ====================== the section walk ====================

   --  [management]
   procedure Put_Management
     (B : in out US.Unbounded_String; M : Cfg.Management_T) is
   begin
      Put_Line (B, "[management]");
      Put_Line (B, "protect = " & Img_Bool (M.Protect));
      Put_U16_Array (B, "ports", M.Ports);
      Put_Str_Array (B, "nets", M.Nets);
   end Put_Management;

   --  [firewall] + [firewall.tables]
   procedure Put_Firewall
     (B : in out US.Unbounded_String; F : Cfg.Firewall_T) is
      use Cfg.Table_Maps;
      Tm : constant Cfg.Table_Maps.Map := F.Tables;
      C  : Cfg.Table_Maps.Cursor := First (Tm);
   begin
      Put_Line (B, "[firewall]");
      Put_Str_Array (B, "rules", F.Rules);
      Sep (B);
      Put_Line (B, "[firewall.tables]");
      while Has_Element (C) loop
         Put_Str_Array (B, Render_Key (Key (C)), Element (C));
         Next (C);
      end loop;
   end Put_Firewall;

   --  [interfaces.<name>] (+ .wireless)
   procedure Put_Iface
     (B : in out US.Unbounded_String; Name : String; I : Cfg.Iface_T) is
      W : constant Cfg.Wireless_Cfg_T := I.Wireless;
   begin
      Put_Line (B, "[interfaces." & Render_Key (Name) & "]");
      Put_Str_Array (B, "ips", I.Ips);
      Put_Str_Opt (B, "description", I.Description_Present, I.Description);
      if I.Mtu_Present then
         Put_Line (B, "mtu = " & Img32 (I.Mtu));
      end if;
      if I.Up_Present then
         Put_Line (B, "up = " & Img_Bool (I.Up));
      end if;
      Put_Line (B, "strict = " & Img_Bool (I.Strict));
      Put_Line (B, "create = " & Img_Bool (I.Create));
      Put_Line (B, "dhcp = " & Img_Bool (I.Dhcp));
      if I.Wireless_Present then
         Sep (B);
         Put_Line (B, "[interfaces." & Render_Key (Name) & ".wireless]");
         Put_Str_Field (B, "nwid", Ada.Strings.Unbounded.To_String (W.Nwid));
         Put_Str_Opt (B, "wpakey", W.Wpakey_Present, W.Wpakey);
         Put_Str_Opt (B, "wpakey_file", W.Wpakey_File_Present, W.Wpakey_File);
         Put_Line (B, "chan = " & Img (W.Chan));
         Put_Str_Opt (B, "mode", W.Mode_Present, W.Mode);
         Put_Line (B, "hostap = " & Img_Bool (W.Hostap));
      end if;
   end Put_Iface;

   --  [routing.static] (+ ."<prefix>" tables).  Sep BEFORE each
   --  table except the first (units never end with a separator —
   --  Render owns the blank line after this unit)
   procedure Put_Routing (B : in out US.Unbounded_String; R : Cfg.Routing_T) is
      use Cfg.Route_Maps;
      Rm : constant Cfg.Route_Maps.Map := R.Static_Routes;
      C  : Cfg.Route_Maps.Cursor := First (Rm);
      First_Block : Boolean := True;
   begin
      if Is_Empty (Rm) then
         Put_Line (B, "[routing.static]");
      else
         while Has_Element (C) loop
            if not First_Block then
               Sep (B);
            end if;
            First_Block := False;
            Put_Line (B, "[routing.static." & Render_Key (Key (C)) & "]");
            if Element (C).Gateway_Present then
               Put_Str_Field
                 (B, "gateway",
                  Ada.Strings.Unbounded.To_String (Element (C).Gateway));
            end if;
            if Element (C).Interface_Present then
               Put_Str_Field
                 (B, "interface",
                  Ada.Strings.Unbounded.To_String (Element (C).Ifn));
            end if;
            Next (C);
         end loop;
      end if;
   end Put_Routing;

   --  [wireguard.<name>] (+ [[...peers]]); bare [wireguard] when the
   --  map is empty.  Sep between blocks, never trailing.
   procedure Put_Wireguard (B : in out US.Unbounded_String; W : Cfg.Wg_Maps.Map) is
      use Cfg.Wg_Maps;
      use Cfg.Wg_Peer_Vector;
      C  : Cfg.Wg_Maps.Cursor := First (W);
      Pc : Cfg.Wg_Peer_Vector.Cursor;
      First_Section : Boolean := True;
   begin
      if Is_Empty (W) then
         Put_Line (B, "[wireguard]");
      else
         while Has_Element (C) loop
            if not First_Section then
               Sep (B);
            end if;
            First_Section := False;
            declare
               S : constant Cfg.Wg_Section_T := Element (C);
            begin
               Put_Line (B, "[wireguard." & Render_Key (Key (C)) & "]");
               Put_Str_Opt
                 (B, "private_key", S.Private_Key_Present, S.Private_Key);
               Put_Str_Opt
                 (B, "private_key_file",
                  S.Private_Key_File_Present, S.Private_Key_File);
               if S.Listen_Port_Present then
                  Put_Line (B, "listen_port = " & Img (S.Listen_Port));
               end if;
               Put_Line (B, "strict = " & Img_Bool (S.Strict));
               --  probe-pinned: an EMPTY Vec<WgPeer> renders as an
               --  inline "peers = []" line, not as zero [[...]] blocks
               if Cfg.Wg_Peer_Vector.Is_Empty (S.Peers) then
                  Put_Line (B, "peers = []");
               end if;
               Pc := First (S.Peers);
               while Has_Element (Pc) loop
                  Sep (B);
                  Put_Line
                    (B, "[[wireguard." & Render_Key (Key (C)) & ".peers]]");
                  declare
                     P : constant Cfg.Wg_Peer_T := Element (Pc);
                  begin
                     Put_Str_Field
                       (B, "public_key",
                        Ada.Strings.Unbounded.To_String (P.Public_Key));
                     Put_Str_Array (B, "allowed_ips", P.Allowed_Ips);
                     Put_Str_Opt
                       (B, "endpoint", P.Endpoint_Present, P.Endpoint);
                     Put_Str_Opt
                       (B, "preshared_key",
                        P.Preshared_Key_Present, P.Preshared_Key);
                     Put_Str_Opt
                       (B, "preshared_key_file",
                        P.Preshared_Key_File_Present, P.Preshared_Key_File);
                     if P.Keepalive_Present then
                        Put_Line (B, "persistent_keepalive = "
                                    & Img32 (P.Keepalive));
                     end if;
                     Put_Str_Opt
                       (B, "description",
                        P.Description_Present, P.Description);
                  end;
                  Next (Pc);
               end loop;
            end;
            Next (C);
         end loop;
      end if;
   end Put_Wireguard;

   --  [dhcpd] (+ .subnets / .hosts)
   procedure Put_Dhcpd (B : in out US.Unbounded_String; D : Cfg.Dhcpd_Section_T) is
      use Cfg.Subnet_Maps;
      use Cfg.Host_Maps;
      Sm : constant Cfg.Subnet_Maps.Map := D.Subnets;
      Hm : constant Cfg.Host_Maps.Map := D.Hosts;
      Sc : Cfg.Subnet_Maps.Cursor := First (Sm);
      Hc : Cfg.Host_Maps.Cursor := First (Hm);
   begin
      Put_Line (B, "[dhcpd]");
      Put_Line (B, "enabled = " & Img_Bool (D.Enabled));
      Put_Str_Array (B, "listen", D.Listen);
      Put_Str_Opt (B, "domain", D.Domain_Present, D.Domain);
      Put_Str_Array (B, "dns", D.Dns);
      if D.Default_Lease_Present then
         Put_Line (B, "default_lease_time = " & Img32 (D.Default_Lease));
      end if;
      if D.Max_Lease_Present then
         Put_Line (B, "max_lease_time = " & Img32 (D.Max_Lease));
      end if;
      while Has_Element (Sc) loop
         Sep (B);
         Put_Line (B, "[dhcpd.subnets." & Render_Key (Key (Sc)) & "]");
         if Element (Sc).Router_Present then
            Put_Str_Field
              (B, "router",
               Ada.Strings.Unbounded.To_String (Element (Sc).Router));
         end if;
         Put_Str_Array (B, "dns", Element (Sc).Dns);
         Put_Str_Array (B, "range", Element (Sc).Range_Pair);
         if Element (Sc).Shared_Present then
            Put_Str_Field
              (B, "shared_network",
               Ada.Strings.Unbounded.To_String (Element (Sc).Shared));
         end if;
         Next (Sc);
      end loop;
      while Has_Element (Hc) loop
         Sep (B);
         Put_Line (B, "[dhcpd.hosts." & Render_Key (Key (Hc)) & "]");
         Put_Str_Field
           (B, "mac", Ada.Strings.Unbounded.To_String (Element (Hc).Mac));
         Put_Str_Field
           (B, "address",
            Ada.Strings.Unbounded.To_String (Element (Hc).Address));
         Next (Hc);
      end loop;
   end Put_Dhcpd;

   --  [unbound] (+ .records)
   procedure Put_Unbound (B : in out US.Unbounded_String; U : Cfg.Unbound_Section_T) is
      use Cfg.Rec_Maps;
      Rm : constant Cfg.Rec_Maps.Map := U.Records;
      C  : Cfg.Rec_Maps.Cursor := First (Rm);
   begin
      Put_Line (B, "[unbound]");
      Put_Line (B, "enabled = " & Img_Bool (U.Enabled));
      Put_Str_Array (B, "listen", U.Listen);
      Put_Str_Array (B, "access", U.Access_Nets);
      Put_Str_Array (B, "forwarders", U.Forwarders);
      Put_Line (B, "dnssec = " & Img_Bool (U.Dnssec));
      Put_Line (B, "tls_upstream = " & Img_Bool (U.Tls_Upstream));
      Sep (B);
      Put_Line (B, "[unbound.records]");
      while Has_Element (C) loop
         Put_Str_Field (B, Render_Key (Key (C)), Element (C));
         Next (C);
      end loop;
   end Put_Unbound;

   --  [bgpd] (+ [[...neighbors]] + .policy)
   procedure Put_Bgpd (B : in out US.Unbounded_String; G : Cfg.Bgpd_Section_T) is
      use Cfg.Bgpd_Neighbor_Vector;
      C : Cfg.Bgpd_Neighbor_Vector.Cursor := First (G.Neighbors);
   begin
      Put_Line (B, "[bgpd]");
      Put_Line (B, "enabled = " & Img_Bool (G.Enabled));
      Put_Str_Field
        (B, "router_id", Ada.Strings.Unbounded.To_String (G.Router_Id));
      Put_Line (B, "local_as = " & Img32 (G.Local_As));
      Put_Line (B, "fib_update = " & Img_Bool (G.Fib_Update));
      Put_Str_Array (B, "networks", G.Networks);
      --  empty Vec<BgpdNeighbor>: inline "neighbors = []"
      if Cfg.Bgpd_Neighbor_Vector.Is_Empty (G.Neighbors) then
         Put_Line (B, "neighbors = []");
      end if;
      while Has_Element (C) loop
         Sep (B);
         Put_Line (B, "[[bgpd.neighbors]]");
         declare
            N : constant Cfg.Bgpd_Neighbor_T := Element (C);
         begin
            Put_Str_Field
              (B, "remote", Ada.Strings.Unbounded.To_String (N.Remote));
            Put_Line (B, "remote_as = " & Img32 (N.Remote_As));
            Put_Str_Opt
              (B, "description", N.Description_Present, N.Description);
            Put_Str_Opt
              (B, "md5_key_file", N.Md5_Key_File_Present, N.Md5_Key_File);
            if N.Multihop_Present then
               Put_Line (B, "multihop = " & Img32 (N.Multihop));
            end if;
            Put_Str_Opt
              (B, "local_address",
               N.Local_Address_Present, N.Local_Address);
            Put_Line (B, "route_reflector = " & Img_Bool (N.Route_Reflector));
            Put_Str_Opt
              (B, "cluster_id", N.Cluster_Id_Present, N.Cluster_Id);
            Put_Str_Opt
              (B, "md5_password_file",
               N.Md5_Password_File_Present, N.Md5_Password_File);
            Put_Str_Array (B, "extra", N.Extra);
         end;
         Next (C);
      end loop;
      Sep (B);
      Put_Line (B, "[bgpd.policy]");
      Put_Str_Array (B, "defines", G.Policy.Defines);
      Put_Str_Array (B, "rules", G.Policy.Rules);
   end Put_Bgpd;

   --  [iked] (+ [[...policies]])
   procedure Put_Iked (B : in out US.Unbounded_String; K : Cfg.Iked_Section_T) is
      use Cfg.Policy_Vector;
      C : Cfg.Policy_Vector.Cursor := First (K.Policies);
   begin
      Put_Line (B, "[iked]");
      Put_Line (B, "enabled = " & Img_Bool (K.Enabled));
      Put_Str_Array (B, "globals", K.Globals);
      --  empty Vec<IkedPolicy>: inline "policies = []"
      if Cfg.Policy_Vector.Is_Empty (K.Policies) then
         Put_Line (B, "policies = []");
      end if;
      while Has_Element (C) loop
         Sep (B);
         Put_Line (B, "[[iked.policies]]");
         declare
            P : constant Cfg.Iked_Policy_T := Element (C);
         begin
            Put_Str_Field
              (B, "name", Ada.Strings.Unbounded.To_String (P.Name));
            Put_Str_Opt (B, "proto", P.Proto_Present, P.Proto);
            Put_Str_Field
              (B, "from", Ada.Strings.Unbounded.To_String (P.From_Sel));
            Put_Str_Field
              (B, "to", Ada.Strings.Unbounded.To_String (P.To_Sel));
            Put_Str_Opt (B, "local", P.Local_Present, P.Local);
            Put_Str_Opt (B, "peer", P.Peer_Present, P.Peer);
            Put_Str_Opt (B, "srcid", P.Srcid_Present, P.Srcid);
            Put_Str_Opt (B, "dstid", P.Dstid_Present, P.Dstid);
            Put_Str_Opt (B, "psk_file", P.Psk_File_Present, P.Psk_File);
            Put_Str_Array (B, "extra", P.Extra);
         end;
         Next (C);
      end loop;
   end Put_Iked;

   --  ========================= Render ===========================

   function Render (C : Cfg.Config_T) return String is
      use Cfg.Iface_Maps;
      B  : US.Unbounded_String;
      Im : constant Cfg.Iface_Maps.Map := C.Interfaces;
      Ic : Cfg.Iface_Maps.Cursor := First (Im);
   begin
      Put_Management (B, C.Management);
      Sep (B);

      Put_Firewall (B, C.Firewall);
      Sep (B);

      if Is_Empty (Im) then
         Put_Line (B, "[interfaces]");
         Sep (B);
      else
         while Has_Element (Ic) loop
            Put_Iface (B, Key (Ic), Element (Ic));
            Sep (B);
            Next (Ic);
         end loop;
      end if;

      Put_Routing (B, C.Routing);
      Sep (B);

      Put_Wireguard (B, C.Wireguard);
      Sep (B);

      if C.Dhcpd.Present then
         Put_Dhcpd (B, C.Dhcpd);
         Sep (B);
      end if;

      if C.Unbound.Present then
         Put_Unbound (B, C.Unbound);
         Sep (B);
      end if;

      if C.Bgpd.Present then
         Put_Bgpd (B, C.Bgpd);
         Sep (B);
      end if;

      if C.Iked.Present then
         Put_Iked (B, C.Iked);
         Sep (B);
      end if;

      --  [sysctl]: always last, never followed by a blank line
      declare
         use Cfg.Knob_Maps;
         Km : constant Cfg.Knob_Maps.Map := C.Sysctl;
         Kc : Cfg.Knob_Maps.Cursor := First (Km);
      begin
         Put_Line (B, "[sysctl]");
         while Has_Element (Kc) loop
            Put_Str_Field (B, Render_Key (Key (Kc)), Element (Kc));
            Next (Kc);
         end loop;
      end;

      return US.To_String (B);
   end Render;

end Omnid.Toml;
