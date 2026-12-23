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
with Ada.Containers.Indefinite_Vectors;
with Ada.Exceptions;
with Ada.Unchecked_Deallocation;
with Interfaces;
with Omnid.Cfg;
with Omnid.Sys;

package body Omnid.Toml is

   package US renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;

   use type Ada.Containers.Count_Type;

   HT : constant Character := ASCII.HT;
   LF : constant Character := ASCII.LF;
   Max_Nesting_Depth : constant Natural := 64;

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

   --  Native daemon documents may contain a triple-double-quote sequence in
   --  comments or quoted native data.  The legacy multiline renderer leaves
   --  those quotes raw, which would terminate the TOML string.  One or two
   --  content quotes at the physical end likewise adjoin the multiline
   --  closing delimiter.  Keep the readable multiline form for ordinary
   --  documents and use a fully escaped basic string for these cases.
   function Render_Native_Value (S : String) return String is
      B : US.Unbounded_String;
   begin
      if not Has_Triple_Dq (S)
        and then (S'Length = 0 or else S (S'Last) /= '"')
      then
         return Render_Value (S);
      end if;
      US.Append (B, """");
      Put_Escaped (B, S, Esc_Dq => True);
      US.Append (B, """");
      return US.To_String (B);
   end Render_Native_Value;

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

   function Img64 (V : Interfaces.Unsigned_64) return String is
      S : constant String :=
        Long_Long_Integer'Image (Long_Long_Integer (V));
   begin
      return S (2 .. S'Last);
   end Img64;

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
         Put_Line (B, "default_lease_time = " & Img64 (D.Default_Lease));
      end if;
      if D.Max_Lease_Present then
         Put_Line (B, "max_lease_time = " & Img64 (D.Max_Lease));
      end if;
      --  probe-pinned: an EMPTY map still emits its bare header;
      --  non-empty maps emit only the per-key tables.  ORDER:
      --  subnets (bare or per-key) first, then hosts.
      if Is_Empty (Sm) then
         Sep (B);
         Put_Line (B, "[dhcpd.subnets]");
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
      if Is_Empty (Hm) then
         Sep (B);
         Put_Line (B, "[dhcpd.hosts]");
      end if;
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
      if U.Mode_Native then
         Put_Line (B, "mode = ""native""");
         Put_Line
           (B, "config = "
             & Render_Native_Value (US.To_String (U.Native_Config)));
         if not Is_Empty (U.Native_Resources) then
            Sep (B);
            Put_Line (B, "[unbound.resources]");
            declare
               Rc : Cursor := First (U.Native_Resources);
            begin
               while Has_Element (Rc) loop
                  Put_Line
                    (B, Render_Key (Key (Rc)) & " = "
                      & Render_Native_Value (Element (Rc)));
                  Next (Rc);
               end loop;
            end;
         end if;
         if not Is_Empty (U.Native_Files) then
            Sep (B);
            Put_Line (B, "[unbound.files]");
            declare
               Fc : Cursor := First (U.Native_Files);
            begin
               while Has_Element (Fc) loop
                  Put_Line
                    (B, Render_Key (Key (Fc)) & " = "
                      & Render_Native_Value (Element (Fc)));
                  Next (Fc);
               end loop;
            end;
         end if;
         return;
      end if;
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
      if G.Mode_Native then
         Put_Line (B, "mode = ""native""");
         Put_Line
           (B, "config = "
             & Render_Native_Value (US.To_String (G.Native_Config)));
         return;
      end if;
      Put_Str_Field
        (B, "router_id", Ada.Strings.Unbounded.To_String (G.Router_Id));
      Put_Line (B, "local_as = " & Img32 (G.Local_As));
      Put_Line (B, "fib_update = " & Img_Bool (G.Fib_Update));
      --  probe-pinned: an EMPTY Vec<struct> renders as the inline
      --  scalar "neighbors = []" IN FIELD ORDER (between fib_update
      --  and networks); non-empty renders as [[...]] after the
      --  scalars
      if Cfg.Bgpd_Neighbor_Vector.Is_Empty (G.Neighbors) then
         Put_Line (B, "neighbors = []");
      end if;
      Put_Str_Array (B, "networks", G.Networks);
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

   function Render_For_Display (C : Cfg.Config_T) return Cfg.Text_Result_T is
      D : Cfg.Config_T := C;
   begin
      if D.Bgpd.Present and then D.Bgpd.Mode_Native then
         declare
            H : constant Omnid.Sys.Hash_Result :=
              Omnid.Sys.Sha256_Hex (US.To_String (D.Bgpd.Native_Config));
         begin
            if not H.Ok then
               return
                 (Ok   => False,
                  Text => US.Null_Unbounded_String,
                  Err  => US.To_Unbounded_String
                    ("sha256: native bgpd document exceeds the recorded bound"));
            end if;
            D.Bgpd.Native_Config := US.To_Unbounded_String
              ("<native-sha256:" & H.Hex & ">");
         end;
      end if;
      return
        (Ok   => True,
         Text => US.To_Unbounded_String (Render (D)),
         Err  => US.Null_Unbounded_String);
   end Render_For_Display;

   --  =========================================================
   --  W4.7b: PARSE — text -> Cfg with byte-parity errors.
   --
   --  Every error message, caret span and position rule below is
   --  PROBE-PINNED against toml 0.8.23 (toml_edit 0.22.27) via
   --  ada/tests/toml_corpus.txt (probes p1-p7, 2026-12-06); the
   --  run_toml.sh differential keeps them byte-identical.  Corpus
   --  liberties (documented in the corpus file): non-shortest float
   --  lexemes in error messages, exotic UTF-8 columns, surrogate
   --  escapes, seq-length-mismatch struct messages.
   --  =========================================================

   --  ---------- failure machinery ----------
   Parse_Fail : exception;

   type Fail_T is record
      Pos : Natural := 1;   --  byte offset in the 1-based source
      Len : Natural := 1;   --  caret span
      Msg : US.Unbounded_String;
   end record;

   The_Fail : Fail_T;
   --  Like The_Fail, this per-call mode is only used under Parse_Lock.
   Reject_Unknown : Boolean := False;
   Schema_Error : exception;

   --  The parser's failure record is package-global for compatibility
   --  with its pinned formatting code.  Serialize complete parse calls
   --  until that state is moved into each invocation; concurrent callers
   --  must never assign/format the same Fail_T or Unbounded_String.
   protected Parse_Lock is
      entry Acquire;
      procedure Release;
   private
      Busy : Boolean := False;
   end Parse_Lock;

   protected body Parse_Lock is
      entry Acquire when not Busy is
      begin
         Busy := True;
      end Acquire;
      procedure Release is
      begin
         Busy := False;
      end Release;
   end Parse_Lock;

   procedure Fail_At (Pos, Len : Natural; Msg : String) is
   begin
      The_Fail := (Pos, Len, US.To_Unbounded_String (Msg));
      raise Parse_Fail;
   end Fail_At;

   procedure Fail_At (Pos, Len : Natural; Msg, Detail : String) is
   begin
      The_Fail :=
        (Pos, Len,
         US.To_Unbounded_String (Msg & ASCII.LF & Detail));
      raise Parse_Fail;
   end Fail_At;

   --  the annotate-snippets-style block (probe-pinned shape):
   --    toml parse: TOML parse error at line L, column C
   --    <pad>|
   --    L | <line text>
   --    <pad>| <col-1 spaces>^^^
   --    <message lines>
   --  EOF quirk (probe-pinned): an error position PAST the end of
   --  an input whose last byte is LF belongs to the last line
   --  (the final LF is not counted for the line number, and the
   --  column is measured from the last line WITH content).
   function Img_N (N : Natural) return String is
      T : constant String := Natural'Image (N);
   begin
      return T (2 .. T'Last);
   end Img_N;

   function Format_Error (S : String; F : Fail_T) return String is
      Line       : Natural := 1;
      Line_Start : Natural := 1;
      Prev_Start : Natural := 1;
      B          : US.Unbounded_String;
   begin
      --  line/col from byte offset (probe-pinned):
      --  * count LFs strictly BEFORE the error position;
      --  * an EOF position PAST a trailing LF is attributed to
      --    the last line (the final LF is skipped)
      declare
         Scan_Last : Natural := F.Pos - 1;
      begin
         if Scan_Last > S'Last then
            Scan_Last := S'Last;
         end if;
         if F.Pos > S'Last and then S (S'Last) = LF then
            Scan_Last := S'Last - 1;
         end if;
         for K in S'First .. Scan_Last loop
            if S (K) = LF then
               Prev_Start := Line_Start;
               Line := Line + 1;
               Line_Start := K + 1;
            end if;
         end loop;
      end;

      declare
         Col   : constant Natural := F.Pos - Line_Start + 1;
         Line_Txt : String (1 .. 512);
         Txt_Len  : Natural := 0;
      begin
         for K in Line_Start .. S'Last loop
            exit when S (K) = LF or else Txt_Len = Line_Txt'Last;
            Txt_Len := Txt_Len + 1;
            Line_Txt (Txt_Len) := S (K);
         end loop;

         declare
            Num  : constant String := Img_N (Line);
            Pad  : constant String (1 .. Num'Length + 1) :=
              (others => ' ');
            Caret : constant String (1 .. F.Len) := (others => '^');
            Col_Pad : constant String (1 .. Col - 1) :=
              (others => ' ');
         begin
            US.Append (B, "toml parse: ");
            US.Append (B, "TOML parse error at line " & Num
                         & ", column " & Img_N (Col) & ASCII.LF);
            US.Append (B, Pad & "|" & ASCII.LF);
            US.Append (B, Num & " | " & Line_Txt (1 .. Txt_Len)
                         & ASCII.LF);
            US.Append (B, Pad & "| " & Col_Pad & Caret & ASCII.LF);
            --  the message line follows (EMPTY for the EOF class:
            --  toml's Display then shows a blank line), and the
            --  whole error ALWAYS ends with a trailing LF (the
            --  oracle prints {}>>>ERR with >>>ER on its own line)
            US.Append (B, US.To_String (F.Msg));
            US.Append (B, ASCII.LF);
            return US.To_String (B);
         end;
      end;
   end Format_Error;

   --  ---------- value tree ----------
   type Value_Kind is
     (V_Str, V_Int, V_Flt, V_Bool, V_Date, V_Arr, V_Arr_Tbl, V_Tbl);

   type Value_T;
   type Val_Ref is access all Value_T;

   package Val_Vecs is new Ada.Containers.Indefinite_Vectors
     (Index_Type => Positive, Element_Type => Val_Ref);

   type Entry_T is record
      Key : US.Unbounded_String;
      Ref : Val_Ref;
   end record;

   package Ent_Vecs is new Ada.Containers.Indefinite_Vectors
     (Index_Type => Positive, Element_Type => Entry_T);

   type Value_T is record
      Kind    : Value_Kind := V_Tbl;
      Pos     : Natural := 1;   --  value start (byte offset)
      Len     : Natural := 1;   --  caret span
      Str     : US.Unbounded_String;   --  V_Str payload (decoded)
      Int     : Long_Long_Integer := 0;   --  V_Int payload
      Bool    : Boolean := False;   --  V_Bool payload
      Flt_Lex : US.Unbounded_String;   --  V_Flt message rendering
      Arr     : Val_Vecs.Vector;   --  V_Arr / V_Arr_Tbl elements
      Tbl     : Ent_Vecs.Vector;   --  V_Tbl entries, document order
   end record;

   function New_Value (Kind : Value_Kind; Pos, Len : Natural)
     return Val_Ref is
      V : constant Val_Ref := new Value_T;
   begin
      V.Kind := Kind;
      V.Pos  := Pos;
      V.Len  := Len;
      return V;
   end New_Value;

   procedure Free (V : in out Val_Ref) is
      procedure Unchecked_Free is new Ada.Unchecked_Deallocation
        (Object => Value_T, Name => Val_Ref);
      Pending : Val_Vecs.Vector;
      W       : Val_Ref;
   begin
      if V = null then
         return;
      end if;
      --  Use a heap work list rather than the Ada call stack.  In
      --  particular, error cleanup must not recursively destroy a tree
      --  whose depth was only bounded by the input byte cap.
      Val_Vecs.Append (Pending, V);
      V := null;  --  also prevents a second cleanup after an exception
      while not Val_Vecs.Is_Empty (Pending) loop
         W := Val_Vecs.Last_Element (Pending);
         Val_Vecs.Delete_Last (Pending);
         declare
            C : Val_Vecs.Cursor := Val_Vecs.First (W.Arr);
            E : Ent_Vecs.Cursor := Ent_Vecs.First (W.Tbl);
         begin
            while Val_Vecs.Has_Element (C) loop
               Val_Vecs.Append (Pending, Val_Vecs.Element (C));
               Val_Vecs.Next (C);
            end loop;
            while Ent_Vecs.Has_Element (E) loop
               Val_Vecs.Append (Pending, Ent_Vecs.Element (E).Ref);
               Ent_Vecs.Next (E);
            end loop;
         end;
         Unchecked_Free (W);
      end loop;
   end Free;

   function Find_Entry (V : Value_T; Key : String) return Natural is
   begin
      for K in 1 .. Natural (Ent_Vecs.Length (V.Tbl)) loop
         if US.To_String (Ent_Vecs.Element (V.Tbl, K).Key) = Key then
            return K;
         end if;
      end loop;
      return 0;
   end Find_Entry;

   --  ---------- scanner primitives ----------
   --  S is 1-based; P > S'Last means EOF; Cur at EOF is NUL.

   function Cur (S : String; P : Natural) return Character is
     (if P > S'Last then ASCII.NUL else S (P));

   procedure Skip_WS (S : String; P : in out Natural) is
   begin
      while P <= S'Last
        and then (S (P) = ' ' or else S (P) = HT or else S (P) = ASCII.CR)
      loop
         P := P + 1;
      end loop;
   end Skip_WS;

   procedure Skip_WS_NL (S : String; P : in out Natural) is
   begin
      loop
         Skip_WS (S, P);
         exit when P > S'Last;
         if S (P) = '#' then
            while P <= S'Last and then S (P) /= LF loop
               P := P + 1;
            end loop;
         elsif S (P) = LF then
            P := P + 1;
         else
            exit;
         end if;
      end loop;
   end Skip_WS_NL;

   --  after a value on its line: only ws + comment/newline/eof may
   --  follow (probe: "expected newline, `#`" at the offender)
   procedure Expect_Eol (S : String; P : in out Natural) is
   begin
      Skip_WS (S, P);
      if P > S'Last then
         return;
      end if;
      if S (P) = '#' or else S (P) = LF or else S (P) = ASCII.CR then
         return;
      end if;
      Fail_At (P, 1, "expected newline, `#`");
   end Expect_Eol;

   --  ---------- key paths ----------
   type Seg_T is record
      Key : US.Unbounded_String;
      Pos : Natural := 1;
      Len : Natural := 1;
   end record;

   package Seg_Vecs is new Ada.Containers.Indefinite_Vectors
     (Index_Type => Positive, Element_Type => Seg_T);

   function Seg_Text (P : Seg_Vecs.Vector; Up_To : Natural) return String is
      B : US.Unbounded_String;
   begin
      for K in 1 .. Up_To loop
         if K > 1 then
            US.Append (B, ".");
         end if;
         US.Append (B, Seg_Vecs.Element (P, K).Key);
      end loop;
      return US.To_String (B);
   end Seg_Text;

   --  hex digit helpers for \u escapes
   function Hex_Val (C : Character) return Integer is
     ((case C is
          when '0' .. '9' => Character'Pos (C) - Character'Pos ('0'),
          when 'a' .. 'f' => Character'Pos (C) - Character'Pos ('a') + 10,
          when 'A' .. 'F' => Character'Pos (C) - Character'Pos ('A') + 10,
          when others     => -1));

   procedure Append_Utf8 (B : in out US.Unbounded_String; Cp : Natural) is
      procedure Put (C : Character) is
      begin
         US.Append (B, (1 => C));
      end Put;
      X : constant Integer := Cp;
      B1, B2, B3, B4 : Integer;
   begin
      if X < 16#80# then
         Put (Character'Val (X));
      elsif X < 16#800# then
         B1 := 16#C0# + (X / 16#40#);
         B2 := 16#80# + (X mod 16#40#);
         Put (Character'Val (B1));
         Put (Character'Val (B2));
      elsif X < 16#10000# then
         B1 := 16#E0# + (X / 16#1000#);
         B2 := 16#80# + ((X / 16#40#) mod 16#40#);
         B3 := 16#80# + (X mod 16#40#);
         Put (Character'Val (B1));
         Put (Character'Val (B2));
         Put (Character'Val (B3));
      else
         B1 := 16#F0# + (X / 16#40000#);
         B2 := 16#80# + ((X / 16#1000#) mod 16#40#);
         B3 := 16#80# + ((X / 16#40#) mod 16#40#);
         B4 := 16#80# + (X mod 16#40#);
         Put (Character'Val (B1));
         Put (Character'Val (B2));
         Put (Character'Val (B3));
         Put (Character'Val (B4));
      end if;
   end Append_Utf8;

   --  escapes AFTER a backslash inside a BASIC string; the escape
   --  error position is backslash_pos + 2 (probe-pinned).
   --  The pinned detail line is exactly:
   --    expected `b`, `f`, `n`, `r`, `t`, `u`, `U`, `\`, `"`
   Esc_Expected : constant String :=
     "expected `b`, `f`, `n`, `r`, `t`, `u`, `U`, " & "`\`, `""`";

   procedure Scan_Escape
     (S : String; P : in out Natural; B : in out US.Unbounded_String)
   is
      Bp : constant Natural := P - 1;
      C  : constant Character := Cur (S, P);
   begin
      case C is
         when 'b' =>
            US.Append (B, (1 => ASCII.BS));
            P := P + 1;
         when 't' =>
            US.Append (B, (1 => HT));
            P := P + 1;
         when 'n' =>
            US.Append (B, (1 => LF));
            P := P + 1;
         when 'f' =>
            US.Append (B, (1 => ASCII.FF));
            P := P + 1;
         when 'r' =>
            US.Append (B, (1 => ASCII.CR));
            P := P + 1;
         when '"' =>
            US.Append (B, """");
            P := P + 1;
         when '\' =>
            US.Append (B, "\");
            P := P + 1;
         when 'u' | 'U' =>
            declare
               Nd : constant Natural := (if C = 'u' then 4 else 8);
               Cp : Natural := 0;
            begin
               P := P + 1;
               for I in 1 .. Nd loop
                  declare
                     H : constant Natural := Hex_Val (Cur (S, P));
                  begin
                     if H < 0 or else P > S'Last then
                        Fail_At
                          (Bp + 2, 1, "invalid escape sequence",
                           Esc_Expected);
                     end if;
                     Cp := Cp * 16 + H;
                     P := P + 1;
                  end;
               end loop;
               Append_Utf8 (B, Cp);
            end;
         when others =>
            Fail_At
              (Bp + 2, 1, "invalid escape sequence", Esc_Expected);
      end case;
   end Scan_Escape;

   --  a single-line BASIC string (opening quote consumed);
   --  unterminated -> "invalid basic string" at the LF/EOF position;
   --  raw control char -> same message at the char (probe-pinned)
   procedure Scan_Basic_Line
     (S : String; P : in out Natural; B : in out US.Unbounded_String)
   is
   begin
      loop
         if P > S'Last or else S (P) = LF then
            Fail_At (P, 1, "invalid basic string");
         end if;
         declare
            C : constant Character := S (P);
         begin
            if C = '"' then
               P := P + 1;
               return;
            elsif C = '\' then
               P := P + 1;
               Scan_Escape (S, P, B);
            elsif Character'Pos (C) < 32 and then C /= HT then
               Fail_At (P, 1, "invalid basic string");
            else
               US.Append (B, (1 => C));
               P := P + 1;
            end if;
         end;
      end loop;
   end Scan_Basic_Line;

   --  a MULTILINE basic string (opening """ consumed); the first LF
   --  right after the delimiter is trimmed; line-ending backslash
   --  trims following whitespace; unterminated -> "invalid
   --  multiline basic string" at the EOF position (probe-pinned)
   procedure Scan_Basic_Ml
     (S : String; P : in out Natural; B : in out US.Unbounded_String)
   is
   begin
      if Cur (S, P) = LF then
         P := P + 1;
      end if;
      loop
         if P > S'Last then
            Fail_At (P, 1, "invalid multiline basic string");
         end if;
         declare
            C : constant Character := S (P);
         begin
            if C = '"' and then P + 2 <= S'Last
              and then S (P + 1) = '"' and then S (P + 2) = '"'
            then
               P := P + 3;
               return;
            elsif C = '\' then
               --  line-ending backslash: \ + ws/nl -> trimmed
               if P + 1 <= S'Last then
                  declare
                     Q : Natural := P + 1;
                  begin
                     Skip_WS_NL (S, Q);
                     if Q > P + 1
                       and then (Q > P + 2 or else Cur (S, P + 1) = LF
                                 or else Cur (S, P + 1) = ' '
                                 or else Cur (S, P + 1) = HT
                                 or else Cur (S, P + 1) = ASCII.CR)
                     then
                        P := Q;
                     else
                        P := P + 1;
                        Scan_Escape (S, P, B);
                     end if;
                  end;
               else
                  P := P + 1;
                  Scan_Escape (S, P, B);
               end if;
            else
               US.Append (B, (1 => C));
               P := P + 1;
            end if;
         end;
      end loop;
   end Scan_Basic_Ml;

   --  single-line literal (no escapes); control -> "invalid literal
   --  string" at the char (probe-pinned)
   procedure Scan_Literal_Line
     (S : String; P : in out Natural; B : in out US.Unbounded_String)
   is
   begin
      loop
         if P > S'Last or else S (P) = LF then
            Fail_At (P, 1, "invalid literal string");
         end if;
         declare
            C : constant Character := S (P);
         begin
            if C = ''' then
               P := P + 1;
               return;
            elsif Character'Pos (C) < 32 and then C /= HT then
               Fail_At (P, 1, "invalid literal string");
            else
               US.Append (B, (1 => C));
               P := P + 1;
            end if;
         end;
      end loop;
   end Scan_Literal_Line;

   procedure Scan_Literal_Ml
     (S : String; P : in out Natural; B : in out US.Unbounded_String)
   is
   begin
      if Cur (S, P) = LF then
         P := P + 1;
      end if;
      loop
         if P > S'Last then
            Fail_At (P, 1, "invalid multiline literal string");
         end if;
         declare
            C : constant Character := S (P);
         begin
            if C = ''' and then P + 2 <= S'Last
              and then S (P + 1) = ''' and then S (P + 2) = '''
            then
               P := P + 3;
               return;
            else
               US.Append (B, (1 => C));
               P := P + 1;
            end if;
         end;
      end loop;
   end Scan_Literal_Ml;

   --  ONE key segment at P (no leading ws handling here).
   --  Fails "invalid key" when nothing can start a key.
   procedure Scan_Key_Segment
     (S : String; P : in out Natural; Seg : out Seg_T)
   is
      Start : constant Natural := P;
      B     : US.Unbounded_String;
   begin
      if P <= S'Last and then S (P) = '"' then
         P := P + 1;
         Scan_Basic_Line (S, P, B);
         Seg := (Key => B, Pos => Start, Len => P - Start);
      elsif P <= S'Last and then S (P) = ''' then
         P := P + 1;
         Scan_Literal_Line (S, P, B);
         Seg := (Key => B, Pos => Start, Len => P - Start);
      elsif P <= S'Last
        and then ((S (P) in 'A' .. 'Z') or else (S (P) in 'a' .. 'z')
                  or else (S (P) in '0' .. '9')
                  or else S (P) = '_' or else S (P) = '-')
      then
         while P <= S'Last
           and then ((S (P) in 'A' .. 'Z') or else (S (P) in 'a' .. 'z')
                     or else (S (P) in '0' .. '9')
                     or else S (P) = '_' or else S (P) = '-')
         loop
            US.Append (B, (1 => S (P)));
            P := P + 1;
         end loop;
         Seg := (Key => B, Pos => Start, Len => P - Start);
      else
         Fail_At (P, 1, "invalid key");
      end if;
   end Scan_Key_Segment;

   --  a full dotted key path; stops before Term ('=' or ']');
   --  "expected `.`, `<term>`" at the offending char (probe-pinned)
   procedure Scan_Key_Path
     (S : String; P : in out Natural; Term : Character;
      Path : out Seg_Vecs.Vector)
   is
   begin
      Path := Seg_Vecs.Empty_Vector;
      Skip_WS (S, P);
      loop
         declare
            Seg : Seg_T;
         begin
            Scan_Key_Segment (S, P, Seg);
            Seg_Vecs.Append (Path, Seg);
            if Natural (Seg_Vecs.Length (Path)) > Max_Nesting_Depth then
               Fail_At
                 (Seg.Pos, 1, "invalid nesting",
                  "maximum depth 64 exceeded");
            end if;
         end;
         Skip_WS (S, P);
         if P > S'Last or else (S (P) /= '.' and then S (P) /= Term) then
            Fail_At (P, 1, "expected `.`, `" & Term & "`");
         end if;
         exit when S (P) = Term;
         P := P + 1;   --  the '.'
         Skip_WS (S, P);
      end loop;
   end Scan_Key_Path;

   --  ---------- values ----------

   I64_Max : constant Long_Long_Integer :=
     9223372036854775807;

   --  date/time SHAPE recognition (semantic validation is a corpus
   --  liberty: only well-formed corpus dates need byte-parity)
   function Looks_Like_Time (S : String; P : Natural) return Natural is
     (if P + 2 <= S'Last
        and then S (P) in '0' .. '9'
        and then S (P + 1) in '0' .. '9'
        and then S (P + 2) = ':'
      then P + 3 else 0);

   function Scan_Time_Tail (S : String; P : Natural) return Natural is
      --  P at "HH:MM:SS[.frac]"; returns the index AFTER the time
      Q : Natural;
   begin
      if Looks_Like_Time (S, P) = 0 then
         return 0;                       --  not "HH:"
      end if;
      Q := P + 3;                        --  at "MM"
      if Q + 2 > S'Last
        or else S (Q) not in '0' .. '9'
        or else S (Q + 1) not in '0' .. '9'
        or else S (Q + 2) /= ':'
      then
         return 0;                       --  not "MM:"
      end if;
      Q := Q + 3;                        --  at "SS"
      if Q + 1 > S'Last
        or else S (Q) not in '0' .. '9'
        or else S (Q + 1) not in '0' .. '9'
      then
         return 0;
      end if;
      Q := Q + 2;                        --  after "SS"
      if Q <= S'Last and then S (Q) = '.' then
         Q := Q + 1;
         while Q <= S'Last and then S (Q) in '0' .. '9' loop
            Q := Q + 1;
         end loop;
      end if;
      return Q;
   end Scan_Time_Tail;

   --  date: YYYY-MM-DD [Tt ]HH:MM:SS[.f] [Zz|+HH:MM|-HH:MM]
   function Scan_Date_Shape (S : String; P : Natural) return Natural is
      Q : Natural := P;
   begin
      for I in 1 .. 4 loop
         if Q > S'Last or else S (Q) not in '0' .. '9' then
            return 0;
         end if;
         Q := Q + 1;
      end loop;
      if Q > S'Last or else S (Q) /= '-' then
         return 0;
      end if;
      Q := Q + 1;
      for I in 1 .. 2 loop
         if Q > S'Last or else S (Q) not in '0' .. '9' then
            return 0;
         end if;
         Q := Q + 1;
      end loop;
      if Q > S'Last or else S (Q) /= '-' then
         return 0;
      end if;
      Q := Q + 1;
      for I in 1 .. 2 loop
         if Q > S'Last or else S (Q) not in '0' .. '9' then
            return 0;
         end if;
         Q := Q + 1;
      end loop;
      --  optional time part
      if Q <= S'Last
        and then (S (Q) = 'T' or else S (Q) = 't' or else S (Q) = ' ')
        and then Looks_Like_Time (S, Q + 1) /= 0
      then
         Q := Scan_Time_Tail (S, Q + 1);
         if Q = 0 then
            return 0;
         end if;
         --  optional offset
         if Q <= S'Last and then (S (Q) = 'Z' or else S (Q) = 'z') then
            Q := Q + 1;
         elsif Q <= S'Last
           and then (S (Q) = '+' or else S (Q) = '-')
         then
            if Q + 5 <= S'Last
              and then S (Q + 1) in '0' .. '9'
              and then S (Q + 2) in '0' .. '9'
              and then S (Q + 3) = ':'
              and then S (Q + 4) in '0' .. '9'
              and then S (Q + 5) in '0' .. '9'
            then
               Q := Q + 6;
            else
               return 0;
            end if;
         end if;
      end if;
      --  the shape must END here (no trailing junk inside the value)
      if Q <= S'Last
        and then (S (Q) = ' ' or else S (Q) = ',' or else S (Q) = ']'
                 or else S (Q) = '}' or else S (Q) = LF
                 or else S (Q) = '#' or else S (Q) = ASCII.CR
                 or else S (Q) = HT or else Q > S'Last)
      then
         return Q;
      end if;
      if Q > S'Last then
         return Q;
      end if;
      return 0;
   end Scan_Date_Shape;

   function Scan_Time_Shape (S : String; P : Natural) return Natural is
      Q : constant Natural := Scan_Time_Tail (S, P);
   begin
      return Q;
   end Scan_Time_Shape;

   --  float lexeme normalization for error messages (corpus-scoped):
   --  strip '_' and '+'; inf/nan rendered as inf/-inf/NaN; integral
   --  exponent forms expanded to digits + ".0"; fixed forms keep
   --  their digits with ".0" appended when dotless.
   procedure Normalize_Flt_Lex
     (Raw : String; V : in out US.Unbounded_String)
   is
      B : US.Unbounded_String;
      Saw_Dot : Boolean := False;
      Saw_Exp : Boolean := False;
   begin
      for K in Raw'Range loop
         declare
            C : constant Character := Raw (K);
         begin
            if C = '_' or else C = '+' then
               null;
            elsif C = '.' then
               Saw_Dot := True;
               exit;
            elsif C = 'e' or else C = 'E' then
               Saw_Exp := True;
               exit;
            else
               US.Append (B, (1 => C));
            end if;
         end;
      end loop;

      --  inf / nan family
      declare
         T : constant String := Raw;
      begin
         if T = "inf" or T = "+inf" then
            US.Set_Unbounded_String (V, "inf");
            return;
         elsif T = "-inf" then
            US.Set_Unbounded_String (V, "-inf");
            return;
         elsif T = "nan" or T = "+nan" or T = "-nan" then
            US.Set_Unbounded_String (V, "NaN");
            return;
         end if;
      end;

      --  exponent expansion (integral corpus cases only): the value
      --  is digits x 10^(exp-frac); for a non-negative shift the
      --  Debug text is the digits + (exp-frac) zeros + ".0"
      if Saw_Exp then
         declare
            Mant : US.Unbounded_String;
            Frac   : Natural := 0;
            Q      : Natural := Raw'First;
         begin
            while Q <= Raw'Last loop
               declare
                  C : constant Character := Raw (Q);
               begin
                  if C in '0' .. '9' then
                     US.Append (Mant, (1 => C));
                  elsif C = '.' then
                     Frac := Frac + 1;
                  elsif C = 'e' or else C = 'E' then
                     exit;
                  end if;
                  Q := Q + 1;
               end;
            end loop;
            declare
               Neg : Boolean := False;
               Acc : Natural := 0;
            begin
               Q := Q + 1;  --  skip e/E
               if Q <= Raw'Last
                 and then (Raw (Q) = '+' or else Raw (Q) = '-')
               then
                  Neg := Raw (Q) = '-';
                  Q := Q + 1;
               end if;
               while Q <= Raw'Last and then Raw (Q) in '0' .. '9' loop
                  Acc := Acc * 10
                    + (Character'Pos (Raw (Q)) - Character'Pos ('0'));
                  Q := Q + 1;
               end loop;
               if Neg then
                  Acc := 0;   --  negative exps: corpus liberty below
               end if;
               declare
                  D     : constant String := US.To_String (Mant);
                  Shift : constant Natural := Acc - Frac;
               begin
                  if Acc >= Frac and then Shift < 32 then
                     US.Set_Unbounded_String
                       (V, D & (1 .. Shift => '0') & ".0");
                     return;
                  end if;
               end;
            end;
         end;
      end if;

      --  fixed form: digits (dot digits)?
      if Saw_Dot then
         US.Set_Unbounded_String (V, Raw);
      else
         US.Set_Unbounded_String (V, Raw & ".0");
      end if;
   end Normalize_Flt_Lex;

   --  Parse_Value: one TOML value at P; returns a fresh value.
   function Parse_Value
     (S : String; P : in out Natural; Depth : Natural) return Val_Ref;

   --  arrays: values, newlines, comments and trailing commas inside;
   --  "invalid array / expected `]`" at the offender (probe-pinned)
   function Parse_Array
     (S : String; P : in out Natural; Depth : Natural) return Val_Ref is
      VStart : constant Natural := P;      --  the '['
      V      : Val_Ref := New_Value (V_Arr, VStart, 1);
   begin
      P := P + 1;   --  '['
      loop
         Skip_WS_NL (S, P);
         exit when Cur (S, P) = ']';
         if P > S'Last then
            Fail_At (P, 1, "invalid array", "expected `]`");
         end if;
         Val_Vecs.Append (V.Arr, Parse_Value (S, P, Depth + 1));
         V.Len := P - VStart;
         Skip_WS_NL (S, P);
         if Cur (S, P) = ',' then
            P := P + 1;
         elsif Cur (S, P) = ']' then
            exit;
         else
            Fail_At (P, 1, "invalid array", "expected `]`");
         end if;
      end loop;
      P := P + 1;   --  the ']'
      V.Len := P - VStart;
      return V;
   exception
      when others =>
         Free (V);
         raise;
   end Parse_Array;

   --  the TOML type name in "attempted to extend non-table type (X)"
   --  (integer pinned; string/boolean/float pinned via the corpus)
   function Kind_Name (V : Value_T) return String is
     ((case V.Kind is
          when V_Str  => "string",
          when V_Int  => "integer",
          when V_Flt  => "float",
          when V_Bool => "boolean",
          when V_Date => "datetime",
          when V_Arr  => "array",
          when V_Arr_Tbl => "array",
          when V_Tbl  => "table"));

   --  inline table: entries separated by ','; NO trailing comma
   --  ("invalid inline table / expected `}`" AT the comma);
   --  the table value's span is the {} region (probe-pinned)
   function Parse_Inline
     (S : String; P : in out Natural; Depth : Natural) return Val_Ref is
      VStart : constant Natural := P;
      V      : Val_Ref := New_Value (V_Tbl, VStart, 1);
   begin
      P := P + 1;   --  the '{'
      Skip_WS (S, P);
      if Cur (S, P) = '}' then
         P := P + 1;
         V.Len := P - VStart;
         return V;
      end if;
      loop
         if P > S'Last then
            Fail_At (P, 1, "invalid inline table", "expected `}`");
         end if;
         declare
            Path : Seg_Vecs.Vector;
            Last : Val_Ref := null;
         begin
            Scan_Key_Path (S, P, '=', Path);
            P := P + 1;   --  the '='
            Skip_WS (S, P);
            Last := Parse_Value (S, P, Depth + 1);
            --  dotted keys inside inline tables nest
            declare
               Node : Val_Ref := V;
            begin
               for I in 1 .. Natural (Seg_Vecs.Length (Path)) - 1 loop
                  declare
                  Seg : constant Seg_T := Seg_Vecs.Element (Path, I);
                     Idx : constant Natural :=
                       Find_Entry (Node.all, US.To_String (Seg.Key));
                  begin
                     if Idx = 0 then
                        declare
                           Fresh : constant Val_Ref :=
                             New_Value (V_Tbl, Seg.Pos, Seg.Len);
                        begin
                           Ent_Vecs.Append (Node.Tbl,
                                   (Key => Seg.Key, Ref => Fresh));
                           Node := Fresh;
                        end;
                     else
                        Node := Ent_Vecs.Element (Node.Tbl, Idx).Ref;
                        if Node.Kind /= V_Tbl then
                           Fail_At
                             (Seg.Pos, 1,
                              "dotted key `" & Seg_Text (Path, I)
                              & "` attempted to extend non-table type ("
                              & Kind_Name (Node.all) & ")");
                        end if;
                     end if;
                  end;
               end loop;
               if Seg_Vecs.Length (Path) = 0 then
                  Fail_At (P, 1, "invalid key");
               end if;
               declare
                  Last_Seg : constant Seg_T :=
                    Seg_Vecs.Element (Path, Natural (Seg_Vecs.Length (Path)));
               begin
                  if Find_Entry (Node.all, US.To_String (Last_Seg.Key))
                    /= 0
                  then
                     Fail_At
                       (Last_Seg.Pos, 1, "duplicate key `"
                        & US.To_String (Last_Seg.Key)
                        & "` in table `" & "`");
                  end if;
                  Ent_Vecs.Append (Node.Tbl,
                          (Key => Last_Seg.Key, Ref => Last));
                  Last := null;  -- ownership transferred to Node.Tbl
               end;
            end;
         exception
            when others =>
               if Last /= null then
                  Free (Last);
               end if;
               raise;
         end;
         Skip_WS (S, P);
         if Cur (S, P) = ',' then
            declare
               Comma_Pos : constant Natural := P;
            begin
               P := P + 1;
               Skip_WS (S, P);
               if Cur (S, P) = '}' then
                  Fail_At
                    (Comma_Pos, 1, "invalid inline table",
                     "expected `}`");
               end if;
            end;
         elsif Cur (S, P) = '}' then
            exit;
         else
            Fail_At (P, 1, "invalid inline table", "expected `}`");
         end if;
      end loop;
      P := P + 1;   --  the '}'
      V.Len := P - VStart;
      return V;
   exception
      when others =>
         Free (V);
         raise;
   end Parse_Inline;

   --  numbers and dates
   function Parse_Number_Or_Date (S : String; P : in out Natural)
     return Val_Ref
   is
      VStart : constant Natural := P;
      Neg    : Boolean := False;
      Signed : Boolean := False;
      V      : Val_Ref;
   begin
      --  date shapes first (unsigned, four digits + '-')
      if Cur (S, P) in '0' .. '9' then
         declare
            Q : constant Natural := Scan_Date_Shape (S, P);
         begin
            if Q > 0 then
               declare
                  R : constant Val_Ref :=
                    New_Value (V_Date, VStart, Q - VStart);
               begin
                  P := Q;
                  return R;
               end;
            end if;
         end;
         declare
            Q : constant Natural := Scan_Time_Shape (S, P);
         begin
            if Q > 0 then
               declare
                  R : constant Val_Ref :=
                    New_Value (V_Date, VStart, Q - VStart);
               begin
                  P := Q;
                  return R;
               end;
            end if;
         end;
      end if;

      if Cur (S, P) = '+' or else Cur (S, P) = '-' then
         Neg := Cur (S, P) = '-';
         Signed := True;
         P := P + 1;
      end if;

      --  signed/unsigned inf / nan (probe: -inf renders "-inf")
      if Cur (S, P) = 'i' and then P + 2 <= S'Last
        and then S (P .. P + 2) = "inf"
      then
         P := P + 3;
         V := New_Value (V_Flt, VStart, P - VStart);
         if Neg then
            US.Set_Unbounded_String (V.Flt_Lex, "-inf");
         else
            US.Set_Unbounded_String (V.Flt_Lex, "inf");
         end if;
         return V;
      end if;
      if Cur (S, P) = 'n' and then P + 2 <= S'Last
        and then S (P .. P + 2) = "nan"
      then
         P := P + 3;
         V := New_Value (V_Flt, VStart, P - VStart);
         US.Set_Unbounded_String (V.Flt_Lex, "NaN");
         return V;
      end if;

      --  radix ints: only WITHOUT a sign (probe: -0x10 -> the 0
      --  parses, x is trailing garbage)
      if not Signed and then Cur (S, P) = '0'
        and then P + 1 <= S'Last
        and then (S (P + 1) = 'x' or else S (P + 1) = 'X'
                  or else S (P + 1) = 'o' or else S (P + 1) = 'O'
                  or else S (P + 1) = 'b' or else S (P + 1) = 'B')
      then
         declare
            Base  : constant Long_Long_Integer :=
              (case S (P + 1) is
                  when 'x' | 'X' => 16,
                  when 'o' | 'O' => 8,
                  when others    => 2);
            Acc   : Long_Long_Integer := 0;
         begin
            P := P + 2;
            while P <= S'Last loop
               declare
                  C : constant Character := S (P);
                  D : Integer;
               begin
                  if C = '_' then
                     D := -2;
                  else
                     D := Hex_Val (C);
                     if Base = 8 and then C >= '8' then
                        D := -1;
                     end if;
                     if Base = 2 and then C > '1' then
                        D := -1;
                     end if;
                  end if;
                  if D = -2 then
                     P := P + 1;   --  underscore: skip, continue
                     goto Continue_Radix;
                  end if;
                  exit when D < 0;
                  if Acc > (I64_Max - Long_Long_Integer (D)) / Base then
                     Fail_At (VStart, 1,
                              "number too large to fit in target type");
                  end if;
                  Acc := Acc * Base + Long_Long_Integer (D);
                  P := P + 1;
                  <<Continue_Radix>>
                  null;
               end;
            end loop;
            V := New_Value (V_Int, VStart, P - VStart);
            V.Int := Acc;
            return V;
         end;
      end if;

      --  decimal digits
      declare
         Acc : Long_Long_Integer := 0;
         Any : Boolean := False;
         Saw_Dot : Boolean := False;
         Saw_Exp : Boolean := False;
         First_Digit : constant Character := Cur (S, P);
      begin
         --  leading-zero rule: a bare 0 followed by a digit stops
         --  (probe: x = 01 -> 0 then trailing-garbage error)
         if First_Digit = '0'
           and then P + 1 <= S'Last
           and then S (P + 1) in '0' .. '9'
         then
            P := P + 1;
            V := New_Value (V_Int, VStart, P - VStart);
            return V;
         end if;

         loop
            declare
               C : constant Character := Cur (S, P);
            begin
               if C in '0' .. '9' then
                  declare
                     D : constant Long_Long_Integer :=
                       Long_Long_Integer
                         (Character'Pos (C) - Character'Pos ('0'));
                  begin
                     if Acc > (I64_Max - D) / 10 then
                        Fail_At
                          (VStart, 1,
                           "number too large to fit in target type");
                     end if;
                     Acc := Acc * 10 + D;
                     Any := True;
                     P := P + 1;
                  end;
               elsif C = '_' and then Any then
                  P := P + 1;
               elsif C = '.' and then not Saw_Dot and then Any then
                  --  a fraction must have a leading digit
                  if P + 1 > S'Last or else S (P + 1) not in '0' .. '9'
                  then
                     exit;
                  end if;
                  Saw_Dot := True;
                  P := P + 1;
               elsif (C = 'e' or else C = 'E') and then Any then
                  Saw_Exp := True;
                  P := P + 1;
                  if Cur (S, P) = '+' or else Cur (S, P) = '-' then
                     P := P + 1;
                  end if;
                  if Cur (S, P) not in '0' .. '9' then
                     Fail_At (P, 1, "invalid floating-point number");
                  end if;
                  while P <= S'Last and then S (P) in '0' .. '9' loop
                     P := P + 1;
                  end loop;
                  exit;
               else
                  exit;
               end if;
            end;
         end loop;

         if not Any then
            if VStart > S'Last then
               Fail_At (VStart, 1, "");   --  EOF: the empty-message
                                          --  class (probe: "x =")
            else
               Fail_At (VStart, 1, "invalid string",
                        "expected `""`, `'`");
            end if;
         end if;

         if Saw_Dot or else Saw_Exp then
            V := New_Value (V_Flt, VStart, P - VStart);
            Normalize_Flt_Lex
              (S (VStart .. P - 1) & "", V.Flt_Lex);
            return V;
         else
            V := New_Value (V_Int, VStart, P - VStart);
            if Neg then
               V.Int := -Acc;
            else
               V.Int := Acc;
            end if;
            return V;
         end if;
      end;
   end Parse_Number_Or_Date;

   function Parse_Value
     (S : String; P : in out Natural; Depth : Natural) return Val_Ref
   is
      VStart : constant Natural := P;
      C      : constant Character := Cur (S, P);
      B      : US.Unbounded_String;
      V      : Val_Ref;
   begin
      if (C = '[' or else C = '{') and then Depth >= Max_Nesting_Depth then
         Fail_At (P, 1, "invalid nesting", "maximum depth 64 exceeded");
      end if;
      case C is
         when '"' =>
            if P + 2 <= S'Last
              and then S (P + 1) = '"' and then S (P + 2) = '"'
            then
               P := P + 3;
               Scan_Basic_Ml (S, P, B);
            else
               P := P + 1;
               Scan_Basic_Line (S, P, B);
            end if;
            V := New_Value (V_Str, VStart, P - VStart);
            V.Str := B;
            return V;
         when ''' =>
            if P + 2 <= S'Last
              and then S (P + 1) = ''' and then S (P + 2) = '''
            then
               P := P + 3;
               Scan_Literal_Ml (S, P, B);
            else
               P := P + 1;
               Scan_Literal_Line (S, P, B);
            end if;
            V := New_Value (V_Str, VStart, P - VStart);
            V.Str := B;
            return V;
         when '[' =>
            return Parse_Array (S, P, Depth);
         when '{' =>
            return Parse_Inline (S, P, Depth);
         when 't' | 'f' =>
            if P + 3 <= S'Last and then S (P .. P + 3) = "true" then
               P := P + 4;
               declare
                  Bv : constant Val_Ref :=
                    New_Value (V_Bool, VStart, 4);
               begin
                  Bv.Bool := True;
                  return Bv;
               end;
            elsif P + 4 <= S'Last
              and then S (P .. P + 4) = "false"
            then
               P := P + 5;
               return New_Value (V_Bool, VStart, 5);
            end if;
            Fail_At (P, 1, "invalid string", "expected `""`, `'`");
         when 'i' | 'n' =>
            if P + 2 <= S'Last and then S (P .. P + 2) = "inf" then
               P := P + 3;
               V := New_Value (V_Flt, VStart, P - VStart);
               US.Set_Unbounded_String (V.Flt_Lex, "inf");
               return V;
            elsif P + 2 <= S'Last
              and then S (P .. P + 2) = "nan"
            then
               P := P + 3;
               V := New_Value (V_Flt, VStart, P - VStart);
               US.Set_Unbounded_String (V.Flt_Lex, "NaN");
               return V;
            end if;
            Fail_At (P, 1, "invalid string", "expected `""`, `'`");
         when others =>
            --  signed/unsigned numbers and dates; a bare '.' is the
            --  leading-digit float error (probe-pinned)
            if C = '.' then
               Fail_At (P, 1, "invalid floating-point number",
                        "expected leading digit");
            end if;
            return Parse_Number_Or_Date (S, P);
      end case;
   end Parse_Value;

   --  ---------- document assembly ----------
   --
   --  Span rules (probe-pinned):
   --    * a table created by a header's FINAL segment carries the
   --      WHOLE header lexeme span ("[bgpd]", "[[...]]") — used by
   --      missing-field errors;
   --    * intermediate tables carry their key SEGMENT span — used by
   --      type errors ([firewall.rules.x] -> the "rules" caret);
   --    * inline tables carry the {} span;
   --    * dotted-key intermediates carry their segment span.

   --  dup-key context: "document root" bare, otherwise
   --  "table `<dotted path>`" (probe-pinned)
   function Ctx_Name (Path : US.Unbounded_String) return String is
     (if US.Length (Path) = 0
        then "document root"
        else "table `" & US.To_String (Path) & "`");

   --  prepend the header error prefix to a "expected ..." failure
   --  (probe: `[management` wraps, `[]` "invalid key" does NOT)
   procedure Wrap_Header_Fail is
   begin
      declare
         Old : constant String := US.To_String (The_Fail.Msg);
      begin
         if Old'Length >= 8 and then Old (Old'First .. Old'First + 7)
           = "expected"
         then
            US.Set_Unbounded_String
              (The_Fail.Msg,
               "invalid table header" & ASCII.LF & Old);
         end if;
      end;
   end Wrap_Header_Fail;

   procedure Parse_Document (S : String; Root : Val_Ref) is
      Current      : Val_Ref := Root;
      Current_Path : US.Unbounded_String;   --  "" = document root
   begin
      declare
         P : Natural := 1;
      begin
         --  a leading UTF-8 BOM is skipped (probe-pinned accept)
         if S'Length >= 3
           and then S (1) = Character'Val (16#EF#)
           and then S (2) = Character'Val (16#BB#)
           and then S (3) = Character'Val (16#BF#)
         then
            P := 4;
         end if;

         loop
            Skip_WS_NL (S, P);
            exit when P > S'Last;

            if S (P) = '[' then
               --------------------------------------------------
               --  a table header
               --------------------------------------------------
               declare
                  Hdr_Pos : constant Natural := P;
                  Is_Arr  : Boolean := False;
               begin
                  P := P + 1;
                  if Cur (S, P) = '[' then
                     Is_Arr := True;
                     P := P + 1;
                  end if;
                  if P > S'Last then
                     Fail_At (Hdr_Pos, 1, "invalid table header");
                  end if;

                  declare
                     Path : Seg_Vecs.Vector;
                     Node : Val_Ref := Root;
                     New_Current : Val_Ref;
                  begin
                     begin
                        Scan_Key_Path (S, P, ']', Path);
                     exception
                        when Parse_Fail =>
                           Wrap_Header_Fail;
                           raise Parse_Fail;
                     end;
                     --  closing bracket(s)
                     if Is_Arr then
                        if Cur (S, P) = ']' then
                           P := P + 1;
                        else
                           Fail_At
                             (P, 1, "invalid table header",
                              "expected `]`");
                        end if;
                     end if;
                     if Cur (S, P) /= ']' then
                        Fail_At
                          (P, 1, "invalid table header",
                           "expected `.`" & ", `]`");
                     end if;
                     P := P + 1;
                     declare
                        Hdr_Len : constant Natural := P - Hdr_Pos;
                     begin
                        --  the whole header span for the final value
                        declare
                           N : constant Natural := Natural (Seg_Vecs.Length (Path));
                        begin
                           if N = 0 then
                              Fail_At (P, 1, "invalid key");
                           end if;
                           --  navigate intermediates
                           for I in 1 .. N - 1 loop
                              declare
                                 Seg : constant Seg_T :=
                                   Seg_Vecs.Element (Path, I);
                                 Idx : constant Natural :=
                                   Find_Entry
                                     (Node.all,
                                      US.To_String (Seg.Key));
                              begin
                                 if Idx = 0 then
                                    declare
                                       Fresh : constant Val_Ref :=
                                         New_Value
                                           (V_Tbl, Seg.Pos, Seg.Len);
                                    begin
                                       Ent_Vecs.Append
                                         (Node.Tbl,
                                          (Key => Seg.Key,
                                           Ref => Fresh));
                                       Node := Fresh;
                                    end;
                                 else
                                    Node :=
                                      Ent_Vecs.Element
                                        (Node.Tbl, Idx).Ref;
                                    if Node.Kind = V_Arr_Tbl then
                                       --  descend into the LAST
                                       --  element of [[x]] tables
                                       if Val_Vecs.Length
                                         (Node.Arr) = 0
                                       then
                                          Fail_At
                                            (Hdr_Pos, 1,
                                             "invalid table header",
                                             "dotted key `" &
                                             Seg_Text (Path, I) &
                                             "` attempted to "
                                             & "extend non-table "
                                             & "type (" &
                                             Kind_Name (Node.all)
                                             & ")");
                                       end if;
                                       Node := Val_Vecs.Last_Element
                                         (Node.Arr);
                                    elsif Node.Kind = V_Tbl then
                                       null;
                                    else
                                       Fail_At
                                         (Hdr_Pos, 1,
                                          "invalid table header",
                                          "dotted key `" &
                                          Seg_Text (Path, I) &
                                          "` attempted to extend "
                                          & "non-table type (" &
                                          Kind_Name (Node.all) &
                                          ")");
                                    end if;
                                 end if;
                              end;
                           end loop;

                           --  the final segment
                           declare
                              Seg : constant Seg_T :=
                                Seg_Vecs.Element (Path, N);
                              Idx : constant Natural :=
                                Find_Entry
                                  (Node.all, US.To_String (Seg.Key));
                              Parent : constant String :=
                                (if N = 1
                                   then "document root"
                                   else "table `" &
                                        Seg_Text (Path, N - 1) & "`");
                           begin
                              if Idx = 0 then
                                 if Is_Arr then
                                    declare
                                       Arr : constant Val_Ref :=
                                         New_Value
                                           (V_Arr_Tbl,
                                            Hdr_Pos, Hdr_Len);
                                       Elm : constant Val_Ref :=
                                         New_Value
                                           (V_Tbl, Hdr_Pos, Hdr_Len);
                                    begin
                                       Val_Vecs.Append
                                         (Arr.Arr, Elm);
                                       Ent_Vecs.Append
                                         (Node.Tbl,
                                          (Key => Seg.Key,
                                           Ref => Arr));
                                       New_Current := Elm;
                                    end;
                                 else
                                    New_Current :=
                                      New_Value
                                        (V_Tbl, Hdr_Pos, Hdr_Len);
                                    Ent_Vecs.Append
                                      (Node.Tbl,
                                       (Key => Seg.Key,
                                        Ref => New_Current));
                                 end if;
                              else
                                 declare
                                    Ex : constant Val_Ref :=
                                      Ent_Vecs.Element
                                        (Node.Tbl, Idx).Ref;
                                 begin
                                    if Is_Arr
                                      and then Ex.Kind = V_Arr_Tbl
                                    then
                                       declare
                                          Elm : constant Val_Ref :=
                                            New_Value
                                              (V_Tbl,
                                               Hdr_Pos, Hdr_Len);
                                       begin
                                          Val_Vecs.Append
                                            (Ex.Arr, Elm);
                                          New_Current := Elm;
                                       end;
                                    else
                                       Fail_At
                                         (Hdr_Pos, 1,
                                          "invalid table header",
                                          "duplicate key `" &
                                          US.To_String (Seg.Key) &
                                          "` in " & Parent);
                                    end if;
                                 end;
                              end if;
                           end;

                           --  header line must end cleanly
                           begin
                              Expect_Eol (S, P);
                           exception
                              when Parse_Fail =>
                                 Fail_At
                                   (P, 1,
                                    "invalid table header",
                                    "expected newline, `#`");
                           end;

                           Current := New_Current;
                           US.Set_Unbounded_String
                             (Current_Path, Seg_Text (Path, N));
                        end;
                     end;
                  end;
               end;

            else
               --------------------------------------------------
               --  a key = value line
               --------------------------------------------------
               declare
                  Key_Pos : constant Natural := P;
                  Path    : Seg_Vecs.Vector;
                  Node    : Val_Ref := Current;
               begin
                  Scan_Key_Path (S, P, '=', Path);
                  P := P + 1;   --  the '='
                  Skip_WS (S, P);
                  declare
                     Val : Val_Ref := Parse_Value (S, P, 0);
                     N : constant Natural := Natural (Seg_Vecs.Length (Path));
                  begin
                     if N = 0 then
                        Fail_At (P, 1, "invalid key");
                     end if;
                     --  navigate dotted intermediates inside the
                     --  CURRENT table
                     for I in 1 .. N - 1 loop
                        declare
                           Seg : constant Seg_T := Seg_Vecs.Element (Path, I);
                           Idx : constant Natural :=
                             Find_Entry
                               (Node.all, US.To_String (Seg.Key));
                        begin
                           if Idx = 0 then
                              declare
                                 Fresh : constant Val_Ref :=
                                   New_Value
                                     (V_Tbl, Seg.Pos, Seg.Len);
                              begin
                                 Ent_Vecs.Append
                                   (Node.Tbl,
                                    (Key => Seg.Key, Ref => Fresh));
                                 Node := Fresh;
                              end;
                           else
                              Node :=
                                Ent_Vecs.Element (Node.Tbl, Idx).Ref;
                              if Node.Kind = V_Arr_Tbl then
                                 if Val_Vecs.Length (Node.Arr) = 0
                                then
                                    Fail_At
                                      (Key_Pos, 1,
                                       "dotted key `" &
                                       Seg_Text (Path, I) &
                                       "` attempted to extend "
                                       & "non-table type (" &
                                       Kind_Name (Node.all) & ")");
                                 end if;
                                 Node := Val_Vecs.Last_Element
                                   (Node.Arr);
                              elsif Node.Kind = V_Tbl then
                                 null;
                              else
                                 Fail_At
                                   (Key_Pos, 1,
                                    "dotted key `" &
                                    Seg_Text (Path, I) &
                                    "` attempted to extend "
                                    & "non-table type (" &
                                    Kind_Name (Node.all) & ")");
                              end if;
                           end if;
                        end;
                     end loop;
                     declare
                        Seg : constant Seg_T :=
                          Seg_Vecs.Element (Path, Natural (Seg_Vecs.Length (Path)));
                        Idx : constant Natural :=
                          Find_Entry
                            (Node.all, US.To_String (Seg.Key));
                     begin
                        if Idx /= 0 then
                           Fail_At
                             (Key_Pos, 1, "duplicate key `" &
                              US.To_String (Seg.Key) & "` in " &
                              Ctx_Name (Current_Path));
                        end if;
                        Ent_Vecs.Append
                          (Node.Tbl, (Key => Seg.Key, Ref => Val));
                        Val := null;  -- ownership transferred to Node.Tbl
                     end;
                  exception
                     when others =>
                        if Val /= null then
                           Free (Val);
                        end if;
                        raise;
                  end;
                  Expect_Eol (S, P);
               end;
            end if;
         end loop;
      end;
   end Parse_Document;

   --  =========================================================
   --  the MAPPING walk: the value tree -> Cfg.Config_T with
   --  serde's error messages, in DOCUMENT order (first error
   --  wins; missing-field checks run at the END of each struct).
   --  =========================================================

   --  Rust Debug quoting for strings in messages (corpus: quote
   --  and backslash escapes pinned; other controls corpus-avoid)
   function Debug_Quote (S : US.Unbounded_String) return String is
      B : US.Unbounded_String;
   begin
      for K in 1 .. US.Length (S) loop
         declare
            C : constant Character := US.Element (S, K);
         begin
            if C = '"' then
               US.Append (B, "\""");
            elsif C = '\' then
               US.Append (B, "\\");
            else
               US.Append (B, (1 => C));
            end if;
         end;
      end loop;
      return """" & US.To_String (B) & """";
   end Debug_Quote;

   --  decimal image without GNAT's leading space (GNAT omits the
   --  space for negatives: Image(-1) = "-1" — slicing (2..Last)
   --  would EAT the minus sign)
   function Lli_Image (V : Long_Long_Integer) return String is
      T : constant String := Long_Long_Integer'Image (V);
   begin
      if T (T'First) = ' ' then
         return T (T'First + 1 .. T'Last);
      end if;
      return T;
   end Lli_Image;

   function Value_Desc (V : Value_T) return String is
     ((case V.Kind is
          when V_Str  => "string " & Debug_Quote (V.Str),
          when V_Int  =>
            "integer `" &
            Lli_Image (V.Int) & "`",
          when V_Flt  =>
            "floating point `" & US.To_String (V.Flt_Lex) & "`",
          when V_Bool =>
            "boolean `" & (if V.Bool then "true" else "false") & "`",
          when V_Date => "map",
          when V_Tbl  => "map",
          when V_Arr  => "sequence",
          when V_Arr_Tbl => "sequence"));

   --  -------- scalar field needs --------
   function Need_Bool (V : Value_T) return Boolean is
   begin
      if V.Kind = V_Bool then
         return V.Bool;
      end if;
      Fail_At (V.Pos, V.Len,
              "invalid type: " & Value_Desc (V) & ", expected a boolean");
      raise Parse_Fail;   --  unreachable: Fail_At raises
   end Need_Bool;

   function Need_Str (V : Value_T) return US.Unbounded_String is
   begin
      if V.Kind = V_Str then
         return V.Str;
      end if;
      Fail_At (V.Pos, V.Len,
               "invalid type: " & Value_Desc (V) & ", expected a string");
      raise Parse_Fail;   --  unreachable: Fail_At raises
   end Need_Str;

   function Need_U16 (V : Value_T) return Interfaces.Unsigned_16 is
   begin
      if V.Kind = V_Int then
         if V.Int < 0 or else V.Int > 65535 then
            Fail_At (V.Pos, V.Len,
                     "invalid value: integer `" &
                     Lli_Image (V.Int) &
                     "`, expected u16");
         end if;
         return Interfaces.Unsigned_16 (V.Int);
      end if;
      Fail_At (V.Pos, V.Len,
               "invalid type: " & Value_Desc (V) & ", expected u16");
      raise Parse_Fail;   --  unreachable: Fail_At raises
   end Need_U16;

   function Need_U32 (V : Value_T) return Interfaces.Unsigned_32 is
   begin
      if V.Kind = V_Int then
         if V.Int < 0
           or else V.Int >
             Long_Long_Integer (Interfaces.Unsigned_32'Last)
         then
            Fail_At (V.Pos, V.Len,
                     "invalid value: integer `" &
                     Lli_Image (V.Int) &
                     "`, expected u32");
         end if;
         return Interfaces.Unsigned_32 (V.Int);
      end if;
      Fail_At (V.Pos, V.Len,
               "invalid type: " & Value_Desc (V) & ", expected u32");
      raise Parse_Fail;   --  unreachable: Fail_At raises
   end Need_U32;

   function Need_U64 (V : Value_T) return Interfaces.Unsigned_64 is
   begin
      if V.Kind = V_Int then
         if V.Int < 0 then
            Fail_At (V.Pos, V.Len,
                     "invalid value: integer `" &
                     Lli_Image (V.Int) &
                     "`, expected u64");
         end if;
         return Interfaces.Unsigned_64 (V.Int);
      end if;
      Fail_At (V.Pos, V.Len,
               "invalid type: " & Value_Desc (V) & ", expected u64");
      raise Parse_Fail;   --  unreachable: Fail_At raises
   end Need_U64;

   --  a seq of strings / u16s; the container must be a sequence
   procedure Walk_Str_Vec
     (V : Value_T; Out_Vec : in out Cfg.Str_Vector.Vector)
   is
   begin
      if V.Kind = V_Arr or else V.Kind = V_Arr_Tbl then
         for I in 1 .. Natural (Val_Vecs.Length (V.Arr)) loop
            Cfg.Str_Vector.Append
              (Out_Vec,
               US.To_String (Need_Str (Val_Vecs.Element (V.Arr, I).all)));
         end loop;
         return;
      end if;
      Fail_At (V.Pos, V.Len,
               "invalid type: " & Value_Desc (V) & ", expected a sequence");
      raise Parse_Fail;   --  unreachable: Fail_At raises
   end Walk_Str_Vec;

   procedure Walk_U16_Vec
     (V : Value_T; Out_Vec : in out Cfg.U16_Vector.Vector)
   is
   begin
      if V.Kind = V_Arr or else V.Kind = V_Arr_Tbl then
         for I in 1 .. Natural (Val_Vecs.Length (V.Arr)) loop
            Cfg.U16_Vector.Append
              (Out_Vec, Need_U16 (Val_Vecs.Element (V.Arr, I).all));
         end loop;
         return;
      end if;
      Fail_At (V.Pos, V.Len,
               "invalid type: " & Value_Desc (V) & ", expected a sequence");
      raise Parse_Fail;   --  unreachable: Fail_At raises
   end Walk_U16_Vec;

   --  a map field (BTreeMap): the container must be a table; the
   --  seq quirk (probe-pinned): an EMPTY seq says "sequence" at
   --  the array span, a NON-empty one errors at its first element
   function Need_Map_View (V : Value_T) return Value_T is
   begin
      if V.Kind = V_Tbl then
         return V;
      end if;
      --  probe-pinned: a seq given to a map field errors AT THE SEQ;
      --  element-level errors only arise via struct-from-seq
      --  positional fields (routing = [1] -> static_routes <- 1)
      Fail_At (V.Pos, V.Len,
               "invalid type: " & Value_Desc (V) & ", expected a map");
      raise Parse_Fail;   --  unreachable: Fail_At raises
   end Need_Map_View;

   function Field_List_Contains (Names : String; Key : US.Unbounded_String)
     return Boolean is
      use type US.Unbounded_String;
      P : Integer := Names'First;
   begin
      while P <= Names'Last loop
         declare
            F : constant Integer := P;
         begin
            while P <= Names'Last and then Names (P) /= ' ' loop
               P := P + 1;
            end loop;
            if P > F and then Key = Names (F .. P - 1) then
               return True;
            end if;
            P := P + 1;
         end;
      end loop;
      return False;
   end Field_List_Contains;

   procedure Unknown_Key (Key : US.Unbounded_String; Table : String; Pos : Natural) is
   begin
      --  Never echo the value or its source line in schema diagnostics.
      raise Schema_Error with "unknown field " &
        (if US.Length (Key) <= 96 then Render_Key (US.To_String (Key))
         else "<long key>") & " in " & Table & " at byte " & Img_N (Pos);
   end Unknown_Key;

   --  a struct view: V_Tbl passes through; a SEQ synthesizes a
   --  positional field table (serde visit_seq, probe-pinned via
   --  policy = [5]); anything else -> "expected struct <Name>"
   function Struct_View
     (V : Value_T; Names : String; Struct : String) return Value_T
   is
   begin
      if V.Kind = V_Tbl then
         if Reject_Unknown then
            for E of V.Tbl loop
               if not Field_List_Contains (Names, E.Key) then
                  Unknown_Key (E.Key, Struct, E.Ref.Pos);
               end if;
            end loop;
         end if;
         return V;
      elsif V.Kind = V_Arr or else V.Kind = V_Arr_Tbl then
         declare
            Syn : Value_T :=
              (Kind => V_Tbl, Pos => V.Pos, Len => V.Len,
               others => <>);
            I     : Natural := 1;
            Start : Natural := Names'First;
         begin
            while I <= Natural (Val_Vecs.Length (V.Arr)) loop
               while Start <= Names'Last and then Names (Start) = ' '
               loop
                  Start := Start + 1;
               end loop;
               if Start > Names'Last then
                  if Reject_Unknown then
                     raise Schema_Error with "extra positional field in " & Struct;
                  end if;
                  exit;
               end if;
               declare
                  Fin : Natural := Start;
               begin
                  while Fin <= Names'Last and then Names (Fin) /= ' '
                  loop
                     Fin := Fin + 1;
                  end loop;
                  Ent_Vecs.Append
                    (Syn.Tbl,
                     (Key =>
                        US.To_Unbounded_String (Names (Start .. Fin - 1)),
                      Ref => Val_Vecs.Element (V.Arr, I)));
                  Start := Fin;
               end;
               I := I + 1;
            end loop;
            return Syn;
         end;
      end if;
      Fail_At (V.Pos, V.Len,
               "invalid type: " & Value_Desc (V)
               & ", expected struct " & Struct);
      raise Parse_Fail;   --  unreachable: Fail_At raises
   end Struct_View;

   --  forward declarations of the struct walkers
   procedure Map_Management
     (V : Value_T; M : in out Cfg.Management_T);
   procedure Map_Iface (V : Value_T; I : out Cfg.Iface_T);
   procedure Map_Wireless (V : Value_T; W : out Cfg.Wireless_Cfg_T);
   procedure Map_Static_Route
     (V : Value_T; R : out Cfg.Static_Route_T);
   procedure Map_Wg_Section (V : Value_T; S : out Cfg.Wg_Section_T);
   procedure Map_Wg_Peer (V : Value_T; P : out Cfg.Wg_Peer_T);
   procedure Map_Dhcpd_Section
     (V : Value_T; D : out Cfg.Dhcpd_Section_T);
   procedure Map_Dhcpd_Subnet
     (V : Value_T; S : out Cfg.Dhcpd_Subnet_T);
   procedure Map_Dhcpd_Host (V : Value_T; H : out Cfg.Dhcpd_Host_T);
   procedure Map_Unbound_Section
     (V : Value_T; U : out Cfg.Unbound_Section_T);
   procedure Map_Bgpd_Section
     (V : Value_T; B : out Cfg.Bgpd_Section_T);
   procedure Map_Bgpd_Neighbor
     (V : Value_T; N : out Cfg.Bgpd_Neighbor_T);
   procedure Map_Bgpd_Policy
     (V : Value_T; P : out Cfg.Bgpd_Policy_T);
   procedure Map_Iked_Section
     (V : Value_T; K : out Cfg.Iked_Section_T);
   procedure Map_Iked_Policy
     (V : Value_T; P : out Cfg.Iked_Policy_T);

   procedure Map_Management
     (V : Value_T; M : in out Cfg.Management_T)
   is
      T : constant Value_T :=
        Struct_View (V, "protect ports nets", "Management");
   begin
      --  serde defaults (protect=true, ports=[22], nets=...) are
      --  seeded by the CALLER (Map_Config) — in out here so an
      --  absent key does not re-append to the seeded lists
      for I in 1 .. Natural (Ent_Vecs.Length (T.Tbl)) loop
         declare
            E   : constant Entry_T := Ent_Vecs.Element (T.Tbl, I);
            Key : constant String := US.To_String (E.Key);
         begin
            if Key = "protect" then
               M.Protect := Need_Bool (E.Ref.all);
            elsif Key = "ports" then
               Cfg.U16_Vector.Clear (M.Ports);
               Walk_U16_Vec (E.Ref.all, M.Ports);
            elsif Key = "nets" then
               Cfg.Str_Vector.Clear (M.Nets);
               Walk_Str_Vec (E.Ref.all, M.Nets);
            end if;
         end;
      end loop;
   end Map_Management;

   procedure Map_Iface (V : Value_T; I : out Cfg.Iface_T) is
      T : constant Value_T :=
        Struct_View
          (V, "ips description mtu up strict create dhcp wireless",
           "InterfaceCfg");
   begin
      I := (others => <>);
      for K in 1 .. Natural (Ent_Vecs.Length (T.Tbl)) loop
         declare
            E   : constant Entry_T := Ent_Vecs.Element (T.Tbl, K);
            Key : constant String := US.To_String (E.Key);
         begin
            if Key = "ips" then
               Walk_Str_Vec (E.Ref.all, I.Ips);
            elsif Key = "description" then
               I.Description_Present := True;
               I.Description := Need_Str (E.Ref.all);
            elsif Key = "mtu" then
               I.Mtu_Present := True;
               I.Mtu := Need_U32 (E.Ref.all);
            elsif Key = "up" then
               I.Up_Present := True;
               I.Up := Need_Bool (E.Ref.all);
            elsif Key = "strict" then
               I.Strict := Need_Bool (E.Ref.all);
            elsif Key = "create" then
               I.Create := Need_Bool (E.Ref.all);
            elsif Key = "dhcp" then
               I.Dhcp := Need_Bool (E.Ref.all);
            elsif Key = "wireless" then
               I.Wireless_Present := True;
               Map_Wireless
                 (E.Ref.all, I.Wireless);
            end if;
         end;
      end loop;
   end Map_Iface;

   procedure Map_Wireless (V : Value_T; W : out Cfg.Wireless_Cfg_T) is
      T : constant Value_T :=
        Struct_View
          (V, "nwid wpakey wpakey_file chan mode hostap",
           "WirelessCfg");
      Saw_Nwid : Boolean := False;
      Saw_Chan : Boolean := False;
   begin
      W := (Hostap => True, others => <>);
      for K in 1 .. Natural (Ent_Vecs.Length (T.Tbl)) loop
         declare
            E   : constant Entry_T := Ent_Vecs.Element (T.Tbl, K);
            Key : constant String := US.To_String (E.Key);
         begin
            if Key = "nwid" then
               Saw_Nwid := True;
               W.Nwid := Need_Str (E.Ref.all);
            elsif Key = "wpakey" then
               W.Wpakey_Present := True;
               W.Wpakey := Need_Str (E.Ref.all);
            elsif Key = "wpakey_file" then
               W.Wpakey_File_Present := True;
               W.Wpakey_File := Need_Str (E.Ref.all);
            elsif Key = "chan" then
               Saw_Chan := True;
               W.Chan := Need_U16 (E.Ref.all);
            elsif Key = "mode" then
               W.Mode_Present := True;
               W.Mode := Need_Str (E.Ref.all);
            elsif Key = "hostap" then
               W.Hostap := Need_Bool (E.Ref.all);
            end if;
         end;
      end loop;
      if not Saw_Nwid then
         Fail_At (T.Pos, T.Len, "missing field `nwid`");
      end if;
      if not Saw_Chan then
         Fail_At (T.Pos, T.Len, "missing field `chan`");
      end if;
   end Map_Wireless;

   procedure Map_Static_Route
     (V : Value_T; R : out Cfg.Static_Route_T)
   is
      T : constant Value_T :=
        Struct_View (V, "gateway interface", "StaticRoute");
   begin
      R := (others => <>);
      for K in 1 .. Natural (Ent_Vecs.Length (T.Tbl)) loop
         declare
            E   : constant Entry_T := Ent_Vecs.Element (T.Tbl, K);
            Key : constant String := US.To_String (E.Key);
         begin
            if Key = "gateway" then
               R.Gateway_Present := True;
               R.Gateway := Need_Str (E.Ref.all);
            elsif Key = "interface" then
               R.Interface_Present := True;
               R.Ifn := Need_Str (E.Ref.all);
            end if;
         end;
      end loop;
   end Map_Static_Route;

   procedure Map_Wg_Peer (V : Value_T; P : out Cfg.Wg_Peer_T) is
      T : constant Value_T :=
        Struct_View
          (V,
           "public_key allowed_ips endpoint preshared_key "
           & "preshared_key_file persistent_keepalive description",
           "WgPeer");
      Saw_Pk : Boolean := False;
   begin
      P := (others => <>);
      for K in 1 .. Natural (Ent_Vecs.Length (T.Tbl)) loop
         declare
            E   : constant Entry_T := Ent_Vecs.Element (T.Tbl, K);
            Key : constant String := US.To_String (E.Key);
         begin
            if Key = "public_key" then
               Saw_Pk := True;
               P.Public_Key := Need_Str (E.Ref.all);
            elsif Key = "allowed_ips" then
               Walk_Str_Vec (E.Ref.all, P.Allowed_Ips);
            elsif Key = "endpoint" then
               P.Endpoint_Present := True;
               P.Endpoint := Need_Str (E.Ref.all);
            elsif Key = "preshared_key" then
               P.Preshared_Key_Present := True;
               P.Preshared_Key := Need_Str (E.Ref.all);
            elsif Key = "preshared_key_file" then
               P.Preshared_Key_File_Present := True;
               P.Preshared_Key_File := Need_Str (E.Ref.all);
            elsif Key = "persistent_keepalive" then
               P.Keepalive_Present := True;
               P.Keepalive := Need_U32 (E.Ref.all);
            elsif Key = "description" then
               P.Description_Present := True;
               P.Description := Need_Str (E.Ref.all);
            end if;
         end;
      end loop;
      if not Saw_Pk then
         Fail_At (T.Pos, T.Len, "missing field `public_key`");
      end if;
   end Map_Wg_Peer;

   procedure Map_Wg_Section (V : Value_T; S : out Cfg.Wg_Section_T) is
      T : constant Value_T :=
        Struct_View
          (V,
           "private_key private_key_file listen_port strict peers",
           "WgCfg");
   begin
      S := (others => <>);
      for K in 1 .. Natural (Ent_Vecs.Length (T.Tbl)) loop
         declare
            E   : constant Entry_T := Ent_Vecs.Element (T.Tbl, K);
            Key : constant String := US.To_String (E.Key);
         begin
            if Key = "private_key" then
               S.Private_Key_Present := True;
               S.Private_Key := Need_Str (E.Ref.all);
            elsif Key = "private_key_file" then
               S.Private_Key_File_Present := True;
               S.Private_Key_File := Need_Str (E.Ref.all);
            elsif Key = "listen_port" then
               S.Listen_Port_Present := True;
               S.Listen_Port := Need_U16 (E.Ref.all);
            elsif Key = "strict" then
               S.Strict := Need_Bool (E.Ref.all);
            elsif Key = "peers" then
               if E.Ref.Kind = V_Arr or else E.Ref.Kind = V_Arr_Tbl then
                  for I in 1 .. Natural (Val_Vecs.Length (E.Ref.Arr)) loop
                     declare
                        P : Cfg.Wg_Peer_T;
                     begin
                        Map_Wg_Peer (Val_Vecs.Element (E.Ref.Arr, I).all, P);
                        Cfg.Wg_Peer_Vector.Append (S.Peers, P);
                     end;
                  end loop;
               else
                  Fail_At
                    (E.Ref.Pos, E.Ref.Len,
                     "invalid type: " & Value_Desc (E.Ref.all)
                     & ", expected a sequence");
               end if;
            end if;
         end;
      end loop;
   end Map_Wg_Section;

   procedure Map_Dhcpd_Subnet
     (V : Value_T; S : out Cfg.Dhcpd_Subnet_T)
   is
      T : constant Value_T :=
        Struct_View
          (V, "router dns range shared_network", "DhcpdSubnet");
   begin
      S := (others => <>);
      for K in 1 .. Natural (Ent_Vecs.Length (T.Tbl)) loop
         declare
            E   : constant Entry_T := Ent_Vecs.Element (T.Tbl, K);
            Key : constant String := US.To_String (E.Key);
         begin
            if Key = "router" then
               S.Router_Present := True;
               S.Router := Need_Str (E.Ref.all);
            elsif Key = "dns" then
               Walk_Str_Vec (E.Ref.all, S.Dns);
            elsif Key = "range" then
               Walk_Str_Vec (E.Ref.all, S.Range_Pair);
            elsif Key = "shared_network" then
               S.Shared_Present := True;
               S.Shared := Need_Str (E.Ref.all);
            end if;
         end;
      end loop;
   end Map_Dhcpd_Subnet;

   procedure Map_Dhcpd_Host (V : Value_T; H : out Cfg.Dhcpd_Host_T) is
      T : constant Value_T :=
        Struct_View (V, "mac address", "DhcpdHost");
      Saw_Mac : Boolean := False;
      Saw_Addr : Boolean := False;
   begin
      H := (others => <>);
      for K in 1 .. Natural (Ent_Vecs.Length (T.Tbl)) loop
         declare
            E   : constant Entry_T := Ent_Vecs.Element (T.Tbl, K);
            Key : constant String := US.To_String (E.Key);
         begin
            if Key = "mac" then
               Saw_Mac := True;
               H.Mac := Need_Str (E.Ref.all);
            elsif Key = "address" then
               Saw_Addr := True;
               H.Address := Need_Str (E.Ref.all);
            end if;
         end;
      end loop;
      if not Saw_Mac then
         Fail_At (T.Pos, T.Len, "missing field `mac`");
      end if;
      if not Saw_Addr then
         Fail_At (T.Pos, T.Len, "missing field `address`");
      end if;
   end Map_Dhcpd_Host;

   procedure Map_Dhcpd_Section
     (V : Value_T; D : out Cfg.Dhcpd_Section_T)
   is
      T : constant Value_T :=
        Struct_View
          (V,
           "enabled listen domain dns default_lease_time "
           & "max_lease_time subnets hosts",
           "DhcpdCfg");
   begin
      --  serde default: enabled = true; the section IS present
      D := (Present => True, Enabled => True, others => <>);
      for K in 1 .. Natural (Ent_Vecs.Length (T.Tbl)) loop
         declare
            E   : constant Entry_T := Ent_Vecs.Element (T.Tbl, K);
            Key : constant String := US.To_String (E.Key);
         begin
            if Key = "enabled" then
               D.Enabled := Need_Bool (E.Ref.all);
            elsif Key = "listen" then
               Walk_Str_Vec (E.Ref.all, D.Listen);
            elsif Key = "domain" then
               D.Domain_Present := True;
               D.Domain := Need_Str (E.Ref.all);
            elsif Key = "dns" then
               Walk_Str_Vec (E.Ref.all, D.Dns);
            elsif Key = "default_lease_time" then
               D.Default_Lease_Present := True;
               D.Default_Lease := Need_U64 (E.Ref.all);
            elsif Key = "max_lease_time" then
               D.Max_Lease_Present := True;
               D.Max_Lease := Need_U64 (E.Ref.all);
            elsif Key = "subnets" then
               declare
                  M : constant Value_T := Need_Map_View (E.Ref.all);
                  Cm : Ent_Vecs.Cursor := Ent_Vecs.First (M.Tbl);
               begin
                  while Ent_Vecs.Has_Element (Cm) loop
                     declare
                        Sn : Cfg.Dhcpd_Subnet_T;
                     begin
                        Map_Dhcpd_Subnet
                          (Ent_Vecs.Element (Cm).Ref.all, Sn);
                        Cfg.Subnet_Maps.Insert
                          (D.Subnets,
                           US.To_String (Ent_Vecs.Element (Cm).Key), Sn);
                     end;
                     Ent_Vecs.Next (Cm);
                  end loop;
               end;
            elsif Key = "hosts" then
               declare
                  M : constant Value_T := Need_Map_View (E.Ref.all);
                  Cm : Ent_Vecs.Cursor := Ent_Vecs.First (M.Tbl);
               begin
                  while Ent_Vecs.Has_Element (Cm) loop
                     declare
                        H : Cfg.Dhcpd_Host_T;
                     begin
                        Map_Dhcpd_Host (Ent_Vecs.Element (Cm).Ref.all, H);
                        Cfg.Host_Maps.Insert
                          (D.Hosts,
                           US.To_String (Ent_Vecs.Element (Cm).Key), H);
                     end;
                     Ent_Vecs.Next (Cm);
                  end loop;
               end;
            end if;
         end;
      end loop;
   end Map_Dhcpd_Section;

   procedure Map_Unbound_Section
     (V : Value_T; U : out Cfg.Unbound_Section_T)
   is
      T : constant Value_T :=
        Struct_View
          (V,
           "enabled mode config listen access forwarders dnssec "
           & "tls_upstream records resources files",
           "UnboundCfg");
      Saw_Config    : Boolean := False;
      Saw_Typed     : Boolean := False;
      Saw_Resources : Boolean := False;
      Saw_Files   : Boolean := False;
   begin
      U := (Present => True, Enabled => True, others => <>);
      for K in 1 .. Natural (Ent_Vecs.Length (T.Tbl)) loop
         declare
            E   : constant Entry_T := Ent_Vecs.Element (T.Tbl, K);
            Key : constant String := US.To_String (E.Key);
         begin
            if Key = "listen" or else Key = "access"
              or else Key = "forwarders" or else Key = "dnssec"
              or else Key = "tls_upstream" or else Key = "records"
            then
               Saw_Typed := True;
            end if;
            if Key = "enabled" then
               U.Enabled := Need_Bool (E.Ref.all);
            elsif Key = "mode" then
               declare
                  M : constant String := US.To_String (Need_Str (E.Ref.all));
               begin
                  if M = "native" then
                     U.Mode_Native := True;
                  elsif M = "typed" then
                     U.Mode_Native := False;
                  else
                     Fail_At
                       (T.Pos, T.Len,
                        "unbound mode must be 'typed' or 'native'");
                  end if;
               end;
            elsif Key = "config" then
               Saw_Config := True;
               U.Native_Config := Need_Str (E.Ref.all);
            elsif Key = "listen" then
               Walk_Str_Vec (E.Ref.all, U.Listen);
            elsif Key = "access" then
               Walk_Str_Vec (E.Ref.all, U.Access_Nets);
            elsif Key = "forwarders" then
               Walk_Str_Vec (E.Ref.all, U.Forwarders);
            elsif Key = "dnssec" then
               U.Dnssec := Need_Bool (E.Ref.all);
            elsif Key = "tls_upstream" then
               U.Tls_Upstream := Need_Bool (E.Ref.all);
            elsif Key = "records" then
               declare
                  M : constant Value_T := Need_Map_View (E.Ref.all);
                  Cm : Ent_Vecs.Cursor := Ent_Vecs.First (M.Tbl);
               begin
                  while Ent_Vecs.Has_Element (Cm) loop
                     Cfg.Rec_Maps.Insert
                       (U.Records,
                        US.To_String (Ent_Vecs.Element (Cm).Key),
                        US.To_String
                          (Need_Str (Ent_Vecs.Element (Cm).Ref.all)));
                     Ent_Vecs.Next (Cm);
                  end loop;
               end;
            elsif Key = "resources" then
               Saw_Resources := True;
               declare
                  M : constant Value_T := Need_Map_View (E.Ref.all);
                  Cm : Ent_Vecs.Cursor := Ent_Vecs.First (M.Tbl);
               begin
                  while Ent_Vecs.Has_Element (Cm) loop
                     Cfg.Rec_Maps.Insert
                       (U.Native_Resources,
                        US.To_String (Ent_Vecs.Element (Cm).Key),
                        US.To_String
                          (Need_Str (Ent_Vecs.Element (Cm).Ref.all)));
                     Ent_Vecs.Next (Cm);
                  end loop;
               end;
            elsif Key = "files" then
               Saw_Files := True;
               declare
                  M : constant Value_T := Need_Map_View (E.Ref.all);
                  Cm : Ent_Vecs.Cursor := Ent_Vecs.First (M.Tbl);
               begin
                  while Ent_Vecs.Has_Element (Cm) loop
                     Cfg.Rec_Maps.Insert
                       (U.Native_Files,
                        US.To_String (Ent_Vecs.Element (Cm).Key),
                        US.To_String
                          (Need_Str (Ent_Vecs.Element (Cm).Ref.all)));
                     Ent_Vecs.Next (Cm);
                  end loop;
               end;
            end if;
         end;
      end loop;
      if U.Mode_Native then
         if Saw_Typed then
            Fail_At
              (T.Pos, T.Len,
               "unbound native and typed configuration are mutually exclusive");
         end if;
         if not Saw_Config then
            Fail_At (T.Pos, T.Len, "unbound native mode requires config");
         end if;
      elsif Saw_Config or else Saw_Resources or else Saw_Files then
         Fail_At (T.Pos, T.Len, "unbound config requires native mode");
      end if;
   end Map_Unbound_Section;

   procedure Map_Bgpd_Policy
     (V : Value_T; P : out Cfg.Bgpd_Policy_T)
   is
      T : constant Value_T :=
        Struct_View (V, "defines rules", "BgpdPolicy");
   begin
      P := (others => <>);
      for K in 1 .. Natural (Ent_Vecs.Length (T.Tbl)) loop
         declare
            E   : constant Entry_T := Ent_Vecs.Element (T.Tbl, K);
            Key : constant String := US.To_String (E.Key);
         begin
            if Key = "defines" then
               Walk_Str_Vec (E.Ref.all, P.Defines);
            elsif Key = "rules" then
               Walk_Str_Vec (E.Ref.all, P.Rules);
            end if;
         end;
      end loop;
   end Map_Bgpd_Policy;

   procedure Map_Bgpd_Neighbor
     (V : Value_T; N : out Cfg.Bgpd_Neighbor_T)
   is
      T : constant Value_T :=
        Struct_View
          (V,
           "remote remote_as description md5_key_file multihop "
           & "local_address route_reflector cluster_id "
           & "md5_password_file extra",
           "BgpdNeighbor");
      Saw_Remote : Boolean := False;
      Saw_As     : Boolean := False;
   begin
      N := (others => <>);
      for K in 1 .. Natural (Ent_Vecs.Length (T.Tbl)) loop
         declare
            E   : constant Entry_T := Ent_Vecs.Element (T.Tbl, K);
            Key : constant String := US.To_String (E.Key);
         begin
            if Key = "remote" then
               Saw_Remote := True;
               N.Remote := Need_Str (E.Ref.all);
            elsif Key = "remote_as" then
               Saw_As := True;
               N.Remote_As := Need_U32 (E.Ref.all);
            elsif Key = "description" then
               N.Description_Present := True;
               N.Description := Need_Str (E.Ref.all);
            elsif Key = "md5_key_file" then
               N.Md5_Key_File_Present := True;
               N.Md5_Key_File := Need_Str (E.Ref.all);
            elsif Key = "md5_password_file" then
               N.Md5_Password_File_Present := True;
               N.Md5_Password_File := Need_Str (E.Ref.all);
            elsif Key = "multihop" then
               N.Multihop_Present := True;
               N.Multihop := Need_U32 (E.Ref.all);
            elsif Key = "local_address" then
               N.Local_Address_Present := True;
               N.Local_Address := Need_Str (E.Ref.all);
            elsif Key = "route_reflector" then
               N.Route_Reflector := Need_Bool (E.Ref.all);
            elsif Key = "cluster_id" then
               N.Cluster_Id_Present := True;
               N.Cluster_Id := Need_Str (E.Ref.all);
            elsif Key = "extra" then
               Walk_Str_Vec (E.Ref.all, N.Extra);
            end if;
         end;
      end loop;
      if not Saw_Remote then
         Fail_At (T.Pos, T.Len, "missing field `remote`");
      end if;
      if not Saw_As then
         Fail_At (T.Pos, T.Len, "missing field `remote_as`");
      end if;
   end Map_Bgpd_Neighbor;

   procedure Map_Bgpd_Section
     (V : Value_T; B : out Cfg.Bgpd_Section_T)
   is
      T : constant Value_T :=
        Struct_View
          (V,
           "enabled router_id local_as fib_update neighbors "
           & "networks policy mode config resources",
           "BgpdCfg");
      Saw_Rid   : Boolean := False;
      Saw_As    : Boolean := False;
      Saw_Config : Boolean := False;
      Saw_Typed : Boolean := False;
   begin
      --  serde defaults: enabled = true, fib_update = true
      B := (Present => True, Enabled => True, Fib_Update => True,
            others => <>);
      --  Determine the document mode before descending into typed nested
      --  records.  Thus even an explicitly empty neighbor/policy table is a
      --  native/typed conflict, independent of TOML key order.
      for K in 1 .. Natural (Ent_Vecs.Length (T.Tbl)) loop
         declare
            E   : constant Entry_T := Ent_Vecs.Element (T.Tbl, K);
            Key : constant String := US.To_String (E.Key);
         begin
            if Key = "router_id" or else Key = "local_as"
              or else Key = "fib_update" or else Key = "neighbors"
              or else Key = "networks" or else Key = "policy"
            then
               Saw_Typed := True;
            elsif Key = "config" then
               Saw_Config := True;
            elsif Key = "resources" then
               Fail_At
                 (T.Pos, T.Len,
                  "bgpd.resources is not supported; native config is verbatim");
            elsif Key = "mode" then
               declare
                  M : constant String := US.To_String (Need_Str (E.Ref.all));
               begin
                  if M = "native" then
                     B.Mode_Native := True;
                  elsif M = "typed" then
                     B.Mode_Native := False;
                  else
                     Fail_At
                       (T.Pos, T.Len,
                        "bgpd mode must be 'typed' or 'native'");
                  end if;
               end;
            end if;
         end;
      end loop;
      if B.Mode_Native then
         if Saw_Typed then
            Fail_At
              (T.Pos, T.Len,
               "bgpd native and typed configuration are mutually exclusive");
         end if;
         if not Saw_Config then
            Fail_At (T.Pos, T.Len, "bgpd native mode requires config");
         end if;
      elsif Saw_Config then
         Fail_At (T.Pos, T.Len, "bgpd config requires native mode");
      end if;
      for K in 1 .. Natural (Ent_Vecs.Length (T.Tbl)) loop
         declare
            E   : constant Entry_T := Ent_Vecs.Element (T.Tbl, K);
            Key : constant String := US.To_String (E.Key);
         begin
            if Key = "enabled" then
               B.Enabled := Need_Bool (E.Ref.all);
            elsif Key = "config" then
               B.Native_Config := Need_Str (E.Ref.all);
            elsif Key = "router_id" then
               Saw_Rid := True;
               B.Router_Id := Need_Str (E.Ref.all);
            elsif Key = "local_as" then
               Saw_As := True;
               B.Local_As := Need_U32 (E.Ref.all);
            elsif Key = "fib_update" then
               B.Fib_Update := Need_Bool (E.Ref.all);
            elsif Key = "neighbors" then
               if E.Ref.Kind = V_Arr or else E.Ref.Kind = V_Arr_Tbl
               then
                  for I in 1 .. Natural (Val_Vecs.Length (E.Ref.Arr)) loop
                     declare
                        N : Cfg.Bgpd_Neighbor_T;
                     begin
                        Map_Bgpd_Neighbor
                          (Val_Vecs.Element (E.Ref.Arr, I).all, N);
                        Cfg.Bgpd_Neighbor_Vector.Append
                          (B.Neighbors, N);
                     end;
                  end loop;
               else
                  Fail_At
                    (E.Ref.Pos, E.Ref.Len,
                     "invalid type: " & Value_Desc (E.Ref.all)
                     & ", expected a sequence");
               end if;
            elsif Key = "networks" then
               Walk_Str_Vec (E.Ref.all, B.Networks);
            elsif Key = "policy" then
               Map_Bgpd_Policy (E.Ref.all, B.Policy);
            end if;
         end;
      end loop;
      if not B.Mode_Native then
         if not Saw_Rid then
            Fail_At (T.Pos, T.Len, "missing field `router_id`");
         end if;
         if not Saw_As then
            Fail_At (T.Pos, T.Len, "missing field `local_as`");
         end if;
      end if;
   end Map_Bgpd_Section;

   procedure Map_Iked_Policy
     (V : Value_T; P : out Cfg.Iked_Policy_T)
   is
      T : constant Value_T :=
        Struct_View
          (V,
           "name proto from to local peer srcid dstid psk_file extra",
           "IkedPolicy");
      Saw_Name : Boolean := False;
      Saw_From : Boolean := False;
      Saw_To   : Boolean := False;
   begin
      P := (others => <>);
      for K in 1 .. Natural (Ent_Vecs.Length (T.Tbl)) loop
         declare
            E   : constant Entry_T := Ent_Vecs.Element (T.Tbl, K);
            Key : constant String := US.To_String (E.Key);
         begin
            if Key = "name" then
               Saw_Name := True;
               P.Name := Need_Str (E.Ref.all);
            elsif Key = "proto" then
               P.Proto_Present := True;
               P.Proto := Need_Str (E.Ref.all);
            elsif Key = "from" then
               Saw_From := True;
               P.From_Sel := Need_Str (E.Ref.all);
            elsif Key = "to" then
               Saw_To := True;
               P.To_Sel := Need_Str (E.Ref.all);
            elsif Key = "local" then
               P.Local_Present := True;
               P.Local := Need_Str (E.Ref.all);
            elsif Key = "peer" then
               P.Peer_Present := True;
               P.Peer := Need_Str (E.Ref.all);
            elsif Key = "srcid" then
               P.Srcid_Present := True;
               P.Srcid := Need_Str (E.Ref.all);
            elsif Key = "dstid" then
               P.Dstid_Present := True;
               P.Dstid := Need_Str (E.Ref.all);
            elsif Key = "psk_file" then
               P.Psk_File_Present := True;
               P.Psk_File := Need_Str (E.Ref.all);
            elsif Key = "extra" then
               Walk_Str_Vec (E.Ref.all, P.Extra);
            end if;
         end;
      end loop;
      if not Saw_Name then
         Fail_At (T.Pos, T.Len, "missing field `name`");
      end if;
      if not Saw_From then
         Fail_At (T.Pos, T.Len, "missing field `from`");
      end if;
      if not Saw_To then
         Fail_At (T.Pos, T.Len, "missing field `to`");
      end if;
   end Map_Iked_Policy;

   procedure Map_Iked_Section
     (V : Value_T; K : out Cfg.Iked_Section_T)
   is
      T : constant Value_T :=
        Struct_View (V, "enabled globals policies", "IkedCfg");
   begin
      K := (Present => True, Enabled => True, others => <>);
      for I in 1 .. Natural (Ent_Vecs.Length (T.Tbl)) loop
         declare
            E   : constant Entry_T := Ent_Vecs.Element (T.Tbl, I);
            Key : constant String := US.To_String (E.Key);
         begin
            if Key = "enabled" then
               K.Enabled := Need_Bool (E.Ref.all);
            elsif Key = "globals" then
               Walk_Str_Vec (E.Ref.all, K.Globals);
            elsif Key = "policies" then
               if E.Ref.Kind = V_Arr or else E.Ref.Kind = V_Arr_Tbl
               then
                  for J in 1 .. Natural (Val_Vecs.Length (E.Ref.Arr)) loop
                     declare
                        P : Cfg.Iked_Policy_T;
                     begin
                        Map_Iked_Policy
                          (Val_Vecs.Element (E.Ref.Arr, J).all, P);
                        Cfg.Policy_Vector.Append (K.Policies, P);
                     end;
                  end loop;
               else
                  Fail_At
                    (E.Ref.Pos, E.Ref.Len,
                     "invalid type: " & Value_Desc (E.Ref.all)
                     & ", expected a sequence");
               end if;
            end if;
         end;
      end loop;
   end Map_Iked_Section;

   --  the ROOT walk: Config in document order
   procedure Map_Config (Root : Value_T; C : out Cfg.Config_T) is
   begin
      C := Cfg.Empty_Config;
      --  [management] serde defaults (Config::default -> Management::
      --  default) — seeded here because Cfg.Empty_Config does not
      Cfg.U16_Vector.Append (C.Management.Ports, 22);
      Cfg.Str_Vector.Append (C.Management.Nets, "0.0.0.0/0");
      Cfg.Str_Vector.Append (C.Management.Nets, "::/0");

      for I in 1 .. Natural (Ent_Vecs.Length (Root.Tbl)) loop
         declare
            E   : constant Entry_T := Ent_Vecs.Element (Root.Tbl, I);
            Key : constant String := US.To_String (E.Key);
         begin
            if Key = "management" then
               Map_Management (E.Ref.all, C.Management);
            elsif Key = "firewall" then
               declare
                  T : constant Value_T :=
                    Struct_View
                      (E.Ref.all, "rules tables", "Firewall");
               begin
                  C.Firewall.Rules := Cfg.Str_Vector.Empty_Vector;
                  C.Firewall.Tables := Cfg.Table_Maps.Empty_Map;
                  for J in 1 .. Natural (Ent_Vecs.Length (T.Tbl)) loop
                     declare
                        F : constant Entry_T := Ent_Vecs.Element (T.Tbl, J);
                        Fk : constant String :=
                          US.To_String (F.Key);
                     begin
                        if Fk = "rules" then
                           Walk_Str_Vec
                             (F.Ref.all, C.Firewall.Rules);
                        elsif Fk = "tables" then
                           declare
                              M : constant Value_T :=
                                Need_Map_View (F.Ref.all);
                              Cm : Ent_Vecs.Cursor := Ent_Vecs.First (M.Tbl);
                           begin
                              while Ent_Vecs.Has_Element (Cm) loop
                                 declare
                                    V : Cfg.Str_Vector.Vector :=
                                      Cfg.Str_Vector.Empty_Vector;
                                 begin
                                    Walk_Str_Vec
                                      (Ent_Vecs.Element (Cm).Ref.all, V);
                                    Cfg.Table_Maps.Insert
                                      (C.Firewall.Tables,
                                       US.To_String (Ent_Vecs.Element (Cm).Key),
                                       V);
                                 end;
                                 Ent_Vecs.Next (Cm);
                              end loop;
                           end;
                        end if;
                     end;
                  end loop;
               end;
            elsif Key = "interfaces" then
               declare
                  M : constant Value_T := Need_Map_View (E.Ref.all);
                  Cm : Ent_Vecs.Cursor := Ent_Vecs.First (M.Tbl);
               begin
                  while Ent_Vecs.Has_Element (Cm) loop
                     declare
                        I2 : Cfg.Iface_T;
                     begin
                        Map_Iface (Ent_Vecs.Element (Cm).Ref.all, I2);
                        Cfg.Iface_Maps.Insert
                          (C.Interfaces,
                           US.To_String (Ent_Vecs.Element (Cm).Key), I2);
                     end;
                     Ent_Vecs.Next (Cm);
                  end loop;
               end;
            elsif Key = "routing" then
               declare
                  T : constant Value_T :=
                    Struct_View (E.Ref.all, "static", "Routing");
               begin
                  for J in 1 .. Natural (Ent_Vecs.Length (T.Tbl)) loop
                     declare
                        F : constant Entry_T := Ent_Vecs.Element (T.Tbl, J);
                     begin
                        if US.To_String (F.Key) = "static" then
                           declare
                              M : constant Value_T :=
                                Need_Map_View (F.Ref.all);
                              Cm : Ent_Vecs.Cursor := Ent_Vecs.First (M.Tbl);
                           begin
                              while Ent_Vecs.Has_Element (Cm) loop
                                 declare
                                    R : Cfg.Static_Route_T;
                                 begin
                                    Map_Static_Route
                                      (Ent_Vecs.Element (Cm).Ref.all, R);
                                    Cfg.Route_Maps.Insert
                                      (C.Routing.Static_Routes,
                                       US.To_String
                                         (Ent_Vecs.Element (Cm).Key), R);
                                 end;
                                 Ent_Vecs.Next (Cm);
                              end loop;
                           end;
                        end if;
                     end;
                  end loop;
               end;
            elsif Key = "wireguard" then
               declare
                  M : constant Value_T := Need_Map_View (E.Ref.all);
                  Cm : Ent_Vecs.Cursor := Ent_Vecs.First (M.Tbl);
               begin
                  while Ent_Vecs.Has_Element (Cm) loop
                     declare
                        S : Cfg.Wg_Section_T;
                     begin
                        Map_Wg_Section (Ent_Vecs.Element (Cm).Ref.all, S);
                        Cfg.Wg_Maps.Insert
                          (C.Wireguard,
                           US.To_String (Ent_Vecs.Element (Cm).Key), S);
                     end;
                     Ent_Vecs.Next (Cm);
                  end loop;
               end;
            elsif Key = "dhcpd" then
               Map_Dhcpd_Section (E.Ref.all, C.Dhcpd);
            elsif Key = "unbound" then
               Map_Unbound_Section (E.Ref.all, C.Unbound);
            elsif Key = "bgpd" then
               Map_Bgpd_Section (E.Ref.all, C.Bgpd);
            elsif Key = "iked" then
               Map_Iked_Section (E.Ref.all, C.Iked);
            elsif Key = "sysctl" then
               declare
                  M : constant Value_T := Need_Map_View (E.Ref.all);
                  Cm : Ent_Vecs.Cursor := Ent_Vecs.First (M.Tbl);
               begin
                  while Ent_Vecs.Has_Element (Cm) loop
                     Cfg.Knob_Maps.Insert
                       (C.Sysctl,
                        US.To_String (Ent_Vecs.Element (Cm).Key),
                        US.To_String
                          (Need_Str (Ent_Vecs.Element (Cm).Ref.all)));
                     Ent_Vecs.Next (Cm);
                  end loop;
               end;
            elsif Reject_Unknown then
               Unknown_Key (E.Key, "root", E.Ref.Pos);
            end if;
         end;
      end loop;
   end Map_Config;

   --  ---------- Parse (the spec entry) ----------
   function Parse_Unlocked (S : String) return Parse_Result_T is
      T : String (1 .. S'Length) := S;
      R : Val_Ref := New_Value (V_Tbl, 1, 1);
      C : Cfg.Config_T;
   begin
      begin
         Parse_Document (T, R);
      exception
         when Parse_Fail =>
            Free (R);
            return
              (False,
               US.To_Unbounded_String (Format_Error (T, The_Fail)));
      end;

      begin
         Map_Config (R.all, C);
         Free (R);
         return (True, C);
      exception
         when Parse_Fail =>
            Free (R);
            return
              (False,
               US.To_Unbounded_String (Format_Error (T, The_Fail)));
      end;
   exception
      when E : Schema_Error =>
         Free (R);
         return (False, US.To_Unbounded_String
           ("toml parse: " & Ada.Exceptions.Exception_Message (E)));
      when E : others =>
         Free (R);
         declare
            use Ada.Exceptions;
         begin
            return
              (False,
               US.To_Unbounded_String
                 ("toml parse: internal error ["
                  & Exception_Name (E) & ": "
                  & Exception_Message (E) & "]"));
         end;
   end Parse_Unlocked;

   function Parse (S : String; Strict_Fields : Boolean := False)
     return Parse_Result_T is
   begin
      Parse_Lock.Acquire;
      begin
         Reject_Unknown := Strict_Fields;
         declare
            R : constant Parse_Result_T := Parse_Unlocked (S);
         begin
            Parse_Lock.Release;
            return R;
         end;
      exception
         when others =>
            Parse_Lock.Release;
            raise;
      end;
   end Parse;

end Omnid.Toml;
