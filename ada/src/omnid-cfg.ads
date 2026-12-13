--  Omnid.Cfg — the SEMANTIC config the W4.5 adapters consume.
--
--  model.rs's Config is TOML-parsed upstream (the W4.7 front-end
--  decision is open).  This package mirrors the semantic fields the
--  ported adapters read, one section per W4.5.x increment:
--    W4.5.1 (sysctl):   the sysctl map
--    W4.5.2 (resolver): interfaces (the dhcp flag) + the unbound
--                       enabled flag
--    W4.5.3 (route):    interfaces create/ips + routing
--    W4.5.4 (unbound):  the full [unbound] section
--    W4.5.5 (dhcpd):    the full [dhcpd] section
--    W4.5.6 (iked):     the full [iked] section
--    W4.5.7 (bgpd):     the full [bgpd] section
--    W4.5.8 (wg):       the wireguard.<name> sections
--  Iteration order matches model.rs exactly: BTreeMap<String, _> ->
--  the ordered maps here iterate sorted by key; Vec<_> fields stay
--  insertion-ordered (the harnesses build identical vectors).
--
--  Every component has a default, so partial record aggregates can
--  use `others => <>`.
with Ada.Containers.Indefinite_Ordered_Maps;
with Ada.Containers.Indefinite_Vectors;
with Ada.Strings.Unbounded;
with Interfaces;

package Omnid.Cfg is

   package Knob_Maps is new Ada.Containers.Indefinite_Ordered_Maps
     (Key_Type => String, Element_Type => String);

   package Str_Vector is new Ada.Containers.Indefinite_Vectors
     (Index_Type => Positive, Element_Type => String);

   --  (historic name kept: the route harness builds iface address
   --  vectors through it)
   package Ipv4_Vector renames Str_Vector;

   --  model.rs's Management ([management]); serde defaults:
   --  protect = true, ports = [22], nets = ["0.0.0.0/0", "::/0"]
   --  (the harness constructs them explicitly for parity cases)
   use type Interfaces.Unsigned_16;
   package U16_Vector is new Ada.Containers.Indefinite_Vectors
     (Index_Type => Positive, Element_Type => Interfaces.Unsigned_16);

   type Management_T is record
      Protect : Boolean := True;
      Ports   : U16_Vector.Vector;
      Nets    : Str_Vector.Vector;
   end record;

   --  model.rs's Firewall ([firewall]): operator pf rules and
   --  extra tables; tables sorted (BTreeMap parity)
   use type Str_Vector.Vector;
   package Table_Maps is new Ada.Containers.Indefinite_Ordered_Maps
     (Key_Type => String, Element_Type => Str_Vector.Vector);

   type Firewall_T is record
      Rules  : Str_Vector.Vector;
      Tables : Table_Maps.Map;
   end record;

   --  model.rs's WirelessCfg ([interfaces.<name>.wireless]); Options
   --  flattened with Present flags (W4.5.9)
   type Wireless_Cfg_T is record
      Nwid                : Ada.Strings.Unbounded.Unbounded_String;
      Wpakey_Present      : Boolean := False;
      Wpakey              : Ada.Strings.Unbounded.Unbounded_String;
      Wpakey_File_Present : Boolean := False;
      Wpakey_File         : Ada.Strings.Unbounded.Unbounded_String;
      Chan                : Interfaces.Unsigned_16 := 0;
      Mode_Present        : Boolean := False;
      Mode                : Ada.Strings.Unbounded.Unbounded_String;
      Hostap              : Boolean := False;
   end record;

   --  model.rs's InterfaceCfg (the fields ported adapters read so
   --  far; W4.5.9 grows it to the full surface iface.rs consumes)
   type Iface_T is record
      Dhcp   : Boolean := False;
      Create : Boolean := False;
      Ips    : Str_Vector.Vector;   --  the configured addresses
      Description_Present : Boolean := False;
      Description         : Ada.Strings.Unbounded.Unbounded_String;
      Mtu_Present : Boolean := False;
      Mtu         : Interfaces.Unsigned_32 := 0;
      --  model.rs up: Option<bool> (None = do not touch link state)
      Up_Present : Boolean := False;
      Up         : Boolean := False;
      Strict     : Boolean := False;
      --  Wireless (ieee80211) parameters ([interfaces.<name>.wireless])
      Wireless_Present : Boolean := False;
      Wireless         : Wireless_Cfg_T;
   end record;

   package Iface_Maps is new Ada.Containers.Indefinite_Ordered_Maps
     (Key_Type => String, Element_Type => Iface_T);

   --  model.rs's Option<Unbound> section (Options flattened with
   --  Present flags; lists keep insertion order)
   package Rec_Maps is new Ada.Containers.Indefinite_Ordered_Maps
     (Key_Type => String, Element_Type => String);

   type Unbound_Section_T is record
      Present      : Boolean := False;
      Enabled      : Boolean := False;
      Mode_Native  : Boolean := False;
      Native_Config : Ada.Strings.Unbounded.Unbounded_String;
      Native_Resources : Rec_Maps.Map;
      Native_Files : Rec_Maps.Map;
      Dnssec       : Boolean := False;
      Tls_Upstream : Boolean := False;
      Listen       : Str_Vector.Vector;
      Access_Nets       : Str_Vector.Vector;
      Forwarders   : Str_Vector.Vector;
      Records      : Rec_Maps.Map;   --  name -> A record address
   end record;

   --  model.rs's StaticRoute { gateway, interface } (both Options)
   type Static_Route_T is record
      Gateway_Present   : Boolean := False;
      Gateway           : Ada.Strings.Unbounded.Unbounded_String;
      Interface_Present : Boolean := False;
      Ifn              : Ada.Strings.Unbounded.Unbounded_String;
   end record;

   package Route_Maps is new Ada.Containers.Indefinite_Ordered_Maps
     (Key_Type => String, Element_Type => Static_Route_T);

   type Routing_T is record
      Static_Routes : Route_Maps.Map;
   end record;

   --  model.rs's DhcpdSubnet
   type Dhcpd_Subnet_T is record
      Router_Present : Boolean := False;
      Router         : Ada.Strings.Unbounded.Unbounded_String;
      Dns            : Str_Vector.Vector;
      Range_Pair          : Str_Vector.Vector;   --  0 or 2 entries
      Shared_Present : Boolean := False;
      Shared         : Ada.Strings.Unbounded.Unbounded_String;
   end record;

   package Subnet_Maps is new Ada.Containers.Indefinite_Ordered_Maps
     (Key_Type => String, Element_Type => Dhcpd_Subnet_T);

   type Dhcpd_Host_T is record
      Mac     : Ada.Strings.Unbounded.Unbounded_String;
      Address : Ada.Strings.Unbounded.Unbounded_String;
   end record;

   package Host_Maps is new Ada.Containers.Indefinite_Ordered_Maps
     (Key_Type => String, Element_Type => Dhcpd_Host_T);

   --  model.rs's IkedPolicy ([[iked.policies]]): the fields the
   --  adapter reads; Options flattened with Present flags; extra
   --  stays insertion-ordered (Vec parity)
   type Iked_Policy_T is record
      Name            : Ada.Strings.Unbounded.Unbounded_String;
      Proto_Present   : Boolean := False;
      Proto           : Ada.Strings.Unbounded.Unbounded_String;
      From_Sel        : Ada.Strings.Unbounded.Unbounded_String;
      To_Sel          : Ada.Strings.Unbounded.Unbounded_String;
      Local_Present   : Boolean := False;
      Local           : Ada.Strings.Unbounded.Unbounded_String;
      Peer_Present    : Boolean := False;
      Peer            : Ada.Strings.Unbounded.Unbounded_String;
      Srcid_Present   : Boolean := False;
      Srcid           : Ada.Strings.Unbounded.Unbounded_String;
      Dstid_Present   : Boolean := False;
      Dstid           : Ada.Strings.Unbounded.Unbounded_String;
      Psk_File_Present : Boolean := False;
      Psk_File        : Ada.Strings.Unbounded.Unbounded_String;
      Extra           : Str_Vector.Vector;
   end record;

   package Policy_Vector is new Ada.Containers.Indefinite_Vectors
     (Index_Type => Positive, Element_Type => Iked_Policy_T);

   --  model.rs's IkedCfg (Vec<IkedPolicy> -> insertion-ordered
   --  vector, NOT a map)
   type Iked_Section_T is record
      Present   : Boolean := False;
      Enabled   : Boolean := False;
      Globals   : Str_Vector.Vector;
      Policies  : Policy_Vector.Vector;
   end record;

   --  model.rs's DhcpdCfg
   type Dhcpd_Section_T is record
      Present              : Boolean := False;
      Enabled              : Boolean := False;
      Listen               : Str_Vector.Vector;
      Domain_Present       : Boolean := False;
      Domain               : Ada.Strings.Unbounded.Unbounded_String;
      Dns                  : Str_Vector.Vector;
      --  W4.7b: model.rs has Option<u64> (lease times up to the
      --  i64 max toml accepts); U32 was a recorded parity gap
      Default_Lease_Present : Boolean := False;
      Default_Lease         : Interfaces.Unsigned_64 := 0;
      Max_Lease_Present    : Boolean := False;
      Max_Lease            : Interfaces.Unsigned_64 := 0;
      Subnets              : Subnet_Maps.Map;
      Hosts                : Host_Maps.Map;
   end record;

   --  model.rs's BgpdPolicy (the v0.11 raw policy surface)
   type Bgpd_Policy_T is record
      Defines : Str_Vector.Vector;
      Rules   : Str_Vector.Vector;
   end record;

   --  model.rs's BgpdNeighbor ([[bgpd.neighbors]]); Options
   --  flattened with Present flags; extra stays insertion-ordered
   type Bgpd_Neighbor_T is record
      Remote                    : Ada.Strings.Unbounded.Unbounded_String;
      Remote_As                 : Interfaces.Unsigned_32 := 0;
      Description_Present       : Boolean := False;
      Description               : Ada.Strings.Unbounded.Unbounded_String;
      Md5_Key_File_Present      : Boolean := False;
      Md5_Key_File              : Ada.Strings.Unbounded.Unbounded_String;
      Md5_Password_File_Present : Boolean := False;
      Md5_Password_File         : Ada.Strings.Unbounded.Unbounded_String;
      Multihop_Present          : Boolean := False;
      Multihop                  : Interfaces.Unsigned_32 := 0;
      Local_Address_Present     : Boolean := False;
      Local_Address            : Ada.Strings.Unbounded.Unbounded_String;
      Route_Reflector           : Boolean := False;
      Cluster_Id_Present        : Boolean := False;
      Cluster_Id                : Ada.Strings.Unbounded.Unbounded_String;
      Extra                     : Str_Vector.Vector;
   end record;

   package Bgpd_Neighbor_Vector is new Ada.Containers.Indefinite_Vectors
     (Index_Type => Positive, Element_Type => Bgpd_Neighbor_T);

   --  model.rs's BgpdCfg (neighbors/networks are Vecs,
   --  insertion-ordered)
   type Bgpd_Section_T is record
      Present       : Boolean := False;
      Enabled       : Boolean := False;
      Mode_Native   : Boolean := False;
      Native_Config : Ada.Strings.Unbounded.Unbounded_String;
      Native_Resources : Rec_Maps.Map;
      Router_Id     : Ada.Strings.Unbounded.Unbounded_String;
      Local_As      : Interfaces.Unsigned_32 := 0;
      Fib_Update    : Boolean := False;
      Neighbors     : Bgpd_Neighbor_Vector.Vector;
      Networks      : Str_Vector.Vector;
      Policy        : Bgpd_Policy_T;
   end record;

   --  model.rs's WgPeer ([[wireguard.<name>.peers]]); Options
   --  flattened with Present flags
   type Wg_Peer_T is record
      Public_Key                 : Ada.Strings.Unbounded.Unbounded_String;
      Allowed_Ips                : Str_Vector.Vector;
      Endpoint_Present           : Boolean := False;
      Endpoint                   : Ada.Strings.Unbounded.Unbounded_String;
      Preshared_Key_Present      : Boolean := False;
      Preshared_Key              : Ada.Strings.Unbounded.Unbounded_String;
      Preshared_Key_File_Present : Boolean := False;
      Preshared_Key_File         : Ada.Strings.Unbounded.Unbounded_String;
      Keepalive_Present          : Boolean := False;
      Keepalive                  : Interfaces.Unsigned_32 := 0;
      Description_Present        : Boolean := False;
      Description                : Ada.Strings.Unbounded.Unbounded_String;
   end record;

   package Wg_Peer_Vector is new Ada.Containers.Indefinite_Vectors
     (Index_Type => Positive, Element_Type => Wg_Peer_T);

   --  model.rs's WgCfg ([wireguard.<name>])
   type Wg_Section_T is record
      Present                 : Boolean := False;
      Private_Key_Present     : Boolean := False;
      Private_Key             : Ada.Strings.Unbounded.Unbounded_String;
      Private_Key_File_Present : Boolean := False;
      Private_Key_File        : Ada.Strings.Unbounded.Unbounded_String;
      Listen_Port_Present     : Boolean := False;
      Listen_Port             : Interfaces.Unsigned_16 := 0;
      Strict                  : Boolean := False;
      Peers                   : Wg_Peer_Vector.Vector;
   end record;

   package Wg_Maps is new Ada.Containers.Indefinite_Ordered_Maps
     (Key_Type => String, Element_Type => Wg_Section_T);

   type Config_T is record
      Management : Management_T;       --  model.rs:12 (default: protect)
      Firewall   : Firewall_T;         --  model.rs:14
      Sysctl     : Knob_Maps.Map;      --  model.rs:55 BTreeMap<String,String>
      Interfaces : Iface_Maps.Map;     --  interfaces BTreeMap<String, Interface>
      Unbound    : Unbound_Section_T;  --  Option<Unbound>
      Routing    : Routing_T;          --  [routing] static_routes
      Dhcpd      : Dhcpd_Section_T;    --  Option<DhcpdCfg>
      Iked       : Iked_Section_T;     --  Option<IkedCfg>
      Bgpd       : Bgpd_Section_T;     --  Option<BgpdCfg>
      Wireguard  : Wg_Maps.Map;        --  BTreeMap<String, WgCfg>
   end record;

   function Empty_Config return Config_T;

   function Sysctl_Config (Pairs : in out Knob_Maps.Map)
     return Config_T;

   ----------------------------------------------------------------
   --  model.rs Config::check() (1177-1770) — the SEMANTIC trust
   --  boundary (W4.7 decision: the hand-written TOML front end is
   --  unproven shell; check() is where load fails on bad content).
   --  Ported for W4.6.2 (parse_cfg = Toml.Parse + Check, the txn
   --  pipeline's first stage).  Plain Ada, but the DECISIONS run
   --  the PROVED core in-language wherever one exists:
   --    Omnid.Net.Parse_Ipv4 / Parse_Addr_Prefix / Valid_Ip46
   --    Omnid.Valid.Valid_Wg_Key / Valid_Hostname /
   --      Valid_Secret_Path / Valid_Wg_Iface_Name /
   --      Valid_Pf_Table_Entry / Valid_Pf_Net
   --    Omnid.Model.Parse_Mac (+ Image_Mac for the normalized form)
   --    Omnid.Model.Parse_Endpoint
   --    Omnid.Privsep.Valid_Desc / Valid_Sysctl_Name /
   --      Valid_Sysctl_Value (the W4.2 port; the error TEXTS are
   --      rendered here, same language)
   --    Omnid.Wgcrypt.Wg_Public_From_Private (self-peer reject)
   --  Error texts are byte-identical to model.rs (the {:?} Debug
   --  arms render through Jsonx.Jstr — every reachable arm is
   --  printable ASCII, the W4.5.6 precedent).  Iteration order is
   --  model.rs's: BTreeMaps sorted (the ordered maps here), Vecs
   --  insertion-ordered.
   ----------------------------------------------------------------
   type Check_Result_T is record
      Ok  : Boolean;
      Err : Ada.Strings.Unbounded.Unbounded_String;
   end record;

   --  Reject native bgpd directives whose external dependencies, secret or
   --  session semantics, and output/control paths are not managed yet.
   --  Both Cfg.Check and Bgpd.Generate use this lexical safety boundary.
   function Check_Bgpd_Native_Document
     (Document : String) return Check_Result_T;

   type Text_Result_T is record
      Ok   : Boolean;
      Text : Ada.Strings.Unbounded.Unbounded_String;
      Err  : Ada.Strings.Unbounded.Unbounded_String;
   end record;

   --  Expand native Unbound `include: {{resource:name}}` directives from
   --  Unbound_Section_T.Native_Resources.  Both Check and the adapter call
   --  this function so validation and generation cannot disagree.
   function Expand_Unbound_Native
     (U : Unbound_Section_T) return Text_Result_T;

   --  As above, with `{{file:name}}` placeholders rooted at File_Root.  The
   --  default above uses /var/unbound/etc; Validate supplies its staging root.
   function Expand_Unbound_Native_At
     (U : Unbound_Section_T; File_Root : String) return Text_Result_T;

   --  Expand native bgpd `include "{{resource:name}}"` directives from
   --  Bgpd_Section_T.Native_Resources.  Both Check and the adapter call
   --  this function so validation and generation cannot disagree.  The
   --  expanded text is re-checked with Check_Bgpd_Native_Document, so
   --  resource content passes the same lexical fence.
   function Expand_Bgpd_Native (B : Bgpd_Section_T) return Text_Result_T;

   function Check (C : Config_T) return Check_Result_T;

end Omnid.Cfg;
