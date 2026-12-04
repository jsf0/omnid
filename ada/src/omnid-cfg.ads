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

   --  model.rs's InterfaceCfg (the fields ported adapters read so
   --  far; grows with the iface adapter, W4.5.9)
   type Iface_T is record
      Dhcp   : Boolean := False;
      Create : Boolean := False;
      Ips    : Str_Vector.Vector;   --  the configured addresses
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

   --  model.rs's DhcpdCfg
   type Dhcpd_Section_T is record
      Present              : Boolean := False;
      Enabled              : Boolean := False;
      Listen               : Str_Vector.Vector;
      Domain_Present       : Boolean := False;
      Domain               : Ada.Strings.Unbounded.Unbounded_String;
      Dns                  : Str_Vector.Vector;
      Default_Lease_Present : Boolean := False;
      Default_Lease         : Interfaces.Unsigned_32 := 0;
      Max_Lease_Present    : Boolean := False;
      Max_Lease            : Interfaces.Unsigned_32 := 0;
      Subnets              : Subnet_Maps.Map;
      Hosts                : Host_Maps.Map;
   end record;

   type Config_T is record
      Sysctl     : Knob_Maps.Map;      --  model.rs:55 BTreeMap<String,String>
      Interfaces : Iface_Maps.Map;     --  interfaces BTreeMap<String, Interface>
      Unbound    : Unbound_Section_T;  --  Option<Unbound>
      Routing    : Routing_T;          --  [routing] static_routes
      Dhcpd      : Dhcpd_Section_T;    --  Option<DhcpdCfg>
   end record;

   function Empty_Config return Config_T;

   function Sysctl_Config (Pairs : in out Knob_Maps.Map)
     return Config_T;

end Omnid.Cfg;
