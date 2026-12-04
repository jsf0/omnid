--  Omnid.Cfg — the SEMANTIC config the W4.5 adapters consume.
--
--  model.rs's Config is TOML-parsed upstream (the W4.7 front-end
--  decision is open).  This package mirrors the semantic fields the
--  ported adapters read, one section per W4.5.x increment:
--    W4.5.1 (sysctl):   the sysctl map
--    W4.5.2 (resolver): interfaces (the dhcp flag) + the unbound
--                       enabled flag
--  Iteration order matches model.rs exactly: BTreeMap<String, _> ->
--  the ordered maps here iterate sorted by key, which the adapters
--  rely on for deterministic artifact text.
--
--  The differential harness constructs the same Config on both
--  sides from identical fixture data (the Rust side through the
--  VERBATIM model.rs Config::parse + check; the Ada side through
--  these constructors) — the parse/TOML layer is out of the
--  adapter lane's scope.
with Ada.Containers.Indefinite_Ordered_Maps;
with Ada.Containers.Indefinite_Vectors;
with Ada.Strings.Unbounded;

package Omnid.Cfg is

   package Knob_Maps is new Ada.Containers.Indefinite_Ordered_Maps
     (Key_Type => String, Element_Type => String);

   package Ipv4_Vector is new Ada.Containers.Indefinite_Vectors
     (Index_Type => Positive, Element_Type => String);

   --  model.rs's InterfaceCfg (the fields ported adapters read so
   --  far; grows with the iface adapter, W4.5.9)
   type Iface_T is record
      Dhcp   : Boolean := False;
      Create : Boolean := False;
      Ips    : Ipv4_Vector.Vector;   --  the configured addresses
   end record;

   package Iface_Maps is new Ada.Containers.Indefinite_Ordered_Maps
     (Key_Type => String, Element_Type => Iface_T);

   --  model.rs's Option<Unbound> section, flattened
   type Unbound_Section_T is record
      Present : Boolean := False;
      Enabled : Boolean := False;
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

   --  model.rs's Routing
   type Routing_T is record
      Static_Routes : Route_Maps.Map;
   end record;

   type Config_T is record
      Sysctl     : Knob_Maps.Map;      --  model.rs:55 BTreeMap<String,String>
      Interfaces : Iface_Maps.Map;     --  interfaces BTreeMap<String, Interface>
      Unbound    : Unbound_Section_T;  --  Option<Unbound>
      Routing    : Routing_T;         --  [routing] static_routes
   end record;

   function Empty_Config return Config_T;

   function Sysctl_Config (Pairs : in out Knob_Maps.Map)
     return Config_T;

end Omnid.Cfg;
