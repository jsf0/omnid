package body Omnid.Cfg is

   ----------------
   -- Empty_Config --
   ----------------

   function Empty_Config return Config_T is
   begin
      return (Sysctl     => Knob_Maps.Empty_Map,
              Interfaces => Iface_Maps.Empty_Map,
              Unbound    => (Present => False, Enabled => False),
              Routing    => (Static_Routes => Route_Maps.Empty_Map));
   end Empty_Config;

   ------------------
   -- Sysctl_Config --
   ------------------

   function Sysctl_Config (Pairs : in out Knob_Maps.Map)
     return Config_T is
   begin
      return (Sysctl     => Pairs,
              Interfaces => Iface_Maps.Empty_Map,
              Unbound    => (Present => False, Enabled => False),
              Routing    => (Static_Routes => Route_Maps.Empty_Map));
   end Sysctl_Config;

end Omnid.Cfg;
