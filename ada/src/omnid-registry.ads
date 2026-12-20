--  Omnid.Registry — the W4.5.10b port of src/adapters/mod.rs
--  (the adapter registry: ordering, cross-adapter validation,
--  snapshot hashing, and drift reporting — the composition of all
--  ten adapters).
--
--  Function-for-function: apply (the DEPENDENCY ORDER: sysctl ->
--  iface -> wg -> route -> pf -> dhcpd -> unbound -> bgpd -> iked
--  -> resolver — sysctls first so the router is a router, the
--  resolver last because it points at unbound; bgpd after the
--  resolver since it installs learned routes; iked after bgpd),
--  prune_txn_archives (the audit-M10 sweep of the legacy
--  per-transaction pf-/dhcpd-/unbound- t<hex>.conf archives),
--  validate (all-or-nothing, pf generate+validate with txn id
--  "validate00"), verify, universe (the union of desired+old
--  interface / wg / route-prefix names, SORTED — identical
--  coverage for a commit and its expiry revert), the
--  hash_universe_preimage (pf state hash + per-iface/per-wg/
--  per-prefix lines + the six singleton state lines — secret-
--  free), combined_hash(_universe) (the PROVED Sha256_Hex over
--  the preimage), drift_report (the combined JSON — serde_json
--  SORTED key order).
--
--  The seams: every adapter's RPC surface is threaded through an
--  Ops_Bundle record of anonymous access-to-subprogram fields
--  (the harness fills it once; the live daemon's W4.6 wiring
--  will pass its PrivOps implementations).  Note the separate
--  Iface_If_Show and Wg_If_Show fields: the two packages carry
--  their own Run_R types, but both mirror the ONE privileged
--  if_show read.
with Ada.Strings.Unbounded;
with Interfaces;
with Omnid.Bgpd;
with Omnid.Cfg;
with Omnid.Dhcpd;
with Omnid.Iface;
with Omnid.Iked;
with Omnid.Pf;
with Omnid.Resolver;
with Omnid.Route;
with Omnid.Sysctl;
with Omnid.Unbound;
with Omnid.Wg;

package Omnid.Registry is

   package US  renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;

   type Prepared_Set is private;

   type Str_Result is record
      Ok  : Boolean;
      Err : US.Unbounded_String;
   end record;

   --  StorePaths (mod.rs:241): the paths adapters need
   type Store_Paths_T is record
      Artifacts           : US.Unbounded_String;
      Boot_Artifact       : US.Unbounded_String;   --  pf
      Dhcpd_Boot_Artifact : US.Unbounded_String;
      Unbound_Boot_Artifact : US.Unbounded_String;
      Bgpd_Boot_Artifact  : US.Unbounded_String;
      Iked_Boot_Artifact  : US.Unbounded_String;
      Sysctl_Boot_Artifact : US.Unbounded_String;
      Dhcpleased_Artifact : US.Unbounded_String;
      Resolv_Artifact     : US.Unbounded_String;
      Resolv_Seed         : US.Unbounded_String;
      Tmp                 : US.Unbounded_String;
   end record;

   --  the ops bundle: every seam every adapter takes, threaded
   --  from one record (the harness fills it once)
   type Ops_Bundle is record
      --  sysctl
      Sysctl_Show : access function (Name : String)
                                return Sysctl.Show_R;
      Sysctl_Set  : access function (Name : String;
                                      Want : String)
                                return Sysctl.Set_R;
      --  iface
      Iface_If_Show : access function (N : String) return Iface.Run_R;
      If_Create     : access function (N : String) return Iface.Run_R;
      If_Destroy    : access function (N : String) return Iface.Run_R;
      If_Up         : access function (N : String) return Iface.Run_R;
      If_Down       : access function (N : String) return Iface.Run_R;
      If_Alias      : access function (N : String;
                                        Addr : String;
                                        Prefix : Interfaces.Unsigned_8)
                                       return Iface.Run_R;
      If_Del_Addr   : access function (N : String;
                                        Addr : String)
                                       return Iface.Run_R;
      If_Mtu        : access function (N : String;
                                        Mtu : Interfaces.Unsigned_32)
                                       return Iface.Run_R;
      If_Desc       : access function (N : String;
                                        Desc : String)
                                       return Iface.Run_R;
      If_Autoconf   : access function (N : String;
                                        On : Boolean)
                                       return Iface.Run_R;
      If_Wlan_Apply : access function (N : String;
                                        Path : String)
                                       return Iface.Run_R;
      --  wg (its own Run_R; the same privileged if_show read)
      Wg_If_Show  : access function (N : String) return Wg.Run_R;
      Wg_Key      : access function (Iface_Name : String;
                                     Path : String) return Wg.Run_R;
      Wg_Port     : access function (Iface_Name : String;
                                     Port : Interfaces.Unsigned_16)
                                    return Wg.Run_R;
      Wg_Peer_Del : access function (Iface_Name : String;
                                      Peer : String) return Wg.Run_R;
      Wg_Peer_Add : access function (A : Wg.Peer_Add_Args)
                                     return Wg.Run_R;
      Wg_Peer_Descr : access function (Iface_Name : String;
                                        Peer : String;
                                        Descr : String)
                                       return Wg.Run_R;
      --  route
      Route_Get   : access function (Q : String) return Route.Run_R;
      Route_Add   : access function (Q : String;
                                      Gw : String;
                                      Iface : Boolean)
                                     return Route.Run_R;
      Route_Del   : access function (Q : String) return Route.Run_R;
      Route_Iface : access function (Ifn : String) return Route.Iface_R;
      --  pf
      Pf_Validate : access function (Path : String) return Pf.Run_R;
      Pf_Load     : access function (Path : String) return Pf.Run_R;
      Pf_Rules    : access function return Pf.Run_R;
      Pf_Info     : access function return Pf.Run_R;
      --  dhcpd
      Dhcpd_Test    : access function (P : String) return Dhcpd.Run_R;
      Dhcpd_Running : access function return Dhcpd.Bool_R;
      Dhcpd_Stop    : access function return Dhcpd.Run_R;
      Dhcpd_Start   : access function (Listen : Cfg.Str_Vector.Vector)
                                       return Dhcpd.Run_R;
      --  unbound
      Unbound_Test    : access function (P : String) return Unbound.Run_R;
      Unbound_Running : access function return Unbound.Bool_R;
      Unbound_Iface   : access function (Ifn : String)
                                        return Unbound.Iface_R;
      Unbound_Stop    : access function return Unbound.Run_R;
      Unbound_Start   : access function return Unbound.Run_R;
      Unbound_File_Publish : access function (Name : String)
                                            return Unbound.Run_R;
      Unbound_File_Delete : access function (Name : String)
                                           return Unbound.Run_R;
      --  bgpd
      Bgpd_Test    : access function (Path, Content : String) return Bgpd.Run_R;
      Bgpd_Running : access function return Bgpd.Bool_R;
      Bgpd_Stop    : access function return Bgpd.Run_R;
      Bgpd_Start   : access function return Bgpd.Run_R;
      Bgpd_Reload  : access function return Bgpd.Run_R;
      Bgpd_Neighbor_Reset : access function (Peer : String)
                                             return Bgpd.Run_R;
      --  iked
      Iked_Test    : access function (Text : String) return Iked.Run_R;
      Iked_Running : access function return Iked.Bool_R;
      Iked_Show    : access function return Iked.Show_R;
      Iked_Deploy  : access function (Text : String) return Iked.Run_R;
      Iked_Stop    : access function return Iked.Run_R;
      Iked_Start   : access function return Iked.Run_R;
      Iked_Reload  : access function return Iked.Run_R;
      --  resolver
      Resolv_Show    : access function return Resolver.Show_R;
      Resolv_Running : access function return Resolver.Bool_R;
      Resolv_Deploy  : access function (Path : String)
                                         return Resolver.Deploy_R;
   end record;

   --  universe (mod.rs:128): the three name universes
   type Universe_T is record
      Ifaces  : Cfg.Str_Vector.Vector;
      Wgs     : Cfg.Str_Vector.Vector;
      Prefixes : Cfg.Str_Vector.Vector;
   end record;

   ----------------------------------------------------------------
   --  apply (mod.rs:33) — the dependency-ordered composition
   ----------------------------------------------------------------
   function Apply
     (C      : Cfg.Config_T;
      Old    : Cfg.Config_T;
      Txn_Id : String;
      Paths  : Store_Paths_T;
      Ops    : Ops_Bundle) return Str_Result;
   function Apply
     (C      : Cfg.Config_T;
      Old    : Cfg.Config_T;
      Txn_Id : String;
      Paths  : Store_Paths_T;
      Ops    : Ops_Bundle;
      Bgp : Bgpd.Prepared;
      Native : access constant Prepared_Set := null) return Str_Result;

   ----------------------------------------------------------------
   --  prune_txn_archives (mod.rs:66) — the audit-M10 sweep
   ----------------------------------------------------------------
   procedure Prune_Txn_Archives (Artifacts : String);

   ----------------------------------------------------------------
   --  validate (mod.rs:91) — all-or-nothing, before any
   --  kernel mutation
   ----------------------------------------------------------------
   function Validate
     (C       : Cfg.Config_T;
      Tmp_Dir : String;
      Ops     : Ops_Bundle) return Str_Result;
   function Validate
     (C       : Cfg.Config_T;
      Tmp_Dir : String;
      Ops     : Ops_Bundle;
      Bgp : out Bgpd.Prepared) return Str_Result;
   function Validate_Prepared
     (C       : Cfg.Config_T;
      Txn_Id  : String;
      Tmp_Dir : String;
      Ops     : Ops_Bundle;
      Native  : out Prepared_Set) return Str_Result;
   function Apply_Prepared
     (C      : Cfg.Config_T;
      Old    : Cfg.Config_T;
      Txn_Id : String;
      Paths  : Store_Paths_T;
      Ops    : Ops_Bundle;
      Native : access constant Prepared_Set) return Str_Result;
   function Verify_Prepared
     (C      : Cfg.Config_T;
      Txn_Id : String;
      Paths  : Store_Paths_T;
      Ops    : Ops_Bundle;
      Native : access constant Prepared_Set) return Str_Result;

   ----------------------------------------------------------------
   --  verify (mod.rs:107)
   ----------------------------------------------------------------
   function Verify
     (C      : Cfg.Config_T;
      Txn_Id : String;
      Paths  : Store_Paths_T;
      Ops    : Ops_Bundle;
      Bgp : access constant Bgpd.Prepared := null;
      Native : access constant Prepared_Set := null) return Str_Result;

   ----------------------------------------------------------------
   --  universe (mod.rs:128)
   ----------------------------------------------------------------
   function Universe (C : Cfg.Config_T; Old : Cfg.Config_T)
     return Universe_T;

   ----------------------------------------------------------------
   --  hash_universe_preimage (mod.rs:169) — the text rides in
   --  Err when Ok; combined_hash_universe (mod.rs:154) hashes it
   --  with the PROVED core; combined_hash (mod.rs:220) is over
   --  the (cfg, old) universe.
   ----------------------------------------------------------------
   function Hash_Universe_Preimage
     (Ifaces  : Cfg.Str_Vector.Vector;
      Wgs     : Cfg.Str_Vector.Vector;
      Prefixes : Cfg.Str_Vector.Vector;
      Paths   : Store_Paths_T;
      Ops     : Ops_Bundle) return Str_Result;

   function Hash_Universe_Preimage
     (C       : Cfg.Config_T;
      Ifaces  : Cfg.Str_Vector.Vector;
      Wgs     : Cfg.Str_Vector.Vector;
      Prefixes : Cfg.Str_Vector.Vector;
      Paths   : Store_Paths_T;
      Ops     : Ops_Bundle) return Str_Result;

   function Combined_Hash_Universe
     (Ifaces  : Cfg.Str_Vector.Vector;
      Wgs     : Cfg.Str_Vector.Vector;
      Prefixes : Cfg.Str_Vector.Vector;
      Paths   : Store_Paths_T;
      Ops     : Ops_Bundle) return Str_Result;

   function Combined_Hash_Universe
     (C       : Cfg.Config_T;
      Ifaces  : Cfg.Str_Vector.Vector;
      Wgs     : Cfg.Str_Vector.Vector;
      Prefixes : Cfg.Str_Vector.Vector;
      Paths   : Store_Paths_T;
      Ops     : Ops_Bundle) return Str_Result;

   function Combined_Hash
     (C     : Cfg.Config_T;
      Old   : Cfg.Config_T;
      Paths : Store_Paths_T;
      Ops   : Ops_Bundle) return Str_Result;

   ----------------------------------------------------------------
   --  drift_report (mod.rs:226) — the combined JSON (SORTED keys)
   ----------------------------------------------------------------
   function Drift_Report
     (C     : Cfg.Config_T;
      Old   : Cfg.Config_T;
      Paths : Store_Paths_T;
      Ops   : Ops_Bundle) return String;

private
   type Prepared_Set is record
      Valid : Boolean := False;
      Identity, Txn_Id : US.Unbounded_String;
      Bgp_Snapshot : Bgpd.Prepared;
      Pf_Text, Dhcpd_Text, Unbound_Text, Iked_Text : US.Unbounded_String;
   end record;
end Omnid.Registry;