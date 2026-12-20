--  Omnid.Route — the W4.5.3 port of src/adapters/route.rs
--  (the static route adapter: declarative diff-apply over
--  route(8), v0.4.1 semantics).
--
--  Function-for-function: get (the route(8) get-output parser
--  with the /32 host-form exact-match fall-through guard and the
--  "not in table" detection on stdout OR stderr, plus the
--  helper-killed-by-signal arm), get_line (the hash form
--  "gw:iface:ifa" | "absent"), union_prefixes (the sorted
--  universe), validate (interface routes need a live IPv4 address
--  or a declared-to-be-created interface), apply (the diff-apply:
--  replace mismatched, add missing, delete removed — the
--  managed-subset rule), verify, and drift.
--
--  SEAMS (recorded liberty, anonymous access — the With_Lock
--  idiom): route_get / route_add / route_delete (the ops RPC
--  surface) and iface_state (crate::adapters::iface::state — the
--  real iface adapter is W4.5.9).  route_add and route_delete
--  are MUTATING — recording only in the differential.
with Omnid.Boundary.Routes;
with Ada.Strings.Unbounded;
with Ada.Containers;
with Omnid.Cfg;

package Omnid.Route is

   package US  renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;

   ----------------------------------------------------------------
   --  the ops seam types
   ----------------------------------------------------------------
   --  Result<(i32, String, String), String>
   type Run_R is record
      Ok   : Boolean;
      Code : Integer;
      Outp : US.Unbounded_String;
      Err  : US.Unbounded_String;
      Rpc  : US.Unbounded_String;   --  the RPC error when not Ok
   end record;

   --  Result<IfaceState, String> (the addrs half of iface::state)
   type Iface_R is record
      Ok    : Boolean;
      Addrs : Cfg.Ipv4_Vector.Vector;
      Err   : US.Unbounded_String;
   end record;

   --  Result<(), String>
   type Str_Result is record
      Ok  : Boolean;
      Err : US.Unbounded_String;
   end record;

   --  Result<Option<(Option<String>, String, Option<String>)>, String>
   --  — route.rs:51 get's shape
   type Get_R is record
      Ok              : Boolean;   --  complete, admitted observation
      Observation     : Omnid.Boundary.Routes.Evidence := Omnid.Boundary.Routes.Unknown;
      Present         : Boolean;   --  Present rather than Absent
      Gateway_Present : Boolean;   --  the gateway: line was there
      Gateway         : US.Unbounded_String;
      Ifc             : US.Unbounded_String;
      If_Addr_Present : Boolean;   --  the "if address:" line
      If_Addr         : US.Unbounded_String;
      Err             : US.Unbounded_String;   --  when not Ok
   end record;

   --  the seams are ANONYMOUS access-to-subprogram parameters
   --  (the With_Lock idiom: a spec-level named access type would
   --  reject the harness's local callbacks via 'Access).  The
   --  profiles' parameter names differ from the outer names (the
   --  W4.4 rule).

   ----------------------------------------------------------------
   --  get (route.rs:51)
   ----------------------------------------------------------------
   function Get (Prefix : String;
                Rg : access function (Q : String) return Run_R)
   return Get_R;

   ----------------------------------------------------------------
   --  get_line (route.rs:93): "gw:iface:ifa" | "absent"
   ----------------------------------------------------------------
   function Get_Line (Prefix : String;
                     Rg : access function (Q : String) return Run_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  union_prefixes (route.rs:100): the sorted universe
   --  (joined "a, b, c" — the display order)
   ----------------------------------------------------------------
   function Union_Prefixes (C : Cfg.Config_T; Old : Cfg.Config_T)
     return String;

   ----------------------------------------------------------------
   --  validate (route.rs:117)
   ----------------------------------------------------------------
   function Validate
     (C           : Cfg.Config_T;
      Iface_State : access function (Ifn : String) return Iface_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  apply (route.rs:201): the diff-apply
   ----------------------------------------------------------------
   function Apply
     (C           : Cfg.Config_T;
      Old         : Cfg.Config_T;
      Rg          : access function (Q : String) return Run_R;
      Ra          : access function (Q : String;
                                     Gw : String;
                                     Iface : Boolean)
                                  return Run_R;
      Rd          : access function (Q : String) return Run_R;
      Iface_State : access function (Ifn : String) return Iface_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  verify (route.rs:233)
   ----------------------------------------------------------------
   function Verify
     (C           : Cfg.Config_T;
      Rg          : access function (Q : String) return Run_R;
      Iface_State : access function (Ifn : String) return Iface_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  drift (route.rs:252) — the serialized JSON array
   ----------------------------------------------------------------
   function Drift
     (C           : Cfg.Config_T;
      Old         : Cfg.Config_T;
      Rg          : access function (Q : String) return Run_R;
      Iface_State : access function (Ifn : String) return Iface_R)
     return String;

end Omnid.Route;