with Omnid.Service_Evidence;
--  Omnid.Resolver — the W4.5.2 port of src/adapters/resolver.rs
--  (the resolver adapter, v0.6: dhcpleased config artifact + the
--  box's own /etc/resolv.conf).
--
--  Function-for-function: generate_dhcpleased (the `ignore dns`
--  artifact), desired_resolv (managed only while [unbound] is
--  enabled), validate (dhcpleased required by managed DHCP + the
--  v0.13.1 resolvd-war detection), apply (the v0.10.2 one-write
--  artifact install + the in-place resolv.conf convergence with
--  the unmanaged restore path), verify, state_line (the v0.13.1
--  artifact-hash form), and drift.
--
--  SEAMS (recorded liberty, the W4.5.1 pattern): the ops RPC
--  surface as anonymous access-to-subprogram parameters —
--    Resolv_Show       = ops::get().resolv_show()
--    Dhcpleased_Running = ops::get().dhcpleased_running()
--    Resolv_Deploy      = ops::get().resolv_deploy() (MUTATING —
--    recording only in the differential; W4.6 wires the channel)
with Ada.Strings.Unbounded;
with Omnid.Cfg;

package Omnid.Resolver is

   package US  renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;

   Dhcpleased_Artifact_Name : constant String := "dhcpleased.conf";
   Resolv_Artifact_Name     : constant String := "resolv.conf";
   Resolv_Seed_Name         : constant String := "resolv.conf.seed";

   Dhcpleased_System_Conf : constant String := "/etc/dhcpleased.conf";
   Resolv_System_Conf     : constant String := "/etc/resolv.conf";

   ----------------------------------------------------------------
   --  the ops seam types
   ----------------------------------------------------------------
   --  Result<Option<String>, String>
   type Show_R is record
      Ok    : Boolean;
      Found : Boolean := False;
      Value : US.Unbounded_String;
      Err   : US.Unbounded_String;
   end record;

   --  Result<bool, String>
   type Bool_R is record
      Ok     : Boolean;
      Value  : Boolean := False;
      Err    : US.Unbounded_String;
   end record;

   --  Result<(i32, String, String), String>
   type Deploy_R is record
      Ok   : Boolean;
      Code : Integer;
      Outp : US.Unbounded_String;
      Err  : US.Unbounded_String;
      Rpc  : US.Unbounded_String;
   end record;

   --  Result<(), String>
   type Str_Result is record
      Ok  : Boolean;
      Err : US.Unbounded_String;
   end record;

   --  Option<String> (desired_resolv's shape; it never errors)
   type Opt_R is record
      Present : Boolean;
      Text    : US.Unbounded_String;
   end record;

   --  the seams are ANONYMOUS access-to-subprogram parameters
   --  (the With_Lock idiom: a spec-level named access type would
   --  reject the harness's local callbacks via 'Access)

   ----------------------------------------------------------------
   --  generate_dhcpleased (resolver.rs:67): `ignore dns` for every
   --  managed dhcp interface, sorted.  Empty when none.
   ----------------------------------------------------------------
   function Generate_Dhcpleased (C : Cfg.Config_T) return String;

   ----------------------------------------------------------------
   --  desired_resolv (resolver.rs:82): managed only while
   --  [unbound] is present AND enabled.
   ----------------------------------------------------------------
   function Desired_Resolv (C : Cfg.Config_T) return Opt_R;

   ----------------------------------------------------------------
   --  validate (resolver.rs:105): managed DHCP requires dhcpleased;
   --  the v0.13.1 resolvd-war refusal.
   ----------------------------------------------------------------
   function Validate
     (C       : Cfg.Config_T;
      Show    : access function return Show_R;
      Running : access function return Bool_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  apply (resolver.rs:155)
   ----------------------------------------------------------------
   function Apply
     (C                  : Cfg.Config_T;
      Old                : Cfg.Config_T;
      Dhcpleased_Artifact : String;
      Resolv_Artifact     : String;
      Resolv_Seed         : String;
      Show                : access function return Show_R;
      Running             : access function return Bool_R;
      Deploy              : access function (Path : String)
                                  return Deploy_R) return Str_Result;

   ----------------------------------------------------------------
   --  verify (resolver.rs:218)
   ----------------------------------------------------------------
   function Verify
     (C                  : Cfg.Config_T;
      Dhcpleased_Artifact : String;
      Resolv_Seed         : String;
      Show                : access function return Show_R;
      Running             : access function return Bool_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  state_line (resolver.rs:256): the v0.13.1 artifact-hash
   --  form.  (The Rust Result is always Ok — flattened to String.)
   ----------------------------------------------------------------
   function Observe
     (Resolv_Artifact : String;
      Running         : access function return Bool_R)
     return Omnid.Service_Evidence.Result;

   function State_Line
     (Resolv_Artifact : String;
      Running         : access function return Bool_R)
     return String;

   ----------------------------------------------------------------
   --  drift (resolver.rs:267) — the serialized JSON array
   --  (serde_json::to_string: keys sorted, insertion-ordered
   --  entries).
   ----------------------------------------------------------------
   function Drift
     (C                  : Cfg.Config_T;
      Dhcpleased_Artifact : String;
      Resolv_Seed         : String;
      Show                : access function return Show_R;
      Running             : access function return Bool_R)
     return String;

end Omnid.Resolver;
