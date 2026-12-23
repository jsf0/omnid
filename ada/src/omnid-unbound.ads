with Omnid.Service_Evidence;
--  Omnid.Unbound — the W4.5.4 port of src/adapters/unbound.rs
--  (the DNS forwarder adapter, v0.5: artifact + service control).
--
--  Function-for-function: generate (the unbound.conf render — the
--  always-present loopback listener, listen interface: lines,
--  default-refuse ACLs + access allows, the DNSSEC root anchor,
--  the DoT cert bundle + per-forwarder ip@853#tls-name rewriting,
--  local zones derived from each record's last two labels,
--  local-data A records, the catch-all forward-zone), validate
--  (the interface anticipation with the checkconf OMIT filter +
--  unbound-checkconf), the service-control trio (running/stop/
--  start with the 8x250ms bounded come-up wait), apply (the
--  convergence matrix: restart only when the artifact changed or
--  the state is wrong), verify, state_line, and drift.
--
--  SEAMS (recorded liberty, ANONYMOUS access — the With_Lock
--  idiom): the ops RPC surface (unbound_test/unbound_running/
--  unbound_stop/unbound_start — start/stop are MUTATING,
--  recording only in the differential) and iface_state (the
--  fixture stub until W4.5.9).
with Ada.Strings.Unbounded;
with Omnid.Cfg;

package Omnid.Unbound is

   package US  renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;

   Artifact_Name : constant String := "unbound.conf";
   System_Conf  : constant String := "/var/unbound/etc/unbound.conf";

   ----------------------------------------------------------------
   --  the ops seam types
   ----------------------------------------------------------------
   type Run_R is record
      Ok   : Boolean;
      Code : Integer;
      Outp : US.Unbounded_String;
      Err  : US.Unbounded_String;
      Rpc  : US.Unbounded_String;
   end record;

   type Bool_R is record
      Ok    : Boolean;
      Value : Boolean := False;
      Err   : US.Unbounded_String;
   end record;

   type Iface_R is record
      Ok    : Boolean;
      Addrs : Cfg.Str_Vector.Vector;
      Err   : US.Unbounded_String;
   end record;

   type Str_Result is record
      Ok  : Boolean;
      Err : US.Unbounded_String;
   end record;

   --  the seams are ANONYMOUS access-to-subprogram parameters
   --  (the With_Lock idiom: spec-level named access types reject
   --  the harness's local callbacks via 'Access)

   ----------------------------------------------------------------
   --  generate (unbound.rs:62).  Returns "" when unmanaged.
   ----------------------------------------------------------------
   function Generate (C : Cfg.Config_T) return Str_Result;

   --  Generate with a selected external-file root.  This enforces the final
   --  artifact hash bound; staging validation uses the private unchecked form.
   function Generate_At
     (C : Cfg.Config_T; File_Root : String) return Str_Result;

   ----------------------------------------------------------------
   --  validate (unbound.rs:139): interface anticipation + the
   --  omit filter + checkconf.
   ----------------------------------------------------------------
   function Validate
     (C             : Cfg.Config_T;
      Tmpdir        : String;
      Test          : access function (P : String) return Run_R;
      Iface_State   : access function (Ifn : String) return Iface_R;
      Published_Root : String := "/var/unbound/etc")
     return Str_Result;

   ----------------------------------------------------------------
   --  apply (unbound.rs:234): the convergence matrix.
   ----------------------------------------------------------------
   --  File-aware production entry point. Published_Root is
   --  /var/unbound/etc in production and an isolated directory in tests.
   function Check_Final
     (Boot_Artifact : String; Test : access function (P : String) return Run_R) return Str_Result;

   function Apply_With_Files
     (C, Old         : Cfg.Config_T;
      Boot_Artifact  : String;
      Published_Root : String;
      Running        : access function return Bool_R;
      Stop           : access function return Run_R;
      Start          : access function return Run_R;
      Publish        : access function (Name : String) return Run_R;
      Delete         : access function (Name : String) return Run_R;
      Artifact       : access constant US.Unbounded_String := null;
      Test           : access function (P : String) return Run_R := null)
     return Str_Result;

   function Apply
     (C             : Cfg.Config_T;
      Old           : Cfg.Config_T;
      Boot_Artifact : String;
      Running       : access function return Bool_R;
      Stop          : access function return Run_R;
      Start         : access function return Run_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  verify (unbound.rs:269)
   ----------------------------------------------------------------
   function Verify_Files
     (C              : Cfg.Config_T;
      Boot_Artifact  : String;
      Published_Root : String;
      Running        : access function return Bool_R;
      Artifact       : access constant US.Unbounded_String := null)
     return Str_Result;

   function Verify
     (C             : Cfg.Config_T;
      Boot_Artifact : String;
      Running       : access function return Bool_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  state_line (unbound.rs:291): "unbound=running:<b>,
   --  artifact:<sha256|<none>>"  (always Ok — flattened.)
   ----------------------------------------------------------------
   function Observe
     (Boot_Artifact : String;
      Running       : access function return Bool_R)
     return Omnid.Service_Evidence.Result;

   function State_Line
     (Boot_Artifact : String;
      Running       : access function return Bool_R)
     return String;

   function State_Line_Resources
     (C              : Cfg.Config_T;
      Boot_Artifact  : String;
      Published_Root : String;
      Running        : access function return Bool_R) return String;

   function Observe_File_Lines
     (C : Cfg.Config_T; Published_Root : String) return Omnid.Service_Evidence.Result;
   function State_File_Lines
     (C : Cfg.Config_T; Published_Root : String) return String;

   ----------------------------------------------------------------
   --  drift (unbound.rs:303) — the serialized JSON array.
   ----------------------------------------------------------------
   function Drift_Files
     (C              : Cfg.Config_T;
      Old            : Cfg.Config_T;
      Boot_Artifact  : String;
      Published_Root : String;
      Running        : access function return Bool_R)
     return String;

   function Drift
     (C             : Cfg.Config_T;
      Old           : Cfg.Config_T;
      Boot_Artifact : String;
      Running       : access function return Bool_R)
     return String;

end Omnid.Unbound;