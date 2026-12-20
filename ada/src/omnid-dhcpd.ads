with Omnid.Service_Evidence;
--  Omnid.Dhcpd — the W4.5.5 port of src/adapters/dhcpd.rs
--  (the DHCP server adapter, v0.4 + the v0.8.0 shared-network
--  grouping: artifact + service control).
--
--  Function-for-function: generate (the dhcpd.conf render — the
--  banner, global options, netmask math, subnet blocks at
--  indent levels, the shared-network grouping via a sorted map,
--  host reservations), validate (dhcpd -n), the service-control
--  trio (running/stop/start(listen) with the bounded come-up
--  wait), apply (the convergence matrix + the LISTEN-CHANGED
--  rule — the listen set is argv, not artifact, so a pure listen
--  change must still restart), verify, state_line, drift.
--
--  The prefix parse in emit_subnet runs the PROVED W1 core
--  in-language (Omnid.Net.Parse_Addr_Prefix — the strict
--  grammar; configs are model-checked upstream, so the strict
--  and liberal parsers agree on every checked prefix; the
--  dotted form is re-rendered from the parsed u32).
--
--  SEAMS (recorded liberty, ANONYMOUS access — the With_Lock
--  idiom): the ops RPC surface (dhcpd_test/dhcpd_running/
--  dhcpd_stop/dhcpd_start — start/stop are MUTATING, recording
--  only in the differential).
with Ada.Strings.Unbounded;
with Omnid.Cfg;

package Omnid.Dhcpd is

   package US  renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;

   Artifact_Name : constant String := "dhcpd.conf";
   System_Conf   : constant String := "/etc/dhcpd.conf";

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

   type Str_Result is record
      Ok  : Boolean;
      Err : US.Unbounded_String;
   end record;

   ----------------------------------------------------------------
   --  generate (dhcpd.rs:89).  Returns "" when unmanaged.
   ----------------------------------------------------------------
   function Generate (C : Cfg.Config_T) return Str_Result;

   ----------------------------------------------------------------
   --  validate (dhcpd.rs:145): dhcpd -n over the tmpdir copy.
   ----------------------------------------------------------------
   function Validate
     (C      : Cfg.Config_T;
      Tmpdir : String;
      Test   : access function (P : String) return Run_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  apply (dhcpd.rs:200): the convergence matrix with the
   --  listen-changed rule.
   ----------------------------------------------------------------
   function Validate_Text
     (Text, Tmpdir : String; Test : access function (P : String) return Run_R) return Str_Result;

   function Apply
     (C             : Cfg.Config_T;
      Old           : Cfg.Config_T;
      Boot_Artifact : String;
      Running       : access function return Bool_R;
      Stop          : access function return Run_R;
      Start         : access function
                       (Listen : Cfg.Str_Vector.Vector)
                       return Run_R;
      Artifact       : access constant US.Unbounded_String := null) return Str_Result;

   ----------------------------------------------------------------
   --  verify (dhcpd.rs:248)
   ----------------------------------------------------------------
   function Verify
     (C             : Cfg.Config_T;
      Boot_Artifact : String;
      Running       : access function return Bool_R;
      Artifact       : access constant US.Unbounded_String := null)
     return Str_Result;

   ----------------------------------------------------------------
   --  state_line (dhcpd.rs:270)
   ----------------------------------------------------------------
   function Observe
     (Boot_Artifact : String;
      Running       : access function return Bool_R)
     return Omnid.Service_Evidence.Result;

   function State_Line
     (Boot_Artifact : String;
      Running       : access function return Bool_R)
     return String;

   ----------------------------------------------------------------
   --  drift (dhcpd.rs:282) — the serialized JSON array.
   ----------------------------------------------------------------
   function Drift
     (C             : Cfg.Config_T;
      Old           : Cfg.Config_T;
      Boot_Artifact : String;
      Running       : access function return Bool_R)
     return String;

end Omnid.Dhcpd;