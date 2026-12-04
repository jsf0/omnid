--  Omnid.Sysctl — the W4.5.1 port of src/adapters/sysctl.rs
--  (the kernel sysctl adapter, v0.6; arbitrary entries since
--  v0.6.1).
--
--  Function-for-function: generate (the sorted artifact text),
--  validate (the commit-time live existence gate), apply (set
--  every differing knob, then atomically install the regenerated
--  artifact — with the never-ours and emptied-section contract),
--  verify, state_line (the installer-seed-tolerant hash line) and
--  drift (the JSON report).
--
--  SEAMS (recorded liberty): sysctl.rs's ops::get() RPC surface.
--  show is sys::sysctl_get (the W4.1-verified read-only exec) and
--  is passed as the Show callback; set is the MUTATING RPC —
--  recorded, never harness-executed — and is passed as the Set
--  callback.  The differential supplies identical-behaving
--  callbacks on both sides; the W4.6 main wires the real channel.
with Ada.Strings.Unbounded;
with Omnid.Cfg;
with Omnid.Sys;

package Omnid.Sysctl is

   package US renames Ada.Strings.Unbounded;
   package Sys renames Omnid.Sys;

   --  name of the boot artifact inside /var/omnid/artifacts/
   Artifact_Name : constant String := "sysctl.conf";

   --  system-visible path: /etc/sysctl.conf symlinks to it
   System_Conf : constant String := "/etc/sysctl.conf";

   ----------------------------------------------------------------
   --  the ops seam (sysctl.rs:50 get -> ops::get().sysctl_show /
   --  :84 ops::get().sysctl_set)
   ----------------------------------------------------------------
   type Show_R is record
      Ok    : Boolean;             --  RPC-level success (Err(e) if False)
      Found : Boolean := False;    --  Ok and the knob exists (Ok(None)?)
      Value : US.Unbounded_String; --  the live value when Found
      Err   : US.Unbounded_String; --  the RPC error text when not Ok
   end record;

   type Set_R is record
      Ok   : Boolean;             --  RPC-level success
      Code : Integer;             --  sysctl(8) exit code
      Outp : US.Unbounded_String; --  stdout
      Err  : US.Unbounded_String; --  stderr
      Rpc  : US.Unbounded_String; --  the RPC error when not Ok
   end record;

   ----------------------------------------------------------------
   --  result plumbing (Rust Result<(), String> shapes)
   ----------------------------------------------------------------
   type Str_Result is record
      Ok  : Boolean;
      Err : US.Unbounded_String;
   end record;

   ----------------------------------------------------------------
   --  generate (sysctl.rs:37): "name=value" per line, sorted
   --  (BTreeMap); the header only when managed; empty when the
   --  section is empty.
   ----------------------------------------------------------------
   function Generate (C : Cfg.Config_T) return String;

   ----------------------------------------------------------------
   --  validate (sysctl.rs:58): every configured knob must exist
   --  and read back through the RPC surface.
   ----------------------------------------------------------------
   function Validate (C : Cfg.Config_T;
                   Show : access function (Name : String) return Show_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  apply (sysctl.rs:74): set every knob whose live value
   --  differs, then atomically install the regenerated artifact.
   --  never-ours: an absent section that was also absent in the
   --  old config never touches the installer-seeded artifact.
   ----------------------------------------------------------------
   function Apply
     (C             : Cfg.Config_T;
      Old           : Cfg.Config_T;
      Boot_Artifact : String;
      Show          : access function (Name : String) return Show_R;
      Set           : access function (Name : String; Want : String)
                                  return Set_R) return Str_Result;

   ----------------------------------------------------------------
   --  verify (sysctl.rs:97): every knob reads back the configured
   --  value and the installed artifact matches the regeneration.
   ----------------------------------------------------------------
   function Verify
     (C             : Cfg.Config_T;
      Boot_Artifact : String;
      Show          : access function (Name : String) return Show_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  state_line (sysctl.rs:123): read the managed knob list from
   --  the INSTALLED artifact and hash their live read-backs.
   --  Installer-seed tolerant: unknown names hash as <missing>,
   --  RPC-refused ones as <unmanaged>.  Returns Ok(String).
   ----------------------------------------------------------------
   function State_Line
     (Boot_Artifact : String;
      Show          : access function (Name : String) return Show_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  drift (sysctl.rs:151): the JSON array for audit/status.
   --  Returned as the SERIALIZED text (serde_json::to_string of
   --  the Value: keys sorted, insertion-ordered entries).
   ----------------------------------------------------------------
   function Drift
     (C             : Cfg.Config_T;
      Boot_Artifact : String;
      Show          : access function (Name : String) return Show_R)
     return String;

end Omnid.Sysctl;
