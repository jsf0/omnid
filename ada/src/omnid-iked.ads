with Omnid.Service_Evidence;
--  Omnid.Iked — the W4.5.6 port of src/adapters/iked.rs
--  (the IKEv2 daemon adapter, v0.12.0: artifact + service control,
--  the parent-owned-artifact RPC pattern).
--
--  Function-for-function: generate (the iked.conf render — the
--  banner, raw globals, then one single-line ikev2 policy per
--  entry with every clause in its STRICT GRAMMAR POSITION:
--  hosts -> peers -> ike_sas -> child_sas -> ids -> lifetimes ->
--  ikeauth (psk) -> ikecfg -> iface -> filters; extras are
--  bucketed by first token and re-ordered by the adapter),
--  validate (`iked -n` — the parent writes its OWN root-owned
--  validate file, so the tmpdir param of the shared shape is
--  unused and dropped here), apply (deploy via the parent RPC
--  (check_secrecy: the artifact is root-owned 0600 forever,
--  tmp+rename would re-own it to the child) + the convergence
--  matrix: not running -> start with the 8x250ms come-up wait,
--  running+changed -> ikectl reload (NOT SIGHUP — iked's
--  children would die on it), running+unchanged -> nothing,
--  disabled+running -> stop), verify, state_line, drift.
--
--  The PSK literal: resolve_iked_psk (model.rs) ported IN THE
--  BODY — the path fence runs the PROVED core in-language
--  (Omnid.Valid.Valid_Secret_Path, the v1.0.2 traversal fence;
--  error text rendered by the reference arm), then the guarded
--  read (Sys.Read_Regfile — the planted-FIFO refusal) and the
--  even-length-hex/2048-cap content rules.  Fail-closed at
--  generate, before anything is applied; the literal goes ONLY
--  into the 0600 artifact (the bgpd md5 pattern).
--
--  SEAMS (recorded liberty, ANONYMOUS access — the With_Lock
--  idiom): the ops RPC surface.  Show is Result<Option<String>>
--  (Present=False is None — the live ops maps any read error to
--  None, so the stub never errs either); Test takes the artifact
--  TEXT (the parent's own file); Deploy/Stop/Start/Reload are
--  MUTATING, recording only in the differential.
with Ada.Strings.Unbounded;
with Omnid.Cfg;

package Omnid.Iked is

   package US  renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;

   Artifact_Name : constant String := "iked.conf";
   System_Conf   : constant String := "/etc/iked.conf";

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

   --  Result<Option<String>, String>: Present=False is the None
   --  arm (unwrap_or_default "" on the consumer side)
   type Show_R is record
      Ok      : Boolean;
      Present : Boolean := False;
      Content : US.Unbounded_String;
      Err     : US.Unbounded_String;
      Rpc     : US.Unbounded_String;
   end record;

   ----------------------------------------------------------------
   --  generate (iked.rs:150).  Returns "" when unmanaged.  Fails
   --  closed on a bad/missing PSK secret (emit_policy).
   ----------------------------------------------------------------
   function Generate (C : Cfg.Config_T) return Str_Result;

   ----------------------------------------------------------------
   --  validate (iked.rs:173): `iked -n` over the artifact text.
   --  The tmpdir of the shared Rust shape is unused (the parent
   --  writes its own root-owned validate file — check_secrecy
   --  refuses child-owned configs) and is dropped here.
   ----------------------------------------------------------------
   function Validate
     (C    : Cfg.Config_T;
      Test : access function (Text : String) return Run_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  apply (iked.rs:237): deploy via the parent RPC + the
   --  convergence matrix (start / reload / stop).
   ----------------------------------------------------------------
   function Validate_Text
     (Present : Boolean; Text : String; Test : access function (Text : String) return Run_R) return Str_Result;

   function Apply
     (C             : Cfg.Config_T;
      Old           : Cfg.Config_T;
      Boot_Artifact : String;
      Running       : access function return Bool_R;
      Show          : access function return Show_R;
      Deploy        : access function (Text : String) return Run_R;
      Stop          : access function return Run_R;
      Start         : access function return Run_R;
      Reload        : access function return Run_R;
      Artifact       : access constant US.Unbounded_String := null) return Str_Result;

   ----------------------------------------------------------------
   --  verify (iked.rs:283): enabled <-> running and the
   --  installed artifact == regeneration of the committed config.
   ----------------------------------------------------------------
   function Verify
     (C             : Cfg.Config_T;
      Boot_Artifact : String;
      Running       : access function return Bool_R;
      Show          : access function return Show_R;
      Artifact       : access constant US.Unbounded_String := null)
     return Str_Result;

   ----------------------------------------------------------------
   --  state_line (iked.rs:304) — via the Show RPC (the child can
   --  not read the 0600 artifact), sha256 through the proved core.
   ----------------------------------------------------------------
   function Observe
     (Boot_Artifact : String;
      Running       : access function return Bool_R;
      Show          : access function return Show_R)
     return Omnid.Service_Evidence.Result;

   function State_Line
     (Boot_Artifact : String;
      Running       : access function return Bool_R;
      Show          : access function return Show_R)
     return String;

   ----------------------------------------------------------------
   --  drift (iked.rs:316) — the serialized JSON array (the
   --  generate-error arm reports an unreadable/invalid PSK as
   --  drift, fixed by `audit --fix` or restoring the secret).
   ----------------------------------------------------------------
   function Drift
     (C             : Cfg.Config_T;
      Old           : Cfg.Config_T;
      Boot_Artifact : String;
      Running       : access function return Bool_R;
      Show          : access function return Show_R)
     return String;

end Omnid.Iked;