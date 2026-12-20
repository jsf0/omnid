with Omnid.Service_Evidence;
--  Omnid.Bgpd — the W4.5.7 port of src/adapters/bgpd.rs
--  (the BGP daemon adapter, v0.10/v0.11: artifact + SIGHUP reload).
--
--  Function-for-function: generate (the bgpd.conf render — the
--  banner; the v0.11 operator DEFINES first (bgpd.conf(5) section
--  order: sets/macros before filters that reference them); the
--  typed globals AS/router-id/fib-update; neighbor blocks
--  (remote-as, descr, local-address, multihop, route-reflector
--  with the optional cluster ID, the tcp md5sig clause, raw
--  extras); network statements; the GENERATED minimal filter
--  (announce our networks to any, accept from our neighbors —
--  bgpd's default-deny covers the rest); the operator filter
--  rules LAST (first-to-last evaluation, last match wins —
--  operator rules override the generated defaults)), validate
--  (`bgpd -n` over the tmpdir copy), the service-control trio
--  (running/stop/start with the bounded come-up wait),
--  reload_service (SIGHUP — bgpd re-reads the config WITHOUT
--  dropping established sessions; NOT a restart),
--  md5_clause_of/changed_md5_peers (the v0.11.1 key-rotation
--  detector: the artifact carries the literal, so comparing the
--  `tcp md5sig` clause between the old and new artifact is the
--  one signal that catches BOTH a config change AND a
--  secret-file rotation), apply (write the artifact, converge;
--  running+changed -> reload + `bgpctl neighbor <peer> clear`
--  per changed-md5 peer — bgpctl(8): md5sig changes only take
--  effect at session reset; a reset failure restores the previous
--  artifact, reloads/resets the previous session state, and returns
--  an error so the rotation remains visible as retryable work),
--  verify, state_line, drift.
--
--  The md5 secret resolvers (model.rs resolve_md5_key /
--  resolve_md5_password) ported IN THE BODY: the path fence
--  DECISION runs the PROVED core in-language
--  (Omnid.Valid.Valid_Secret_Path — the v1.0.2 traversal fence;
--  error text rendered by the reference arm), the guarded read
--  via Sys.Read_Regfile, and — for the PASSWORD form — the
--  content decision ALSO in the proved core
--  (Omnid.Valid.Valid_Md5_Password).  Fail-closed at generate;
--  the literal lives only in the 0600 artifact.
--
--  SEAMS (recorded liberty, ANONYMOUS access): the ops RPC
--  surface (bgpd_test takes the tmpdir PATH — the chroot-dir
--  existence check lives in the parent's dispatch; running is
--  fixture-backed; stop/start/reload/neighbor_reset are
--  MUTATING, recording only in the differential).  The artifact
--  itself is DIRECT file I/O (Omnid.Artifact_Read /
--  Sys.Atomic_Write — the child may touch this one, unlike
--  iked's parent-owned artifact).  The rotation syslog goes
--  through the REAL Sys.Syslog on both sides (identical
--  messages; not part of the compared transcript).
with Ada.Strings.Unbounded;
with Omnid.Cfg;

package Omnid.Bgpd is

   package US  renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;

   Artifact_Name : constant String := "bgpd.conf";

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
   --  valid_md5_content (bgpd.rs:46): an md5 key's CONTENT
   --  (hex string, even length) — pure, unit-testable without
   --  the secret store.  Err carries the exact Rust text.
   ----------------------------------------------------------------
   function Valid_Md5_Content (V : String) return Str_Result;

   ----------------------------------------------------------------
   --  generate (bgpd.rs:93).  Returns "" when unmanaged.  Fails
   --  closed on an unreadable/invalid md5 secret.
   ----------------------------------------------------------------
   function Generate (C : Cfg.Config_T) return Str_Result;

   ----------------------------------------------------------------
   --  validate (bgpd.rs:166): `bgpd -n` over the tmpdir copy
   --  (the chroot-dir check lives in the parent's BgpdTest).
   ----------------------------------------------------------------
   --  Minted only after validation of these specific bytes. A default
   --  instance is unusable. Later apply/verify never resolve secrets again.
   type Prepared is private;
   function Prepare (C : Cfg.Config_T; Tmpdir : String;
                     Test : access function (Path, Content : String) return Run_R) return Prepared;
   function Outcome (A : Prepared) return Str_Result;
   function Matches (A : Prepared; C : Cfg.Config_T) return Boolean;
   function Validate
     (C      : Cfg.Config_T;
      Tmpdir : String;
      Test   : access function (Path, Content : String) return Run_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  apply (bgpd.rs:264): write the artifact, converge the
   --  service (SIGHUP reload + the per-peer md5 session resets).
   ----------------------------------------------------------------
   function Apply
     (Artifact        : Prepared;
      Old             : Cfg.Config_T;
      Boot_Artifact   : String;
      Running         : access function return Bool_R;
      Stop            : access function return Run_R;
      Start           : access function return Run_R;
      Reload          : access function return Run_R;
      Neighbor_Reset  : access function (Peer : String) return Run_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  verify (bgpd.rs:333)
   ----------------------------------------------------------------
   function Verify
     (C             : Cfg.Config_T;
      Boot_Artifact : String;
      Running       : access function return Bool_R;
      Snapshot      : access constant Prepared := null)
     return Str_Result;

   ----------------------------------------------------------------
   --  state_line (bgpd.rs:354)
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
   --  drift (bgpd.rs:365) — the serialized JSON array.
   ----------------------------------------------------------------
   function Drift
     (C             : Cfg.Config_T;
      Old           : Cfg.Config_T;
      Boot_Artifact : String;
      Running       : access function return Bool_R)
     return String;

private
   type Prepared is record
      Valid : Boolean := False;
      Section : Cfg.Bgpd_Section_T;
      Data, Fault : US.Unbounded_String;
   end record;
end Omnid.Bgpd;
