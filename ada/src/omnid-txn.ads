--  Omnid.Txn — the W4.6.2 port of src/txn.rs (v1.0.4, 1284 LOC):
--  the transaction state machine — the component every other
--  network OS fakes or omits.
--
--  Commit and revert are THE SAME operation with different desired
--  configs: parse -> validate (all adapters) -> snapshot -> WAL ->
--  apply (registry dependency order) -> verify -> record -> [arm
--  commit-confirm].  Rollback needs no imperative inverse journal —
--  it re-deploys the old config through the same machinery.  Failure
--  at any stage after snapshot triggers the revert ladder (target
--  -> rescue), and every revert is itself verified (expect-hash).
--
--  Proved-core integration (in-language):
--    * Redact_Secrets IS OmnIid.Redact.Redact_Text (the v2.0 L3
--      proved core — the deliberate divergences from the retained
--      v1.x reference are asserted per side in the differential).
--    * The rollback bounds (v1.0.1 pentest finding: n = u64::MAX
--      wrapped the old i64 arithmetic into an out-of-bounds index)
--      are compared in u64 BEFORE any index math — the same
--      invariant the proved Omnid.History.Rollback_Index contract
--      pins; the reference arithmetic here stays as the oracle.
--    * Every hash rides Sys.Sha256_Hex over the PROVED OmnIid.Sha256.
--    * parse_cfg = Toml.Parse + Cfg.Check (the W4.7 front end +
--      the semantic trust boundary).
--
--  API shape: every entry point returns the SAME serde_json document
--  its Rust counterpart returns (Jsonx value; the renderers are
--  byte-parity with serde_json::to_string_pretty — sorted keys,
--  BTreeMap parity).  Each mutating op runs under Store.With_Lock
--  (the v1.0.1 panic-safe flock critical section).
with Interfaces;
with Ada.Strings.Unbounded;
with Omnid.Cfg;
with Omnid.Jsonx;
with Omnid.Registry;
with Omnid.Store;
with Omnid.Sys;

package Omnid.Txn is

   package St  renames Omnid.Store;
   package Sys renames Omnid.Sys;
   package US  renames Ada.Strings.Unbounded;
   package Reg renames Omnid.Registry;
   package Jx  renames Omnid.Jsonx;

   ----------------------------------------------------------------
   --  new_txn_id (txn.rs:31): "t" + now_ms as 12 lowercase hex
   ----------------------------------------------------------------
   function New_Txn_Id return String;

   ----------------------------------------------------------------
   --  parse_cfg (txn.rs:35): Config::parse + check — the stage 1
   --  gate every deploy runs first.
   ----------------------------------------------------------------
   type Parse_Cfg_R (Ok : Boolean) is record
      case Ok is
         when True =>
            Conf : Cfg.Config_T;
         when False =>
            Err  : Ada.Strings.Unbounded.Unbounded_String;
      end case;
   end record;

   function Parse_Cfg (Text : String; Strict_Fields : Boolean := False)
     return Parse_Cfg_R;

   ----------------------------------------------------------------
   --  rescue_blob (txn.rs:44): the config of last resort —
   --  management protection + default deny, nothing else.  The
   --  ladder's bottom rung keeps SSH alive by construction.
   ----------------------------------------------------------------
   function Rescue_Blob return String;

   ----------------------------------------------------------------
   --  the boot artifact paths (txn.rs:56-98) — /etc/pf.conf and
   --  friends symlink here; all daemon writes stay in /var/omnid.
   ----------------------------------------------------------------
   function Store_Paths (S : St.Store_T)
     return Reg.Store_Paths_T;
   function Boot_Artifact (S : St.Store_T) return String;
   function Dhcpd_Boot_Artifact (S : St.Store_T) return String;
   function Unbound_Boot_Artifact (S : St.Store_T) return String;
   function Sysctl_Boot_Artifact (S : St.Store_T) return String;
   function Dhcpleased_Artifact (S : St.Store_T) return String;
   function Resolv_Artifact (S : St.Store_T) return String;
   function Resolv_Seed (S : St.Store_T) return String;

   ----------------------------------------------------------------
   --  the API (returns the serde_json document of the reference)
   ----------------------------------------------------------------

   --  commit (txn.rs:310): the unified pipeline; Confirm_Present
   --  arms the commit-confirm timer (the deadline survives SSH
   --  loss AND daemon restarts — it lives in pending.json).
   function Commit
     (S               : St.Store_T;
      Ops             : Reg.Ops_Bundle;
      Confirm_Present : Boolean;
      Confirm_Secs    : Interfaces.Unsigned_64;
      Comment         : String) return Jx.Json_Value;

   --  confirm (txn.rs:385): disarm the pending commit-confirm.
   function Confirm (S : St.Store_T) return Jx.Json_Value;

   --  rollback (txn.rs:407): `rollback N` — revert to the config
   --  N commits back (Junos semantics); with no N, revert the
   --  pending commit-confirm immediately.
   function Rollback
     (S         : St.Store_T;
      Ops       : Reg.Ops_Bundle;
      N_Present : Boolean;
      N         : Interfaces.Unsigned_64) return Jx.Json_Value;

   --  expiry_revert (txn.rs:514): the daemon timer / startup path —
   --  runs even if SSH is dead; the guarantee that motivated the
   --  whole design.
   function Expiry_Revert
     (S : St.Store_T; Ops : Reg.Ops_Bundle) return Jx.Json_Value;

   --  crash_recovery (txn.rs:566): a leftover WAL means a commit
   --  died mid-apply; re-deploy committed.  v0.13.3: only REGULAR
   --  *.json files count (a planted directory is not evidence).
   function Crash_Recovery
     (S : St.Store_T; Ops : Reg.Ops_Bundle) return Jx.Json_Value;

   --  check (txn.rs:605): parse + validate WITHOUT applying.
   function Check
     (S : St.Store_T; Ops : Reg.Ops_Bundle) return Jx.Json_Value;

   --  diff (txn.rs:672): candidate vs committed over normalized
   --  TOML, secrets redacted.
   function Diff (S : St.Store_T) return Jx.Json_Value;

   --  status (txn.rs:696)
   function Status
     (S : St.Store_T; Ops : Reg.Ops_Bundle) return Jx.Json_Value;

   --  history (txn.rs:763)
   function History (S : St.Store_T) return Jx.Json_Value;

   --  audit (txn.rs:786): drift at every layer; Fix re-deploys
   --  the committed config through the same pipeline.
   function Audit
     (S   : St.Store_T;
      Ops : Reg.Ops_Bundle;
      Fix : Boolean) return Jx.Json_Value;

   --  repair_if_drift (txn.rs:938): the watcher entry — repair
   --  only when a managed artifact drifted (which one is in the
   --  event, with sha prefixes, never contents).
   function Repair_If_Drift
     (S : St.Store_T; Ops : Reg.Ops_Bundle) return Jx.Json_Value;

   --  quarantine_canonical (txn.rs:1054): hand edits to the
   --  canonical config are stashed and the committed blob restored
   --  — nothing reaches the running system without a verified
   --  commit.
   function Quarantine_Canonical
     (S : St.Store_T) return Jx.Json_Value;

   --  load (txn.rs:1089): adopt config text as the new candidate
   --  (validated, NOT applied; the daemon never reads arbitrary
   --  paths — unveil stays tight).
   function Load
     (S : St.Store_T; Content : String) return Jx.Json_Value;

   ----------------------------------------------------------------
   --  redact_secrets (txn.rs:631): the PROVED core (OmnIid.Redact)
   --  — no embedded private_key/preshared_key/wpakey VALUE can
   --  reach a terminal or log, by construction.
   ----------------------------------------------------------------
   Max_Redact_Input  : constant := 2 * Sys.Max_Hash_Input;
   Max_Redact_Output : constant := 30 * 1024 * 1024 + 16;

   type Redact_Result (Ok : Boolean) is record
      case Ok is
         when True  => Text : US.Unbounded_String;
         when False => Err  : US.Unbounded_String;
      end case;
   end record;

   --  Streaming, heap-backed redaction. Invalid size/base or an output-bound
   --  failure is explicit and carries no original text. Two config inputs may
   --  contribute to one diff, hence the 2 MiB input bound.
   function Redact_Secrets_Checked (Text : String) return Redact_Result;

   --  Compatibility for differential callers: identical successful output;
   --  failure suppresses output completely instead of returning raw secrets.
   --  New production callers must use Redact_Secrets_Checked.
   function Redact_Secrets (Text : String) return String;

end Omnid.Txn;
