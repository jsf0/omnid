--  Omnid.Pf — the W4.5.10 port of src/pf.rs (the v0.1 reference
--  adapter: pf.conf generation, pfctl validation/load, the
--  marker-rule verify, and the transaction-id-independent
--  state hash).
--
--  Function-for-function: one_or_many (a single item renders bare,
--  several render "{ a, b }"), ports_literal, generate (banner,
--  the omnid txn line, "set skip on lo", the marker table
--  <omnid_m_<txn>> + its never-matching pass rule, the config
--  tables in BTreeMap order, the injected management protection
--  BEFORE the operator rules), validate (atomic_write to
--  <tmpdir>/validate.conf + the privileged pf_validate read; the
--  "pfctl -n rejected ruleset" text), state_hash (pf_rules dump,
--  marker lines FILTERED so the hash is txn-id independent, the
--  PROVED Sha256_Hex), is_enabled (pf_info contains
--  "Status: Enabled"), apply_cfg/apply (atomic boot-artifact
--  write + pf_load; "pfctl -f failed"), verify (enabled + the
--  marker present; the three reference texts).
with Ada.Strings.Unbounded;
with Omnid.Cfg;

package Omnid.Pf is

   package US  renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;

   --  the ops seam (the (code, out, err) tuple; Ok = False is the
   --  RPC error arm, propagated verbatim)
   type Run_R is record
      Ok   : Boolean;
      Code : Integer;
      Outp : US.Unbounded_String;
      Err  : US.Unbounded_String;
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
   --  generate (pf.rs:37) — pure
   ----------------------------------------------------------------
   function Generate (C : Cfg.Config_T; Txn_Id : String)
     return String;

   ----------------------------------------------------------------
   --  validate (pf.rs:76): pfctl -n dry-run through the
   --  privileged seam; the artifact lands in <Tmpdir>/validate.conf
   ----------------------------------------------------------------
   function Validate
     (Text   : String;
      Tmpdir : String;
      Pf_Validate : access function (Path : String) return Run_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  state_hash (pf.rs:91): the marker-filtered kernel dump,
   --  hashed with the PROVED core
   ----------------------------------------------------------------
   function State_Hash
     (Pf_Rules : access function return Run_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  is_enabled (pf.rs:108)
   ----------------------------------------------------------------
   function Is_Enabled
     (Pf_Info : access function return Run_R)
     return Bool_R;

   ----------------------------------------------------------------
   --  apply_cfg / apply (pf.rs:119, :131)
   ----------------------------------------------------------------
   function Apply_Cfg
     (C            : Cfg.Config_T;
      Txn_Id       : String;
      Boot_Artifact : String;
      Pf_Load      : access function (Path : String) return Run_R)
     return Str_Result;

   function Apply
     (Text         : String;
      Boot_Artifact : String;
      Pf_Load      : access function (Path : String) return Run_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  verify (pf.rs:143): pf enabled AND this txn's marker live
   ----------------------------------------------------------------
   function Verify
     (Txn_Id  : String;
      Pf_Info : access function return Run_R;
      Pf_Rules : access function return Run_R)
     return Str_Result;

end Omnid.Pf;
