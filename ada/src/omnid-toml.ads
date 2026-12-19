--  Omnid.Toml — the W4.7a TOML front end (RENDER direction).
--
--  DECIDED 2026-12-06 (SPARK-PORT-PLAN.md open question 1): a
--  hand-written, differential-pinned TOML front end in plain Ada
--  (unproven shell), trust boundary at the PROVED semantic layer
--  (model::check / Omnid.Valid).  This half reproduces toml 0.8.23's
--  to_string_pretty (toml_edit 0.22.27's pretty encoder) BYTE FOR
--  BYTE over Cfg.Config_T — the Config::normalized() / rescue_blob
--  parity that txn.rs's diff, deploy and audit paths require.
--
--  Every format rule below was probe-pinned against the verbatim
--  Rust oracle (ada/tests/sys_oracle, mode "toml"); the corpus in
--  w4_toml_test.adb re-derives the same cases and the differential
--  (run_toml.sh) keeps them byte-identical.
--
--  The parse direction (toml::from_str parity incl. error texts) is
--  W4.7b and lands in this same package.
with Ada.Strings.Unbounded;
with Omnid.Cfg;

package Omnid.Toml is

   --  model.rs Config::normalized(): toml::to_string_pretty on the
   --  config record.  Deterministic: struct fields in declaration
   --  order, maps sorted (BTreeMap parity), Options omitted.
   function Render (C : Cfg.Config_T) return String;

   --  naming parity with model.rs (normalized())
   function Normalize (C : Cfg.Config_T) return String renames Render;

   --  Operator-display form.  Typed configuration is byte-identical to Render.
   --  Native documents are opaque because they may contain native credentials:
   --  their source is represented by SHA-256 rather than displayed verbatim.
   --  This never affects canonical storage, artifact generation, or rollback.
   function Render_For_Display (C : Cfg.Config_T) return Cfg.Text_Result_T;

   --  model.rs Config::parse(): toml::from_str with the
   --  "toml parse: " prefix on errors.  Ok carries the semantic
   --  config; Err carries the FULL byte-parity error text (the
   --  "toml parse: TOML parse error at line L, column C / snippet /
   --  caret / message" block exactly as the toml 0.8.23 crate
   --  renders it through model.rs).
   type Parse_Result_T (Ok : Boolean) is record
      case Ok is
         when True =>
            Conf : Cfg.Config_T;
         when False =>
            Err : Ada.Strings.Unbounded.Unbounded_String;
      end case;
   end record;

   --  New loads use strict field names. Retain the legacy decoder for
   --  reading existing revisions during audit and recovery.
   function Parse (S : String; Strict_Fields : Boolean := False)
     return Parse_Result_T;

end Omnid.Toml;
