--  Omnid.Capi — the C ABI over the proved SPARK core. This is the
--  boundary the unproven shell (Rust daemon / C glue) calls through;
--  it is deliberately plain Ada (no SPARK_Mode): address arithmetic and
--  external-buffer overlays live here, outside the proof boundary, so
--  they never pollute the core.
--
--  Layout contract (stable, mirrored by the Rust extern declarations
--  in tests/rust_cabi_demo.rs):
--
--    int omnid_redact(const char *in,  size_t in_len,
--                     char *out, size_t out_cap, size_t *out_len);
--        0 = ok (out_len set), 1 = capacity overflow (fail closed),
--        -1 = invalid args (null, or sizes beyond the core's bounds)
--
--    int omnid_rollback_index(uint64_t len, uint64_t n, uint64_t *target);
--        0 = ok (target set), 1 = n predates history

with Interfaces.C;
with System;

package Omnid.Capi is

   function Omnid_Redact
     (In_Buf  : System.Address;
      In_Len  : Interfaces.C.size_t;
      Out_Buf : System.Address;
      Out_Cap : Interfaces.C.size_t;
      Out_Len : access Interfaces.C.size_t) return Interfaces.C.int
   with
     Export, Convention => C, External_Name => "omnid_redact";

   function Omnid_Rollback_Index
     (Len    : Interfaces.C.unsigned_long_long;
      N      : Interfaces.C.unsigned_long_long;
      Target : access Interfaces.C.unsigned_long_long)
     return Interfaces.C.int
   with
     Export, Convention => C, External_Name => "omnid_rollback_index";

end Omnid.Capi;
