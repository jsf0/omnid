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
--
--  Validator exports (W1(b) live wiring, the Omnid.Valid core):
--  TRI-STATE decision, so the shell can fall back on the -1 class —
--        1  = proved ACCEPT
--        0  = proved REJECT (the decision is final: the v2.0 accept
--             language ships live; the shell only renders text)
--       -1  = invalid args / outside the proved domain (the caller
--             falls back to its retained implementation)
--
--    int omnid_valid_mac(const char *in, size_t in_len,
--                        char *out, size_t out_cap);
--        accept => out holds the 17-byte canonical lowercase image
--
--    int omnid_valid_hostname(const char *in, size_t in_len);
--    int omnid_valid_md5_password(const char *in, size_t in_len);
--    int omnid_valid_secret_name(const char *in, size_t in_len);
--    int omnid_valid_secret_path(const char *in, size_t in_len);
--    int omnid_valid_wg_iface_name(const char *in, size_t in_len);
--    int omnid_valid_pf_table_entry(const char *in, size_t in_len);
--    int omnid_valid_pf_net(const char *in, size_t in_len);
--
--    int omnid_parse_endpoint(const char *in, size_t in_len,
--                             uint64_t *colon, uint64_t *port);
--        accept => *colon = 0-based byte offset of the LAST ':'
--                  (host = in[..*colon]), *port in 1 .. 65535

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

   ------------------------------------------------------------------
   --  Validator exports (Omnid.Valid; tri-state: 1 accept / 0 reject
   --  / -1 outside the proved domain — the caller falls back).
   ------------------------------------------------------------------

   function Omnid_Valid_Mac
     (In_Buf  : System.Address;
      In_Len  : Interfaces.C.size_t;
      Out_Buf : System.Address;
      Out_Cap : Interfaces.C.size_t) return Interfaces.C.int
   with
     Export, Convention => C, External_Name => "omnid_valid_mac";

   function Omnid_Valid_Hostname
     (In_Buf : System.Address;
      In_Len : Interfaces.C.size_t) return Interfaces.C.int
   with
     Export, Convention => C, External_Name => "omnid_valid_hostname";

   function Omnid_Parse_Endpoint
     (In_Buf : System.Address;
      In_Len : Interfaces.C.size_t;
      Colon  : access Interfaces.C.unsigned_long_long;
      Port   : access Interfaces.C.unsigned_long_long)
     return Interfaces.C.int
   with
     Export, Convention => C, External_Name => "omnid_parse_endpoint";

   function Omnid_Valid_Md5_Password
     (In_Buf : System.Address;
      In_Len : Interfaces.C.size_t) return Interfaces.C.int
   with
     Export, Convention => C, External_Name => "omnid_valid_md5_password";

   function Omnid_Valid_Secret_Name
     (In_Buf : System.Address;
      In_Len : Interfaces.C.size_t) return Interfaces.C.int
   with
     Export, Convention => C, External_Name => "omnid_valid_secret_name";

   function Omnid_Valid_Secret_Path
     (In_Buf : System.Address;
      In_Len : Interfaces.C.size_t) return Interfaces.C.int
   with
     Export, Convention => C, External_Name => "omnid_valid_secret_path";

   function Omnid_Valid_Wg_Iface_Name
     (In_Buf : System.Address;
      In_Len : Interfaces.C.size_t) return Interfaces.C.int
   with
     Export, Convention => C, External_Name => "omnid_valid_wg_iface_name";

   function Omnid_Valid_Pf_Table_Entry
     (In_Buf : System.Address;
      In_Len : Interfaces.C.size_t) return Interfaces.C.int
   with
     Export, Convention => C, External_Name => "omnid_valid_pf_table_entry";

   function Omnid_Valid_Pf_Net
     (In_Buf : System.Address;
      In_Len : Interfaces.C.size_t) return Interfaces.C.int
   with
     Export, Convention => C, External_Name => "omnid_valid_pf_net";

end Omnid.Capi;
