--  Omnid.Wg — the W4.5.8 port of src/adapters/wg.rs (the
--  WireGuard adapter, v0.7/v0.8/v0.9: declarative diff-apply over
--  wg(8) — NO artifact; secrets travel as FILE PATHS, never argv).
--
--  Function-for-function: parse_wg_output (the wg portion of
--  `ifconfig <iface>` output — two-tab-indented lines are
--  peer-scoped, one-tab keywords interface-level; tx/rx/handshake
--  excluded; per-peer aips SORTED at the end; a stray
--  interface-level line under no peer context ignored), state
--  (via the privileged if_show read), state_line (the Rust
--  `{:?}` Debug form of the parsed state, reproduced
--  byte-for-byte), peer_plan/peer_matches/endpoints_match (the
--  desired-vs-live comparison; hostname-configured endpoints
--  match PRESENCE + PORT only — the kernel holds the last
--  resolved address, which legitimately moves; IP endpoints
--  compare exactly), expected_pubkey (resolve_private_key then
--  X25519 via Omnid.Wgcrypt — the RFC 7748 port, pinned by the
--  6.1 vectors), apply/apply_one (the diff-apply: the private
--  key handed to wg(8) as a 0600 FILE — embedded keys via a
--  transient tmp handoff deleted the moment the RPC returns,
--  private_key_file read by wg(8) DIRECTLY; the self-peer guard;
--  the listen port; peers added/replaced (remove + re-add —
--  proven semantics)/removed with the MANAGED-SUBSET rule
--  (strict or previously-committed); hostname endpoints
--  re-applied on EVERY apply — wg(8) re-resolves, the kernel
--  never does; the psk as a file path; the wgdescr ifconfig
--  extension), sweep_secrets (leftover wg-key-*/wg-psk-* tmp
--  files), verify (the Debug-form mismatch texts), drift (the
--  issues JSON).
--
--  The endpoint parse runs the PROVED core in-language
--  (Omnid.Model.Parse_Endpoint — the strict L1 grammar; the
--  corpus uses endpoints valid under both grammars; the
--  reference's liberal forms are the asserted-divergence
--  classes of W4.2).  endpoint_host_is_ip runs the PROVED
--  Omnid.Net.Parse_Ipv4.  The private-key/PSK file resolution
--  shares the read_secret_file port (path fence via the PROVED
--  OmnIid.Valid.Valid_Secret_Path).
with Ada.Containers.Indefinite_Ordered_Maps;
with Ada.Strings.Unbounded;
with Interfaces;
with Omnid.Boundary.Ifconfig.Replies;
with Omnid.Cfg;

package Omnid.Wg is

   package US  renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;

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

   type Str_Result is record
      Ok  : Boolean;
      Err : US.Unbounded_String;
   end record;

   --  Option<(String, u16)>
   type Ep_R is record
      Present : Boolean := False;
      Host    : US.Unbounded_String;
      Port    : Interfaces.Unsigned_16 := 0;
   end record;

   --  WgPeerState (wg.rs:73): the parsed per-peer live state
   type Wg_Peer_State_T is record
      Descr_Present : Boolean := False;
      Descr         : US.Unbounded_String;
      Psk           : Boolean := False;
      Pka_Present   : Boolean := False;
      Pka           : Interfaces.Unsigned_32 := 0;
      Endpoint      : Ep_R;
      Endpoint_Unavailable : Boolean := False;
      Aips          : Cfg.Str_Vector.Vector;   --  SORTED at parse end
   end record;

   package Wg_Peer_Maps is new Ada.Containers.Indefinite_Ordered_Maps
     (Key_Type => String, Element_Type => Wg_Peer_State_T);

   --  WgIfaceState (wg.rs:66)
   type Wg_Iface_State_T is record
      Observation_Valid : Boolean := True;
      Port_Present  : Boolean := False;
      Port          : Interfaces.Unsigned_16 := 0;
      Pubkey_Present : Boolean := False;
      Pubkey        : US.Unbounded_String;
      Peers         : Wg_Peer_Maps.Map;   --  BTreeMap: sorted keys
   end record;

   package Replies renames Omnid.Boundary.Ifconfig.Replies;
   type State_Result is record
      Status : Replies.Observation_Kind;
      St  : Wg_Iface_State_T;
      Err : US.Unbounded_String;
   end record;

   --  the wg_peer_add seam's argument bundle
   type Peer_Add_Args is record
      Name       : US.Unbounded_String;
      Peer       : US.Unbounded_String;
      Psk_Present : Boolean := False;
      Psk_Path   : US.Unbounded_String;
      Ep         : Ep_R;
      Aips       : Cfg.Str_Vector.Vector;
      Pka_Present : Boolean := False;
      Pka        : Interfaces.Unsigned_32 := 0;
   end record;

   ----------------------------------------------------------------
   --  parse_wg_output (wg.rs:86) — pure.
   ----------------------------------------------------------------
   function Parse_Wg_Output (Out_Text : String)
     return Wg_Iface_State_T;

   ----------------------------------------------------------------
   --  state (wg.rs:139) via the privileged if_show read.
   ----------------------------------------------------------------
   function State
     (Name    : String;
      If_Show : access function (N : String) return Run_R)
     return State_Result;

   ----------------------------------------------------------------
   --  state_line (wg.rs:148): the Rust Debug form, or
   --  "<missing>" only for named absence; Unknown is an error.
   ----------------------------------------------------------------
   function State_Line
     (Name    : String;
      If_Show : access function (N : String) return Run_R)
     return Str_Result;

   --  the Rust `{:?}` of WgIfaceState (public: the harness
   --  prints it for the parser cases)
   function Debug_Image (S : Wg_Iface_State_T) return String;

   ----------------------------------------------------------------
   --  validate (wg.rs:226): model-level checks already ran;
   --  nothing live to probe — always Ok.
   ----------------------------------------------------------------
   function Validate (C : Cfg.Config_T) return Str_Result;

   ----------------------------------------------------------------
   --  sweep_secrets (wg.rs:244): delete leftover wg-key-*/
   ----------------------------------------------------------------
   procedure Sweep_Secrets (Tmp : String);

   ----------------------------------------------------------------
   --  apply (wg.rs:390): the diff-apply over every managed
   --  interface + the leaving-config teardown.
   ----------------------------------------------------------------
   function Apply
     (C            : Cfg.Config_T;
      Old          : Cfg.Config_T;
      Tmp          : String;
      If_Show      : access function (N : String) return Run_R;
      Wg_Key       : access function (Iface : String;
                                      Path  : String) return Run_R;
      Wg_Port      : access function (Iface : String;
                                      Port  : Interfaces.Unsigned_16)
                                      return Run_R;
      Wg_Peer_Del  : access function (Iface : String;
                                       Peer  : String) return Run_R;
      Wg_Peer_Add  : access function (A : Peer_Add_Args) return Run_R;
      Wg_Peer_Descr : access function (Iface : String;
                                        Peer  : String;
                                        Descr : String) return Run_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  verify (wg.rs:416)
   ----------------------------------------------------------------
   function Verify
     (C       : Cfg.Config_T;
      If_Show : access function (N : String) return Run_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  drift (wg.rs:467) — the serialized JSON array.
   ----------------------------------------------------------------
   function Drift
     (C       : Cfg.Config_T;
      Old     : Cfg.Config_T;
      If_Show : access function (N : String) return Run_R)
     return String;

end Omnid.Wg;