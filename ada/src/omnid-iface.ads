--  Omnid.Iface — the W4.5.9 port of src/adapters/iface.rs (the
--  interface adapter, v0.6-v0.10: declarative diff-apply over
--  ifconfig(8) — managed-subset semantics, `strict` makes ips
--  authoritative; the wireless [interfaces.X.wireless] state
--  lives in the managed /etc/hostname.<X> artifact — netstart(8)
--  applies it at boot, a LIVE radio gets the same ifconfig line
--  applied immediately; the wpakey never crosses the runtime RPC
--  surface).
--
--  Function-for-function: netmask_hex_to_prefix (repeated-"0x"
--  strip, from_str_radix-16, top-contiguous check), parse_
--  ifconfig_output (the .lines() terminator rules; flags/mtu on
--  the FIRST line only — audit M8; description trim; ieee80211
--  status lines with the nwid end-delimiters, print_string()
--  unquoting and the whole-rest token scan; media: lines folded
--  into the wlan state; inet lines with the netmask FOUND BY
--  KEYWORD — the v0.10.2 point-to-point fix), unquote_nwid,
--  wlan_matches (wpakey by presence only), state/state_line
--  (the {:?} hash line, autoconf interfaces hash the address
--  COUNT; the artifact feeds the hash via the PROVED Sha256_Hex),
--  hostname_artifact_path, generate_hostname (the v0.6 keyword
--  order: nwid BEFORE wpakey, media BEFORE mode), sync_hostname_
--  artifact (write-iff-changed, teardown empties it), desired_
--  addrs (through the PROVED Omnid.Net.Parse_Addr_Prefix), cfg_
--  iface, validate, apply (create-when-missing, managed-subset
--  removals, strict removals, mtu/description/link-state,
--  dhcpleased autoconf arm/disarm, the wireless artifact sync +
--  live-radio apply, the leaving-config destroy/managed-subset
--  teardown), verify (the Debug-form mismatch texts), drift (the
--  issues JSON, serde_json key order = SORTED).
--
--  The wpakey_file resolution runs the PROVED path fence
--  in-language (Omnid.Valid.Valid_Secret_Path — the wg/iked
--  pattern); error texts rendered by the reference arm.
with Ada.Containers.Indefinite_Vectors;
with Ada.Strings.Unbounded;
with Interfaces;
with Omnid.Boundary.Ifconfig.Replies;
with Omnid.Cfg;

package Omnid.Iface is

   package US  renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;

   ----------------------------------------------------------------
   --  the ops seam (mirrors the StubOps (code, out, err) tuple;
   --  Ok = False is the RPC error arm, propagated verbatim)
   ----------------------------------------------------------------
   type Run_R is record
      Ok   : Boolean;
      Code : Integer;
      Outp : US.Unbounded_String;
      Err  : US.Unbounded_String;
   end record;

   type Str_Result is record
      Ok  : Boolean;
      Err : US.Unbounded_String;
   end record;

   --  netmask_hex_to_prefix (iface.rs:61): None -> Ok = False
   type Prefix_R is record
      Ok  : Boolean;
      Val : Interfaces.Unsigned_8;
   end record;

   --  WlanState (iface.rs:52)
   type Wlan_State_T is record
      Nwid         : US.Unbounded_String;
      Chan_Present : Boolean := False;
      Chan         : Interfaces.Unsigned_16 := 0;
      Wpakey       : Boolean := False;
      Mode_Present : Boolean := False;
      Mode         : US.Unbounded_String;
      Hostap       : Boolean := False;
   end record;

   --  (String, u8) address pairs — Vec<(String, u8)>
   type Addr_Prefix_T is record
      Addr   : US.Unbounded_String;
      Prefix : Interfaces.Unsigned_8;
   end record;

   package Ap_Vector is new Ada.Containers.Indefinite_Vectors
     (Index_Type => Positive, Element_Type => Addr_Prefix_T);

   --  IfaceState (iface.rs:35)
   type Iface_State_T is record
      Addrs        : Ap_Vector.Vector;
      Mtu_Present  : Boolean := False;
      Mtu          : Interfaces.Unsigned_32 := 0;
      Desc_Present : Boolean := False;
      Desc         : US.Unbounded_String;
      Up           : Boolean := False;
      Autoconf     : Boolean := False;
      Wlan_Present : Boolean := False;
      Wlan         : Wlan_State_T;
   end record;

   package Replies renames Omnid.Boundary.Ifconfig.Replies;
   type State_Result is record
      Status : Replies.Observation_Kind;
      St  : Iface_State_T;
      Err : US.Unbounded_String;
   end record;

   ----------------------------------------------------------------
   --  pure helpers
   ----------------------------------------------------------------
   function Netmask_Hex_To_Prefix (Hex : String) return Prefix_R;

   function Parse_Ifconfig_Output (Out_Text : String)
     return Iface_State_T;

   --  the Rust {:?} Debug form of IfaceState (harness parity aid)
   function Debug_Image (S : Iface_State_T) return String;

   --  hash_line (iface.rs:262)
   function Hash_Line (S : Iface_State_T) return String;

   ----------------------------------------------------------------
   --  state (iface.rs:235) via the privileged if_show read
   ----------------------------------------------------------------
   function State
     (Name    : String;
      If_Show : access function (N : String) return Run_R)
     return State_Result;

   ----------------------------------------------------------------
   --  state_line: the hash line, or "<missing>" on named absence only;
   --  the boot artifact feeds the hash through the PROVED
   --  Sha256_Hex.
   ----------------------------------------------------------------
   function State_Line
     (Name      : String;
      Artifacts : String;
      If_Show   : access function (N : String) return Run_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  hostname_artifact_path (iface.rs:277)
   ----------------------------------------------------------------
   function Hostname_Artifact_Path (Artifacts : String; Name : String)
     return String;

   ----------------------------------------------------------------
   --  resolve_wireless (model.rs:1046): the exactly-one-of
   --  resolver; the file arm runs the PROVED path fence.
   ----------------------------------------------------------------
   type Resolve_Result is record
      Ok  : Boolean;
      W   : Cfg.Wireless_Cfg_T;
      Err : US.Unbounded_String;
   end record;

   function Resolve_Wireless (W : Cfg.Wireless_Cfg_T)
     return Resolve_Result;

   ----------------------------------------------------------------
   --  generate_hostname (iface.rs:288) — takes the RESOLVED
   --  config; the wpakey is the artifact's business only.
   ----------------------------------------------------------------
   function Generate_Hostname (W : Cfg.Wireless_Cfg_T)
     return Str_Result;

   ----------------------------------------------------------------
   --  desired_addrs (iface.rs:334): the ips through the PROVED
   --  core parse.
   ----------------------------------------------------------------
   function Desired_Addrs (Icfg : Cfg.Iface_T)
     return Ap_Vector.Vector;

   ----------------------------------------------------------------
   --  validate (iface.rs:348)
   ----------------------------------------------------------------
   function Validate
     (C       : Cfg.Config_T;
      If_Show : access function (N : String) return Run_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  apply (iface.rs:367): the diff-apply over every managed
   --  interface + the leaving-config teardown.  The mutator
   --  seams RECORD ONLY (the harness).
   ----------------------------------------------------------------
   function Apply
     (C            : Cfg.Config_T;
      Old          : Cfg.Config_T;
      Artifacts    : String;
      If_Show      : access function (N : String) return Run_R;
      If_Create    : access function (N : String) return Run_R;
      If_Destroy   : access function (N : String) return Run_R;
      If_Up        : access function (N : String) return Run_R;
      If_Down      : access function (N : String) return Run_R;
      If_Alias     : access function (N : String;
                                       Addr : String;
                                       Prefix : Interfaces.Unsigned_8)
                                       return Run_R;
      If_Del_Addr  : access function (N : String;
                                       Addr : String) return Run_R;
      If_Mtu       : access function (N : String;
                                       Mtu : Interfaces.Unsigned_32)
                                       return Run_R;
      If_Desc      : access function (N : String;
                                       Desc : String) return Run_R;
      If_Autoconf  : access function (N : String;
                                       On : Boolean) return Run_R;
      If_Wlan_Apply : access function (N : String;
                                        Path : String) return Run_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  verify (iface.rs:538)
   ----------------------------------------------------------------
   function Verify
     (C         : Cfg.Config_T;
      Artifacts : String;
      If_Show   : access function (N : String) return Run_R)
     return Str_Result;

   ----------------------------------------------------------------
   --  drift (iface.rs:602) — the serialized JSON array (serde_json
   --  key order: SORTED).
   ----------------------------------------------------------------
   function Drift
     (C         : Cfg.Config_T;
      Old       : Cfg.Config_T;
      Artifacts : String;
      If_Show   : access function (N : String) return Run_R)
     return String;

end Omnid.Iface;
