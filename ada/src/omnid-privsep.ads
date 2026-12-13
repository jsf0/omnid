--  Omnid.Privsep — the W4.2 shell port of src/privsep.rs (v1.0.4),
--  the privileged-operation RPC gate: typed requests, field-by-field
--  parent-side validation, dispatch to helper argv, and the argv
--  builders.  Plain Ada (Tier-2, unproven by design); the runtime
--  check is tests/run_privsep.sh on r1 against the VERBATIM Rust
--  privsep.rs.
--
--  THE BIG W4.2 INTEGRATION: every address/prefix/hostname/wg-key
--  DECISION runs inside the GNATprove-proved SPARK core, called
--  IN-LANGUAGE (no C ABI): Valid_Addr/Valid_Prefix/Valid_Aip ->
--  Omnid.Net.Parse_Ipv4/Parse_Addr_Prefix (the strict L1 grammar),
--  BgpdNeighborReset -> Omnid.Net.Valid_Ip46, endpoint hosts ->
--  Omnid.Valid.Valid_Hostname, wg keys -> Omnid.Model.Valid_Wg_Key.
--  This is the parent's security gate running on proved code — the
--  in-language continuation of the v1.2.0 W1(b) Capi pattern.
--
--  Recorded liberty (asserted in the differential, the L1 family):
--  the strict grammar REJECTS the v1.x-liberal '+1.2.3.4' octet and
--  '/024' plen forms that the retained Rust parse_ipv4 still
--  accepts — the same strictness the shipped endpoint grammar has.
--
--  Deliberately NOT compared: Error DETAIL text (shell territory).
--  The one exception: the sysctl-setter refusal is a parent-chosen
--  constant, transcribed verbatim and compared.
with Interfaces;
with Ada.Strings.Unbounded;
with Omnid.Sys;

package Omnid.Privsep is

   package US renames Ada.Strings.Unbounded;
   subtype String_Vector is Omnid.Sys.String_Vector;

   use type Interfaces.Unsigned_32;

   --  privsep.rs:19-30 (plus sys.rs WG)
   PFCTL           : constant String := "/sbin/pfctl";
   IFCONFIG        : constant String := "/sbin/ifconfig";
   ROUTE           : constant String := "/sbin/route";
   DHCPD           : constant String := "/usr/sbin/dhcpd";
   PGREP           : constant String := "/usr/bin/pgrep";
   PKILL           : constant String := "/usr/bin/pkill";
   UNBOUND         : constant String := "/usr/sbin/unbound";
   UNBOUNDCHECKCONF : constant String := "/usr/sbin/unbound-checkconf";
   BGPD            : constant String := "/usr/sbin/bgpd";
   BGPCTL          : constant String := "/usr/sbin/bgpctl";
   IKED            : constant String := "/sbin/iked";
   IKECTL          : constant String := "/usr/sbin/ikectl";

   --  the sysctl-setter refusal (privsep.rs:663-665, verbatim)
   Sysctl_Served_By_Setter : constant String :=
     "sysctl requests are served by the sysctl-setter, not this dispatch";

   ----------------------------------------------------------------
   --  PrivReq (privsep.rs:36-199): typed, closed set.  Plain-Ada
   --  fat record: the Kind discriminates which fields are meaningful
   --  (the shell layer; not SPARK).
   ----------------------------------------------------------------
   type Req_Kind is
     (Rq_Bootstrap, Rq_Ping,
      Rq_PfValidate, Rq_PfLoad, Rq_PfRules, Rq_PfInfo,
      Rq_IfShow, Rq_IfCreate, Rq_IfDestroy, Rq_IfUp, Rq_IfDown,
      Rq_IfAlias, Rq_IfDelAddr, Rq_IfMtu, Rq_IfDesc,
      Rq_RouteGet, Rq_RouteAdd, Rq_RouteDelete,
      Rq_WgSetKey, Rq_WgSetPort, Rq_WgSetPeer, Rq_WgPeerRemove,
      Rq_WgSetDescr,
      Rq_DhcpdTest, Rq_DhcpdRunning, Rq_DhcpdStop, Rq_DhcpdStart,
      Rq_UnboundTest, Rq_UnboundRunning, Rq_UnboundStop,
      Rq_UnboundStart,
      Rq_BgpdTest, Rq_BgpdRunning, Rq_BgpdStop, Rq_BgpdStart,
      Rq_BgpdReload, Rq_BgpdNeighborReset,
      Rq_IkedTest, Rq_IkedDeploy, Rq_IkedShow, Rq_IkedRunning,
      Rq_IkedStop, Rq_IkedStart, Rq_IkedReload,
      Rq_SysctlSet, Rq_SysctlShow,
      Rq_IfAutoconf, Rq_IfWlanApply,
      Rq_DhcpLeasedRunning, Rq_ResolvDeploy, Rq_ResolvShow,
      Rq_UnboundFilePublish, Rq_UnboundFileDelete);

   type Req_T is record
      Kind        : Req_Kind := Rq_Ping;
      Iface       : US.Unbounded_String;
      Path        : US.Unbounded_String;
      Addr        : US.Unbounded_String;   --  IfAlias/IfDelAddr addr,
                                            --  BgpdNeighborReset peer
      Prefix_Len  : Natural := 0;          --  IfAlias
      Gw          : US.Unbounded_String;   --  RouteAdd
      Has_Gw      : Boolean := False;      --  RouteAdd gw option
      Iface_Route : Boolean := False;      --  RouteAdd iface flag
      Peer        : US.Unbounded_String;   --  wg peers
      Port        : Natural := 0;          --  wg port / endpoint port
      Has_Psk     : Boolean := False;
      Psk_Path    : US.Unbounded_String;
      Has_Endpoint : Boolean := False;
      Ep_Host     : US.Unbounded_String;
      Aips        : String_Vector;         --  WgSetPeer
      Has_Pka     : Boolean := False;
      Pka         : Natural := 0;
      Descr       : US.Unbounded_String;   --  IfDesc / WgSetDescr
      Mtu         : Interfaces.Unsigned_32 := 0;
      Ifaces      : String_Vector;         --  DhcpdStart
      On          : Boolean := False;      --  IfAutoconf
      Content     : US.Unbounded_String;   --  IkedTest / IkedDeploy
      Name        : US.Unbounded_String;   --  sysctl
      Value       : US.Unbounded_String;   --  sysctl
   end record;

   ----------------------------------------------------------------
   --  PrivRsp (privsep.rs:201-207)
   ----------------------------------------------------------------
   type Rsp_Kind is
     (Rsp_Bootstrap, Rsp_Ok, Rsp_Output, Rsp_Error);

   type Rsp_T is record
      Kind   : Rsp_Kind := Rsp_Error;
      Uid    : Interfaces.Unsigned_32 := 0;
      Gid    : Interfaces.Unsigned_32 := 0;
      Code   : Integer := 0;
      Stdout : US.Unbounded_String;
      Stderr : US.Unbounded_String;
      Detail : US.Unbounded_String;
   end record;

   ----------------------------------------------------------------
   --  parent-side validators (privsep.rs:211-342).  Boolean form
   --  (the differential compares ok/err, never the error text).
   ----------------------------------------------------------------
   function Valid_Iface (S : String) return Boolean;
   function Valid_Path (S : String) return Boolean;

   --  v0.13.3 pentest class: every path the parent will OPEN must
   --  name a REGULAR FILE (lstat semantics; symlinks refused; a
   --  missing path passes — the consumer errors on ENOENT)
   function Valid_Regfile (S : String) return Boolean;

   function Valid_Addr (S : String) return Boolean;
   function Valid_Prefix (S : String) return Boolean;
   function Valid_Aip (S : String) return Boolean;
   function Valid_Wg_B64_Key (S : String) return Boolean;
   function Valid_Sysctl_Name (S : String) return Boolean;
   function Valid_Sysctl_Value (S : String) return Boolean;
   function Valid_Desc (S : String) return Boolean;

   --  the field-by-field gate (privsep.rs:346-486)
   function Validate (R : Req_T) return Boolean;

   ----------------------------------------------------------------
   --  argv builders (pure; exact vectors differentially tested)
   ----------------------------------------------------------------
   type Argv_Result is record
      Ok   : Boolean;
      Argv : String_Vector;
   end record;

   --  netstart's per-line ifconfig action, token-revalidated
   --  (privsep.rs:495-519)
   function Wlan_Apply_Argv (Text, Iface : String) return Argv_Result;

   --  privsep.rs:760-786
   function Wg_Set_Peer_Argv
     (Iface, Peer, Psk_Path : String;
      Has_Psk              : Boolean;
      Ep_Host              : String;
      Ep_Port              : Natural;
      Has_Endpoint         : Boolean;
      Aips                 : String_Vector;
      Pka                  : Natural;
      Has_Pka              : Boolean) return String_Vector;

   --  privsep.rs:797-814 (route(8) -net vs -host forms)
   function Route_Argv
     (Cmd, Prefix : String;
      Gw          : String;
      Has_Gw      : Boolean;
      Iface       : Boolean) return String_Vector;

   ----------------------------------------------------------------
   --  dispatch (privsep.rs:524-709): validate, then map to helper
   --  argv and run.  The ONLY parent code that touches the OS.
   ----------------------------------------------------------------
   function Dispatch
     (R   : Req_T;
      Uid : Interfaces.Unsigned_32;
      Gid : Interfaces.Unsigned_32) return Rsp_T;

end Omnid.Privsep;
