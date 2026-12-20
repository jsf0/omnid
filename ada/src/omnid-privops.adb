with Omnid.Boundary.Observations;
with Ada.Strings.Unbounded;
with Omnid.Bgpd;
with Omnid.Cfg;
with Omnid.Dhcpd;
with Omnid.Iface;
with Omnid.Iked;
with Omnid.Pf;
with Omnid.Privsep;
with Omnid.Proto;
with Omnid.Resolver;
with Omnid.Route;
with Omnid.Rpc;
with Omnid.Sys;
with Omnid.Sysctl;
with Omnid.Unbound;
with Omnid.Wg;

package body Omnid.Privops is
   use type Iface.Replies.Observation_Kind;
   package P   renames Omnid.Privsep;
   package R   renames Omnid.Rpc;
   package Reg renames Omnid.Registry;
   package US  renames Ada.Strings.Unbounded;

   use type P.Rsp_Kind;
   use type Sys.Line_Kind;
   use type Interfaces.Unsigned_64;
   use type Interfaces.C.int;

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;
   function Txt (U : US.Unbounded_String) return String
     renames US.To_String;

   protected type Client_T is
      procedure Open (Socket_Fd : Interfaces.C.int);
      procedure Call (Req : P.Req_T; Answer : out R.Rsp_Result);
   private
      Fd       : Interfaces.C.int := -1;
      Conn     : Sys.Conn_State;
      Poisoned : Boolean := False;
   end Client_T;

   protected body Client_T is
      procedure Open (Socket_Fd : Interfaces.C.int) is
      begin
         Fd := Socket_Fd;
         Poisoned := False;
         Sys.Set_Socket_Timeouts (Fd, 30);
         Sys.Conn_Open (Conn, Fd);
      end Open;

      procedure Call (Req : P.Req_T; Answer : out R.Rsp_Result) is
         W : Sys.Op_Status;
      begin
         if Fd < 0 then
            Answer := (Ok => False, Rsp => (others => <>),
                       Err => +"rpc: channel is not initialized");
            return;
         end if;
         if Poisoned then
            Answer := (Ok => False, Rsp => (others => <>),
                       Err => +"rpc: channel poisoned after I/O failure");
            return;
         end if;
         W := Proto.Write_Line (Fd, R.Encode_Req (Req));
         if not W.Ok then
            Poisoned := True;
            Answer := (Ok => False, Rsp => (others => <>),
                       Err => +("rpc write: " & Txt (W.Err)));
            return;
         end if;
         declare
            L : constant Sys.Line_Result :=
              Sys.Read_Line_Capped (Conn, 16 * 2**20);
         begin
            if L.Kind /= Sys.Line_Ok
              or else Proto.Trim (Txt (L.Line))'Length = 0
            then
               Poisoned := True;
               Answer := (Ok => False, Rsp => (others => <>),
                          Err => +"rpc: parent closed or response overflow");
               return;
            end if;
            Answer := R.Decode_Rsp (Txt (L.Line));
            if not Answer.Ok then
               --  A malformed parent response is not safe to resynchronize
               --  heuristically.  Restart through the existing liveness path.
               Poisoned := True;
            end if;
         end;
      end Call;
   end Client_T;

   Client : Client_T;

   procedure Init (Fd : Interfaces.C.int) is
   begin
      Client.Open (Fd);
   end Init;

   function Bootstrap return Bootstrap_R is
      A : R.Rsp_Result;
   begin
      Client.Call ((Kind => P.Rq_Bootstrap, others => <>), A);
      if not A.Ok then
         return (Ok => False, Err => A.Err, others => <>);
      elsif A.Rsp.Kind /= P.Rsp_Bootstrap then
         return (Ok => False, Err => +"unexpected bootstrap response",
                 others => <>);
      end if;
      return (Ok => True, Uid => A.Rsp.Uid, Gid => A.Rsp.Gid,
              Err => US.Null_Unbounded_String);
   end Bootstrap;

   function Ping return Boolean is
      A : R.Rsp_Result;
   begin
      Client.Call ((Kind => P.Rq_Ping, others => <>), A);
      return A.Ok and then A.Rsp.Kind = P.Rsp_Ok;
   end Ping;

   type Exec_R is record
      Ok   : Boolean := False;
      Code : Integer := -1;
      Outp : US.Unbounded_String;
      Err  : US.Unbounded_String;
      Rpc  : US.Unbounded_String;
   end record;

   function Exec (Req : P.Req_T) return Exec_R is
      A : R.Rsp_Result;
   begin
      Client.Call (Req, A);
      if not A.Ok then
         return (Ok => False, Rpc => A.Err, others => <>);
      end if;
      case A.Rsp.Kind is
         when P.Rsp_Output =>
            return (Ok => True, Code => A.Rsp.Code,
                    Outp => A.Rsp.Stdout, Err => A.Rsp.Stderr,
                    Rpc => US.Null_Unbounded_String);
         when P.Rsp_Error =>
            return (Ok => False,
                    Rpc => +("parent rejected: " & Txt (A.Rsp.Detail)),
                    others => <>);
         when others =>
            return (Ok => False, Rpc => +"unexpected rpc response",
                    others => <>);
      end case;
   end Exec;

   function To_Iface (A : Exec_R) return Iface.Run_R is
     (Ok => A.Ok, Code => A.Code, Outp => A.Outp,
      Err => (if A.Ok then A.Err else A.Rpc));
   function To_Pf (A : Exec_R) return Pf.Run_R is
     (Ok => A.Ok, Code => A.Code, Outp => A.Outp,
      Err => (if A.Ok then A.Err else A.Rpc));
   function To_Wg (A : Exec_R) return Wg.Run_R is
     (Ok => A.Ok, Code => A.Code, Outp => A.Outp,
      Err => A.Err, Rpc => A.Rpc);
   function To_Route (A : Exec_R) return Route.Run_R is
     (Ok => A.Ok, Code => A.Code, Outp => A.Outp,
      Err => A.Err, Rpc => A.Rpc);
   function To_Dhcpd (A : Exec_R) return Dhcpd.Run_R is
     (Ok => A.Ok, Code => A.Code, Outp => A.Outp,
      Err => A.Err, Rpc => A.Rpc);
   function To_Unbound (A : Exec_R) return Unbound.Run_R is
     (Ok => A.Ok, Code => A.Code, Outp => A.Outp,
      Err => A.Err, Rpc => A.Rpc);
   function To_Bgpd (A : Exec_R) return Bgpd.Run_R is
     (Ok => A.Ok, Code => A.Code, Outp => A.Outp,
      Err => A.Err, Rpc => A.Rpc);
   function To_Iked (A : Exec_R) return Iked.Run_R is
     (Ok => A.Ok, Code => A.Code, Outp => A.Outp,
      Err => A.Err, Rpc => A.Rpc);

   function Sysctl_Show (Name : String) return Sysctl.Show_R is
      A : constant Exec_R := Exec
        ((Kind => P.Rq_SysctlShow, Name => +Name, others => <>));
   begin
      if not A.Ok or else A.Code not in 0 | 1 then
         return (Ok => False, Err => (if A.Ok then A.Err else A.Rpc), others => <>);
      end if;
      return (Ok => True, Found => A.Code = 0,
              Value => (if A.Code = 0 then A.Outp
                        else US.Null_Unbounded_String),
              Err => US.Null_Unbounded_String);
   end Sysctl_Show;

   function Sysctl_Set (Name, Want : String) return Sysctl.Set_R is
      A : constant Exec_R := Exec
        ((Kind => P.Rq_SysctlSet, Name => +Name, Value => +Want,
          others => <>));
   begin
      return (Ok => A.Ok, Code => A.Code, Outp => A.Outp,
              Err => A.Err, Rpc => A.Rpc);
   end Sysctl_Set;

   function Iface_If_Show (N : String) return Iface.Run_R is
     (To_Iface (Exec ((Kind => P.Rq_IfShow, Iface => +N, others => <>))));
   function If_Create (N : String) return Iface.Run_R is
     (To_Iface (Exec ((Kind => P.Rq_IfCreate, Iface => +N, others => <>))));
   function If_Destroy (N : String) return Iface.Run_R is
     (To_Iface (Exec ((Kind => P.Rq_IfDestroy, Iface => +N, others => <>))));
   function If_Up (N : String) return Iface.Run_R is
     (To_Iface (Exec ((Kind => P.Rq_IfUp, Iface => +N, others => <>))));
   function If_Down (N : String) return Iface.Run_R is
     (To_Iface (Exec ((Kind => P.Rq_IfDown, Iface => +N, others => <>))));
   function If_Alias
     (N, Addr : String; Prefix : Interfaces.Unsigned_8)
     return Iface.Run_R is
     (To_Iface (Exec
       ((Kind => P.Rq_IfAlias, Iface => +N, Addr => +Addr,
         Prefix_Len => Natural (Prefix), others => <>))));
   function If_Del_Addr (N, Addr : String) return Iface.Run_R is
     (To_Iface (Exec
       ((Kind => P.Rq_IfDelAddr, Iface => +N, Addr => +Addr, others => <>))));
   function If_Mtu
     (N : String; Mtu : Interfaces.Unsigned_32) return Iface.Run_R is
     (To_Iface (Exec
       ((Kind => P.Rq_IfMtu, Iface => +N, Mtu => Mtu, others => <>))));
   function If_Desc (N, Desc : String) return Iface.Run_R is
     (To_Iface (Exec
       ((Kind => P.Rq_IfDesc, Iface => +N, Descr => +Desc, others => <>))));
   function If_Autoconf (N : String; On : Boolean) return Iface.Run_R is
     (To_Iface (Exec
       ((Kind => P.Rq_IfAutoconf, Iface => +N, On => On, others => <>))));
   function If_Wlan_Apply (N, Path : String) return Iface.Run_R is
     (To_Iface (Exec
       ((Kind => P.Rq_IfWlanApply, Iface => +N, Path => +Path, others => <>))));

   function Wg_If_Show (N : String) return Wg.Run_R is
     (To_Wg (Exec ((Kind => P.Rq_IfShow, Iface => +N, others => <>))));
   function Wg_Key (Iface_Name, Path : String) return Wg.Run_R is
     (To_Wg (Exec
       ((Kind => P.Rq_WgSetKey, Iface => +Iface_Name, Path => +Path,
         others => <>))));
   function Wg_Port
     (Iface_Name : String; Port : Interfaces.Unsigned_16) return Wg.Run_R is
     (To_Wg (Exec
       ((Kind => P.Rq_WgSetPort, Iface => +Iface_Name,
         Port => Natural (Port), others => <>))));
   function Wg_Peer_Del (Iface_Name, Peer : String) return Wg.Run_R is
     (To_Wg (Exec
       ((Kind => P.Rq_WgPeerRemove, Iface => +Iface_Name, Peer => +Peer,
         others => <>))));
   function Wg_Peer_Descr
     (Iface_Name, Peer, Descr : String) return Wg.Run_R is
     (To_Wg (Exec
       ((Kind => P.Rq_WgSetDescr, Iface => +Iface_Name, Peer => +Peer,
         Descr => +Descr, others => <>))));

   function Wg_Peer_Add (A : Wg.Peer_Add_Args) return Wg.Run_R is
      Req : P.Req_T :=
        (Kind => P.Rq_WgSetPeer, Iface => A.Name, Peer => A.Peer,
         Has_Psk => A.Psk_Present, Psk_Path => A.Psk_Path,
         Has_Endpoint => A.Ep.Present, Ep_Host => A.Ep.Host,
         Port => Natural (A.Ep.Port), Has_Pka => A.Pka_Present,
         Pka => Natural (A.Pka), others => <>);
      C : Cfg.Str_Vector.Cursor := Cfg.Str_Vector.First (A.Aips);
   begin
      while Cfg.Str_Vector.Has_Element (C) loop
         Req.Aips.Append (Cfg.Str_Vector.Element (C));
         Cfg.Str_Vector.Next (C);
      end loop;
      return To_Wg (Exec (Req));
   end Wg_Peer_Add;

   function Route_Get (Q : String) return Route.Run_R is
     (To_Route (Exec ((Kind => P.Rq_RouteGet, Addr => +Q, others => <>))));
   function Route_Add (Q, Gw : String; Iface : Boolean) return Route.Run_R is
     (To_Route (Exec
       ((Kind => P.Rq_RouteAdd, Addr => +Q, Gw => +Gw, Has_Gw => True,
         Iface_Route => Iface, others => <>))));
   function Route_Del (Q : String) return Route.Run_R is
     (To_Route (Exec ((Kind => P.Rq_RouteDelete, Addr => +Q, others => <>))));

   function Route_Iface (Ifn : String) return Route.Iface_R is
      S : constant Iface.State_Result := Iface.State (Ifn, Iface_If_Show'Access);
      V : Cfg.Ipv4_Vector.Vector;
      C : Iface.Ap_Vector.Cursor := Iface.Ap_Vector.First (S.St.Addrs);
   begin
      if S.Status /= Iface.Replies.Present then
         return (Ok => False, Addrs => V, Err => S.Err);
      end if;
      while Iface.Ap_Vector.Has_Element (C) loop
         V.Append (Txt (Iface.Ap_Vector.Element (C).Addr));
         Iface.Ap_Vector.Next (C);
      end loop;
      return (Ok => True, Addrs => V, Err => US.Null_Unbounded_String);
   end Route_Iface;

   function Pf_Validate (Path : String) return Pf.Run_R is
     (To_Pf (Exec ((Kind => P.Rq_PfValidate, Path => +Path, others => <>))));
   function Pf_Load (Path : String) return Pf.Run_R is
     (To_Pf (Exec ((Kind => P.Rq_PfLoad, Path => +Path, others => <>))));
   function Pf_Rules return Pf.Run_R is
     (To_Pf (Exec ((Kind => P.Rq_PfRules, others => <>))));
   function Pf_Info return Pf.Run_R is
     (To_Pf (Exec ((Kind => P.Rq_PfInfo, others => <>))));

   function Dhcpd_Test (Path : String) return Dhcpd.Run_R is
     (To_Dhcpd (Exec ((Kind => P.Rq_DhcpdTest, Path => +Path, others => <>))));
   package O renames Omnid.Boundary.Observations;
   use type O.Status;
   function Dhcpd_Running return Dhcpd.Bool_R is
      A : constant Exec_R := Exec ((Kind => P.Rq_DhcpdRunning, others => <>));
      State : constant O.Status := O.Pgrep (A.Ok, A.Code, Txt (A.Outp), Txt (A.Err));
   begin
      return (Ok => State /= O.Unknown, Value => State = O.Present,
              Err => (if not A.Ok then A.Rpc elsif State = O.Unknown then +"process observation unavailable" else US.Null_Unbounded_String));
   end Dhcpd_Running;
   function Dhcpd_Stop return Dhcpd.Run_R is
     (To_Dhcpd (Exec ((Kind => P.Rq_DhcpdStop, others => <>))));
   function Dhcpd_Start
     (Listen : Cfg.Str_Vector.Vector) return Dhcpd.Run_R is
      Req : P.Req_T := (Kind => P.Rq_DhcpdStart, others => <>);
      C : Cfg.Str_Vector.Cursor := Cfg.Str_Vector.First (Listen);
   begin
      while Cfg.Str_Vector.Has_Element (C) loop
         Req.Ifaces.Append (Cfg.Str_Vector.Element (C));
         Cfg.Str_Vector.Next (C);
      end loop;
      return To_Dhcpd (Exec (Req));
   end Dhcpd_Start;

   function Unbound_Test (Path : String) return Unbound.Run_R is
     (To_Unbound (Exec ((Kind => P.Rq_UnboundTest, Path => +Path, others => <>))));
   function Unbound_Running return Unbound.Bool_R is
      A : constant Exec_R := Exec ((Kind => P.Rq_UnboundRunning, others => <>));
      State : constant O.Status := O.Pgrep (A.Ok, A.Code, Txt (A.Outp), Txt (A.Err));
   begin
      return (Ok => State /= O.Unknown, Value => State = O.Present,
              Err => (if not A.Ok then A.Rpc elsif State = O.Unknown then +"process observation unavailable" else US.Null_Unbounded_String));
   end Unbound_Running;
   function Unbound_Stop return Unbound.Run_R is
     (To_Unbound (Exec ((Kind => P.Rq_UnboundStop, others => <>))));
   function Unbound_Start return Unbound.Run_R is
     (To_Unbound (Exec ((Kind => P.Rq_UnboundStart, others => <>))));
   function Unbound_File_Publish (Name : String) return Unbound.Run_R is
     (To_Unbound
       (Exec ((Kind => P.Rq_UnboundFilePublish, Name => +Name, others => <>))));
   function Unbound_File_Delete (Name : String) return Unbound.Run_R is
     (To_Unbound
       (Exec ((Kind => P.Rq_UnboundFileDelete, Name => +Name, others => <>))));
   function Unbound_Iface (Ifn : String) return Unbound.Iface_R is
      S : constant Iface.State_Result := Iface.State (Ifn, Iface_If_Show'Access);
      V : Cfg.Str_Vector.Vector;
      C : Iface.Ap_Vector.Cursor := Iface.Ap_Vector.First (S.St.Addrs);
   begin
      if S.Status /= Iface.Replies.Present then
         return (Ok => False, Addrs => V, Err => S.Err);
      end if;
      while Iface.Ap_Vector.Has_Element (C) loop
         V.Append (Txt (Iface.Ap_Vector.Element (C).Addr));
         Iface.Ap_Vector.Next (C);
      end loop;
      return (Ok => True, Addrs => V, Err => US.Null_Unbounded_String);
   end Unbound_Iface;

   function Bgpd_Test (Path, Content : String) return Bgpd.Run_R is
      pragma Unreferenced (Path); -- never reopen a child-controlled name
   begin
      return To_Bgpd (Exec ((Kind => P.Rq_BgpdTest, Content => +Content, others => <>)));
   end Bgpd_Test;
   function Bgpd_Running return Bgpd.Bool_R is
      A : constant Exec_R := Exec ((Kind => P.Rq_BgpdRunning, others => <>));
      State : constant O.Status := O.Pgrep (A.Ok, A.Code, Txt (A.Outp), Txt (A.Err));
   begin
      return (Ok => State /= O.Unknown, Value => State = O.Present,
              Err => (if not A.Ok then A.Rpc elsif State = O.Unknown then +"process observation unavailable" else US.Null_Unbounded_String));
   end Bgpd_Running;
   function Bgpd_Stop return Bgpd.Run_R is
     (To_Bgpd (Exec ((Kind => P.Rq_BgpdStop, others => <>))));
   function Bgpd_Start return Bgpd.Run_R is
     (To_Bgpd (Exec ((Kind => P.Rq_BgpdStart, others => <>))));
   function Bgpd_Reload return Bgpd.Run_R is
     (To_Bgpd (Exec ((Kind => P.Rq_BgpdReload, others => <>))));
   function Bgpd_Neighbor_Reset (Peer : String) return Bgpd.Run_R is
     (To_Bgpd (Exec
       ((Kind => P.Rq_BgpdNeighborReset, Addr => +Peer, others => <>))));

   function Iked_Test (Text : String) return Iked.Run_R is
     (To_Iked (Exec ((Kind => P.Rq_IkedTest, Content => +Text, others => <>))));
   function Iked_Running return Iked.Bool_R is
      A : constant Exec_R := Exec ((Kind => P.Rq_IkedRunning, others => <>));
      State : constant O.Status := O.Pgrep (A.Ok, A.Code, Txt (A.Outp), Txt (A.Err));
   begin
      return (Ok => State /= O.Unknown, Value => State = O.Present,
              Err => (if not A.Ok then A.Rpc elsif State = O.Unknown then +"process observation unavailable" else US.Null_Unbounded_String));
   end Iked_Running;
   function Iked_Show return Iked.Show_R is
      A : constant Exec_R := Exec ((Kind => P.Rq_IkedShow, others => <>));
   begin
      if not A.Ok or else A.Code not in 0 | 1 then
         return (Ok => False, Rpc => (if A.Ok then A.Err else A.Rpc), others => <>);
      end if;
      return (Ok => True, Present => A.Code = 0,
              Content => (if A.Code = 0 then A.Outp
                          else US.Null_Unbounded_String),
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end Iked_Show;
   function Iked_Deploy (Text : String) return Iked.Run_R is
     (To_Iked (Exec ((Kind => P.Rq_IkedDeploy, Content => +Text, others => <>))));
   function Iked_Stop return Iked.Run_R is
     (To_Iked (Exec ((Kind => P.Rq_IkedStop, others => <>))));
   function Iked_Start return Iked.Run_R is
     (To_Iked (Exec ((Kind => P.Rq_IkedStart, others => <>))));
   function Iked_Reload return Iked.Run_R is
     (To_Iked (Exec ((Kind => P.Rq_IkedReload, others => <>))));

   function Resolv_Show return Resolver.Show_R is
      A : constant Exec_R := Exec ((Kind => P.Rq_ResolvShow, others => <>));
   begin
      if not A.Ok or else A.Code not in 0 | 1 then
         return (Ok => False, Err => (if A.Ok then A.Err else A.Rpc), others => <>);
      end if;
      return (Ok => True, Found => A.Code = 0,
              Value => (if A.Code = 0 then A.Outp
                        else US.Null_Unbounded_String),
              Err => US.Null_Unbounded_String);
   end Resolv_Show;
   function Resolv_Running return Resolver.Bool_R is
      A : constant Exec_R := Exec ((Kind => P.Rq_DhcpLeasedRunning, others => <>));
      State : constant O.Status := O.Pgrep (A.Ok, A.Code, Txt (A.Outp), Txt (A.Err));
   begin
      return (Ok => State /= O.Unknown, Value => State = O.Present,
              Err => (if not A.Ok then A.Rpc elsif State = O.Unknown then +"process observation unavailable" else US.Null_Unbounded_String));
   end Resolv_Running;
   function Resolv_Deploy (Path : String) return Resolver.Deploy_R is
      A : constant Exec_R := Exec
        ((Kind => P.Rq_ResolvDeploy, Path => +Path, others => <>));
   begin
      return (Ok => A.Ok, Code => A.Code, Outp => A.Outp,
              Err => A.Err, Rpc => A.Rpc);
   end Resolv_Deploy;

   function Ops_Bundle return Reg.Ops_Bundle is
   begin
      return
        (Sysctl_Show => Sysctl_Show'Access,
         Sysctl_Set => Sysctl_Set'Access,
         Iface_If_Show => Iface_If_Show'Access,
         If_Create => If_Create'Access,
         If_Destroy => If_Destroy'Access,
         If_Up => If_Up'Access,
         If_Down => If_Down'Access,
         If_Alias => If_Alias'Access,
         If_Del_Addr => If_Del_Addr'Access,
         If_Mtu => If_Mtu'Access,
         If_Desc => If_Desc'Access,
         If_Autoconf => If_Autoconf'Access,
         If_Wlan_Apply => If_Wlan_Apply'Access,
         Wg_If_Show => Wg_If_Show'Access,
         Wg_Key => Wg_Key'Access,
         Wg_Port => Wg_Port'Access,
         Wg_Peer_Del => Wg_Peer_Del'Access,
         Wg_Peer_Add => Wg_Peer_Add'Access,
         Wg_Peer_Descr => Wg_Peer_Descr'Access,
         Route_Get => Route_Get'Access,
         Route_Add => Route_Add'Access,
         Route_Del => Route_Del'Access,
         Route_Iface => Route_Iface'Access,
         Pf_Validate => Pf_Validate'Access,
         Pf_Load => Pf_Load'Access,
         Pf_Rules => Pf_Rules'Access,
         Pf_Info => Pf_Info'Access,
         Dhcpd_Test => Dhcpd_Test'Access,
         Dhcpd_Running => Dhcpd_Running'Access,
         Dhcpd_Stop => Dhcpd_Stop'Access,
         Dhcpd_Start => Dhcpd_Start'Access,
         Unbound_Test => Unbound_Test'Access,
         Unbound_Running => Unbound_Running'Access,
         Unbound_Iface => Unbound_Iface'Access,
         Unbound_Stop => Unbound_Stop'Access,
         Unbound_Start => Unbound_Start'Access,
         Unbound_File_Publish => Unbound_File_Publish'Access,
         Unbound_File_Delete => Unbound_File_Delete'Access,
         Bgpd_Test => Bgpd_Test'Access,
         Bgpd_Running => Bgpd_Running'Access,
         Bgpd_Stop => Bgpd_Stop'Access,
         Bgpd_Start => Bgpd_Start'Access,
         Bgpd_Reload => Bgpd_Reload'Access,
         Bgpd_Neighbor_Reset => Bgpd_Neighbor_Reset'Access,
         Iked_Test => Iked_Test'Access,
         Iked_Running => Iked_Running'Access,
         Iked_Show => Iked_Show'Access,
         Iked_Deploy => Iked_Deploy'Access,
         Iked_Stop => Iked_Stop'Access,
         Iked_Start => Iked_Start'Access,
         Iked_Reload => Iked_Reload'Access,
         Resolv_Show => Resolv_Show'Access,
         Resolv_Running => Resolv_Running'Access,
         Resolv_Deploy => Resolv_Deploy'Access);
   end Ops_Bundle;
end Omnid.Privops;
