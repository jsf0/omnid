--  Omnid.Privsep body — the privsep.rs transcription.  See the
--  spec header for the proved-core integration and the recorded
--  L1 liberty.
with Ada.Containers;
with Ada.Strings.Fixed;
with Ada.Strings.Unbounded;
with Interfaces;
with Interfaces.C;
with Omnid.Boundary.Ifconfig;
with Omnid.Ifconfig_Submit;
with Omnid.Csys;
with Omnid.Model;
with Omnid.Net;
with Omnid.Sys;
with Omnid.Valid;

package body Omnid.Privsep is

   package If_Boundary renames Omnid.Boundary.Ifconfig;
   package IC   renames Interfaces.C;
   package SF   renames Ada.Strings.Fixed;
   package Sys  renames Omnid.Sys;
   package Csys renames Omnid.Csys;

   use type IC.int;
   use type IC.unsigned;
   use type Ada.Containers.Count_Type;
   use type Interfaces.Unsigned_64;
   use type Omnid.Sys.Read_Kind;

   function "+" (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   function U (S : US.Unbounded_String) return String
     renames US.To_String;

   --  the proved core's recorded input bound (Net.Max_Input = 2**27;
   --  every real privsep field is tiny — oversize reads as invalid,
   --  a recorded simplification like the W1(b) wrappers)
   Max_Core_Input : constant := Omnid.Net.Max_Input;

   function Dec (N : Natural) return String is
      S : constant String := Integer'Image (N);
   begin
      if S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end Dec;

   function Dec (N : Interfaces.Unsigned_32) return String is
      S : constant String := Interfaces.Unsigned_32'Image (N);
   begin
      if S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end Dec;

   ----------------------------------------------------------------
   --  charset helpers (the Rust is_ascii_* checks)
   ----------------------------------------------------------------
   function Is_Lower_Or_Digit (C : Character) return Boolean is
   begin
      return (C in 'a' .. 'z') or else (C in '0' .. '9');
   end Is_Lower_Or_Digit;

   function Is_Alnum (C : Character) return Boolean is
   begin
      return (C in 'a' .. 'z') or else (C in 'A' .. 'Z')
        or else (C in '0' .. '9');
   end Is_Alnum;

   function Is_Graphic (C : Character) return Boolean is
   begin
      return Character'Pos (C) in 16#21# .. 16#7E#;
   end Is_Graphic;

   ----------------------------------------------------------------
   --  proved-core bridges: 1-based rebase (the contracts want
   --  S'First >= 1; the length guard is the recorded bound)
   ----------------------------------------------------------------
   function Core_Msg (S : String) return String is
      Msg : constant String (1 .. S'Length) := S;
   begin
      return Msg;
   end Core_Msg;

   ----------------------------------------------------------------
   --  validators (privsep.rs:211-342)
   ----------------------------------------------------------------

   function Valid_Iface (S : String) return Boolean is
     (If_Boundary.Valid_Name (S));

   function Valid_Unbound_File_Name (S : String) return Boolean is
   begin
      if S'Length = 0 or else S'Length > 64
        or else not Is_Alnum (S (S'First))
      then
         return False;
      end if;
      for C of S loop
         if not Is_Alnum (C) and then C /= '.' and then C /= '_'
           and then C /= '-'
         then
            return False;
         end if;
      end loop;
      return True;
   end Valid_Unbound_File_Name;

   function Valid_Path (S : String) return Boolean is
      Head : constant String := "/var/omnid/";
   begin
      if S'Length < Head'Length
        or else S (S'First .. S'First + Head'Length - 1) /= Head
      then
         return False;
      end if;
      if S'Length >= 128 then
         return False;
      end if;
      if SF.Index (S, "..") /= 0 then
         return False;
      end if;
      for I in S'Range loop
         if not Is_Alnum (S (I))
           and then S (I) /= '/' and then S (I) /= '.'
           and then S (I) /= '_' and then S (I) /= '-'
         then
            return False;
         end if;
      end loop;
      return True;
   end Valid_Path;

   function Valid_Regfile (S : String) return Boolean is
      St : Csys.Stat_T;
   begin
      if not Valid_Path (S) then
         return False;
      end if;
      --  lstat semantics: a symlink is refused outright; ENOENT
      --  passes — the consumer errors cleanly on it
      if Csys.C_Lstat (IC.To_C (S), St) = 0
        and then (St.Mode and Csys.S_Ifmt) /= Csys.S_Ifreg
      then
         return False;
      end if;
      return True;
   end Valid_Regfile;

   function Valid_Addr (S : String) return Boolean is
     (If_Boundary.Valid_Address (S));

   function Valid_Prefix (S : String) return Boolean is
   begin
      if S'Length > Max_Core_Input then
         return False;
      end if;
      return Omnid.Net.Parse_Addr_Prefix (Core_Msg (S)).Ok;
   end Valid_Prefix;

   function Valid_Aip (S : String) return Boolean is
   begin
      --  /32 IS allowed here (cryptokey routing, not kernel routes)
      return Valid_Prefix (S);
   end Valid_Aip;

   function Valid_Wg_B64_Key (S : String) return Boolean is
   begin
      if S'Length > Max_Core_Input then
         return False;
      end if;
      return Omnid.Model.Valid_Wg_Key (Core_Msg (S));
   end Valid_Wg_B64_Key;

   function Valid_Sysctl_Name (S : String) return Boolean is
   begin
      if S'Length = 0 or else S'Length > 64 then
         return False;
      end if;
      for I in S'Range loop
         if not Is_Lower_Or_Digit (S (I))
           and then S (I) /= '.' and then S (I) /= '_'
         then
            return False;
         end if;
      end loop;
      --  >= 2 non-empty dot-separated labels (at least one dot)
      if SF.Index (S, ".") = 0
        or else S (S'First) = '.' or else S (S'Last) = '.'
        or else SF.Index (S, "..") /= 0
      then
         return False;
      end if;
      return True;
   end Valid_Sysctl_Name;

   function Valid_Sysctl_Value (S : String) return Boolean is
   begin
      if S'Length = 0 or else S'Length > 128 then
         return False;
      end if;
      if S (S'First) = '-' then
         return False;
      end if;
      if SF.Index (S, "=") /= 0 then
         return False;
      end if;
      for I in S'Range loop
         if not Is_Graphic (S (I)) then
            return False;
         end if;
      end loop;
      return True;
   end Valid_Sysctl_Value;

   function Valid_Desc (S : String) return Boolean is
   begin
      if S'Length = 0 or else S'Length > 128 then
         return False;
      end if;
      if S (S'First) = '-' then
         return False;
      end if;
      for I in S'Range loop
         if not Is_Graphic (S (I)) and then S (I) /= ' ' then
            return False;
         end if;
      end loop;
      return True;
   end Valid_Desc;

   --  endpoint hosts (privsep.rs:402-414): IPv4 literal or a
   --  hostname — both decided by the PROVED core
   function Valid_Endpoint_Host (S : String) return Boolean is
   begin
      if S'Length > Max_Core_Input then
         return False;
      end if;
      if Omnid.Net.Parse_Ipv4 (Core_Msg (S)).Ok then
         return True;
      end if;
      return Omnid.Valid.Valid_Hostname (Core_Msg (S));
   end Valid_Endpoint_Host;

   ----------------------------------------------------------------
   --  validate (privsep.rs:346-486): the field-by-field gate
   ----------------------------------------------------------------
   function Validate (R : Req_T) return Boolean is
      use type Interfaces.Unsigned_32;
   begin
      case R.Kind is
         when Rq_Bootstrap | Rq_Ping | Rq_PfRules | Rq_PfInfo =>
            return True;

         when Rq_PfValidate | Rq_PfLoad =>
            return Valid_Regfile (U (R.Path));

         when Rq_IfShow =>
            return If_Boundary.Accepted (If_Boundary.Show (U (R.Iface)));

         when Rq_IfCreate | Rq_IfDestroy | Rq_IfUp
            | Rq_IfDown =>
            return Valid_Iface (U (R.Iface));

         when Rq_IfAlias =>
            return If_Boundary.Accepted
              (If_Boundary.Add_Alias (U (R.Iface), U (R.Addr), R.Prefix_Len));

         when Rq_IfDelAddr =>
            return Valid_Iface (U (R.Iface))
              and then Valid_Addr (U (R.Addr));

         when Rq_IfMtu =>
            return Valid_Iface (U (R.Iface))
              and then R.Mtu /= 0 and then R.Mtu <= 1_000_000;

         when Rq_IfDesc =>
            return Valid_Iface (U (R.Iface))
              and then Valid_Desc (U (R.Descr));

         when Rq_RouteGet | Rq_RouteDelete =>
            return Valid_Prefix (U (R.Addr));

         when Rq_RouteAdd =>
            return Valid_Prefix (U (R.Addr))
              and then Valid_Addr (U (R.Gw));

         when Rq_WgSetKey =>
            return Valid_Iface (U (R.Iface))
              and then Valid_Regfile (U (R.Path));

         when Rq_WgSetPort =>
            return Valid_Iface (U (R.Iface)) and then R.Port /= 0;

         when Rq_WgSetPeer =>
            if not Valid_Iface (U (R.Iface))
              or else not Valid_Wg_B64_Key (U (R.Peer))
            then
               return False;
            end if;
            if R.Has_Psk and then not Valid_Regfile (U (R.Psk_Path))
            then
               return False;
            end if;
            if R.Has_Endpoint
              and then (not Valid_Endpoint_Host (U (R.Ep_Host))
                          or else R.Port = 0)
            then
               return False;
            end if;
            if R.Aips.Length = 0 then
               return False;
            end if;
            for Ix in 1 .. Natural (R.Aips.Length) loop
               if not Valid_Aip (R.Aips.Element (Ix)) then
                  return False;
               end if;
            end loop;
            if R.Has_Pka and then (R.Pka = 0 or else R.Pka > 3600)
            then
               return False;
            end if;
            return True;

         when Rq_WgPeerRemove =>
            return Valid_Iface (U (R.Iface))
              and then Valid_Wg_B64_Key (U (R.Peer));

         when Rq_WgSetDescr =>
            return Valid_Iface (U (R.Iface))
              and then Valid_Wg_B64_Key (U (R.Peer))
              and then Valid_Desc (U (R.Descr));

         when Rq_DhcpdTest =>
            return Valid_Regfile (U (R.Path));

         when Rq_DhcpdRunning | Rq_DhcpdStop =>
            return True;

         when Rq_DhcpdStart =>
            if R.Ifaces.Length = 0 or else R.Ifaces.Length > 8 then
               return False;
            end if;
            for Ix in 1 .. Natural (R.Ifaces.Length) loop
               if not Valid_Iface (R.Ifaces.Element (Ix)) then
                  return False;
               end if;
               for Jx in 1 .. Ix - 1 loop
                  if R.Ifaces.Element (Jx)
                    = R.Ifaces.Element (Ix)
                  then
                     return False;
                  end if;
               end loop;
            end loop;
            return True;

         when Rq_UnboundTest =>
            return Valid_Regfile (U (R.Path));

         when Rq_UnboundRunning | Rq_UnboundStop
           | Rq_UnboundStart =>
           return True;
         when Rq_UnboundFilePublish | Rq_UnboundFileDelete =>
           return Valid_Unbound_File_Name (U (R.Name));

         when Rq_BgpdTest =>
            return Valid_Regfile (U (R.Path));

         when Rq_BgpdRunning | Rq_BgpdStop | Rq_BgpdStart
            | Rq_BgpdReload =>
            return True;

         when Rq_BgpdNeighborReset =>
            if U (R.Addr)'Length > Max_Core_Input then
               return False;
            end if;
            return Omnid.Net.Valid_Ip46 (Core_Msg (U (R.Addr)));

         when Rq_IkedTest | Rq_IkedDeploy =>
            return U (R.Content)'Length <= 64 * 1024;

         when Rq_IkedShow | Rq_IkedRunning | Rq_IkedStop
            | Rq_IkedStart | Rq_IkedReload =>
            return True;

         when Rq_SysctlSet =>
            return Valid_Sysctl_Name (U (R.Name))
              and then Valid_Sysctl_Value (U (R.Value));

         when Rq_SysctlShow =>
            return Valid_Sysctl_Name (U (R.Name));

         when Rq_IfAutoconf =>
            return Valid_Iface (U (R.Iface));

         when Rq_IfWlanApply =>
            return Valid_Iface (U (R.Iface))
              and then Valid_Regfile (U (R.Path));

         when Rq_DhcpLeasedRunning =>
            return True;

         when Rq_ResolvDeploy =>
            return Valid_Regfile (U (R.Path));

         when Rq_ResolvShow =>
            return True;
      end case;
   end Validate;

   ----------------------------------------------------------------
   --  wlan_apply_argv (privsep.rs:495-519): .lines() semantics (LF
   --  split, one trailing CR of a CRLF terminator stripped, no
   --  phantom final line for a trailing LF), trim, comment skip,
   --  whitespace split, every token re-validated — the parent
   --  trusts nothing, not even its own child's artifacts
   ----------------------------------------------------------------
   function Is_Ws (C : Character) return Boolean is
   begin
      case C is
         when ' ' | ASCII.HT | ASCII.LF | ASCII.CR | ASCII.VT
            | ASCII.FF =>
            return True;
         when others =>
            return False;
      end case;
   end Is_Ws;

   function Trimmed (S : String) return String is
      F : Natural := S'First;
      L : Natural := S'Last;
   begin
      while F <= L and then Is_Ws (S (F)) loop
         F := F + 1;
      end loop;
      while L >= F and then Is_Ws (S (L)) loop
         L := L - 1;
      end loop;
      if L < F then
         return "";
      end if;
      return S (F .. L);
   end Trimmed;

   type Line_Eval is (Line_Skip, Line_Ok, Line_Bad);

   --  tokenize one applicable line and apply the token gate;
   --  fills Toks on Line_Ok
   function Eval_Wlan_Line
     (Line : String;
      Toks : out String_Vector) return Line_Eval
   is
      I, J : Natural;
      Bad  : Boolean := False;
   begin
      I := Line'First;
      while I <= Line'Last loop
         while I <= Line'Last and then Is_Ws (Line (I)) loop
            I := I + 1;
         end loop;
         exit when I > Line'Last;
         J := I;
         while J <= Line'Last and then not Is_Ws (Line (J)) loop
            J := J + 1;
         end loop;
         Toks.Append (Line (I .. J - 1));
         I := J;
      end loop;
      if Toks.Length > 32 then
         return Line_Bad;
      end if;
      for Ix in 1 .. Natural (Toks.Length) loop
         declare
            Tok : constant String := Toks.Element (Ix);
         begin
            if Tok'Length = 0
              or else Tok (Tok'First) = '-'
              or else Tok'Length > 128
            then
               Bad := True;
            else
               for K in Tok'Range loop
                  if not Is_Graphic (Tok (K)) then
                     Bad := True;
                  end if;
               end loop;
            end if;
         end;
      end loop;
      if Bad then
         return Line_Bad;
      end if;
      return Line_Ok;
   end Eval_Wlan_Line;

   function Wlan_Apply_Argv (Text, Iface : String)
     return Argv_Result
   is
      Pos  : Natural := Text'First;
      Argv : String_Vector;
   begin
      --  .lines(): while there is a line at Pos (a final LF gives
      --  one harmless empty iteration, no phantom line)
      while Pos <= Text'Last + 1 loop
         declare
            Eol : Natural := Pos;
         begin
            while Eol <= Text'Last
              and then Text (Eol) /= ASCII.LF
            loop
               Eol := Eol + 1;
            end loop;
            --  constants, never shrink-assigned (pitfall 65): a
            --  final LF yields the null slice, exactly Rust lines()
            declare
               Raw  : constant String := Text (Pos .. Eol - 1);
               Line : constant String :=
                 (if Raw'Length > 0
                    and then Raw (Raw'Last) = ASCII.CR
                  then Raw (Raw'First .. Raw'Last - 1)
                  else Raw);
            begin
               Pos := Eol + 1;

               declare
                  T    : constant String := Trimmed (Line);
                  Toks : String_Vector;
               begin
                  if T'Length = 0 or else T (T'First) = '#' then
                     null;   --  comment or blank: keep scanning
                  else
                     case Eval_Wlan_Line (T, Toks) is
                        when Line_Bad =>
                           return Argv_Result'(False, Argv);
                        when Line_Ok =>
                           Argv.Append (Iface);
                           for Ix in 1 .. Natural (Toks.Length) loop
                              Argv.Append (Toks.Element (Ix));
                           end loop;
                           return Argv_Result'(True, Argv);
                        when Line_Skip =>
                           null;   --  not reachable (empty handled)
                     end case;
                  end if;
               end;
            end;
         end;
      end loop;
      return Argv_Result'(False, Argv);   --  no applicable line
   end Wlan_Apply_Argv;

   ----------------------------------------------------------------
   --  wg_set_peer_argv (privsep.rs:760-786) — argv-hygiene: never a
   --  secret; the psk travels as a FILE PATH, the peer key is
   --  public, endpoint is one addr:port token, aips comma-joined
   ----------------------------------------------------------------
   function Wg_Set_Peer_Argv
     (Iface, Peer, Psk_Path : String;
      Has_Psk              : Boolean;
      Ep_Host              : String;
      Ep_Port              : Natural;
      Has_Endpoint         : Boolean;
      Aips                 : String_Vector;
      Pka                  : Natural;
      Has_Pka              : Boolean) return String_Vector
   is
      Argv : String_Vector;
   begin
      Argv.Append ("set");
      Argv.Append (Iface);
      Argv.Append ("peer");
      Argv.Append (Peer);
      if Has_Psk then
         Argv.Append ("preshared-key");
         Argv.Append (Psk_Path);
      end if;
      if Has_Endpoint then
         Argv.Append ("endpoint");
         Argv.Append (Ep_Host & ":" & Dec (Ep_Port));
      end if;
      if Aips.Length > 0 then
         Argv.Append ("allowed-ips");
         declare
            Joined : US.Unbounded_String;
         begin
            for Ix in 1 .. Natural (Aips.Length) loop
               if Ix > 1 then
                  US.Append (Joined, ",");
               end if;
               US.Append (Joined, Aips.Element (Ix));
            end loop;
            Argv.Append (US.To_String (Joined));
         end;
      end if;
      if Has_Pka then
         Argv.Append ("persistent-keepalive");
         Argv.Append (Dec (Pka));
      end if;
      return Argv;
   end Wg_Set_Peer_Argv;

   ----------------------------------------------------------------
   --  route_argv (privsep.rs:797-814): -net vs the -host form the
   --  /32 destinations need (route(8) rejects "-net X/32"),
   --  optional -iface flag, optional gateway address
   ----------------------------------------------------------------
   function Route_Argv
     (Cmd, Prefix : String;
      Gw          : String;
      Has_Gw      : Boolean;
      Iface       : Boolean) return String_Vector
   is
      Argv : String_Vector;
   begin
      --  ends_with("/32") then trim_end_matches("/32"): strip ALL
      --  trailing repetitions (validated input can only have one).
      --  NOTE: build the host dest as a FRESH slice-constant — the
      --  shrink-self-assignment form (Dest := Prefix (1 .. Last)
      --  into a Prefix-length object) raises Constraint_Error at
      --  runtime (pitfall 65, hit again).
      Argv.Append ("-n");
      Argv.Append (Cmd);
      if Iface then
         Argv.Append ("-iface");
      end if;
      if Prefix'Length >= 3
        and then Prefix (Prefix'Last - 2 .. Prefix'Last) = "/32"
      then
         Argv.Append ("-host");
         declare
            Last : Natural := Prefix'Last;
         begin
            while Last - Prefix'First + 1 >= 3
              and then
                Prefix (Last - 2 .. Last) = "/32"
            loop
               Last := Last - 3;
            end loop;
            Argv.Append (Prefix (Prefix'First .. Last));
         end;
      else
         Argv.Append ("-net");
         Argv.Append (Prefix);
      end if;
      if Has_Gw then
         Argv.Append (Gw);
      end if;
      return Argv;
   end Route_Argv;

   ----------------------------------------------------------------
   --  dispatch (privsep.rs:524-709) + stop_service (:717-753)
   ----------------------------------------------------------------

   function To_Response (Rr : Sys.Run_Result) return Rsp_T is
   begin
      if Rr.Ok then
         return Rsp_T'
           (Kind   => Rsp_Output,
            Code   => Rr.Code,
            Stdout => Rr.Stdout,
            Stderr => Rr.Stderr,
            others => <>);
      else
         return Rsp_T'(Kind => Rsp_Error, Detail => Rr.Err,
                       others => <>);
      end if;
   end To_Response;

   function Run_Rsp (Cmd : String; Args : String_Vector) return Rsp_T is
     (To_Response (Sys.Run (Cmd, Args)));

   function Run_Interface (Cmd : String; Args : String_Vector) return Rsp_T is
     (To_Response (Sys.Run_With_Limits (Cmd, Args, 30_000, 16 * 2**20, Require_Utf8 => True)));

   function Rejected_Request return Rsp_T is
   begin
      Sys.Syslog (4, "parent: rejected request");
      return (Kind => Rsp_Error, Detail => +"rejected (parent-side validation)",
              others => <>);
   end Rejected_Request;

   function Run_Checked is new Omnid.Ifconfig_Submit (Rsp_T, Run_Interface, Rejected_Request);

   function Stage_Error (S : Sys.Stage_Result) return Rsp_T is
   begin
      return Rsp_T'(Kind => Rsp_Error, Detail => S.Err, others => <>);
   end Stage_Error;

   procedure Cleanup_Stage (S : Sys.Stage_Result) is
   begin
      if S.Ok then
         Csys.C_Unlink (IC.To_C (U (S.Path)));
      end if;
   end Cleanup_Stage;

   function Stop_Service (Name : String) return Rsp_T is
      Args : String_Vector;
      Rr   : Sys.Run_Result;
   begin
      --  pkill exit 1 = "no processes matched" — the desired state
      Args.Append ("-x");
      Args.Append (Name);
      Rr := Sys.Run (PKILL, Args);
      if not Rr.Ok or else
        (Rr.Code /= 0 and then Rr.Code /= 1)
      then
         if not Rr.Ok then
            return Rsp_T'(Kind => Rsp_Error, Detail => Rr.Err,
                          others => <>);
         end if;
         return Rsp_T'
           (Kind => Rsp_Output, Code => Rr.Code,
            Stdout => Rr.Stdout, Stderr => Rr.Stderr,
            others => <>);
      end if;
      --  wait up to 5s for a clean exit (20 x 250ms)
      for K in 1 .. 20 loop
         Rr := Sys.Run (PGREP, Args);
         if not Rr.Ok then
            return Rsp_T'(Kind => Rsp_Error, Detail => Rr.Err,
                          others => <>);
         end if;
         if Rr.Code = 1 then
            return Rsp_T'
              (Kind => Rsp_Output, Code => 0, others => <>);
         end if;
         if Rr.Code /= 0 then
            return Rsp_T'
              (Kind => Rsp_Output, Code => Rr.Code,
               Stdout => Rr.Stdout, Stderr => Rr.Stderr,
               others => <>);
         end if;
         delay 0.25;
      end loop;
      --  escalate
      Args.Clear;
      Args.Append ("-9");
      Args.Append ("-x");
      Args.Append (Name);
      Rr := Sys.Run (PKILL, Args);
      for K in 1 .. 8 loop
         declare
            PArgs : String_Vector;
         begin
            PArgs.Append ("-x");
            PArgs.Append (Name);
            Rr := Sys.Run (PGREP, PArgs);
         end;
         if not Rr.Ok then
            return Rsp_T'(Kind => Rsp_Error, Detail => Rr.Err,
                          others => <>);
         end if;
         if Rr.Code = 1 then
            return Rsp_T'
              (Kind => Rsp_Output, Code => 0, others => <>);
         end if;
         delay 0.25;
      end loop;
      return Rsp_T'
        (Kind => Rsp_Output, Code => 1,
         Stderr => +("" & Name & " did not exit after SIGKILL"),
         others => <>);
   end Stop_Service;

   function Dispatch
     (R   : Req_T;
      Uid : Interfaces.Unsigned_32;
      Gid : Interfaces.Unsigned_32) return Rsp_T
   is
      Args : String_Vector;
      St   : Csys.Stat_T;
      Rd   : Sys.Read_Result;
   begin
      --  The migrated arms below admit and consume the SAME plan. All other
      --  arms still use the legacy gate. Never manufacture argv after a Bool.
      if R.Kind not in Rq_IfShow | Rq_IfAlias and then not Validate (R) then
         return Rejected_Request;
      end if;
      case R.Kind is
         when Rq_Bootstrap =>
            return Rsp_T'
              (Kind => Rsp_Bootstrap, Uid => Uid, Gid => Gid,
               others => <>);
         when Rq_Ping =>
            return Rsp_T'(Kind => Rsp_Ok, others => <>);

         when Rq_PfValidate =>
            declare
               S : constant Sys.Stage_Result :=
                 Sys.Stage_Privileged (U (R.Path), "pf.conf", 4 * 1024 * 1024);
            begin
               if not S.Ok then
                  return Stage_Error (S);
               end if;
               Args.Append ("-n");
               Args.Append ("-f");
               Args.Append (U (S.Path));
               declare
                  Result : constant Rsp_T := Run_Rsp (PFCTL, Args);
               begin
                  Cleanup_Stage (S);
                  return Result;
               end;
            end;
         when Rq_PfLoad =>
            --  load, then best-effort enable ("already enabled" is
            --  a nonzero exit and fine)
            declare
               S : constant Sys.Stage_Result :=
                 Sys.Stage_Privileged (U (R.Path), "pf.conf", 4 * 1024 * 1024);
            begin
               if not S.Ok then
                  return Stage_Error (S);
               end if;
               Args.Append ("-f");
               Args.Append (U (S.Path));
               declare
                  First : constant Rsp_T := Run_Rsp (PFCTL, Args);
                  Eargs : String_Vector;
               begin
                  Cleanup_Stage (S);
                  if First.Kind = Rsp_Output and then First.Code = 0
                  then
                     Eargs.Append ("-e");
                     declare
                        Ign : constant Sys.Run_Result :=
                          Sys.Run (PFCTL, Eargs);
                        pragma Unreferenced (Ign);
                     begin
                        null;
                     end;
                  end if;
                  return First;
               end;
            end;
         when Rq_PfRules =>
            Args.Append ("-sr");
            return Run_Rsp (PFCTL, Args);
         when Rq_PfInfo =>
            Args.Append ("-si");
            return Run_Rsp (PFCTL, Args);

         when Rq_IfShow =>
            return Run_Checked (If_Boundary.Show (U (R.Iface)));
         when Rq_IfCreate =>
            Args.Append (U (R.Iface));
            Args.Append ("create");
            return Run_Rsp (IFCONFIG, Args);
         when Rq_IfDestroy =>
            Args.Append (U (R.Iface));
            Args.Append ("destroy");
            return Run_Rsp (IFCONFIG, Args);
         when Rq_IfUp =>
            Args.Append (U (R.Iface));
            Args.Append ("up");
            return Run_Rsp (IFCONFIG, Args);
         when Rq_IfDown =>
            Args.Append (U (R.Iface));
            Args.Append ("down");
            return Run_Rsp (IFCONFIG, Args);
         when Rq_IfAlias =>
            return Run_Checked (If_Boundary.Add_Alias
              (U (R.Iface), U (R.Addr), R.Prefix_Len));
         when Rq_IfDelAddr =>
            Args.Append (U (R.Iface));
            Args.Append ("inet");
            Args.Append (U (R.Addr));
            Args.Append ("delete");
            return Run_Rsp (IFCONFIG, Args);
         when Rq_IfMtu =>
            Args.Append (U (R.Iface));
            Args.Append ("mtu");
            Args.Append (Dec (R.Mtu));
            return Run_Rsp (IFCONFIG, Args);
         when Rq_IfDesc =>
            Args.Append (U (R.Iface));
            Args.Append ("description");
            Args.Append (U (R.Descr));
            return Run_Rsp (IFCONFIG, Args);
         when Rq_IfAutoconf =>
            Args.Append (U (R.Iface));
            Args.Append ("inet");
            if R.On then
               Args.Append ("autoconf");
            else
               Args.Append ("-autoconf");
            end if;
            return Run_Rsp (IFCONFIG, Args);

         when Rq_RouteGet =>
            return Run_Rsp
              (ROUTE,
               Route_Argv ("get", U (R.Addr), "", False, False));
         when Rq_RouteAdd =>
            return Run_Rsp
              (ROUTE,
               Route_Argv ("add", U (R.Addr), U (R.Gw),
                           R.Has_Gw, R.Iface_Route));
         when Rq_RouteDelete =>
            return Run_Rsp
              (ROUTE,
               Route_Argv ("delete", U (R.Addr), "", False, False));

         when Rq_WgSetKey =>
            declare
               S : constant Sys.Stage_Result :=
                 Sys.Stage_Privileged (U (R.Path), "wg-private.key", 4096);
            begin
               if not S.Ok then
                  return Stage_Error (S);
               end if;
               Args.Append ("set");
               Args.Append (U (R.Iface));
               Args.Append ("private-key");
               Args.Append (U (S.Path));
               declare
                  Result : constant Rsp_T := Run_Rsp (Sys.WG, Args);
               begin
                  Cleanup_Stage (S);
                  return Result;
               end;
            end;
         when Rq_WgSetPort =>
            Args.Append ("set");
            Args.Append (U (R.Iface));
            Args.Append ("listen-port");
            Args.Append (Dec (R.Port));
            return Run_Rsp (Sys.WG, Args);
         when Rq_WgSetPeer =>
            if R.Has_Psk then
               declare
                  S : constant Sys.Stage_Result :=
                    Sys.Stage_Privileged (U (R.Psk_Path), "wg-peer.psk", 4096);
               begin
                  if not S.Ok then
                     return Stage_Error (S);
                  end if;
                  declare
                     Result : constant Rsp_T := Run_Rsp
                       (Sys.WG,
                        Wg_Set_Peer_Argv
                          (U (R.Iface), U (R.Peer), U (S.Path),
                           R.Has_Psk, U (R.Ep_Host), R.Port, R.Has_Endpoint,
                           R.Aips, R.Pka, R.Has_Pka));
                  begin
                     Cleanup_Stage (S);
                     return Result;
                  end;
               end;
            end if;
            return Run_Rsp
              (Sys.WG,
               Wg_Set_Peer_Argv
                 (U (R.Iface), U (R.Peer), U (R.Psk_Path),
                  R.Has_Psk, U (R.Ep_Host), R.Port, R.Has_Endpoint,
                  R.Aips, R.Pka, R.Has_Pka));
         when Rq_WgPeerRemove =>
            Args.Append ("set");
            Args.Append (U (R.Iface));
            Args.Append ("peer");
            Args.Append (U (R.Peer));
            Args.Append ("remove");
            return Run_Rsp (Sys.WG, Args);
         when Rq_WgSetDescr =>
            Args.Append (U (R.Iface));
            Args.Append ("wgpeer");
            Args.Append (U (R.Peer));
            Args.Append ("wgdescr");
            Args.Append (U (R.Descr));
            return Run_Rsp (IFCONFIG, Args);

         when Rq_DhcpdTest =>
            declare
               S : constant Sys.Stage_Result :=
                 Sys.Stage_Privileged (U (R.Path), "dhcpd.conf", 4 * 1024 * 1024);
            begin
               if not S.Ok then
                  return Stage_Error (S);
               end if;
               Args.Append ("-n");
               Args.Append ("-c");
               Args.Append (U (S.Path));
               declare
                  Result : constant Rsp_T := Run_Rsp (DHCPD, Args);
               begin
                  Cleanup_Stage (S);
                  return Result;
               end;
            end;
         when Rq_DhcpdRunning =>
            Args.Append ("-x");
            Args.Append ("dhcpd");
            return Run_Rsp (PGREP, Args);
         when Rq_DhcpdStop =>
            return Stop_Service ("dhcpd");
         when Rq_DhcpdStart =>
            --  dhcpd creates the lease database itself; the parent
            --  never touches the file
            return Run_Rsp (DHCPD, R.Ifaces);

         when Rq_UnboundTest =>
            declare
               S : constant Sys.Stage_Result :=
                 Sys.Stage_Privileged (U (R.Path), "unbound.conf", 4 * 1024 * 1024);
            begin
               if not S.Ok then
                  return Stage_Error (S);
               end if;
               Args.Append (U (S.Path));
               declare
                  Result : constant Rsp_T := Run_Rsp (UNBOUNDCHECKCONF, Args);
               begin
                  Cleanup_Stage (S);
                  return Result;
               end;
            end;
         when Rq_UnboundRunning =>
            Args.Append ("-x");
            Args.Append ("unbound");
            return Run_Rsp (PGREP, Args);
         when Rq_UnboundStop =>
            return Stop_Service ("unbound");
         when Rq_UnboundStart =>
            Args.Append ("-c");
            Args.Append ("/var/unbound/etc/unbound.conf");
            return Run_Rsp (UNBOUND, Args);
         when Rq_UnboundFilePublish =>
            declare
               Name : constant String := U (R.Name);
               Rd : constant Sys.Read_Result :=
                 Sys.Read_Privileged_Capped
                   ("/var/omnid/artifacts/unbound-file-" & Name,
                    Sys.Artifact_Read_Cap, False);
            begin
               if Rd.Kind /= Sys.Read_Ok then
                  return Rsp_T'
                    (Kind => Rsp_Error,
                     Detail => +"unbound file publish: source read failed",
                     others => <>);
               end if;
               declare
                  W : constant Sys.Op_Status := Sys.Atomic_Write
                    ("/var/unbound/etc/unbound-file-" & Name,
                     US.To_String (Rd.Content), 8#644#);
               begin
                  if not W.Ok then
                     return Rsp_T'
                       (Kind => Rsp_Error,
                        Detail => US.To_Unbounded_String
                          ("unbound file publish: "
                           & US.To_String (W.Err)), others => <>);
                  end if;
               end;
               return Rsp_T'(Kind => Rsp_Output, Code => 0, others => <>);
            end;
         when Rq_UnboundFileDelete =>
            declare
               W : constant Sys.Op_Status := Sys.Unlink_Durable
                 ("/var/unbound/etc/unbound-file-" & U (R.Name));
            begin
               if not W.Ok then
                  return Rsp_T'
                    (Kind => Rsp_Error,
                     Detail => US.To_Unbounded_String
                       ("unbound file delete: "
                        & US.To_String (W.Err)), others => <>);
               end if;
               return Rsp_T'(Kind => Rsp_Output, Code => 0, others => <>);
            end;

         when Rq_BgpdTest =>
            --  fail closed on a missing chroot dir: bgpd would run
            --  with its own sandbox silently degraded; this check
            --  lives in the PARENT (the child's veil cannot stat
            --  /var/bgpd)
            if Csys.C_Stat (IC.To_C ("/var/bgpd"), St) /= 0
              or else (St.Mode and Csys.S_Ifmt) /= Csys.S_Ifdir
            then
               return Rsp_T'
                 (Kind   => Rsp_Error,
                  Detail => +"bgpd: /var/bgpd is missing",
                  others => <>);
            end if;
            declare
               S : constant Sys.Stage_Result :=
                 Sys.Stage_Privileged (U (R.Path), "bgpd.conf", 4 * 1024 * 1024);
            begin
               if not S.Ok then
                  return Stage_Error (S);
               end if;
               Args.Append ("-n");
               Args.Append ("-f");
               Args.Append (U (S.Path));
               declare
                  Result : constant Rsp_T := Run_Rsp (BGPD, Args);
               begin
                  Cleanup_Stage (S);
                  return Result;
               end;
            end;
         when Rq_BgpdRunning =>
            Args.Append ("-x");
            Args.Append ("bgpd");
            return Run_Rsp (PGREP, Args);
         when Rq_BgpdStop =>
            return Stop_Service ("bgpd");
         when Rq_BgpdStart =>
            return Run_Rsp (BGPD, Sys.String_Vectors.Empty_Vector);
         when Rq_BgpdReload =>
            --  pkill -HUP -x bgpd: 0 = signaled, 1 = no process
            Args.Append ("-HUP");
            Args.Append ("-x");
            Args.Append ("bgpd");
            return Run_Rsp (PKILL, Args);
         when Rq_BgpdNeighborReset =>
            Args.Append ("neighbor");
            Args.Append (U (R.Addr));
            Args.Append ("clear");
            return Run_Rsp (BGPCTL, Args);

         when Rq_IkedTest =>
            declare
               W : constant Sys.Op_Status :=
                 Sys.Iked_Validate_Write (U (R.Content));
            begin
               if W.Ok then
                  Args.Append ("-n");
                  Args.Append ("-f");
                  Args.Append (Sys.IKED_VALIDATE_TMP);
                  return Run_Rsp (IKED, Args);
               end if;
               return Rsp_T'(Kind => Rsp_Error, Detail => W.Err,
                             others => <>);
            end;
         when Rq_IkedDeploy =>
            declare
               W : constant Sys.Op_Status :=
                 Sys.Iked_Artifact_Write (U (R.Content));
            begin
               if W.Ok then
                  return Rsp_T'
                    (Kind => Rsp_Output, Code => 0, others => <>);
               end if;
               return Rsp_T'
                 (Kind => Rsp_Output, Code => 1,
                  Stderr => W.Err, others => <>);
            end;
         when Rq_IkedShow =>
            declare
               Rd2 : constant Sys.Read_Result :=
                 Sys.Iked_Artifact_Read;
            begin
               if Rd2.Kind = Sys.Read_Ok then
                  return Rsp_T'
                    (Kind => Rsp_Output, Code => 0,
                     Stdout => Rd2.Content, others => <>);
               end if;
               return Rsp_T'
                 (Kind => Rsp_Output, Code => 1,
                  Stderr => +"iked artifact read failed",
                  others => <>);
            end;
         when Rq_IkedRunning =>
            Args.Append ("-x");
            Args.Append ("iked");
            return Run_Rsp (PGREP, Args);
         when Rq_IkedStop =>
            return Stop_Service ("iked");
         when Rq_IkedStart =>
            return Run_Rsp (IKED, Sys.String_Vectors.Empty_Vector);
         when Rq_IkedReload =>
            Args.Append ("reload");
            return Run_Rsp (IKECTL, Args);

         when Rq_SysctlSet | Rq_SysctlShow =>
            return Rsp_T'
              (Kind   => Rsp_Error,
               Detail => +Sysctl_Served_By_Setter,
               others => <>);

         when Rq_IfWlanApply =>
            --  audit v0.9.1 M-1: capped read — never allocate
            --  unbounded for a child-supplied file
            Rd := Sys.Read_Privileged_Capped (U (R.Path), 64 * 1024, False);
            if Rd.Kind /= Sys.Read_Ok then
               return Rsp_T'
                 (Kind   => Rsp_Error,
                  Detail => +"wlan artifact read failed",
                  others => <>);
            end if;
            declare
               W : constant Argv_Result :=
                 Wlan_Apply_Argv (U (Rd.Content), U (R.Iface));
            begin
               if not W.Ok then
                  return Rsp_T'
                    (Kind   => Rsp_Error,
                     Detail => +"wlan artifact: no ifconfig line",
                     others => <>);
               end if;
               return Run_Rsp (IFCONFIG, W.Argv);
            end;

         when Rq_DhcpLeasedRunning =>
            Args.Append ("-x");
            Args.Append ("dhcpleased");
            return Run_Rsp (PGREP, Args);

         when Rq_ResolvDeploy =>
            --  capped read, then the in-place write
            Rd := Sys.Read_Privileged_Capped (U (R.Path), 64 * 1024, False);
            if Rd.Kind /= Sys.Read_Ok then
               return Rsp_T'
                 (Kind   => Rsp_Error,
                  Detail => +"resolv artifact read failed",
                  others => <>);
            end if;
            declare
               W : constant Sys.Op_Status :=
                 Sys.Resolv_Write (U (Rd.Content));
            begin
               if W.Ok then
                  return Rsp_T'
                    (Kind => Rsp_Output, Code => 0, others => <>);
               end if;
               return Rsp_T'
                 (Kind => Rsp_Output, Code => 1,
                  Stderr => W.Err, others => <>);
            end;

         when Rq_ResolvShow =>
            Rd := Sys.Resolv_Read;
            if Rd.Kind = Sys.Read_Ok then
               return Rsp_T'
                 (Kind => Rsp_Output, Code => 0,
                  Stdout => Rd.Content, others => <>);
            end if;
            return Rsp_T'
              (Kind => Rsp_Output, Code => 1,
               Stderr => +"resolv read failed", others => <>);
      end case;
   end Dispatch;

end Omnid.Privsep;
