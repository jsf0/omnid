with Omnid.Public_Wire;
with Omnid.History_Admin;
with Omnid.Boundary.Public_Output;
with Omnid.Operator_Wire;
with Ada.Command_Line;
with Ada.Containers.Indefinite_Ordered_Maps;
with Ada.Environment_Variables;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Interfaces.C;
with System;
with Omnid.Abiio;
with Omnid.Csys;
with Omnid.Jsonx;
with Omnid.Proto;
with Omnid.Sys;

package body Omnid.Cli is
   package Abiio renames Omnid.Abiio;
   package IC renames Interfaces.C;
   use type IC.int;
   use type IC.long;
   use type IC.unsigned;
   use type Interfaces.Unsigned_64;
   use type Jx.Json_Kind;
   use type Jx.Json_Ref;
   use type Proto.Field_Kind;
   use type Sys.Line_Kind;
   use type Sys.Read_Kind;

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;
   function Txt (U : US.Unbounded_String) return String
     renames US.To_String;
   function Bool_Text (B : Boolean) return String is
     (if B then "true" else "false");

   procedure Raw_Write (Fd : IC.int; S : String) is
      Done : Natural := 0;
      N    : IC.long;
   begin
      while Done < S'Length loop
         N := Abiio.Write (Fd, S, Done);
         exit when N <= 0;
         Done := Done + Integer (N);
      end loop;
   end Raw_Write;

   procedure Put_Err (S : String) is
   begin
      Raw_Write (2, S & ASCII.LF);
   end Put_Err;
   procedure Put_Err_No_Lf (S : String) is
   begin
      Raw_Write (2, S);
   end Put_Err_No_Lf;

   procedure Usage is
      U : constant String :=
        "omnid - transactional control plane client" & ASCII.LF & ASCII.LF
        & "usage:" & ASCII.LF
        & "  omnid status                          show committed/pending/live state" & ASCII.LF
        & "  omnid check                           validate candidate without applying" & ASCII.LF
        & "  omnid diff                            show candidate vs committed diff" & ASCII.LF
        & "  omnid load <file>                     adopt a TOML file as the candidate" & ASCII.LF
        & "  omnid commit [--confirm N] [--comment S]   apply the candidate" & ASCII.LF
        & "  omnid confirm                         confirm a pending commit" & ASCII.LF
        & "  omnid rollback [N]                    revert N commits back (or pending)" & ASCII.LF
        & "  omnid history                         list config revisions" & ASCII.LF
        & "  omnid history prune --keep N --archive DIR [--check]" & ASCII.LF
        & "  omnid history restore --archive DIR --replaced DIR" & ASCII.LF
        & "  omnid audit [--fix] [--quiet]         detect (and optionally revert) drift;" & ASCII.LF
        & "                                           --quiet = cron mode: silent exit 0" & ASCII.LF
        & "                                           when clean, report + exit 1 on drift" & ASCII.LF
        & "  omnid secret set <name>               store a secret from stdin (0600)" & ASCII.LF
        & "  omnid secret ls                       list stored secrets (names only)" & ASCII.LF
        & "  omnid secret rm <name>               remove a stored secret" & ASCII.LF
        & "  omnid debug-hash                      dump the state-hash preimage (why" & ASCII.LF
        & "                                           does status say live != committed?)" & ASCII.LF
        & "  omnid log [N] [-f] [-j] [-w|-e|-c]    the event log tail (3am triage):" & ASCII.LF
        & "                                           N lines (default 25), -f follow," & ASCII.LF
        & "                                           -j raw JSONL, -w warn and up," & ASCII.LF
        & "                                           -e err and up, -c crit only" & ASCII.LF;
   begin
      Put_Err_No_Lf (U);
   end Usage;

   type U64_R is record
      Ok : Boolean := False;
      N  : Interfaces.Unsigned_64 := 0;
   end record;
   function Parse_U64 (S : String) return U64_R is
      V : Interfaces.Unsigned_64 := 0;
      F : Natural := S'First;
   begin
      if S'Length = 0 then return (Ok => False, others => <>); end if;
      if S (F) = '+' then
         F := F + 1;
         if F > S'Last then return (Ok => False, others => <>); end if;
      end if;
      for I in F .. S'Last loop
         if S (I) not in '0' .. '9' then return (Ok => False, others => <>); end if;
         declare
            D : constant Interfaces.Unsigned_64 :=
              Character'Pos (S (I)) - 48;
         begin
            if V > (Interfaces.Unsigned_64'Last - D) / 10 then
               return (Ok => False, others => <>);
            end if;
            V := V * 10 + D;
         end;
      end loop;
      return (Ok => True, N => V);
   end Parse_U64;

   function Str_Field
     (V : Jx.Json_Value; Key, Default : String) return String is
      F : constant Proto.String_Field := Proto.Get_String (V, Key);
   begin
      if F.Kind = Proto.Field_Ok then return Txt (F.Value); end if;
      return Default;
   end Str_Field;
   function Num_Field
     (V : Jx.Json_Value; Key : String; Default : Interfaces.Unsigned_64)
     return Interfaces.Unsigned_64 is
      F : constant Proto.U64_Field := Proto.Get_U64 (V, Key);
   begin
      if F.Kind = Proto.Field_Ok then return F.Value; end if;
      return Default;
   end Num_Field;
   function Bool_Field
     (V : Jx.Json_Value; Key : String) return Boolean is
      F : constant Proto.Bool_Field := Proto.Get_Bool (V, Key);
   begin
      return F.Kind = Proto.Field_Ok and then F.Value;
   end Bool_Field;
   function Num_Text (N : Interfaces.Unsigned_64) return String is
     (Jx.To_Compact (Jx.Jintv (N)));
   function Prefix16 (S : String) return String is
     (if S'Length <= 16 then S else S (S'First .. S'First + 15));
   function Fixed_Flag (V : Jx.Json_Value) return Boolean is
      F : constant Jx.Json_Ref := Proto.Obj_Field (V, "fixed");
   begin
      return F /= null and then F.Kind = Jx.J_Obj
        and then Bool_Field (F.all, "fixed");
   end Fixed_Flag;

   function Socket_Path return String is
   begin
      return Ada.Environment_Variables.Value ("OMNID_SOCKET");
   exception
      when others =>
         return Sock;
   end Socket_Path;

   function Daemon_Call
     (Req : Jx.Json_Value; Timeout : Interfaces.Unsigned_64) return Call_R is
      package W renames Omnid.Operator_Wire;
      Command : constant W.Command := W.Decode (Req);
      function Canonical_Line return String is
         V : Jx.Json_Value := W.Encode (Command);
         S : constant String := Jx.To_Compact (V);
      begin Jx.Free_Json (V); return S; end Canonical_Line;
      Fd : IC.int;
      Conn : Sys.Conn_State;
   begin
      if not W.Accepted (Command) then
         return (Ok => True, Value => W.Failure (Command), Err => US.Null_Unbounded_String);
      end if;
      Fd := Proto.Connect_Unix (Socket_Path);
      if Fd < 0 then
         return (Ok => False, Err => +("daemon not reachable at " & Socket_Path),
                 others => <>);
      end if;
      Sys.Set_Socket_Timeouts (Fd, Timeout);
      declare
         W : constant Sys.Op_Status :=
           Proto.Write_Line (Fd, Canonical_Line);
      begin
         if not W.Ok then
            Csys.C_Close (Fd);
            return (Ok => False, Err => +("write: " & Txt (W.Err)), others => <>);
         end if;
      end;
      Sys.Conn_Open (Conn, Fd);
      declare
         L : constant Sys.Line_Result := Sys.Read_Line_Capped (Conn, 16 * 2**20);
      begin
         Csys.C_Close (Fd);
         if L.Kind /= Sys.Line_Ok then
            return (Ok => False, Err => +"read failed", others => <>);
         end if;
         declare
            P : Jx.Parse_Result := Jx.Parse_Ok (Proto.Trim (Txt (L.Line)));
         begin
            if not P.Ok then
               return (Ok => False, Err => +"bad daemon response", others => <>);
            end if;
            if not Omnid.Public_Wire.Valid_Reply (W.B.Action (W.Plan (Command)), P.Value) then
               Jx.Free_Json (P.Value);
               return (Ok => False, Err => +"invalid daemon reply for operation", others => <>);
            end if;
            return (Ok => True, Value => P.Value, Err => US.Null_Unbounded_String);
         end;
      end;
   end Daemon_Call;

   function Pad_Left (S : String; Width : Positive) return String is
     (if S'Length >= Width then S
      else (1 .. Width - S'Length => ' ') & S);
   function Pad_Right (S : String; Width : Positive) return String is
     (if S'Length >= Width then S
      else S & (1 .. Width - S'Length => ' '));

   --  Keep operator-supplied text on one physical line. Preserve the
   --  established rendering for ordinary printable comments and txn ids.
   function Display_Text (S : String) return String is
      Needs_Quoting : Boolean := False;
      Hex : constant String := "0123456789abcdef";
   begin
      for I in S'Range loop
         if Character'Pos (S (I)) < 32 or else Character'Pos (S (I)) = 127
           or else (S (I) = Character'Val (16#C2#) and then I < S'Last
             and then Character'Pos (S (I + 1)) in 16#80# .. 16#9F#)
         then
            Needs_Quoting := True;
         end if;
      end loop;
      if not Needs_Quoting then
         return S;
      end if;
      declare
         Raw : constant String := Jx.Jstr (S);
         Acc : US.Unbounded_String;
         I : Natural := Raw'First;
      begin
         while I <= Raw'Last loop
            if Raw (I) = Character'Val (16#C2#) and then I < Raw'Last
              and then Character'Pos (Raw (I + 1)) in 16#80# .. 16#9F#
            then
               declare
                  N : constant Natural := Character'Pos (Raw (I + 1));
               begin
                  US.Append (Acc, "\u00" & Hex (N / 16 + 1)
                    & Hex (N mod 16 + 1));
                  I := I + 2;
               end;
            elsif Raw (I) = ASCII.DEL then
               US.Append (Acc, "\u007f"); I := I + 1;
            else
               US.Append (Acc, Raw (I));
               I := I + 1;
            end if;
         end loop;
         return US.To_String (Acc);
      end;
   end Display_Text;

   function Safe_Arg (S : String) return String is
      D : constant String := Display_Text (S);
   begin
      if D = S then return Jx.Jstr (S); else return D; end if;
   end Safe_Arg;

   procedure Append_Line
     (Acc : in out US.Unbounded_String; S : String) is
   begin
      US.Append (Acc, S & ASCII.LF);
   end Append_Line;

   procedure Print_Preimage
     (Text : String; Acc : in out US.Unbounded_String) is
      Pos : Natural := Text'First;
   begin
      while Pos <= Text'Last loop
         declare
            E : Natural := Pos;
         begin
            while E <= Text'Last and then Text (E) /= ASCII.LF loop
               E := E + 1;
            end loop;
            Append_Line (Acc, "  " & Display_Text (Text (Pos .. E - 1)));
            Pos := E + 1;
         end;
      end loop;
   end Print_Preimage;

   procedure Print_Issues
     (Acc  : in out US.Unbounded_String;
      Resp : Jx.Json_Value; Adapter, Label : String) is
      A : constant Jx.Json_Ref := Proto.Obj_Field (Resp, "adapters");
   begin
      if A = null or else A.Kind /= Jx.J_Obj then return; end if;
      declare
         V : constant Jx.Json_Ref := Proto.Obj_Field (A.all, Adapter);
      begin
         if V = null or else V.Kind /= Jx.J_Arr then return; end if;
         declare
            C : Jx.Json_Vectors.Cursor := Jx.Json_Vectors.First (V.A);
         begin
            while Jx.Json_Vectors.Has_Element (C) loop
               Append_Line
                 (Acc, "  " & Label
                  & Display_Text (Jx.To_Compact (Jx.Json_Vectors.Element (C).all)));
               Jx.Json_Vectors.Next (C);
            end loop;
         end;
      end;
   end Print_Issues;

   procedure Render_Into
     (Op   : String;
      Resp : in out Jx.Json_Value;
      Acc  : in out US.Unbounded_String) is
   begin
      if Op = "status" then
         Append_Line (Acc, "pf enabled      : " & Bool_Text (Bool_Field (Resp, "pf_enabled")));
         declare
            Sha : constant String := Str_Field (Resp, "committed_sha256", "none");
         begin
            Append_Line (Acc, "committed       : "
              & Display_Text (Prefix16 (Sha))
              & " (" & Display_Text
                (Str_Field (Resp, "committed_comment", "no commits yet")) & ")");
         end;
         Append_Line (Acc, "candidate differs: " & Bool_Text (Bool_Field (Resp, "candidate_differs")));
         Append_Line (Acc, "live == committed: " & Bool_Text (Bool_Field (Resp, "state_matches_live")));
         declare
            History_Status : constant String := Str_Field (Resp, "history_status", "present");
         begin
            if History_Status = "unreadable" then
               Append_Line (Acc, "history         : unreadable");
            elsif History_Status = "absent" then
               Append_Line (Acc, "history         : absent (0 entries)");
            else
               Append_Line (Acc, "history         : "
                 & Num_Text (Num_Field (Resp, "history_len", 0)) & " entries");
            end if;
         end;
         declare
            P : constant Jx.Json_Ref := Proto.Obj_Field (Resp, "pending");
         begin
            if P /= null and then P.Kind = Jx.J_Obj then
               Append_Line (Acc, "PENDING commit-confirm: "
                 & Num_Text (Num_Field (P.all, "seconds_remaining", 0))
                 & "s remaining (txn " & Display_Text
                   (Str_Field (P.all, "txn_id", "?")) & ")");
            end if;
         end;
      elsif Op = "debug-hash" then
         declare
            Live : constant String := Str_Field (Resp, "live_sha", "?");
            Rec  : constant String := Str_Field (Resp, "recorded_sha", "<none>");
         begin
            Append_Line (Acc, "live    : " & Display_Text (Live));
            Append_Line (Acc, "recorded: " & Display_Text (Rec));
            Append_Line (Acc, "match   : " & Bool_Text (Live = Rec));
            declare
               P : constant Proto.String_Field := Proto.Get_String (Resp, "preimage");
            begin
               if P.Kind = Proto.Field_Ok then Print_Preimage (Txt (P.Value), Acc); end if;
            end;
         end;
      elsif Op = "log" then
         declare
            A : constant Jx.Json_Ref := Proto.Obj_Field (Resp, "lines");
         begin
            if A /= null and then A.Kind = Jx.J_Arr then
               declare
                  C : Jx.Json_Vectors.Cursor := Jx.Json_Vectors.First (A.A);
               begin
                  while Jx.Json_Vectors.Has_Element (C) loop
                     declare
                        E : constant Jx.Json_Ref := Jx.Json_Vectors.Element (C);
                     begin
                        if E.Kind = Jx.J_Str then Append_Line (Acc, Display_Text (Txt (E.S)));
                        else Append_Line (Acc, ""); end if;
                     end;
                     Jx.Json_Vectors.Next (C);
                  end loop;
               end;
            end if;
         end;
      elsif Op = "diff" then
         US.Append (Acc, Str_Field (Resp, "detail", ""));
      elsif Op = "history" then
         declare
            A : constant Jx.Json_Ref := Proto.Obj_Field (Resp, "entries");
         begin
            if A /= null and then A.Kind = Jx.J_Arr then
               declare
                  C : Jx.Json_Vectors.Cursor := Jx.Json_Vectors.First (A.A);
               begin
                  while Jx.Json_Vectors.Has_Element (C) loop
                     declare
                        E : constant Jx.Json_Ref := Jx.Json_Vectors.Element (C);
                     begin
                        Append_Line (Acc, "seq "
                          & Pad_Left (Num_Text (Num_Field (E.all, "seq", 0)), 4)
                          & "  " & Pad_Right
                            (Display_Text (Str_Field (E.all, "txn_id", "")), 10)
                          & "  " & Display_Text (Str_Field (E.all, "comment", "")));
                     end;
                     Jx.Json_Vectors.Next (C);
                  end loop;
               end;
            end if;
         end;
      elsif Op = "audit" then
         Append_Line (Acc, "file drift    : " & Bool_Text (Bool_Field (Resp, "file_drift")));
         Append_Line (Acc, "running drift : " & Bool_Text (Bool_Field (Resp, "running_drift")));
         Append_Line (Acc, "iface drift   : " & Bool_Text (Bool_Field (Resp, "iface_drift")));
         Append_Line (Acc, "wg drift      : " & Bool_Text (Bool_Field (Resp, "wg_drift")));
         Append_Line (Acc, "route drift   : " & Bool_Text (Bool_Field (Resp, "route_drift")));
         Append_Line (Acc, "sysctl drift : " & Bool_Text (Bool_Field (Resp, "sysctl_drift")));
         Append_Line (Acc, "dhcpd drift  : " & Bool_Text (Bool_Field (Resp, "dhcpd_drift")));
         Append_Line (Acc, "unbound drift: " & Bool_Text (Bool_Field (Resp, "unbound_drift")));
         Append_Line (Acc, "bgpd drift   : " & Bool_Text (Bool_Field (Resp, "bgpd_drift")));
         Append_Line (Acc, "iked drift   : " & Bool_Text (Bool_Field (Resp, "iked_drift")));
         Append_Line (Acc, "resolv drift : " & Bool_Text (Bool_Field (Resp, "resolver_drift")));
         Print_Issues (Acc, Resp, "interfaces", "iface issue : ");
         Print_Issues (Acc, Resp, "wireguard", "wg issue    : ");
         Print_Issues (Acc, Resp, "routes", "route issue : ");
         Print_Issues (Acc, Resp, "dhcpd", "dhcpd issue : ");
         Print_Issues (Acc, Resp, "unbound", "unbound issue: ");
         Print_Issues (Acc, Resp, "bgpd", "bgpd issue  : ");
         Print_Issues (Acc, Resp, "iked", "iked issue  : ");
         Print_Issues (Acc, Resp, "sysctl", "sysctl issue: ");
         Print_Issues (Acc, Resp, "resolver", "resolver issue: ");
         declare
            F : constant Jx.Json_Ref := Proto.Obj_Field (Resp, "fixed");
         begin
            if F /= null and then F.Kind = Jx.J_Obj
              and then Bool_Field (F.all, "fixed")
            then
               Append_Line (Acc, "fixed         : yes (committed config re-deployed and verified)");
            end if;
         end;
      else
         if Resp.Kind = Jx.J_Obj then
            Jx.Json_Object_Maps.Delete (Resp.O, "ok");
         end if;
         Append_Line (Acc, Jx.To_Pretty (Resp));
      end if;
   end Render_Into;

   function Render_Ok
     (Op : String; Resp : in out Jx.Json_Value)
     return US.Unbounded_String
   is
      Acc : US.Unbounded_String;
   begin
      Render_Into (Op, Resp, Acc);
      return Acc;
   end Render_Ok;

   procedure Print_Ok (Op : String; Resp : in out Jx.Json_Value) is
   begin
      Raw_Write (1, Txt (Render_Ok (Op, Resp)));
   end Print_Ok;

   function Audit_Drift (V : Jx.Json_Value) return Boolean is
   begin
      return Bool_Field (V, "file_drift") or else Bool_Field (V, "running_drift")
        or else Bool_Field (V, "iface_drift") or else Bool_Field (V, "wg_drift")
        or else Bool_Field (V, "route_drift") or else Bool_Field (V, "sysctl_drift")
        or else Bool_Field (V, "dhcpd_drift") or else Bool_Field (V, "unbound_drift")
        or else Bool_Field (V, "bgpd_drift") or else Bool_Field (V, "iked_drift")
        or else Bool_Field (V, "resolver_drift");
   end Audit_Drift;

   function Render_Internal
     (Op          : String;
      Audit_Quiet : Boolean;
      CR          : in out Call_R) return Render_Result
   is
      R : Render_Result;
   begin
      if not CR.Ok then
         R.Code := 3;
         R.Stderr := +("omnid: " & Display_Text (Txt (CR.Err))
           & " - is omnidd running?" & ASCII.LF);
         return R;
      end if;

      if Bool_Field (CR.Value, "ok") then
         if Op = "audit" and then Audit_Quiet then
            declare
               Drift : constant Boolean := Audit_Drift (CR.Value);
               Fixed : constant Boolean := Fixed_Flag (CR.Value);
            begin
               if Drift or else Fixed then
                  R.Stdout := Render_Ok (Op, CR.Value);
                  if Drift and then not Fixed then
                     R.Code := 1;
                  end if;
               end if;
            end;
         else
            R.Stdout := Render_Ok (Op, CR.Value);
         end if;
         if Op = "status"
           and then Str_Field (CR.Value, "history_status", "present") = "unreadable"
         then
            R.Code := 1;
         end if;
         return R;
      end if;

      R.Code := 1;
      R.Stderr := +("FAILED at stage "
        & Display_Text (Str_Field (CR.Value, "stage", "?"))
        & ": " & Display_Text (Str_Field (CR.Value, "detail", "")) & ASCII.LF);
      declare
         Rv : constant Jx.Json_Ref := Proto.Obj_Field (CR.Value, "revert");
      begin
         if Rv /= null and then Rv.Kind = Jx.J_Obj then
            if Bool_Field (Rv.all, "ok") then
               US.Append
                 (R.Stderr, "  auto-revert: applied and VERIFIED (rung: "
                  & Display_Text (Str_Field (Rv.all, "rung", "?")) & ")" & ASCII.LF);
            else
               US.Append
                 (R.Stderr, "  auto-revert FAILED - MANUAL CONSOLE INTERVENTION MAY BE REQUIRED"
                  & ASCII.LF);
               R.Code := 4;
            end if;
         end if;
      end;
      return R;
   end Render_Internal;

   function Render_Response
     (Op          : String;
      Audit_Quiet : Boolean;
      CR          : in out Call_R) return Render_Result
   is
      package O renames Omnid.Boundary.Public_Output;
      R : constant Render_Result := Render_Internal (Op, Audit_Quiet, CR);
   begin
      if not O.Printable (Txt (R.Stdout), O.Report) or else not O.Printable (Txt (R.Stderr), O.Report) then
         return (Code => 3, Stderr => +("omnid: unsafe or oversized response" & ASCII.LF), others => <>);
      end if;
      return R;
   end Render_Response;

   function Poll_Log_Follow
     (State       : in out Log_Follow_State;
      Count       : Interfaces.Unsigned_64;
      Min_Present : Boolean;
      Min         : String;
      Raw         : Boolean) return Render_Result
   is
      R   : Render_Result;
      Req : Jx.Json_Value := Jx.Jobjv;
   begin
      Jx.Set (Req, "op", Jx.Jstrv ("log"));
      Jx.Set (Req, "n", Jx.Jintv (Count));
      Jx.Set (Req, "json", Jx.Jboolv (Raw));
      if Min_Present then Jx.Set (Req, "min_sev", Jx.Jstrv (Min)); end if;
      declare
         CR : Call_R := Daemon_Call (Req, 5);
      begin
         if not CR.Ok or else not Bool_Field (CR.Value, "ok") then
            R.Stderr := +("omnid: log follow: daemon unreachable; retrying"
              & ASCII.LF);
         else
            declare
               A : constant Jx.Json_Ref := Proto.Obj_Field (CR.Value, "lines");
            begin
               if A /= null and then A.Kind = Jx.J_Arr then
                  declare
                     C : Jx.Json_Vectors.Cursor := Jx.Json_Vectors.First (A.A);
                  begin
                     while Jx.Json_Vectors.Has_Element (C) loop
                        declare
                           E : constant Jx.Json_Ref := Jx.Json_Vectors.Element (C);
                        begin
                           if E.Kind = Jx.J_Str
                             and then not Seen_Maps.Contains (State.Seen, Txt (E.S))
                           then
                              --  Bounded overlap window: evict the oldest
                              --  line before inserting a new distinct one.
                              if Natural (State.Order.Length) >= 4096 then
                                 declare
                                    Oldest : constant String :=
                                      State.Order.First_Element;
                                 begin
                                    Seen_Maps.Delete (State.Seen, Oldest);
                                    State.Order.Delete_First;
                                 end;
                              end if;
                              Seen_Maps.Include (State.Seen, Txt (E.S), True);
                              State.Order.Append (Txt (E.S));
                              US.Append (R.Stdout, Txt (E.S) & ASCII.LF);
                           end if;
                        end;
                        Jx.Json_Vectors.Next (C);
                     end loop;
                  end;
               end if;
            end;
         end if;
         Jx.Free_Json (CR.Value);
      end;
      Jx.Free_Json (Req);
      return R;
   end Poll_Log_Follow;

   procedure Log_Follow
     (Count : Interfaces.Unsigned_64; Min_Present : Boolean; Min : String;
      Raw : Boolean) is
      State : Log_Follow_State;
   begin
      loop
         declare
            R : constant Render_Result := Poll_Log_Follow
              (State, Count, Min_Present, Min, Raw);
         begin
            if US.Length (R.Stdout) > 0 then Raw_Write (1, Txt (R.Stdout)); end if;
            if US.Length (R.Stderr) > 0 then Raw_Write (2, Txt (R.Stderr)); end if;
         end;
         delay 1.0;
      end loop;
   end Log_Follow;

   function Read_Secret_Stdin return Proto.String_Field is
      Acc : US.Unbounded_String;
      Buf : String (1 .. 4096);
      Total : Natural := 0;
   begin
      while Total < 4097 loop
         declare
            Want : constant Natural := Natural'Min (4096, 4097 - Total);
            N : IC.long;
         begin
            N := Abiio.Read (0, Buf, Want);
            exit when N <= 0;
            US.Append (Acc, Buf (1 .. Integer (N)));
            Total := Total + Integer (N);
         end;
      end loop;
      if Total > 4096 then
         Put_Err ("omnid: secret too large (4097 bytes; max 4096)");
         return (Kind => Proto.Field_Wrong, others => <>);
      end if;
      declare
         S : constant String := Txt (Acc);
      begin
         if not Sys.Valid_Utf8 (S) then
            Put_Err ("omnid: secret must be valid UTF-8");
            return (Kind => Proto.Field_Wrong, others => <>);
         end if;
         return (Kind => Proto.Field_Ok, Value => Acc);
      end;
   end Read_Secret_Stdin;

   function Admin_Usage (Reason : String) return Render_Result is
   begin
      return (Code => 2,
              Stderr => +("omnid: " & Display_Text (Reason) & ASCII.LF),
              others => <>);
   end Admin_Usage;

   function Admin_Process_Result (R : Sys.Run_Result) return Render_Result is
      Result : Render_Result;
   begin
      if not R.Ok then
         Result.Code := 1;
         Result.Stderr := +("omnid: " & Display_Text (Txt (R.Err)) & ASCII.LF);
      else
         Result.Code := (if R.Code >= 0 then R.Code else 1);
         Result.Stdout := R.Stdout;
         Result.Stderr := R.Stderr;
      end if;
      return Result;
   end Admin_Process_Result;

   function Run_History_Admin return Render_Result is
      Sub : constant String := Ada.Command_Line.Argument (2);
      Keep : Interfaces.Unsigned_64 := 20;
      Saw_Keep, Saw_Archive, Saw_Replaced, Check : Boolean := False;
      Archive, Replaced : US.Unbounded_String;
      I : Natural := 3;
   begin
      while I <= Ada.Command_Line.Argument_Count loop
         declare
            F : constant String := Ada.Command_Line.Argument (I);
         begin
            if F = "--keep" and then Sub = "prune" and then not Saw_Keep then
               Saw_Keep := True;
               I := I + 1;
               if I > Ada.Command_Line.Argument_Count then
                  return Admin_Usage ("history prune: --keep requires a positive count");
               end if;
               declare
                  N : constant U64_R := Parse_U64 (Ada.Command_Line.Argument (I));
               begin
                  if not N.Ok or else N.N = 0 then
                     return Admin_Usage ("history prune: --keep requires a positive count");
                  end if;
                  Keep := N.N;
               end;
            elsif F = "--archive" and then not Saw_Archive then
               Saw_Archive := True;
               I := I + 1;
               if I > Ada.Command_Line.Argument_Count then
                  return Admin_Usage ("history " & Sub & ": --archive requires a directory");
               end if;
               Archive := +Ada.Command_Line.Argument (I);
            elsif F = "--replaced" and then Sub = "restore" and then not Saw_Replaced then
               Saw_Replaced := True;
               I := I + 1;
               if I > Ada.Command_Line.Argument_Count then
                  return Admin_Usage ("history restore: --replaced requires a directory");
               end if;
               Replaced := +Ada.Command_Line.Argument (I);
            elsif F = "--check" and then Sub = "prune" and then not Check then
               Check := True;
            else
               return Admin_Usage ("history " & Sub & ": unknown or repeated option " & Safe_Arg (F));
            end if;
         end;
         I := I + 1;
      end loop;
      if (Sub = "prune" and then (not Saw_Keep or else not Saw_Archive or else Saw_Replaced))
        or else (Sub = "restore" and then (not Saw_Archive or else not Saw_Replaced or else Saw_Keep or else Check))
      then
         return Admin_Usage ("history " & Sub & ": required options are missing");
      end if;
      if Csys.C_Geteuid /= 0 then
         return (Code => 1,
                 Stderr => +("omnid: history administration requires root" & ASCII.LF),
                 others => <>);
      end if;
      if Sub = "prune" then
         return Admin_Process_Result (History_Admin.Prune (Num_Text (Keep), Txt (Archive), Check));
      elsif Sub = "restore" then
         return Admin_Process_Result (History_Admin.Restore (Txt (Archive), Txt (Replaced)));
      else
         return Admin_Usage ("unknown history administration operation " & Safe_Arg (Sub));
      end if;
   end Run_History_Admin;

   procedure Run is
      Req : Jx.Json_Value := Jx.Jobjv;
      Op  : US.Unbounded_String;
      Audit_Quiet : Boolean := False;
      Last : constant Natural := Ada.Command_Line.Argument_Count;

      procedure Reject (Reason : String) is
      begin
         Put_Err ("omnid: " & Display_Text (Reason));
         Jx.Free_Json (Req);
         Ada.Command_Line.Set_Exit_Status (2);
      end Reject;
   begin
      declare
         Old : System.Address := Csys.C_Signal (Csys.Sigpipe, null);
         pragma Unreferenced (Old);
      begin null; end;
      if Ada.Command_Line.Argument_Count = 0 then
         Usage;
         Ada.Command_Line.Set_Exit_Status (2);
         return;
      end if;
      Op := +Ada.Command_Line.Argument (1);
      Jx.Set (Req, "op", Jx.Jstrv (Txt (Op)));
      if Txt (Op) = "commit" then
         declare
            I : Natural := 2;
            Saw_Timer, Saw_Comment : Boolean := False;
         begin
            while I <= Ada.Command_Line.Argument_Count loop
               declare
                  F : constant String := Ada.Command_Line.Argument (I);
               begin
                  if F = "--confirm" then
                     if Saw_Timer then
                        Reject ("commit: --confirm specified twice"); return;
                     end if;
                     Saw_Timer := True;
                     I := I + 1;
                     if I > Ada.Command_Line.Argument_Count then
                        Put_Err ("omnid: --confirm needs a non-negative integer (got None)");
                        Ada.Command_Line.Set_Exit_Status (2); return;
                     end if;
                     declare
                        N : constant U64_R := Parse_U64 (Ada.Command_Line.Argument (I));
                     begin
                        if not N.Ok then
                           Put_Err ("omnid: --confirm needs a non-negative integer (got Some("
                             & Safe_Arg (Ada.Command_Line.Argument (I)) & "))");
                           Ada.Command_Line.Set_Exit_Status (2); return;
                        end if;
                        Jx.Set (Req, "confirm_secs", Jx.Jintv (N.N));
                     end;
                  elsif F = "--comment" then
                     if Saw_Comment then
                        Reject ("commit: --comment specified twice"); return;
                     end if;
                     Saw_Comment := True;
                     I := I + 1;
                     if I > Last or else Ada.Command_Line.Argument (I) in
                       "--comment" | "--confirm"
                     then
                        Reject ("commit: --comment requires comment text"); return;
                     end if;
                     Jx.Set (Req, "comment", Jx.Jstrv (Ada.Command_Line.Argument (I)));
                  else
                     Put_Err ("omnid: unknown flag " & Safe_Arg (F));
                     Ada.Command_Line.Set_Exit_Status (2); return;
                  end if;
               end;
               I := I + 1;
            end loop;
         end;
      elsif Txt (Op) = "rollback" then
         if Last > 2 then
            Reject ("rollback takes at most one revision count"); return;
         end if;
         if Ada.Command_Line.Argument_Count >= 2 then
            declare
               N : constant U64_R := Parse_U64 (Ada.Command_Line.Argument (2));
            begin
               if not N.Ok then
                  Put_Err ("omnid: rollback N must be a number");
                  Ada.Command_Line.Set_Exit_Status (2); return;
               end if;
               Jx.Set (Req, "n", Jx.Jintv (N.N));
            end;
         end if;
      elsif Txt (Op) = "load" then
         if Last > 2 then
            Reject ("load takes exactly one file"); return;
         end if;
         if Ada.Command_Line.Argument_Count < 2 then
            Put_Err ("omnid: load <file> required");
            Ada.Command_Line.Set_Exit_Status (2); return;
         end if;
         declare
            Path : constant String := Ada.Command_Line.Argument (2);
            R : constant Sys.Read_Result :=
              Sys.Read_Regfile_Capped (Path, Sys.Config_Read_Cap);
         begin
            if R.Kind /= Sys.Read_Ok then
               Put_Err ("omnid: read " & Display_Text (Path) & ": " & Sys.Read_Kind'Image (R.Kind));
               Ada.Command_Line.Set_Exit_Status (2); return;
            end if;
            Jx.Set (Req, "content", Jx.Jstrv (Txt (R.Content)));
         end;
      elsif Txt (Op) = "audit" then
         for I in 2 .. Ada.Command_Line.Argument_Count loop
            declare
               F : constant String := Ada.Command_Line.Argument (I);
            begin
               if F = "--fix" then
                  Jx.Set (Req, "fix", Jx.Jboolv (True));
               elsif F = "--quiet" or else F = "-q" then
                  Audit_Quiet := True;
               else
                  Put_Err ("omnid: unknown audit flag " & Safe_Arg (F));
                  Ada.Command_Line.Set_Exit_Status (2); return;
               end if;
            end;
         end loop;
      elsif Txt (Op) = "secret" then
         declare
            Sub : constant String :=
              (if Ada.Command_Line.Argument_Count >= 2
               then Ada.Command_Line.Argument (2) else "");
         begin
            if (Sub in "ls" | "list") and then Last > 2 then
               Reject ("secret " & Sub & " takes no names"); return;
            elsif (Sub in "set" | "rm" | "del") and then Last > 3 then
               Reject ("secret " & Sub & " takes exactly one name"); return;
            end if;
            if Sub = "set" then
               if Ada.Command_Line.Argument_Count < 3 then
                  Put_Err ("omnid: secret set <name> required");
                  Ada.Command_Line.Set_Exit_Status (2); return;
               end if;
               declare
                  Content : constant Proto.String_Field := Read_Secret_Stdin;
               begin
                  if Content.Kind /= Proto.Field_Ok then
                     Ada.Command_Line.Set_Exit_Status (2); return;
                  end if;
                  Req := Jx.Jobjv;
                  Jx.Set (Req, "op", Jx.Jstrv ("secret_set"));
                  Jx.Set (Req, "name", Jx.Jstrv (Ada.Command_Line.Argument (3)));
                  Jx.Set (Req, "content", Jx.Jstrv (Txt (Content.Value)));
               end;
            elsif Sub = "ls" or else Sub = "list" then
               Req := Jx.Jobjv;
               Jx.Set (Req, "op", Jx.Jstrv ("secret_ls"));
            elsif Sub = "rm" or else Sub = "del" then
               if Ada.Command_Line.Argument_Count < 3 then
                  Put_Err ("omnid: secret rm <name> required");
                  Ada.Command_Line.Set_Exit_Status (2); return;
               end if;
               Req := Jx.Jobjv;
               Jx.Set (Req, "op", Jx.Jstrv ("secret_rm"));
               Jx.Set (Req, "name", Jx.Jstrv (Ada.Command_Line.Argument (3)));
            else
               Put_Err ("omnid: unknown secret subcommand " & Safe_Arg (Sub));
               Ada.Command_Line.Set_Exit_Status (2); return;
            end if;
         end;
      elsif Txt (Op) = "history" and then Ada.Command_Line.Argument_Count >= 2
        and then Ada.Command_Line.Argument (2) in "prune" | "restore"
      then
         Jx.Free_Json (Req);
         declare
            R : constant Render_Result := Run_History_Admin;
         begin
            Raw_Write (1, Txt (R.Stdout));
            Raw_Write (2, Txt (R.Stderr));
            if R.Code /= 0 then
               Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Exit_Status (R.Code));
            end if;
            return;
         end;
      elsif Txt (Op) in "status" | "confirm" | "check" | "diff" | "history"
                       | "debug-hash"
      then
         if Ada.Command_Line.Argument_Count /= 1 then
            Put_Err ("omnid: " & Txt (Op) & " takes no arguments");
            if Txt (Op) = "check" then
               Put_Err ("omnid: check validates the current candidate; "
                 & "use 'omnid load FILE' to stage a file first");
            end if;
            Jx.Free_Json (Req);
            Ada.Command_Line.Set_Exit_Status (2);
            return;
         end if;
         if Txt (Op) = "debug-hash" then
            Jx.Set (Req, "op", Jx.Jstrv ("debug_hash"));
         end if;
      elsif Txt (Op) = "log" then
         declare
            Count : Interfaces.Unsigned_64 := 25;
            Saw_Count : Boolean := False;
            Min_Present : Boolean := False;
            Min : US.Unbounded_String;
            Raw, Follow : Boolean := False;
         begin
            for I in 2 .. Ada.Command_Line.Argument_Count loop
               declare
                  F : constant String := Ada.Command_Line.Argument (I);
               begin
                  if Min_Present and then F in "-w" | "--warn" | "-e" |
                    "--err" | "-c" | "--crit"
                  then
                     Reject ("log accepts one severity filter"); return;
                  end if;
                  if F = "-f" or else F = "--follow" then Follow := True;
                  elsif F = "-j" or else F = "--json" then Raw := True;
                  elsif F = "-w" or else F = "--warn" then
                     Min_Present := True; Min := +"warn";
                  elsif F = "-e" or else F = "--err" then
                     Min_Present := True; Min := +"err";
                  elsif F = "-c" or else F = "--crit" then
                     Min_Present := True; Min := +"crit";
                  else
                     declare
                        N : constant U64_R := Parse_U64 (F);
                     begin
                        if not N.Ok then
                           Put_Err ("omnid: unknown log flag " & Safe_Arg (F));
                           Ada.Command_Line.Set_Exit_Status (2); return;
                        end if;
                        if Saw_Count then
                           Reject ("log accepts one count"); return;
                        end if;
                        Saw_Count := True;
                        Count := N.N;
                     end;
                  end if;
               end;
            end loop;
            if Follow then
               Log_Follow (Count, Min_Present, Txt (Min), Raw);
               return;
            end if;
            Req := Jx.Jobjv;
            Jx.Set (Req, "op", Jx.Jstrv ("log"));
            Jx.Set (Req, "n", Jx.Jintv (Count));
            Jx.Set (Req, "json", Jx.Jboolv (Raw));
            if Min_Present then Jx.Set (Req, "min_sev", Jx.Jstrv (Txt (Min))); end if;
         end;
      else
         Put_Err ("omnid: unknown op " & Safe_Arg (Txt (Op)));
         Usage;
         Ada.Command_Line.Set_Exit_Status (2);
         return;
      end if;
      declare
         CR : Call_R := Daemon_Call (Req, 30);
      begin
         Jx.Free_Json (Req);
         declare
            R : constant Render_Result :=
              Render_Response (Txt (Op), Audit_Quiet, CR);
         begin
            Raw_Write (1, Txt (R.Stdout));
            Raw_Write (2, Txt (R.Stderr));
            if R.Code /= 0 then
               Ada.Command_Line.Set_Exit_Status
                 (Ada.Command_Line.Exit_Status (R.Code));
            end if;
         end;
         Jx.Free_Json (CR.Value);
      end;
   end Run;
end Omnid.Cli;