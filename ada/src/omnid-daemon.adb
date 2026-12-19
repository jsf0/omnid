with Ada.Containers;
with Ada.Containers.Indefinite_Ordered_Maps;
with Ada.Containers.Indefinite_Vectors;
with Ada.Directories;
with Ada.Exceptions;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Interfaces.C;
with System;
with Omnid.Abiio;
with Omnid.Cfg;
with Omnid.Csys;
with Omnid.Event;
with Omnid.Privops;
with Omnid.Privsep;
with Omnid.Proto;
with Omnid.Registry;
with Omnid.Rpc;
with Omnid.Sys;
with Omnid.Toml;
with Omnid.Txn;
with Omnid.Watcher;
with Omnid.Wg;

package body Omnid.Daemon is
   package Abiio renames Omnid.Abiio;
   package US  renames Ada.Strings.Unbounded;
   package Jx  renames Omnid.Jsonx;
   package St  renames Omnid.Store;
   package Sys renames Omnid.Sys;
   package P   renames Omnid.Privsep;
   package R   renames Omnid.Rpc;
   package Reg renames Omnid.Registry;
   package IC  renames Interfaces.C;

   use type IC.int;
   use type IC.unsigned;
   use type IC.long;
   use type Ada.Containers.Count_Type;
   use type Interfaces.Unsigned_64;
   use type Interfaces.Unsigned_32;
   use type P.Req_Kind;
   use type Watcher.Sev_T;
   use type Jx.Json_Kind;
   use type Proto.Field_Kind;
   use type Sys.Read_Kind;
   use type Sys.Line_Kind;
   use type St.Pending_Result;

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;
   function Txt (U : US.Unbounded_String) return String
     renames US.To_String;
   function Bool_Text (B : Boolean) return String is
     (if B then "true" else "false");

   function Errv (Stage, Detail : String) return Jx.Json_Value is
      V : Jx.Json_Value := Jx.Jobjv;
   begin
      Jx.Set (V, "ok", Jx.Jboolv (False));
      Jx.Set (V, "stage", Jx.Jstrv (Stage));
      Jx.Set (V, "detail", Jx.Jstrv (Detail));
      return V;
   end Errv;

   function Bool_Field (V : Jx.Json_Value; Key : String) return Boolean is
      F : constant Proto.Bool_Field := Proto.Get_Bool (V, Key);
   begin
      return F.Kind = Proto.Field_Ok and then F.Value;
   end Bool_Field;

   function Fixed_Flag (V : Jx.Json_Value) return Boolean is
      F : constant Jx.Json_Ref := Proto.Obj_Field (V, "fixed");
      use type Jx.Json_Ref;
   begin
      return F /= null and then F.Kind = Jx.J_Obj
        and then Bool_Field (F.all, "fixed");
   end Fixed_Flag;

   function U64_Text (N : Interfaces.Unsigned_64) return String is
     (Jx.To_Compact (Jx.Jintv (N)));

   function Lines_Array (Lines : String) return Jx.Json_Value is
      A : Jx.Json_Value := Jx.Jarrv;
      Pos : Natural := Lines'First;
   begin
      if Lines'Length = 0 then
         return A;
      end if;
      while Pos <= Lines'Last loop
         declare
            E : Natural := Pos;
         begin
            while E <= Lines'Last and then Lines (E) /= ASCII.LF loop
               E := E + 1;
            end loop;
            Jx.Append (A, Jx.Jstrv (Lines (Pos .. E - 1)));
            Pos := E + 1;
         end;
      end loop;
      return A;
   end Lines_Array;

   package Secret_Maps is new Ada.Containers.Indefinite_Ordered_Maps
     (Key_Type => String, Element_Type => Interfaces.Unsigned_64);
   package Crash_Vectors is new Ada.Containers.Indefinite_Vectors
     (Positive, Interfaces.Unsigned_64);

   function File_Size (Path : String) return Interfaces.Unsigned_64 is
      Stt : Csys.Stat_T;
   begin
      if Csys.C_Lstat (IC.To_C (Path), Stt) /= 0 or else Stt.Size < 0 then
         return 0;
      end if;
      return Interfaces.Unsigned_64 (Stt.Size);
   end File_Size;

   function Copy_Names (Src : Sys.String_Vector)
     return Cfg.Str_Vector.Vector is
      Dest : Cfg.Str_Vector.Vector;
      C    : Sys.String_Vectors.Cursor := Sys.String_Vectors.First (Src);
   begin
      while Sys.String_Vectors.Has_Element (C) loop
         Dest.Append (Sys.String_Vectors.Element (C));
         Sys.String_Vectors.Next (C);
      end loop;
      return Dest;
   end Copy_Names;

   function Config_For_Display (Text, Name : String) return Txn.Redact_Result is
      P : constant Toml.Parse_Result_T := Toml.Parse (Text);
   begin
      if not P.Ok then
         return (Ok => False, Err => +("stored " & Name & " is not valid TOML"));
      end if;
      if P.Conf.Bgpd.Present and then P.Conf.Bgpd.Mode_Native then
         declare
            D : constant Cfg.Text_Result_T := Toml.Render_For_Display (P.Conf);
         begin
            if not D.Ok then
               return (Ok => False, Err => D.Err);
            end if;
            return Txn.Redact_Secrets_Checked (Txt (D.Text));
         end;
      end if;
      return Txn.Redact_Secrets_Checked (Text);
   end Config_For_Display;

   ----------------------------------------------------------------
   --  Client request dispatch (omnidd.rs:679)
   ----------------------------------------------------------------
   function Dispatch
     (Req : Jx.Json_Value; S : St.Store_T) return Jx.Json_Value is
      Op_F : constant Proto.String_Field := Proto.Get_String (Req, "op");
      Op   : constant String :=
        (if Op_F.Kind = Proto.Field_Ok then Txt (Op_F.Value) else "");
      Ops  : constant Reg.Ops_Bundle := Privops.Ops_Bundle;
   begin
      if Op = "commit" then
         declare
            N : constant Proto.U64_Field := Proto.Get_U64 (Req, "confirm_secs");
            C : constant Proto.String_Field := Proto.Get_String (Req, "comment");
         begin
            if N.Kind = Proto.Field_Wrong then
               return Errv ("confirm",
                 "confirm_secs must be a non-negative integer (seconds)");
            end if;
            return Txn.Commit
              (S, Ops, N.Kind = Proto.Field_Ok,
               (if N.Kind = Proto.Field_Ok then N.Value else 0),
               (if C.Kind = Proto.Field_Ok then Txt (C.Value) else ""));
         end;
      elsif Op = "confirm" then
         return Txn.Confirm (S);
      elsif Op = "rollback" then
         declare
            N : constant Proto.U64_Field := Proto.Get_U64 (Req, "n");
         begin
            if N.Kind = Proto.Field_Wrong then
               return Errv ("rollback",
                 "n must be a non-negative integer (commits to revert)");
            end if;
            return Txn.Rollback
              (S, Ops, N.Kind = Proto.Field_Ok,
               (if N.Kind = Proto.Field_Ok then N.Value else 0));
         end;
      elsif Op = "check" then
         return Txn.Check (S, Ops);
      elsif Op = "config" then
         declare
            Committed : constant Sys.Read_Result := St.Read_Committed (S);
            Candidate : constant Sys.Read_Result := St.Read_Candidate (S);
         begin
            if Committed.Kind not in Sys.Read_Ok | Sys.Read_Absent then
               return Errv ("store", "read committed: "
                            & Sys.Read_Kind'Image (Committed.Kind));
            elsif Candidate.Kind not in Sys.Read_Ok | Sys.Read_Absent then
               return Errv ("store", "read candidate: "
                            & Sys.Read_Kind'Image (Candidate.Kind));
            end if;
            declare
               CR : constant Txn.Redact_Result :=
                 Config_For_Display (Txt (Committed.Content), "committed");
               NR : constant Txn.Redact_Result :=
                 Config_For_Display (Txt (Candidate.Content), "candidate");
            begin
               if not CR.Ok then
                  return Errv ("redact", Txt (CR.Err));
               elsif not NR.Ok then
                  return Errv ("redact", Txt (NR.Err));
               end if;
               declare
                  V : Jx.Json_Value := Jx.Jobjv;
               begin
                  Jx.Set (V, "ok", Jx.Jboolv (True));
                  Jx.Set (V, "committed", Jx.Jstrv (Txt (CR.Text)));
                  Jx.Set (V, "candidate", Jx.Jstrv (Txt (NR.Text)));
                  return V;
               end;
            end;
         end;
      elsif Op = "diff" then
         return Txn.Diff (S);
      elsif Op = "status" then
         return Txn.Status (S, Ops);
      elsif Op = "history" then
         return Txn.History (S);
      elsif Op = "audit" then
         return Txn.Audit (S, Ops, Bool_Field (Req, "fix"));
      elsif Op = "load" then
         declare
            C : constant Proto.String_Field := Proto.Get_String (Req, "content");
         begin
            return Txn.Load
              (S, (if C.Kind = Proto.Field_Ok then Txt (C.Value) else ""));
         end;
      elsif Op = "secret_set" then
         declare
            N : constant Proto.String_Field := Proto.Get_String (Req, "name");
            C : constant Proto.String_Field := Proto.Get_String (Req, "content");
            Name : constant String :=
              (if N.Kind = Proto.Field_Ok then Txt (N.Value) else "");
            Content : constant String :=
              (if C.Kind = Proto.Field_Ok then Txt (C.Value) else "");
            Path : constant St.Path_Result := St.Secret_Path (S, Name);
         begin
            if not Path.Ok then
               return Errv ("secret", "invalid secret name");
            elsif Proto.Trim (Content)'Length = 0 then
               return Errv ("secret", "refusing to store an empty secret");
            elsif Content'Length > 4096 then
               return Errv ("secret", "secret too large (max 4096 bytes)");
            end if;
            declare
               Res : Jx.Json_Value := Jx.Jobjv;
               procedure Locked is
                  W : constant Sys.Op_Status :=
                    Sys.Atomic_Write (Txt (Path.Path), Content, 8#600#);
               begin
                  if not W.Ok then
                     Res := Errv ("secret", Txt (W.Err));
                     return;
                  end if;
                  declare
                     D : Jx.Json_Value := Jx.Jobjv;
                     V : Jx.Json_Value := Jx.Jobjv;
                     Size : constant Natural := Proto.Trim (Content)'Length;
                  begin
                     Jx.Set (D, "name", Jx.Jstrv (Name));
                     Jx.Set (D, "bytes",
                       Jx.Jintv (Interfaces.Unsigned_64 (Size)));
                     Event.Emit ("SECRET_SET",
                       "secret '" & Name & "' stored ("
                       & U64_Text (Interfaces.Unsigned_64 (Size))
                       & " bytes); rotate-dependent configs re-resolve at next commit or repair",
                       Jx.To_Compact (D), Event.Info);
                     Jx.Set (V, "ok", Jx.Jboolv (True));
                     Jx.Set (V, "name", Jx.Jstrv (Name));
                     Jx.Set (V, "bytes",
                       Jx.Jintv (Interfaces.Unsigned_64 (Size)));
                     Res := V;
                  end;
               end Locked;
               R : constant Sys.Op_Status := St.With_Lock (S, Locked'Access);
            begin
               if not R.Ok then
                  return Errv ("lock", Txt (R.Err));
               end if;
               return Res;
            end;
         end;
      elsif Op = "secret_ls" then
         declare
            Names : Secret_Maps.Map;
            V     : Jx.Json_Value := Jx.Jobjv;
            A     : Jx.Json_Value := Jx.Jarrv;
         begin
            if Ada.Directories.Exists (Txt (S.Secrets)) then
               declare
                  Search : Ada.Directories.Search_Type;
                  Ent    : Ada.Directories.Directory_Entry_Type;
               begin
                  Ada.Directories.Start_Search
                    (Search, Txt (S.Secrets), "");
                  while Ada.Directories.More_Entries (Search) loop
                     Ada.Directories.Get_Next_Entry (Search, Ent);
                     declare
                        Name : constant String := Ada.Directories.Simple_Name (Ent);
                     begin
                        if Name /= "." and then Name /= ".." then
                           Secret_Maps.Include
                             (Names, Name,
                              File_Size (Ada.Directories.Full_Name (Ent)));
                        end if;
                     end;
                  end loop;
                  Ada.Directories.End_Search (Search);
               end;
            end if;
            declare
               C : Secret_Maps.Cursor := Secret_Maps.First (Names);
            begin
               while Secret_Maps.Has_Element (C) loop
                  declare
                     E : Jx.Json_Value := Jx.Jobjv;
                  begin
                     Jx.Set (E, "name", Jx.Jstrv (Secret_Maps.Key (C)));
                     Jx.Set (E, "bytes", Jx.Jintv (Secret_Maps.Element (C)));
                     Jx.Append (A, E);
                  end;
                  Secret_Maps.Next (C);
               end loop;
            end;
            Jx.Set (V, "ok", Jx.Jboolv (True));
            Jx.Set (V, "secrets", A);
            return V;
         end;
      elsif Op = "secret_rm" then
         declare
            N : constant Proto.String_Field := Proto.Get_String (Req, "name");
            Name : constant String :=
              (if N.Kind = Proto.Field_Ok then Txt (N.Value) else "");
            Path : constant St.Path_Result := St.Secret_Path (S, Name);
         begin
            if not Path.Ok then
               return Errv ("secret", "invalid secret name");
            end if;
            begin
               declare
                  procedure Locked is
                  begin
                     Ada.Directories.Delete_File (Txt (Path.Path));
                  end Locked;
                  R : constant Sys.Op_Status := St.With_Lock (S, Locked'Access);
               begin
                  if not R.Ok then
                     return Errv ("lock", Txt (R.Err));
                  end if;
               end;
            exception
               when E : others =>
                  return Errv ("secret", "remove " & Name & ": "
                    & Ada.Exceptions.Exception_Message (E));
            end;
            declare
               D : Jx.Json_Value := Jx.Jobjv;
               V : Jx.Json_Value := Jx.Jobjv;
            begin
               Jx.Set (D, "name", Jx.Jstrv (Name));
               Event.Emit ("SECRET_RM",
                 "secret '" & Name & "' removed; configs referencing it will fail closed at next generate",
                 Jx.To_Compact (D), Event.Info);
               Jx.Set (V, "ok", Jx.Jboolv (True));
               Jx.Set (V, "removed", Jx.Jstrv (Name));
               return V;
            end;
         end;
      elsif Op = "debug_hash" then
         declare
            State : constant St.State_Result := St.Read_State (S);
            Committed : constant US.Unbounded_String :=
              Sys.Read_File_Or_Default (Txt (S.Committed));
            Parsed : constant Toml.Parse_Result_T := Toml.Parse (Txt (Committed));
            New_Cfg : constant Cfg.Config_T :=
              (if Parsed.Ok then Parsed.Conf else Cfg.Empty_Config);
            Old_Cfg : constant Cfg.Config_T := New_Cfg;
            Computed : constant Reg.Universe_T := Reg.Universe (New_Cfg, Old_Cfg);
            U : Reg.Universe_T := Computed;
         begin
            if State.Ok and then State.Present
              and then (not Sys.String_Vectors.Is_Empty (State.St.Universe_Ifaces)
                        or else not Sys.String_Vectors.Is_Empty (State.St.Universe_Wg)
                        or else not Sys.String_Vectors.Is_Empty (State.St.Universe_Prefixes))
            then
               U.Ifaces := Copy_Names (State.St.Universe_Ifaces);
               U.Wgs := Copy_Names (State.St.Universe_Wg);
               U.Prefixes := Copy_Names (State.St.Universe_Prefixes);
            end if;
            declare
               Pre : constant Reg.Str_Result := Reg.Hash_Universe_Preimage
                 (New_Cfg, U.Ifaces, U.Wgs, U.Prefixes,
                  Txn.Store_Paths (S), Ops);
            begin
               if not Pre.Ok then
                  return Errv ("debug_hash", Txt (Pre.Err));
               end if;
               declare
                  H : constant Sys.Hash_Result := Sys.Sha256_Hex (Txt (Pre.Err));
                  V : Jx.Json_Value := Jx.Jobjv;
               begin
                  if not H.Ok then
                     return Errv ("debug_hash", "hash preimage exceeds proved bound");
                  end if;
                  Jx.Set (V, "ok", Jx.Jboolv (True));
                  Jx.Set (V, "preimage", Jx.Jstrv (Txt (Pre.Err)));
                  Jx.Set (V, "live_sha", Jx.Jstrv (H.Hex));
                  if State.Ok and then State.Present then
                     Jx.Set (V, "recorded_sha", Jx.Jstrv (Txt (State.St.State_Hash)));
                  else
                     Jx.Set (V, "recorded_sha", Jx.Jnullv);
                  end if;
                  return V;
               end;
            end;
         end;
      elsif Op = "log" then
         declare
            N : constant Proto.U64_Field := Proto.Get_U64 (Req, "n");
            Count : constant Natural :=
              (if N.Kind /= Proto.Field_Ok then 25
               elsif N.Value > Interfaces.Unsigned_64 (Natural'Last)
               then Natural'Last else Natural (N.Value));
            Sev_F : constant Proto.String_Field := Proto.Get_String (Req, "min_sev");
            Min : Event.Sev := Event.Debug;
         begin
            if Sev_F.Kind = Proto.Field_Ok
              and then Event.From_Name_Ok (Txt (Sev_F.Value))
            then
               Min := Event.From_Name (Txt (Sev_F.Value));
            end if;
            declare
               T : constant Event.Tail_Result :=
                 Event.Tail (Count, Min, Bool_Field (Req, "json"));
            begin
               if not T.Ok then
                  return Errv ("log", Txt (T.Err));
               end if;
               declare
                  V : Jx.Json_Value := Jx.Jobjv;
               begin
                  Jx.Set (V, "ok", Jx.Jboolv (True));
                  Jx.Set (V, "lines", Lines_Array (Txt (T.Lines)));
                  return V;
               end;
            end;
         end;
      else
         return Errv ("dispatch", "unknown op " & Jx.Jstr (Op));
      end if;
   end Dispatch;

   ----------------------------------------------------------------
   --  Privileged parent + sysctl-setter wire loops
   ----------------------------------------------------------------
   --  Updated only when the privileged parent completes a child read.
   --  The child timer pings once per second, making this a liveness
   --  signal for the RPC loop rather than merely process scheduling.
   Parent_Last_Activity : Interfaces.Unsigned_64 := 0 with Atomic;

   function Error_Rsp (Detail : String) return P.Rsp_T is
     (Kind => P.Rsp_Error, Detail => +Detail, others => <>);

   procedure Setter_Loop (Fd : IC.int) is
      Conn : Sys.Conn_State;
   begin
      Sys.Conn_Open (Conn, Fd);
      loop
         declare
            L : constant Sys.Line_Result := Sys.Read_Line_Capped (Conn, Max_Priv_Line);
         begin
            exit when L.Kind /= Sys.Line_Ok
              or else Proto.Trim (Txt (L.Line))'Length = 0;
            declare
               Q : constant R.Req_Result := R.Decode_Req (Txt (L.Line));
               A : P.Rsp_T;
            begin
               if not Q.Ok then
                  A := Error_Rsp ("setter: bad request");
               elsif Q.Req.Kind = P.Rq_SysctlShow then
                  if not P.Validate (Q.Req) then
                     A := Error_Rsp ("setter: invalid sysctl request");
                  else
                     declare
                        V : constant Sys.Read_Result :=
                          Sys.Sysctl_Get (Txt (Q.Req.Name));
                     begin
                        if V.Kind = Sys.Read_Ok then
                           A := (Kind => P.Rsp_Output, Code => 0,
                                 Stdout => V.Content, others => <>);
                        elsif V.Kind = Sys.Read_Absent then
                           A := (Kind => P.Rsp_Output, Code => 1,
                                 Stderr => +("sysctl: " & Txt (Q.Req.Name)
                                   & ": no such knob (or not readable)"), others => <>);
                        else
                           A := (Kind => P.Rsp_Output, Code => 1,
                                 Stderr => +(Sys.Read_Kind'Image (V.Kind)), others => <>);
                        end if;
                     end;
                  end if;
               elsif Q.Req.Kind = P.Rq_SysctlSet then
                  if not P.Validate (Q.Req) then
                     A := Error_Rsp ("setter: invalid sysctl request");
                  else
                     declare
                        W : constant Sys.Op_Status :=
                          Sys.Sysctl_Set (Txt (Q.Req.Name), Txt (Q.Req.Value));
                     begin
                        A := (Kind => P.Rsp_Output,
                              Code => (if W.Ok then 0 else 1),
                              Stdout => US.Null_Unbounded_String,
                              Stderr => W.Err, others => <>);
                     end;
                  end if;
               else
                  A := Error_Rsp ("setter: only sysctl requests are served");
               end if;
               declare
                  W : constant Sys.Op_Status := Proto.Write_Line (Fd, R.Encode_Rsp (A));
               begin
                  exit when not W.Ok;
               end;
            end;
         end;
      end loop;
      Csys.C_Exit (0);
   end Setter_Loop;

   procedure Parent_Loop
     (Fd, Setter_Fd : IC.int; Uid, Gid : Interfaces.Unsigned_32) is
      Conn, Setter_Conn : Sys.Conn_State;
   begin
      Sys.Conn_Open (Conn, Fd);
      Sys.Conn_Open (Setter_Conn, Setter_Fd);
      loop
         declare
            L : constant Sys.Line_Result := Sys.Read_Line_Capped (Conn, Max_Priv_Line);
         begin
            Parent_Last_Activity := Sys.Monotonic_Ms;
            exit when L.Kind /= Sys.Line_Ok
              or else Proto.Trim (Txt (L.Line))'Length = 0;
            declare
               Q : constant R.Req_Result := R.Decode_Req (Txt (L.Line));
               A : P.Rsp_T;
            begin
               if not Q.Ok then
                  A := Error_Rsp ("bad request");
               elsif Q.Req.Kind = P.Rq_SysctlShow
                 or else Q.Req.Kind = P.Rq_SysctlSet
               then
                  declare
                     W : constant Sys.Op_Status :=
                       Proto.Write_Line (Setter_Fd, R.Encode_Req (Q.Req));
                  begin
                     exit when not W.Ok;
                  end;
                  declare
                     SL : constant Sys.Line_Result :=
                       Sys.Read_Line_Capped (Setter_Conn, Max_Priv_Line);
                     SR : R.Rsp_Result;
                  begin
                     exit when SL.Kind /= Sys.Line_Ok
                       or else Proto.Trim (Txt (SL.Line))'Length = 0;
                     SR := R.Decode_Rsp (Txt (SL.Line));
                     if not SR.Ok then
                        A := Error_Rsp ("setter: undecodable response");
                     else
                        A := SR.Rsp;
                     end if;
                  end;
               else
                  A := P.Dispatch (Q.Req, Uid, Gid);
               end if;
               declare
                  W : constant Sys.Op_Status := Proto.Write_Line (Fd, R.Encode_Rsp (A));
               begin
                  exit when not W.Ok;
               end;
            end;
         end;
      end loop;
   end Parent_Loop;

   ----------------------------------------------------------------
   --  Watcher / confirm timer / bounded client worker tasks
   ----------------------------------------------------------------
   Current_Store : St.Store_T;

   --  The heartbeat is emitted only while Parent_Last_Activity is fresh.
   --  A blind heartbeat would hide a live-wedged RPC loop.
   Parent_Fresh_Window_Ms : constant Interfaces.Unsigned_64 := 5_000;
   Supervisor_Watchdog_Ms : constant Interfaces.Unsigned_64 := 45_000;

   task type Parent_Heartbeat_Task_T is
      entry Start (Fd : IC.int);
   end Parent_Heartbeat_Task_T;

   task body Parent_Heartbeat_Task_T is
      Fd_Copy : IC.int := -1;
   begin
      accept Start (Fd : IC.int) do
         Fd_Copy := Fd;
      end Start;
      loop
         declare
            Now : constant Interfaces.Unsigned_64 := Sys.Monotonic_Ms;
            Last : constant Interfaces.Unsigned_64 := Parent_Last_Activity;
         begin
            if Now >= Last
              and then Now - Last <= Parent_Fresh_Window_Ms
            then
               declare
                  Buf : String (1 .. 1) := "H";
                  N : IC.long;
               begin
                  N := Abiio.Write (Fd_Copy, Buf, 0);
                  if N <= 0 then
                     Csys.C_Exit (0);
                  end if;
               end;
            end if;
         end;
         delay 1.0;
      end loop;
   exception
      when others =>
         Csys.C_Exit (1);
   end Parent_Heartbeat_Task_T;

   function Watch_Drift (S : St.Store_T) return Boolean is
      V : Jx.Json_Value := Txn.Repair_If_Drift (S, Privops.Ops_Bundle);
      B : constant Boolean := Bool_Field (V, "ok");
   begin
      Jx.Free_Json (V);
      return B;
   end Watch_Drift;

   procedure Watch_Quarantine (S : St.Store_T) is
      V : Jx.Json_Value := Txn.Quarantine_Canonical (S);
   begin
      Jx.Free_Json (V);
   end Watch_Quarantine;

   procedure Watch_Audit (S : St.Store_T) is
      V : Jx.Json_Value := Txn.Audit (S, Privops.Ops_Bundle, True);
   begin
      Jx.Free_Json (V);
   end Watch_Audit;

   procedure Watch_Emit
     (Sev : Watcher.Sev_T; Code : String; Msg : String) is
   begin
      Event.Emit (Code, Msg, "{}",
        (if Sev = Watcher.Info then Event.Info else Event.Warn));
   end Watch_Emit;

   task type Watcher_Task_T is
      entry Start (S : St.Store_T);
   end Watcher_Task_T;
   task body Watcher_Task_T is
      S_Copy : St.Store_T;
   begin
      accept Start (S : St.Store_T) do
         S_Copy := S;
      end Start;
      Watcher.Watcher_Loop
        (S_Copy, Watch_Drift'Access, Watch_Quarantine'Access,
         Watch_Audit'Access, Watch_Emit'Access);
      Sys.Syslog (2, "child: watcher exited; restarting the daemon tree");
      Csys.C_Exit (1);
   exception
      when E : others =>
         Sys.Syslog (2, "child: watcher task failed: "
           & Ada.Exceptions.Exception_Message (E));
         Csys.C_Exit (1);
   end Watcher_Task_T;

   task type Timer_Task_T is
      entry Start (S : St.Store_T);
   end Timer_Task_T;
   task body Timer_Task_T is
      S_Copy : St.Store_T;
      Ticks  : Interfaces.Unsigned_64 := 0;
   begin
      accept Start (S : St.Store_T) do
         S_Copy := S;
      end Start;
      loop
         delay 1.0;
         Ticks := Ticks + 1;
         declare
            Pending : constant St.Pending_Result := St.Read_Pending (S_Copy);
         begin
            if not Pending.Ok then
               if Ticks mod 60 = 1 then
                  Event.Emit ("PENDING_UNREADABLE",
                    "pending.json unreadable — the commit-confirm safety net is DISABLED until the file is fixed or removed",
                    "{""detail"":""corrupt""}", Event.Warn);
               end if;
            elsif Pending.Present and then Pending.P.Deadline <= Sys.Now then
               declare
                  V : Jx.Json_Value := Txn.Expiry_Revert (S_Copy, Privops.Ops_Bundle);
               begin
                  Sys.Syslog (6, "child: expiry handling: " & Jx.To_Compact (V));
                  Jx.Free_Json (V);
               end;
            end if;
         end;
         if not Privops.Ping then
            Sys.Syslog (4, "child: parent unreachable; exiting (no orphan)");
            Csys.C_Exit (0);
         end if;
      end loop;
   exception
      when E : others =>
         Sys.Syslog (2, "child: confirm/parent-liveness timer failed: "
           & Ada.Exceptions.Exception_Message (E));
         Csys.C_Exit (1);
   end Timer_Task_T;

   procedure Handle_Client (Fd : IC.int; S : St.Store_T) is
      Conn : Sys.Conn_State;
   begin
      if not Sys.Peer_Is_Root (Fd) then
         Sys.Syslog (3, "child: rejecting client (getpeereid: not root)");
         Csys.C_Close (Fd);
         return;
      end if;
      Sys.Set_Socket_Timeouts (Fd, 30);
      Sys.Conn_Open (Conn, Fd);
      declare
         L : constant Sys.Line_Result := Sys.Read_Line_Capped (Conn, Max_Client_Line);
         Response : Jx.Json_Value;
      begin
         if L.Kind /= Sys.Line_Ok or else Proto.Trim (Txt (L.Line))'Length = 0 then
            Response := Errv ("protocol", "empty or unreadable request");
         else
            declare
               Parsed : Jx.Parse_Result := Jx.Parse_Ok (Proto.Trim (Txt (L.Line)));
            begin
               if not Parsed.Ok then
                  Response := Errv ("protocol", "bad request json");
               else
                  Response := Dispatch (Parsed.Value, S);
               end if;
               Jx.Free_Json (Parsed.Value);
            end;
         end if;
         declare
            W : constant Sys.Op_Status :=
              Proto.Write_Line (Fd, Jx.To_Compact (Response));
            pragma Unreferenced (W);
         begin
            Jx.Free_Json (Response);
         end;
      end;
      Csys.C_Close (Fd);
   exception
      when E : others =>
         Sys.Syslog (3, "child: client handler: "
           & Ada.Exceptions.Exception_Message (E));
         Csys.C_Close (Fd);
   end Handle_Client;

   Max_Jobs : constant := 64;
   type Job_Array is array (1 .. Max_Jobs) of IC.int;
   protected type Job_Queue_T is
      procedure Put (Fd : IC.int; Accepted : out Boolean);
      entry Get (Fd : out IC.int);
   private
      Jobs  : Job_Array := (others => -1);
      Head  : Natural := 1;
      Tail  : Natural := 1;
      Count : Natural := 0;
   end Job_Queue_T;

   protected body Job_Queue_T is
      procedure Put (Fd : IC.int; Accepted : out Boolean) is
      begin
         if Count = Max_Jobs then
            Accepted := False;
            return;
         end if;
         Jobs (Tail) := Fd;
         Tail := Tail mod Max_Jobs + 1;
         Count := Count + 1;
         Accepted := True;
      end Put;
      entry Get (Fd : out IC.int) when Count > 0 is
      begin
         Fd := Jobs (Head);
         Head := Head mod Max_Jobs + 1;
         Count := Count - 1;
      end Get;
   end Job_Queue_T;

   Job_Queue : Job_Queue_T;

   task type Worker_Task_T is
      entry Start;
   end Worker_Task_T;
   task body Worker_Task_T is
   begin
      accept Start do
         null;
      end Start;
      loop
         declare
            Fd : IC.int;
         begin
            Job_Queue.Get (Fd);
            Handle_Client (Fd, Current_Store);
         end;
      end loop;
   end Worker_Task_T;

   ----------------------------------------------------------------
   --  Unprivileged child startup
   ----------------------------------------------------------------
   procedure Run_Child (Fd : IC.int) is
      S : St.Store_T;
   begin
      Privops.Init (Fd);
      declare
         B : constant Privops.Bootstrap_R := Privops.Bootstrap;
      begin
         if not B.Ok then
            Sys.Syslog (3, "child: bootstrap failed: " & Txt (B.Err));
            Csys.C_Exit (1);
         end if;
         if Csys.C_Setgroups (0, System.Null_Address) /= 0
           or else Csys.C_Setgid (IC.unsigned (B.Gid)) /= 0
           or else Csys.C_Setuid (IC.unsigned (B.Uid)) /= 0
         then
            Sys.Syslog (2, "child: privilege drop failed");
            Csys.C_Exit (1);
         end if;
         declare
            H : constant Sys.Op_Status := Sys.Harden_Child;
         begin
            if not H.Ok then
               Sys.Syslog (2, "child: harden failed: " & Txt (H.Err));
               Csys.C_Exit (1);
            end if;
         end;
         Sys.Syslog (6, "child: running as uid"
           & Interfaces.Unsigned_32'Image (B.Uid)
           & " (no exec / no inet / no route)");
      end;
      S := St.New_Store;
      Current_Store := S;
      St.Ensure (S);
      Sys.Sweep_Tmpnew (Txt (S.Secrets));
      Sys.Sweep_Tmpnew (Txt (S.Artifacts));
      Sys.Sweep_Tmpnew (Txt (S.Wal));
      Sys.Sweep_Tmpnew (Txt (S.Tmp));
      Sys.Sweep_Tmpnew ("/etc/omnid");
      if Ada.Directories.Exists (Txt (S.Sock)) then
         declare
            Old : constant IC.int := Proto.Connect_Unix (Txt (S.Sock));
         begin
            if Old >= 0 then
               Csys.C_Close (Old);
               Event.Emit ("DAEMON_DUPLICATE",
                 "another daemon is already listening; exiting", "{}", Event.Warn);
               Csys.C_Exit (1);
            end if;
            Csys.C_Unlink (IC.To_C (Txt (S.Sock)));
         end;
      end if;
      if St.Migrate (S) then
         Event.Emit ("MIGRATED",
           "migrated the committed config to /var/omnid/committed.conf", "{}", Event.Info);
      end if;
      declare
         Rec  : Jx.Json_Value := Txn.Crash_Recovery (S, Privops.Ops_Bundle);
         Conv : Jx.Json_Value := Txn.Audit (S, Privops.Ops_Bundle, True);
         Fixed : constant Boolean := Fixed_Flag (Conv);
         Recovered : constant Boolean := Bool_Field (Rec, "recovered");
         Names : US.Unbounded_String;
         D : Jx.Json_Value := Jx.Jobjv;
         A : Jx.Json_Value := Jx.Jarrv;
         procedure Drift (Key, Name : String) is
         begin
            if Bool_Field (Conv, Key) then
               if US.Length (Names) > 0 then US.Append (Names, "+"); end if;
               US.Append (Names, Name);
               Jx.Append (A, Jx.Jstrv (Name));
            end if;
         end Drift;
      begin
         Drift ("iface_drift", "iface");
         Drift ("wg_drift", "wg");
         Drift ("route_drift", "route");
         Drift ("sysctl_drift", "sysctl");
         Drift ("dhcpd_drift", "dhcpd");
         Drift ("unbound_drift", "unbound");
         Drift ("bgpd_drift", "bgpd");
         Drift ("iked_drift", "iked");
         Drift ("resolver_drift", "resolver");
         Jx.Set (D, "recovered", Jx.Jboolv (Recovered));
         Jx.Set (D, "converge_repaired", Jx.Jboolv (Fixed));
         Jx.Set (D, "drifted", A);
         Event.Emit ("DAEMON_UP",
           "daemon up; startup recovery: " & Jx.To_Compact (Rec) & "; "
           & (if Fixed then "startup converge repaired drift in: " & Txt (Names)
              else "startup converge: already clean"),
           Jx.To_Compact (D), Event.Info);
         Jx.Free_Json (Rec);
         Jx.Free_Json (Conv);
         Jx.Free_Json (D);
      end;
      declare
         Listener : IC.int;
      begin
         Listener := Proto.Bind_Unix (Txt (S.Sock));
         if Listener < 0 then
            Sys.Syslog (3, "child: bind " & Txt (S.Sock) & " failed");
            Csys.C_Exit (1);
         end if;
         if Csys.C_Chmod (IC.To_C (Txt (S.Sock)), 8#600#) /= 0 then
            Sys.Syslog (2, "child: chmod " & Txt (S.Sock)
              & " 0600 failed — REFUSING to serve");
            Csys.C_Exit (1);
         end if;
         Reg.Prune_Txn_Archives (Txt (S.Artifacts));
         Wg.Sweep_Secrets (Txt (S.Tmp));
         declare
            W : Watcher_Task_T;
            T : Timer_Task_T;
            Workers : array (1 .. 8) of Worker_Task_T;
         begin
            W.Start (S);
            T.Start (S);
            for I in Workers'Range loop
               Workers (I).Start;
            end loop;
            loop
               declare
                  Fd : constant IC.int := Proto.Accept_Unix (Listener);
                  Accepted : Boolean;
               begin
                  if Fd >= 0 then
                     Job_Queue.Put (Fd, Accepted);
                     if not Accepted then
                        Sys.Syslog (4, "child: client queue full; rejecting connection");
                        Csys.C_Close (Fd);
                     end if;
                  else
                     Sys.Syslog (4, "child: accept failed");
                  end if;
               end;
            end loop;
         end;
      end;
   end Run_Child;

   ----------------------------------------------------------------
   --  Server parent + supervisor
   ----------------------------------------------------------------
   procedure Server_Parent
     (Uid, Gid : Interfaces.Unsigned_32;
      Setter_Fd, Heartbeat_Fd : IC.int) is
      Fds : Csys.Fd_Pair_T;
      Pid : IC.int;
      Status : IC.int := 0;
   begin
      if Csys.C_Socketpair
           (Csys.Af_Unix, Csys.Sock_Stream_Cloexec, 0, Fds) /= 0
      then
         Sys.Syslog (3, "server-parent: socketpair failed");
         Csys.C_Exit (1);
      end if;
      Pid := Csys.C_Fork;
      if Pid < 0 then
         Sys.Syslog (3, "server-parent: fork failed");
         Csys.C_Exit (1);
      elsif Pid = 0 then
         Csys.C_Close (Fds (0));
         Csys.C_Close (Setter_Fd);
         Csys.C_Close (Heartbeat_Fd);
         Run_Child (Fds (1));
         Csys.C_Exit (0);
      end if;
      Csys.C_Close (Fds (1));
      declare
         H : constant Sys.Op_Status := Sys.Harden_Parent;
      begin
         if not H.Ok then
            Sys.Syslog (2, "server-parent: harden failed: " & Txt (H.Err));
            if Csys.C_Kill (Pid, Csys.Sigterm) /= 0 then null; end if;
            Csys.C_Exit (1);
         end if;
      end;
      Parent_Last_Activity := Sys.Monotonic_Ms;
      declare
         Heartbeat : Parent_Heartbeat_Task_T;
      begin
         Heartbeat.Start (Heartbeat_Fd);
         Parent_Loop (Fds (0), Setter_Fd, Uid, Gid);
         if Csys.C_Waitpid (Pid, Status, 0) < 0 then null; end if;
      end;
      Csys.C_Exit (0);
   end Server_Parent;

   Server_Pid : IC.int := 0;

   procedure Ignore_Sigpipe (Sig : IC.int) with Convention => C;
   procedure Ignore_Sigpipe (Sig : IC.int) is
   begin
      pragma Unreferenced (Sig);
   end Ignore_Sigpipe;

   procedure On_Sigterm (Sig : IC.int) with Convention => C;
   procedure On_Sigterm (Sig : IC.int) is
      pragma Unreferenced (Sig);
   begin
      if Server_Pid > 0 then
         if Csys.C_Kill (Server_Pid, Csys.Sigterm) /= 0 then null; end if;
      end if;
      Csys.C_Exit (0);
   end On_Sigterm;

   type Cred_R is record
      Ok : Boolean := False;
      Uid, Gid : Interfaces.Unsigned_32 := 0;
   end record;
   function Lookup_Child_Creds return Cred_R is
      Pw : access Csys.Passwd_T;
   begin
      Pw := Csys.C_Getpwnam (IC.To_C (Child_User));
      if Pw = null then
         return (Ok => False, others => <>);
      end if;
      return (Ok => True,
              Uid => Interfaces.Unsigned_32 (Pw.Uid),
              Gid => Interfaces.Unsigned_32 (Pw.Gid));
   end Lookup_Child_Creds;

   procedure Chown (Owner, Path : String) is
      A : Sys.String_Vector;
   begin
      A.Append (Owner);
      A.Append (Path);
      declare
         R : constant Sys.Run_Result := Sys.Run ("/usr/sbin/chown", A);
         pragma Unreferenced (R);
      begin null; end;
   end Chown;

   procedure Chown_Tree is
      A : Sys.String_Vector;
   begin
      A.Append ("-R");
      A.Append (Child_User & ":" & Child_User);
      A.Append ("/var/omnid");
      A.Append ("/etc/omnid");
      declare
         R : constant Sys.Run_Result := Sys.Run ("/usr/sbin/chown", A);
         pragma Unreferenced (R);
      begin null; end;
   end Chown_Tree;

   procedure Run is
      S : St.Store_T;
      Cred : Cred_R;
      Crashes : Crash_Vectors.Vector;
   begin
      if Csys.C_Umask (8#077#) /= 0 then null; end if;
      S := St.New_Store;
      St.Ensure (S);
      Cred := Lookup_Child_Creds;
      if not Cred.Ok then
         Sys.Syslog (3, "supervisor: user " & Child_User
           & " not found; run install.sh");
         Ada.Text_IO.Put_Line (Ada.Text_IO.Standard_Error,
           "omnidd: user " & Child_User & " not found; run install.sh");
         Csys.C_Exit (1);
      end if;
      declare
         Old : System.Address := Csys.C_Signal (Csys.Sigterm, On_Sigterm'Access);
         pragma Unreferenced (Old);
      begin null; end;
      declare
         Old : System.Address := Csys.C_Signal
           (Csys.Sigpipe, Ignore_Sigpipe'Access);
         pragma Unreferenced (Old);
      begin null; end;
      loop
         Chown_Tree;
         Chown ("root:wheel", "/var/omnid/artifacts/iked.conf");
         Chown ("root:wheel", "/var/omnid/gnmi-token");
         declare
            Sp, Hb : Csys.Fd_Pair_T;
            Pid, Setter_Pid, Status : IC.int := 0;
         begin
            if Csys.C_Socketpair
                 (Csys.Af_Unix, Csys.Sock_Stream_Cloexec, 0, Sp) /= 0
            then
               Sys.Syslog (3, "supervisor: socketpair (setter) failed");
               Csys.C_Exit (1);
            end if;
            if Csys.C_Pipe (Hb) /= 0 then
               Csys.C_Close (Sp (0));
               Csys.C_Close (Sp (1));
               Sys.Syslog (3, "supervisor: heartbeat pipe failed");
               Csys.C_Exit (1);
            end if;
            if Csys.C_Fcntl (Hb (0), Csys.F_Setfd, Csys.Fd_Cloexec) /= 0
              or else Csys.C_Fcntl
                (Hb (1), Csys.F_Setfd, Csys.Fd_Cloexec) /= 0
            then
               Csys.C_Close (Sp (0));
               Csys.C_Close (Sp (1));
               Csys.C_Close (Hb (0));
               Csys.C_Close (Hb (1));
               Sys.Syslog (3, "supervisor: heartbeat CLOEXEC failed");
               Csys.C_Exit (1);
            end if;
            Pid := Csys.C_Fork;
            if Pid < 0 then
               Csys.C_Close (Sp (0));
               Csys.C_Close (Sp (1));
               Csys.C_Close (Hb (0));
               Csys.C_Close (Hb (1));
               Sys.Syslog (3, "supervisor: fork failed");
               Csys.C_Exit (1);
            elsif Pid = 0 then
               Csys.C_Close (Sp (1));
               Csys.C_Close (Hb (0));
               Server_Parent (Cred.Uid, Cred.Gid, Sp (0), Hb (1));
               Csys.C_Exit (1);
            end if;
            Setter_Pid := Csys.C_Fork;
            if Setter_Pid < 0 then
               Sys.Syslog (3, "supervisor: fork (setter) failed");
               if Csys.C_Kill (Pid, Csys.Sigterm) /= 0 then null; end if;
               Csys.C_Close (Hb (0));
               Csys.C_Close (Hb (1));
               Csys.C_Exit (1);
            elsif Setter_Pid = 0 then
               Csys.C_Close (Sp (0));
               Csys.C_Close (Hb (0));
               Csys.C_Close (Hb (1));
               Setter_Loop (Sp (1));
               Csys.C_Exit (0);
            end if;
            Server_Pid := Pid;
            Csys.C_Close (Sp (0));
            Csys.C_Close (Sp (1));
            Csys.C_Close (Hb (1));

            --  A healthy parent completes the child's once-per-second ping.
            --  Its heartbeat stops when that RPC loop stops making progress.
            --  Poll nonblocking here so the supervisor can kill a wedged
            --  parent instead of waiting forever in waitpid().
            declare
               type Poll_Array is array (Natural range 0 .. 0)
                 of aliased Csys.Pollfd_T;
               pragma Convention (C, Poll_Array);
               Fds : Poll_Array;
               Buf : String (1 .. 64);
               Last_Beat : Interfaces.Unsigned_64 := Sys.Monotonic_Ms;
               Done : Boolean := False;
               use type IC.short;
            begin
               Fds (0).Fd := Hb (0);
               while not Done loop
                  declare
                     W : IC.int;
                  begin
                     W := Csys.C_Waitpid (Pid, Status, Csys.Wnohang);
                     if W = Pid or else W < 0 then
                        Done := True;
                     else
                        declare
                           Rc : IC.int;
                           N  : IC.long;
                        begin
                           Fds (0).Events := Csys.Poll_In;
                           Fds (0).Revents := 0;
                           Rc := Csys.C_Poll (Fds (0)'Address, 1, 1_000);
                           if Rc > 0 and then Fds (0).Revents /= 0 then
                              N := Abiio.Read (Fds (0).Fd, Buf, Buf'Length);
                              if N > 0 then
                                 Last_Beat := Sys.Monotonic_Ms;
                              end if;
                           end if;
                           declare
                              Now : constant Interfaces.Unsigned_64 :=
                                Sys.Monotonic_Ms;
                           begin
                              if Now >= Last_Beat
                                and then Now - Last_Beat
                                  >= Supervisor_Watchdog_Ms
                              then
                                 Sys.Syslog (2,
                                   "PARENT_WATCHDOG privileged parent made "
                                   & "no RPC progress for 45s; killing and "
                                   & "respawning the daemon tree");
                                 if Csys.C_Kill (Pid, Csys.Sigkill) /= 0 then
                                    null;
                                 end if;
                                 Last_Beat := Now;
                              end if;
                           end;
                        end;
                     end if;
                  end;
               end loop;
            end;
            Csys.C_Close (Hb (0));
            if Csys.C_Kill (Setter_Pid, Csys.Sigterm) /= 0 then null; end if;
            if Csys.C_Waitpid (Setter_Pid, Status, 0) < 0 then null; end if;
            Server_Pid := 0;
         end;
         declare
            Now : constant Interfaces.Unsigned_64 := Sys.Now;
            use type Crash_Vectors.Cursor;
         begin
            Crash_Vectors.Append (Crashes, Now);
            while not Crash_Vectors.Is_Empty (Crashes)
              and then Now >= Crash_Vectors.First_Element (Crashes)
              and then Now - Crash_Vectors.First_Element (Crashes) > 300
            loop
               Crash_Vectors.Delete_First (Crashes);
            end loop;
            if Crash_Vectors.Length (Crashes) > 5 then
               Sys.Syslog (4, "supervisor:"
                 & Ada.Containers.Count_Type'Image (Crash_Vectors.Length (Crashes))
                 & " crashes in window; backing off before respawn");
            end if;
            declare
               Count : constant Natural := Natural (Crash_Vectors.Length (Crashes));
               Backoff : constant Natural := (if Count = 0 then 0 else Count - 1);
               Delay_Secs : constant Natural := 2 ** (if Backoff > 6 then 6 else Backoff);
            begin
               Sys.Syslog (4, "supervisor: respawning in"
                 & Natural'Image (Delay_Secs) & "s (crash"
                 & Natural'Image (Count) & " in window)");
               delay Duration (Delay_Secs);
            end;
         end;
      end loop;
   end Run;
end Omnid.Daemon;
