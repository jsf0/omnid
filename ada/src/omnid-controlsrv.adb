with Omnid.Boundary.Public_Output;
with Ada.Finalization;
with Ada.Unchecked_Deallocation;
with Ada.Command_Line;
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

package body Omnid.Controlsrv is
   package Abiio renames Omnid.Abiio;
   package Jx renames Omnid.Jsonx;
   package IC renames Interfaces.C;
   use type IC.int;
   use type IC.long;
   use type IC.unsigned;
   use type Interfaces.Unsigned_64;
   use type Interfaces.Unsigned_32;
   use type US.Unbounded_String;
   use type BC.Decision_Kind;
   use type BC.Operation;

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;
   function Txt (U : US.Unbounded_String) return String
     renames US.To_String;

   Listen_Default : constant String := "/var/omnid-control/sock";
   Token_Default  : constant String := "/var/omnid-control/token";

   function Env (Name, Default : String) return String is
   begin
      return Ada.Environment_Variables.Value (Name);
   exception
      when others => return Default;
   end Env;

   function Img (N : Natural) return String is
      T : constant String := Natural'Image (N);
   begin
      return T (T'First + 1 .. T'Last);
   end Img;

   function Net_Field (S : String) return US.Unbounded_String is
   begin
      return +(Img (S'Length) & ":" & S & ",");
   end Net_Field;

   function Wire_Op (Op : BC.Operation) return String is
   begin
      case Op is
         when BC.Op_Status     => return "status";
         when BC.Op_Check      => return "check";
         when BC.Op_Load       => return "load";
         when BC.Op_Rollback   => return "rollback";
         when BC.Op_Commit     => return "commit";
         when BC.Op_Confirm    => return "confirm";
         when BC.Op_Diff       => return "diff";
         when BC.Op_History    => return "history";
         when BC.Op_Debug_Hash => return "debug_hash";
         when BC.Op_Secret_Ls  => return "secret_ls";
         when BC.Op_Secret_Rm  => return "secret_rm";
         when BC.Op_Secret_Set => return "secret_set";
         when BC.Op_Audit      => return "audit";
         when BC.Op_Log        => return "log";
         when BC.Op_Unknown    => return "unknown";
      end case;
   end Wire_Op;

   function Render_Op (Op : BC.Operation) return String is
   begin
      if Op = BC.Op_Debug_Hash then
         return "debug-hash";
      elsif Op = BC.Op_Secret_Ls
        or else Op = BC.Op_Secret_Rm
        or else Op = BC.Op_Secret_Set
      then
         return "secret";
      end if;
      return Wire_Op (Op);
   end Render_Op;

   function Raw_Write (Fd : IC.int; S : String) return Boolean is
      Done : Natural := 0;
      N    : IC.long;
   begin
      while Done < S'Length loop
         N := Abiio.Write (Fd, S, Done);
         if N <= 0 then return False; end if;
         Done := Done + Integer (N);
      end loop;
      return True;
   end Raw_Write;

   procedure Call_Render
     (Req        : in out Jx.Json_Value;
      Operation  : String;
      Quiet      : Boolean;
      R          : in out Forward_Result)
   is
      CR : Omnid.Cli.Call_R := Omnid.Cli.Daemon_Call (Req, 30);
   begin
      Jx.Free_Json (Req);
      R.Render := Omnid.Cli.Render_Response (Operation, Quiet, CR);
      Jx.Free_Json (CR.Value);
   end Call_Render;

   function Forward (Q : BC.Request) return Forward_Result is
      Op : constant BC.Operation := BC.Verb (Q);
      R : Forward_Result := (Decision => BC.Verdict (Q), Op => Op, Render => (others => <>));
      Quiet : Boolean := False;
   begin
      if R.Decision = BC.Denied then
         R.Render.Code := 1;
         R.Render.Stderr := +("FAILED at stage auth: missing or invalid control token" & ASCII.LF);
         return R;
      elsif R.Decision /= BC.Accepted then
         R.Render.Code := 2;
         declare
            Detail : constant String :=
              (if not BC.Bad_Text (Q) then "invalid request" else
                 (case Op is when BC.Op_Load => "load content is not UTF-8",
                             when BC.Op_Secret_Rm => "secret name is not UTF-8",
                             when BC.Op_Secret_Set => "secret field is not UTF-8",
                             when others => "invalid commit fields"));
         begin
            R.Render.Stderr := +("omnid-control: " & Detail & ASCII.LF);
         end;
         return R;
      end if;
      if Op = BC.Op_Log and then BC.Flag (Q, 4) then
         R.Decision := BC.Rejected; R.Render.Code := 2;
         R.Render.Stderr := +("omnid-control: log follow requires a streaming client" & ASCII.LF);
         return R;
      end if;
      declare Req : Jx.Json_Value := Jx.Jobjv; begin
         Jx.Set (Req, "op", Jx.Jstrv (Wire_Op (Op)));
         case Op is
            when BC.Op_Audit =>
               if BC.Flag (Q, 1) then Jx.Set (Req, "fix", Jx.Jboolv (True)); end if;
               Quiet := BC.Flag (Q, 2);
            when BC.Op_Log =>
               Jx.Set (Req, "n", Jx.Jintv (BC.Number (Q)));
               Jx.Set (Req, "json", Jx.Jboolv (BC.Flag (Q, 2)));
               if BC.Arg (Q, 3)'Length > 0 then Jx.Set (Req, "min_sev", Jx.Jstrv (BC.Arg (Q, 3))); end if;
            when BC.Op_Commit =>
               if BC.Has_Number (Q) then Jx.Set (Req, "confirm_secs", Jx.Jintv (BC.Number (Q))); end if;
               if BC.Arg (Q, 2)'Length > 0 then Jx.Set (Req, "comment", Jx.Jstrv (BC.Arg (Q, 2))); end if;
            when BC.Op_Rollback =>
               if BC.Has_Number (Q) then Jx.Set (Req, "n", Jx.Jintv (BC.Number (Q))); end if;
            when BC.Op_Secret_Rm | BC.Op_Secret_Set =>
               Jx.Set (Req, "name", Jx.Jstrv (BC.Arg (Q, 1)));
               if Op = BC.Op_Secret_Set then Jx.Set (Req, "content", Jx.Jstrv (BC.Arg (Q, 2))); end if;
            when BC.Op_Load => Jx.Set (Req, "content", Jx.Jstrv (BC.Arg (Q, 1)));
            when BC.Op_Status | BC.Op_Check | BC.Op_Confirm | BC.Op_Diff | BC.Op_History |
                 BC.Op_Debug_Hash | BC.Op_Secret_Ls => null;
            when BC.Op_Unknown => raise Program_Error with "unknown admitted operation";
         end case;
         Call_Render (Req, Render_Op (Op), Quiet, R);
      end;
      return R;
   end Forward;

   function Encode_Response (R : Forward_Result) return String is
      package O renames Omnid.Boundary.Public_Output;
      Outcome : constant O.Outcome := (if R.Decision = BC.Denied then O.Deny elsif R.Decision = BC.Rejected then O.Reject
                                      elsif R.Render.Code = 0 then O.Ok else O.Error);
      Acc : US.Unbounded_String := +("OMNID/1" & ASCII.LF);
   begin
      if not O.Valid_Frame (Outcome, R.Render.Code, Txt (R.Render.Stdout), Txt (R.Render.Stderr)) then
         return Txt (+("OMNID/1" & ASCII.LF) & Net_Field ("error") & Net_Field (Wire_Op (R.Op)) & Net_Field ("3")
           & Net_Field ("") & Net_Field ("omnid-control: invalid public reply" & ASCII.LF) & "END" & ASCII.LF);
      end if;
      US.Append (Acc, Net_Field ((case Outcome is when O.Ok => "ok", when O.Error => "error", when O.Deny => "deny", when O.Reject => "reject")));
      US.Append (Acc, Net_Field (Wire_Op (R.Op)));
      US.Append (Acc, Net_Field (Img (R.Render.Code)));
      US.Append (Acc, Net_Field (Txt (R.Render.Stdout)));
      US.Append (Acc, Net_Field (Txt (R.Render.Stderr)));
      US.Append (Acc, "END" & ASCII.LF);
      return Txt (Acc);
   end Encode_Response;

   procedure Stream_Log_Follow (Fd : IC.int; Q : BC.Request) is
      State : Omnid.Cli.Log_Follow_State;
   begin
      loop
         declare
            R : Forward_Result;
         begin
            R.Decision := BC.Accepted;
            R.Op := BC.Op_Log;
            R.Render := Omnid.Cli.Poll_Log_Follow
              (State, BC.Number (Q), BC.Arg (Q, 3)'Length > 0, BC.Arg (Q, 3), BC.Flag (Q, 2));
            exit when not Raw_Write (Fd, Encode_Response (R));
         end;
         delay 1.0;
      end loop;
   end Stream_Log_Follow;

   procedure Ignore_Sigpipe (Sig : IC.int) with Convention => C;
   procedure Ignore_Sigpipe (Sig : IC.int) is
   begin
      pragma Unreferenced (Sig);
   end Ignore_Sigpipe;

   type Token_Load is record
      Ok    : Boolean := False;
      Token : BC.Credential;
      Err   : US.Unbounded_String;
   end record;

   function Has_Nul (S : String) return Boolean is
   begin
      for C of S loop
         if C = ASCII.NUL then return True; end if;
      end loop;
      return False;
   end Has_Nul;

   function Stat_Ok (St : Omnid.Csys.Stat_T) return Boolean is
   begin
      return (St.Mode and Csys.S_Ifmt) = Csys.S_Ifreg
        and then St.Uid = 0
        and then (St.Mode and IC.unsigned (8#077#)) = 0;
   end Stat_Ok;

   function Load_Token (Path : String) return Token_Load is
      St  : Csys.Stat_T;
      Fd  : IC.int;
      Buf : String (1 .. 4096);
      Acc : US.Unbounded_String;
      N   : IC.long := 0;
   begin
      if Has_Nul (Path) then
         return (Ok => False, Err => +"auth: interior NUL in token path",
                 others => <>);
      end if;
      if Csys.C_Lstat (IC.To_C (Path), St) /= 0 then
         return (Ok => False,
                 Err => +("auth: token file " & Path & " is missing"),
                 others => <>);
      end if;
      if not Stat_Ok (St) then
         return (Ok => False,
                 Err => +("auth: " & Path
                   & " must be a root-owned regular 0600 file"),
                 others => <>);
      end if;
      Fd := Csys.C_Open
        (IC.To_C (Path), Csys.O_Rdonly or Csys.O_Nonblock, 0);
      if Fd < 0 then
         return (Ok => False, Err => +("auth: open " & Path & " failed"),
                 others => <>);
      end if;
      if Csys.C_Fstat (Fd, St) /= 0 or else not Stat_Ok (St) then
         Csys.C_Close (Fd);
         return (Ok => False,
                 Err => +("auth: " & Path & " changed or failed fstat"),
                 others => <>);
      end if;
      loop
         declare
            Total : constant Natural := US.Length (Acc);
            Want  : constant Natural := Natural'Min (4096, 4097 - Total);
         begin
            exit when Want = 0;
            N := Abiio.Read (Fd, Buf, Want);
            exit when N <= 0;
            US.Append (Acc, Buf (1 .. Integer (N)));
         end;
      end loop;
      Csys.C_Close (Fd);
      if N < 0 or else US.Length (Acc) > 4096 then
         return (Ok => False, Err => +("auth: read " & Path & " failed"),
                 others => <>);
      end if;
      declare
         S : constant String := Proto.Trim (Txt (Acc));
         T : constant BC.Credential := BC.Credential_From (S);
      begin
         if S'Length < 16 or else S'Length > 256 then
            return (Ok => False,
                    Err => +("auth: " & Path & " must hold 16..256 chars"),
                    others => <>);
         end if;
         if not BC.Ready (T) then
            return (Ok => False, Err => +("auth: token is not UTF-8"),
                    others => <>);
         end if;
         return (Ok => True, Token => T, Err => US.Null_Unbounded_String);
      end;
   end Load_Token;

   type Request_Kind is (Request_Ok, Request_Io_Err, Request_Too_Big);
   type Request_Result is record
      Kind : Request_Kind := Request_Io_Err;
      Data : US.Unbounded_String;
   end record;

   function Read_Request (Fd : IC.int) return Request_Result is
      Buf   : String (1 .. 8192);
      Acc   : US.Unbounded_String;
      Total : Natural := 0;
   begin
      loop
         declare
            N : constant IC.long := Abiio.Read (Fd, Buf, Buf'Length);
         begin
            if N < 0 then
               return (Kind => Request_Io_Err, Data => US.Null_Unbounded_String);
            end if;
            exit when N = 0;
            if Total + Integer (N) > BC.Max_Frame_Length then
               return (Kind => Request_Too_Big, Data => US.Null_Unbounded_String);
            end if;
            US.Append (Acc, Buf (1 .. Integer (N)));
            Total := Total + Integer (N);
         end;
      end loop;
      return (Kind => Request_Ok, Data => Acc);
   end Read_Request;

   --  Long-lived authenticated streams are useful, but they must not be
   --  able to occupy every ordinary request worker.  Admit at most half
   --  the pool; excess authenticated follows receive a bounded error.
   Max_Followers : constant := 4;

   protected Follow_Gate is
      procedure Acquire (Allowed : out Boolean);
      procedure Release;
   private
      Active : Natural := 0;
   end Follow_Gate;

   protected body Follow_Gate is
      procedure Acquire (Allowed : out Boolean) is
      begin
         if Active >= Max_Followers then
            Allowed := False;
         else
            Active := Active + 1;
            Allowed := True;
         end if;
      end Acquire;

      procedure Release is
      begin
         if Active > 0 then
            Active := Active - 1;
         end if;
      end Release;
   end Follow_Gate;

   type Request_Access is access BC.Request;
   procedure Release_Request is new Ada.Unchecked_Deallocation (BC.Request, Request_Access);
   type Request_Owner is new Ada.Finalization.Limited_Controlled with record Q : Request_Access; end record;
   overriding procedure Finalize (Owner : in out Request_Owner);
   overriding procedure Finalize (Owner : in out Request_Owner) is
   begin Release_Request (Owner.Q); end Finalize;

   procedure Handle_Client
     (Fd : IC.int; Stored : BC.Credential)
   is
      Follow_Acquired : Boolean := False;
   begin
      if not Sys.Peer_Is_Root (Fd) then
         Sys.Syslog (3, "control: rejecting client (getpeereid: not root)");
         Csys.C_Close (Fd);
         return;
      end if;
      Sys.Set_Socket_Timeouts (Fd, 30);
      declare
         Req : Request_Result := Read_Request (Fd);
         R   : Forward_Result;
         Owner : Request_Owner;
      begin
         if Req.Kind /= Request_Ok then
            R.Decision := BC.Rejected; R.Op := BC.Op_Unknown; R.Render.Code := 2;
            R.Render.Stderr := (if Req.Kind = Request_Too_Big
               then +("omnid-control: request too large" & ASCII.LF)
               else +("omnid-control: request read failed" & ASCII.LF));
            if not Raw_Write (Fd, Encode_Response (R)) then null; end if;
         else
            Owner.Q := new BC.Request (US.Length (Req.Data));
            BC.Decode (Txt (Req.Data), Stored, Owner.Q.all);
            Req.Data := US.Null_Unbounded_String;
            if BC.Verdict (Owner.Q.all) = BC.Accepted and then BC.Verb (Owner.Q.all) = BC.Op_Log
              and then BC.Flag (Owner.Q.all, 4) then
               Follow_Gate.Acquire (Follow_Acquired);
               if Follow_Acquired then
                  Stream_Log_Follow (Fd, Owner.Q.all);
                  Follow_Gate.Release; Follow_Acquired := False;
               else
                  R.Decision := BC.Accepted; R.Op := BC.Op_Log; R.Render.Code := 1;
                  R.Render.Stderr := +("omnid-control: too many concurrent log follows (maximum 4)" & ASCII.LF);
                  if not Raw_Write (Fd, Encode_Response (R)) then null; end if;
               end if;
            else
               R := Forward (Owner.Q.all);
               if not Raw_Write (Fd, Encode_Response (R)) then null; end if;
            end if;
         end if;
      end;
      Csys.C_Close (Fd);
   exception
      when others =>
         if Follow_Acquired then
            Follow_Gate.Release;
         end if;
         Csys.C_Close (Fd);
   end Handle_Client;

   Max_Jobs    : constant := 64;
   Max_Workers : constant := 8;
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
      entry Start (Stored : BC.Credential);
   end Worker_Task_T;

   task body Worker_Task_T is
      Stored_Copy : BC.Credential;
   begin
      accept Start (Stored : BC.Credential) do
         Stored_Copy := Stored;
      end Start;
      loop
         declare
            Fd : IC.int;
         begin
            Job_Queue.Get (Fd);
            Handle_Client (Fd, Stored_Copy);
         end;
      end loop;
   end Worker_Task_T;

   procedure Run is
      Token_Path : constant String :=
        Env ("OMNID_CONTROL_TOKEN", Token_Default);
      Listen_Path : constant String :=
        Env ("OMNID_CONTROL_SOCKET", Listen_Default);
      Old_Mask : IC.int;
   begin
      declare
         Old : System.Address := Csys.C_Signal
           (Csys.Sigpipe, Ignore_Sigpipe'Access);
         pragma Unreferenced (Old);
      begin
         null;
      end;
      Old_Mask := Csys.C_Umask (8#077#);
      pragma Unreferenced (Old_Mask);
      declare
         Loaded : constant Token_Load := Load_Token (Token_Path);
      begin
         if not Loaded.Ok then
            Ada.Text_IO.Put_Line
              (Ada.Text_IO.Standard_Error,
               "omnid-control: REFUSING TO SERVE: " & Omnid.Cli.Display_Text (Txt (Loaded.Err)));
            Ada.Command_Line.Set_Exit_Status (1);
            return;
         end if;
         declare
            Listener : IC.int := Proto.Bind_Unix (Listen_Path);
         begin
            if Listener < 0 then
               Ada.Text_IO.Put_Line
                 (Ada.Text_IO.Standard_Error,
                  "omnid-control: REFUSING TO SERVE: bind " & Omnid.Cli.Display_Text (Listen_Path)
                  & " failed (possible impersonation or stale socket)");
               Ada.Command_Line.Set_Exit_Status (1);
               return;
            end if;
            if Csys.C_Chmod (IC.To_C (Listen_Path), 8#600#) /= 0 then
               Csys.C_Close (Listener);
               Ada.Text_IO.Put_Line
                 (Ada.Text_IO.Standard_Error,
                  "omnid-control: REFUSING TO SERVE: chmod 0600 failed");
               Ada.Command_Line.Set_Exit_Status (1);
               return;
            end if;
            --  The listener needs no files after startup: only the
            --  existing daemon socket is contacted.  The listening fd is
            --  already bound, so its path needs no unveil.  Lock the
            --  minimal veil (plus /dev/log for rejection diagnostics),
            --  then take the AF_UNIX-only promise set (no
            --  inet/proc/exec/write promises).
            if Csys.C_Unveil
                 (IC.To_C (Omnid.Cli.Socket_Path), IC.To_C ("rw")) /= 0
              or else Csys.C_Unveil
                 (IC.To_C ("/dev/log"), IC.To_C ("rw")) /= 0
              or else Csys.C_Unveil
                 (IC.To_C (Token_Path), IC.To_C ("r")) /= 0
              or else Csys.C_Unveil_Null
                 (System.Null_Address, System.Null_Address) /= 0
              or else Csys.C_Pledge
                 (IC.To_C ("stdio unix rpath"), System.Null_Address) /= 0
            then
               Csys.C_Close (Listener);
               Ada.Text_IO.Put_Line
                 (Ada.Text_IO.Standard_Error,
                  "omnid-control: REFUSING TO SERVE: pledge/unveil failed");
               Ada.Command_Line.Set_Exit_Status (1);
               return;
            end if;
            declare
               Workers : array (1 .. Max_Workers) of Worker_Task_T;
            begin
               for I in Workers'Range loop
                  Workers (I).Start (Loaded.Token);
               end loop;
               loop
                  declare
                     Fd       : constant IC.int := Proto.Accept_Unix (Listener);
                     Accepted : Boolean;
                  begin
                     if Fd < 0 then
                        delay 0.1;
                     else
                        Job_Queue.Put (Fd, Accepted);
                        if not Accepted then
                           Sys.Syslog (4, "control: client queue full; rejecting connection");
                           Csys.C_Close (Fd);
                        end if;
                     end if;
                  end;
               end loop;
            end;
         end;
      end;
   end Run;

end Omnid.Controlsrv;