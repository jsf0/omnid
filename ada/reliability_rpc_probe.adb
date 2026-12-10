with Ada.Command_Line;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Interfaces.C;
with Omnid.Csys;
with Omnid.Privops;
with Omnid.Privsep;
with Omnid.Proto;
with Omnid.Rpc;
with Omnid.Sys;

procedure Reliability_Rpc_Probe is
   package IC renames Interfaces.C;
   package Csys renames Omnid.Csys;
   package P renames Omnid.Privsep;
   package R renames Omnid.Rpc;
   package Sys renames Omnid.Sys;
   package US renames Ada.Strings.Unbounded;
   package Proto renames Omnid.Proto;
   package Privops renames Omnid.Privops;
   use type IC.int;
   use type IC.long;
   use type Interfaces.Unsigned_64;

   task type Delayed_Parent is
      entry Start (Fd : IC.int);
   end Delayed_Parent;

   task body Delayed_Parent is
      Fd_Copy : IC.int := -1;
      Conn : Sys.Conn_State;
   begin
      accept Start (Fd : IC.int) do
         Fd_Copy := Fd;
      end Start;
      Sys.Conn_Open (Conn, Fd_Copy);
      declare
         L : constant Sys.Line_Result :=
           Sys.Read_Line_Capped (Conn, 1024 * 1024);
      begin
         delay 31.0;
         declare
            A : constant P.Rsp_T :=
              (Kind => P.Rsp_Output, Code => 0,
               Stdout => US.Null_Unbounded_String,
               Stderr => US.Null_Unbounded_String, others => <>);
            W : constant Sys.Op_Status :=
              Proto.Write_Line (Fd_Copy, R.Encode_Rsp (A));
         begin
            delay 2.0;
            Csys.C_Close (Fd_Copy);
         end;
      end;
   exception
      when others =>
         Csys.C_Close (Fd_Copy);
   end Delayed_Parent;

   Fds : Csys.Fd_Pair_T;
begin
   if Csys.C_Socketpair
     (Csys.Af_Unix, Csys.Sock_Stream_Cloexec, 0, Fds) /= 0
   then
      Ada.Text_IO.Put_Line ("socketpair failed");
      Ada.Command_Line.Set_Exit_Status (2);
      return;
   end if;
   Privops.Init (Fds (0));
   declare
      Server : Delayed_Parent;
   begin
      Server.Start (Fds (1));
      declare
         B1 : constant Privops.Bootstrap_R := Privops.Bootstrap;
         T0 : constant Interfaces.Unsigned_64 := Sys.Monotonic_Ms;
         B2 : constant Privops.Bootstrap_R := Privops.Bootstrap;
         Elapsed : constant Interfaces.Unsigned_64 := Sys.Monotonic_Ms - T0;
      begin
         Ada.Text_IO.Put_Line
           ("first-ok=" & Boolean'Image (B1.Ok)
            & " first-error=" & US.To_String (B1.Err));
         Ada.Text_IO.Put_Line
           ("second-ok=" & Boolean'Image (B2.Ok)
            & " second-error=" & US.To_String (B2.Err)
            & " second-ms=" & Interfaces.Unsigned_64'Image (Elapsed));
      end;
      delay 3.0;
   end;
   Csys.C_Close (Fds (0));
end Reliability_Rpc_Probe;
