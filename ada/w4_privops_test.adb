--  w4_privops_test — live protected-channel integration over socketpair.
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Interfaces.C;
with Omnid.Csys;
with Omnid.Privops;
with Omnid.Privsep;
with Omnid.Proto;
with Omnid.Registry;
with Omnid.Rpc;
with Omnid.Sys;
with Omnid.Sysctl;

procedure W4_Privops_Test is
   package IC renames Interfaces.C;
   package P  renames Omnid.Privsep;
   package R  renames Omnid.Rpc;
   package US renames Ada.Strings.Unbounded;
   use type IC.int;
   use type Interfaces.Unsigned_64;
   use type P.Req_Kind;

   task type Parent_T is
      entry Start (Socket_Fd : IC.int);
   end Parent_T;

   task body Parent_T is
      Fd   : IC.int := -1;
      Conn : Omnid.Sys.Conn_State;
   begin
      accept Start (Socket_Fd : IC.int) do
         Fd := Socket_Fd;
      end Start;
      Omnid.Sys.Conn_Open (Conn, Fd);
      for I in 1 .. 3 loop
         declare
            L : constant Omnid.Sys.Line_Result :=
              Omnid.Sys.Read_Line_Capped (Conn, 2**20);
            Q : constant R.Req_Result :=
              R.Decode_Req (US.To_String (L.Line));
            A : P.Rsp_T;
         begin
            if not Q.Ok then
               A := (Kind => P.Rsp_Error,
                     Detail => US.To_Unbounded_String ("bad request"),
                     others => <>);
            else
               case Q.Req.Kind is
                  when P.Rq_Bootstrap =>
                     A := (Kind => P.Rsp_Bootstrap, Uid => 666, Gid => 666,
                           others => <>);
                  when P.Rq_Ping =>
                     A := (Kind => P.Rsp_Ok, others => <>);
                  when P.Rq_SysctlShow =>
                     A := (Kind => P.Rsp_Output, Code => 0,
                           Stdout => US.To_Unbounded_String ("1"),
                           Stderr => US.Null_Unbounded_String, others => <>);
                  when others =>
                     A := (Kind => P.Rsp_Error,
                           Detail => US.To_Unbounded_String ("unexpected"),
                           others => <>);
               end case;
            end if;
            declare
               W : constant Omnid.Sys.Op_Status :=
                 Omnid.Proto.Write_Line (Fd, R.Encode_Rsp (A));
               pragma Unreferenced (W);
            begin
               null;
            end;
         end;
      end loop;
   end Parent_T;

   Parent : Parent_T;
   Fds    : Omnid.Csys.Fd_Pair_T;
begin
   if Omnid.Csys.C_Socketpair
        (Omnid.Csys.Af_Unix, Omnid.Csys.Sock_Stream, 0, Fds) /= 0
   then
      Ada.Text_IO.Put_Line ("socketpair=FAIL");
      return;
   end if;
   Parent.Start (Fds (1));
   Omnid.Privops.Init (Fds (0));
   declare
      B : constant Omnid.Privops.Bootstrap_R := Omnid.Privops.Bootstrap;
   begin
      Ada.Text_IO.Put_Line
        ("bootstrap=" & Boolean'Image (B.Ok) & ","
         & Interfaces.Unsigned_32'Image (B.Uid) & ","
         & Interfaces.Unsigned_32'Image (B.Gid));
   end;
   Ada.Text_IO.Put_Line ("ping=" & Boolean'Image (Omnid.Privops.Ping));
   declare
      Ops : constant Omnid.Registry.Ops_Bundle := Omnid.Privops.Ops_Bundle;
      S   : constant Omnid.Sysctl.Show_R := Ops.Sysctl_Show ("test.knob");
   begin
      Ada.Text_IO.Put_Line
        ("bundle.sysctl=" & Boolean'Image (S.Ok) & ","
         & Boolean'Image (S.Found) & ","
         & US.To_String (S.Value));
   end;
end W4_Privops_Test;
