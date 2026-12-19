--  No service or interface changes. Exercise the production adapter with a
--  recording ifconfig reader; optional target mode queries loopback only.
with Ada.Strings.Unbounded; use Ada.Strings.Unbounded;
with Ada.Text_IO; use Ada.Text_IO;
with Omnid.Iface;
procedure Boundary_Observation_Test is
   package I renames Omnid.Iface;
   use type I.Replies.Observation_Kind;
   Output, Error : Unbounded_String;
   Transport : Boolean := True;
   Exit_Code : Integer := 0;
   function Show (Name : String) return I.Run_R is
      pragma Unreferenced (Name);
   begin
      return (Ok => Transport, Code => Exit_Code, Outp => Output, Err => Error);
   end Show;
   procedure Check (Expected : Boolean; Why : String) is
      S : constant I.State_Result := I.State ("lo0", Show'Access);
   begin
      if (S.Status = I.Replies.Present) /= Expected then raise Program_Error with Why; end if;
   end Check;
begin
   Output := To_Unbounded_String ("lo0: flags=8049<UP,LOOPBACK,RUNNING> mtu 32768" & ASCII.LF);
   Check (True, "valid observed interface rejected");
   Output := To_Unbounded_String ("lo1: flags=8049<UP,LOOPBACK,RUNNING> mtu 32768" & ASCII.LF);
   Check (False, "wrong interface reported as a successful observation");
   Output := Null_Unbounded_String;
   Check (False, "empty successful stdout reported as observed");
   Output := To_Unbounded_String ("lo0: flags=broken" & ASCII.LF);
   Check (False, "broken flags admitted");
   Output := To_Unbounded_String ("lo0: flags=1<UP> mtu potato" & ASCII.LF);
   Check (False, "malformed reported MTU admitted");
   Output := To_Unbounded_String ("lo0: flags=1<UP> mtu 32768" & ASCII.LF
            & ASCII.HT & "inet 192.0.2.1" & ASCII.LF);
   Check (False, "incomplete IPv4 observation admitted");
   Output := To_Unbounded_String ("lo0: flags=1<UP> mtu 32768" & ASCII.LF
            & "lo1: flags=1<UP> mtu 32768" & ASCII.LF);
   Check (False, "second interface mixed into observation");
   Output := To_Unbounded_String ("lo0: flags=1<UP> mtu 32768" & ASCII.LF
            & ASCII.HT & "inet 192.0.2.1 --> 192.0.2.2 netmask 0xffffff00" & ASCII.LF);
   Check (True, "point-to-point IPv4 observation rejected");
   declare S : constant I.State_Result := I.State ("lo0", Show'Access); begin
      if Natural (S.St.Addrs.Length) /= 1 or else To_String (S.St.Addrs.Element (1).Addr) /= "192.0.2.1"
        or else Natural (S.St.Addrs.Element (1).Prefix) /= 24 or else not S.St.Up
        or else Natural (S.St.Mtu) /= 32768 then raise Program_Error with "checked fields changed"; end if;
   end;
   Output := Null_Unbounded_String; Exit_Code := 1;
   Error := To_Unbounded_String ("lo0: no such interface" & ASCII.LF);
   if I.State ("lo0", Show'Access).Status /= I.Replies.Absent then raise Program_Error with "missing not distinguished"; end if;
   Error := To_Unbounded_String ("lo1: no such interface" & ASCII.LF);
   if I.State ("lo0", Show'Access).Status /= I.Replies.Unknown then raise Program_Error with "unnamed absence trusted"; end if;
   Error := To_Unbounded_String ("lo0: no such interface" & ASCII.LF); Transport := False;
   if I.State ("lo0", Show'Access).Status /= I.Replies.Unknown then raise Program_Error with "transport evidence trusted"; end if;
   Transport := False; Check (False, "failed transport returned observed state");
   Put_Line ("PASS production interface observations");
end Boundary_Observation_Test;
