with Ada.Strings.Unbounded; use Ada.Strings.Unbounded;
with Ada.Text_IO; use Ada.Text_IO;
with Omnid.Privsep;
with Omnid.Pf;
with Omnid.Wg;
with Omnid.Registry;
with Omnid.Cfg;
with Omnid.Iface;
with Omnid.Sys;
procedure Boundary_Native_Test is
   package P renames Omnid.Privsep;
   package I renames Omnid.Iface;
   use type P.Rsp_Kind;
   use type I.Replies.Observation_Kind;
   function Show (Name : String) return I.Run_R is
      R : constant P.Rsp_T := P.Dispatch
        ((Kind => P.Rq_IfShow, Iface => To_Unbounded_String (Name), others => <>), 0, 0);
   begin
      return (R.Kind = P.Rsp_Output, R.Code, R.Stdout, R.Stderr);
   end Show;
   Live : constant I.State_Result := I.State ("lo0", Show'Access);
   Missing : constant I.State_Result := I.State ("omnibtest999", Show'Access);
   Args : Omnid.Sys.String_Vector;
   package Reg renames Omnid.Registry;
   package Cfg renames Omnid.Cfg;
   function Incomplete (N : String) return I.Run_R is
      pragma Unreferenced (N);
   begin
      return (True, 0, Null_Unbounded_String, Null_Unbounded_String);
   end Incomplete;
   function No_Wg_Reply (N : String) return Omnid.Wg.Run_R is
      pragma Unreferenced (N);
   begin
      return (Ok => False, Code => 0, others => Null_Unbounded_String);
   end No_Wg_Reply;
   function Empty_Pf return Omnid.Pf.Run_R is
     (True, 0, Null_Unbounded_String, Null_Unbounded_String);
   Names, None : Cfg.Str_Vector.Vector;
   Ops : Reg.Ops_Bundle := (others => <>);
   Paths : constant Reg.Store_Paths_T := (others => <>);
   C : Cfg.Config_T := Cfg.Empty_Config;
   Creation : constant Cfg.Iface_T := (Create => True, others => <>);
   Creates : Natural := 0;
   function Count_Create (N : String) return I.Run_R is
   begin
      Creates := Creates + 1; return Incomplete (N);
   end Count_Create;
begin
   if Live.Status /= I.Replies.Present or else not Live.St.Up or else not Live.St.Mtu_Present
     or else Missing.Status /= I.Replies.Absent then
      raise Program_Error with "native loopback/missing observation";
   end if;
   Names.Append ("lo0");
   Ops.Pf_Rules := Empty_Pf'Unrestricted_Access;
   Ops.Iface_If_Show := Incomplete'Unrestricted_Access;
   Ops.Wg_If_Show := No_Wg_Reply'Unrestricted_Access;
   if Reg.Hash_Universe_Preimage (Names, None, None, Paths, Ops).Ok or else
     Reg.Hash_Universe_Preimage (None, Names, None, Paths, Ops).Ok then
      raise Program_Error with "unknown observation used in a snapshot";
   end if;
   C.Interfaces.Insert ("lo0", Creation);
   if I.Validate (C, Incomplete'Access).Ok or else
     I.Apply (C, Cfg.Empty_Config, "", Incomplete'Access, Count_Create'Access,
              null, null, null, null, null, null, null, null, null).Ok
     or else Creates /= 0 then raise Program_Error with "unknown observation permitted create"; end if;
   Put_Line ("PASS incomplete observations forbid hash and Create");
   Args.Append ("ok");
   declare
      R : constant Omnid.Sys.Run_Result := Omnid.Sys.Run_With_Limits
        ("/usr/bin/printf", Args, 3000, 1024, Require_Utf8 => True);
   begin
      if not R.Ok or else R.Code /= 0 or else To_String (R.Stdout) /= "ok" then
         raise Program_Error with "strict text positive control";
      end if;
   end;
   Args.Clear; Args.Append ("\377");
   declare
      R : constant Omnid.Sys.Run_Result := Omnid.Sys.Run_With_Limits
        ("/usr/bin/printf", Args, 3000, 1024, Require_Utf8 => True);
   begin
      if R.Ok then raise Program_Error with "invalid UTF-8 became an observation"; end if;
   end;
   Put_Line ("PASS native parent dispatch and read-back: loopback present, named interface absent, invalid text refused");
end Boundary_Native_Test;
