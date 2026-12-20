with Ada.Command_Line; with Ada.Text_IO; with Ada.Strings.Unbounded; use Ada.Strings.Unbounded;
with Omnid.Bgpd; with Omnid.Cfg; with Omnid.Sys; with Omnid.Rpc; with Omnid.Privsep;
procedure Boundary_Bgp_Test is
   package B renames Omnid.Bgpd; package Cfg renames Omnid.Cfg; package Sys renames Omnid.Sys;
   use type Sys.Read_Kind;
   Root : constant String := Ada.Command_Line.Argument (1);
   Path : constant String := Root & "/published.conf";
   C : Cfg.Config_T := Cfg.Empty_Config;
   Expected : constant String := Cfg.Bgpd_Artifact_Banner & "AS 65000" & ASCII.LF;
   Calls : Natural := 0;
   function Test (Stage, Content : String) return B.Run_R is
      F : constant Sys.Read_Result := Sys.Read_Regfile_Capped (Stage, Sys.Artifact_Read_Cap);
   begin
      Calls := Calls + 1;
      if Content /= Expected or else F.Kind /= Sys.Read_Ok or else To_String (F.Content) /= Content then
         raise Program_Error with "different validation bytes";
      end if;
      return (Ok => True, Code => 0, others => <>);
   end Test;
   function Down return B.Bool_R is ((Ok => True, Value => False, others => <>));
begin
   C.Bgpd.Present := True; C.Bgpd.Mode_Native := True; C.Bgpd.Enabled := False;
   C.Bgpd.Native_Config := To_Unbounded_String ("AS 65000");
   declare
      Prior : constant Cfg.Config_T := C;
      Snap : aliased constant B.Prepared := B.Prepare (C, Root, Test'Access);
      R : B.Str_Result;
      Req : constant Omnid.Privsep.Req_T :=
        (Kind => Omnid.Privsep.Rq_BgpdTest, Content => To_Unbounded_String (Expected), others => <>);
      Wire : constant Omnid.Rpc.Req_Result := Omnid.Rpc.Decode_Req (Omnid.Rpc.Encode_Req (Req));
   begin
      if not Wire.Ok or else Length (Wire.Req.Path) /= 0 or else To_String (Wire.Req.Content) /= Expected or else
        not Omnid.Privsep.Validate (Wire.Req) then raise Program_Error with "immutable validation IPC"; end if;
      if Omnid.Rpc.Decode_Req ("{""BgpdTest"":{""path"":""x"",""content"":""y""}}").Ok then
         raise Program_Error with "ambiguous BGP validation source"; end if;
      if not B.Outcome (Snap).Ok or else Calls /= 1 then raise Program_Error with "preparation failed"; end if;
      C.Bgpd.Native_Config := To_Unbounded_String ("AS 65001");
      R := B.Apply (Snap, Cfg.Empty_Config, Path, Down'Access, null, null, null, null);
      if not R.Ok or else To_String (Sys.Read_Regfile_Capped (Path, Sys.Artifact_Read_Cap).Content) /= Expected
        or else B.Matches (Snap, C) or else B.Verify (C, Path, Down'Access, Snap'Access).Ok
        or else not B.Verify (Prior, Path, Down'Access, Snap'Access).Ok then
         raise Program_Error with "application or verification did not use exact prepared bytes";
      end if;
   end;
   Ada.Text_IO.Put_Line ("PASS checked BGP snapshot, exact-byte IPC, apply and verification");
end Boundary_Bgp_Test;
