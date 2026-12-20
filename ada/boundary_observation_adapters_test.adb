with Ada.Text_IO; with Ada.Strings.Unbounded;
with Omnid.Route; with Omnid.Wg; with Omnid.Cfg;
with Omnid.Boundary.Routes; with Omnid.Boundary.Ifconfig.Replies;
procedure Boundary_Observation_Adapters_Test is
   package US renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;
   function "+" (S : String) return US.Unbounded_String renames US.To_Unbounded_String;
   use type US.Unbounded_String;
   use type Omnid.Boundary.Routes.Evidence;
   use type Omnid.Boundary.Ifconfig.Replies.Observation_Kind;
   Route_Text, Route_Diagnostic : US.Unbounded_String;
   Route_Code : Integer := 0;
   function Route_Reply (Prefix : String) return Omnid.Route.Run_R is
      pragma Unreferenced (Prefix);
   begin return (Ok => True, Code => Route_Code, Outp => Route_Text, Err => Route_Diagnostic, Rpc => US.Null_Unbounded_String);   end Route_Reply;
   Add_Calls, Delete_Calls : Natural := 0;
   function Add_Reply (Q, Gw : String; Iface : Boolean) return Omnid.Route.Run_R is
      pragma Unreferenced (Q, Gw, Iface);
   begin Add_Calls := Add_Calls + 1; return (Ok => True, Code => 0, Outp => US.Null_Unbounded_String, Err => US.Null_Unbounded_String, Rpc => US.Null_Unbounded_String); end Add_Reply;
   function Delete_Reply (Q : String) return Omnid.Route.Run_R is
      pragma Unreferenced (Q);
   begin Delete_Calls := Delete_Calls + 1; return (Ok => True, Code => 0, Outp => US.Null_Unbounded_String, Err => US.Null_Unbounded_String, Rpc => US.Null_Unbounded_String); end Delete_Reply;
   Key : constant String := (1 .. 43 => 'A', 44 => '=');
   Wg_Text, Base_Wg : US.Unbounded_String;
   function Wg_Reply (Name : String) return Omnid.Wg.Run_R is
      pragma Unreferenced (Name);
   begin return (Ok => True, Code => 0, Outp => Wg_Text, Err => US.Null_Unbounded_String, Rpc => US.Null_Unbounded_String); end Wg_Reply;
   procedure Require (B : Boolean; M : String) is begin if not B then raise Program_Error with M; end if; end Require;
   Desired : constant Cfg.Static_Route_T := (Gateway_Present => False, Interface_Present => True, Ifn => +"em0", others => <>);
   Config : Cfg.Config_T := Cfg.Empty_Config;
   Have_Iface_Address : Boolean := True;
   function Iface_Reply (Ifn : String) return Omnid.Route.Iface_R is
      pragma Unreferenced (Ifn);
      Addrs : Cfg.Ipv4_Vector.Vector;
   begin
      if Have_Iface_Address then Addrs.Append ("192.0.2.1"); end if;
      return (Ok => True, Addrs => Addrs, Err => US.Null_Unbounded_String);
   end Iface_Reply;
begin
   Config.Routing.Static_Routes.Insert ("10.0.0.0/24", Desired);
   Route_Text := +"destination: 10.0.0.0" & ASCII.LF & "mask: 255.255.255.0" & ASCII.LF & "interface: em0" & ASCII.LF & "if address: 192.0.2.1" & ASCII.LF;
   declare Live : constant Omnid.Route.Get_R := Omnid.Route.Get ("10.0.0.0/24", Route_Reply'Access); begin
      Require (Live.Ok and then Live.Present and then Live.Observation = Omnid.Boundary.Routes.Present, "valid route observation");
      Require (Omnid.Route.Verify (Config, Route_Reply'Access, Iface_Reply'Access).Ok, "expected interface address match");
      Have_Iface_Address := False;
      Require (not Omnid.Route.Verify (Config, Route_Reply'Access, Iface_Reply'Access).Ok, "empty expected interface address matched");
   end;
   declare
      Replacement : Cfg.Config_T := Cfg.Empty_Config;
      Gateway : constant Cfg.Static_Route_T := (Gateway_Present => True, Gateway => +"192.0.2.254", Interface_Present => False, Ifn => US.Null_Unbounded_String, others => <>);
   begin
      Replacement.Routing.Static_Routes.Insert ("10.0.0.0/24", Gateway);
      Have_Iface_Address := True;
      Require (Omnid.Route.Apply (Replacement, Cfg.Empty_Config, Route_Reply'Access, Add_Reply'Access, Delete_Reply'Access, Iface_Reply'Access).Ok,
               "valid masked route replacement");
      Require (Add_Calls = 1 and then Delete_Calls = 1, "valid replacement did not delete and add exactly once");
   end;
   Route_Text := +"interface: em0" & ASCII.LF;
   Require (not Omnid.Route.Get ("10.0.0.0/24", Route_Reply'Access).Ok, "missing destination accepted");
   Route_Text := +"destination: 0.0.0.0" & ASCII.LF & "mask: 0.0.0.0" & ASCII.LF;
   declare Live : constant Omnid.Route.Get_R := Omnid.Route.Get ("10.0.0.0/24", Route_Reply'Access); begin
      Require (Live.Ok and then not Live.Present and then Live.Observation = Omnid.Boundary.Routes.Absent, "covering default counted as exact route");
   end;
   Route_Code := 1; Route_Text := +""; Route_Diagnostic := +"route: 10.0.0.0/24 not in table" & ASCII.LF;
   declare Live : constant Omnid.Route.Get_R := Omnid.Route.Get ("10.0.0.0/24", Route_Reply'Access); begin
      Require (Live.Ok and then not Live.Present and then Live.Observation = Omnid.Boundary.Routes.Absent, "exact route absence");
   end;
   Wg_Text := +"wg0: flags=0<>" & ASCII.LF
     & ASCII.HT & "wgport 51820" & ASCII.LF
     & ASCII.HT & "wgpubkey " & Key & ASCII.LF
     & ASCII.HT & "wgpeer " & Key & ASCII.LF
     & ASCII.HT & ASCII.HT & "wgendpoint 192.0.2.1 51820" & ASCII.LF
     & ASCII.HT & ASCII.HT & "wgpka 25 (sec)" & ASCII.LF
     & ASCII.HT & ASCII.HT & "wgaip 10.0.0.0/24" & ASCII.LF
     & ASCII.HT & ASCII.HT & "tx: 1, rx: 2" & ASCII.LF;
   Base_Wg := Wg_Text;
   Require (Omnid.Wg.State ("wg0", Wg_Reply'Access).Status = Omnid.Wg.Replies.Present, "valid native WG reply");
   Wg_Text := +"wg0: flags=0<>" & ASCII.LF & ASCII.HT & "wgpubkey " & Key & ASCII.LF;
   declare S : constant Omnid.Wg.State_Result := Omnid.Wg.State ("wg0", Wg_Reply'Access); begin
      Require (S.Status = Omnid.Wg.Replies.Present and then not S.St.Port_Present and then S.St.Pubkey_Present,
               "missing listen port is not a malformed WG observation");
   end;
   Wg_Text := +"wg0: flags=0<>" & ASCII.LF;
   declare S : constant Omnid.Wg.State_Result := Omnid.Wg.State ("wg0", Wg_Reply'Access); begin
      Require (S.Status = Omnid.Wg.Replies.Present and then not S.St.Port_Present and then not S.St.Pubkey_Present,
               "new WG interface must be configurable before key/port assignment");
   end;
   Wg_Text := +"wg0: flags=0<>" & ASCII.LF & ASCII.HT & "wgport nope" & ASCII.LF;
   Require (Omnid.Wg.State ("wg0", Wg_Reply'Access).Status = Omnid.Wg.Replies.Unknown, "malformed port accepted as absent");
   Wg_Text := Base_Wg;
   Wg_Text := +"wg0: flags=0<>" & ASCII.LF
     & ASCII.HT & "wgport 51820" & ASCII.LF
     & ASCII.HT & "wgpubkey " & Key & ASCII.LF
     & ASCII.HT & "wgpeer " & Key & ASCII.LF
     & ASCII.HT & ASCII.HT & "wgendpoint unable to print" & ASCII.LF
     & ASCII.HT & ASCII.HT & "wgaip 10.88.0.0/16" & ASCII.LF;
   declare S : constant Omnid.Wg.State_Result := Omnid.Wg.State ("wg0", Wg_Reply'Access); begin
      Require (S.Status = Omnid.Wg.Replies.Present, "native unavailable-endpoint marker rejected");
      Require (not S.St.Peers.Element (Key).Endpoint.Present and then Natural (S.St.Peers.Element (Key).Aips.Length) = 1,
               "allowed-IP after unavailable endpoint was lost");
   end;
   Wg_Text := Wg_Text & ASCII.HT & ASCII.HT & "wgendpoint not-an-endpoint" & ASCII.LF;
   Require (Omnid.Wg.State ("wg0", Wg_Reply'Access).Status = Omnid.Wg.Replies.Unknown, "malformed endpoint accepted");
   Wg_Text := Base_Wg & ASCII.HT & ASCII.HT & "wgpka nope (sec)" & ASCII.LF;
   Require (Omnid.Wg.State ("wg0", Wg_Reply'Access).Status = Omnid.Wg.Replies.Unknown, "bad keepalive became incomplete valid state");
   Wg_Text := Base_Wg & ASCII.HT & "wgpeer " & Key & ASCII.LF;
   Require (Omnid.Wg.State ("wg0", Wg_Reply'Access).Status = Omnid.Wg.Replies.Unknown, "duplicate peer accepted");
   Ada.Text_IO.Put_Line ("PASS real route and WireGuard adapters reject malformed or mismatched observations");
end Boundary_Observation_Adapters_Test;
