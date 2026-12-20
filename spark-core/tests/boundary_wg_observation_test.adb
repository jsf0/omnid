with Ada.Text_IO; with Interfaces; with Omnid.Boundary.Wireguard;
procedure Boundary_Wg_Observation_Test is
   package B renames Omnid.Boundary.Wireguard;
   Key : constant String := (1 .. 43 => 'A', 44 => '=');
   procedure Require (X : Boolean; M : String) is begin if not X then raise Program_Error with M; end if; end Require;
begin
   Require (B.Valid (B.Peer_Key, Key), "peer key");
   Require (not B.Valid (B.Public_Key, "short"), "short key");
   Require (B.Valid (B.Endpoint, "192.0.2.1:51820"), "endpoint");
   Require (not B.Valid (B.Endpoint, "bad:+5"), "bad endpoint");
   Require (B.Valid (B.Allowed_Ip, "10.0.0.0/24"), "allowed ip");
   Require (B.Valid (B.Keepalive, "25"), "keepalive");
   Require (not B.Valid (B.Keepalive, "4294967296"), "keepalive overflow");
   Require (not B.Valid (B.Keepalive, "999999999999999999999"), "decimal overflow");
   Require (not B.Valid (B.Description, "bad" & ASCII.ESC), "control description");
   Ada.Text_IO.Put_Line ("PASS WireGuard key, endpoint, allowed-IP, decimal and description admission");
end Boundary_Wg_Observation_Test;
