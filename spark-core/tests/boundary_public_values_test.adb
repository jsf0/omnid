with Ada.Text_IO; with Omnid.Boundary.Public_Values; with Omnid.Boundary.Public_Output;
procedure Boundary_Public_Values_Test is
   package V renames Omnid.Boundary.Public_Values; package O renames Omnid.Boundary.Public_Output;
   H64 : constant String (1 .. 64) := (others => 'a');
   procedure Require (B : Boolean; M : String) is begin if not B then raise Program_Error with M; end if; end Require;
begin
   Require (V.Value (O.F_Txn_Id, "t0123456789ab"), "valid txn");
   Require (not V.Value (O.F_Txn_Id, "T0123456789ab"), "uppercase txn");
   Require (V.Value (O.F_State_Hash, H64), "valid hash");
   Require (not V.Value (O.F_State_Hash, "<none>"), "sentinel hash");
   Require (V.Value (O.F_Committed_Comment, "bad" & ASCII.ESC), "comment data requires sink escaping");
   Require (V.Value (O.F_Name, "wg-peer.key"), "secret name");
   Require (not V.Value (O.F_Name, "../secret"), "secret traversal");
   Require (V.Value (O.F_Preimage, "one" & ASCII.LF & "two"), "multiline preimage");
   Require (not V.Value (O.F_Preimage, "bad" & ASCII.ESC), "preimage control");
   Ada.Text_IO.Put_Line ("PASS typed public transaction, hash, name, comment and report values");
end Boundary_Public_Values_Test;
