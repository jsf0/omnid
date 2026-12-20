with Ada.Text_IO; with Omnid.Boundary.Pf;
procedure Boundary_Pf_Marker_Test is
   package B renames Omnid.Boundary.Pf;
   T : constant String := "t0123456789ab";
   Both : constant String := B.Table_Marker (T) & ASCII.LF & B.Pass_Marker (T) & ASCII.LF;
   procedure Require (X : Boolean; M : String) is begin if not X then raise Program_Error with M; end if; end Require;
begin
   Require (B.Valid_Txn (T) and then not B.Valid_Txn ("t0123456789ab0"), "txn grammar");
   Require (B.Marker_Present (Both, T), "exact markers");
   Require (not B.Marker_Present ("pass quick from <omnid_m_" & T & "> to <omnid_m_" & T & ">suffix" & ASCII.LF & B.Table_Marker (T), T), "marker substring");
   Require (not B.Marker_Present (B.Table_Marker (T), T), "only one marker");
   Require (B.Marker_Line (B.Table_Marker (T)) and then not B.Marker_Line ("# omnid_m_" & T), "marker filter grammar");
   Ada.Text_IO.Put_Line ("PASS exact PF marker identity and safe marker filtering");
end Boundary_Pf_Marker_Test;
