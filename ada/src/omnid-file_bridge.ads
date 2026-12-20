with Ada.Strings.Unbounded; with Omnid.Boundary.Files; with Omnid.Sys;
package Omnid.File_Bridge is
   package F renames Omnid.Boundary.Files;
   subtype Bytes is Ada.Strings.Unbounded.Unbounded_String;
   function Stage (P : F.Plan) return Sys.Stage_Result;
   function Stage_Bgp (P : F.Plan; Content : Bytes) return Sys.Stage_Result;
   function Read_Source (P : F.Plan) return Sys.Read_Result;
   function Write (P : F.Plan; Content : Bytes) return Sys.Op_Status;
   function Delete (P : F.Plan) return Sys.Op_Status;
end Omnid.File_Bridge;
