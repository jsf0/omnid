with Ada.Strings.Unbounded; with Omnid.Sys;
package Omnid.Service_Evidence is
   package US renames Ada.Strings.Unbounded;
   type Result is record Ok : Boolean; Text : US.Unbounded_String; end record;
   function Artifact (Data : Sys.Read_Result) return Result;
   function Line (Label : String; Probe_Ok, Running : Boolean; Data : Sys.Read_Result) return Result;
end Omnid.Service_Evidence;
