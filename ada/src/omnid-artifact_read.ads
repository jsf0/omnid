with Ada.Strings.Unbounded;
with Omnid.Sys;
package Omnid.Artifact_Read is
   package US renames Ada.Strings.Unbounded;
   type Status is (Present, Absent, Unreadable);
   type Result is record
      State : Status := Unreadable;
      Text : US.Unbounded_String;
   end record;
   function Read (Path : String) return Result;
   type Comparison is (Same, Differs, Unknown);
   function Compare (Path, Expected : String) return Comparison;
end Omnid.Artifact_Read;
