with Omnid.Boundary.Observations;
package body Omnid.Service_Evidence is
   package O renames Omnid.Boundary.Observations;
   use type Sys.Read_Kind;
   function U (S : String) return US.Unbounded_String renames US.To_Unbounded_String;
   function Artifact (Data : Sys.Read_Result) return Result is
   begin
      if Data.Kind = Sys.Read_Absent then return (True, U ("<none>")); end if;
      if Data.Kind /= Sys.Read_Ok then return (False, U ("artifact observation: " & Sys.Read_Kind'Image (Data.Kind))); end if;
      declare H : constant Sys.Hash_Result := Sys.Sha256_Hex (US.To_String (Data.Content)); begin
         if not H.Ok then return (False, U ("artifact exceeds the identity budget")); end if;
         return (True, U (H.Hex));
      end;
   end Artifact;
   function Line (Label : String; Probe_Ok, Running : Boolean; Data : Sys.Read_Result) return Result is
      A : constant Result := Artifact (Data);
   begin
      if not O.Usable ((if not Probe_Ok then O.Unknown elsif Running then O.Present else O.Absent),
                       (if not A.Ok then O.Unknown elsif Data.Kind = Sys.Read_Absent then O.Absent else O.Present)) then
         return (False, U (Label & (if not Probe_Ok then "process probe failed" else US.To_String (A.Text))));
      end if;
      return (True, U (Label & (if Running then "true" else "false") & ",artifact:" & US.To_String (A.Text)));
   end Line;
end Omnid.Service_Evidence;
