with Omnid.Boundary.Paths;
package Omnid.Boundary.Observations with SPARK_Mode is
   type Status is (Present, Absent, Unknown);
   function Pid_List (S : String) return Boolean;
   -- pgrep(1): only 1 with no output and no diagnostic means no match.
   function Pgrep (Completed : Boolean; Code : Integer; Output, Error : String) return Status is
     (if not Completed or else Error'Length /= 0 then Unknown
      elsif Code = 0 and then Pid_List (Output) then Present
      elsif Code = 1 and then Output'Length = 0 then Absent else Unknown);
   function Named_Missing_Knob (Name, Error : String) return Boolean with
     Post => (if Named_Missing_Knob'Result then Paths.Allowed (Paths.Knob, Name) and then Error'Length in 1 .. 256);
   function Knob_Status (Name : String; Completed : Boolean; Code : Integer; Output, Error : String) return Status is
     (if not Completed or else not Paths.Allowed (Paths.Knob, Name) or else Code /= 0 then Unknown
      elsif Error'Length = 0 then Present
      elsif Output'Length = 0 and then Named_Missing_Knob (Name, Error) then Absent else Unknown);
   function File_Result (Completed : Boolean; Code : Integer) return Status is
     (if not Completed then Unknown elsif Code = 0 then Present elsif Code = 1 then Absent else Unknown);
   function Usable (Process, Artifact : Status) return Boolean is (Process /= Unknown and then Artifact /= Unknown);
end Omnid.Boundary.Observations;
