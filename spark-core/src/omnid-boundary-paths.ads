package Omnid.Boundary.Paths with SPARK_Mode is
   type Role is (Managed_File, Resource, Knob, Knob_Value, Description);
   function Allowed (K : Role; S : String) return Boolean with
     Post => (if Allowed'Result then S'Length in 1 .. 128);
   type Admission (<>) is private;
   function Accepted (A : Admission) return Boolean;
   function Bytes (A : Admission) return String with Pre => Accepted (A);
   function Admit (K : Role; S : String) return Admission with
     Post => Accepted (Admit'Result) = Allowed (K, S) and then
       (if Accepted (Admit'Result) then Bytes (Admit'Result) = S);
private
   type Admission (Ok : Boolean) is record
      case Ok is when True => Last : Natural range 1 .. 128; Buf : String (1 .. 128); when False => null; end case;
   end record;
   function Accepted (A : Admission) return Boolean is (A.Ok);
   function Bytes (A : Admission) return String is (A.Buf (1 .. A.Last));
end Omnid.Boundary.Paths;
