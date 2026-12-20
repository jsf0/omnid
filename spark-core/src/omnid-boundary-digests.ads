package Omnid.Boundary.Digests with SPARK_Mode is
   Max_Input : constant := 2**20;
   type Hash_Result (Ok : Boolean := False) is record
      case Ok is when True => Hex : String (1 .. 64); when False => null; end case;
   end record;
   --  No input base assumption, no whole-message copy, no partial digest.
   function Hash (Data : String) return Hash_Result with
     Post => Hash'Result.Ok = (Data'Length <= Max_Input);
end Omnid.Boundary.Digests;
