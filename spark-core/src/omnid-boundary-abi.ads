with Interfaces;

package Omnid.Boundary.Abi with SPARK_Mode is
   use type Interfaces.Integer_64;
   use type Interfaces.Unsigned_64;

   --  Pure validation for results crossing the plain-Ada/C ABI boundary.
   --  The raw syscall remains an external assumption; these contracts make
   --  its accepted result language explicit and machine-checkable.
   Max_Capacity : constant := 2**27;

   type Count_Result (Ok : Boolean) is record
      case Ok is
         when True  => Count : Natural;
         when False => null;
      end case;
   end record;

   --  read/kevent-style count: zero is valid (EOF/no events), negative and
   --  over-capacity results are rejected before conversion or slicing.
   function Read_Count
     (Value : Interfaces.Integer_64; Capacity : Natural)
      return Count_Result
   with
     Pre => Capacity <= Max_Capacity,
     Post =>
       (if Value < 0
          or else Value > Interfaces.Integer_64 (Capacity)
        then not Read_Count'Result.Ok
        else Read_Count'Result.Ok
          and then (if Read_Count'Result.Ok
                    then Read_Count'Result.Count = Natural (Value)));

   --  write-style progress count: zero and negative values make no progress
   --  and are errors; over-remaining results are never added to an offset.
   function Write_Count
     (Value : Interfaces.Integer_64; Capacity : Natural)
      return Count_Result
   with
     Pre => Capacity <= Max_Capacity,
     Post =>
       (if Value <= 0
          or else Value > Interfaces.Integer_64 (Capacity)
        then not Write_Count'Result.Ok
        else Write_Count'Result.Ok
          and then (if Write_Count'Result.Ok
                    then Write_Count'Result.Count = Natural (Value)));

   function Request_Ok (Request, Capacity : Natural) return Boolean
   with
     Pre => Capacity <= Max_Capacity,
     Post => Request_Ok'Result = (Request <= Capacity);

   type Total_Result (Ok : Boolean) is record
      case Ok is
         when True  => Total : Interfaces.Unsigned_64;
         when False => null;
      end case;
   end record;

   --  Addition without overflow: reject Total > Cap before Cap - Total,
   --  then reject Amount > Cap - Total. Success proves Total + Amount <= Cap.
   function Add_Within_Cap
     (Total, Amount, Capacity : Interfaces.Unsigned_64)
      return Total_Result
   with
     Post =>
       (if Total > Capacity or else Amount > Capacity - Total
        then not Add_Within_Cap'Result.Ok
        else Add_Within_Cap'Result.Ok
          and then (if Add_Within_Cap'Result.Ok
                    then Add_Within_Cap'Result.Total = Total + Amount));

   function File_Size_Ok
     (Value : Interfaces.Integer_64; Capacity : Interfaces.Unsigned_64)
      return Boolean
   with
     Post =>
       File_Size_Ok'Result =
         (Value >= 0
          and then Interfaces.Unsigned_64 (Value) <= Capacity);

end Omnid.Boundary.Abi;
