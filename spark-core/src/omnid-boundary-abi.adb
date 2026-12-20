package body Omnid.Boundary.Abi with SPARK_Mode is
   use type Interfaces.Integer_64;
   use type Interfaces.Unsigned_64;

   function Read_Count
     (Value : Interfaces.Integer_64; Capacity : Natural)
      return Count_Result
   is
   begin
      if Value < 0 or else Value > Interfaces.Integer_64 (Capacity) then
         return (Ok => False);
      end if;
      return (Ok => True, Count => Natural (Value));
   end Read_Count;

   function Write_Count
     (Value : Interfaces.Integer_64; Capacity : Natural)
      return Count_Result
   is
   begin
      if Value <= 0 or else Value > Interfaces.Integer_64 (Capacity) then
         return (Ok => False);
      end if;
      return (Ok => True, Count => Natural (Value));
   end Write_Count;

   function Request_Ok (Request, Capacity : Natural) return Boolean is
   begin
      return Request <= Capacity;
   end Request_Ok;

   function Add_Within_Cap
     (Total, Amount, Capacity : Interfaces.Unsigned_64)
      return Total_Result
   is
   begin
      if Total > Capacity or else Amount > Capacity - Total then
         return (Ok => False);
      end if;
      return (Ok => True, Total => Total + Amount);
   end Add_Within_Cap;

   function File_Size_Ok
     (Value : Interfaces.Integer_64; Capacity : Interfaces.Unsigned_64)
      return Boolean
   is
   begin
      if Value < 0 then
         return False;
      end if;
      return Interfaces.Unsigned_64 (Value) <= Capacity;
   end File_Size_Ok;

end Omnid.Boundary.Abi;
