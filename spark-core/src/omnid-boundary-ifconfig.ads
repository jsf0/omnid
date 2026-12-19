--  Parent-side admission for the named ifconfig query and address addition.
--  Both private views are indefinite to clients: neither a successful
--  decision nor an executable plan can be created by default or aggregate.
package Omnid.Boundary.Ifconfig with SPARK_Mode is
   Program : constant String := "/sbin/ifconfig";
   subtype Slot is Positive range 1 .. 4;
   subtype Prefix_Length is Natural range 0 .. 32;
   function Valid_Name (Name : String) return Boolean is
     (Name'Length in 1 .. 15 and then
      (for all C of Name => C in 'a' .. 'z' | '0' .. '9'));
   function Valid_Address (Address : String) return Boolean
     with Post => (if Valid_Address'Result then Address'Length in 7 .. 15);
   function Decimal (N : Prefix_Length) return String is
     (if N < 10 then String'(1 => Character'Val (48 + N))
      else String'(1 => Character'Val (48 + N / 10),
                   2 => Character'Val (48 + N mod 10)));

   type Exec_Plan (<>) is private;
   type Decision (<>) is private;
   function Accepted (R : Decision) return Boolean;
   function Value (R : Decision) return Exec_Plan with Pre => Accepted (R);
   function Argc (P : Exec_Plan) return Slot;
   function Arg (P : Exec_Plan; I : Slot) return String
     with Pre => I <= Argc (P), Post => Arg'Result'First = 1 and then Arg'Result'Length in 1 .. 18;

   function Show (Name : String) return Decision with
     Post => Accepted (Show'Result) = Valid_Name (Name) and then
       (if Accepted (Show'Result) then Argc (Value (Show'Result)) = 1
          and then Arg (Value (Show'Result), 1) = Name);
   function Add_Alias (Name, Address : String; Prefix : Natural) return Decision with
     Post => Accepted (Add_Alias'Result) =
               (Valid_Name (Name) and then Valid_Address (Address)
                and then Prefix <= Prefix_Length'Last) and then
       (if Accepted (Add_Alias'Result) then
          Address'Length <= 15 and then Prefix <= Prefix_Length'Last
          and then Argc (Value (Add_Alias'Result)) = 4
          and then Arg (Value (Add_Alias'Result), 1) = Name
          and then Arg (Value (Add_Alias'Result), 2) = "inet"
          and then Arg (Value (Add_Alias'Result), 3)'Length = Address'Length + 1 + Decimal (Prefix)'Length
          and then Arg (Value (Add_Alias'Result), 3) (1 .. Address'Length) = Address
          and then Arg (Value (Add_Alias'Result), 3) (Address'Length + 1) = '/'
          and then Arg (Value (Add_Alias'Result), 3)
            (Address'Length + 2 .. Arg (Value (Add_Alias'Result), 3)'Last) = Decimal (Prefix)
          and then Arg (Value (Add_Alias'Result), 4) = "alias");
private
   type Exec_Plan is record
      Alias_Op : Boolean;
      Name_Len : Positive range 1 .. 15;
      Name_Buf : String (1 .. 15);
      Addr_Len : Natural range 0 .. 15;
      Addr_Buf : String (1 .. 15);
      Prefix   : Prefix_Length;
   end record;
   type Decision (Ok : Boolean) is record
      case Ok is
         when True => Plan : Exec_Plan;
         when False => null;
      end case;
   end record;
   function Accepted (R : Decision) return Boolean is (R.Ok);
   function Value (R : Decision) return Exec_Plan is (R.Plan);
   function Argc (P : Exec_Plan) return Slot is (if P.Alias_Op then 4 else 1);
   function Arg (P : Exec_Plan; I : Slot) return String is
     (case I is
         when 1 => P.Name_Buf (1 .. P.Name_Len),
         when 2 => "inet",
         when 3 => P.Addr_Buf (1 .. P.Addr_Len) & "/" & Decimal (P.Prefix),
         when 4 => "alias");
end Omnid.Boundary.Ifconfig;
