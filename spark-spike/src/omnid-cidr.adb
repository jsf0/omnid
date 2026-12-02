package body Omnid.Cidr with SPARK_Mode is

   -----------------
   -- Parse_Octet --
   -----------------

   function Parse_Octet (S : String) return Parse_Result is
      V : Integer := 0;
   begin
      if S'Length = 0 or else S'Length > 3 then
         return (Ok => False);
      end if;
      for C of S loop
         --  Invariant for the accumulator: every arithmetic check below
         --  is discharged from this bound (suggested by GNATprove).
         pragma Loop_Invariant (V in 0 .. 255);
         if not Is_Digit (C) then
            return (Ok => False);
         end if;
         --  Accumulate with a bound after every step: this is where
         --  GNATprove discharges every index, digit-arithmetic and
         --  overflow check for ALL possible input strings at once.
         V := V * 10 + (Character'Pos (C) - Character'Pos ('0'));
         if V > 255 then
            return (Ok => False);
         end if;
      end loop;
      return (Ok => True, Value => V);
   end Parse_Octet;

   -------------
   -- Contains --
   -------------

   function Contains (C : Cidr; A : Addr) return Boolean is
      VA : constant U32 := Addr_Value (A);
      VN : constant U32 := Addr_Value (C.Net);
      B  : Natural := 0;
   begin
      --  Walk the prefix bits, low to high. The loop invariant is the
      --  proof obligation that lets GNATprove conclude the bit-level
      --  specification in the postcondition for every prefix length
      --  0 .. 32.
      while B < Natural (C.Len) loop
         pragma Loop_Invariant (B <= Natural (C.Len));
         pragma Loop_Invariant
           (for all I in Bit_Index =>
              (if Natural (I) < B
               then Bit (VA, I) = Bit (VN, I)));
         if Bit (VA, Bit_Index'Val (B)) /= Bit (VN, Bit_Index'Val (B)) then
            return False;
         end if;
         B := B + 1;
      end loop;
      return True;
   end Contains;

end Omnid.Cidr;
