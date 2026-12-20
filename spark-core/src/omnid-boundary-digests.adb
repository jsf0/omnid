with Interfaces;
with Omnid.Sha256;
package body Omnid.Boundary.Digests with SPARK_Mode is
   use type Interfaces.Unsigned_64;
   function Hash (Data : String) return Hash_Result is
      H         : Omnid.Sha256.Digest_T := Omnid.Sha256.IV;
      Final     : String (1 .. 128) := (others => ASCII.NUL);
      Offset    : Natural := 0;
      Remaining : Natural := Data'Length;
      Bits      : Interfaces.Unsigned_64;
   begin
      --  Refuse before making any whole-document copy.  In particular,
      --  the admitted one-MiB boundary must not exhaust a worker stack.
      if Data'Length > Max_Input then
         return Hash_Result'(Ok => False);
      end if;
      while Remaining >= 64 loop
         pragma Loop_Invariant (Offset <= Data'Length and then Remaining = Data'Length - Offset);
         pragma Loop_Invariant (Remaining >= 64);
         H := Omnid.Sha256.Compress
           (H, Data (Data'First + Offset .. Data'First + Offset + 63));
         Offset := Offset + 64;
         Remaining := Remaining - 64;
      end loop;
      if Remaining > 0 then
         Final (1 .. Remaining) :=
           Data (Data'First + Offset .. Data'Last);
      end if;
      Final (Remaining + 1) := Character'Val (16#80#);
      declare
         Final_Length : constant Natural :=
           (if Remaining >= 56 then 128 else 64);
      begin
         Bits := Interfaces.Unsigned_64 (Data'Length) * 8;
         for J in 0 .. 7 loop
            Final (Final_Length - 7 + J) :=
              Character'Val
                (Natural (Bits / 2 ** (8 * (7 - J)) mod 256));
         end loop;
         Offset := 1;
         while Offset <= Final_Length loop
            pragma Loop_Invariant (Offset = 1 or else Offset = 65);
            pragma Loop_Invariant (Offset + 63 <= Final_Length);
            H := Omnid.Sha256.Compress
              (H, Final (Offset .. Offset + 63));
            Offset := Offset + 64;
         end loop;
      end;
      declare
         Text : constant String := Omnid.Sha256.Image_Digest (H);
      begin
         return Hash_Result'(True, Text);
      end;
   end Hash;
end Omnid.Boundary.Digests;
