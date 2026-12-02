package body Omnid.Net with SPARK_Mode is

   use type U32;

   ----------------
   -- Parse_Octet --
   ----------------

   function Parse_Octet (S : String) return Ipv4_Result is
      V    : U32 := 0;
   begin
      if S'Length = 0 then
         return (Ok => False);
      end if;

      --  Accumulate; any intermediate > 255 rejects (this also makes
      --  over-long digit strings fail exactly like u32 overflow).
      for J in S'Range loop
         pragma Loop_Invariant (V <= 255);
         pragma Loop_Invariant
           (for all K in S'First .. J - 1 =>
              (Is_Digit (S (K))
               or else (K = S'First and then S (K) = '+')));
         if Is_Digit (S (J)) then
            V := V * 10 + (Character'Pos (S (J)) - Character'Pos ('0'));
            if V > 255 then
               return (Ok => False);
            end if;
         elsif J = S'First and then S (J) = '+' then
            --  u32::from_str's optional sign: consumed, not a digit.
            null;
         else
            return (Ok => False);
         end if;
      end loop;

      --  Rust: p.starts_with('0') && p.len() > 1  ->  reject
      if S'Length > 1 and then S (S'First) = '0' then
         return (Ok => False);
      end if;
      --  u32::from_str rejects a bare sign.
      if S'Length = 1 and then S (S'First) = '+' then
         return (Ok => False);
      end if;
      return (Ok => True, Value => V);
   end Parse_Octet;

   -----------------
   -- Parse_Plain --
   -----------------

   function Parse_Plain (S : String) return Ipv4_Result is
      V    : U32 := 0;
   begin
      if S'Length = 0 then
         return (Ok => False);
      end if;
      for J in S'Range loop
         pragma Loop_Invariant (V <= 255);
         pragma Loop_Invariant
           (for all K in S'First .. J - 1 =>
              (Is_Digit (S (K))
               or else (K = S'First and then S (K) = '+')));
         if Is_Digit (S (J)) then
            V := V * 10 + (Character'Pos (S (J)) - Character'Pos ('0'));
            if V > 255 then
               return (Ok => False);
            end if;
         elsif J = S'First and then S (J) = '+' then
            null;
         else
            return (Ok => False);
         end if;
      end loop;
      if S'Length = 1 and then S (S'First) = '+' then
         return (Ok => False);
      end if;
      return (Ok => True, Value => V);
   end Parse_Plain;

   ----------------
   -- Parse_Ipv4 --
   ----------------

   --  Exactly 4 dot-separated fields (3 dots), each a valid octet;
   --  v = (v << 8) | n  per field.
   function Parse_Ipv4 (S : String) return Ipv4_Result is
      Dots   : Natural := 0;
      V      : U32 := 0;
      Seg_Lo : Natural;
      I      : Natural;
      Field  : Ipv4_Result;
      Done   : Boolean := False;
   begin
      if S'Length = 0 then
         return (Ok => False);
      end if;

      --  count the dots first (Rust: split('.').count() == 4)
      for J in S'Range loop
         pragma Loop_Invariant (Dots <= J - S'First);
         if S (J) = '.' then
            Dots := Dots + 1;
         end if;
      end loop;
      if Dots /= 3 then
         return (Ok => False);
      end if;

      I := S'First;
      Seg_Lo := S'First;
      while not Done loop
         pragma Loop_Invariant (I >= S'First and then I <= S'Last + 1);
         pragma Loop_Invariant
           (Seg_Lo >= S'First and then Seg_Lo <= I);
         if I > S'Last or else S (I) = '.' then
            Field := Parse_Octet (S (Seg_Lo .. I - 1));
            if not Field.Ok then
               return (Ok => False);
            end if;
            V := V * 256 + Field.Value;
            if I > S'Last then
               Done := True;
            else
               I := I + 1;
               Seg_Lo := I;
            end if;
         else
            I := I + 1;
         end if;
      end loop;
      return (Ok => True, Value => V);
   end Parse_Ipv4;

   -----------------------
   -- Parse_Addr_Prefix --
   -----------------------

   function Parse_Addr_Prefix (S : String) return Prefix_Result is
      Slash : Natural := 0;
      Addr  : Ipv4_Result;
      Len_R : Ipv4_Result;
   begin
      if S'Length = 0 then
         return (Ok => False);
      end if;

      --  split_once('/'): position of the FIRST slash, or nothing
      for J in S'Range loop
         pragma Loop_Invariant (Slash <= J);
         pragma Loop_Invariant (Slash = 0 or else Slash >= S'First);
         exit when Slash > 0;
         if S (J) = '/' then
            Slash := J;
         end if;
      end loop;
      if Slash = 0 then
         return (Ok => False);
      end if;

      Addr := Parse_Ipv4 (S (S'First .. Slash - 1));
      if not Addr.Ok then
         return (Ok => False);
      end if;

      --  A trailing '/' means plen is empty: u8::from_str("") fails,
      --  so the whole parse rejects — mirrored without a null slice.
      if Slash = S'Last then
         return (Ok => False);
      end if;

      Len_R := Parse_Plain (S (Slash + 1 .. S'Last));
      if not Len_R.Ok or else Len_R.Value > 32 then
         return (Ok => False);
      end if;

      return (Ok => True,
              Addr => Addr.Value,
              Len  => Natural (Len_R.Value));
   end Parse_Addr_Prefix;

   ------------------
   -- Ip_In_Prefix --
   ------------------

   function Ip_In_Prefix (Addr, Net : U32; P : Plen_T) return Boolean is
      use type Interfaces.Unsigned_32;
      Mask : constant Interfaces.Unsigned_32 :=
        (case P is
            when 0       => 0,
            when 1 .. 31 => Interfaces.Shift_Left
                               (Interfaces.Unsigned_32'Last, 32 - P),
            when 32      => Interfaces.Unsigned_32'Last);
   begin
      return (Addr and Mask) = (Net and Mask);
   end Ip_In_Prefix;

end Omnid.Net;
