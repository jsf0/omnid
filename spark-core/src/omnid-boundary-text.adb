package body Omnid.Boundary.Text with SPARK_Mode is
   function Seq_Len (B : Character) return Natural is
   begin
      case Character'Pos (B) is
         when 0 .. 16#7F# => return 1;
         when 16#C2# .. 16#DF# => return 2;
         when 16#E0# .. 16#EF# => return 3;
         when 16#F0# .. 16#F4# => return 4;
         when others => return 0;
      end case;
   end Seq_Len;

   function Is_Cont (B : Character) return Boolean is
   begin
      return Character'Pos (B) in 16#80# .. 16#BF#;
   end Is_Cont;

   --  strict codepoint validation at I; returns length (0 = invalid)
   function Valid_At (S : String; I : Natural) return Natural is
      B0 : constant Character := S (I);
      L  : constant Natural := Seq_Len (B0);
      P0 : constant Natural := Character'Pos (B0);
   begin
      if L = 0 or else L - 1 > S'Last - I then
         return 0;
      end if;
      if L = 1 then
         return 1;
      end if;
      --  continuation bytes must exist; range fences kill overlongs
      --  (C2.., E0+A0.., F0+90..) and surrogates/>(10FFFF (ED+80..9F
      --  only, F4+80..8F only) exactly like Rust's decoder
      case L is
         when 2 =>
            if not Is_Cont (S (I + 1)) then
               return 0;
            end if;
         when 3 =>
            if P0 = 16#E0# and then Character'Pos (S (I + 1)) not in
              16#A0# .. 16#BF#
            then
               return 0;
            elsif P0 = 16#ED# and then Character'Pos (S (I + 1)) not in
              16#80# .. 16#9F#
            then
               return 0;
            elsif P0 not in 16#E0# | 16#ED#
              and then not Is_Cont (S (I + 1))
            then
               return 0;
            end if;
            if not Is_Cont (S (I + 2)) then
               return 0;
            end if;
         when 4 =>
            if P0 = 16#F0# and then Character'Pos (S (I + 1)) not in
              16#90# .. 16#BF#
            then
               return 0;
            elsif P0 = 16#F4# and then Character'Pos (S (I + 1)) not in
              16#80# .. 16#8F#
            then
               return 0;
            elsif P0 not in 16#F0# | 16#F4#
              and then not Is_Cont (S (I + 1))
            then
               return 0;
            end if;
            if not Is_Cont (S (I + 2)) or else not Is_Cont (S (I + 3))
            then
               return 0;
            end if;
         when others =>
            return 0;
      end case;
      return L;
   end Valid_At;

   function Valid_Utf8 (S : String) return Boolean is
      Offset : Natural := 0;
      N : Natural;
   begin
      while Offset < S'Length loop
         pragma Loop_Invariant (Offset <= S'Length);
         N := Valid_At (S, S'First + Offset);
         if N = 0 then return False; end if;
         Offset := Offset + N;
      end loop;
      return True;
   end Valid_Utf8;
end Omnid.Boundary.Text;
