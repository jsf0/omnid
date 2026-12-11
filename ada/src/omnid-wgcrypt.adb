--  Omnid.Wgcrypt body — the verbatim transcription of
--  src/crypto.rs's X25519 + base64 (v1.0.4).
with Interfaces;
use type Interfaces.Unsigned_8;
use type Interfaces.Unsigned_16;
use type Interfaces.Unsigned_32;
use type Interfaces.Unsigned_64;
use type Interfaces.Unsigned_128;

package body Omnid.Wgcrypt is

   package IC renames Interfaces;

   ----------------------------------------------------------------
   --  X25519 over GF(2^255 - 19), 5 limbs of 51 bits (u128 fold)
   ----------------------------------------------------------------
   type Fe is array (1 .. 5) of IC.Unsigned_64;

   M51 : constant IC.Unsigned_64 := 2**51 - 1;

   --  2p expressed in limbs (fe_sub stays positive):
   --  (2^52-38) + (2^52-2)*(2^51 + 2^102 + 2^153 + 2^204)
   TWO_P : constant Fe :=
     (2**52 - 38, 2**52 - 2, 2**52 - 2, 2**52 - 2, 2**52 - 2);

   --  a24 = (486662 - 2) / 4
   A24 : constant Fe := (121665, 0, 0, 0, 0);

   function Fe_One return Fe is
     (1, 0, 0, 0, 0);

   function Fe_From_Bytes (S : Bytes32) return Fe is
      W : array (1 .. 4) of IC.Unsigned_64 := (others => 0);
   begin
      for I in 1 .. 4 loop
         declare
            V : IC.Unsigned_64 := 0;
         begin
            for J in 0 .. 7 loop
               V := V or
                 (IC.Unsigned_64 (S ((I - 1) * 8 + J + 1))
                  * 2**(8 * J));
            end loop;
            W (I) := V;
         end;
      end loop;
      return
        (W (1) and M51,
         (IC.Shift_Right (W (1), 51)
          or IC.Shift_Left (W (2), 13)) and M51,
         (IC.Shift_Right (W (2), 38)
          or IC.Shift_Left (W (3), 26)) and M51,
         (IC.Shift_Right (W (3), 25)
          or IC.Shift_Left (W (4), 39)) and M51,
         IC.Shift_Right (W (4), 12));   --  bit 255 masked (7748)
   end Fe_From_Bytes;

   function Fe_Add (A, B : Fe) return Fe is
     (A (1) + B (1), A (2) + B (2), A (3) + B (3),
      A (4) + B (4), A (5) + B (5));

   function Fe_Sub (A, B : Fe) return Fe is
     (A (1) + TWO_P (1) - B (1),
      A (2) + TWO_P (2) - B (2),
      A (3) + TWO_P (3) - B (3),
      A (4) + TWO_P (4) - B (4),
      A (5) + TWO_P (5) - B (5));

   --  full 5x5 schoolbook product in u128, fold indices >= 5 by
   --  2^255 = 19 (mod p), carry in u128 space
   function Fe_Mul (A, B : Fe) return Fe is
      T : array (1 .. 9) of IC.Unsigned_128 := (others => 0);
      R : array (1 .. 5) of IC.Unsigned_128;
      Outp : Fe;
      C : IC.Unsigned_128;
   begin
      for I in 1 .. 5 loop
         for J in 1 .. 5 loop
            T (I + J - 1) := T (I + J - 1)
              + IC.Unsigned_128 (A (I)) * IC.Unsigned_128 (B (J));
         end loop;
      end loop;
      R := (T (1), T (2), T (3), T (4), T (5));
      R (1) := R (1) + 19 * T (6);
      R (2) := R (2) + 19 * T (7);
      R (3) := R (3) + 19 * T (8);
      R (4) := R (4) + 19 * T (9);

      C := 0;
      for I in 1 .. 5 loop
         declare
            V : constant IC.Unsigned_128 := R (I) + C;
         begin
            Outp (I) := IC.Unsigned_64 (V and IC.Unsigned_128 (M51));
            C := V / 2**51;
         end;
      end loop;
      --  c is tiny; fold it back and run one last small carry
      --  chain
      declare
         V0 : IC.Unsigned_128 :=
           IC.Unsigned_128 (Outp (1)) + C * 19;
      begin
         Outp (1) := IC.Unsigned_64 (V0 and IC.Unsigned_128 (M51));
         V0 := V0 / 2**51;
         declare
            V1 : IC.Unsigned_128 :=
              IC.Unsigned_128 (Outp (2)) + V0;
         begin
            Outp (2) := IC.Unsigned_64
              (V1 and IC.Unsigned_128 (M51));
            declare
               V2 : IC.Unsigned_128 :=
                 IC.Unsigned_128 (Outp (3)) + V1 / 2**51;
            begin
               Outp (3) := IC.Unsigned_64
                 (V2 and IC.Unsigned_128 (M51));
               declare
                  V3 : IC.Unsigned_128 :=
                    IC.Unsigned_128 (Outp (4)) + V2 / 2**51;
               begin
                  Outp (4) := IC.Unsigned_64
                    (V3 and IC.Unsigned_128 (M51));
                  declare
                     V4 : constant IC.Unsigned_128 :=
                       IC.Unsigned_128 (Outp (5)) + V3 / 2**51;
                  begin
                     Outp (5) := IC.Unsigned_64
                       (V4 and IC.Unsigned_128 (M51));
                     declare
                        Extra : constant IC.Unsigned_64 :=
                          IC.Unsigned_64 (V4 / 2**51);
                        --  <= a few; may set the 2^255 bit
                     begin
                        if Extra > 0 then
                           --  2^255 == 19 (mod p): fold
                           Outp (1) := Outp (1)
                             + Extra * 19;
                           declare
                              Carry : IC.Unsigned_64 :=
                                Outp (1) / 2**51;
                           begin
                              Outp (1) := Outp (1) and M51;
                              for I in 2 .. 5 loop
                                 declare
                                    Nv : constant IC.Unsigned_64 :=
                                      Outp (I) + Carry;
                                 begin
                                    Outp (I) := Nv and M51;
                                    Carry := Nv / 2**51;
                                 end;
                              end loop;
                              --  carry out of limb 5 is at
                              --  most 1 -> fold once more
                              if Carry > 0 then
                                 Outp (1) := Outp (1)
                                   + Carry * 19;
                                 declare
                                    C2 : constant IC.Unsigned_64 :=
                                      Outp (1) / 2**51;
                                 begin
                                    Outp (1) :=
                                      Outp (1) and M51;
                                    Outp (2) := Outp (2) + C2;
                                 end;
                              end if;
                           end;
                        end if;
                     end;
                  end;
               end;
            end;
         end;
      end;
      return Outp;
   end Fe_Mul;

   --  z^(p-2), p-2 = 0x7fff..ffeb (bit 254 down to 0)
   function Fe_Invert (Z : Fe) return Fe is
      Result : Fe := Fe_One;
   begin
      for T in reverse 0 .. 254 loop
         Result := Fe_Mul (Result, Result);
         --  bit T of p-2: top byte 0x7f, middle 0xff, low 0xeb
         declare
            Byte : constant IC.Unsigned_8 :=
              (if T >= 248 then 16#7F#
               elsif T < 8 then 16#EB# else 16#FF#);
         begin
            if (Byte / (2 ** (T mod 8))) mod 2 = 1 then
               Result := Fe_Mul (Result, Z);
            end if;
         end;
      end loop;
      return Result;
   end Fe_Invert;

   function Fe_To_Bytes (F : Fe) return Bytes32 is
      T   : Fe := F;
      Outp : Bytes32 := (others => 0);
      W   : array (1 .. 4) of IC.Unsigned_64;
      Carry : IC.Unsigned_64;
   begin
      --  full carry so limbs 1..4 are < 2^51
      Carry := T (1) / 2**51;
      T (1) := T (1) and M51;
      for I in 2 .. 5 loop
         declare
            V : constant IC.Unsigned_64 := T (I) + Carry;
         begin
            T (I) := V and M51;
            Carry := V / 2**51;
         end;
      end loop;
      --  T (5) can still hold the 2^255 bit: fold it
      if Carry > 0 then
         T (1) := T (1) + 19 * Carry;
         declare
            Cc : constant IC.Unsigned_64 := T (1) / 2**51;
         begin
            T (1) := T (1) and M51;
            T (2) := T (2) + Cc;
         end;
      end if;
      --  conditional subtract p (ref10 pack trick)
      declare
         Q : IC.Unsigned_64 := (T (1) + 19) / 2**51;
      begin
         Q := (T (2) + Q) / 2**51;
         Q := (T (3) + Q) / 2**51;
         Q := (T (4) + Q) / 2**51;
         Q := (T (5) + Q) / 2**51;
         T (1) := T (1) + 19 * Q;
         Carry := T (1) / 2**51;
         T (1) := T (1) and M51;
         for I in 2 .. 5 loop
            declare
               V : constant IC.Unsigned_64 := T (I) + Carry;
            begin
               T (I) := V and M51;
               Carry := V / 2**51;
            end;
         end loop;
         T (5) := T (5) and M51;  --  dropped bit already folded
      end;
      --  assemble 256 bits, split into bytes little-endian
      W :=
        (T (1) or IC.Shift_Left (T (2), 51),
         IC.Shift_Right (T (2), 13) or IC.Shift_Left (T (3), 38),
         IC.Shift_Right (T (3), 26) or IC.Shift_Left (T (4), 25),
         IC.Shift_Right (T (4), 39) or IC.Shift_Left (T (5), 12));
      for I in 1 .. 4 loop
         for J in 0 .. 7 loop
            Outp ((I - 1) * 8 + J + 1) :=
              IC.Unsigned_8 ((W (I) / 2**(8 * J)) and 16#FF#);
         end loop;
      end loop;
      return Outp;
   end Fe_To_Bytes;

   procedure Cswap (A, B : in out Fe; Swap : IC.Unsigned_64) is
      --  branchless-ish conditional swap (values are not secret
      --  in this threat model; constant-shape code is free)
      Mask : constant IC.Unsigned_64 :=
        0 - (Swap and 1);   --  0 or not-0 (wrapping)
   begin
      for I in 1 .. 5 loop
         declare
            D : constant IC.Unsigned_64 := (A (I) xor B (I))
              and Mask;
         begin
            A (I) := A (I) xor D;
            B (I) := B (I) xor D;
         end;
      end loop;
   end Cswap;

   ----------------------------------------------------------------
   --  X25519 (crypto.rs:225)
   ----------------------------------------------------------------
   function X25519 (Scalar : Bytes32; U : Bytes32) return Bytes32 is
      K  : Bytes32 := Scalar;
      Ub : Bytes32 := U;
      X1 : constant Fe := Fe_From_Bytes (Ub);
      X2 : Fe := Fe_One;
      Z2 : Fe := (others => 0);
      X3 : Fe := X1;
      Z3 : Fe := Fe_One;
      Swap : IC.Unsigned_64 := 0;
   begin
      K (1) := K (1) and 248;
      K (32) := K (32) and 127;
      K (32) := K (32) or 64;
      Ub (32) := Ub (32) and 127;
      --  NOTE: X1 re-derived from the CLAMPED u (the Rust
      --  computes fe_from_bytes(&ub) AFTER the ub mask; the mask
      --  only clears bit 255, which fe_from_bytes masks anyway —
      --  identical value)
      for T in reverse 0 .. 254 loop
         declare
            Kt : constant IC.Unsigned_64 :=
              IC.Unsigned_64 ((K (T / 8 + 1)
                               / 2**(T mod 8)) and 1);
         begin
            Swap := Swap xor Kt;
            Cswap (X2, X3, Swap);
            Cswap (Z2, Z3, Swap);
            Swap := Kt;

            declare
               A     : constant Fe := Fe_Add (X2, Z2);
               Aa     : constant Fe := Fe_Mul (A, A);
               B      : constant Fe := Fe_Sub (X2, Z2);
               Bb     : constant Fe := Fe_Mul (B, B);
               E      : constant Fe := Fe_Sub (Aa, Bb);
               Cc     : constant Fe := Fe_Add (X3, Z3);
               D      : constant Fe := Fe_Sub (X3, Z3);
               Da     : constant Fe := Fe_Mul (D, A);
               Cb     : constant Fe := Fe_Mul (Cc, B);
               Dacb_Add : constant Fe := Fe_Add (Da, Cb);
               Dacb_Sub : constant Fe := Fe_Sub (Da, Cb);
            begin
               X3 := Fe_Mul (Dacb_Add, Dacb_Add);
               Z3 := Fe_Mul (X1, Fe_Mul (Dacb_Sub, Dacb_Sub));
               X2 := Fe_Mul (Aa, Bb);
               Z2 := Fe_Mul (E,
                 Fe_Add (Aa, Fe_Mul (E, A24)));
            end;
         end;
      end loop;
      Cswap (X2, X3, Swap);
      Cswap (Z2, Z3, Swap);
      declare
         Zi : constant Fe := Fe_Invert (Z2);
      begin
         return Fe_To_Bytes (Fe_Mul (X2, Zi));
      end;
   end X25519;

   function X25519_Public_Key (Private_Key : Bytes32)
     return Bytes32
   is
      Base : Bytes32 := (others => 0);
   begin
      Base (1) := 9;
      return X25519 (Private_Key, Base);
   end X25519_Public_Key;

   ----------------------------------------------------------------
   --  base64 (crypto.rs:282-347) — standard alphabet, padding
   ----------------------------------------------------------------
   B64 : constant String (1 .. 64) :=
     "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
     & "abcdefghijklmnopqrstuvwxyz0123456789+/";

   function B64_Index (C : Character) return IC.Unsigned_32 is
     (if C in 'A' .. 'Z' then IC.Unsigned_32 (Character'Pos (C)
                                        - Character'Pos ('A'))
      elsif C in 'a' .. 'z' then
        IC.Unsigned_32 (Character'Pos (C) - Character'Pos ('a')
                        + 26)
      elsif C in '0' .. '9' then
        IC.Unsigned_32 (Character'Pos (C) - Character'Pos ('0')
                        + 52)
      elsif C = '+' then 62
      elsif C = '/' then 63
      else 16#FFFF#);   --  invalid sentinel

   function B64_Encode (Data : String) return String is
      Outp : String (1 .. ((Data'Length + 2) / 3) * 4);
      O    : Natural := Outp'First - 1;
      I    : Integer := Data'First;
   begin
      while I <= Data'Last loop
         declare
            Len : constant Natural :=
              Integer'Min (3, Data'Last - I + 1);
            B0 : constant IC.Unsigned_32 :=
              IC.Unsigned_32 (Character'Pos (Data (I)));
            B1 : constant IC.Unsigned_32 :=
              (if Len > 1
               then IC.Unsigned_32 (Character'Pos (Data (I + 1)))
               else 0);
            B2 : constant IC.Unsigned_32 :=
              (if Len > 2
               then IC.Unsigned_32 (Character'Pos (Data (I + 2)))
               else 0);
            N : constant IC.Unsigned_32 :=
              B0 * 2**16 or B1 * 2**8 or B2;
         begin
            O := O + 1;
            Outp (O) := B64 (Natural (N / 2**18 and 63) + 1);
            O := O + 1;
            Outp (O) := B64 (Natural (N / 2**12 and 63) + 1);
            O := O + 1;
            if Len > 1 then
               Outp (O) := B64 (Natural (N / 2**6 and 63) + 1);
            else
               Outp (O) := '=';
            end if;
            O := O + 1;
            if Len > 2 then
               Outp (O) := B64 (Natural (N and 63) + 1);
            else
               Outp (O) := '=';
            end if;
            I := I + 3;
         end;
      end loop;
      return Outp;
   end B64_Encode;

   --  b64_decode (crypto.rs:317): strict — rejects empty input,
   --  bad lengths, embedded pads, bad alphabet.  Out_Buf gets
   --  exactly Len/4*3 - Pads bytes; returns the count in Out_Len
   --  (False on any malformed input).
   function B64_Decode
     (S       : String;
      Out_Buf : out String;
      Out_Len : out Natural) return Boolean
   is
      Pads : Natural := 0;
   begin
      Out_Len := 0;
      if S'Length = 0 or else S'Length mod 4 /= 0 then
         return False;
      end if;
      for J in reverse S'Range loop
         exit when S (J) /= '=';
         Pads := Pads + 1;
      end loop;
      if Pads > 2 then
         return False;
      end if;
      for J in S'First .. S'Last - Pads loop
         if S (J) = '=' then
            return False;   --  pad only at the end
         end if;
      end loop;
      declare
         O : Natural := Out_Buf'First - 1;
         Required : constant Natural := (S'Length / 4) * 3 - Pads;
      begin
         --  M2: the decoder is public and may receive arbitrary input. Reject
         --  before the first output write, independently of Wg_Public's 44-char
         --  preflight. Pads is at most two and a nonempty quantum has 3 bytes.
         if Required > Out_Buf'Length then
            return False;
         end if;
         for Chunk in 0 .. S'Length / 4 - 1 loop
            declare
               C0 : constant Character := S (S'First + Chunk * 4);
               C1 : constant Character := S (S'First + Chunk * 4 + 1);
               C2 : constant Character := S (S'First + Chunk * 4 + 2);
               C3 : constant Character := S (S'First + Chunk * 4 + 3);
               V0 : constant IC.Unsigned_32 := B64_Index (C0);
               V1 : constant IC.Unsigned_32 := B64_Index (C1);
               V2 : constant IC.Unsigned_32 :=
                 (if C2 = '=' then 0 else B64_Index (C2));
               V3 : constant IC.Unsigned_32 :=
                 (if C3 = '=' then 0 else B64_Index (C3));
               N  : IC.Unsigned_32;
            begin
               if V0 = 16#FFFF# or else V1 = 16#FFFF#
                 or else (C2 /= '=' and then V2 = 16#FFFF#)
                 or else (C3 /= '=' and then V3 = 16#FFFF#)
               then
                  return False;
               end if;
               N := V0 * 2**18 or V1 * 2**12 or V2 * 2**6 or V3;
               O := O + 1;
               Out_Buf (O) := Character'Val (N / 2**16 and 16#FF#);
               if C2 /= '=' then
                  O := O + 1;
                  Out_Buf (O) := Character'Val (N / 2**8 and 16#FF#);
               end if;
               if C3 /= '=' then
                  O := O + 1;
                  Out_Buf (O) := Character'Val (N and 16#FF#);
               end if;
            end;
         end loop;
         Out_Len := O - Out_Buf'First + 1;
      end;
      return True;
   end B64_Decode;

   ----------------------------------------------------------------
   --  wg_public_from_private (crypto.rs:358)
   ----------------------------------------------------------------
   function Wg_Public_From_Private
     (Private_B64 : String;
      Pub         : out String) return Boolean
   is
      Raw : String (1 .. 96);
      Raw_Len : Natural;
      Priv : Bytes32 := (others => 0);
      PubBytes : Bytes32;
   begin
      --  Both buffers are fixed-capacity WireGuard keys. Reject malformed
      --  caller buffers before Pub assignment or base64 decoding can write.
      if Private_B64'Length /= 44 or else Pub'Length /= 44 then
         return False;
      end if;
      Pub (Pub'First .. Pub'First + 43) := (others => '=');  --  hygiene
      if not B64_Decode (Private_B64, Raw, Raw_Len) then
         return False;
      end if;
      if Raw_Len /= 32 then
         return False;
      end if;
      for I in 1 .. 32 loop
         Priv (I) := Character'Pos (Raw (I));
      end loop;
      PubBytes := X25519_Public_Key (Priv);
      --  32 bytes -> 44 chars (43 + one pad)
      declare
         Raw_Pub : String (1 .. 32);
      begin
         for I in 1 .. 32 loop
            Raw_Pub (I) := Character'Val (PubBytes (I));
         end loop;
         Pub := B64_Encode (Raw_Pub);
      end;
      return True;
   end Wg_Public_From_Private;

end Omnid.Wgcrypt;
