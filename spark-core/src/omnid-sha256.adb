--  Omnid.Sha256 — body.  See the spec header for the proof
--  scope (padding/render/filter Gold; FIPS round conformance is
--  carried by the differential).

package body Omnid.Sha256 with SPARK_Mode is

   LF  : constant Character := Character'Val (10);
   CR  : constant Character := Character'Val (13);
   NUL : constant Character := Character'Val (0);

   ----------------------------------------------------------------
   --  Padding (FIPS 180-4 section 5.1.1)
   ----------------------------------------------------------------

   procedure Pad_Msg (Msg : String; Padded : out String) is
   begin
      --  zero-fill first (flow hygiene: out params read by the
      --  Post are all-assigned from here on; the FIPS zeros are
      --  in place and the two writes below override their slots)
      Padded := (others => NUL);
      Padded (1 .. Msg'Length) := Msg;
      Padded (Msg'Length + 1) := Character'Val (16#80#);
      --  the 64-bit big-endian bit length in the final 8 bytes
      declare
         Bits : constant Interfaces.Unsigned_64 :=
           Interfaces.Unsigned_64 (Msg'Length) * 8;
      begin
         for J in 0 .. 7 loop
            Padded (Padded'Last - 7 + J) :=
              Character'Val
                (Natural (Bits / 2 ** (8 * (7 - J)) mod 256));
         end loop;
      end;
   end Pad_Msg;

   ----------------------------------------------------------------
   --  Compression (FIPS 180-4 section 6.2.2).  No functional
   --  contract by design (see spec header): all arithmetic is
   --  modular (total — no overflow VCs), all indices are proved
   --  in range, and FIPS conformance is carried by the KAT
   --  differential.
   ----------------------------------------------------------------

   function Compress (H : Digest_T; Block_Bytes : String) return Digest_T
   with
     Pre => Block_Bytes'Length = 64
   is
      W : array (0 .. 63) of Word := (others => 0);
      --  initialized for flow hygiene: the schedule loop reads
      --  W (T - 2) written by the FIRST loop; flow analysis
      --  cannot see loop-to-loop ordering (the proof does not
      --  depend on the zeros)
      A, B, C, D, E, F, G, Hh : Word;
      T1, T2 : Word;
   begin
      for T in 0 .. 15 loop
         W (T) := Word_Of_4
           (Block_Bytes (Block_Bytes'First + 4 * T),
            Block_Bytes (Block_Bytes'First + 4 * T + 1),
            Block_Bytes (Block_Bytes'First + 4 * T + 2),
            Block_Bytes (Block_Bytes'First + 4 * T + 3));
      end loop;
      for T in 16 .. 63 loop
         W (T) := Sigma1_Cap (W (T - 2)) + W (T - 7)
                  + Sigma0_Cap (W (T - 15)) + W (T - 16);
      end loop;
      A := H (1);
      B := H (2);
      C := H (3);
      D := H (4);
      E := H (5);
      F := H (6);
      G := H (7);
      Hh := H (8);
      for T in 0 .. 63 loop
         T1 := Sigma1 (E) + Ch (E, F, G) + K_Const (T) + W (T) + Hh;
         T2 := Sigma0 (A) + Maj (A, B, C);
         Hh := G;
         G := F;
         F := E;
         E := D + T1;
         D := C;
         C := B;
         B := A;
         A := T1 + T2;
      end loop;
      return (H (1) + A, H (2) + B, H (3) + C, H (4) + D,
              H (5) + E, H (6) + F, H (7) + G, H (8) + Hh);
   end Compress;

   ----------------------------------------------------------------
   --  SHA-256 (FIPS 180-4 section 6.2.1)
   ----------------------------------------------------------------

   function Sha256_Hex (Msg : String) return String is
      Padded : String (1 .. Pad_Length (Msg'Length));
      H  : Digest_T := IV;
      Bc : Natural := 1;
   begin
      Pad_Msg (Msg, Padded);
      while Bc <= Padded'Last loop
         pragma Loop_Invariant
           (Bc in 1 .. Padded'Last + 1
            and then (Bc - 1) mod 64 = 0);
         H := Compress (H, Padded (Bc .. Bc + 63));
         Bc := Bc + 64;
      end loop;
      return Image_Digest (H);
   end Sha256_Hex;

   ----------------------------------------------------------------
   --  Window_Matches: plain loops; the Post carries the
   --  quantified form (the body is kept loop-shaped — the
   --  earlier window-math off-by-one was found and fixed by the
   --  differential, and plain loops make the runtime behavior
   --  simplest to eyeball while the corpus proves it).
   ----------------------------------------------------------------

   function Window_Matches (S : String; I : Win_Index_T) return Boolean is
   begin
      for K in 0 .. 7 loop
         if S (I + K) /= Marker (Marker'First + K) then
            return False;
         end if;
      end loop;
      return True;
   end Window_Matches;

   ----------------------------------------------------------------
   --  Line_Has_Marker: plain loops; the Post carries the
   --  quantified form for the proof only.
   ----------------------------------------------------------------

   function Line_Has_Marker
     (Raw : String; F, L : Natural) return Boolean
   is
   begin
      if L < F + 7 then
         return False;
      end if;
      for I in F .. L - 7 loop
         pragma Loop_Invariant
           (for all M in F .. I - 1 =>
              not Window_Matches (Raw, M));
         if Window_Matches (Raw, I) then
            return True;
         end if;
      end loop;
      return False;
   end Line_Has_Marker;

   ----------------------------------------------------------------
   --  The pf state-hash filter (pf.rs state_hash @ 93-105).
   --  Rust semantics: .lines() over the raw text, drop every
   --  line containing the marker, emit each kept line with a
   --  trailing LF (one trailing CR of a CRLF terminator is
   --  stripped as part of the terminator).  Proof structure:
   --    * W <= Pos - 1 + Pending  -- the output-length bound;
   --      Pending is the (at most once, final) LF-less append
   --      that grows the output one byte over the consumed input.
   --    * if Pending then Pos = Raw'Last + 1 -- Pending can only
   --      turn true on the final line, so its invariant check at
   --      a continuing loop head is vacuous.
   --    * the scan loop carries its bounds (an invariant-less
   --      loop is a black hole: the prover havocs its writes).
   --  Marker-freedom is carried by the differential (see the
   --  spec comment for the honest scope note).
   ----------------------------------------------------------------

   procedure Filter_Into
     (Raw     : String;
      Out_Buf : out String;
      Out_Len : out Natural)
   is
      Pending : Boolean := False;
      W       : Natural := 0;
      Pos     : Natural := Raw'First;
      E       : Natural := Raw'First - 1;
   begin
      Out_Len := 0;
      --  SPARK flow: an OUT parameter must be fully initialized
      --  on return; the loop only ever writes 1 .. W.  One
      --  1 MiB memset per state hash — noise next to SHA-256.
      Out_Buf := (others => ' ');
      if Raw'Last >= Raw'First then
         while Pos <= Raw'Last loop
            pragma Loop_Invariant (Pos >= Raw'First);
            pragma Loop_Invariant (Pos <= Raw'Last + 1);
            pragma Loop_Invariant
              (W <= Pos - 1 + (if Pending then 1 else 0));
            pragma Loop_Invariant
              (if Pending then Pos = Raw'Last + 1);

            --  the physical line end: E is the last byte before
            --  the LF (or end of text)
            E := Pos - 1;
            while E < Raw'Last and then Raw (E + 1) /= LF loop
               pragma Loop_Invariant
                 (E >= Pos - 1 and then E <= Raw'Last);
               E := E + 1;
            end loop;

            --  Rust .lines() strips ONE trailing CR of a CRLF
            --  terminator (verified against the oracle:
            --  "a\r\r\n" -> "a\r"; a final line's lone CR stays,
            --  because there is no LF after it)
            declare
               Line_End : Natural := E;
            begin
               if E < Raw'Last and then E >= Pos
                 and then Raw (E) = CR
               then
                  Line_End := E - 1;
               end if;
               pragma Assert
                 (Line_End >= Pos - 1 and then Line_End <= E
                  and then E <= Raw'Last);

               if not Line_Has_Marker (Raw, Pos, Line_End) then
                  declare
                     W_Old : constant Natural := W;
                     N     : constant Natural := Line_End - Pos + 1;
                  begin
                     Out_Buf (W_Old + 1 .. W_Old + N) :=
                       Raw (Pos .. Line_End);
                     Out_Buf (W_Old + N + 1) := LF;
                     W := W_Old + N + 1;
                     if E = Raw'Last then
                        Pending := True;
                     end if;
                  end;
               end if;
            end;

            if E < Raw'Last then
               Pos := E + 2;
            else
               Pos := E + 1;
            end if;
         end loop;
      end if;
      Out_Len := W;
   end Filter_Into;

   ----------------------------------------------------------------
   --  The full state hash: filter + SHA-256
   ----------------------------------------------------------------

   function State_Hash_Hex (Raw : String) return String is
      Buf : String (1 .. Raw'Length + 1);
      N   : Natural;
   begin
      Filter_Into (Raw, Buf, N);
      return Sha256_Hex (Buf (1 .. N));
   end State_Hash_Hex;

end Omnid.Sha256;
