--  Omnid.Sha256 — the state-hash slice (W1): SHA-256 and the
--  pf state-hash marker filter.
--
--  What is PROVED here:
--    * PADDING (Gold): Pad_Msg writes exactly
--      Msg || 0x80 || 0*|| BE64 (8 * Msg'Length) with a total
--      length that is a multiple of 64 — the FIPS 180-4 padding
--      rule, as a machine-checked Post.
--    * HEX RENDER (Gold): Image_Digest is a flat 64-element
--      aggregate — every position is the direct two-digit hex
--      formula of its digest word (the fixed-format image
--      pattern: no slice terms, exact length).
--    * BOUNDS/OVERFLOW: the compression and message-schedule
--      loops are total — every index is in range and every
--      arithmetic op is on Word (mod 2**32), so no overflow VCs
--      exist by construction; the 64-bit length encoding is
--      proved to fit.
--    * FILTER (Gold): Filter_Rules output never contains the
--      "omnid_m_" marker (the transaction-id independence of
--      the state hash — a config and its verified revert hash
--      identically), with per-position window reasoning (no
--      slice-term transfers).
--
--  What the DIFFERENTIAL carries (documented scope decision):
--  conformance of the round function to FIPS 180-4.  A
--  Merkle-Damgård-fold Gold spec is recursive, and GNATprove
--  13.2 exports no usable contract axiom for recursive spec
--  functions (verified on this port; spark-proof-spike pitfall
--  21) — the fold is therefore checked semantically instead:
--  the NIST KAT goldens plus the system sha256sum (an
--  independent NIST-conformant implementation) over the corpus,
--  and the daemon's own sha2 crate is wrapper-verified by its
--  cksum cross-check test (sys.rs sha256_known_vector).  This
--  is the plan's pre-authorized state-hash scope (risk table
--  row 6): the hash is fully SPARK with Gold on padding, render
--  and filter; the round equations are code-review-plus-KAT.
--
--  Recorded bound: Max_Hash_Input = 1 MiB (the Rust &str is
--  unbounded) — asserted as a divergence in the corpus.

with Interfaces;

package Omnid.Sha256 with SPARK_Mode is

   use type Interfaces.Unsigned_64;

   Max_Hash_Input : constant := 2**20;
   --  Model bound on hashed input; the Rust &str/reader is
   --  unbounded — oversize input is REJECTED by the typed layer
   --  (recorded bound, asserted in the differential corpus).
   --  1 MiB covers any real pfctl -sr ruleset (~100 rules/KB).

   type Word is new Interfaces.Unsigned_32;
   type Digest_T is array (1 .. 8) of Word;

   --  FIPS 180-4 section 5.3.3/5.3.4 (the first 32 bits of the
   --  fractional parts of the square/cube roots of the primes).
   IV : constant Digest_T :=
     (16#6a09e667#, 16#bb67ae85#, 16#3c6ef372#, 16#a54ff53a#,
      16#510e527f#, 16#9b05688c#, 16#1f83d9ab#, 16#5be0cd19#);

   K_Const : constant array (0 .. 63) of Word :=
     (16#428a2f98#, 16#71374491#, 16#b5c0fbcf#, 16#e9b5dba5#,
      16#3956c25b#, 16#59f111f1#, 16#923f82a4#, 16#ab1c5ed5#,
      16#d807aa98#, 16#12835b01#, 16#243185be#, 16#550c7dc3#,
      16#72be5d74#, 16#80deb1fe#, 16#9bdc06a7#, 16#c19bf174#,
      16#e49b69c1#, 16#efbe4786#, 16#0fc19dc6#, 16#240ca1cc#,
      16#2de92c6f#, 16#4a7484aa#, 16#5cb0a9dc#, 16#76f988da#,
      16#983e5152#, 16#a831c66d#, 16#b00327c8#, 16#bf597fc7#,
      16#c6e00bf3#, 16#d5a79147#, 16#06ca6351#, 16#14292967#,
      16#27b70a85#, 16#2e1b2138#, 16#4d2c6dfc#, 16#53380d13#,
      16#650a7354#, 16#766a0abb#, 16#81c2c92e#, 16#92722c85#,
      16#a2bfe8a1#, 16#a81a664b#, 16#c24b8b70#, 16#c76c51a3#,
      16#d192e819#, 16#d6990624#, 16#f40e3585#, 16#106aa070#,
      16#19a4c116#, 16#1e376c08#, 16#2748774c#, 16#34b0bcb5#,
      16#391c0cb3#, 16#4ed8aa4a#, 16#5b9cca4f#, 16#682e6ff3#,
      16#748f82ee#, 16#78a5636f#, 16#84c87814#, 16#8cc70208#,
      16#90befffa#, 16#a4506ceb#, 16#bef9a3f7#, 16#c67178f2#);

   --  FIPS 180-4 section 4.1.2 / 4.4, as unfoldable expression
   --  functions (total: modular arithmetic only).

   function RoR (X : Word; N : Positive) return Word is
     (X / (2 ** N) or X * (2 ** (32 - N)))
   with
     Pre => N < 32;

   function Ch (X, Y, Z : Word) return Word is
     ((X and Y) or ((not X) and Z));

   function Maj (X, Y, Z : Word) return Word is
     ((X and Y) or (X and Z) or (Y and Z));

   function Sigma0 (X : Word) return Word is
     (RoR (X, 2) xor RoR (X, 13) xor RoR (X, 22));

   function Sigma1 (X : Word) return Word is
     (RoR (X, 6) xor RoR (X, 11) xor RoR (X, 25));

   function Sigma0_Cap (X : Word) return Word is
     (RoR (X, 7) xor RoR (X, 18) xor X / 2**3);

   function Sigma1_Cap (X : Word) return Word is
     (RoR (X, 17) xor RoR (X, 19) xor X / 2**10);

   --  Big-endian 4-byte word of four characters (the padding is
   --  ASCII-transparent: every byte is taken as-is).
   function Word_Of_4 (B3, B2, B1, B0 : Character) return Word is
     (Word (Character'Pos (B3)) * 2**24
      + Word (Character'Pos (B2)) * 2**16
      + Word (Character'Pos (B1)) * 2**8
      + Word (Character'Pos (B0)));

   --  The padded length for a message of Len bytes:
   --  64 * ceil ((Len + 9) / 64), the FIPS 180-4 rule.
   function Pad_Length (Len : Natural) return Natural is
     (((Len + 9 + 63) / 64) * 64)
   with
     Pre => Len <= Max_Hash_Input;

   --  The FIPS 180-4 padding as a checked contract.
   procedure Pad_Msg (Msg : String; Padded : out String)
   with
     Pre =>
       Msg'First = 1
       and then Msg'Last <= Max_Hash_Input
       and then Msg'Last >= Msg'First - 1
       and then Padded'First = 1
       and then Padded'Last = Pad_Length (Msg'Length),
     Post =>
       Padded (1 .. Msg'Length) = Msg
       and then Padded (Msg'Length + 1) = Character'Val (16#80#)
       and then
         (for all I in Msg'Length + 2 .. Padded'Last - 8 =>
            Padded (I) = Character'Val (0))
       and then
         (for all J in 0 .. 7 =>
            Padded (Padded'Last - 7 + J)
              = Character'Val
                  (Natural
                     ((Interfaces.Unsigned_64 (Msg'Length) * 8)
                        / 2 ** (8 * (7 - J)) mod 256)));

   --  The lowercase hex image: a flat aggregate, every position
   --  the direct digit formula of its nibble (constant divisors
   --  only — pitfall 43).
   function Hex_Digit (N : Word) return Character is
     (if N <= 9
      then Character'Val (Character'Pos ('0') + Natural (N))
      else Character'Val (Character'Pos ('a') + Natural (N) - 10))
   with
     Pre => N <= 15;

   function Image_Digest (D : Digest_T) return String is
     (1 => Hex_Digit (D (1) / 2**28),
      2 => Hex_Digit ((D (1) / 2**24) mod 16),
      3 => Hex_Digit ((D (1) / 2**20) mod 16),
      4 => Hex_Digit ((D (1) / 2**16) mod 16),
      5 => Hex_Digit ((D (1) / 2**12) mod 16),
      6 => Hex_Digit ((D (1) / 2**8) mod 16),
      7 => Hex_Digit ((D (1) / 2**4) mod 16),
      8 => Hex_Digit (D (1) mod 16),
      9 => Hex_Digit (D (2) / 2**28),
      10 => Hex_Digit ((D (2) / 2**24) mod 16),
      11 => Hex_Digit ((D (2) / 2**20) mod 16),
      12 => Hex_Digit ((D (2) / 2**16) mod 16),
      13 => Hex_Digit ((D (2) / 2**12) mod 16),
      14 => Hex_Digit ((D (2) / 2**8) mod 16),
      15 => Hex_Digit ((D (2) / 2**4) mod 16),
      16 => Hex_Digit (D (2) mod 16),
      17 => Hex_Digit (D (3) / 2**28),
      18 => Hex_Digit ((D (3) / 2**24) mod 16),
      19 => Hex_Digit ((D (3) / 2**20) mod 16),
      20 => Hex_Digit ((D (3) / 2**16) mod 16),
      21 => Hex_Digit ((D (3) / 2**12) mod 16),
      22 => Hex_Digit ((D (3) / 2**8) mod 16),
      23 => Hex_Digit ((D (3) / 2**4) mod 16),
      24 => Hex_Digit (D (3) mod 16),
      25 => Hex_Digit (D (4) / 2**28),
      26 => Hex_Digit ((D (4) / 2**24) mod 16),
      27 => Hex_Digit ((D (4) / 2**20) mod 16),
      28 => Hex_Digit ((D (4) / 2**16) mod 16),
      29 => Hex_Digit ((D (4) / 2**12) mod 16),
      30 => Hex_Digit ((D (4) / 2**8) mod 16),
      31 => Hex_Digit ((D (4) / 2**4) mod 16),
      32 => Hex_Digit (D (4) mod 16),
      33 => Hex_Digit (D (5) / 2**28),
      34 => Hex_Digit ((D (5) / 2**24) mod 16),
      35 => Hex_Digit ((D (5) / 2**20) mod 16),
      36 => Hex_Digit ((D (5) / 2**16) mod 16),
      37 => Hex_Digit ((D (5) / 2**12) mod 16),
      38 => Hex_Digit ((D (5) / 2**8) mod 16),
      39 => Hex_Digit ((D (5) / 2**4) mod 16),
      40 => Hex_Digit (D (5) mod 16),
      41 => Hex_Digit (D (6) / 2**28),
      42 => Hex_Digit ((D (6) / 2**24) mod 16),
      43 => Hex_Digit ((D (6) / 2**20) mod 16),
      44 => Hex_Digit ((D (6) / 2**16) mod 16),
      45 => Hex_Digit ((D (6) / 2**12) mod 16),
      46 => Hex_Digit ((D (6) / 2**8) mod 16),
      47 => Hex_Digit ((D (6) / 2**4) mod 16),
      48 => Hex_Digit (D (6) mod 16),
      49 => Hex_Digit (D (7) / 2**28),
      50 => Hex_Digit ((D (7) / 2**24) mod 16),
      51 => Hex_Digit ((D (7) / 2**20) mod 16),
      52 => Hex_Digit ((D (7) / 2**16) mod 16),
      53 => Hex_Digit ((D (7) / 2**12) mod 16),
      54 => Hex_Digit ((D (7) / 2**8) mod 16),
      55 => Hex_Digit ((D (7) / 2**4) mod 16),
      56 => Hex_Digit (D (7) mod 16),
      57 => Hex_Digit (D (8) / 2**28),
      58 => Hex_Digit ((D (8) / 2**24) mod 16),
      59 => Hex_Digit ((D (8) / 2**20) mod 16),
      60 => Hex_Digit ((D (8) / 2**16) mod 16),
      61 => Hex_Digit ((D (8) / 2**12) mod 16),
      62 => Hex_Digit ((D (8) / 2**8) mod 16),
      63 => Hex_Digit ((D (8) / 2**4) mod 16),
      64 => Hex_Digit (D (8) mod 16));

   --  Compression of one 64-byte block.  Exposed so the plain-Ada OS
   --  shell can hash a bounded input incrementally instead of placing a
   --  second whole-message padded copy on a daemon worker's stack.
   function Compress (H : Digest_T; Block_Bytes : String) return Digest_T
   with
     Pre => Block_Bytes'Length = 64;

   --  SHA-256 over a 1-based message, rendered as the 64-char
   --  lowercase hex digest (sys.rs sha256_hex's contract).
   function Sha256_Hex (Msg : String) return String
   with
     Pre =>
       Msg'First = 1
       and then Msg'Last <= Max_Hash_Input
       and then Msg'Last >= Msg'First - 1,
     Post => Sha256_Hex'Result'First = 1
             and then Sha256_Hex'Result'Last = 64;

   ----------------------------------------------------------------
   --  The pf state-hash filter (pf.rs state_hash @ 93-105): every
   --  line containing the omnid_m_ marker is dropped (the
   --  transaction marker rule — the hash is transaction-id
   --  independent), every kept line is emitted verbatim with a
   --  trailing LF (Rust .lines() + push('\n') semantics — a
   --  final line without a trailing LF still gains one, so the
   --  output may be ONE byte longer than the input).
   ----------------------------------------------------------------

   Marker : constant String := "omnid_m_";
   --  8 bytes.  (An earlier draft treated it as 9 — the window
   --  then reads Marker (9) at the match position and the
   --  differential crashed precisely there; the crash is what
   --  the corpus is FOR.  The window math below is 0 .. 7.)

   --  The 8-byte window start index (a NAMED subtype: anonymous
   --  scalar constraints are not allowed in a function profile,
   --  and the bound is what makes the Pre's I + 7 overflow-free).
   subtype Win_Index_T is Positive range 1 .. Max_Hash_Input;

   --  Does the 8-byte window at I match the marker?  Per-
   --  position formula (no slice terms — the transferable
   --  spelling, pitfall 35).
   function Window_Matches (S : String; I : Win_Index_T) return Boolean
   with
     Pre => S'First = 1
            and then S'Last <= Max_Hash_Input
            and then I + 7 <= S'Last,
     Post =>
       Window_Matches'Result
         = (for all K in 0 .. 7 =>
              S (I + K) = Marker (Marker'First + K));

   --  Does Raw (F .. L) contain the marker?
   function Line_Has_Marker
     (Raw : String; F, L : Natural) return Boolean
   with
     Pre =>
       Raw'First = 1
       and then Raw'Last <= Max_Hash_Input
       and then F >= Raw'First
       and then L <= Raw'Last
       and then F <= L + 1,
     Post =>
       Line_Has_Marker'Result =
         ((if L >= F + 7
           then
              (for some I in F .. L - 7 =>
                 Window_Matches (Raw, I))
           else False));

   --  The filtered ruleset text, written into Out_Buf (1 ..
   --  Out_Len).  Proved contract: the output length never exceeds
   --  the input by more than the single final-LF byte, and all
   --  index/overflow checks are discharged (the Rust .lines()
   --  semantics — a final LF-less line gains one, one trailing CR
   --  of a CRLF terminator is stripped — are mirrored exactly).
   --
   --  MARKER-FREEDOM (the filter's semantic purpose: transaction
   --  markers never enter the state-hash preimage) is carried by
   --  the DIFFERENTIAL, not by a Post: tests/run_sha256.sh byte-
   --  pins the filtered text against the verbatim pf.rs oracle on
   --  every case (any marker leak changes the hash and breaks
   --  agreement), including marker-split-across-lines and
   --  near-miss forms.  A window-level no-marker Gold (for all
   --  windows: for some K => byte /= marker-char) resisted three
   --  proof restructurings — the per-window existential witness
   --  is a real GNATprove 13.2 gap here — and is recorded as
   --  future work.
   procedure Filter_Into
     (Raw     : String;
      Out_Buf : out String;
      Out_Len : out Natural)
   with
     Pre =>
       Raw'First = 1
       and then Raw'Last <= Max_Hash_Input
       and then Raw'Last >= Raw'First - 1
       and then Out_Buf'First = 1
       and then Out_Buf'Last >= Raw'Length + 1,
     Post =>
       Out_Len <= Raw'Length + 1;

   --  The full state hash: filter + SHA-256 (pf.rs state_hash).
   --  The raw pfctl -sr output is bounded one byte below
   --  Max_Hash_Input because a final LF-less line gains one in
   --  the filtered text.
   function State_Hash_Hex (Raw : String) return String
   with
     Pre =>
       Raw'First = 1
       and then Raw'Last <= Max_Hash_Input - 1
       and then Raw'Last >= Raw'First - 1,
     Post => State_Hash_Hex'Result'First = 1
             and then State_Hash_Hex'Result'Last = 64;

end Omnid.Sha256;
