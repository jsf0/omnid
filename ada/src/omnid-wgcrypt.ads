--  Omnid.Wgcrypt — the W4.5.8 port of src/crypto.rs's WireGuard
--  surface (X25519 per RFC 7748, base64 std, wg_public_from_
--  private), transcribed limb-for-limb from the daemon's own
--  dependency-free implementation (5x51-bit limbs, u128
--  accumulation, Montgomery ladder, branchless cswap).
--
--  Used by the wg adapter's expected_pubkey: the kernel never
--  discloses the private key, so the daemon derives the public
--  key and compares against ifconfig's wgpubkey.  Parity is
--  pinned by the RFC 7748 6.1 vectors asserted in the
--  differential driver (run_wg.sh greps the transcript for the
--  published Alice public key).
with Interfaces;

package Omnid.Wgcrypt is

   type Bytes32 is array (1 .. 32) of Interfaces.Unsigned_8;

   --  RFC 7748 X25519: scalar * u, 32-byte little-endian.
   function X25519
     (Scalar : Bytes32;
      U      : Bytes32) return Bytes32;

   --  WireGuard public key = X25519(private, base point u=9).
   function X25519_Public_Key (Private_Key : Bytes32)
     return Bytes32;

   --  Strict standard base64 decoding with an explicit destination bound.
   --  Returns False without writing past Out_Buf when malformed or when the
   --  exact decoded length (including padding) exceeds Out_Buf'Length.
   function B64_Decode
     (S : String; Out_Buf : out String; Out_Len : out Natural)
     return Boolean;

   --  wg_public_from_private (crypto.rs:358): derive the 44-char
   --  b64 public key from a b64 private key; False if malformed
   --  (bad b64, or not exactly 32 decoded bytes).  Pub'Length
   --  must be 44.
   function Wg_Public_From_Private
     (Private_B64 : String;
      Pub         : out String) return Boolean;

end Omnid.Wgcrypt;
