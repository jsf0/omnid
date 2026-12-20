with Interfaces;
with Omnid.Boundary.Digests;
package Omnid.Boundary.Restore with SPARK_Mode is
   subtype U64 is Interfaces.Unsigned_64;
   use type U64;
   type Status is (Historical, Invalid_Record, Unreadable, Identity_Mismatch);
   type Snapshot (Capacity : Natural) is limited private;
   function Kind (S : Snapshot) return Status;
   function Sequence (S : Snapshot) return U64;
   function Bytes (S : Snapshot) return String;
   function Filename (Seq : U64) return String;
   function Valid_Hash (H : String) return Boolean is
     (H'Length = 64 and then (for all C of H => C in '0' .. '9' | 'a' .. 'f'));
   -- Available means a complete bounded read, not merely a successful open.
   -- The digest is computed HERE from the payload, never supplied by the caller.
   procedure Admit (Seq : U64; Name, Expected_Hash, Payload : String;
                    Available : Boolean; S : in out Snapshot) with
     Post => (Kind (S) = Historical) = (Available and then Valid_Hash (Expected_Hash)
       and then Name = Filename (Seq) and then Payload'Length = S.Capacity
       and then Payload'Length <= Digests.Max_Input
       and then Digests.Hash (Payload).Ok and then Digests.Hash (Payload).Hex = Expected_Hash)
       and then (if Kind (S) = Historical then Sequence (S) = Seq and then Bytes (S) = Payload
                 else Sequence (S) = 0 and then Bytes (S)'Length = 0);
private
   type Snapshot (Capacity : Natural) is limited record
      K : Status := Invalid_Record;
      Seq : U64 := 0;
      Used : Natural := 0;
      Buf : String (1 .. Capacity) := (others => ASCII.NUL);
   end record;
   function Kind (S : Snapshot) return Status is (S.K);
   function Sequence (S : Snapshot) return U64 is (S.Seq);
   function Bytes (S : Snapshot) return String is
     (if S.Used <= S.Capacity then S.Buf (1 .. S.Used) else "");
end Omnid.Boundary.Restore;