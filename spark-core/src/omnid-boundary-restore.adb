with Omnid.Boundary.Transactions;
package body Omnid.Boundary.Restore with SPARK_Mode is
   function Filename (Seq : U64) return String is
      Chars : String (1 .. 20) := (others => '0');
      N : U64 := Seq;
      P : Positive := 20;
   begin
      if Seq = 0 or else Seq > Omnid.Boundary.Transactions.Max_History then return ""; end if;
      loop
         pragma Loop_Invariant (P in 1 .. 20);
         Chars (P) := Character'Val (Character'Pos ('0') + Integer (N mod 10));
         N := N / 10;
         exit when N = 0;
         if P = 1 then return ""; end if;
         P := P - 1;
      end loop;
      return Chars (P .. 20) & ".conf";
   end Filename;
   procedure Admit (Seq : U64; Name, Expected_Hash, Payload : String;
                    Available : Boolean; S : in out Snapshot) is
   begin
      S.K := Invalid_Record; S.Seq := 0; S.Used := 0;
      if not Valid_Hash (Expected_Hash) or else Name /= Filename (Seq) then return; end if;
      if not Available then S.K := Unreadable; return; end if;
      if Payload'Length /= S.Capacity or else Payload'Length > Digests.Max_Input
        or else not Digests.Hash (Payload).Ok or else Digests.Hash (Payload).Hex /= Expected_Hash then
         S.K := Identity_Mismatch; return;
      end if;
      S.Buf := Payload;
      S.Used := Payload'Length; S.Seq := Seq; S.K := Historical;
   end Admit;
end Omnid.Boundary.Restore;