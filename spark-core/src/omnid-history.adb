package body Omnid.History with SPARK_Mode is

   -------------------
   -- Rollback_Index --
   -------------------

   function Rollback_Index (Len : Entry_Count; N : Seq) return Rollback_Result is
   begin
      --  Compare in Seq (u64) BEFORE any narrowing cast — the exact
      --  shape of the v1.0.1 fix, and here the precondition of the
      --  subtraction that follows, discharged by proof.
      if N < Seq (Len) then
         return (Ok => True, Target_Index => Len - 1 - Natural (N));
      else
         return (Ok => False);
      end if;
   end Rollback_Index;

end Omnid.History;
