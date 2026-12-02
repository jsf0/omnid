--  Omnid.History — SPARK port of the history rollback-index arithmetic
--  from src/txn.rs:457-460 (the v1.0.1 panic class).
--
--  The v1.0.1 live-proven bug: `hist.len() as i64 - 1 - n as i64`
--  wrapped for n >= 2^63, produced a POSITIVE out-of-bounds index that
--  sailed past the `< 0` guard, and panicked the handler thread. The
--  fixed Rust compares in u64 BEFORE any cast:
--
--      if n >= hist.len() as u64 { reject "predates history" }
--      let target_idx = hist.len() - 1 - n as usize;
--
--  Here that logic is a proved contract: the Ok result is in bounds and
--  exactly len-1-n; the reject branch is exactly n >= len. The wrap is
--  unrepresentable — no test needed, ever, for any (len, n) pair.

package Omnid.History with SPARK_Mode is

   type Seq is mod 2**64;                 --  mirrors u64 `seq`

   --  Bounded history length (the store keeps far less; the bound
   --  keeps every check dischargeable).
   Max_Entries : constant := 2**27;
   subtype Entry_Count is Natural range 0 .. Max_Entries;

   type Rollback_Result (Ok : Boolean := False) is record
      case Ok is
         when True =>
            Target_Index : Natural;       --  0-based index into history
         when False =>
            null;
      end case;
   end record;

   --  Exact port of the fixed bounds logic (fail closed on n >= len,
   --  including len = 0: empty history always rejects).
   function Rollback_Index (Len : Entry_Count; N : Seq) return Rollback_Result
   with
     Post =>
       (if Rollback_Index'Result.Ok
        then Rollback_Index'Result.Target_Index < Len
             and then
             Rollback_Index'Result.Target_Index = Len - 1 - Natural (N)
             and then N < Seq (Len)
        else N >= Seq (Len));

end Omnid.History;
