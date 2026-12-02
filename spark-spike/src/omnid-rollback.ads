--  Omnid.Rollback — SPARK port spike of src/txn.rs rollback arithmetic.
--
--  Mirrors omnid's u64 history sequence numbers (src/store.rs `next_seq`)
--  and the rollback(n) path in src/txn.rs whose subtraction could wrap the
--  full u64 range (v1.0.1 live-proven panic class, now covered by the
--  Rust test rollback_bounds_hold_across_the_full_u64_range).
--
--  In SPARK the safety property is not tested, it is a proved contract:
--  a successful rollback always lands on a history entry at or before
--  Current, exactly N steps back, for the FULL u64 range — no runtime
--  error and no wrapped target is representable.

package Omnid.Rollback with SPARK_Mode is

   --  History sequence number: the full u64 range, exactly like Rust.
   type Seq is mod 2**64;

   type Rollback_Result (Ok : Boolean := False) is record
      case Ok is
         when True =>
            Target : Seq;
         when False =>
            null;
      end case;
   end record;

   --  The v1.0.1 invariant, as a machine-checked contract.
   function Rollback (Current : Seq; N : Natural) return Rollback_Result
   with
     Post =>
       (if Rollback'Result.Ok
        then Rollback'Result.Target <= Current
          and then Current - Rollback'Result.Target = Seq (N));

end Omnid.Rollback;
