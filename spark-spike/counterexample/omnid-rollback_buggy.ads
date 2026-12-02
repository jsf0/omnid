--  Deliberately BUGGY variant of Omnid.Rollback, kept in counterexample/
--  and excluded from the main proof run. This is the exact v1.0.1 shape:
--  subtract the rollback depth from the current history seq with no guard,
--  letting the u64 wrap silently to a huge "target".
--
--  Expected GNATprove result: the postcondition CANNOT be discharged
--  (rollbacks deeper than the recorded history wrap into a "future" seq).
--  Compare with src/rollback.adb, which passes the identical contract.

package Omnid.Rollback_Buggy with SPARK_Mode is

   type Seq is mod 2**64;

   type Rollback_Result (Ok : Boolean := False) is record
      case Ok is
         when True =>
            Target : Seq;
         when False =>
            null;
      end case;
   end record;

   function Rollback (Current : Seq; N : Natural) return Rollback_Result
   with
     Post =>
       (if Rollback'Result.Ok
        then Rollback'Result.Target <= Current
          and then Current - Rollback'Result.Target = Seq (N));

end Omnid.Rollback_Buggy;
