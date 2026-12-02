package body Omnid.Rollback with SPARK_Mode is

   ----------------
   -- Rollback --
   ----------------

   function Rollback (Current : Seq; N : Natural) return Rollback_Result is
   begin
      --  Guard BEFORE the subtraction: the exact class of bug that
      --  slipped through the Rust code in v1.0.1 (silent modular wrap
      --  to a huge "earlier" seq, panic downstream) is unrepresentable
      --  here — GNATprove refuses to discharge the postcondition
      --  without this guard.
      if Seq (N) <= Current then
         return (Ok => True, Target => Current - Seq (N));
      else
         --  Requested rollback depth predates recorded history: fail
         --  closed, as omnid's fixed Rust code does.
         return (Ok => False);
      end if;
   end Rollback;

end Omnid.Rollback;
