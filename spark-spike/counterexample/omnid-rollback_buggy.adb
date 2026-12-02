package body Omnid.Rollback_Buggy with SPARK_Mode is

   function Rollback (Current : Seq; N : Natural) return Rollback_Result is
   begin
      --  v1.0.1 bug shape: no guard, silent modular wraparound.
      return (Ok => True, Target => Current - Seq (N));
   end Rollback;

end Omnid.Rollback_Buggy;
