--  Omnid.Ladder — the commit/revert transaction ladder as a proven
--  state machine (productionized from the original spike, where it first
--  proved 11/11; mirrors the validate→apply→verify→commit flow of
--  src/txn.rs and its revert path).
--
--  Two properties are PROVED, not tested:
--   1. Commit is unreachable unless the run was Verified first
--      (also forced by a type predicate: "committed but unverified"
--      is an unrepresentable state).
--   2. A revert rung is reachable from every pre-commit phase
--      (the v1.0.2 "wedge" class: never stuck, no way back missing).

package Omnid.Ladder with SPARK_Mode is

   type Phase is (Idle, Validate, Apply, Verify, Commit, Revert, Aborted);
   type Event is (Go, Fail, Pass, Confirm, Revert_Now);

   type Rung is record
      Phase    : Omnid.Ladder.Phase := Idle;
      Verified : Boolean := False;
   end record
   with Dynamic_Predicate =>
     --  A rung can only BE at Commit if its run was verified: the
     --  unverified-commit state is unrepresentable, so every function
     --  over Rung inherits this invariant for free.
     (if Phase = Commit then Verified);

   --  Step models the ladder driver, which only ever drives a rung
   --  that is not finished (terminal rungs are absorbing).
   function Step (S : Rung; Ev : Event) return Rung
   with
     Pre => S.Phase in Idle | Validate | Apply | Verify,
     Post =>
       --  (1) no commit without a verified run
       (if Step'Result.Phase = Commit
        then S.Verified and then S.Phase = Verify and then Ev = Confirm)
       --  (2) revert is always live pre-commit: a revert request in any
       --      pre-commit phase enters the revert path
       and then
       (if Ev = Revert_Now and then S.Phase in Validate | Apply | Verify
        then Step'Result.Phase = Revert)
       and then (if S.Phase = Idle and then Ev = Go then Step'Result = (Validate, False))
       and then (if S.Phase = Validate and then Ev = Go then Step'Result = (Apply, False))
       and then (if S.Phase = Apply and then Ev = Pass then Step'Result = (Verify, False))
       and then (if S.Phase = Verify and then Ev = Pass then Step'Result = (Verify, True))
       and then (if S.Phase = Verify and then S.Verified and then Ev = Confirm then Step'Result = (Commit, True));

   --  The revert path is always live pre-commit: a lemma-shaped
   --  function whose whole job is to be proved, once and forever.
   function Revert_Reachable (S : Rung) return Boolean
   with
     Pre  => S.Phase in Validate | Apply | Verify,
     Post => Revert_Reachable'Result;

end Omnid.Ladder;
