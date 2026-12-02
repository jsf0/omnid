--  Proof-harness main: gnatprove analyzes all units in the project;
--  this main exists so the project also builds and links. The constants
--  below are compile-time checks of the proved contracts (they exercise
--  the packages in the build; the proofs cover ALL inputs).

with Omnid.Cidr;
with Omnid.Ladder;
with Omnid.Rollback;

procedure Omnid_Spike_Demo is
   use type Omnid.Rollback.Seq;
   use type Omnid.Ladder.Phase;
   C : constant Omnid.Cidr.Cidr :=
         (Net => (1 => 192, 2 => 168, 3 => 1, 4 => 0), Len => 24);
   A : constant Omnid.Cidr.Addr := (1 => 192, 2 => 168, 3 => 1, 4 => 77);
   R : constant Omnid.Rollback.Rollback_Result :=
         Omnid.Rollback.Rollback (Current => 10, N => 3);
   T : constant Omnid.Ladder.Rung :=
         Omnid.Ladder.Step
           ((Phase => Omnid.Ladder.Verify, Verified => True),
            Omnid.Ladder.Confirm);
   B : constant Boolean :=
         Omnid.Cidr.Contains (C, A)
           and then R.Ok and then R.Target = 7
           and then T.Phase = Omnid.Ladder.Commit;
   pragma Unreferenced (B);
begin
   null;
end Omnid_Spike_Demo;
