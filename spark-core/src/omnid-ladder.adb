--  Body moved from ../spark-spike (proved 11/11 there); identical logic.

package body Omnid.Ladder with SPARK_Mode is

   ----------
   -- Step --
   ----------

   function Step (S : Rung; Ev : Event) return Rung is
   begin
      case S.Phase is
         when Idle =>
            if Ev = Go then
               return (Phase => Validate, Verified => False);
            else
               return S;
            end if;

         when Validate =>
            case Ev is
               when Go =>
                  return (Phase => Apply, Verified => False);
               when Fail =>
                  return (Phase => Aborted, Verified => False);
               when Revert_Now =>
                  return (Phase => Revert, Verified => False);
               when others =>
                  return S;
            end case;

         when Apply =>
            case Ev is
               when Pass =>
                  return (Phase => Verify, Verified => False);
               when Fail | Revert_Now =>
                  return (Phase => Revert, Verified => False);
               when others =>
                  return S;
            end case;

         when Verify =>
            case Ev is
               when Pass =>
                  --  Verification succeeded; still no commit until the
                  --  operator (or the confirm window) confirms.
                  return (Phase => Verify, Verified => True);
               when Fail | Revert_Now =>
                  return (Phase => Revert, Verified => True);
               when Confirm =>
                  if S.Verified then
                     return (Phase => Commit, Verified => True);
                  else
                     --  Commit attempted before verification passed:
                     --  refused, box stays in Verify.
                     return (Phase => Verify, Verified => False);
                  end if;
               when others =>
                  return S;
            end case;

         when Commit | Revert | Aborted =>
            --  Terminal: the ladder never leaves a terminal phase.
            return S;
      end case;
   end Step;

   ---------------------
   -- Revert_Reachable --
   ---------------------

   function Revert_Reachable (S : Rung) return Boolean is
   begin
      --  Discharged by GNATprove unfolding Step: no test can do this.
      return Step (S, Revert_Now).Phase = Revert;
   end Revert_Reachable;

end Omnid.Ladder;
