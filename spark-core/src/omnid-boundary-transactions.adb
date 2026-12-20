with Omnid.History;
package body Omnid.Boundary.Transactions with SPARK_Mode is
   use type Ladder.Phase;
   function Index_Of (Len, N : U64) return Index_Result is
   begin
      if Len > Max_History then return (Ok => False); end if;
      declare I : constant History.Rollback_Result := History.Rollback_Index
                (History.Entry_Count (Len), History.Seq (N)); begin
         if not I.Ok then return (Ok => False); end if;
         return (True, I.Target_Index + 1);
      end;
   end Index_Of;
   function Start (Id, Blob : String) return Run is
   begin
      if not Valid_Txn (Id) or else not Digest (Blob) then
         return ((Ladder.Aborted, False), (others => ' '), (others => ' '));
      end if;
      return (Ladder.Step ((Ladder.Idle, False), Ladder.Go), Id, Blob);
   end Start;
   procedure Validated (R : in out Run; Ok : Boolean) is
   begin
      R.S := (if Ok and then Phase (R) = Need_Validation then Ladder.Step (R.S, Ladder.Go)
              else (Ladder.Aborted, False));
   end Validated;
   procedure Applied (R : in out Run; Ok : Boolean) is
   begin
      R.S := (if Ok and then Phase (R) = Need_Apply then Ladder.Step (R.S, Ladder.Pass)
              else (Ladder.Aborted, False));
   end Applied;
   procedure Verified (R : in out Run; Ok : Boolean) is
   begin
      R.S := (if Ok and then Phase (R) = Need_Verify then Ladder.Step (R.S, Ladder.Pass)
              else (Ladder.Aborted, False));
   end Verified;
   function Publish (R : Run; Live : String; Expect : Boolean; Expected : String) return Permission is
   begin
      if Phase (R) /= May_Publish or else not Digest (Live) or else (Expect and then Live /= Expected)
        or else Ladder.Step (R.S, Ladder.Confirm).Phase /= Ladder.Commit then return (Ok => False); end if;
      return (True, (R.Id, R.Blob, Live));
   end Publish;
end Omnid.Boundary.Transactions;
