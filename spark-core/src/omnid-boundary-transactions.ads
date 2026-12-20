with Interfaces;
private with Omnid.Ladder;
package Omnid.Boundary.Transactions with SPARK_Mode is
   subtype U64 is Interfaces.Unsigned_64;
   use type U64;
   Max_History : constant := 2**27;
   type Index_Result (Ok : Boolean) is record
      case Ok is when True => Item : Positive; when False => null; end case;
   end record;
   function Index_Of (Len, N : U64) return Index_Result with
     Post => Index_Of'Result.Ok = (Len <= Max_History and then N < Len) and then
             (if Index_Of'Result.Ok then U64 (Index_Of'Result.Item) = Len - N);
   type Stage is (Need_Validation, Need_Apply, Need_Verify, May_Publish, Dead);
   type Run (<>) is private;
   function Phase (R : Run) return Stage;
   function Run_Id (R : Run) return String;
   function Candidate_Id (R : Run) return String;
   function Hex (C : Character) return Boolean is (C in '0' .. '9' | 'a' .. 'f');
   function Valid_Txn (S : String) return Boolean is
     (S'Length = 13 and then S (S'First) = 't' and then
        (for all I in S'Range => I = S'First or else Hex (S (I))));
   function Digest (S : String) return Boolean is (S'Length = 64 and then (for all C of S => Hex (C)));
   function Start (Id, Blob : String) return Run with
     Post => (if Valid_Txn (Id) and then Digest (Blob) then Phase (Start'Result) = Need_Validation
                 and then Run_Id (Start'Result) = Id and then Candidate_Id (Start'Result) = Blob
              else Phase (Start'Result) = Dead);
   procedure Validated (R : in out Run; Ok : Boolean) with
     Post => Phase (R) = (if Ok and then Phase (R'Old) = Need_Validation then Need_Apply else Dead)
             and then Run_Id (R) = Run_Id (R'Old) and then Candidate_Id (R) = Candidate_Id (R'Old);
   procedure Applied (R : in out Run; Ok : Boolean) with
     Post => Phase (R) = (if Ok and then Phase (R'Old) = Need_Apply then Need_Verify else Dead)
             and then Run_Id (R) = Run_Id (R'Old) and then Candidate_Id (R) = Candidate_Id (R'Old);
   procedure Verified (R : in out Run; Ok : Boolean) with
     Post => Phase (R) = (if Ok and then Phase (R'Old) = Need_Verify then May_Publish else Dead)
             and then Run_Id (R) = Run_Id (R'Old) and then Candidate_Id (R) = Candidate_Id (R'Old);
   type Ticket (<>) is private;
   type Permission (<>) is private;
   function Permitted (D : Permission) return Boolean;
   function Value (D : Permission) return Ticket with Pre => Permitted (D);
   function Transaction_Id (T : Ticket) return String;
   function Blob_Id (T : Ticket) return String;
   function Live_Id (T : Ticket) return String;
   function Publish (R : Run; Live : String; Expect : Boolean; Expected : String) return Permission with
     Post => Permitted (Publish'Result) = (Phase (R) = May_Publish and then Digest (Live)
       and then (not Expect or else Live = Expected)) and then
       (if Permitted (Publish'Result) then Transaction_Id (Value (Publish'Result)) = Run_Id (R)
         and then Blob_Id (Value (Publish'Result)) = Candidate_Id (R) and then Live_Id (Value (Publish'Result)) = Live);
private
   type Run is record S : Ladder.Rung; Id : String (1 .. 13); Blob : String (1 .. 64); end record;
   function Phase (R : Run) return Stage is
     (case R.S.Phase is when Ladder.Validate => Need_Validation, when Ladder.Apply => Need_Apply,
        when Ladder.Verify => (if R.S.Verified then May_Publish else Need_Verify), when others => Dead);
   function Run_Id (R : Run) return String is (R.Id);
   function Candidate_Id (R : Run) return String is (R.Blob);
   type Ticket is record Id : String (1 .. 13); Blob, Live : String (1 .. 64); end record;
   type Permission (Ok : Boolean) is record
      case Ok is when True => T : Ticket; when False => null; end case;
   end record;
   function Permitted (D : Permission) return Boolean is (D.Ok);
   function Value (D : Permission) return Ticket is (D.T);
   function Transaction_Id (T : Ticket) return String is (T.Id);
   function Blob_Id (T : Ticket) return String is (T.Blob);
   function Live_Id (T : Ticket) return String is (T.Live);
end Omnid.Boundary.Transactions;
