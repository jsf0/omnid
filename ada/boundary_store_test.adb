-- Run only on an explicitly supplied, newly created private store root.
with Ada.Command_Line; with Ada.Directories; with Ada.Text_IO;
with Ada.Strings.Unbounded; use Ada.Strings.Unbounded;
with Omnid.Store; with Omnid.Sys; with Omnid.Txn; with Omnid.Registry;
with Omnid.Jsonx; with Omnid.Proto;
procedure Boundary_Store_Test is
   package S renames Omnid.Store; package J renames Omnid.Jsonx;
   package US renames Ada.Strings.Unbounded;
   function "+" (S : String) return US.Unbounded_String renames US.To_Unbounded_String;
   use type Omnid.Sys.Read_Kind; use type Omnid.Proto.Field_Kind;
   P : constant S.Store_T := S.At_Root (Ada.Command_Line.Argument (1));
   Invalid : constant String := "[incomplete";
   Valid : constant String := "[firewall]" & ASCII.LF & "rules = [""pass out""]" & ASCII.LF;
   Other_Valid : constant String := "[firewall]" & ASCII.LF & "rules = [""pass in""]" & ASCII.LF;
   Ops : constant Omnid.Registry.Ops_Bundle := (others => <>);
   procedure Require (Test : Boolean; Msg : String) is
   begin if not Test then raise Program_Error with Msg; end if; end Require;
begin
   Require (not Ada.Directories.Exists (To_String (P.Committed)), "expected fresh private root");
   S.Ensure (P);
   Require (S.Write_Candidate (P, Valid).Ok and then S.Write_Committed (P, Invalid).Ok, "fixture");
   declare R : J.Json_Value := Omnid.Txn.Commit (P, Ops, False, 0, "fixture");
           Stage : constant Omnid.Proto.String_Field := Omnid.Proto.Get_String (R, "stage");
   begin
      Require (Stage.Kind = Omnid.Proto.Field_Ok and then To_String (Stage.Value) = "store",
               "corrupt baseline reached deploy or recovery");
      J.Free_Json (R);
   end;
   Require (To_String (S.Read_Committed (P).Content) = Invalid, "previous bytes changed");
   Ada.Directories.Delete_File (To_String (P.Committed));
   Require (S.Publish (P, Invalid).Ok, "seed invalid legacy canonical");
   Require (not S.Migrate (P) and then S.Read_Committed (P).Kind = Omnid.Sys.Read_Absent,
            "invalid legacy file became committed");
   Require (S.Publish (P, Valid).Ok and then S.Migrate (P)
            and then To_String (S.Read_Committed (P).Content) = Valid, "valid migration changed bytes");
   declare
      Digest : constant Omnid.Sys.Hash_Result := Omnid.Sys.Sha256_Hex (Valid);
      Hist_Item : constant S.Hist_Entry_T :=
        (Seq => 1, Ts => 0, Txn_Id => +"t000000000001", Comment => +"fixture",
         File => +"1.conf", Sha256 => +Digest.Hex);
   begin
      Require (S.Append_History (P, Hist_Item, Valid).Ok, "seed historical blob");
      Require (Omnid.Sys.Atomic_Write (To_String (P.Hist_Dir) & "/1.conf", Other_Valid, 8#600#).Ok,
               "substitute a valid but unrecorded blob");
      declare R : J.Json_Value := Omnid.Txn.Rollback (P, Ops, True, 0);
              Stage : constant Omnid.Proto.String_Field := Omnid.Proto.Get_String (R, "stage");
      begin
         Require (Stage.Kind = Omnid.Proto.Field_Ok and then To_String (Stage.Value) = "store",
                  "digest-mismatched historical blob reached deployment");
         J.Free_Json (R);
      end;
   end;
   Require (Omnid.Sys.Atomic_Write (To_String (P.Pending_Path),
     "{""txn_id"":""\uZZZZ"",""deadline"":99,""prev_state_hash"":""h"",""prev_blob"":""b"",""ts"":1}",
     8#600#).Ok, "malformed Unicode pending fixture");
   declare R : constant S.Pending_Result := S.Read_Pending (P); begin
      Require (not R.Ok, "malformed Unicode escape raised instead of returning a parse error");
   end;
   Ada.Text_IO.Put_Line ("PASS committed baseline rejection, exact legacy migration, and historical blob identity");
end Boundary_Store_Test;
