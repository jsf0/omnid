with Omnid.Boundary.Public_Output;
with Omnid.Boundary.Text;
with Omnid.Boundary.Fields;
package Omnid.Boundary.Public_Values with SPARK_Mode is
   function Txn_Id (S : String) return Boolean is
     (S'Length = 13 and then S (S'First) = 't'
      and then (for all I in S'First + 1 .. S'Last => S (I) in '0' .. '9' | 'a' .. 'f'));
   function Hash (S : String) return Boolean is
     (S'Length = 64 and then (for all C of S => C in '0' .. '9' | 'a' .. 'f'));
   function Comment (S : String) return Boolean is
     (S'Length <= 4096 and then Text.Valid_Utf8 (S));
   function Value (F : Public_Output.Field_Id; S : String) return Boolean is
     (case F is
        when Public_Output.F_txn_id => Txn_Id (S),
        when Public_Output.F_state_hash | Public_Output.F_live_sha | Public_Output.F_recorded_sha
           | Public_Output.F_candidate_sha256 | Public_Output.F_committed_sha256 => Hash (S),
        when Public_Output.F_committed_comment => Comment (S),
        when Public_Output.F_history_status => S = "present" or else S = "absent" or else S = "unreadable",
        when Public_Output.F_name | Public_Output.F_removed => Fields.Allowed (Fields.Secret_Name, S),
        when Public_Output.F_preimage | Public_Output.F_candidate | Public_Output.F_committed
           | Public_Output.F_detail | Public_Output.F_hint =>
           Public_Output.Printable (S, Public_Output.Report),
        when others => S'Length <= 4096 and then Public_Output.Printable (S, Public_Output.Field));
end Omnid.Boundary.Public_Values;
