with Omnid.Boundary.Commands; with Omnid.Boundary.Text;
package Omnid.Boundary.Public_Output with SPARK_Mode is
   use Commands;
   Max_Report : constant := 16 * 2**20;
   type Destination is (Field, Report);
   function Printable (S : String; Dest : Destination) return Boolean is
     (S'Length <= Max_Report and then Text.Valid_Utf8 (S) and then
      (for all I in S'Range => (Character'Pos (S (I)) >= 32 or else (Dest = Report and then S (I) in ASCII.LF | ASCII.HT))
       and then S (I) /= ASCII.DEL and then not (S (I) = Character'Val (16#C2#) and then I < S'Last
         and then Character'Pos (S (I + 1)) in 16#80# .. 16#9F#)));
   function Event_Tag (S : String) return Boolean is
     (S'Length in 1 .. 64 and then S (S'First) in 'A' .. 'Z' and then
        (for all C of S => C in 'A' .. 'Z' | '0' .. '9' | '_'));
   function Lower (C : Character) return Character is
     (if C in 'A' .. 'Z' then Character'Val (Character'Pos (C) + 32) elsif C = '-' then '_' else C);
   function Same_Key (Left, Right : String) return Boolean is
     (Left'Length = Right'Length and then (for all I in Left'Range => Lower (Left (I)) = Right (Right'First + (I - Left'First))));
   function Public_Key (S : String) return Boolean is
     (S'Length in 1 .. 128 and then Printable (S, Field) and then not
       (Same_Key (S, "content") or else Same_Key (S, "password") or else Same_Key (S, "token") or else
        Same_Key (S, "secret") or else Same_Key (S, "private_key") or else Same_Key (S, "preshared_key") or else
        Same_Key (S, "psk") or else Same_Key (S, "wpakey") or else Same_Key (S, "native_config")));
   type Outcome is (Ok, Error, Deny, Reject);
   function Valid_Frame (O : Outcome; Code : Natural; Outp, Err : String) return Boolean is
     ((case O is when Ok => Code = 0, when Error => Code in 1 .. 4,
                when Deny => Code = 1, when Reject => Code = 2)
      and then Printable (Outp, Report) and then Printable (Err, Report)
      and then Outp'Length <= Max_Report - Err'Length);
   type Atom is (Missing, Null_Kind, Bit, UInt, Str, Arr, Obj, Other_Kind);
   type Field_Id is (F_adapters, F_bgpd_drift, F_bytes, F_candidate, F_candidate_differs, F_candidate_sha256, F_candidate_valid, F_changed, F_committed, F_committed_comment, F_committed_sha256, F_confirm_deadline, F_confirm_secs, F_confirmed, F_detail, F_dhcpd_drift, F_differs_from_committed, F_entries, F_file_drift, F_fixed, F_hint, F_history_len, F_history_status, F_iface_drift, F_iked_drift, F_lines, F_live_sha, F_loaded, F_name, F_ok, F_operation, F_pending, F_pf_enabled, F_preimage, F_recorded_sha, F_removed, F_resolver_drift, F_revert, F_revert_verified, F_rolled_back, F_rolled_back_to_seq, F_route_drift, F_running_drift, F_secrets, F_seq, F_stage, F_state_hash, F_state_matches_live, F_sysctl_drift, F_txn_id, F_unbound_drift, F_was_deadline, F_wg_drift);
   type Shape is array (Field_Id) of Atom;
   function Key (F : Field_Id) return String is (case F is
      when F_adapters => "adapters",
      when F_bgpd_drift => "bgpd_drift",
      when F_bytes => "bytes",
      when F_candidate => "candidate",
      when F_candidate_differs => "candidate_differs",
      when F_candidate_sha256 => "candidate_sha256",
      when F_candidate_valid => "candidate_valid",
      when F_changed => "changed",
      when F_committed => "committed",
      when F_committed_comment => "committed_comment",
      when F_committed_sha256 => "committed_sha256",
      when F_confirm_deadline => "confirm_deadline",
      when F_confirm_secs => "confirm_secs",
      when F_confirmed => "confirmed",
      when F_detail => "detail",
      when F_dhcpd_drift => "dhcpd_drift",
      when F_differs_from_committed => "differs_from_committed",
      when F_entries => "entries",
      when F_file_drift => "file_drift",
      when F_fixed => "fixed",
      when F_hint => "hint",
      when F_history_len => "history_len",
      when F_history_status => "history_status",
      when F_iface_drift => "iface_drift",
      when F_iked_drift => "iked_drift",
      when F_lines => "lines",
      when F_live_sha => "live_sha",
      when F_loaded => "loaded",
      when F_name => "name",
      when F_ok => "ok",
      when F_operation => "operation",
      when F_pending => "pending",
      when F_pf_enabled => "pf_enabled",
      when F_preimage => "preimage",
      when F_recorded_sha => "recorded_sha",
      when F_removed => "removed",
      when F_resolver_drift => "resolver_drift",
      when F_revert => "revert",
      when F_revert_verified => "revert_verified",
      when F_rolled_back => "rolled_back",
      when F_rolled_back_to_seq => "rolled_back_to_seq",
      when F_route_drift => "route_drift",
      when F_running_drift => "running_drift",
      when F_secrets => "secrets",
      when F_seq => "seq",
      when F_stage => "stage",
      when F_state_hash => "state_hash",
      when F_state_matches_live => "state_matches_live",
      when F_sysctl_drift => "sysctl_drift",
      when F_txn_id => "txn_id",
      when F_unbound_drift => "unbound_drift",
      when F_was_deadline => "was_deadline",
      when F_wg_drift => "wg_drift");
   function Drift (F : Field_Id) return Boolean is (F in F_bgpd_drift | F_dhcpd_drift | F_file_drift | F_iface_drift | F_iked_drift | F_resolver_drift | F_route_drift | F_running_drift | F_sysctl_drift | F_unbound_drift | F_wg_drift);
   function Legal (V : Verb; F : Field_Id; T : Atom; Success : Boolean) return Boolean is
     (if T = Missing then True elsif F = F_Ok then T = Bit
      elsif not Success then (F in F_Stage | F_Detail and then T = Str) or else (F = F_Revert and then T = Obj)
      else (case V is when Unknown => False,
         when V_Commit =>
            (F in F_txn_id | F_state_hash and then T in Str) or else
            (F in F_seq | F_confirm_secs | F_confirm_deadline and then T in UInt) or else
            (F in F_committed and then T in Bit),
         when V_Confirm =>
            (F in F_confirmed | F_operation and then T in Str) or else
            (F in F_was_deadline and then T in UInt),
         when V_Check =>
            (F in F_candidate_valid | F_differs_from_committed and then T in Bit),
         when V_Rollback =>
            (F in F_rolled_back | F_seq | F_rolled_back_to_seq and then T in UInt) or else
            (F in F_revert_verified and then T in Bit) or else
            (F in F_txn_id | F_state_hash and then T in Str),
         when V_Load =>
            (F in F_loaded and then T in Bit) or else
            (F in F_hint and then T in Str),
         when V_Diff =>
            (F in F_changed and then T in Bit) or else
            (F in F_detail and then T in Str),
         when V_Config =>
            (F in F_committed | F_candidate and then T in Str),
         when V_History =>
            (F in F_entries and then T in Arr),
         when V_Log =>
            (F in F_lines and then T in Arr),
         when V_Debug_Hash =>
            (F in F_live_sha | F_preimage and then T in Str) or else
            (F in F_recorded_sha and then T in Str | Null_Kind),
         when V_Secret_Ls =>
            (F in F_secrets and then T in Arr),
         when V_Secret_Rm =>
            (F in F_removed | F_operation and then T in Str),
         when V_Secret_Set =>
            (F in F_name | F_operation and then T in Str) or else
            (F in F_bytes and then T in UInt),
         when V_Status =>
            (F in F_pf_enabled and then T in Bit | Null_Kind) or else
            (F in F_committed_sha256 | F_committed_comment | F_candidate_sha256 and then T in Str | Null_Kind) or else
            (F in F_history_len and then T in UInt | Null_Kind) or else
            (F in F_history_status and then T in Str) or else
            (F in F_candidate_differs | F_state_matches_live | F_iface_drift | F_wg_drift | F_route_drift | F_sysctl_drift | F_dhcpd_drift | F_unbound_drift | F_bgpd_drift | F_iked_drift | F_resolver_drift and then T in Bit) or else
            (F in F_pending and then T in Obj | Null_Kind),
         when V_Audit =>
            (F in F_file_drift | F_running_drift | F_iface_drift | F_wg_drift | F_route_drift | F_sysctl_drift | F_dhcpd_drift | F_unbound_drift | F_bgpd_drift | F_iked_drift | F_resolver_drift and then T in Bit) or else
            (F in F_adapters and then T in Obj) or else
            (F in F_fixed and then T in Bit | Obj)));
   function Admits (V : Verb; S : Shape; Success, Extra : Boolean) return Boolean is
     (not Extra and then S (F_Ok) = Bit and then (for all F in Field_Id => Legal (V, F, S (F), Success)) and then
       (if not Success then S (F_Stage) = Str and then S (F_Detail) = Str
        else (case V is when Unknown => False,
          when V_Commit => (S (F_Txn_Id) /= Missing and then S (F_State_Hash) /= Missing) or else S (F_Committed) = Bit,
          when V_Confirm => S (F_Confirmed) = Str or else S (F_Operation) = Str,
          when V_Rollback => S (F_Revert_Verified) = Bit or else S (F_Rolled_Back) = UInt,
          when V_Check => S (F_Candidate_Valid) = Bit,
          when V_Load => S (F_Loaded) = Bit or else S (F_Hint) = Str,
          when V_Config => S (F_Candidate) = Str and then S (F_Committed) = Str,
          when V_Diff => S (F_Detail) = Str,
          when V_History => S (F_Entries) = Arr,
          when V_Log => S (F_Lines) = Arr,
          when V_Status => S (F_State_Matches_Live) = Bit and then S (F_Candidate_Differs) = Bit and then
             S (F_History_Status) = Str and then S (F_History_Len) in UInt | Null_Kind,
          when V_Audit => S (F_Adapters) = Obj and then (for some I in Field_Id => Drift (I) and then S (I) = Bit),
          when V_Debug_Hash => S (F_Live_Sha) = Str and then S (F_Preimage) = Str,
          when V_Secret_Ls => S (F_Secrets) = Arr,
          when V_Secret_Set => (S (F_Name) = Str and then S (F_Bytes) = UInt) or else S (F_Operation) = Str,
          when V_Secret_Rm => S (F_Removed) = Str or else S (F_Operation) = Str)));
end Omnid.Boundary.Public_Output;
