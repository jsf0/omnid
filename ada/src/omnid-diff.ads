--  Omnid.Diff — the W4.6.1 port of src/diff.rs (the LCS-based
--  line diff behind `omnid diff` — candidate vs committed,
--  compared over the normalized TOML serialization so formatting
--  noise never shows as a change).
--
--  Recorded bound: the dynamic-programming table is a fixed
--  (Max_Lines+1)^2 array — inputs longer than Max_Lines lines are
--  rejected (recorded divergence; real configs are hundreds of
--  lines, the Rust side is unbounded).
with Ada.Strings.Unbounded;

package Omnid.Diff is

   Max_Lines : constant := 256;

   type Str_Result is record
      Ok      : Boolean;
      Changed : Boolean;
      Text    : Ada.Strings.Unbounded.Unbounded_String;
   end record;

   --  unified (diff.rs:7): "  - old" deletions and "  + new"
   --  additions in LCS order (the dp[i+1][j] >= dp[i][j+1]
   --  tie-break emits the DELETION first — ported exactly),
   --  "  (no changes)" when identical.  Ok = False when either
   --  input exceeds Max_Lines lines. Changed reports whether the walk
   --  found additions or deletions; it is false when Ok is false.
   function Unified (A, B : String) return Str_Result;

end Omnid.Diff;
