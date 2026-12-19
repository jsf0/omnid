--  Omnid.Diff — the W4.6.1 port of src/diff.rs (the LCS-based
--  line diff behind `omnid diff` — candidate vs committed,
--  compared over the normalized TOML serialization so formatting
--  noise never shows as a change).
--
--  Bound the LCS table independently of the size of a policy. Larger
--  inputs use a linear scan and one bounded replacement block.
with Ada.Strings.Unbounded;

package Omnid.Diff is

   Max_Lines : constant := 256;
   Max_Review_Bytes : constant := 2 * 1024 * 1024;

   type Str_Result is record
      Ok      : Boolean;
      Changed : Boolean;
      Text    : Ada.Strings.Unbounded.Unbounded_String;
   end record;

   --  unified (diff.rs:7): "  - old" deletions and "  + new"
   --  additions in LCS order (the dp[i+1][j] >= dp[i][j+1]
   --  tie-break emits the DELETION first — ported exactly),
   --  "  (no changes)" when identical. Ok = False if the large-policy
   --  block cannot fit; Text explains why. Changed reports whether the walk
   --  found additions or deletions; it is false when Ok is false.
   function Unified (A, B : String) return Str_Result;

end Omnid.Diff;
