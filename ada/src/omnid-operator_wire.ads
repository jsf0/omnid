with Ada.Strings.Unbounded;
with Omnid.Boundary.Commands;
with Omnid.Jsonx;
package Omnid.Operator_Wire is
   package B renames Omnid.Boundary.Commands;
   package US renames Ada.Strings.Unbounded;
   type Command (<>) is private;
   function Decode (V : Jsonx.Json_Value) return Command;
   function Accepted (Q : Command) return Boolean;
   function Plan (Q : Command) return B.Plan;
   function Name (Q : Command) return String;
   function Content (Q : Command) return String;
   function Comment (Q : Command) return String;
   function Severity (Q : Command) return String;
   function Failure (Q : Command) return Jsonx.Json_Value with Pre => not Accepted (Q);
   function Encode (Q : Command) return Jsonx.Json_Value with Pre => Accepted (Q);
private
   type Command is record
      P : B.Plan;
      Marks : B.Shape := (others => B.Missing);
      N, C, M, Sev, Stage, Detail : US.Unbounded_String;
   end record;
   use type B.Verb;
   function Accepted (Q : Command) return Boolean is (B.Action (Q.P) /= B.Unknown);
   function Plan (Q : Command) return B.Plan is (Q.P);
   function Name (Q : Command) return String is (US.To_String (Q.N));
   function Content (Q : Command) return String is (US.To_String (Q.C));
   function Comment (Q : Command) return String is (US.To_String (Q.M));
   function Severity (Q : Command) return String is (US.To_String (Q.Sev));
end Omnid.Operator_Wire;
