with Omnid.Proto;
with Omnid.Boundary.Fields;
package body Omnid.Operator_Wire is
   package P renames Omnid.Proto;
   package J renames Omnid.Jsonx;
   use type J.Json_Kind;
   use type B.Presence;
   function U (S : String) return US.Unbounded_String renames US.To_Unbounded_String;
   function T (S : US.Unbounded_String) return String renames US.To_String;
   function Mark (K : P.Field_Kind) return B.Presence is
     (case K is when P.Field_Ok => B.Good, when P.Field_Wrong => B.Wrong,
                when P.Field_Null => B.Null_Value, when P.Field_Missing => B.Missing);
   function Decode (V : J.Json_Value) return Command is
      Op : constant P.String_Field := P.Get_String (V, "op");
      K : constant B.Verb := B.Lookup (T (Op.Value));
      N : constant P.String_Field := P.Get_String (V, "name");
      C : constant P.String_Field := P.Get_String (V, "content");
      M : constant P.String_Field := P.Get_String (V, "comment");
      Sev : constant P.String_Field := P.Get_String (V, "min_sev");
      Timer : constant P.U64_Field := P.Get_U64 (V, "confirm_secs");
      Count : constant P.U64_Field := P.Get_U64 (V, "n");
      Fix : constant P.Bool_Field := P.Get_Bool (V, "fix");
      Raw : constant P.Bool_Field := P.Get_Bool (V, "json");
      Extra : Boolean := False;
      Q : Command;
   begin
      if V.Kind = J.J_Obj then
         for Pos in V.O.Iterate loop
            if J.Json_Object_Maps.Key (Pos) not in "op" | "name" | "content" | "comment" | "min_sev" |
               "confirm_secs" | "n" | "fix" | "json" then Extra := True; exit; end if;
         end loop;
      end if;
      Q.Marks := (B.Timer => Mark (Timer.Kind), B.Count => Mark (Count.Kind), B.Name => Mark (N.Kind),
         B.Content => Mark (C.Kind), B.Comment => Mark (M.Kind), B.Minimum => Mark (Sev.Kind),
         B.Fix => Mark (Fix.Kind), B.Json => Mark (Raw.Kind));
      Q.P := B.Admit (K, Q.Marks, Extra, T (N.Value), T (C.Value), T (M.Value), T (Sev.Value),
                      Timer.Value, Count.Value, Fix.Value, Raw.Value);
      if Accepted (Q) then
         Q.N := N.Value; Q.C := C.Value; Q.M := M.Value; Q.Sev := Sev.Value;
      elsif K = B.Unknown then Q.Stage := U ("dispatch"); Q.Detail := U ("unknown op " & J.Jstr (T (Op.Value)));
      elsif K = B.V_Commit and then Q.Marks (B.Timer) = B.Wrong then
         Q.Stage := U ("confirm"); Q.Detail := U ("confirm_secs must be a non-negative integer (seconds)");
      elsif K = B.V_Rollback and then Q.Marks (B.Count) = B.Wrong then
         Q.Stage := U ("rollback"); Q.Detail := U ("n must be a non-negative integer (commits to revert)");
      elsif K in B.V_Secret_Set | B.V_Secret_Rm and then not Boundary.Fields.Allowed (Boundary.Fields.Secret_Name, T (N.Value)) then
         Q.Stage := U ("secret"); Q.Detail := U ("invalid secret name");
      elsif K = B.V_Secret_Set and then US.Length (C.Value) > 4096 then
         Q.Stage := U ("secret"); Q.Detail := U ("secret too large (max 4096 bytes)");
      elsif K = B.V_Secret_Set and then P.Trim (T (C.Value))'Length = 0 then
         Q.Stage := U ("secret"); Q.Detail := U ("refusing to store an empty secret");
      elsif K = B.V_Load and then US.Length (C.Value) = 0 then
         Q.Stage := U ("load"); Q.Detail := U ("no config content provided");
      elsif K = B.V_Load and then US.Length (C.Value) > 2**20 then
         Q.Stage := U ("load"); Q.Detail := U ("config exceeds the 1 MiB blob identity bound");
      else Q.Stage := U ("protocol"); Q.Detail := U ("invalid fields for " & B.Wire (K)); end if;
      return Q;
   end Decode;
   function Failure (Q : Command) return J.Json_Value is
      V : J.Json_Value := J.Jobjv;
   begin
      J.Set (V, "ok", J.Jboolv (False)); J.Set (V, "stage", J.Jstrv (T (Q.Stage)));
      J.Set (V, "detail", J.Jstrv (T (Q.Detail))); return V;
   end Failure;
   function Encode (Q : Command) return J.Json_Value is
      V : J.Json_Value := J.Jobjv;
   begin
      if not Accepted (Q) then raise Constraint_Error with "cannot encode refused command"; end if;
      J.Set (V, "op", J.Jstrv (B.Wire (B.Action (Q.P))));
      if Q.Marks (B.Timer) = B.Good then J.Set (V, "confirm_secs", J.Jintv (B.Number (Q.P))); end if;
      if Q.Marks (B.Count) = B.Good then J.Set (V, "n", J.Jintv (B.Number (Q.P))); end if;
      if Q.Marks (B.Fix) = B.Good then J.Set (V, "fix", J.Jboolv (B.Repair (Q.P))); end if;
      if Q.Marks (B.Json) = B.Good then J.Set (V, "json", J.Jboolv (B.Raw_Log (Q.P))); end if;
      if Q.Marks (B.Comment) = B.Good then J.Set (V, "comment", J.Jstrv (Comment (Q))); end if;
      if Q.Marks (B.Content) = B.Good then J.Set (V, "content", J.Jstrv (Content (Q))); end if;
      if Q.Marks (B.Name) = B.Good then J.Set (V, "name", J.Jstrv (Name (Q))); end if;
      if Q.Marks (B.Minimum) = B.Good then J.Set (V, "min_sev", J.Jstrv (Severity (Q))); end if;
      return V;
   end Encode;
end Omnid.Operator_Wire;
