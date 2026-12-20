with Interfaces;
with Omnid.Boundary.Fields;
with Omnid.Boundary.Text;
package Omnid.Boundary.Commands with SPARK_Mode is
   subtype U64 is Interfaces.Unsigned_64;
   use type U64;
   type Verb is (Unknown, V_Commit, V_Confirm, V_Rollback, V_Check, V_Config, V_Diff, V_Status, V_History, V_Audit, V_Load, V_Secret_Set, V_Secret_Ls, V_Secret_Rm, V_Debug_Hash, V_Log);
   function Wire (V : Verb) return String is
     (case V is when Unknown => "", when V_Commit => "commit",
         when V_Confirm => "confirm",
         when V_Rollback => "rollback",
         when V_Check => "check",
         when V_Config => "config",
         when V_Diff => "diff",
         when V_Status => "status",
         when V_History => "history",
         when V_Audit => "audit",
         when V_Load => "load",
         when V_Secret_Set => "secret_set",
         when V_Secret_Ls => "secret_ls",
         when V_Secret_Rm => "secret_rm",
         when V_Debug_Hash => "debug_hash",
         when V_Log => "log");
   function Lookup (Name : String) return Verb with
     Post => (if Lookup'Result /= Unknown then Wire (Lookup'Result) = Name);
   type Field is (Timer, Count, Comment, Name, Content, Fix, Json, Minimum);
   type Presence is (Missing, Null_Value, Wrong, Good);
   type Shape is array (Field) of Presence;
   function Legal (Op : Verb; F : Field) return Boolean is
     (case Op is when V_Commit => F in Timer | Comment, when V_Rollback => F = Count,
       when V_Audit => F = Fix, when V_Log => F in Count | Json | Minimum,
       when V_Secret_Set => F in Name | Content, when V_Secret_Rm => F = Name,
       when V_Load => F = Content, when others => False);
   function Shape_Ok (Op : Verb; S : Shape; Extra : Boolean) return Boolean is
     (Op /= Unknown and then not Extra and then
      (for all F in Field => (if Legal (Op, F) then S (F) /= Wrong else S (F) = Missing)) and then
      (if Op in V_Load | V_Secret_Set then S (Content) = Good) and then
      (if Op in V_Secret_Set | V_Secret_Rm then S (Name) = Good));
   function Values_Ok (Op : Verb; N, C, M, Sev : String) return Boolean is
     ((if Op in V_Secret_Set | V_Secret_Rm then Fields.Allowed (Fields.Secret_Name, N)) and then
      (if Op = V_Secret_Set then C'Length in 1 .. 4096 and then Text.Valid_Utf8 (C)
         and then (for some Ch of C => Ch not in ' ' | ASCII.HT | ASCII.CR | ASCII.LF)) and then
      (if Op = V_Load then C'Length in 1 .. 2**20 and then Text.Valid_Utf8 (C)) and then
      (if Op = V_Commit then M'Length <= 4 * 2**20 and then Text.Valid_Utf8 (M)) and then
      (if Op = V_Log then Sev in "" | "debug" | "info" | "note" | "warn" | "err" | "crit"));
   type Plan is private;
   function Action (P : Plan) return Verb;
   function Has_Number (P : Plan) return Boolean;
   function Number (P : Plan) return U64;
   function Repair (P : Plan) return Boolean;
   function Raw_Log (P : Plan) return Boolean;
   function Admit (Op : Verb; S : Shape; Extra : Boolean; N, C, M, Sev : String;
                   Timer_N, Count_N : U64; Fix_Bit, Json_Bit : Boolean) return Plan with
     Post => Action (Admit'Result) = (if Shape_Ok (Op, S, Extra) and then Values_Ok (Op, N, C, M, Sev) then Op else Unknown)
       and then Repair (Admit'Result) = (Action (Admit'Result) = V_Audit and then S (Fix) = Good and then Fix_Bit)
       and then Raw_Log (Admit'Result) = (Action (Admit'Result) = V_Log and then S (Json) = Good and then Json_Bit)
       and then Has_Number (Admit'Result) = ((Action (Admit'Result) = V_Commit and then S (Timer) = Good) or else
                         (Action (Admit'Result) in V_Log | V_Rollback and then S (Count) = Good))
       and then Number (Admit'Result) = (if not Has_Number (Admit'Result) then 0 elsif Op = V_Commit then Timer_N else Count_N);
private
   type Plan is record V : Verb := Unknown; Has_N, F, J : Boolean := False; Num : U64 := 0; end record;
   function Action (P : Plan) return Verb is (P.V);
   function Has_Number (P : Plan) return Boolean is (P.Has_N);
   function Number (P : Plan) return U64 is (P.Num);
   function Repair (P : Plan) return Boolean is (P.F);
   function Raw_Log (P : Plan) return Boolean is (P.J);
end Omnid.Boundary.Commands;
