with Omnid.Boundary.Public_Output;
package Omnid.Boundary.Logs with SPARK_Mode is
   type Read_Status is (Absent, Unreadable, Available);
   type Verdict is (Empty, Unreadable, Malformed, Accepted);
   function File_Policy (S : Read_Status) return Verdict is
     (case S is when Absent => Empty, when Unreadable => Unreadable, when Available => Accepted);
   type Severity is (Debug, Info, Note, Warn, Error, Crit, Unknown);
   function Level (S : String) return Severity is
     (if S = "debug" then Debug elsif S = "info" then Info elsif S = "note" then Note
      elsif S = "warn" then Warn elsif S = "err" then Error elsif S = "crit" then Crit else Unknown);
   function Passes (S : String; Minimum : Severity) return Boolean is
     (Level (S) /= Unknown and then Minimum /= Unknown and then Level (S) >= Minimum);
   function Timestamp (S : String) return Boolean is
     (S'Length = 20 and then S (S'First + 4) = '-' and then S (S'First + 7) = '-'
      and then S (S'First + 10) = 'T' and then S (S'First + 13) = ':' and then S (S'First + 16) = ':'
      and then S (S'Last) = 'Z' and then
      (for all I in S'Range => I in S'First + 4 | S'First + 7 | S'First + 10 | S'First + 13 | S'First + 16 | S'Last
         or else S (I) in '0' .. '9'));
   -- Complete/Public are supplied by the complete JSON parser and recursive
   -- public-data projection. No partial/torn record may set Complete.
   function Admit (Complete, Public_Data : Boolean; Tag, Message, Sev, Ts : String) return Verdict is
     (if not Complete or else not Public_Data or else not Public_Output.Event_Tag (Tag)
        or else Message'Length > 16 * 1024 or else not Public_Output.Printable (Message, Public_Output.Field)
        or else Level (Sev) = Unknown or else not Timestamp (Ts) then Malformed else Accepted);
end Omnid.Boundary.Logs;