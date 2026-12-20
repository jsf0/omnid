with Omnid.Redact;
package Omnid.Boundary.Disclosure with SPARK_Mode is
   Max_Line : constant := 2 * 2**20;
   Max_Index : constant := Omnid.Redact.Max_Input;
   Extra : constant := Omnid.Redact.Redaction_Suffix'Length;
   function Supported (Line : String) return Boolean is
     (Line'First >= 1 and then Line'Last <= Max_Index and then Line'Last >= Line'First - 1
      and then Line'Length <= Max_Line);
   --  Only the reported prefix may be published. Failure emits zero bytes;
   --  a successful prefix is exactly the existing proved public projection.
   function Is_Masked (S : String) return Boolean is
     (Omnid.Redact.Eq_Pos (S) /= 0 and then Omnid.Redact.Is_Secret (S)) with Ghost, Pre => Supported (S);
   function Keep (S : String) return Natural is
     (if Is_Masked (S) then Omnid.Redact.Eq_Pos (S) - S'First + 1 else S'Length)
     with Ghost, Pre => Supported (S);
   --  State extensional equality as exact disjoint slices rather than
   --  constructing a document-sized concatenation on the task stack.
   procedure Emit_Line (Line : String; Output : in out String; Last : out Natural; Ok : out Boolean)
   with Post => Ok = (Supported (Line) and then Output'First = 1 and then
                         Keep (Line) + (if Is_Masked (Line) then Extra else 0) <= Output'Length)
     and then (if Ok then Last <= Output'Length and then
                 (if Is_Masked (Line) then Last = Keep (Line) + Extra
                   and then Output (1 .. Keep (Line)) = Line (Line'First .. Omnid.Redact.Eq_Pos (Line))
                   and then Output (Keep (Line) + 1 .. Last) = Omnid.Redact.Redaction_Suffix
                  else Last = Line'Length and then Output (1 .. Last) = Line)
               else Last = 0);
end Omnid.Boundary.Disclosure;
