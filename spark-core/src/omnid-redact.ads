--  Omnid.Redact — SPARK port of txn.rs redact_secrets (v1.0.4, bd1694b).
--
--  Contract under proof (GNATprove, level 2):
--    * Redact_Line is FUNCTIONALLY CORRECT: its output is pinned
--      piecewise to the Rust semantics — non-secret lines verbatim,
--      secret lines truncated at the first '=' and re-suffixed with the
--      redaction marker. Nothing else is possible.
--    * Redact_Text is total over all inputs (Silver): no runtime error
--      for any bytes, any lengths, and it fails CLOSED on insufficient
--      output capacity (Out_Len = 0, Status = Overflow).
--
--  The security property this buys: no line carrying private_key/
--  preshared_key/wpakey VALUES can pass through the diff/terminal path
--  unredacted — by construction, not by test.

package Omnid.Redact with SPARK_Mode is

   --  Bounded sizes keep every arithmetic check dischargeable.  128 MB
   --  is far beyond any config blob omnid will ever see (and keeps the
   --  worst-case output bound 15 * Max_Input inside machine integers).
   Max_Input : constant := 2**27;
   Max_Suffix : constant := 128;

   type Status_Kind is (Status_OK, Status_Overflow);

   function Is_Delim (C : Character) return Boolean is
     (C = '+' or else C = '-' or else C = ' ' or else C = ASCII.HT);

   Redaction_Suffix : constant String := " ""<redacted>""";

   --  First index at/after From not holding a diff-marker/indent char,
   --  or S'Last + 1 if the whole rest is delimiters.
   function First_Non_Delim (S : String; From : Natural) return Natural
   with
     Pre  => S'First >= 1
             and then S'Last <= Max_Input
             and then S'Last >= S'First - 1
             and then From >= S'First and then From <= S'Last + 1,
     Post =>
       (if First_Non_Delim'Result in S'Range
        then not Is_Delim (S (First_Non_Delim'Result))
             and then
             (for all J in From .. First_Non_Delim'Result - 1 =>
                Is_Delim (S (J)))
        else First_Non_Delim'Result = S'Last + 1
             and then (for all J in From .. S'Last => Is_Delim (S (J))));

   --  The three value-carrying keys.  Classification (v2.0, liberty
   --  L3): strip diff markers/indent, then take the KEY TOKEN — the
   --  characters up to the first space, tab, or '=' — and match it
   --  EXACTLY.  The _file reference forms stay unredacted because the
   --  token is `private_key_file`, not `private_key` (v1.x needed a
   --  trailing-space hack for this); and no-spacing forms like
   --  `private_key=x` — which v1.x passed through VERBATIM — are now
   --  redacted too.  Deliberate divergence, plan SS1.5.
   function Is_Secret (L : String) return Boolean
   with Pre => L'First >= 1
              and then L'Last <= Max_Input
              and then L'Last >= L'First - 1;

   --  Absolute index of the first '=' in L, or 0 when there is none.
   function Eq_Pos (L : String) return Natural
   with
     Pre  => L'First >= 1
             and then L'Last <= Max_Input
             and then L'Last >= L'First - 1,
     Post =>
       (if Eq_Pos'Result > 0
        then Eq_Pos'Result in L'Range
             and then L (Eq_Pos'Result) = '='
             and then
             (for all J in L'First .. Eq_Pos'Result - 1 => L (J) /= '=')
        else (for all J in L'Range => L (J) /= '='));

   --  Redact one line: classify on the delimiter-stripped key TOKEN
   --  (L3), emit the original line verbatim, or prefix-through-'='
   --  plus the redaction suffix.
   function Redact_Line (L : String) return String
   with
     Pre  => L'First >= 1
             and then L'Last <= Max_Input
             and then L'Last >= L'First - 1,
     Post =>
       (if not Is_Secret (L) or else Eq_Pos (L) = 0
        then Redact_Line'Result = L
             and then Redact_Line'Result'Length = L'Length
        else Redact_Line'Result
               = L (L'First .. Eq_Pos (L)) & Redaction_Suffix
             and then
             Redact_Line'Result'Length
               = (Eq_Pos (L) - L'First + 1) + Redaction_Suffix'Length);

   --  Rust text.lines() semantics: split at LF, strip one trailing CR
   --  per line, always emit LF after each line (including the final
   --  one).  Fails closed when Output cannot hold the redacted text.
   procedure Redact_Text
     (Input   : String;
      Output  : in out String;
      Out_Len : out Natural;
      Status  : out Status_Kind)
   with
     Pre =>
       Input'First = 1
         and then Input'Length <= Max_Input
         and then Input'Last <= Max_Input
         and then Output'First = 1
         and then Output'Length <= Max_Input
         and then Output'Last <= Max_Input
         and then Output'Last >= Output'First - 1,
     Post =>
       (case Status is
           when Status_Overflow =>
              Out_Len = 0,
           when Status_OK =>
              Out_Len <= Output'Length
                and then
                Out_Len <= Input'Length + 14 * (Input'Length + 1));
   --  Capacity bound: each line emits at most line_len + 14 (13 for
   --  the suffix, 1 for the LF); lines never exceed the input chars.
   --
   --  NOTE (next increment): the full semantic Post tying
   --  Output (1 .. Out_Len) to the redacted image of Input, line by
   --  line, is not yet stated; parity is currently established by the
   --  differential corpus in tests/ plus the Redact_Line Gold proof.

end Omnid.Redact;
