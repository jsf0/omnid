with Ada.Command_Line;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Omnid.Jsonx;

procedure Audit_Fix_Json_Test is
   package US renames Ada.Strings.Unbounded;
   package J renames Omnid.Jsonx;
   use type J.Json_Kind;

   Failures : Natural := 0;

   E_Acute : constant String :=
     (1 => Character'Val (16#C3#), 2 => Character'Val (16#A9#));
   Euro : constant String :=
     (1 => Character'Val (16#E2#), 2 => Character'Val (16#82#),
      3 => Character'Val (16#AC#));
   Emoji : constant String :=
     (1 => Character'Val (16#F0#), 2 => Character'Val (16#9F#),
      3 => Character'Val (16#98#), 4 => Character'Val (16#80#));

   function Quoted (Text : String) return String is
     ("""" & Text & """");

   procedure Check (Condition : Boolean; Name : String) is
   begin
      if Condition then
         Ada.Text_IO.Put_Line ("PASS " & Name);
      else
         Ada.Text_IO.Put_Line ("FAIL " & Name);
         Failures := Failures + 1;
      end if;
   end Check;

   procedure String_Case
     (Json : String; Expected : String; Want_Ok : Boolean; Name : String)
   is
      R : constant J.Parse_Result := J.Parse_Ok (Json);
   begin
      if not R.Ok then
         Check (not Want_Ok, Name);
      elsif Want_Ok then
         declare
            V : J.Json_Value := R.Value;
         begin
            Check (V.Kind = J.J_Str and then US.To_String (V.S) = Expected,
                   Name);
            J.Free_Json (V);
         end;
      else
         declare
            V : J.Json_Value := R.Value;
         begin
            Check (False, Name);
            J.Free_Json (V);
         end;
      end if;
   end String_Case;

begin
   --  Positive control and the original cursor regressions.
   String_Case (Quoted ("plain"), "plain", True,
                "json-plain-string");
   String_Case (Quoted ("\u0041"), "A", True,
                "json-unicode-escape-only");
   String_Case (Quoted ("\u0041x"), "Ax", True,
                "json-unicode-escape-followed-by-x");
   String_Case (Quoted ("x\u0041y"), "xAy", True,
                "json-unicode-escape-between-characters");
   String_Case (Quoted ("\u00e9"), E_Acute, True,
                "json-unicode-two-byte-utf8");
   String_Case (Quoted ("\u20ac"), Euro, True,
                "json-unicode-three-byte-utf8");
   String_Case (Quoted ("\u007f"), (1 => Character'Val (16#7F#)), True,
                "json-unicode-ascii-boundary");
   String_Case (Quoted ("\u0080"),
                (1 => Character'Val (16#C2#),
                 2 => Character'Val (16#80#)), True,
                "json-unicode-two-byte-lower-boundary");
   String_Case (Quoted ("\u07ff"),
                (1 => Character'Val (16#DF#),
                 2 => Character'Val (16#BF#)), True,
                "json-unicode-two-byte-upper-boundary");
   String_Case (Quoted ("\u0800"),
                (1 => Character'Val (16#E0#),
                 2 => Character'Val (16#A0#),
                 3 => Character'Val (16#80#)), True,
                "json-unicode-three-byte-lower-boundary");
   String_Case (Quoted ("\uffff"),
                (1 => Character'Val (16#EF#),
                 2 => Character'Val (16#BF#),
                 3 => Character'Val (16#BF#)), True,
                "json-unicode-three-byte-upper-boundary");

   --  One escape must not consume the following character.
   String_Case (Quoted ((1 => '\', 2 => 'n', 3 => 'X')),
                (1 => ASCII.LF, 2 => 'X'), True,
                "json-simple-escape-followed-by-x");
   String_Case (Quoted ((1 => '\', 2 => '\', 3 => 'X')),
                (1 => '\', 2 => 'X'), True,
                "json-backslash-escape-followed-by-x");
   String_Case (Quoted ((1 => '\', 2 => '/', 3 => 'X')),
                (1 => '/', 2 => 'X'), True,
                "json-solidus-escape-followed-by-x");
   String_Case (Quoted ((1 => '\', 2 => '"')),
                (1 => '"'), True,
                "json-quote-escape-only");
   String_Case (Quoted ((1 => '\', 2 => '"', 3 => 'X')),
                (1 => '"', 2 => 'X'), True,
                "json-quote-escape-followed-by-x");
   String_Case (Quoted ((1 => '\', 2 => 'b', 3 => 'X')),
                (1 => ASCII.BS, 2 => 'X'), True,
                "json-backspace-escape-followed-by-x");
   String_Case (Quoted ((1 => '\', 2 => 'f', 3 => 'X')),
                (1 => ASCII.FF, 2 => 'X'), True,
                "json-formfeed-escape-followed-by-x");
   String_Case (Quoted ((1 => '\', 2 => 'r', 3 => 'X')),
                (1 => ASCII.CR, 2 => 'X'), True,
                "json-carriage-return-escape-followed-by-x");
   String_Case (Quoted ((1 => '\', 2 => 't', 3 => 'X')),
                (1 => ASCII.HT, 2 => 'X'), True,
                "json-tab-escape-followed-by-x");

   --  Surrogate pairs compose to one scalar; isolated surrogates fail.
   String_Case (Quoted ("\uD83D\uDE00"), Emoji, True,
                "json-surrogate-pair");
   String_Case (Quoted ("\uD83D\uDE00x"), Emoji & "x", True,
                "json-surrogate-pair-followed-by-x");
   String_Case (Quoted ("\uD800\uDC00"),
                (1 => Character'Val (16#F0#),
                 2 => Character'Val (16#90#),
                 3 => Character'Val (16#80#),
                 4 => Character'Val (16#80#)), True,
                "json-surrogate-pair-minimum");
   String_Case (Quoted ("\uDBFF\uDFFF"),
                (1 => Character'Val (16#F4#),
                 2 => Character'Val (16#8F#),
                 3 => Character'Val (16#BF#),
                 4 => Character'Val (16#BF#)), True,
                "json-surrogate-pair-maximum");
   String_Case (Quoted ("\uD83D"), "", False,
                "json-isolated-high-surrogate-rejected");
   String_Case (Quoted ("\uDE00"), "", False,
                "json-isolated-low-surrogate-rejected");
   String_Case (Quoted ("\uD83D\u0041"), "", False,
                "json-high-surrogate-non-low-pair-rejected");
   String_Case (Quoted ("\uD83Dx"), "", False,
                "json-high-surrogate-without-escape-rejected");
   String_Case (Quoted ("\uD800\uD800"), "", False,
                "json-high-surrogate-double-high-rejected");
   String_Case (Quoted ("\uD800\uDC0"), "", False,
                "json-truncated-low-surrogate-rejected");
   String_Case (Quoted ("\u12G4"), "", False,
                "json-malformed-hex-rejected");
   String_Case (Quoted ("\u123"), "", False,
                "json-short-hex-rejected");

   --  Raw UTF-8 is preserved, while malformed byte sequences fail closed.
   String_Case (Quoted (E_Acute & Emoji), E_Acute & Emoji, True,
                "json-raw-valid-utf8-preserved");
   String_Case (Quoted ((1 => Character'Val (16#80#))), "", False,
                "json-raw-isolated-continuation-rejected");
   String_Case (Quoted ((1 => Character'Val (16#C0#),
                         2 => Character'Val (16#AF#))), "", False,
                "json-raw-overlong-utf8-rejected");
   String_Case (Quoted ((1 => Character'Val (16#ED#),
                         2 => Character'Val (16#A0#),
                         3 => Character'Val (16#80#))), "", False,
                "json-raw-surrogate-utf8-rejected");
   String_Case (Quoted ((1 => Character'Val (16#F4#),
                         2 => Character'Val (16#90#),
                         3 => Character'Val (16#80#),
                         4 => Character'Val (16#80#))), "", False,
                "json-raw-out-of-range-utf8-rejected");
   String_Case (Quoted ((1 => Character'Val (16#E2#),
                         2 => Character'Val (16#82#))), "", False,
                "json-raw-truncated-utf8-rejected");
   String_Case (Quoted ((1 => Character'Val (16#E2#),
                         2 => Character'Val (16#28#),
                         3 => Character'Val (16#A1#))), "", False,
                "json-raw-bad-continuation-rejected");

   --  JSON raw controls are forbidden; escaped controls remain representable.
   String_Case (Quoted ((1 => Character'Val (16#00#))), "", False,
                "json-raw-nul-rejected");
   String_Case (Quoted ((1 => Character'Val (16#1F#))), "", False,
                "json-raw-control-rejected");
   String_Case (Quoted ("\u0000"), (1 => Character'Val (16#00#)), True,
                "json-escaped-nul-accepted");

   --  Object keys use the same scanner and caller cursor convention.
   declare
      R : constant J.Parse_Result :=
        J.Parse_Ok ("{""\u0041x"":""v""}");
   begin
      Check (R.Ok, "json-unicode-object-key-parse");
      if R.Ok then
         declare
            V : J.Json_Value := R.Value;
         begin
            Check (V.Kind = J.J_Obj
                     and then J.Json_Object_Maps.Contains (V.O, "Ax"),
                   "json-unicode-object-key-decoded");
            J.Free_Json (V);
         end;
      end if;
   end;

   if Failures = 0 then
      Ada.Text_IO.Put_Line ("json OVERALL=0");
   else
      Ada.Text_IO.Put_Line ("json OVERALL=" & Natural'Image (Failures));
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Audit_Fix_Json_Test;
