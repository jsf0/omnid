with Ada.Command_Line;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Omnid.Boundary.Commands;

procedure Audit_Fix_Json_Comment_Test is
   package US renames Ada.Strings.Unbounded;
   package B renames Omnid.Boundary.Commands;
   use type B.Verb;

   Failures : Natural := 0;

   E_Acute : constant String :=
     (1 => Character'Val (16#C3#), 2 => Character'Val (16#A9#));
   Emoji : constant String :=
     (1 => Character'Val (16#F0#), 2 => Character'Val (16#9F#),
      3 => Character'Val (16#98#), 4 => Character'Val (16#80#));

   function Repeat_Unit (Unit : String; Count : Natural) return String is
      Result : US.Unbounded_String;
   begin
      for I in 1 .. Count loop
         US.Append (Result, Unit);
      end loop;
      return US.To_String (Result);
   end Repeat_Unit;

   Ascii_4096 : constant String := Repeat_Unit ("a", 4096);
   Ascii_4097 : constant String := Ascii_4096 & "a";
   Utf8_4096 : constant String := Repeat_Unit (Emoji, 1024);
   Utf8_4097 : constant String := Utf8_4096 & "a";
   Utf8_4096_Two_Byte : constant String := Repeat_Unit (E_Acute, 2048);
   Utf8_4097_Two_Byte : constant String :=
     Repeat_Unit (E_Acute, 2047) & "abc";
   Invalid_Utf8 : constant String := (1 => Character'Val (16#80#));

   procedure Check (Condition : Boolean; Name : String) is
   begin
      if Condition then
         Ada.Text_IO.Put_Line ("PASS " & Name);
      else
         Ada.Text_IO.Put_Line ("FAIL " & Name);
         Failures := Failures + 1;
      end if;
   end Check;

   procedure Comment_Case
     (M : String; Want_Ok : Boolean; Name : String)
   is
      Shape : B.Shape := (others => B.Missing);
      Plan : B.Plan;
   begin
      Shape (B.Timer) := B.Good;
      Shape (B.Comment) := B.Good;
      Plan := B.Admit (B.V_Commit, Shape, False,
                       "", "", M, "", 0, 0, False, False);
      Check (B.Values_Ok (B.V_Commit, "", "", M, "") = Want_Ok,
             Name & "-values");
      Check (B.Action (Plan) =
               (if Want_Ok then B.V_Commit else B.Unknown),
             Name & "-admit");
   end Comment_Case;

begin
   Check (Ascii_4096'Length = 4096 and Ascii_4097'Length = 4097,
          "fixture-ascii-lengths");
   Check (Utf8_4096'Length = 4096 and then Utf8_4097'Length = 4097
            and then Utf8_4096_Two_Byte'Length = 4096
            and then Utf8_4097_Two_Byte'Length = 4097,
          "fixture-multibyte-lengths");

   Comment_Case (Ascii_4096, True, "comment-ascii-4096");
   Comment_Case (Ascii_4097, False, "comment-ascii-4097");
   Comment_Case (Utf8_4096, True, "comment-utf8-four-byte-4096");
   Comment_Case (Utf8_4097, False, "comment-utf8-four-byte-4097");
   Comment_Case (Utf8_4096_Two_Byte, True,
                 "comment-utf8-two-byte-4096");
   Comment_Case (Utf8_4097_Two_Byte, False,
                 "comment-utf8-two-byte-4097");
   Comment_Case (Invalid_Utf8, False, "comment-invalid-utf8");

   if Failures = 0 then
      Ada.Text_IO.Put_Line ("comment OVERALL=0");
   else
      Ada.Text_IO.Put_Line ("comment OVERALL=" & Natural'Image (Failures));
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Audit_Fix_Json_Comment_Test;
