with Ada.Command_Line;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Omnid.Jsonx;

procedure Robustness_Json_Probe is
   package US renames Ada.Strings.Unbounded;
   package Jx renames Omnid.Jsonx;

   function Wide (Count : Positive) return String is
      S : US.Unbounded_String := US.To_Unbounded_String ("[");
   begin
      for I in 1 .. Count loop
         if I > 1 then
            US.Append (S, ",");
         end if;
         US.Append (S, "0");
      end loop;
      US.Append (S, "]");
      return US.To_String (S);
   end Wide;
begin
   declare
      Mode : constant String := Ada.Command_Line.Argument (1);
      Count : constant Positive := Positive'Value (Ada.Command_Line.Argument (2));
   begin
      if Mode = "wide" then
         declare
            Text : constant String := Wide (Count);
            R : constant Jx.Parse_Result := Jx.Parse_Ok (Text);
         begin
            Ada.Text_IO.Put_Line
              ("json-wide count=" & Positive'Image (Count)
               & " bytes=" & Natural'Image (Text'Length)
               & " ok=" & Boolean'Image (R.Ok));
            if R.Ok then
               declare
                  V : Jx.Json_Value := R.Value;
               begin
                  Jx.Free_Json (V);
               end;
            end if;
         end;
      elsif Mode = "string" then
         declare
            Raw : constant String (1 .. Count) := (others => 'a');
            Text : constant String := '"' & Raw & '"';
            R : constant Jx.Parse_Result := Jx.Parse_Ok (Text);
         begin
            Ada.Text_IO.Put_Line
              ("json-string bytes=" & Natural'Image (Text'Length)
               & " ok=" & Boolean'Image (R.Ok));
            if R.Ok then
               declare
                  V : Jx.Json_Value := R.Value;
               begin
                  Jx.Free_Json (V);
               end;
            end if;
         end;
      end if;
   end;
end Robustness_Json_Probe;
