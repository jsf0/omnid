with Ada.Command_Line;
with Ada.Exceptions;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Omnid.Toml;

procedure Audit_Fix_Memory_Toml_Test is
   package US renames Ada.Strings.Unbounded;
   Failures : Natural := 0;

   procedure Check (Condition : Boolean; Name : String) is
   begin
      if Condition then
         Ada.Text_IO.Put_Line ("PASS " & Name);
      else
         Ada.Text_IO.Put_Line ("FAIL " & Name);
         Failures := Failures + 1;
      end if;
   end Check;

   function Header (Depth : Natural) return String is
      S : US.Unbounded_String := US.To_Unbounded_String ("[");
   begin
      for I in 1 .. Depth loop
         if I > 1 then
            US.Append (S, ".");
         end if;
         US.Append (S, "a");
      end loop;
      US.Append (S, "]" & ASCII.LF);
      return US.To_String (S);
   end Header;

   procedure Depth_Case
     (Depth : Natural; Want_Ok : Boolean; Name : String)
   is
   begin
      declare
         R : constant Omnid.Toml.Parse_Result_T :=
           Omnid.Toml.Parse (Header (Depth));
      begin
         Check (R.Ok = Want_Ok, Name);
      end;
   exception
      when E : others =>
         Check (False, Name & " exception=" &
           Ada.Exceptions.Exception_Name (E));
   end Depth_Case;
begin
   Depth_Case (64, True, "toml-header-depth-64-accepted");
   Depth_Case (65, False, "toml-header-depth-65-rejected");
   Depth_Case (50_000, False, "toml-header-deep-rejected-safely");
   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Audit_Fix_Memory_Toml_Test;
