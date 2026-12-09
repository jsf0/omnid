--  control_fields_harness.adb — W5.2 field-access conformance harness.
with Ada.Command_Line;
with Ada.Direct_IO;
with Ada.Text_IO;
with Omnid.Control;

procedure Control_Fields_Harness is
   package Char_IO is new Ada.Direct_IO (Character);
   use type Char_IO.Count;

   function Img (N : Natural) return String is
      T : constant String := Natural'Image (N);
   begin
      return T (T'First + 1 .. T'Last);
   end Img;

   F : Char_IO.File_Type;
begin
   Char_IO.Open (F, Char_IO.In_File, Ada.Command_Line.Argument (1));
   declare
      N : constant Natural := Natural (Char_IO.Size (F));
   begin
      if N > Omnid.Control.Max_Frame_Length then
         Ada.Command_Line.Set_Exit_Status (1);
         return;
      end if;
      declare
         Frame : String (1 .. N);
      begin
         for J in Frame'Range loop
            Char_IO.Read (F, Frame (J));
         end loop;
         Char_IO.Close (F);
         for K in 1 .. 6 loop
            declare
               Span : constant Omnid.Control.Field_Span :=
                 Omnid.Control.Field (Frame, K);
            begin
               if Span.Ok then
                  Ada.Text_IO.Put_Line
                    (Img (K) & ":" & Img (Span.Len) & ":"
                     & Omnid.Control.Field_Bytes (Frame, Span));
               else
                  Ada.Text_IO.Put_Line (Img (K) & ":-");
               end if;
            end;
         end loop;
      end;
   end;
exception
   when others =>
      Ada.Command_Line.Set_Exit_Status (1);
end Control_Fields_Harness;
