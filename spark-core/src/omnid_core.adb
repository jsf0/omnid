--  omnid_core CLI — proof-harness wrapper (plain Ada, no SPARK_Mode:
--  file I/O is outside the proof boundary; the core it calls is proved).
--
--  Usage:
--    omnid_core redact <input-file> <output-file>
--    omnid_core rbidx  <len> <n>     (prints "OK <idx>" or "REJECT")

with Ada.Command_Line;
with Ada.Direct_IO;
with Ada.Text_IO;
with Omnid.History;
with Omnid.Redact;

procedure Omnib_Core is

   package Char_IO is new Ada.Direct_IO (Character);
   use type Omnid.Redact.Status_Kind;
   use type Omnid.History.Seq;

   Mode : constant String := Ada.Command_Line.Argument (1);

   procedure Do_Redact is
      In_Name  : constant String := Ada.Command_Line.Argument (2);
      Out_Name : constant String := Ada.Command_Line.Argument (3);
      F        : Char_IO.File_Type;
   begin
      Char_IO.Open (F, Char_IO.In_File, In_Name);
      declare
         N       : constant Natural := Natural (Char_IO.Size (F));
         In_Text : String (1 .. N);
      begin
         for J in In_Text'Range loop
            Char_IO.Read (F, In_Text (J));
         end loop;
         Char_IO.Close (F);

         --  Capacity: the proved worst-case bound from Redact_Text's
         --  contract (input length + 14 per possible line).
         declare
            Out_Buf : String (1 .. (if N = 0 then 1 else 15 * N + 16));
            Out_Len : Natural;
            Status  : Omnid.Redact.Status_Kind;
            O       : Char_IO.File_Type;
         begin
            Omnid.Redact.Redact_Text
              (Input => In_Text, Output => Out_Buf,
               Out_Len => Out_Len, Status => Status);

            if Status = Omnid.Redact.Status_Overflow then
               Ada.Command_Line.Set_Exit_Status (1);
               return;
            end if;

            Char_IO.Create (O, Char_IO.Out_File, Out_Name);
            for J in 1 .. Out_Len loop
               Char_IO.Write (O, Out_Buf (J));
            end loop;
            Char_IO.Close (O);
         end;
      end;
   end Do_Redact;

   procedure Do_Rbidx is
      Len_Txt : constant String := Ada.Command_Line.Argument (2);
      N_Txt   : constant String := Ada.Command_Line.Argument (3);
      Len     : constant Omnid.History.Entry_Count :=
                  Omnid.History.Entry_Count'Value (Len_Txt);
      N       : constant Omnid.History.Seq :=
                  Omnid.History.Seq'Value (N_Txt);
      R       : constant Omnid.History.Rollback_Result :=
                  Omnid.History.Rollback_Index (Len, N);
   begin
      if R.Ok then
         Ada.Text_IO.Put_Line ("OK" & Natural'Image (R.Target_Index));
      else
         Ada.Text_IO.Put_Line ("REJECT");
      end if;
   end Do_Rbidx;

begin
   if Mode = "rbidx" then
      Do_Rbidx;
   else
      Do_Redact;
   end if;
exception
   when others =>
      Ada.Command_Line.Set_Exit_Status (1);
end Omnib_Core;
