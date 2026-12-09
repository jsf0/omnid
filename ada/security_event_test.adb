with Ada.Command_Line;
with Ada.Strings;
with Ada.Strings.Fixed;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Omnid;
with Omnid.Event;

procedure Security_Event_Test is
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

   procedure Write_Lines (Path : String; Count : Natural) is
      F : Ada.Text_IO.File_Type;
      Line : constant String :=
        "{""data"":{},""ev"":""X"",""msg"":""m"",""sev"":""info"",""ts"":""2026-01-01T00:00:00Z""}";
   begin
      Ada.Text_IO.Create (F, Ada.Text_IO.Out_File, Path);
      for I in 1 .. Count loop
         Ada.Text_IO.Put_Line (F, Line);
      end loop;
      Ada.Text_IO.Close (F);
   end Write_Lines;

   Mode : constant String := Ada.Command_Line.Argument (1);
   Path : constant String := Ada.Command_Line.Argument (2);
begin
   if Mode = "tail" then
      Omnid.Event.Set_Log_Path (Path);
      Write_Lines (Path, 4096);
      declare
         R : constant Omnid.Event.Tail_Result :=
           Omnid.Event.Tail (10, Omnid.Event.Debug, False);
      begin
         Check (R.Ok, "tail-4096-supported");
      end;
      Write_Lines (Path, 4097);
      begin
         declare
            R : constant Omnid.Event.Tail_Result :=
              Omnid.Event.Tail (10, Omnid.Event.Debug, False);
         begin
            Check (R.Ok, "tail-4097-supported");
         end;
      exception
         when others => Check (False, "tail-4097-supported");
      end;
      Write_Lines (Path, 2);
      declare
         R : constant Omnid.Event.Tail_Result :=
           Omnid.Event.Tail (0, Omnid.Event.Debug, False);
      begin
         Check (R.Ok and then US.Length (R.Lines) = 0, "tail-zero-empty");
      end;
   elsif Mode = "race" then
      declare
         Workers : constant Positive := 8;
         Per_Worker : constant Positive := 200;

         function Img (N : Natural) return String is
           (Ada.Strings.Fixed.Trim (Natural'Image (N), Ada.Strings.Both));

         protected Monitor is
            procedure Finish (Failed : Boolean);
            entry Wait_All;
            function Failure_Count return Natural;
         private
            Done : Natural := 0;
            Failed_Tasks : Natural := 0;
         end Monitor;

         protected body Monitor is
            procedure Finish (Failed : Boolean) is
            begin
               Done := Done + 1;
               if Failed then
                  Failed_Tasks := Failed_Tasks + 1;
               end if;
            end Finish;
            entry Wait_All when Done = Workers is
            begin
               null;
            end Wait_All;
            function Failure_Count return Natural is (Failed_Tasks);
         end Monitor;

         task type Writer (Id : Positive);
         task body Writer is
            Failed : Boolean := False;
         begin
            for Seq in 1 .. Per_Worker loop
               declare
                  Line : constant String :=
                    "{""w"":" & Img (Id) & ",""n"":" & Img (Seq) & "}";
               begin
                  Omnid.Event.Append_Rotated (Path, Line, 100_000_000, 5);
               exception
                  when others => Failed := True;
               end;
            end loop;
            Monitor.Finish (Failed);
         end Writer;

         W1 : Writer (1); W2 : Writer (2); W3 : Writer (3); W4 : Writer (4);
         W5 : Writer (5); W6 : Writer (6); W7 : Writer (7); W8 : Writer (8);
      begin
         Monitor.Wait_All;
         Check (Monitor.Failure_Count = 0, "concurrent-append-no-task-failure");
      end;
   else
      Check (False, "known-mode");
   end if;

   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Security_Event_Test;
