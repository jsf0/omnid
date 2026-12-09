with Ada.Command_Line;
with Ada.Strings;
with Ada.Strings.Fixed;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Interfaces.C;
with Omnid;
with Omnid.Sys;

procedure Security_Sys_Test is
   package IC renames Interfaces.C;
   use type IC.int;
   use type Interfaces.Unsigned_64;
   function C_Fcntl (Fd, Cmd : IC.int) return IC.int
     with Import, Convention => C, External_Name => "fcntl";
   F_Getfd : constant IC.int := 1;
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

   function Open_Fds return Natural is
      Count : Natural := 0;
   begin
      for Fd in 0 .. 255 loop
         if C_Fcntl (IC.int (Fd), F_Getfd) >= 0 then
            Count := Count + 1;
         end if;
      end loop;
      return Count;
   end Open_Fds;

   Mode : constant String := Ada.Command_Line.Argument (1);
   Args : Omnid.Sys.String_Vector;
   Before : constant Natural := Open_Fds;
begin
   if Mode = "control" then
      declare
         R : constant Omnid.Sys.Run_Result := Omnid.Sys.Run ("/usr/bin/true", Args);
      begin
         if R.Ok then
            Ada.Text_IO.Put_Line ("control-code=" & Integer'Image (R.Code));
         else
            Ada.Text_IO.Put_Line
              ("control-error=" & Ada.Strings.Unbounded.To_String (R.Err));
         end if;
         Check (R.Ok and then R.Code = 0, "fork-control-executes");
      end;
   elsif Mode = "fork-failure" then
      for I in 1 .. 3 loop
         declare
            R : constant Omnid.Sys.Run_Result := Omnid.Sys.Run ("/usr/bin/true", Args);
         begin
            Check (not R.Ok, "forced-fork-failure-" & Integer'Image (I));
         end;
      end loop;
   elsif Mode = "run-limits" then
      declare
         Started : constant Interfaces.Unsigned_64 := Omnid.Sys.Now_Ms;
         A1 : Omnid.Sys.String_Vector;
      begin
         A1.Append ("30");
         declare
            R : constant Omnid.Sys.Run_Result :=
              Omnid.Sys.Run_With_Limits ("/bin/sleep", A1, 200, 1024);
         begin
            Ada.Text_IO.Put_Line
              ("deadline-elapsed-ms="
               & Interfaces.Unsigned_64'Image (Omnid.Sys.Now_Ms - Started)
               & " ok=" & Boolean'Image (R.Ok));
            if R.Ok then
               Ada.Text_IO.Put_Line ("deadline-code=" & Integer'Image (R.Code));
            else
               Ada.Text_IO.Put_Line
                 ("deadline-error=" & Ada.Strings.Unbounded.To_String (R.Err));
            end if;
            Check (not R.Ok, "helper-deadline-kills-process-group");
            Check (Omnid.Sys.Now_Ms - Started < 3000, "helper-deadline-is-bounded");
         end;
      end;
      declare
         A2 : Omnid.Sys.String_Vector;
      begin
         A2.Append ("-c");
         A2.Append ("dd if=/dev/zero bs=4096 count=2 2>/dev/null");
         declare
            R : constant Omnid.Sys.Run_Result :=
              Omnid.Sys.Run_With_Limits ("/bin/sh", A2, 5000, 1024);
         begin
            Check (not R.Ok, "helper-output-cap-enforced");
         end;
      end;
      declare
         A3 : Omnid.Sys.String_Vector;
      begin
         A3.Append ("ok");
         declare
            R : constant Omnid.Sys.Run_Result :=
              Omnid.Sys.Run_With_Limits ("/usr/bin/printf", A3, 5000, 1024);
         begin
            Check (R.Ok and then R.Code = 0, "helper-normal-exit-control");
            Check (R.Ok and then Ada.Strings.Unbounded.To_String (R.Stdout) = "ok",
              "helper-normal-output-control");
         end;
      end;
   elsif Mode = "atomic" then
      declare
         Path : constant String := Ada.Command_Line.Argument (2);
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
                  Content : constant String :=
                    "{""w"":" & Img (Id) & ",""n"":" & Img (Seq) & "}";
                  W : constant Omnid.Sys.Op_Status :=
                    Omnid.Sys.Atomic_Write (Path, Content, 8#600#);
               begin
                  if not W.Ok then
                     Failed := True;
                  end if;
               end;
            end loop;
            Monitor.Finish (Failed);
         end Writer;

         W1 : Writer (1); W2 : Writer (2); W3 : Writer (3); W4 : Writer (4);
         W5 : Writer (5); W6 : Writer (6); W7 : Writer (7); W8 : Writer (8);
      begin
         Monitor.Wait_All;
         Check (Monitor.Failure_Count = 0, "concurrent-atomic-writes-succeed");
      end;
   else
      Check (False, "known-mode");
   end if;
   declare
      After : constant Natural := Open_Fds;
   begin
      Ada.Text_IO.Put_Line
        ("fds-before=" & Natural'Image (Before)
         & " fds-after=" & Natural'Image (After));
      Check (After = Before, "run-preserves-descriptor-count");
   end;
   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Security_Sys_Test;
