with Ada.Command_Line;
with Ada.Directories;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Omnid.Pf;
with Omnid.Sys;

procedure Audit_Fix_Validation_Concurrent is
   package US renames Ada.Strings.Unbounded;
   package Pf renames Omnid.Pf;
   package Sys renames Omnid.Sys;

   use type Sys.Read_Kind;

   Root : constant String := Ada.Command_Line.Argument (1);
   Failures : Natural := 0;

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   protected Coordination is
      procedure Start;
      function Started return Boolean;
      procedure A_Entered;
      entry Wait_A_Entered;
      entry Wait_B_Callback;
      procedure B_Callback_Done;
      procedure A_Finished;
      procedure B_Finished;
      entry Wait_A;
      entry Wait_B;
   private
      Start_Flag : Boolean := False;
      A_Entered_Flag : Boolean := False;
      B_Callback_Done_Flag : Boolean := False;
      A_Finished_Flag : Boolean := False;
      B_Finished_Flag : Boolean := False;
   end Coordination;

   protected body Coordination is
      procedure Start is
      begin
         Start_Flag := True;
      end Start;

      function Started return Boolean is
      begin
         return Start_Flag;
      end Started;

      procedure A_Entered is
      begin
         A_Entered_Flag := True;
      end A_Entered;

      entry Wait_A_Entered when A_Entered_Flag is
      begin
         null;
      end Wait_A_Entered;

      entry Wait_B_Callback when B_Callback_Done_Flag is
      begin
         null;
      end Wait_B_Callback;

      procedure B_Callback_Done is
      begin
         B_Callback_Done_Flag := True;
      end B_Callback_Done;

      procedure A_Finished is
      begin
         A_Finished_Flag := True;
      end A_Finished;

      procedure B_Finished is
      begin
         B_Finished_Flag := True;
      end B_Finished;

      entry Wait_A when A_Finished_Flag is
      begin
         null;
      end Wait_A;

      entry Wait_B when B_Finished_Flag is
      begin
         null;
      end Wait_B;
   end Coordination;

   A_Path, B_Path : US.Unbounded_String;
   A_Observed, B_Observed : US.Unbounded_String;
   A_Ok, B_Ok : Boolean := False;

   function Read_Text (Path : String) return String is
      R : constant Sys.Read_Result :=
        Sys.Read_Regfile_Capped (Path, Sys.Artifact_Read_Cap);
   begin
      if R.Kind = Sys.Read_Ok then
         return US.To_String (R.Content);
      end if;
      return "<read-error>";
   end Read_Text;

   function H_A (Path : String) return Pf.Run_R is
   begin
      A_Path := +Path;
      Coordination.A_Entered;
      Coordination.Wait_B_Callback;
      A_Observed := +Read_Text (Path);
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String);
   end H_A;

   function H_B (Path : String) return Pf.Run_R is
   begin
      B_Path := +Path;
      B_Observed := +Read_Text (Path);
      Coordination.B_Callback_Done;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String);
   end H_B;

   task type Worker_A is
      entry Run;
   end Worker_A;
   task body Worker_A is
      R : Pf.Str_Result;
   begin
      accept Run do
         null;
      end Run;
      while not Coordination.Started loop
         delay 0.01;
      end loop;
      R := Pf.Validate ("A", Root, H_A'Unrestricted_Access);
      A_Ok := R.Ok;
      Coordination.A_Finished;
   end Worker_A;

   task type Worker_B is
      entry Run;
   end Worker_B;
   task body Worker_B is
      R : Pf.Str_Result;
   begin
      accept Run do
         null;
      end Run;
      while not Coordination.Started loop
         delay 0.01;
      end loop;
      --  Do not let B write until A is inside its privileged read.
      Coordination.Wait_A_Entered;
      R := Pf.Validate ("B", Root, H_B'Unrestricted_Access);
      B_Ok := R.Ok;
      Coordination.B_Finished;
   end Worker_B;

   A_Worker : Worker_A;
   B_Worker : Worker_B;

   procedure Check (Condition : Boolean; Name, Detail : String) is
   begin
      if Condition then
         Ada.Text_IO.Put_Line ("PASS " & Name);
      else
         Ada.Text_IO.Put_Line ("FAIL " & Name & ": " & Detail);
         Failures := Failures + 1;
      end if;
   end Check;

begin
   if not Ada.Directories.Exists (Root) then
      Ada.Directories.Create_Directory (Root);
   end if;
   Coordination.Start;
   A_Worker.Run;
   B_Worker.Run;
   Coordination.Wait_A;
   Coordination.Wait_B;
   Check (A_Ok and then B_Ok
          and then US.To_String (A_Path) /= US.To_String (B_Path)
          and then US.To_String (A_Observed) = "A"
          and then US.To_String (B_Observed) = "B",
          "pf-two-task-validation-isolation",
          "a=" & US.To_String (A_Path) & " observed="
          & US.To_String (A_Observed)
          & " b=" & US.To_String (B_Path) & " observed="
          & US.To_String (B_Observed));
   if Failures = 0 then
      Ada.Text_IO.Put_Line ("concurrent-validation OVERALL=0");
   else
      Ada.Text_IO.Put_Line
        ("concurrent-validation OVERALL=" & Natural'Image (Failures));
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Audit_Fix_Validation_Concurrent;
