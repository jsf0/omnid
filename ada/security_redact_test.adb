with Ada.Command_Line;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Ada.Unchecked_Deallocation;
with Omnid.Txn;

procedure Security_Redact_Test is
   package Txn renames Omnid.Txn;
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

   type String_Access is access String;
   procedure Free is new Ada.Unchecked_Deallocation
     (Object => String, Name => String_Access);

   task type Worker_T is
      entry Done;
   end Worker_T;

   task body Worker_T is
   begin
      declare
         Small : constant String (1 .. 16) := (others => 'a');
         R : constant Txn.Redact_Result := Txn.Redact_Secrets_Checked (Small);
      begin
         Check (R.Ok and then US.To_String (R.Text) = Small & ASCII.LF,
                "redact small checked control");
      end;
      declare
         Big : String_Access := new String (1 .. 1024 * 1024);
      begin
         Big.all := (others => 'a');
         declare
            R : constant Txn.Redact_Result :=
              Txn.Redact_Secrets_Checked (Big.all);
         begin
            Check (R.Ok
                   and then US.Length (R.Text) = Big.all'Length + 1
                   and then US.Slice (R.Text, 1, 16) = (1 .. 16 => 'a')
                   and then US.Element (R.Text, US.Length (R.Text)) =
                     ASCII.LF,
                   "redact tasked 1MiB without stack exhaustion");
         end;
         Free (Big);
      end;
      declare
         Over : String_Access := new String (1 .. Txn.Max_Redact_Input + 1);
      begin
         Over.all := (others => 'a');
         declare
            R : constant Txn.Redact_Result :=
              Txn.Redact_Secrets_Checked (Over.all);
            Legacy : constant String := Txn.Redact_Secrets (Over.all);
         begin
            Check (not R.Ok and then US.Length (R.Err) > 0,
                   "redact over-limit checked failure is explicit");
            Check (Legacy'Length = 0,
                   "redact compatibility failure returns no raw text");
         end;
         Free (Over);
      end;
      accept Done;
   exception
      when others =>
         Ada.Text_IO.Put_Line ("FAIL redact worker exception");
         Failures := Failures + 1;
         accept Done;
   end Worker_T;

   Worker : Worker_T;
begin
   Worker.Done;
   if Failures = 0 then
      Ada.Text_IO.Put_Line ("SECURITY-REDACT-GREEN");
   else
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Security_Redact_Test;
