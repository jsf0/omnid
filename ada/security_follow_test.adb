with Ada.Command_Line;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Omnid;
with Omnid.Cli;

procedure Security_Follow_Test is
   package US renames Ada.Strings.Unbounded;
   State : Omnid.Cli.Log_Follow_State;
   Emitted : Natural := 0;
   Failed : Boolean := False;
begin
   for I in 1 .. 4097 loop
      declare
         R : constant Omnid.Cli.Render_Result :=
           Omnid.Cli.Poll_Log_Follow (State, 1, False, "", True);
      begin
         if US.Length (R.Stdout) > 0 then
            Emitted := Emitted + 1;
         end if;
         if US.Length (R.Stderr) > 0 then
            Failed := True;
         end if;
      end;
   end loop;
   Ada.Text_IO.Put_Line ("unique-emitted=" & Natural'Image (Emitted));
   if Emitted /= 4097 or else Failed then
      Ada.Text_IO.Put_Line ("FAIL follow-unique-window");
      Ada.Command_Line.Set_Exit_Status (1);
   else
      Ada.Text_IO.Put_Line ("PASS follow-unique-window");
   end if;
   declare
      R : constant Omnid.Cli.Render_Result :=
        Omnid.Cli.Poll_Log_Follow (State, 1, False, "", True);
   begin
      if US.Length (R.Stdout) > 0 then
         Ada.Text_IO.Put_Line ("PASS follow-evicted-event-reemitted");
      else
         Ada.Text_IO.Put_Line ("FAIL follow-evicted-event-reemitted");
         Ada.Command_Line.Set_Exit_Status (1);
      end if;
   end;
end Security_Follow_Test;
