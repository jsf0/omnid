with Ada.Command_Line;
with Ada.Directories;
with Ada.Strings.Fixed;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Omnid;
with Omnid.Jsonx;
with Omnid.Store;
with Omnid.Sys;
with Omnid.Txn;

procedure Security_State_Test is
   package US renames Ada.Strings.Unbounded;
   package SF renames Ada.Strings.Fixed;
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

   Mode : constant String := Ada.Command_Line.Argument (1);
   S : Omnid.Store.Store_T := Omnid.Store.At_Root (Ada.Command_Line.Argument (2));
begin
   if Mode = "pending-setup" then
      declare
         P : constant Omnid.Store.Pending_T :=
           (Txn_Id => US.To_Unbounded_String ("security-synthetic-txn"),
            Deadline => 12345,
            Prev_State_Hash => US.To_Unbounded_String ("prev-hash"),
            Prev_Blob => US.To_Unbounded_String ("prev-blob"),
            Ts => 12000);
         W : constant Omnid.Sys.Op_Status := Omnid.Store.Write_Pending (S, P);
      begin
         Check (W.Ok, "pending-fixture-created");
      end;
   elsif Mode = "pending-denied" or else Mode = "pending-control" then
      declare
         Before : constant Omnid.Store.Pending_Result := Omnid.Store.Read_Pending (S);
         C : constant Omnid.Sys.Op_Status := Omnid.Store.Clear_Pending (S);
         After : constant Omnid.Store.Pending_Result := Omnid.Store.Read_Pending (S);
         Exists : constant Boolean :=
           Ada.Directories.Exists (US.To_String (S.Pending_Path));
      begin
         Check (Before.Ok and then Before.Present, "pending-before-present");
         if Mode = "pending-denied" then
            Check (not C.Ok, "pending-unlink-failure-is-error");
            Check (Exists and then After.Ok and then After.Present,
              "pending-failed-clear-remains-armed");
         else
            Check (C.Ok, "pending-positive-clear-succeeds");
            Check (not Exists and then After.Ok and then not After.Present,
              "pending-positive-clear-absent");
         end if;
      end;
   elsif Mode = "hash-load" then
      Omnid.Store.Ensure (S);
      declare
         Chunk : constant String (1 .. 65536) := (others => 'x');
         Content : US.Unbounded_String :=
           US.To_Unbounded_String ("[firewall]" & ASCII.LF & "rules = []" & ASCII.LF & "#");
      begin
         for I in 1 .. 16 loop
            US.Append (Content, Chunk);
         end loop;
         US.Append (Content, "x" & ASCII.LF);
         Check (US.Length (Content) > 2**20, "hash-fixture-over-one-mib");
         declare
            V : Omnid.Jsonx.Json_Value :=
              Omnid.Txn.Load (S, US.To_String (Content));
            Text : constant String := Omnid.Jsonx.To_Compact (V);
         begin
            Ada.Text_IO.Put_Line ("oversized-response=" & Text);
            Check (SF.Index (Text, """ok"":false") > 0,
              "oversized-config-load-rejected");
            Check (not Ada.Directories.Exists (US.To_String (S.Candidate)),
              "oversized-candidate-not-written");
            Omnid.Jsonx.Free_Json (V);
         end;
      end;
   else
      Check (False, "known-mode");
   end if;
   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Security_State_Test;
