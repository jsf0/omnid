with Ada.Command_Line;
with Ada.Text_IO;
with Omnid.Store;

procedure Robustness_Secret_Probe is
   package St renames Omnid.Store;
   type String_Access is access String;

   task type Worker_T is
      entry Start;
      entry Done;
   end Worker_T;

   Count : Positive := 1;

   task body Worker_T is
   begin
      accept Start;
      declare
         Name : String_Access := new String (1 .. Count);
         S : constant St.Store_T := St.At_Root ("/tmp/unused");
      begin
         Name.all := (others => 'a');
         declare
            R : constant St.Path_Result := St.Secret_Path (S, Name.all);
         begin
            Ada.Text_IO.Put_Line
              ("secret-path count=" & Positive'Image (Count)
               & " ok=" & Boolean'Image (R.Ok));
         end;
      end;
      accept Done;
   exception
      when others =>
         Ada.Text_IO.Put_Line ("secret-path worker exception");
         accept Done;
   end Worker_T;

   Worker : Worker_T;
begin
   Count := Positive'Value (Ada.Command_Line.Argument (1));
   Worker.Start;
   Worker.Done;
end Robustness_Secret_Probe;
