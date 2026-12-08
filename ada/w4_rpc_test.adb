--  w4_rpc_test — replay the serde-generated privileged wire corpus.
with Ada.Command_Line;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Omnid.Rpc;

procedure W4_Rpc_Test is
   package R renames Omnid.Rpc;

   procedure Check_File (Path : String; Invalid : Boolean) is
      F : Ada.Text_IO.File_Type;
   begin
      Ada.Text_IO.Open (F, Ada.Text_IO.In_File, Path);
      while not Ada.Text_IO.End_Of_File (F) loop
         declare
            Line : constant String := Ada.Text_IO.Get_Line (F);
         begin
            if Line'Length < 3 then
               Ada.Text_IO.Put_Line ("CORPUS-ERROR");
            elsif Line (Line'First .. Line'First + 1) = "Q " then
               declare
                  X : constant R.Req_Result :=
                    R.Decode_Req (Line (Line'First + 2 .. Line'Last));
               begin
                  if X.Ok then
                     Ada.Text_IO.Put_Line ("Q " & R.Encode_Req (X.Req));
                  else
                     Ada.Text_IO.Put_Line ("Q DECODE-ERROR:" & Ada.Strings.Unbounded.To_String (X.Err));
                  end if;
               end;
            elsif Line (Line'First .. Line'First + 1) = "R " then
               declare
                  X : constant R.Rsp_Result :=
                    R.Decode_Rsp (Line (Line'First + 2 .. Line'Last));
               begin
                  if X.Ok then
                     Ada.Text_IO.Put_Line ("R " & R.Encode_Rsp (X.Rsp));
                  else
                     Ada.Text_IO.Put_Line ("R DECODE-ERROR");
                  end if;
               end;
            elsif Invalid
              and then Line (Line'First .. Line'First + 2) = "!Q "
            then
               declare
                  X : constant R.Req_Result :=
                    R.Decode_Req (Line (Line'First + 3 .. Line'Last));
               begin
                  if X.Ok then
                     Ada.Text_IO.Put_Line ("!Q ACCEPTED");
                  else
                     Ada.Text_IO.Put_Line ("!Q bad");
                  end if;
               end;
            elsif Invalid
              and then Line (Line'First .. Line'First + 2) = "!R "
            then
               declare
                  X : constant R.Rsp_Result :=
                    R.Decode_Rsp (Line (Line'First + 3 .. Line'Last));
               begin
                  if X.Ok then
                     Ada.Text_IO.Put_Line ("!R ACCEPTED");
                  else
                     Ada.Text_IO.Put_Line ("!R bad");
                  end if;
               end;
            else
               Ada.Text_IO.Put_Line ("CORPUS-ERROR");
            end if;
         end;
      end loop;
      Ada.Text_IO.Close (F);
   end Check_File;
begin
   Check_File (Ada.Command_Line.Argument (1), False);
   Check_File (Ada.Command_Line.Argument (2), True);
end W4_Rpc_Test;
