--  control_harness.adb — file-driven conformance harness for the W5.1
--  fixed-text control protocol.  File I/O is outside the proof boundary.
with Ada.Command_Line;
with Ada.Direct_IO;
with Ada.Text_IO;
with Omnid.Auth;
with Omnid.Control;

procedure Control_Harness is
   package Char_IO is new Ada.Direct_IO (Character);
   use type Char_IO.Count;

   function Read_Token (Name : String) return Omnid.Auth.Token is
      F : Char_IO.File_Type;
      N : Natural;
      T : Omnid.Auth.Token;
   begin
      Char_IO.Open (F, Char_IO.In_File, Name);
      N := Natural'Min
        (Natural (Char_IO.Size (F)), Omnid.Auth.Max_Token_Length);
      for J in 1 .. N loop
         Char_IO.Read (F, T.Bytes (J));
      end loop;
      Char_IO.Close (F);
      T.Len := N;
      return T;
   end Read_Token;

   Frame_Name : constant String := Ada.Command_Line.Argument (1);
   Token_Name : constant String := Ada.Command_Line.Argument (2);
   Stored     : constant Omnid.Auth.Token := Read_Token (Token_Name);
   F          : Char_IO.File_Type;
begin
   Char_IO.Open (F, Char_IO.In_File, Frame_Name);
   declare
      N : constant Natural := Natural (Char_IO.Size (F));
   begin
      if N > Omnid.Control.Max_Frame_Length then
         Ada.Text_IO.Put_Line ("REJECT too_large");
         Char_IO.Close (F);
         return;
      end if;
      declare
         Frame : String (1 .. N);
      begin
         for J in Frame'Range loop
            Char_IO.Read (F, Frame (J));
         end loop;
         Char_IO.Close (F);
         declare
            E : constant Omnid.Control.Evaluation :=
              Omnid.Control.Evaluate (Frame, Stored);
         begin
            case E.Decision is
               when Omnid.Control.Accepted =>
                  Ada.Text_IO.Put ("ACCEPT ");
               when Omnid.Control.Denied =>
                  Ada.Text_IO.Put ("DENY ");
               when Omnid.Control.Rejected =>
                  Ada.Text_IO.Put ("REJECT ");
            end case;
            case E.Op is
               when Omnid.Control.Op_Status =>
                  Ada.Text_IO.Put_Line ("status");
               when Omnid.Control.Op_Check =>
                  Ada.Text_IO.Put_Line ("check");
               when Omnid.Control.Op_Load =>
                  Ada.Text_IO.Put_Line ("load");
               when Omnid.Control.Op_Rollback =>
                  Ada.Text_IO.Put_Line ("rollback");
               when Omnid.Control.Op_Commit =>
                  Ada.Text_IO.Put_Line ("commit");
               when Omnid.Control.Op_Confirm =>
                  Ada.Text_IO.Put_Line ("confirm");
               when Omnid.Control.Op_Diff =>
                  Ada.Text_IO.Put_Line ("diff");
               when Omnid.Control.Op_History =>
                  Ada.Text_IO.Put_Line ("history");
               when Omnid.Control.Op_Debug_Hash =>
                  Ada.Text_IO.Put_Line ("debug_hash");
               when Omnid.Control.Op_Secret_Ls =>
                  Ada.Text_IO.Put_Line ("secret_ls");
               when Omnid.Control.Op_Secret_Rm =>
                  Ada.Text_IO.Put_Line ("secret_rm");
               when Omnid.Control.Op_Secret_Set =>
                  Ada.Text_IO.Put_Line ("secret_set");
               when Omnid.Control.Op_Audit =>
                  Ada.Text_IO.Put_Line ("audit");
               when Omnid.Control.Op_Log =>
                  Ada.Text_IO.Put_Line ("log");
               when Omnid.Control.Op_Unknown =>
                  Ada.Text_IO.Put_Line ("unknown");
            end case;
         end;
      end;
   end;
exception
   when others =>
      Ada.Command_Line.Set_Exit_Status (1);
end Control_Harness;
