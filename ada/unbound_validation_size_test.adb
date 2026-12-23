with Ada.Command_Line;
with Ada.Directories;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Omnid.Cfg;
with Omnid.Sys;
with Omnid.Unbound;

procedure Unbound_Validation_Size_Test is
   package US renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;
   package Sys renames Omnid.Sys;
   package Ub renames Omnid.Unbound;

   use type Sys.Read_Kind;

   Root : constant String := Ada.Command_Line.Argument (1);
   Failures : Natural := 0;
   Test_Calls : Natural := 0;
   Observed_Size : Natural := 0;
   Observed_Ok : Boolean := False;

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   function Contains (Text, Needle : String) return Boolean is
   begin
      if Needle'Length = 0 then
         return True;
      end if;
      if Text'Length < Needle'Length then
         return False;
      end if;
      for I in Text'First .. Text'Last - Needle'Length + 1 loop
         if Text (I .. I + Needle'Length - 1) = Needle then
            return True;
         end if;
      end loop;
      return False;
   end Contains;

   procedure Check (Condition : Boolean; Name, Detail : String) is
   begin
      if Condition then
         Ada.Text_IO.Put_Line ("PASS " & Name);
      else
         Ada.Text_IO.Put_Line ("FAIL " & Name & ": " & Detail);
         Failures := Failures + 1;
      end if;
   end Check;

   function H_Test (Path : String) return Ub.Run_R is
      R : constant Sys.Read_Result :=
        Sys.Read_Regfile_Capped (Path, Sys.Artifact_Read_Cap);
   begin
      Test_Calls := Test_Calls + 1;
      Observed_Ok := R.Kind = Sys.Read_Ok;
      Observed_Size := (if Observed_Ok then US.Length (R.Content) else 0);
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Test;

   function H_Iface (Ifn : String) return Ub.Iface_R is
      pragma Unreferenced (Ifn);
   begin
      return (Ok => True, Addrs => Cfg.Str_Vector.Empty_Vector,
              Err => US.Null_Unbounded_String);
   end H_Iface;

   function Comment_Doc (Len : Natural; Ends_LF : Boolean)
     return US.Unbounded_String
   is
      S : String (1 .. Len) := (others => 'x');
   begin
      S (1) := '#';
      if Ends_LF then
         S (Len) := ASCII.LF;
      end if;
      return US.To_Unbounded_String (S);
   end Comment_Doc;

   procedure Run_Case
     (Name : String; Doc_Len : Natural; Ends_LF, Want_Ok : Boolean)
   is
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C.Unbound.Present := True;
      C.Unbound.Enabled := False;
      C.Unbound.Mode_Native := True;
      C.Unbound.Native_Config := Comment_Doc (Doc_Len, Ends_LF);
      Test_Calls := 0;
      Observed_Size := 0;
      Observed_Ok := False;
      declare
         R : constant Ub.Str_Result :=
           Ub.Validate (C, Root, H_Test'Unrestricted_Access,
                        H_Iface'Unrestricted_Access);
      begin
         if Want_Ok then
            Check (R.Ok and then Test_Calls = 1
                   and then Observed_Ok
                   and then Observed_Size = Sys.Max_Hash_Input,
                   Name,
                   "ok=" & R.Ok'Image
                   & " calls=" & Natural'Image (Test_Calls)
                   & " observed=" & Natural'Image (Observed_Size)
                   & " error=" & US.To_String (R.Err));
         else
            Check (not R.Ok and then Test_Calls = 0
                   and then Contains (US.To_String (R.Err),
                                      "1 MiB state hash limit"),
                   Name,
                   "ok=" & R.Ok'Image
                   & " calls=" & Natural'Image (Test_Calls)
                   & " error=" & US.To_String (R.Err));
         end if;
      end;
   end Run_Case;

begin
   if not Ada.Directories.Exists (Root) then
      Ada.Directories.Create_Directory (Root);
   end if;

   --  The banner is 119 bytes.  Both final-LF forms therefore have
   --  distinct exact-limit document lengths.
   Run_Case ("unbound-exact-with-lf",
             Sys.Max_Hash_Input - 119, True, True);
   Run_Case ("unbound-exact-without-lf",
             Sys.Max_Hash_Input - 119 - 1, False, True);
   Run_Case ("unbound-over-with-lf",
             Sys.Max_Hash_Input - 119 + 1, True, False);
   Run_Case ("unbound-over-without-lf",
             Sys.Max_Hash_Input - 119, False, False);

   if Failures = 0 then
      Ada.Text_IO.Put_Line ("unbound-size OVERALL=0");
   else
      Ada.Text_IO.Put_Line
        ("unbound-size OVERALL=" & Natural'Image (Failures));
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Unbound_Validation_Size_Test;
