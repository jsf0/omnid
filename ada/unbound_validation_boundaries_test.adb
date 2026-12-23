with Ada.Command_Line;
with Ada.Directories;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Omnid.Cfg;
with Omnid.Sys;
with Omnid.Unbound;

procedure Unbound_Validation_Boundaries_Test is
   package US renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;
   package Sys renames Omnid.Sys;
   package Ub renames Omnid.Unbound;

   Root : constant String := Ada.Command_Line.Argument (1);
   Published_Root : constant String :=
     (if Ada.Command_Line.Argument_Count >= 2
      then Ada.Command_Line.Argument (2)
      else "/var/unbound/etc");
   Failures : Natural := 0;
   Test_Calls : Natural := 0;
   Exact_Len : Natural := 0;
   Exact_Padding : Natural := 0;

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   function Xs (N : Natural) return String is
      S : String (1 .. N) := (others => 'x');
   begin
      return S;
   end Xs;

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
      pragma Unreferenced (Path);
   begin
      Test_Calls := Test_Calls + 1;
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

   function Non_Native_Config (Value_Len : Natural) return Cfg.Config_T is
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C.Unbound.Present := True;
      C.Unbound.Enabled := False;
      C.Unbound.Mode_Native := False;
      Cfg.Rec_Maps.Insert (C.Unbound.Records, "host.example.com",
                           Xs (Value_Len));
      return C;
   end Non_Native_Config;

   function Native_Config (Padding : Natural) return Cfg.Config_T is
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C.Unbound.Present := True;
      C.Unbound.Enabled := False;
      C.Unbound.Mode_Native := True;
      C.Unbound.Native_Config := +
        ("# " & Xs (Padding) & " {{file:zone}}" & ASCII.LF);
      Cfg.Rec_Maps.Insert (C.Unbound.Native_Files, "zone", "zone-data");
      return C;
   end Native_Config;

begin
   if not Ada.Directories.Exists (Root) then
      Ada.Directories.Create_Directory (Root);
   end if;

   --  Derive the exact non-native value length from the real renderer.  This
   --  avoids baking renderer overhead into the test.
   declare
      Base : constant Cfg.Config_T := Non_Native_Config (1);
      R : constant Ub.Str_Result := Ub.Generate_At (Base, Published_Root);
   begin
      Check (R.Ok, "non-native-base",
             "ok=" & R.Ok'Image & " error=" & US.To_String (R.Err));
      if R.Ok then
         Exact_Len := Sys.Max_Hash_Input - (US.Length (R.Err) - 1);
      end if;
   end;

   if Exact_Len > 0 then
      declare
         C : constant Cfg.Config_T := Non_Native_Config (Exact_Len);
         R : constant Ub.Str_Result := Ub.Generate_At (C, Published_Root);
      begin
         Check (R.Ok and then US.Length (R.Err) = Sys.Max_Hash_Input,
                "non-native-exact-final",
                "ok=" & R.Ok'Image
                & " len=" & Natural'Image (US.Length (R.Err))
                & " error=" & US.To_String (R.Err));
      end;
      declare
         C : constant Cfg.Config_T := Non_Native_Config (Exact_Len + 1);
         R : constant Ub.Str_Result := Ub.Generate_At (C, Published_Root);
      begin
         Check (not R.Ok
                and then Contains (US.To_String (R.Err),
                                   "1 MiB state hash limit"),
                "non-native-over-final",
                "ok=" & R.Ok'Image & " error=" & US.To_String (R.Err));
      end;
      Test_Calls := 0;
      declare
         C : constant Cfg.Config_T := Non_Native_Config (Exact_Len);
         R : constant Ub.Str_Result :=
           Ub.Validate (C, Root, H_Test'Unrestricted_Access,
                        H_Iface'Unrestricted_Access, Published_Root);
      begin
         Check (R.Ok and then Test_Calls = 1,
                "non-native-exact-validation",
                "ok=" & R.Ok'Image & " calls=" & Natural'Image (Test_Calls)
                & " error=" & US.To_String (R.Err));
      end;
      Test_Calls := 0;
      declare
         C : constant Cfg.Config_T := Non_Native_Config (Exact_Len + 1);
         R : constant Ub.Str_Result :=
           Ub.Validate (C, Root, H_Test'Unrestricted_Access,
                        H_Iface'Unrestricted_Access, Published_Root);
      begin
         Check (not R.Ok and then Test_Calls = 0,
                "non-native-over-validation",
                "ok=" & R.Ok'Image & " calls=" & Natural'Image (Test_Calls)
                & " error=" & US.To_String (R.Err));
      end;
   end if;

   --  File markers contain File_Root in the rendered text.  Derive the exact
   --  published size, then validate through a deliberately longer staging root.
   declare
      Base : constant Cfg.Config_T := Native_Config (1);
      R : constant Ub.Str_Result := Ub.Generate_At (Base, Published_Root);
   begin
      Check (R.Ok, "file-marker-base",
             "ok=" & R.Ok'Image & " error=" & US.To_String (R.Err));
      if R.Ok then
         Exact_Padding := 1 + (Sys.Max_Hash_Input - US.Length (R.Err));
      end if;
   end;

   if Exact_Padding > 1 then
      declare
         C : constant Cfg.Config_T := Native_Config (Exact_Padding);
         R : constant Ub.Str_Result := Ub.Generate_At (C, Published_Root);
      begin
         Check (R.Ok and then US.Length (R.Err) = Sys.Max_Hash_Input,
                "file-marker-exact-final",
                "ok=" & R.Ok'Image
                & " len=" & Natural'Image (US.Length (R.Err))
                & " error=" & US.To_String (R.Err));
      end;
      declare
         C : constant Cfg.Config_T := Native_Config (Exact_Padding + 1);
         R : constant Ub.Str_Result := Ub.Generate_At (C, Published_Root);
      begin
         Check (not R.Ok
                and then Contains (US.To_String (R.Err),
                                   "1 MiB state hash limit"),
                "file-marker-over-final",
                "ok=" & R.Ok'Image & " error=" & US.To_String (R.Err));
      end;
      Test_Calls := 0;
      declare
         C : constant Cfg.Config_T := Native_Config (Exact_Padding);
         R : constant Ub.Str_Result :=
           Ub.Validate (C, Root, H_Test'Unrestricted_Access,
                        H_Iface'Unrestricted_Access, Published_Root);
      begin
         Check (R.Ok and then Test_Calls = 1,
                "file-marker-staging-independent",
                "ok=" & R.Ok'Image & " calls=" & Natural'Image (Test_Calls)
                & " error=" & US.To_String (R.Err));
      end;
   end if;

   if Failures = 0 then
      Ada.Text_IO.Put_Line ("validation-review OVERALL=0");
   else
      Ada.Text_IO.Put_Line
        ("validation-review OVERALL=" & Natural'Image (Failures));
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Unbound_Validation_Boundaries_Test;
