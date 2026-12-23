with Ada.Command_Line;
with Ada.Directories;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Omnid.Cfg;
with Omnid.Dhcpd;
with Omnid.Pf;
with Omnid.Sys;
with Omnid.Unbound;

procedure Audit_Fix_Validation_Paths is
   package US renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;
   package Sys renames Omnid.Sys;
   package Pf renames Omnid.Pf;
   package Dhcpd renames Omnid.Dhcpd;
   package Ub renames Omnid.Unbound;

   use type Sys.Read_Kind;

   Root : constant String := Ada.Command_Line.Argument (1);
   Failures : Natural := 0;

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   function Read_Text (Path : String) return String is
      R : constant Sys.Read_Result :=
        Sys.Read_Regfile_Capped (Path, Sys.Artifact_Read_Cap);
   begin
      if R.Kind = Sys.Read_Ok then
         return US.To_String (R.Content);
      end if;
      return "<read-error>";
   end Read_Text;

   procedure Check (Condition : Boolean; Name, Detail : String) is
   begin
      if Condition then
         Ada.Text_IO.Put_Line ("PASS " & Name);
      else
         Ada.Text_IO.Put_Line ("FAIL " & Name & ": " & Detail);
         Failures := Failures + 1;
      end if;
   end Check;

   function Ok_Pf return Pf.Run_R is
   begin
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String);
   end Ok_Pf;

   function Ok_Dhcpd return Dhcpd.Run_R is
   begin
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end Ok_Dhcpd;

   function Ok_Unbound return Ub.Run_R is
   begin
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end Ok_Unbound;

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

   function Parent_Dir (Path : String) return String is
   begin
      for I in reverse Path'Range loop
         if Path (I) = '/' then
            if I = Path'First then
               return "/";
            end if;
            return Path (Path'First .. I - 1);
         end if;
      end loop;
      return ".";
   end Parent_Dir;

   function H_Iface (Ifn : String) return Ub.Iface_R is
      pragma Unreferenced (Ifn);
   begin
      return (Ok => True, Addrs => Cfg.Str_Vector.Empty_Vector,
              Err => US.Null_Unbounded_String);
   end H_Iface;

   --  A callback re-enters validation before the outer privileged read.
   --  This is the C1 interleaving without relying on task scheduling.
   Pf_Calls : Natural := 0;
   Pf_First_Path, Pf_Second_Path : US.Unbounded_String;
   Pf_Outer_Observed : US.Unbounded_String;
   Pf_Nested_Ok : Boolean := False;

   function H_Pf (Path : String) return Pf.Run_R is
   begin
      Pf_Calls := Pf_Calls + 1;
      if Pf_Calls = 1 then
         Pf_First_Path := +Path;
         declare
            R : constant Pf.Str_Result :=
              Pf.Validate ("B", Root, H_Pf'Unrestricted_Access);
         begin
            Pf_Nested_Ok := R.Ok;
         end;
         Pf_Outer_Observed := +Read_Text (Path);
      else
         Pf_Second_Path := +Path;
      end if;
      return Ok_Pf;
   end H_Pf;

   procedure Run_Pf is
      R : constant Pf.Str_Result :=
        Pf.Validate ("A", Root, H_Pf'Unrestricted_Access);
   begin
      Check (R.Ok and then Pf_Nested_Ok and then Pf_Calls = 2
             and then US.To_String (Pf_First_Path)
                 /= US.To_String (Pf_Second_Path)
             and then US.To_String (Pf_Outer_Observed) = "A",
             "pf-validation-isolation",
             "calls=" & Natural'Image (Pf_Calls)
             & " first=" & US.To_String (Pf_First_Path)
             & " second=" & US.To_String (Pf_Second_Path)
             & " observed=" & US.To_String (Pf_Outer_Observed));
   end Run_Pf;

   Dhcpd_Calls : Natural := 0;
   Dhcpd_First_Path, Dhcpd_Second_Path : US.Unbounded_String;
   Dhcpd_Outer_Observed : US.Unbounded_String;
   Dhcpd_Nested_Ok : Boolean := False;

   function H_Dhcpd (Path : String) return Dhcpd.Run_R is
   begin
      Dhcpd_Calls := Dhcpd_Calls + 1;
      if Dhcpd_Calls = 1 then
         Dhcpd_First_Path := +Path;
         declare
            R : constant Dhcpd.Str_Result :=
              Dhcpd.Validate_Text ("B", Root,
                                   H_Dhcpd'Unrestricted_Access);
         begin
            Dhcpd_Nested_Ok := R.Ok;
         end;
         Dhcpd_Outer_Observed := +Read_Text (Path);
      else
         Dhcpd_Second_Path := +Path;
      end if;
      return Ok_Dhcpd;
   end H_Dhcpd;

   procedure Run_Dhcpd is
      R : constant Dhcpd.Str_Result :=
        Dhcpd.Validate_Text ("A", Root, H_Dhcpd'Unrestricted_Access);
   begin
      Check (R.Ok and then Dhcpd_Nested_Ok and then Dhcpd_Calls = 2
             and then US.To_String (Dhcpd_First_Path)
                 /= US.To_String (Dhcpd_Second_Path)
             and then US.To_String (Dhcpd_Outer_Observed) = "A",
             "dhcpd-validation-isolation",
             "calls=" & Natural'Image (Dhcpd_Calls)
             & " first=" & US.To_String (Dhcpd_First_Path)
             & " second=" & US.To_String (Dhcpd_Second_Path)
             & " observed=" & US.To_String (Dhcpd_Outer_Observed));
   end Run_Dhcpd;

   Ub_Config_B : Cfg.Config_T := Cfg.Empty_Config;
   Ub_Calls : Natural := 0;
   Ub_First_Main, Ub_Second_Main : US.Unbounded_String;
   Ub_First_Native, Ub_Second_Native : US.Unbounded_String;
   Ub_Outer_Main_Observed, Ub_Outer_Native_Observed : US.Unbounded_String;
   Ub_Nested_Ok : Boolean := False;

   function H_Unbound (Path : String) return Ub.Run_R is
      Native_Path : constant String :=
        Parent_Dir (Path) & "/unbound-file-zone";
   begin
      Ub_Calls := Ub_Calls + 1;
      if Ub_Calls = 1 then
         Ub_First_Main := +Path;
         Ub_First_Native := +Native_Path;
         declare
            R : constant Ub.Str_Result :=
              Ub.Validate (Ub_Config_B, Root,
                           H_Unbound'Unrestricted_Access,
                           H_Iface'Unrestricted_Access);
         begin
            Ub_Nested_Ok := R.Ok;
         end;
         Ub_Outer_Main_Observed := +Read_Text (Path);
         Ub_Outer_Native_Observed := +Read_Text (Native_Path);
      else
         Ub_Second_Main := +Path;
         Ub_Second_Native := +Native_Path;
      end if;
      return Ok_Unbound;
   end H_Unbound;

   procedure Make_Ub_Config
     (C : in out Cfg.Config_T; Marker : String)
   is
   begin
      C := Cfg.Empty_Config;
      C.Unbound.Present := True;
      C.Unbound.Enabled := False;
      C.Unbound.Mode_Native := True;
      C.Unbound.Native_Config := +("server:" & ASCII.LF
        & "    # {{file:zone}}" & ASCII.LF
        & "# " & Marker & ASCII.LF);
      Cfg.Rec_Maps.Insert (C.Unbound.Native_Files, "zone", Marker);
   end Make_Ub_Config;

   procedure Run_Unbound is
      C_A : Cfg.Config_T := Cfg.Empty_Config;
   begin
      Make_Ub_Config (C_A, "A");
      Make_Ub_Config (Ub_Config_B, "B");
      Ub_Calls := 0;
      Ub_Nested_Ok := False;
      declare
         R : constant Ub.Str_Result :=
           Ub.Validate (C_A, Root, H_Unbound'Unrestricted_Access,
                        H_Iface'Unrestricted_Access);
      begin
         Check (R.Ok and then Ub_Nested_Ok and then Ub_Calls = 2
                and then US.To_String (Ub_First_Main)
                    /= US.To_String (Ub_Second_Main)
                and then US.To_String (Ub_First_Native)
                    /= US.To_String (Ub_Second_Native)
                and then Contains (US.To_String (Ub_Outer_Main_Observed),
                                   "# A")
                and then US.To_String (Ub_Outer_Native_Observed) = "A",
                "unbound-validation-isolation",
                "calls=" & Natural'Image (Ub_Calls)
                & " first-main=" & US.To_String (Ub_First_Main)
                & " second-main=" & US.To_String (Ub_Second_Main)
                & " first-native=" & US.To_String (Ub_First_Native)
                & " second-native=" & US.To_String (Ub_Second_Native)
                & " native-observed="
                & US.To_String (Ub_Outer_Native_Observed));
      end;
   end Run_Unbound;

begin
   if not Ada.Directories.Exists (Root) then
      Ada.Directories.Create_Directory (Root);
   end if;
   Run_Pf;
   Run_Dhcpd;
   Run_Unbound;
   if Failures = 0 then
      Ada.Text_IO.Put_Line ("validation-paths OVERALL=0");
   else
      Ada.Text_IO.Put_Line
        ("validation-paths OVERALL=" & Natural'Image (Failures));
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Audit_Fix_Validation_Paths;
