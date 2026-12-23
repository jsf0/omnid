with Ada.Command_Line;
with Ada.Directories;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Omnid.Cfg;
with Omnid.Dhcpd;
with Omnid.Pf;
with Omnid.Registry;
with Omnid.Sys;
with Omnid.Unbound;

procedure Audit_Fix_Validation_Prepared is
   package US renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;
   package Pf renames Omnid.Pf;
   package Dhcpd renames Omnid.Dhcpd;
   package Ub renames Omnid.Unbound;
   package Reg renames Omnid.Registry;
   package Sys renames Omnid.Sys;

   use type Sys.Read_Kind;

   Root : constant String := Ada.Command_Line.Argument (1);
   Failures : Natural := 0;
   Invocation : Natural := 0;
   Nested_Done : Boolean := False;
   Nested_Ok : Boolean := False;

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   procedure Check (Condition : Boolean; Name, Detail : String) is
   begin
      if Condition then
         Ada.Text_IO.Put_Line ("PASS " & Name);
      else
         Ada.Text_IO.Put_Line ("FAIL " & Name & ": " & Detail);
         Failures := Failures + 1;
      end if;
   end Check;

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

   function Read_Text (Path : String) return String is
      R : constant Sys.Read_Result :=
        Sys.Read_Regfile_Capped (Path, Sys.Artifact_Read_Cap);
   begin
      if R.Kind = Sys.Read_Ok then
         return US.To_String (R.Content);
      end if;
      return "<read-error>";
   end Read_Text;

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

   Config_A, Config_B : Cfg.Config_T := Cfg.Empty_Config;
   Ops : Reg.Ops_Bundle;
   Native_A, Native_B : Reg.Prepared_Set;
   Txn_A : constant String := "t0123456789ab";
   Txn_B : constant String := "t1123456789ab";

   Pf_1, Pf_2 : US.Unbounded_String;
   Dhcp_1, Dhcp_2 : US.Unbounded_String;
   Ub_Main_1, Ub_Main_2 : US.Unbounded_String;
   Ub_Native_1, Ub_Native_2 : US.Unbounded_String;
   Outer_Pf_Observed : US.Unbounded_String;

   function H_Pf (Path : String) return Pf.Run_R is
   begin
      if Invocation = 1 then
         Pf_1 := +Path;
         if not Nested_Done then
            Nested_Done := True;
            Invocation := 2;
            declare
               R : constant Reg.Str_Result :=
                 Reg.Validate_Prepared (Config_B, Txn_B, Root, Ops, Native_B);
            begin
               Nested_Ok := R.Ok;
            end;
            Invocation := 1;
            Outer_Pf_Observed := +Read_Text (US.To_String (Pf_1));
         end if;
      else
         Pf_2 := +Path;
      end if;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String);
   end H_Pf;

   function H_Dhcpd (Path : String) return Dhcpd.Run_R is
   begin
      if Invocation = 1 then
         Dhcp_1 := +Path;
      else
         Dhcp_2 := +Path;
      end if;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Dhcpd;

   function H_Unbound (Path : String) return Ub.Run_R is
      Native_Path : constant String :=
        Parent_Dir (Path) & "/unbound-file-zone";
   begin
      if Invocation = 1 then
         Ub_Main_1 := +Path;
         Ub_Native_1 := +Native_Path;
      else
         Ub_Main_2 := +Path;
         Ub_Native_2 := +Native_Path;
      end if;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Unbound;

   procedure Make_Config (C : in out Cfg.Config_T) is
   begin
      C := Cfg.Empty_Config;
      C.Dhcpd.Present := True;
      C.Dhcpd.Enabled := False;
      C.Unbound.Present := True;
      C.Unbound.Enabled := False;
      C.Unbound.Mode_Native := True;
      C.Unbound.Native_Config := +("server:" & ASCII.LF
        & "    # {{file:zone}}" & ASCII.LF);
      Cfg.Rec_Maps.Insert (C.Unbound.Native_Files, "zone", "native-A");
   end Make_Config;

begin
   if not Ada.Directories.Exists (Root) then
      Ada.Directories.Create_Directory (Root);
   end if;

   Make_Config (Config_A);
   Make_Config (Config_B);
   Ops.Pf_Validate := H_Pf'Unrestricted_Access;
   Ops.Dhcpd_Test := H_Dhcpd'Unrestricted_Access;
   Ops.Unbound_Test := H_Unbound'Unrestricted_Access;
   Ops.Unbound_Iface := H_Iface'Unrestricted_Access;

   Invocation := 1;
   declare
      R : constant Reg.Str_Result :=
        Reg.Validate_Prepared (Config_A, Txn_A, Root, Ops, Native_A);
   begin
      Check (R.Ok, "prepared-outer", "error=" & US.To_String (R.Err));
   end;
   Check (Nested_Ok, "prepared-nested", "");
   Check (US.To_String (Pf_1) /= US.To_String (Pf_2)
          and then US.To_String (Dhcp_1) /= US.To_String (Dhcp_2)
          and then US.To_String (Ub_Main_1) /= US.To_String (Ub_Main_2)
          and then US.To_String (Ub_Native_1)
              /= US.To_String (Ub_Native_2)
          and then Contains (US.To_String (Outer_Pf_Observed), Txn_A),
          "prepared-validation-isolation",
          "pf=" & US.To_String (Pf_1) & " / " & US.To_String (Pf_2)
          & " dhcp=" & US.To_String (Dhcp_1) & " / "
          & US.To_String (Dhcp_2)
          & " unbound=" & US.To_String (Ub_Main_1) & " / "
          & US.To_String (Ub_Main_2)
          & " native=" & US.To_String (Ub_Native_1) & " / "
          & US.To_String (Ub_Native_2)
          & " outer-observed-txn=" & Txn_A);

   if Failures = 0 then
      Ada.Text_IO.Put_Line ("prepared-validation OVERALL=0");
   else
      Ada.Text_IO.Put_Line
        ("prepared-validation OVERALL=" & Natural'Image (Failures));
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Audit_Fix_Validation_Prepared;
