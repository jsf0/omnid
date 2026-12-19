with Ada.Text_IO; use Ada.Text_IO;
with Omnid.Boundary.Ifconfig;
procedure Boundary_Plan_Test is
   package B renames Omnid.Boundary.Ifconfig;
   procedure Expect (Condition : Boolean; Label_Text : String) is
   begin
      if not Condition then raise Program_Error with Label_Text; end if;
   end Expect;
   procedure Check_Show (Name : String; Expected : Boolean) is
      R : constant B.Decision := B.Show (Name);
   begin
      Expect (B.Accepted (R) = Expected, "show decision");
      if B.Accepted (R) then
         declare P : constant B.Exec_Plan := B.Value (R); begin
            Expect (B.Program = "/sbin/ifconfig" and then B.Argc (P) = 1
                    and then B.Arg (P, 1) = Name, "exact show command");
         end;
      end if;
   end Check_Show;
   procedure Check_Alias (Name, Addr : String; Prefix : Natural;
                          Expected : Boolean; Operand : String := "") is
      R : constant B.Decision := B.Add_Alias (Name, Addr, Prefix);
   begin
      Expect (B.Accepted (R) = Expected, "alias decision");
      if B.Accepted (R) then
         declare P : constant B.Exec_Plan := B.Value (R); begin
            Expect (B.Argc (P) = 4 and then B.Arg (P, 1) = Name
                    and then B.Arg (P, 2) = "inet" and then B.Arg (P, 3) = Operand
                    and then B.Arg (P, 4) = "alias", "exact alias command");
         end;
      end if;
   end Check_Alias;
   Shifted : constant String (44 .. 46) := "lo0";
   High : constant String (Integer'Last - 6 .. Integer'Last) := "1.2.3.4";
   Long_Name : constant String (1 .. 16) := (others => 'a');
begin
   Check_Show (Shifted, True); Check_Show (Long_Name (2 .. 16), True);
   Check_Show (Long_Name, False); Check_Show ("", False); Check_Show ("lo-0", False);
   Check_Alias (Shifted, High, 32, True, "1.2.3.4/32");
   Check_Alias ("lo0", "0.0.0.0", 0, True, "0.0.0.0/0");
   Check_Alias ("lo0", "255.255.255.255", 32, True, "255.255.255.255/32");
   Check_Alias ("lo0", "192.0.2.3", 9, True, "192.0.2.3/9");
   Check_Alias ("lo0", "192.0.2.3", 10, True, "192.0.2.3/10");
   Check_Alias ("lo0", "192.0.2.3", 33, False);
   Check_Alias ("lo0", "192.0.2.3", Natural'Last, False);
   Check_Alias ("", "192.0.2.3", 24, False);
   Check_Alias ("lo0", "192.0.2.256", 24, False);
   Check_Alias ("lo0", "192.0.02.3", 24, False);
   Put_Line ("PASS exact private ifconfig plans");
end Boundary_Plan_Test;
