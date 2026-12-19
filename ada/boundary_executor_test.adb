--  No command is executed: instantiate the same admission-to-exec bridge
--  used by the parent with a recording sink.
with Ada.Text_IO; use Ada.Text_IO;
with Omnid.Boundary.Ifconfig;
with Omnid.Ifconfig_Submit;
with Omnid.Sys;
procedure Boundary_Executor_Test is
   package B renames Omnid.Boundary.Ifconfig;
   Calls : Natural := 0;
   function Record_Call (Cmd : String; Args : Omnid.Sys.String_Vector) return Boolean is
   begin
      Calls := Calls + 1;
      if Cmd /= "/sbin/ifconfig" or else Args.Element (1) /= "lo0" then
         raise Program_Error with "wrong executable/interface";
      end if;
      if Calls = 1 then
         return Natural (Args.Length) = 1;
      end if;
      return Natural (Args.Length) = 4 and then Args.Element (2) = "inet"
        and then Args.Element (3) = "192.0.2.1/24" and then Args.Element (4) = "alias";
   end Record_Call;
   function Refuse return Boolean is (False);
   function Submit is new Omnid.Ifconfig_Submit (Boolean, Record_Call, Refuse);
begin
   if Submit (B.Show ("")) or else Submit (B.Add_Alias ("lo0", "invalid", 24))
     or else Calls /= 0 then raise Program_Error with "dispatch on rejection"; end if;
   if not Submit (B.Show ("lo0")) or else not Submit (B.Add_Alias ("lo0", "192.0.2.1", 24))
     or else Calls /= 2 then raise Program_Error with "accepted command mismatch"; end if;
   Put_Line ("PASS checked executor: zero calls on rejection; exact show and alias argv");
end Boundary_Executor_Test;
