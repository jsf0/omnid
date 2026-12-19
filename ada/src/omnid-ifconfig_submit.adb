with Omnid.Ifconfig_Exec;
function Omnid.Ifconfig_Submit (D : Omnid.Boundary.Ifconfig.Decision) return Result_Type is
   package B renames Omnid.Boundary.Ifconfig;
   function Execute is new Omnid.Ifconfig_Exec (Result_Type, Run);
begin
   if not B.Accepted (D) then return Refuse; end if;
   return Execute (B.Value (D));
end Omnid.Ifconfig_Submit;
