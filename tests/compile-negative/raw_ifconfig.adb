with Omnid.Boundary.Ifconfig;
with Omnid.Ifconfig_Exec;
with Omnid.Privsep;
with Omnid.Sys;
procedure Raw_Ifconfig is
   function Dummy (Cmd : String; Args : Omnid.Sys.String_Vector) return Boolean is (False);
   function Execute is new Omnid.Ifconfig_Exec (Boolean, Dummy);
   Raw : Omnid.Privsep.Req_T;
   Wrong : constant Boolean := Execute (Raw);  -- must not compile
begin null; end Raw_Ifconfig;
