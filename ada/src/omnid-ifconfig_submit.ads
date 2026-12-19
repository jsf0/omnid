with Omnid.Boundary.Ifconfig;
with Omnid.Sys;
generic
   type Result_Type is private;
   with function Run (Cmd : String; Args : Omnid.Sys.String_Vector) return Result_Type;
   with function Refuse return Result_Type;
function Omnid.Ifconfig_Submit (D : Omnid.Boundary.Ifconfig.Decision) return Result_Type;
