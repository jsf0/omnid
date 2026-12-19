with Omnid.Boundary.Ifconfig;
with Omnid.Sys;
--  The only bridge from these two admitted operations to exec. The positive
--  type has no public constructors. A runner can be recorded without fork.
generic
   type Result_Type is private;
   with function Run (Cmd : String; Args : Omnid.Sys.String_Vector) return Result_Type;
function Omnid.Ifconfig_Exec (P : Omnid.Boundary.Ifconfig.Exec_Plan) return Result_Type;
