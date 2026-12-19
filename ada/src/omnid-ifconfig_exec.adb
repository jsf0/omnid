function Omnid.Ifconfig_Exec (P : Omnid.Boundary.Ifconfig.Exec_Plan) return Result_Type is
   package B renames Omnid.Boundary.Ifconfig;
   Args : Omnid.Sys.String_Vector;
begin
   for I in 1 .. B.Argc (P) loop
      Args.Append (B.Arg (P, I));
   end loop;
   return Run (B.Program, Args);
end Omnid.Ifconfig_Exec;
