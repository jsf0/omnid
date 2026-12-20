with Omnid.Sys;
package Omnid.Chown_Exec is
   --  Fixed bootstrap ownership operations; no caller-selected executable,
   --  owner, option, or pathname crosses into the process runner.
   function Tree return Sys.Run_Result;
   function Iked_Owner return Sys.Run_Result;
   function Gnmi_Owner return Sys.Run_Result;
end Omnid.Chown_Exec;
