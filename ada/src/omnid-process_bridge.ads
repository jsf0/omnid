with Omnid.Boundary.Processes;
with Omnid.Sys;
generic
   type Reply is private;
   with function Run (Program : String; Args : Sys.String_Vector) return Reply;
   with function Refused return Reply;
package Omnid.Process_Bridge is
   package B renames Omnid.Boundary.Processes;
   -- The only interface to the runner accepts a private plan, not a caller-selected program.
   function Execute (P : B.Plan) return Reply;
   function Submit (K : B.Action; Arguments : Sys.String_Vector) return Reply;
end Omnid.Process_Bridge;
