--  Omnid.Controlsrv — W5.2 Unix control listener/forwarder.
with Ada.Strings.Unbounded;
with Omnid.Boundary.Control;
with Omnid.Cli;

package Omnid.Controlsrv is
   package BC renames Omnid.Boundary.Control;
   package US renames Ada.Strings.Unbounded;

   type Forward_Result is record
      Decision : BC.Decision_Kind :=
        BC.Rejected;
      Op       : BC.Operation := BC.Op_Unknown;
      Render   : Omnid.Cli.Render_Result;
   end record;

   --  Authenticate and, only on Accepted, forward a finite operation through
   --  Omnid.Cli's existing daemon call and renderer. Streaming follow is
   --  dispatched by the connection handler; there is no direct privileged path.
   function Forward (Q : BC.Request) return Forward_Result;

   --  OMNID/1 response: outcome, operation, exit code, stdout, stderr.
   function Encode_Response (R : Forward_Result) return String;

   procedure Run;
end Omnid.Controlsrv;
