--  Omnid.Cli — W4.6.3 port of src/bin/omnid.rs, the thin root-only
--  Unix-socket operator client.
package Omnid.Cli is
   Sock : constant String := "/var/omnid/sock";
   function Socket_Path return String;
   procedure Run;
end Omnid.Cli;
