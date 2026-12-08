--  Omnid.Daemon — W4.6.3 resident control-plane wiring (src/bin/
--  omnidd.rs): supervisor, privileged parent, sysctl-setter, hardened
--  child, client dispatch, watcher and commit-confirm tasks.
with Omnid.Jsonx;
with Omnid.Store;

package Omnid.Daemon is
   Child_User : constant String := "_omnid";
   Max_Priv_Line : constant := 2**20;
   Max_Client_Line : constant := 4 * 2**20;

   --  Testable request plane.  The caller owns Req and releases the
   --  returned document after rendering it.
   function Dispatch
     (Req : Omnid.Jsonx.Json_Value; S : Omnid.Store.Store_T)
     return Omnid.Jsonx.Json_Value;

   procedure Run;
end Omnid.Daemon;
