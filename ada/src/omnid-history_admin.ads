with Omnid.Sys;
package Omnid.History_Admin is
   --  Root-only local administration.  No caller-selected executable crosses
   --  the process boundary and no daemon/control operation is added.
   function Prune
     (Keep, Archive : String; Check : Boolean) return Sys.Run_Result;
   function Restore
     (Archive, Replaced : String) return Sys.Run_Result;
end Omnid.History_Admin;
