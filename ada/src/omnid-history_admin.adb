with Omnid.Process_Bridge;
with Omnid.Boundary.Processes;
with Interfaces;
package body Omnid.History_Admin is
   package B renames Omnid.Boundary.Processes;

   function Refused return Sys.Run_Result is
     ((Ok => False,
       Err => Sys.US.To_Unbounded_String ("rejected history-retention plan"),
       others => <>));

   function Invoke
     (Program : String; Args : Sys.String_Vector) return Sys.Run_Result is
     (Sys.Run_With_Limits
        (Program, Args, Interfaces.Unsigned_64 (120_000),
         Interfaces.Unsigned_64 (64 * 1024), Require_Utf8 => True));

   package Runner is new Omnid.Process_Bridge
     (Sys.Run_Result, Invoke, Refused);

   procedure Store_Arguments
     (A : in out Sys.String_Vector; Archive : String) is
   begin
      A.Append ("--history");
      A.Append ("/var/omnid/history");
      A.Append ("--archive");
      A.Append (Archive);
   end Store_Arguments;

   procedure Owner_Arguments (A : in out Sys.String_Vector) is
   begin
      A.Append ("--owner");
      A.Append ("_omnid:_omnid");
   end Owner_Arguments;

   procedure Recovery_Arguments (A : in out Sys.String_Vector) is
   begin
      A.Append ("--recovery");
      A.Append ("/var/omnid-priv/history-retention.json");
   end Recovery_Arguments;

   function Prune
     (Keep, Archive : String; Check : Boolean) return Sys.Run_Result is
      A : Sys.String_Vector;
   begin
      Store_Arguments (A, Archive);
      A.Append ("--committed");
      A.Append ("/var/omnid/committed.conf");
      A.Append ("--lock");
      A.Append ("/var/omnid/lock");
      Owner_Arguments (A);
      A.Append ("--keep");
      A.Append (Keep);
      Recovery_Arguments (A);
      if Check then
         A.Append ("--check");
      end if;
      return Runner.Submit (B.History_Prune, A);
   end Prune;

   function Restore
     (Archive, Replaced : String) return Sys.Run_Result is
      A : Sys.String_Vector;
   begin
      Store_Arguments (A, Archive);
      A.Append ("--lock");
      A.Append ("/var/omnid/lock");
      Owner_Arguments (A);
      A.Append ("--replaced");
      A.Append (Replaced);
      Recovery_Arguments (A);
      A.Append ("--restore");
      return Runner.Submit (B.History_Restore, A);
   end Restore;
end Omnid.History_Admin;
