with Omnid.Process_Bridge;
with Omnid.Boundary.Processes;
package body Omnid.Chown_Exec is
   package B renames Omnid.Boundary.Processes;

   function Refused return Sys.Run_Result is
     ((Ok => False, Err => Sys.US.To_Unbounded_String ("rejected chown plan"), others => <>));
   function Invoke (Program : String; Args : Sys.String_Vector) return Sys.Run_Result is
     (Sys.Run (Program, Args));
   package Runner is new Omnid.Process_Bridge (Sys.Run_Result, Invoke, Refused);

   function Tree return Sys.Run_Result is
      A : Sys.String_Vector;
   begin
      A.Append ("-R");
      A.Append ("_omnid:_omnid");
      A.Append ("/var/omnid");
      A.Append ("/etc/omnid");
      return Runner.Submit (B.Chown_Tree, A);
   end Tree;

   function Iked_Owner return Sys.Run_Result is
      A : Sys.String_Vector;
   begin
      A.Append ("root:wheel");
      A.Append ("/var/omnid/artifacts/iked.conf");
      return Runner.Submit (B.Chown_Iked, A);
   end Iked_Owner;

   function Gnmi_Owner return Sys.Run_Result is
      A : Sys.String_Vector;
   begin
      A.Append ("root:wheel");
      A.Append ("/var/omnid/gnmi-token");
      return Runner.Submit (B.Chown_Gnmi, A);
   end Gnmi_Owner;
end Omnid.Chown_Exec;
