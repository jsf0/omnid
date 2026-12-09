--  Omnid.Cli — W4.6.3 port of src/bin/omnid.rs, the thin root-only
--  Unix-socket operator client.  The daemon call and renderer are also
--  the W5.2 control forwarder's behavioral contract: one implementation.
with Ada.Strings.Unbounded;
with Interfaces;
with Omnid.Jsonx;

package Omnid.Cli is
   package US renames Ada.Strings.Unbounded;
   package Jx renames Omnid.Jsonx;

   Sock : constant String := "/var/omnid/sock";
   function Socket_Path return String;

   type Call_R is record
      Ok    : Boolean := False;
      Value : Jx.Json_Value;
      Err   : US.Unbounded_String;
   end record;

   --  Req remains caller-owned.  On success, Value is caller-owned and
   --  must be released with Jx.Free_Json after Render_Response returns.
   function Daemon_Call
     (Req : Jx.Json_Value; Timeout : Interfaces.Unsigned_64) return Call_R;

   type Render_Result is record
      Code   : Natural := 0;
      Stdout : US.Unbounded_String;
      Stderr : US.Unbounded_String;
   end record;

   --  Pure operator rendering: no file-descriptor writes and no JSON
   --  ownership transfer.  Audit_Quiet is meaningful only for Op=audit.
   function Render_Response
     (Op          : String;
      Audit_Quiet : Boolean;
      CR          : in out Call_R) return Render_Result;

   procedure Run;
end Omnid.Cli;
