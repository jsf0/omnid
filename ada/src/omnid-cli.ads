--  Omnid.Cli — W4.6.3 port of src/bin/omnid.rs, the thin root-only
--  Unix-socket operator client.  The daemon call and renderer are also
--  the W5.2 control forwarder's behavioral contract: one implementation.
with Ada.Containers.Indefinite_Ordered_Maps;
with Ada.Strings.Unbounded;
with Interfaces;
with Omnid.Jsonx;
with Omnid.Sys;

package Omnid.Cli is
   package US renames Ada.Strings.Unbounded;
   package Jx renames Omnid.Jsonx;

   Sock : constant String := "/var/omnid/sock";
   function Socket_Path return String;
   function Display_Text (S : String) return String;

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

   --  One shared local/control follow poll.  State carries only this
   --  stream's seen-line set; every poll owns and releases its own JSON.
   type Log_Follow_State is private;
   function Poll_Log_Follow
     (State       : in out Log_Follow_State;
      Count       : Interfaces.Unsigned_64;
      Min_Present : Boolean;
      Min         : String;
      Raw         : Boolean) return Render_Result;

   --  Pure operator rendering: no file-descriptor writes and no JSON
   --  ownership transfer.  Audit_Quiet is meaningful only for Op=audit.
   function Render_Response
     (Op          : String;
      Audit_Quiet : Boolean;
      CR          : in out Call_R) return Render_Result;

   procedure Run;

private
   package Seen_Maps is new Ada.Containers.Indefinite_Ordered_Maps
     (Key_Type => String, Element_Type => Boolean);
   type Log_Follow_State is record
      Seen : Seen_Maps.Map;
      Order : Sys.String_Vector;
   end record;
end Omnid.Cli;