with Ada.Strings.Unbounded;
package Omnid.Public_Event is
   type Event (<>) is private;
   function Prepare (Tag, Message, Json : String) return Event;
   function Accepted (E : Event) return Boolean;
   function Tag (E : Event) return String;
   function Message (E : Event) return String;
   function Data (E : Event) return String;
   function Acceptable_Data (Json : String) return Boolean;
private
   package US renames Ada.Strings.Unbounded;
   type Event is record Ok : Boolean := False; Ev, Msg, Payload : US.Unbounded_String; end record;
   function Accepted (E : Event) return Boolean is (E.Ok);
   function Tag (E : Event) return String is (US.To_String (E.Ev));
   function Message (E : Event) return String is (US.To_String (E.Msg));
   function Data (E : Event) return String is (US.To_String (E.Payload));
end Omnid.Public_Event;