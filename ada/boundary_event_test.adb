with Ada.Text_IO; use Ada.Text_IO;
with Omnid.Public_Event;
procedure Boundary_Event_Test is
   package E renames Omnid.Public_Event;
   Good : constant E.Event := E.Prepare ("CONFIG_OK", "ready", "{""seq"":7}");
   Bad : constant E.Event := E.Prepare ("CONFIG_OK", "ready", "{""payload"":{""private_key"":""not public""}}");
begin
   if not E.Accepted (Good) or else E.Data (Good) /= "{""seq"":7}" or else E.Accepted (Bad) or else
      E.Accepted (E.Prepare ("X", "a" & ASCII.LF & "b", "{}")) or else
      E.Accepted (E.Prepare ("X", "ready", "{}" & ASCII.LF & "{}")) then raise Program_Error; end if;
   if not E.Accepted (E.Prepare ("X", "ready", "[1,2]")) then null; else raise Program_Error; end if;
   Put_Line ("PASS public event requires complete JSON and cannot expose labelled secret fields");
end Boundary_Event_Test;
