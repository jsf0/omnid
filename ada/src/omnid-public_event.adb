with Omnid.Jsonx; with Omnid.Boundary.Public_Output;
with Ada.Strings.Unbounded;
package body Omnid.Public_Event is
   package J renames Omnid.Jsonx; package O renames Omnid.Boundary.Public_Output;
   use type J.Json_Kind;
   function Visible (V : J.Json_Value; Depth : Natural) return Boolean is
   begin
      if Depth > 64 then return False; end if;
      if V.Kind = J.J_Obj then
         for It in V.O.Iterate loop
            if not O.Public_Key (J.Json_Object_Maps.Key (It)) or else
              not Visible (J.Json_Object_Maps.Element (It).all, Depth + 1) then return False; end if;
         end loop;
      elsif V.Kind = J.J_Arr then
         for Item of V.A loop if not Visible (Item.all, Depth + 1) then return False; end if; end loop;
      elsif V.Kind = J.J_Str then
         return O.Printable (Ada.Strings.Unbounded.To_String (V.S), O.Field);
      end if;
      return True;
   end Visible;
   function Prepare (Tag, Message, Json : String) return Event is
      E : Event;
   begin
      if not O.Event_Tag (Tag) or else Message'Length > 16 * 1024 or else not O.Printable (Message, O.Field)
        or else Json'Length > 2**20 or else not O.Printable (Json, O.Field) then return E; end if;
      declare P : J.Parse_Result := J.Parse_Ok (Json); begin
         if P.Ok and then P.Value.Kind = J.J_Obj and then Visible (P.Value, 1) then
            E := (True, US.To_Unbounded_String (Tag), US.To_Unbounded_String (Message), US.To_Unbounded_String (Json));
         end if;
         J.Free_Json (P.Value);
      end;
      return E;
   end Prepare;
   function Acceptable_Data (Json : String) return Boolean is
      P : J.Parse_Result := J.Parse_Ok (Json);
      Ok : Boolean;
   begin
      Ok := P.Ok and then P.Value.Kind = J.J_Obj and then Json'Length <= 2**20 and then Visible (P.Value, 1);
      J.Free_Json (P.Value); return Ok;
   end Acceptable_Data;
end Omnid.Public_Event;