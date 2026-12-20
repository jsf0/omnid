with Omnid.Boundary.Commands; with Omnid.Jsonx;
package Omnid.Public_Wire is
   -- JSON ownership remains with the caller. This check neither normalizes nor mutates it.
   function Valid_Reply (Operation : Omnid.Boundary.Commands.Verb; Reply : Jsonx.Json_Value) return Boolean;
end Omnid.Public_Wire;
