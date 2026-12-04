--  Omnid.Jsonx — the serde_json string-escape + hex helpers,
--  shared by the W4.5 adapter differentials (W4.5.4+; the earlier
--  adapters carry their local copies until the W4.6 cleanup).
package Omnid.Jsonx is

   --  serde_json string escaping + quotes (the W4.3 rules: \" \\ \b
   --  \f \n \r \t, \u00xx lowercase for other control bytes, raw
   --  UTF-8 for the rest)
   function Jstr (S : String) return String;

   --  two lowercase hex digits of V (0 .. 255)
   function Hex2 (V : Natural) return String;

end Omnid.Jsonx;
