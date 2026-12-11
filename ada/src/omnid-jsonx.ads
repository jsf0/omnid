--  Omnid.Jsonx — the serde_json string-escape + hex helpers,
--  shared by the W4.5 adapter differentials (W4.5.4+; the earlier
--  adapters carry their local copies until the W4.6 cleanup).
--
--  W4.6.2 addition: the JSON VALUE MODEL + the two serde_json
--  renderers.  txn.rs's API surface returns serde_json::Value
--  everywhere (commit/confirm/rollback/...); this model mirrors
--  it so the W4 shell can build the SAME documents:
--    * objects are SORTED by key (serde_json's Map is a BTreeMap
--      under the crate's default features — verified against the
--      oracle crate's Cargo.toml: no preserve_order);
--    * To_Compact  = serde_json::to_string      (the event Data
--      strings; no spaces);
--    * To_Pretty   = serde_json::to_string_pretty (the RPC result
--      documents; 2-space indent, one member per line, empty
--      containers collapse to {}/[]);
--    * integers are u64 (the daemon only emits u64/usize numbers);
--    * floats carry a pre-rendered image (the only float the
--      pipeline emits is the masked commit duration; the caller
--      formats, the renderers print verbatim).
--
--  Storage/ownership: arrays/objects hold access values. Every caller
--  releases a built or parsed document with Free_Json exactly once;
--  parser failures release partial trees and temporary RPC arrays are
--  freed immediately after serialization. A document normally lives
--  exactly one RPC round.
with Ada.Containers.Indefinite_Ordered_Maps;
with Ada.Containers.Indefinite_Vectors;
with Ada.Strings.Unbounded;
with Interfaces;

package Omnid.Jsonx is

   package US renames Ada.Strings.Unbounded;

   --  serde_json string escaping + quotes (the W4.3 rules: \" \\ \b
   --  \f \n \r \t, \u00xx lowercase for other control bytes, raw
   --  UTF-8 for the rest)
   function Jstr (S : String) return String;

   --  two lowercase hex digits of V (0 .. 255)
   function Hex2 (V : Natural) return String;

   ----------------------------------------------------------------
   --  the JSON value model (W4.6.2)
   ----------------------------------------------------------------
   type Json_Kind is (J_Null, J_Bool, J_Int, J_Sint, J_Float, J_Str,
                      J_Arr, J_Obj);

   type Json_Value;
   type Json_Ref is access all Json_Value;

   package Json_Vectors is new Ada.Containers.Indefinite_Vectors
     (Index_Type => Positive, Element_Type => Json_Ref);
   package Json_Object_Maps is new Ada.Containers.Indefinite_Ordered_Maps
     (Key_Type => String, Element_Type => Json_Ref);

   type Json_Value (Kind : Json_Kind := J_Null) is record
      case Kind is
         when J_Null =>
            null;
         when J_Bool =>
            B : Boolean := False;
         when J_Int =>
            N : Interfaces.Unsigned_64 := 0;
         when J_Sint =>
            SN : Interfaces.Integer_64 := 0;
         when J_Float =>
            --  pre-rendered decimal image (no spaces), e.g. "0.2"
            Img : US.Unbounded_String;
         when J_Str =>
            S : US.Unbounded_String;
         when J_Arr =>
            A : Json_Vectors.Vector;
         when J_Obj =>
            O : Json_Object_Maps.Map;
      end case;
   end record;

   --  constructors (mirroring serde_json's json! arms)
   function Jnullv return Json_Value;
   function Jboolv (B : Boolean) return Json_Value;
   function Jintv (N : Interfaces.Unsigned_64) return Json_Value;
   function Jsintv (N : Interfaces.Integer_64) return Json_Value;
   function Jstrv (S : String) return Json_Value;
   --  a float from a pre-rendered image (caller-formatted; the
   --  only producer is the masked commit duration)
   function Jfloat_Img (Img : String) return Json_Value;
   function Jarrv return Json_Value;
   function Jobjv return Json_Value;

   --  mutators (no-ops when the kind mismatches — callers
   --  construct documents in the same order the json! macro does)
   procedure Append (A : in out Json_Value; V : Json_Value);
   procedure Set (O : in out Json_Value; Key : String;
                 V : Json_Value);

   --  serialize as serde_json::to_string (compact, sorted keys)
   function To_Compact (V : Json_Value) return String;

   --  serialize as serde_json::to_string_pretty
   function To_Pretty (V : Json_Value) return String;

   ----------------------------------------------------------------
   --  Parse (W4.6.2): a strict JSON reader over the shapes the
   --  shell itself emits (the adapter drift texts — objects,
   --  arrays, strings, u64 numbers, booleans, null).  Used to
   --  embed the registry drift report as a nested value in the
   --  audit document and to read its per-key emptiness.  On any
   --  malformation the result is J_Null (the inputs are our own
   --  generator's output — well-formed by construction).
   ----------------------------------------------------------------
   function Parse (S : String) return Json_Value;

   --  Checked form for untrusted wire input.  Unlike Parse, a valid
   --  JSON null is distinguishable from malformed input.  Numbers
   --  outside the model's u64/i64 ranges remain syntactically valid
   --  JSON in J_Float form; typed readers reject them without raising.
   type Parse_Result is record
      Ok    : Boolean := False;
      Value : Json_Value;
   end record;
   --  Aggregate parsed-value budget, including the root container. This
   --  permits a 100,000-member array while bounding structural amplification.
   Max_Parse_Nodes : constant := 100001;

   function Parse_Ok (S : String) return Parse_Result;

   --  recursive release of a built document (arrays/objects own
   --  their members; a shared member is freed twice — never share)
   procedure Free_Json (V : in out Json_Value);

end Omnid.Jsonx;
