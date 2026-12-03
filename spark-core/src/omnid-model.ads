--  Omnid.Model — the typed normalized model, first slice (liberty
--  L2, plan SS1.5): parse once, carry the semantic value, never the
--  original text.  This slice lands the address leaf types and the
--  canonical-form discipline every later composite record follows.
--
--  What is proved here (Gold, on top of Omnid.Net's layout
--  contracts):
--    * ROUND TRIP: Parse (Image (V)) = V for every value — the
--      canonical image always re-parses to the same value, so the
--      store's consumers (renderers, overlap checks — the
--      src/model.rs:1400 unwrap_or(0) re-parse class) can never
--      see a different value than the one the model carries.
--    * COLLAPSE: Normalize (S) is a function of the PARSED VALUE
--      only — alias texts that v1.x Rust kept as distinct BTreeMap
--      keys ("+1.2.3.4/8" vs "1.2.3.4/8") now map to ONE canonical
--      key; the map-key alias class is dead.
--    * IDEMPOTENCE: Normalize (Normalize (S)) = Normalize (S) —
--      normalizing twice is normalizing once (stated as a Post on
--      the Normalize functions).
--
--  Composite records (WgCfg, StaticRoute, DhcpdSubnet, ...) land
--  with the TOML-semantics workstream (W1), keyed by these
--  canonical forms; Endpoint/Mac/hostname leaf types land with the
--  validation-remainder port (PICKUP (b)).

with Omnid.Net;

package Omnid.Model with SPARK_Mode is

   subtype U32 is Omnid.Net.U32;
   subtype Plen_T is Omnid.Net.Plen_T;

   use type Omnid.Net.U32;
   use type Omnid.Net.Ipv4_Result;
   use type Omnid.Net.Prefix_Result;

   Max_Ipv4_Image : constant := 15;   --  "255.255.255.255"
   Max_Prefix_Key : constant := 18;   --  "255.255.255.255/32"

   --  Bounded canonical-text result: the Text component's length is
   --  carried by the Len discriminant.
   type Key_Result (Ok : Boolean := False; Len : Natural := 0) is
   record
      case Ok is
         when True =>
            Text : String (1 .. Len);
         when False =>
            null;
      end case;
   end record;

   ------------------------------------------------------------------
   --  Canonical images
   ------------------------------------------------------------------

   --  The digit character of a decimal value.
   function Digit_Char (D : Natural) return Character is
     (Character'Val (Character'Pos ('0') + D))
   with
     Pre => D <= 9,
     Post => Digit_Char'Result in '0' .. '9'
             and then Character'Pos (Digit_Char'Result)
               = Character'Pos ('0') + D;

   --  Canonical decimal image of an octet value: 1..3 digits, no
   --  leading zero.  The Post pins the image ELEMENTWISE (per case)
   --  and the octet-level round trip Parse (Image) = N.
   function Image_Decimal (N : U32) return String
   with
     Pre => N <= 255,
     Post =>
       Image_Decimal'Result'First = 1
       and then Image_Decimal'Result'Last
         = (if N <= 9 then 1 elsif N <= 99 then 2 else 3)
       and then
       (for all J in Image_Decimal'Result'Range =>
          Image_Decimal'Result (J) in '0' .. '9')
       and then
       (if N <= 9 then
           Image_Decimal'Result = String'(1 => Digit_Char (Natural (N)))
        elsif N <= 99 then
           Image_Decimal'Result
             = String'(Digit_Char (Natural (N / 10)),
                       Digit_Char (Natural (N mod 10)))
        else
           Image_Decimal'Result
             = String'(Digit_Char (Natural (N / 100)),
                       Digit_Char (Natural ((N / 10) mod 10)),
                       Digit_Char (Natural (N mod 10))))
       and then Omnid.Net.Parse_Octet (Image_Decimal'Result)
         = (Ok => True, Value => N);

   --  Canonical dotted-quad image of an IPv4 value: four fields,
   --  no leading zeros, exactly one '.' between fields.  THE L2
   --  round trip: parsing the image yields the value back.
   function Image_Ipv4 (V : U32) return String
   with
     Post =>
       Image_Ipv4'Result'First = 1
       and then Image_Ipv4'Result'Last in 7 .. Max_Ipv4_Image
       and then Omnid.Net.Parse_Ipv4 (Image_Ipv4'Result)
         = (Ok => True, Value => V);

   --  Canonical prefix key: dotted quad + "/plen" — the store's map
   --  key form, derived from the TYPED value, never from text.
   function Image_Prefix (Addr : U32; Len : Plen_T) return String
   with
     Post =>
       Image_Prefix'Result'First = 1
       and then Image_Prefix'Result'Last in 9 .. Max_Prefix_Key
       and then Omnid.Net.Parse_Addr_Prefix (Image_Prefix'Result)
         = (Ok => True, Addr => Addr, Len => Len);

   ------------------------------------------------------------------
   --  Normalization (parse once, then carry the canonical form)
   ------------------------------------------------------------------

   --  Strict parse, then canonical re-render.  The three theorems
   --  in the package header, as contracts:
   --    Ok  <=> the strict parse accepts;
   --    Ok  => the key is the image of the parsed VALUE (collapse:
   --           same value, same key, whatever the input text was);
   --    Ok  => the key re-parses to the same value (round trip);
   --    and normalizing the key again is the identity.
   function Normalize_Ipv4 (S : String) return Key_Result
   with
     Pre => S'First >= 1
            and then S'Last <= Omnid.Net.Max_Input
            and then S'Last >= S'First - 1,
     Post =>
       (if Normalize_Ipv4'Result.Ok
        then Normalize_Ipv4'Result.Len <= Max_Ipv4_Image
             and then Omnid.Net.Parse_Ipv4 (S).Ok
             and then Normalize_Ipv4'Result.Text
               = Image_Ipv4 (Omnid.Net.Parse_Ipv4 (S).Value)
             and then Omnid.Net.Parse_Ipv4 (Normalize_Ipv4'Result.Text)
               = (Ok => True,
                  Value => Omnid.Net.Parse_Ipv4 (S).Value))
       and then
       (if not Normalize_Ipv4'Result.Ok
        then not Omnid.Net.Parse_Ipv4 (S).Ok);

   --  The prefix-key normalizer (the BTreeMap-key form for static
   --  routes, dhcpd subnets and wg allowed-ips in v2.0).
   function Normalize_Prefix (S : String) return Key_Result
   with
     Pre => S'First >= 1
            and then S'Last <= Omnid.Net.Max_Input
            and then S'Last >= S'First - 1,
     Post =>
       (if Normalize_Prefix'Result.Ok
        then Normalize_Prefix'Result.Len <= Max_Prefix_Key
             and then Omnid.Net.Parse_Addr_Prefix (S).Ok
             and then Normalize_Prefix'Result.Text
               = Image_Prefix
                   (Omnid.Net.Parse_Addr_Prefix (S).Addr,
                    Omnid.Net.Parse_Addr_Prefix (S).Len)
             and then
             Omnid.Net.Parse_Addr_Prefix (Normalize_Prefix'Result.Text)
               = (Ok => True,
                  Addr => Omnid.Net.Parse_Addr_Prefix (S).Addr,
                  Len  => Omnid.Net.Parse_Addr_Prefix (S).Len))
       and then
       (if not Normalize_Prefix'Result.Ok
        then not Omnid.Net.Parse_Addr_Prefix (S).Ok);

   ------------------------------------------------------------------
   --  Idempotence lemmas (public ghost): normalizing the canonical
   --  key again is the identity — Normalize is a projection.
   ------------------------------------------------------------------

   procedure Lemma_Normalize_Idempotent_Ipv4 (S : String)
   with
     Ghost,
     Pre => S'First >= 1
            and then S'Last <= Omnid.Net.Max_Input
            and then S'Last >= S'First - 1,
     Post =>
       (if Normalize_Ipv4 (S).Ok
        then Normalize_Ipv4 (Normalize_Ipv4 (S).Text).Ok
             and then
             Normalize_Ipv4 (Normalize_Ipv4 (S).Text)
               = Normalize_Ipv4 (S));

   procedure Lemma_Normalize_Idempotent_Prefix (S : String)
   with
     Ghost,
     Pre => S'First >= 1
            and then S'Last <= Omnid.Net.Max_Input
            and then S'Last >= S'First - 1,
     Post =>
       (if Normalize_Prefix (S).Ok
        then Normalize_Prefix (Normalize_Prefix (S).Text).Ok
             and then
             Normalize_Prefix (Normalize_Prefix (S).Text)
               = Normalize_Prefix (S));

end Omnid.Model;
