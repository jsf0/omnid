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
with Omnid.Valid;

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

   --  The decimal image length of an octet value (the same case
   --  split as Image_Decimal).
   function Image_Decimal_Len (N : U32) return Natural is
     (if N <= 9 then 1 elsif N <= 99 then 2 else 3);

   --  The dot positions of the canonical quad image, as UNFOLDABLE
   --  expression functions: callers exhibit them as concrete
   --  existential witnesses (the only reliable route — GNATprove
   --  13.2 discharges position existentials by search, which only
   --  succeeds in tiny VCs).
   function Image_Ipv4_Dot1 (V : U32) return Natural is
     (Image_Decimal_Len (V / 2 ** 24) + 1);
   function Image_Ipv4_Dot2 (V : U32) return Natural is
     (Image_Ipv4_Dot1 (V) + 1
      + Image_Decimal_Len ((V / 2 ** 16) mod 256));
   function Image_Ipv4_Dot3 (V : U32) return Natural is
     (Image_Ipv4_Dot2 (V) + 1
      + Image_Decimal_Len ((V / 2 ** 8) mod 256));

   --  The character at position J of the canonical quad image
   --  (1-based; J within the image).  The per-position formula lets
   --  callers derive text equality of equal-VALUE images without
   --  call-congruence (which does not exist in GNATprove 13.2).
   function Image_Ipv4_Char (V : U32; J : Natural) return Character is
     (if J = Image_Ipv4_Dot1 (V) or else J = Image_Ipv4_Dot2 (V)
            or else J = Image_Ipv4_Dot3 (V)
      then '.'
      elsif J < Image_Ipv4_Dot1 (V)
      then
        (if V / 2 ** 24 <= 9
         then Digit_Char (Natural (V / 2 ** 24))
         elsif V / 2 ** 24 <= 99
         then (if J = 1
               then Digit_Char (Natural (V / 2 ** 24 / 10))
               else Digit_Char (Natural (V / 2 ** 24 mod 10)))
         else (if J = 1
               then Digit_Char (Natural (V / 2 ** 24 / 100))
               elsif J = 2
               then Digit_Char (Natural (V / 2 ** 24 / 10 mod 10))
               else Digit_Char (Natural (V / 2 ** 24 mod 10))))
      elsif J < Image_Ipv4_Dot2 (V)
      then
        (if (V / 2 ** 16) mod 256 <= 9
         then Digit_Char (Natural ((V / 2 ** 16) mod 256))
         elsif (V / 2 ** 16) mod 256 <= 99
         then (if J - Image_Ipv4_Dot1 (V) = 1
               then Digit_Char (Natural ((V / 2 ** 16) mod 256 / 10))
               else Digit_Char (Natural ((V / 2 ** 16) mod 256 mod 10)))
         else (if J - Image_Ipv4_Dot1 (V) = 1
               then Digit_Char (Natural ((V / 2 ** 16) mod 256 / 100))
               elsif J - Image_Ipv4_Dot1 (V) = 2
               then Digit_Char
                      (Natural ((V / 2 ** 16) mod 256 / 10 mod 10))
               else Digit_Char (Natural ((V / 2 ** 16) mod 256 mod 10))))
      elsif J < Image_Ipv4_Dot3 (V)
      then
        (if (V / 2 ** 8) mod 256 <= 9
         then Digit_Char (Natural ((V / 2 ** 8) mod 256))
         elsif (V / 2 ** 8) mod 256 <= 99
         then (if J - Image_Ipv4_Dot2 (V) = 1
               then Digit_Char (Natural ((V / 2 ** 8) mod 256 / 10))
               else Digit_Char (Natural ((V / 2 ** 8) mod 256 mod 10)))
         else (if J - Image_Ipv4_Dot2 (V) = 1
               then Digit_Char (Natural ((V / 2 ** 8) mod 256 / 100))
               elsif J - Image_Ipv4_Dot2 (V) = 2
               then Digit_Char
                      (Natural ((V / 2 ** 8) mod 256 / 10 mod 10))
               else Digit_Char (Natural ((V / 2 ** 8) mod 256 mod 10))))
      else
        (if V mod 256 <= 9
         then Digit_Char (Natural (V mod 256))
         elsif V mod 256 <= 99
         then (if J - Image_Ipv4_Dot3 (V) = 1
               then Digit_Char (Natural (V mod 256 / 10))
               else Digit_Char (Natural (V mod 256 mod 10)))
         else (if J - Image_Ipv4_Dot3 (V) = 1
               then Digit_Char (Natural (V mod 256 / 100))
               elsif J - Image_Ipv4_Dot3 (V) = 2
               then Digit_Char (Natural (V mod 256 / 10 mod 10))
               else Digit_Char (Natural (V mod 256 mod 10)))))
   with
     Pre => J >= 1;

   --  The character at port-image digit J (1-based, J <= L).
   function Image_Port_Char
     (P : Omnid.Valid.Port_T; L, J : Natural) return Character is
     (if L = 1
      then Digit_Char (Natural (P mod 10))
      elsif L = 2
      then (if J = 1 then Digit_Char (Natural (P / 10 mod 10))
            else Digit_Char (Natural (P mod 10)))
      elsif L = 3
      then (if J = 1 then Digit_Char (Natural (P / 100 mod 10))
            elsif J = 2 then Digit_Char (Natural (P / 10 mod 10))
            else Digit_Char (Natural (P mod 10)))
      elsif L = 4
      then (if J = 1 then Digit_Char (Natural (P / 1000 mod 10))
            elsif J = 2 then Digit_Char (Natural (P / 100 mod 10))
            elsif J = 3 then Digit_Char (Natural (P / 10 mod 10))
            else Digit_Char (Natural (P mod 10)))
      else (if J = 1 then Digit_Char (Natural (P / 10000 mod 10))
            elsif J = 2 then Digit_Char (Natural (P / 1000 mod 10))
            elsif J = 3 then Digit_Char (Natural (P / 100 mod 10))
            elsif J = 4 then Digit_Char (Natural (P / 10 mod 10))
            else Digit_Char (Natural (P mod 10))))
   with
     Pre => J >= 1 and then J <= L and then L <= 5;

   --  Canonical dotted-quad image of an IPv4 value: four fields,
   --  no leading zeros, exactly one '.' between fields.  THE L2
   --  round trip: parsing the image yields the value back.  The
   --  layout is EXPOSED at the dot positions (so callers can
   --  re-discharge the accept language at their own slice terms
   --  without call-congruence, which does not exist here).
   function Image_Ipv4 (V : U32) return String
   with
     Post =>
       Image_Ipv4'Result'First = 1
       and then Image_Ipv4'Result'Last in 7 .. Max_Ipv4_Image
       and then
       (for all J in Image_Ipv4'Result'Range =>
          Image_Ipv4'Result (J) in '0' .. '9' | '.')
       and then Image_Ipv4'Result'Last
         = Image_Ipv4_Dot3 (V) + Image_Decimal_Len (V mod 256)
       and then
       (for all J in Image_Ipv4'Result'Range =>
          Image_Ipv4'Result (J) = Image_Ipv4_Char (V, J))
       and then Omnid.Net.Quad_Layout
                  (Image_Ipv4'Result,
                   Image_Ipv4_Dot1 (V), Image_Ipv4_Dot2 (V),
                   Image_Ipv4_Dot3 (V))
       and then Omnid.Net.Quad_Fields_Ok
                  (Image_Ipv4'Result,
                   Image_Ipv4_Dot1 (V), Image_Ipv4_Dot2 (V),
                   Image_Ipv4_Dot3 (V), Image_Ipv4'Result'Last)
       and then Omnid.Net.Quad_At
                  (Image_Ipv4'Result,
                   Image_Ipv4_Dot1 (V), Image_Ipv4_Dot2 (V),
                   Image_Ipv4_Dot3 (V), Image_Ipv4'Result'Last)
         = V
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

   ------------------------------------------------------------------
   --  MAC leaf type (lands with the validation-remainder port,
   --  W1(b)): the parsed VALUE is 6 octets; the canonical image is
   --  the 17-byte lowercase colon form; the same three theorems as
   --  the address leaves (round trip, collapse, idempotence).
   ------------------------------------------------------------------

   Max_Mac_Image : constant := 17;   --  "xx:xx:xx:xx:xx:xx"

   --  Hex digit value, case-insensitive (the MAC grammar's charset;
   --  non-hex characters map to 0 — the callers only apply this
   --  where the layout predicate has already forced a hex digit).
   function Hex_Val (C : Character) return U32
   with
     Post =>
       (if C in '0' .. '9'
        then Hex_Val'Result
             = U32 (Character'Pos (C) - Character'Pos ('0')))
       and then
       (if C in 'a' .. 'f'
        then Hex_Val'Result
             = U32 (Character'Pos (C) - Character'Pos ('a')) + 10)
       and then
       (if C in 'A' .. 'F'
        then Hex_Val'Result
             = U32 (Character'Pos (C) - Character'Pos ('A')) + 10)
       and then
       (if C not in '0' .. '9' | 'a' .. 'f' | 'A' .. 'F'
        then Hex_Val'Result = 0)
       and then Hex_Val'Result <= 15;

   --  The canonical (lowercase) hex digit of a nibble.
   function Hex_Char (V : U32) return Character
   with
     Pre => V <= 15,
     Post =>
       (if V <= 9
        then Hex_Char'Result
             = Character'Val (Character'Pos ('0') + Natural (V)))
       and then
       (if V >= 10
        then Hex_Char'Result
             = Character'Val
                 (Character'Pos ('a') + Natural (V) - 10))
       and then Hex_Char'Result in '0' .. '9' | 'a' .. 'f'
       and then Hex_Val (Hex_Char'Result) = V;

   type Mac_T is array (1 .. 6) of U32;   --  each octet 0 .. 255

   type Mac_Value_Result (Ok : Boolean := False) is record
      case Ok is
         when True =>
            Mac : Mac_T;
         when False =>
            null;
      end case;
   end record;

   --  model.rs valid_mac, TYPED: Ok is exactly the MAC accept
   --  language (both directions), and the value is pinned positionally
   --  to the six hex pairs.
   function Parse_Mac (S : String) return Mac_Value_Result
   with
     Pre => S'First >= 1
            and then S'Last <= Omnid.Net.Max_Input
            and then S'Last >= S'First - 1,
     Post =>
       Parse_Mac'Result.Ok = Omnid.Valid.Mac_Layout (S)
       and then
       (if Parse_Mac'Result.Ok
        then
          (for all K in 1 .. 6 =>
             Parse_Mac'Result.Mac (K)
               = 16 * Hex_Val (S (S'First + 3 * (K - 1)))
                 + Hex_Val (S (S'First + 3 * (K - 1) + 1)))
          and then
          (for all K in 1 .. 6 => Parse_Mac'Result.Mac (K) <= 255));

   function Image_Mac (M : Mac_T) return String
   with
     Pre => (for all K in 1 .. 6 => M (K) <= 255),
     Post =>
       Image_Mac'Result'First = 1
       and then Image_Mac'Result'Last = Max_Mac_Image
       and then
       (for all J in 1 .. Max_Mac_Image =>
          (if J in 3 | 6 | 9 | 12 | 15
           then Image_Mac'Result (J) = ':'))
       and then
       (for all J in 1 .. Max_Mac_Image =>
          (if J in 1 | 4 | 7 | 10 | 13 | 16
           then Image_Mac'Result (J)
                = Hex_Char (M ((J + 2) / 3) / 16)))
       and then
       (for all J in 1 .. Max_Mac_Image =>
          (if J in 2 | 5 | 8 | 11 | 14 | 17
           then Image_Mac'Result (J)
                = Hex_Char (M ((J + 2) / 3) mod 16)))
       and then Omnid.Valid.Mac_Layout (Image_Mac'Result)
       and then Omnid.Valid.Valid_Mac (Image_Mac'Result).Ok
       and then Parse_Mac (Image_Mac'Result).Ok
       and then Parse_Mac (Image_Mac'Result).Mac = M
       and then
       (for all K in Image_Mac'Result'Range =>
          Image_Mac'Result (K) not in 'A' .. 'F');

   --  The MAC key normalizer (the store's map-key form): the key is
   --  the image of the parsed VALUE, never of the input text —
   --  "AA:BB:.." and "aa:bb:.." collapse to one key.
   function Normalize_Mac (S : String) return Key_Result
   with
     Pre => S'First >= 1
            and then S'Last <= Omnid.Net.Max_Input
            and then S'Last >= S'First - 1,
     Post =>
       (if Normalize_Mac'Result.Ok
        then Normalize_Mac'Result.Len = Max_Mac_Image
             and then Omnid.Valid.Valid_Mac (S).Ok
             and then Normalize_Mac'Result.Text
               = Image_Mac (Parse_Mac (S).Mac)
             and then
             (for all J in 1 .. Max_Mac_Image =>
                (if J in 3 | 6 | 9 | 12 | 15
                 then Normalize_Mac'Result.Text (J) = ':'))
             and then
             (for all J in 1 .. Max_Mac_Image =>
                (if J in 1 | 4 | 7 | 10 | 13 | 16
                 then Normalize_Mac'Result.Text (J)
                      = Hex_Char
                          (Parse_Mac (S).Mac ((J + 2) / 3) / 16)))
             and then
             (for all J in 1 .. Max_Mac_Image =>
                (if J in 2 | 5 | 8 | 11 | 14 | 17
                 then Normalize_Mac'Result.Text (J)
                      = Hex_Char
                          (Parse_Mac (S).Mac ((J + 2) / 3)
                           mod 16)))
             and then Parse_Mac (Normalize_Mac'Result.Text).Ok
             and then Parse_Mac (Normalize_Mac'Result.Text).Mac
               = Parse_Mac (S).Mac)
       and then
       (if not Normalize_Mac'Result.Ok
        then not Omnid.Valid.Valid_Mac (S).Ok);

   procedure Lemma_Normalize_Idempotent_Mac (S : String)
   with
     Ghost,
     Pre => S'First >= 1
            and then S'Last <= Omnid.Net.Max_Input
            and then S'Last >= S'First - 1,
     Post =>
       (if Normalize_Mac (S).Ok
        then Normalize_Mac (Normalize_Mac (S).Text).Ok
             and then
             Normalize_Mac (Normalize_Mac (S).Text)
               = Normalize_Mac (S));

   ------------------------------------------------------------------
   --  Endpoint leaf type: the typed "host:port".  The host is an
   --  IPv4 VALUE or a hostname text (kept verbatim — v1 semantics:
   --  the daemon renders the configured text); the port is a value.
   --  The Kind is DERIVED (ip-parseability), exactly as v1 derives
   --  it, so a name-kind value whose text parses as IPv4 is not in
   --  the imageable domain (Image_Endpoint's Pre excludes it).
   ------------------------------------------------------------------

   Max_Hostname     : constant := 253;
   Max_Port_Image   : constant := 5;
   Max_Endpoint_Key : constant := Max_Hostname + 1 + Max_Port_Image;

   type Host_Kind_T is (Host_Ip4, Host_Name);

   --  The typed endpoint VALUE is this flat record (the proven
   --  Key_Result pattern; do NOT wrap it in a record with a
   --  discriminant-constrained COMPONENT — GNAT 13.2 miscompiles
   --  returns of that shape: runtime SIGSEGV in the caller; the
   --  miscompile was bisected live via temporary debug modes).
   type Endpoint_Result (Ok       : Boolean := False;
                         Kind     : Host_Kind_T := Host_Ip4;
                         Name_Len : Natural := 0) is
   record
      case Ok is
         when True =>
            Port : Omnid.Valid.Port_T;           --  always meaningful
            Addr : U32;                          --  Kind = Host_Ip4
            Name : String (1 .. Name_Len);       --  Kind = Host_Name
         when False =>
            null;
      end case;
   end record;

   --  Canonical decimal image of a port value (1 .. 65535): no
   --  leading zeros, first digit nonzero — the strict port grammar.
   function Image_Port (P : Omnid.Valid.Port_T) return String
   with
     Post =>
       Image_Port'Result'First = 1
       and then Image_Port'Result'Last in 1 .. 5
       and then
       (for all J in Image_Port'Result'Range =>
          Image_Port'Result (J) in '0' .. '9')
       and then Image_Port'Result (1) in '1' .. '9'
       and then
       (for all J in Image_Port'Result'Range =>
          Image_Port'Result (J)
            = Image_Port_Char (P, Image_Port'Result'Last, J))
       and then Omnid.Valid.Port_Layout (Image_Port'Result)
       and then Omnid.Valid.Parse_Port (Image_Port'Result).Ok
       and then Omnid.Valid.Parse_Port (Image_Port'Result).Value
         = U32 (P);

   --  Small-context transfer lemmas (component-based Pres; callers
   --  pass CALL TERMS as actuals so the Pres discharge directly
   --  from the callee Posts — no call-congruence anywhere).
   procedure Lemma_Port_Tail_Facts
     (S : String; Q : Natural; Img : String;
      P : Omnid.Valid.Port_T)
   with
     Ghost,
     Pre =>
       S'First = 1
       and then S'Last <= Omnid.Net.Max_Input
       and then S'Last >= 1
       and then Q in 1 .. S'Last - 1
       and then Img'First = 1
       and then Img'Last = S'Last - Q
       and then Img'Last <= Max_Port_Image
       and then
       (for all K in Img'Range => S (Q + K) = Img (K))
       and then Omnid.Valid.Port_Layout (Img)
       and then Omnid.Valid.Parse_Port (Img).Value = U32 (P),
     Post =>
       Omnid.Valid.Port_Layout (S (Q + 1 .. S'Last))
       and then
       Omnid.Valid.Parse_Port (S (Q + 1 .. S'Last)).Value = U32 (P);

   procedure Lemma_Hostname_At_Slice
     (S : String; Q : Natural; B : String)
   with
     Ghost,
     Pre =>
       S'First = 1
       and then S'Last <= Omnid.Net.Max_Input
       and then Q in 1 .. S'Last
       and then B'First = 1
       and then B'Last = Q - 1
       and then B'Last <= Max_Hostname
       and then
       (for all K in B'Range => S (K) = B (K))
       and then Omnid.Valid.Valid_Hostname (B),
     Post => Omnid.Valid.Valid_Hostname (S (1 .. Q - 1));

   procedure Lemma_Not_Ip4_At_Slice
     (S : String; Q : Natural; B : String)
   with
     Ghost,
     Pre =>
       S'First = 1
       and then S'Last <= Omnid.Net.Max_Input
       and then Q in 1 .. S'Last
       and then B'First = 1
       and then B'Last = Q - 1
       and then B'Last <= Omnid.Net.Max_Input
       and then
       (for all K in B'Range => S (K) = B (K))
       and then not Omnid.Net.Parse_Ipv4 (B).Ok,
     Post => not Omnid.Net.Parse_Ipv4 (S (1 .. Q - 1)).Ok;

   --  Post-instantiation helpers for the idempotence lemmas: the
   --  second-round Normalize_* facts, in a minimal context.
   --  Component accesses are explicitly Ok-guarded (discriminant
   --  checks are not discharged by conjunct order alone).
   procedure Lemma_Normalize_Mac_Image (S : String)
   with
     Ghost,
     Pre => S'First >= 1
            and then S'Last <= Omnid.Net.Max_Input
            and then S'Last >= S'First - 1
            and then Omnid.Valid.Valid_Mac (S).Ok,
     Post =>
       Normalize_Mac (S).Ok
       and then
       (if Normalize_Mac (S).Ok
        then Normalize_Mac (S).Text
             = Image_Mac (Parse_Mac (S).Mac));

   procedure Lemma_Normalize_Endpoint_Image (S : String)
   with
     Ghost,
     Pre => S'First = 1
            and then S'Last <= Omnid.Net.Max_Input
            and then S'Last >= S'First - 1
            and then Omnid.Valid.Parse_Endpoint (S).Ok,
     Post =>
       Normalize_Endpoint (S).Ok
       and then
       (if Normalize_Endpoint (S).Ok
        then Normalize_Endpoint (S).Len
             = Image_Endpoint (Parse_Endpoint (S)).Len
             and then Normalize_Endpoint (S).Text
             = Image_Endpoint (Parse_Endpoint (S)).Text);

   --  model.rs parse_endpoint, TYPED: Ok is exactly the v2.0 strict
   --  accept language (both directions); on accept the port value,
   --  the host kind, the IPv4 value (ip hosts) and the host text
   --  (name hosts) are all pinned.
   function Parse_Endpoint (S : String) return Endpoint_Result
   with
     Pre => S'First = 1
            and then S'Last <= Omnid.Net.Max_Input
            and then S'Last >= S'First - 1,
     Post =>
       Parse_Endpoint'Result.Ok = Omnid.Valid.Parse_Endpoint (S).Ok
       and then
       (if Parse_Endpoint'Result.Ok
        then
          Parse_Endpoint'Result.Port
            = Omnid.Valid.Parse_Endpoint (S).Port
          and then
          (Parse_Endpoint'Result.Kind = Host_Ip4)
            = Omnid.Net.Parse_Ipv4
                (S (1
                    .. Omnid.Valid.Parse_Endpoint (S).Colon - 1)).Ok
          and then
          (if Parse_Endpoint'Result.Kind = Host_Name
           then Parse_Endpoint'Result.Name_Len
                  = Natural (Omnid.Valid.Parse_Endpoint (S).Colon
                             - S'First))
          and then
          (if Parse_Endpoint'Result.Kind = Host_Ip4
           then Parse_Endpoint'Result.Name_Len = 0)
          and then
          (if Parse_Endpoint'Result.Kind = Host_Name
           then Parse_Endpoint'Result.Name_Len <= Max_Hostname
                and then Parse_Endpoint'Result.Addr = 0
                and then Omnid.Valid.Valid_Hostname
                             (Parse_Endpoint'Result.Name)
                and then not Omnid.Net.Parse_Ipv4
                               (Parse_Endpoint'Result.Name).Ok)
          and then
          (case Parse_Endpoint'Result.Kind is
              when Host_Ip4 =>
                Omnid.Net.Parse_Ipv4
                  (S (1
                      .. Omnid.Valid.Parse_Endpoint (S).Colon - 1)).Ok
                and then Parse_Endpoint'Result.Addr
                  = Omnid.Net.Parse_Ipv4
                      (S (1
                          .. Omnid.Valid.Parse_Endpoint (S).Colon
                          - 1)).Value,
              when Host_Name =>
                Omnid.Valid.Valid_Hostname
                  (S (1
                      .. Omnid.Valid.Parse_Endpoint (S).Colon - 1))
                and then Parse_Endpoint'Result.Name
                  = S (1
                       .. Omnid.Valid.Parse_Endpoint (S).Colon - 1)));

   --  The host-part length of an endpoint value (the image's
   --  host field end).
   function Endpoint_Host_Last (E : Endpoint_Result) return Natural is
     ((case E.Kind is
         when Host_Ip4 => Image_Ipv4 (E.Addr)'Last,
         when Host_Name => E.Name_Len))
   with
     Pre => E.Ok;

   --  The canonical endpoint image (the store's key form).  Domain:
   --  name-kind hosts must be hostname-valid AND not IPv4-parseable
   --  (the Kind is derived at parse time, so it is derived here
   --  too — the image re-parses to the SAME kind).
   function Image_Endpoint (E : Endpoint_Result) return Key_Result
   with
     Pre =>
       E.Ok
       and then
       (if E.Kind = Host_Ip4 then E.Name_Len = 0)
       and then
       (if E.Kind = Host_Name
        then E.Name_Len in 1 .. Max_Hostname
             and then E.Addr = 0
             and then Omnid.Valid.Valid_Hostname (E.Name)
             and then not Omnid.Net.Parse_Ipv4 (E.Name).Ok),
     Post =>
       Image_Endpoint'Result.Ok
       and then Image_Endpoint'Result.Len
         = Endpoint_Host_Last (E) + 1
           + Image_Port (E.Port)'Last
       and then Image_Endpoint'Result.Len <= Max_Endpoint_Key
       and then Image_Endpoint'Result.Text'Last
         = Image_Endpoint'Result.Len
       and then
       (for all J in 1 .. Image_Endpoint'Result.Len =>
          Image_Endpoint'Result.Text (J)
            = (if J = Endpoint_Host_Last (E) + 1
               then ':'
               elsif J <= Endpoint_Host_Last (E)
               then (case E.Kind is
                        when Host_Ip4 =>
                          Image_Ipv4_Char (E.Addr, J),
                        when Host_Name => E.Name (J))
               else Image_Port_Char
                      (E.Port, Image_Port (E.Port)'Last,
                       J - (Endpoint_Host_Last (E) + 1))))
       and then Omnid.Valid.Parse_Endpoint
         (Image_Endpoint'Result.Text).Ok
       and then Parse_Endpoint (Image_Endpoint'Result.Text).Ok
       and then Parse_Endpoint (Image_Endpoint'Result.Text) = E;

   --  The endpoint key normalizer: the key is the image of the
   --  parsed VALUE (for the strict v2.0 language the accept text is
   --  already canonical, so the key equals the input text — the
   --  differential asserts that on the corpus; the theorem is
   --  value-keyed regardless).
   function Normalize_Endpoint (S : String) return Key_Result
   with
     Pre => S'First = 1
            and then S'Last <= Omnid.Net.Max_Input
            and then S'Last >= S'First - 1,
     Post =>
       (if Normalize_Endpoint'Result.Ok
        then Normalize_Endpoint'Result.Len <= Max_Endpoint_Key
             and then Normalize_Endpoint'Result.Len
               = Image_Endpoint (Parse_Endpoint (S)).Len
             and then Omnid.Valid.Parse_Endpoint (S).Ok
             and then Normalize_Endpoint'Result.Text
               = Image_Endpoint (Parse_Endpoint (S)).Text
             and then
             (for all J in 1 .. Normalize_Endpoint'Result.Len =>
                Normalize_Endpoint'Result.Text (J)
                  = (if J
                     = Endpoint_Host_Last (Parse_Endpoint (S)) + 1
                     then ':'
                     elsif J
                     <= Endpoint_Host_Last (Parse_Endpoint (S))
                     then (case Parse_Endpoint (S).Kind is
                              when Host_Ip4 =>
                                Image_Ipv4_Char
                                  (Parse_Endpoint (S).Addr, J),
                              when Host_Name =>
                                Parse_Endpoint (S).Name (J))
                     else Image_Port_Char
                            (Parse_Endpoint (S).Port,
                             Image_Port (Parse_Endpoint (S).Port)'Last,
                             J
                             - (Endpoint_Host_Last
                                  (Parse_Endpoint (S))
                                + 1))))
             and then Parse_Endpoint (Normalize_Endpoint'Result.Text).Ok
             and then Parse_Endpoint (Normalize_Endpoint'Result.Text)
               = Parse_Endpoint (S))
       and then
       (if not Normalize_Endpoint'Result.Ok
        then not Omnid.Valid.Parse_Endpoint (S).Ok);

   procedure Lemma_Normalize_Idempotent_Endpoint (S : String)
   with
     Ghost,
     Pre => S'First = 1
            and then S'Last <= Omnid.Net.Max_Input
            and then S'Last >= S'First - 1,
     Post =>
       (if Normalize_Endpoint (S).Ok
        then Normalize_Endpoint (Normalize_Endpoint (S).Text).Ok
             and then
             Normalize_Endpoint (Normalize_Endpoint (S).Text)
               = Normalize_Endpoint (S));

   ----------------------------------------------------------------
   --  The WireGuard peer field semantics (TOML-semantics slice:
   --  the per-peer record of [[wireguard.<name>.peers]]; the
   --  section-level aggregation — duplicate keys, self-peer,
   --  the matching [interfaces.<name>] — lands with the
   --  section composite, where the typed record has a consumer)
   ----------------------------------------------------------------

   Max_Peer_Aps  : constant := 32;
   --  The model bound on allowed_ips entries per peer.  The Rust
   --  Vec is unbounded — a peer with MORE than 32 entries is
   --  REJECTED by the typed layer (a recorded bound, asserted in
   --  the differential corpus).

   Max_Peer_Desc : constant := 128;

   --  base64 alphabet (crypto.rs b64_val)
   function Is_B64 (C : Character) return Boolean is
     (C in 'A' .. 'Z' or else C in 'a' .. 'z'
      or else C in '0' .. '9' or else C = '+' or else C = '/');

   --  A WireGuard key, EXACTLY crypto.rs valid_wg_key's accept
   --  language: 44 chars, one trailing '=' (32 decoded bytes;
   --  two pads would decode to 31 and are rejected), the other
   --  43 in the base64 alphabet.
   function Valid_Wg_Key (S : String) return Boolean is
     (S'Last = 44
      and then S (44) = '='
      and then S (43) /= '='
      and then (for all K in 1 .. 43 => Is_B64 (S (K))))
   with
     Pre => S'First = 1 and then S'Last <= Omnid.Net.Max_Input;

   --  A peer description, EXACTLY the model.rs rules: non-empty,
   --  at most 128 bytes, not starting with '-', every character
   --  ASCII graphic or space.
   function Valid_Peer_Desc (S : String) return Boolean is
     (S'Last in 1 .. Max_Peer_Desc
      and then S (1) /= '-'
      and then
      (for all K in S'Range =>
         S (K) in '!' .. '~' or else S (K) = ' '))
   with
     Pre => S'First = 1 and then S'Last <= Omnid.Net.Max_Input;

   --  The per-peer accept language over the NON-aip fields
   --  (model.rs peers[i] block, minus the section context):
   --  a valid public key; at most one of preshared_key /
   --  preshared_key_file, each in its own valid form; the
   --  endpoint (when present) under the strict L1 grammar;
   --  keepalive 1-3600; the description rules.
   function Peer_Ok
     (Key          : String;
      Ep_Has       : Boolean;
      Ep           : String;
      Psk_Has      : Boolean;
      Psk          : String;
      Psk_File_Has : Boolean;
      Psk_File     : String;
      Ka_Has       : Boolean;
      Ka           : Natural;
      Desc_Has     : Boolean;
      Desc         : String) return Boolean is
     (Valid_Wg_Key (Key)
      and then
      (if not Psk_Has and then not Psk_File_Has then True
       elsif Psk_Has and then not Psk_File_Has
       then Valid_Wg_Key (Psk)
       elsif Psk_Has and then Psk_File_Has then False
       else Omnid.Valid.Valid_Secret_Path (Psk_File))
      and then (if Ep_Has then Parse_Endpoint (Ep).Ok)
      and then (if Ka_Has then Ka in 1 .. 3600)
      and then (if Desc_Has then Valid_Peer_Desc (Desc)))
   with
     Pre =>
       Key'First = 1 and then Key'Last <= Omnid.Net.Max_Input
       and then Ep'First = 1 and then Ep'Last <= Omnid.Net.Max_Input
       and then Psk'First = 1
       and then Psk'Last <= Omnid.Net.Max_Input
       and then Psk_File'First = 1
       and then Psk_File'Last <= Omnid.Net.Max_Input
       and then Desc'First = 1
       and then Desc'Last <= Omnid.Net.Max_Input
       and then Ep'Last >= Ep'First - 1
       and then Psk_File'Last >= Psk_File'First - 1;

   ----------------------------------------------------------------
   --  The WireGuard SECTION semantics (TOML-semantics slice, the
   --  section-level composite): the [wireguard.<name>] block of
   --  Config::check, minus the per-peer field work (Peer_Ok).
   --  The shell supplies two lookups as inputs — the
   --  [interfaces.<name>] presence (a map lookup) and the
   --  interface's OWN public key (X25519 derivation) — the core
   --  owns the DECISION over them.
   ----------------------------------------------------------------

   Max_Section_Peers : constant := 128;
   --  Model bound on peers per section; the Rust Vec is unbounded
   --  — a section with MORE peers is REJECTED by the typed layer
   --  (a recorded bound, asserted in the differential corpus).

   type Wg_Key_Array is
     array (1 .. Max_Section_Peers) of String (1 .. 44);

   subtype Peer_Count_T is Natural range 0 .. Max_Section_Peers;

   function No_Dup_Peer_Keys
     (Keys : Wg_Key_Array; N : Peer_Count_T) return Boolean is
     (for all I in 1 .. N =>
        (for all J in I + 1 .. N => Keys (I) /= Keys (J)));

   function Wg_Section_Ok
     (Name          : String;
      Has_Iface     : Boolean;
      Priv_Has      : Boolean;
      Priv          : String;
      Priv_File_Has : Boolean;
      Priv_File     : String;
      Own_Pub_Has   : Boolean;
      Own_Pub       : String;
      Lp_Has        : Boolean;
      Lp            : Natural;
      Keys          : Wg_Key_Array;
      N_Peers       : Peer_Count_T)
      return Boolean is
     (Omnid.Valid.Valid_Wg_Iface_Name (Name)
      and then Has_Iface
      and then
      (if Priv_Has and then not Priv_File_Has
       then Valid_Wg_Key (Priv)
       elsif not Priv_Has and then Priv_File_Has
       then Omnid.Valid.Valid_Secret_Path (Priv_File)
       else False)
      and then (if Lp_Has then Lp in 1 .. 65535)
      and then
      (if Own_Pub_Has
       then (for all I in 1 .. N_Peers => Keys (I) /= Own_Pub))
      and then No_Dup_Peer_Keys (Keys, N_Peers))
   with
     Pre =>
       Name'First = 1 and then Name'Last <= Omnid.Net.Max_Input
       and then Name'Last >= Name'First - 1
       and then Priv'First = 1
       and then Priv'Last <= Omnid.Net.Max_Input
       and then Priv_File'First = 1
       and then Priv_File'Last <= Omnid.Net.Max_Input
       and then Priv_File'Last >= Priv_File'First - 1
       and then Own_Pub'First = 1
       and then Own_Pub'Last <= Omnid.Net.Max_Input;

   ----------------------------------------------------------------
   --  The DHCP host-reservation composite (TOML-semantics slice):
   --  the [dhcpd.hosts.<name>] records + the section aggregation
   --  of Config::check (model.rs @ 1608-1660).  The subnet list
   --  enters as parsed (Addr, Plen) arrays — the subnet records
   --  themselves are the next slice.
   ----------------------------------------------------------------

   Max_Hosts   : constant := 128;
   --  Model bound on host reservations; the Rust BTreeMap is
   --  unbounded — more is REJECTED by the typed layer (recorded
   --  bound, asserted in the differential corpus).

   Max_Subnets : constant := 16;
   --  Model bound on configured subnets for the inside check.

   subtype Host_Count_T  is Natural range 0 .. Max_Hosts;
   subtype Subnet_Count_T is Natural range 0 .. Max_Subnets;

   --  A reservation name: non-empty, at most 64 bytes, alnum,
   --  '-', '_' or '.' (NOTE: unlike the peer description, a
   --  leading '-' is FINE here — exactly the model.rs rule).
   function Valid_Host_Name (S : String) return Boolean is
     (S'Last in 1 .. 64
      and then
      (for all K in S'Range =>
         S (K) in '0' .. '9' or else S (K) in 'a' .. 'z'
         or else S (K) in 'A' .. 'Z'
         or else S (K) = '-' or else S (K) = '_'
         or else S (K) = '.'))
   with
     Pre => S'First = 1 and then S'Last <= Omnid.Net.Max_Input;

   type Subnet_Addr_Array is array (1 .. Max_Subnets) of U32;
   type Subnet_Len_Array is
     array (1 .. Max_Subnets) of Omnid.Net.Plen_T;

   function In_Some_Subnet
     (Ip         : U32;
      Sub_Addrs  : Subnet_Addr_Array;
      Sub_Lens   : Subnet_Len_Array;
      N_Subnets  : Subnet_Count_T) return Boolean is
     (for some I in 1 .. N_Subnets =>
        Omnid.Net.Ip_In_Prefix (Ip, Sub_Addrs (I), Sub_Lens (I)));

   --  One reservation: the name grammar, a parseable MAC, a
   --  parseable address inside some configured subnet.  Call
   --  terms are spelled identically so they memoize to one call
   --  node (the Valid-package pattern).
   function Host_Ok
     (Name       : String;
      Mac        : String;
      Addr       : String;
      Sub_Addrs  : Subnet_Addr_Array;
      Sub_Lens   : Subnet_Len_Array;
      N_Subnets  : Subnet_Count_T) return Boolean is
     (Valid_Host_Name (Name)
      and then Parse_Mac (Mac).Ok
      and then Omnid.Net.Parse_Ipv4 (Addr).Ok
      and then
      (if Omnid.Net.Parse_Ipv4 (Addr).Ok
       then In_Some_Subnet
               (Omnid.Net.Parse_Ipv4 (Addr).Value,
                Sub_Addrs, Sub_Lens, N_Subnets)))
   with
     Pre =>
       Name'First = 1 and then Name'Last <= Omnid.Net.Max_Input
       and then Name'Last >= Name'First - 1
       and then Mac'First = 1
       and then Mac'Last <= Omnid.Net.Max_Input
       and then Mac'Last >= Mac'First - 1
       and then Addr'First = 1
       and then Addr'Last <= Omnid.Net.Max_Input
       and then Addr'Last >= Addr'First - 1;

   type Host_Mac_Array is array (1 .. Max_Hosts) of Mac_T;
   type Host_Addr_Array is array (1 .. Max_Hosts) of U32;

   --  The section aggregation: no two reservations share a MAC
   --  (the Rust check compares NORMALIZED macs — mixed-case
   --  spellings of one MAC are duplicates) or an address (the
   --  strict grammar makes text equality and value equality
   --  coincide on parseable addresses; unparseable ones reject
   --  in Host_Ok either way).
   function No_Dup_Host_Macs
     (Macs : Host_Mac_Array; N : Host_Count_T) return Boolean is
     (for all I in 1 .. N =>
        (for all J in I + 1 .. N => Macs (I) /= Macs (J)));

   function No_Dup_Host_Addrs
     (Addrs : Host_Addr_Array; N : Host_Count_T) return Boolean is
     (for all I in 1 .. N =>
        (for all J in I + 1 .. N => Addrs (I) /= Addrs (J)));

   ----------------------------------------------------------------
   --  The DHCP subnet composite (TOML-semantics slice): the
   --  [dhcpd.subnets."<prefix>"] records of Config::check
   --  (model.rs @ 1593-1631).  The key parses under the STRICT
   --  grammar (v1.x alias keys like "+1.2.3.4/8" or "/024" are
   --  L1 divergences, asserted in the corpus); an optional
   --  shared-network name; an optional router INSIDE the subnet;
   --  per-subnet dns entries; and the dynamic-pool range — absent,
   --  or exactly two addresses, in order, both inside.
   ----------------------------------------------------------------

   Max_Sub_Dns : constant := 8;
   --  Model bound on per-subnet dns entries; the Rust Vec is
   --  unbounded — more is REJECTED by the typed layer (recorded
   --  bound, asserted in the differential corpus).

   subtype Sub_Dns_Count_T is Natural range 0 .. Max_Sub_Dns;

   --  shared-network membership name (v0.8.0): [a-z0-9-], 1..=24
   --  bytes, no leading or trailing '-'.
   function Valid_Shared_Network_Name (S : String) return Boolean is
     (S'Last in 1 .. 24
      and then S (S'First) /= '-'
      and then S (S'Last) /= '-'
      and then
      (for all K in S'Range =>
         S (K) in 'a' .. 'z' or else S (K) in '0' .. '9'
         or else S (K) = '-'))
   with
     Pre => S'First = 1 and then S'Last <= Omnid.Net.Max_Input
            and then S'Last >= S'First - 1;

   --  Per-subnet dns entries as fixed 15-byte cells (no IPv4 text
   --  exceeds 15 bytes, and BOTH grammars reject anything longer,
   --  so the harness pre-rejects oversize entries — the lengths
   --  array carries the true entry length).
   type Sub_Dns_Text_Array is
     array (1 .. Max_Sub_Dns) of String (1 .. Max_Ipv4_Image);
   type Sub_Dns_Len_Array is
     array (1 .. Max_Sub_Dns) of Natural range 0 .. Max_Ipv4_Image;

   --  One subnet record.  Range_Count is the raw pool length:
   --  0 = absent, 2 = the (Range_Lo, Range_Hi) pair, anything else
   --  is the "needs exactly two addresses" config error.  Call
   --  terms are spelled identically so they memoize to one call
   --  node (the Valid-package pattern).
   function Subnet_Ok
     (Key         : String;
      Sn_Has      : Boolean;
      Sn          : String;
      Router_Has  : Boolean;
      Router      : String;
      Range_Count : Natural;
      Range_Lo    : String;
      Range_Hi    : String;
      Dns         : Sub_Dns_Text_Array;
      Dns_Lens    : Sub_Dns_Len_Array;
      N_Dns       : Sub_Dns_Count_T) return Boolean is
     (Omnid.Net.Parse_Addr_Prefix (Key).Ok
      and then
      (if Omnid.Net.Parse_Addr_Prefix (Key).Ok
       then
         (if Sn_Has then Valid_Shared_Network_Name (Sn))
         and then
         (if Router_Has
          then Omnid.Net.Parse_Ipv4 (Router).Ok
               and then
               (if Omnid.Net.Parse_Ipv4 (Router).Ok
                then Omnid.Net.Ip_In_Prefix
                       (Omnid.Net.Parse_Ipv4 (Router).Value,
                        Omnid.Net.Parse_Addr_Prefix (Key).Addr,
                        Omnid.Net.Parse_Addr_Prefix (Key).Len)))
         and then
         (for all I in 1 .. N_Dns =>
            Omnid.Net.Parse_Ipv4
              (Dns (I) (1 .. Dns_Lens (I))).Ok)
         and then
         (if Range_Count = 0 then True
          elsif Range_Count = 2
          then
            Omnid.Net.Parse_Ipv4 (Range_Lo).Ok
            and then Omnid.Net.Parse_Ipv4 (Range_Hi).Ok
            and then
            (if Omnid.Net.Parse_Ipv4 (Range_Lo).Ok
                  and then Omnid.Net.Parse_Ipv4 (Range_Hi).Ok
             then
               Omnid.Net.Parse_Ipv4 (Range_Lo).Value
                 <= Omnid.Net.Parse_Ipv4 (Range_Hi).Value
               and then Omnid.Net.Ip_In_Prefix
                          (Omnid.Net.Parse_Ipv4 (Range_Lo).Value,
                           Omnid.Net.Parse_Addr_Prefix (Key).Addr,
                           Omnid.Net.Parse_Addr_Prefix (Key).Len)
               and then Omnid.Net.Ip_In_Prefix
                          (Omnid.Net.Parse_Ipv4 (Range_Hi).Value,
                           Omnid.Net.Parse_Addr_Prefix (Key).Addr,
                           Omnid.Net.Parse_Addr_Prefix (Key).Len))
          else False)))
   with
     Pre =>
       Key'First = 1 and then Key'Last <= Omnid.Net.Max_Input
       and then Key'Last >= Key'First - 1
       and then Sn'First = 1
       and then Sn'Last <= Omnid.Net.Max_Input
       and then Sn'Last >= Sn'First - 1
       and then Router'First = 1
       and then Router'Last <= Omnid.Net.Max_Input
       and then Router'Last >= Router'First - 1
       and then Range_Lo'First = 1
       and then Range_Lo'Last <= Omnid.Net.Max_Input
       and then Range_Lo'Last >= Range_Lo'First - 1
       and then Range_Hi'First = 1
       and then Range_Hi'Last <= Omnid.Net.Max_Input
       and then Range_Hi'Last >= Range_Hi'First - 1;

   ----------------------------------------------------------------
   --  The DHCP header composite (TOML-semantics slice): the
   --  [dhcpd] header of Config::check (model.rs @ 1562-1592) —
   --  the enabled gate (listen and subnets present), the listen
   --  interface grammar, the domain grammar, the global dns
   --  servers, and the lease-time rule (checked only when BOTH
   --  times are set — the Rust quirk, mirrored exactly).
   ----------------------------------------------------------------

   Max_Dhcpd_Listen : constant := 16;
   --  Model bound on listen interfaces; the Rust Vec is unbounded
   --  — more is REJECTED by the typed layer (recorded bound,
   --  asserted in the differential corpus).

   Max_Dhcpd_Dns : constant := 8;
   --  Model bound on global dns entries (mirrors Max_Sub_Dns).

   Max_Listen_Name : constant := 15;   --  exact Rust rule
   Max_Domain_Name : constant := 128; --  exact Rust rule

   subtype Listen_Count_T is Natural range 0 .. Max_Dhcpd_Listen;
   subtype Dhcpd_Dns_Count_T is Natural range 0 .. Max_Dhcpd_Dns;

   type Listen_Text_Array is
     array (1 .. Max_Dhcpd_Listen) of String (1 .. Max_Listen_Name);
   type Listen_Len_Array is
     array (1 .. Max_Dhcpd_Listen) of Natural range 0 .. Max_Listen_Name;

   type Dhcpd_Dns_Text_Array is
     array (1 .. Max_Dhcpd_Dns) of String (1 .. Max_Ipv4_Image);
   type Dhcpd_Dns_Len_Array is
     array (1 .. Max_Dhcpd_Dns) of Natural range 0 .. Max_Ipv4_Image;

   --  A listen interface (an argv element for dhcpd(8)): non-empty,
   --  <= 15 bytes, [a-z0-9] only.
   function Valid_Listen_Iface (S : String) return Boolean is
     (S'Last in 1 .. Max_Listen_Name
      and then
      (for all K in S'Range =>
         S (K) in 'a' .. 'z' or else S (K) in '0' .. '9'))
   with
     Pre => S'First = 1 and then S'Last <= Omnid.Net.Max_Input
            and then S'Last >= S'First - 1;

   --  option domain-name: non-empty, <= 128 bytes, printable ASCII
   --  (is_ascii_graphic: no space, no control), minus the three
   --  quote characters " ' \ (the dhcpd.conf injection class).
   function Valid_Domain (S : String) return Boolean is
     (S'Last in 1 .. Max_Domain_Name
      and then
      (for all K in S'Range =>
         S (K) in '!' .. '~'
         and then S (K) /= '"'
         and then S (K) /= '\'
         and then S (K) /= '''))
   with
     Pre => S'First = 1 and then S'Last <= Omnid.Net.Max_Input
            and then S'Last >= S'First - 1;

   type Lease_T is mod 2**64;
   --  Lease seconds (the Rust u64).  The rule fires only when
   --  BOTH times are set: each >= 10 and default <= max.

   --  The [dhcpd] header decision.  N_Subnets is the shell-side
   --  count of [dhcpd.subnets] entries (a shell-supplied fact in
   --  the decision-boundary shape, like the WG Has_Iface input).
   function Dhcpd_Ok
     (Enabled     : Boolean;
      Listen      : Listen_Text_Array;
      Listen_Lens : Listen_Len_Array;
      N_Listen    : Listen_Count_T;
      Domain_Has  : Boolean;
      Domain      : String;
      Dns         : Dhcpd_Dns_Text_Array;
      Dns_Lens    : Dhcpd_Dns_Len_Array;
      N_Dns       : Dhcpd_Dns_Count_T;
      Def_Has     : Boolean;
      Def_Lease   : Lease_T;
      Max_Has     : Boolean;
      Max_Lease   : Lease_T;
      N_Subnets   : Natural) return Boolean is
     ((if Enabled then N_Listen >= 1 and then N_Subnets >= 1)
      and then
      (for all I in 1 .. N_Listen =>
         Valid_Listen_Iface (Listen (I) (1 .. Listen_Lens (I))))
      and then (if Domain_Has then Valid_Domain (Domain))
      and then
      (for all I in 1 .. N_Dns =>
         Omnid.Net.Parse_Ipv4 (Dns (I) (1 .. Dns_Lens (I))).Ok)
      and then
      (if Def_Has and then Max_Has
       then Def_Lease >= 10 and then Max_Lease >= 10
            and then Def_Lease <= Max_Lease))
   with
     Pre => Domain'First = 1 and then Domain'Last <= Omnid.Net.Max_Input
            and then Domain'Last >= Domain'First - 1;

   ----------------------------------------------------------------
   --  The unbound composite (TOML-semantics slice): the [unbound]
   --  section of Config::check (model.rs @ 1680-1743) — the
   --  enabled gate on forwarders, the listen grammar plus the
   --  'lo' special case (not addressable — the loopback listener
   --  is always present), access nets under the STRICT prefix
   --  grammar, forwarders as "ip" or "ip#tls-name" (DoT) with
   --  the v0.8.0 tls_upstream fence (every forwarder needs a
   --  #tls-name or there is NO certificate validation — the
   --  silent-MITM-downgrade class), and static A records with
   --  the FQDN grammar + strict IPv4 addresses.  The local-zone
   --  (last-two-labels) derivation is rendering bookkeeping and
   --  stays shell-side.
   ----------------------------------------------------------------

   Max_Ub_Access  : constant := 16;
   Max_Ub_Fw      : constant := 8;
   Max_Ub_Records : constant := 128;
   --  Model bounds; the Rust Vecs/BTreeMap are unbounded — more
   --  is REJECTED by the typed layer (recorded bounds, asserted
   --  in the differential corpus).

   Max_Ub_Fw_Text : constant := 269;
   --  15 (ipv4) + 1 ('#') + 253 (hostname): anything longer is
   --  unparseable in BOTH grammars (pre-rejected by the harness).

   Max_Fqdn_Len : constant := 255;   --  exact Rust rule

   subtype Ub_Access_Count_T is Natural range 0 .. Max_Ub_Access;
   subtype Ub_Fw_Count_T is Natural range 0 .. Max_Ub_Fw;
   subtype Ub_Rec_Count_T is Natural range 0 .. Max_Ub_Records;

   type Ub_Access_Text_Array is
     array (1 .. Max_Ub_Access) of String (1 .. Max_Prefix_Key);
   type Ub_Access_Len_Array is
     array (1 .. Max_Ub_Access) of Natural range 0 .. Max_Prefix_Key;

   type Ub_Fw_Text_Array is
     array (1 .. Max_Ub_Fw) of String (1 .. Max_Ub_Fw_Text);
   type Ub_Fw_Len_Array is
     array (1 .. Max_Ub_Fw) of Natural range 0 .. Max_Ub_Fw_Text;

   type Ub_Rec_Name_Array is
     array (1 .. Max_Ub_Records) of String (1 .. Max_Fqdn_Len);
   type Ub_Rec_Name_Len_Array is
     array (1 .. Max_Ub_Records) of Natural range 0 .. Max_Fqdn_Len;
   type Ub_Rec_Addr_Array is
     array (1 .. Max_Ub_Records) of String (1 .. Max_Ipv4_Image);
   type Ub_Rec_Addr_Len_Array is
     array (1 .. Max_Ub_Records) of Natural range 0 .. Max_Ipv4_Image;

   --  Static-A FQDN (model.rs @ 1721-1729): non-empty, <= 255,
   --  no leading/trailing dot, [A-Za-z0-9.-] only (UPPERCASE is
   --  legal here, unlike the hostname grammar), no "..", and at
   --  least two labels — with no empty labels the 2-label rule
   --  is exactly "contains a dot".
   function Valid_Fqdn (S : String) return Boolean is
     ((if S'Last >= 1 then
         S'Last <= Max_Fqdn_Len
         and then S (S'First) /= '.'
         and then S (S'Last) /= '.'
         and then (for some K in S'Range => S (K) = '.')
       else False)
      and then
      (for all K in S'Range =>
         S (K) in 'a' .. 'z' or else S (K) in 'A' .. 'Z'
         or else S (K) in '0' .. '9'
         or else S (K) = '-' or else S (K) = '.')
      and then
      (for all K in 1 .. S'Last - 1 =>
         not (S (K) = '.' and then S (K + 1) = '.')))
   with
     Pre => S'First = 1 and then S'Last <= Omnid.Net.Max_Input
            and then S'Last >= S'First - 1;

   --  One forwarder, "ip" or "ip#tls-name" (split_once('#') —
   --  the FIRST '#'; a later one lands in the tls-name and the
   --  hostname grammar rejects it, so requiring EVERY '#' to be
   --  a valid split point gives the identical accept language —
   --  the skolem-free spelling, pitfall 23).
   function Valid_Forwarder
     (S           : String;
      Tls_Upstream : Boolean) return Boolean is
     ((if (for all K in S'Range => S (K) /= '#')
       then
         Omnid.Net.Parse_Ipv4 (S).Ok
         and then (if Tls_Upstream then False)
       else
         (for all P in S'Range =>
            (if S (P) = '#'
             then
               Omnid.Net.Parse_Ipv4 (S (1 .. P - 1)).Ok
               and then
                 Omnid.Valid.Valid_Hostname
                   (S (P + 1 .. S'Last))))))
   with
     Pre => S'First = 1 and then S'Last <= Omnid.Net.Max_Input
            and then S'Last >= S'First - 1;

   --  The [unbound] section decision.  Record-name duplicates
   --  are UNREPRESENTABLE upstream (TOML map keys) — the
   --  harness pre-rejects them, like oversize cells.
   function Unbound_Ok
     (Enabled      : Boolean;
      Tls_Upstream : Boolean;
      Listen       : Listen_Text_Array;
      Listen_Lens  : Listen_Len_Array;
      N_Listen     : Listen_Count_T;
      Access_Nets  : Ub_Access_Text_Array;
      Access_Lens  : Ub_Access_Len_Array;
      N_Access     : Ub_Access_Count_T;
      Fw           : Ub_Fw_Text_Array;
      Fw_Lens      : Ub_Fw_Len_Array;
      N_Fw         : Ub_Fw_Count_T;
      Rec_Names    : Ub_Rec_Name_Array;
      Rec_Name_Lens : Ub_Rec_Name_Len_Array;
      Rec_Addrs    : Ub_Rec_Addr_Array;
      Rec_Addr_Lens : Ub_Rec_Addr_Len_Array;
      N_Records    : Ub_Rec_Count_T) return Boolean is
     ((if Enabled then N_Fw >= 1)
      and then
      (for all I in 1 .. N_Listen =>
         Valid_Listen_Iface (Listen (I) (1 .. Listen_Lens (I)))
         and then Listen (I) (1 .. Listen_Lens (I)) /= "lo")
      and then
      (for all I in 1 .. N_Access =>
         Omnid.Net.Parse_Addr_Prefix
           (Access_Nets (I) (1 .. Access_Lens (I))).Ok)
      and then
      (for all I in 1 .. N_Fw =>
         Valid_Forwarder
           (Fw (I) (1 .. Fw_Lens (I)), Tls_Upstream))
      and then
      (for all I in 1 .. N_Records =>
         Valid_Fqdn (Rec_Names (I) (1 .. Rec_Name_Lens (I)))
         and then
           Omnid.Net.Parse_Ipv4
             (Rec_Addrs (I) (1 .. Rec_Addr_Lens (I))).Ok))
   with
     Pre =>
       (for all I in 1 .. Max_Ub_Records =>
          Rec_Name_Lens (I) <= Max_Fqdn_Len
          and then Rec_Addr_Lens (I) <= Max_Ipv4_Image);

   ----------------------------------------------------------------
   --  The bgpd header + networks + raw-policy slice (TOML-
   --  semantics): the [bgpd] section of Config::check (model.rs
   --  @ 1410-1498) minus the NEIGHBORS loop — router_id (strict
   --  IPv4), local_as (nonzero), the originated networks (strict
   --  prefixes), and the v0.11 raw policy surface
   --  (bgpd_raw_line_check): the shared lexeme discipline
   --  (raw_line_lexeme: 1..512 bytes, printable ASCII + space
   --  only — which also excludes embedded newlines and tabs —
   --  no '#'/-'-leading lines, the md5sig keyword banned because
   --  TCP-MD5 secrets travel via the secret store only), rules
   --  headed allow|deny|match (bgpd.conf(5) FILTER), defines not
   --  headed by the typed-owned tokens.  `bgpd -n` remains the
   --  semantic gate; this is the load-time front line (audit M9).
   --  The NEIGHBORS composite (valid_ip46 — the std Ipv6Addr
   --  parser leaf) is the next slice; this oracle block carries
   --  the verbatim neighbors loop, driven empty here.
   ----------------------------------------------------------------

   Max_Bgpd_Line : constant := 512;
   --  the exact raw_line_lexeme rule (1..=512 bytes)

   Max_Bgpd_Networks : constant := 64;
   Max_Bgpd_Defines  : constant := 32;
   Max_Bgpd_Rules    : constant := 64;
   --  Model bounds; the Rust Vecs are unbounded — more is
   --  REJECTED by the typed layer (recorded bounds, asserted in
   --  the differential corpus).

   subtype Bgpd_Net_Count_T is Natural range 0 .. Max_Bgpd_Networks;
   subtype Bgpd_Def_Count_T is Natural range 0 .. Max_Bgpd_Defines;
   subtype Bgpd_Rule_Count_T is Natural range 0 .. Max_Bgpd_Rules;

   type Bgpd_Net_Text_Array is
     array (1 .. Max_Bgpd_Networks) of String (1 .. Max_Prefix_Key);
   type Bgpd_Net_Len_Array is
     array (1 .. Max_Bgpd_Networks) of Natural range 0 .. Max_Prefix_Key;

   type Bgpd_Line_Array is
     array (1 .. Max_Bgpd_Rules) of String (1 .. Max_Bgpd_Line);
   type Bgpd_Line_Len_Array is
     array (1 .. Max_Bgpd_Rules) of Natural range 0 .. Max_Bgpd_Line;

   Md5sig : constant String := "md5sig";

   --  The raw-line lexeme, mirrored exactly: length 1..512,
   --  printable ASCII or space (this rejects embedded newlines
   --  and tabs by construction — which is also why the
   --  space-based token scan below is exact: tabs never survive
   --  the lexeme), no '#'/- leading byte, no "md5sig"
   --  occurrence.
   function Valid_Raw_Line (S : String) return Boolean is
     ((if S'Last >= 1 then
         S'Last <= Max_Bgpd_Line
         and then S (S'First) /= '#'
         and then S (S'First) /= '-'
       else False)
      and then
      (for all K in S'Range =>
         S (K) in '!' .. '~' or else S (K) = ' ')
      and then
      not (for some I in 1 .. S'Last - 5 =>
              (for all K in 0 .. 5 => S (I + K) = Md5sig (1 + K))))
   with
     Pre => S'First = 1 and then S'Last <= Omnid.Net.Max_Input
            and then S'Last >= S'First - 1;

   --  The first whitespace-delimited token equals W (W is always
   --  a 1-based literal at the call sites).  Skolem-free: the
   --  leading-spaces conjunct pins I to the FIRST non-space.
   function First_Token_Is (S : String; W : String) return Boolean is
     ((for some I in S'Range =>
         S (I) /= ' '
         and then (for all J in S'First .. I - 1 => S (J) = ' ')
         and then I + W'Length - 1 <= S'Last
         and then (for all K in W'Range => S (I + K - W'First) = W (K))
         and then
           (if I + W'Length <= S'Last then S (I + W'Length) = ' ')))
   with
     Pre => S'First = 1 and then S'Last <= Omnid.Net.Max_Input
            and then S'Last >= S'First - 1
            and then W'First = 1
            and then W'Last <= Omnid.Net.Max_Input;

   --  One raw define line: the lexeme, and the first token NOT
   --  owned by the typed [bgpd] sections (single ownership keeps
   --  managed-subset and rollback reasoning sound).
   function Valid_Bgpd_Define (S : String) return Boolean is
     (Valid_Raw_Line (S)
      and then not First_Token_Is (S, "neighbor")
      and then not First_Token_Is (S, "AS")
      and then not First_Token_Is (S, "router-id")
      and then not First_Token_Is (S, "network")
      and then not First_Token_Is (S, "fib-update"))
   with
     Pre => S'First = 1 and then S'Last <= Omnid.Net.Max_Input
            and then S'Last >= S'First - 1;

   --  One raw filter rule: the lexeme, headed by one of the
   --  bgpd.conf(5) FILTER actions.
   function Valid_Bgpd_Rule (S : String) return Boolean is
     (Valid_Raw_Line (S)
      and then (First_Token_Is (S, "allow")
                or else First_Token_Is (S, "deny")
                or else First_Token_Is (S, "match")))
   with
     Pre => S'First = 1 and then S'Last <= Omnid.Net.Max_Input
            and then S'Last >= S'First - 1;

   --  The [bgpd] neighbors composite (model.rs @ 1418-1482, the
   --  neighbors loop of Config::check): remote via the
   --  std-Ipv6Addr leaf (Omnid.Net.Valid_Ip46), remote_as nonzero,
   --  duplicate-free remotes (the BTreeSet insert), the
   --  description lexeme, the exactly-one-of TCP-MD5 rule with
   --  Valid_Secret_Path, multihop 1..255, local_address via
   --  Valid_Ip46, the route-reflector cluster_id gate, and the
   --  raw neighbor extras with their ownership tokens.
   Max_Bgpd_Neighbors : constant := 32;
   Max_Bgpd_Nbr_Extra : constant := 32;
   Max_Ip46_Text      : constant := 45;
   --  ^ longest v6 literal ("x:x:x:x:x:x:255.255.255.255"); a
   --  legal remote longer than 45 does not exist, so the bound
   --  pre-rejects only inputs the reference rejects too.
   Max_Nbr_Desc       : constant := 64;
   Max_Secret_Path    : constant := 67;
   --  ^ "/var/omnid/secrets/" + name <= 48
   Max_V4_Text        : constant := 15;

   subtype Bgpd_Nbr_Count_T is Natural range 0 .. Max_Bgpd_Neighbors;
   subtype Bgpd_Extra_Count_T is Natural range 0 .. Max_Bgpd_Nbr_Extra;

   type Bgpd_Extra_Array is
     array (1 .. Max_Bgpd_Nbr_Extra) of String (1 .. Max_Bgpd_Line);
   type Bgpd_Extra_Len_Array is
     array (1 .. Max_Bgpd_Nbr_Extra) of Natural range 0 .. Max_Bgpd_Line;

   type Bgpd_Neighbor_T is record
      Remote       : String (1 .. Max_Ip46_Text);
      Remote_Len   : Natural range 0 .. Max_Ip46_Text;
      Remote_As    : U32;
      Desc         : String (1 .. Max_Nbr_Desc);
      Desc_Len     : Natural range 0 .. Max_Nbr_Desc;
      Md5_Key      : String (1 .. Max_Secret_Path);
      Md5_Key_Len  : Natural range 0 .. Max_Secret_Path;
      Md5_Pass     : String (1 .. Max_Secret_Path);
      Md5_Pass_Len : Natural range 0 .. Max_Secret_Path;
      Multihop_Set : Boolean;
      Multihop     : U32;
      Local_Addr   : String (1 .. Max_Ip46_Text);
      Local_Len    : Natural range 0 .. Max_Ip46_Text;
      Route_Refl   : Boolean;
      Cluster      : String (1 .. Max_V4_Text);
      Cluster_Len  : Natural range 0 .. Max_V4_Text;
      Extra        : Bgpd_Extra_Array;
      Extra_Lens   : Bgpd_Extra_Len_Array;
      N_Extra      : Bgpd_Extra_Count_T;
   end record;

   type Bgpd_Neighbor_Array is
     array (1 .. Max_Bgpd_Neighbors) of Bgpd_Neighbor_T;

   --  model.rs:1429-1435 — graphic-or-space, no quotes, no
   --  backslashes (emitted into a bgpd.conf quoted string); the
   --  1..=64 length is the record bound (recorded divergence:
   --  the Rust Vec/String is unbounded, the check caps at 64).
   function Valid_Nbr_Desc (S : String) return Boolean is
     (S'Length >= 1
      and then
      (for all K in S'Range =>
         ((Omnid.Valid.Is_Graphic (S (K)) or else S (K) = ' ')
          and then S (K) /= '"'
          and then S (K) /= '\')))
   with
     Pre => S'First >= 1 and then S'Last <= Omnid.Net.Max_Input
            and then S'Last >= S'First - 1;

   --  model.rs bgpd_neighbor_extra_check: the raw-line lexeme
   --  (md5sig ban included) and the typed-neighbor-field first
   --  tokens kept single-owned.
   function Valid_Nbr_Extra (S : String) return Boolean is
     (Valid_Raw_Line (S)
      and then not First_Token_Is (S, "remote-as")
      and then not First_Token_Is (S, "descr")
      and then not First_Token_Is (S, "local-address")
      and then not First_Token_Is (S, "multihop")
      and then not First_Token_Is (S, "route-reflector"))
   with
     Pre => S'First = 1 and then S'Last <= Omnid.Net.Max_Input
            and then S'Last >= S'First - 1;

   --  One neighbor (the loop body, order-free as a decision):
   function Neighbor_Ok (N : Bgpd_Neighbor_T) return Boolean is
     (Omnid.Net.Valid_Ip46 (N.Remote (1 .. N.Remote_Len))
      and then N.Remote_As /= 0
      and then
      (if N.Desc_Len >= 1
       then Valid_Nbr_Desc (N.Desc (1 .. N.Desc_Len)))
      and then
      ((if N.Md5_Key_Len >= 1
        then Omnid.Valid.Valid_Secret_Path
                (N.Md5_Key (1 .. N.Md5_Key_Len)))
       and then
       (if N.Md5_Pass_Len >= 1
        then Omnid.Valid.Valid_Secret_Path
                (N.Md5_Pass (1 .. N.Md5_Pass_Len)))
       and then (N.Md5_Key_Len = 0 or else N.Md5_Pass_Len = 0))
      and then (if N.Multihop_Set then N.Multihop in 1 .. 255)
      and then
      (if N.Local_Len >= 1
       then Omnid.Net.Valid_Ip46 (N.Local_Addr (1 .. N.Local_Len)))
      and then
      (if N.Cluster_Len >= 1
       then Omnid.Net.Parse_Ipv4 (N.Cluster (1 .. N.Cluster_Len)).Ok
            and then N.Route_Refl)
      and then
      (for all I in 1 .. N.N_Extra =>
         Valid_Nbr_Extra (N.Extra (I) (1 .. N.Extra_Lens (I)))));

   --  The BTreeSet insert: pairwise-distinct remote texts.
   function No_Dup_Remotes (N : Bgpd_Neighbor_Array;
                            Cnt : Bgpd_Nbr_Count_T) return Boolean is
     ((for all I in 1 .. Cnt =>
         (for all J in I + 1 .. Cnt =>
            N (I).Remote_Len /= N (J).Remote_Len
            or else N (I).Remote (1 .. N (I).Remote_Len)
                     /= N (J).Remote (1 .. N (J).Remote_Len))))
   with
     Pre => True;

   --  The [bgpd] header + neighbors + networks + policy decision
   --  (model.rs @ 1410-1498, now complete).
   function Bgpd_Ok
     (Router_Id   : String;
      Local_As    : U32;
      Neighbors   : Bgpd_Neighbor_Array;
      N_Neighbors : Bgpd_Nbr_Count_T;
      Networks    : Bgpd_Net_Text_Array;
      Nets_Lens   : Bgpd_Net_Len_Array;
      N_Networks  : Bgpd_Net_Count_T;
      Defines     : Bgpd_Line_Array;
      Def_Lens    : Bgpd_Line_Len_Array;
      N_Defines   : Bgpd_Def_Count_T;
      Rules       : Bgpd_Line_Array;
      Rules_Lens  : Bgpd_Line_Len_Array;
      N_Rules     : Bgpd_Rule_Count_T) return Boolean is
     (Omnid.Net.Parse_Ipv4 (Router_Id).Ok
      and then Local_As /= 0
      and then
      (for all I in 1 .. N_Neighbors =>
         Neighbor_Ok (Neighbors (I)))
      and then No_Dup_Remotes (Neighbors, N_Neighbors)
      and then
      (for all I in 1 .. N_Networks =>
         Omnid.Net.Parse_Addr_Prefix
           (Networks (I) (1 .. Nets_Lens (I))).Ok)
      and then
      (for all I in 1 .. N_Defines =>
         Valid_Bgpd_Define (Defines (I) (1 .. Def_Lens (I))))
      and then
      (for all I in 1 .. N_Rules =>
         Valid_Bgpd_Rule (Rules (I) (1 .. Rules_Lens (I)))))
   with
     Pre => Router_Id'First = 1
            and then Router_Id'Last <= Omnid.Net.Max_Input
            and then Router_Id'Last >= Router_Id'First - 1;

end Omnid.Model;
