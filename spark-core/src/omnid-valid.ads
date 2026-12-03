--  Omnid.Valid — SPARK port of the remaining pure validators of
--  src/model.rs (v1.0.4 bd1694b): valid_mac (554), valid_hostname
--  (636), parse_endpoint (612), valid_md5_password (803),
--  valid_secret_name (832), valid_secret_path (850),
--  valid_wg_iface_name (935), valid_pf_table_entry (949),
--  valid_pf_net (965).
--
--  Contract style (W1(b), 2026-12): every acceptor's Post is the
--  EXACT accept language, as a total quantified predicate over the
--  string — Ok = Predicate, proved both directions (the caller can
--  conclude accept AND reject).  No recursion; the only
--  existentials are parse_endpoint's colon position.
--
--  Deliberate divergences (liberty L1, plan SS1.5 — asserted
--  against goldens in tests/run_valid.sh):
--    * endpoint PORT grammar: v1.x u32::from_str accepted '+5' and
--      '05' — v2.0 strict decimal rejects both, like octets.
--    * endpoint HOST: v1.x parse_ipv4 accepted '+1.2.3.4' — the
--      host check now uses the strict Omnid.Net.Parse_Ipv4 (the
--      Net module already pins those divergences).
--  Everything else matches the Rust accept language exactly.
--
--  Error MESSAGE text is out of the proven core's scope by design:
--  the core decides ACCEPT/REJECT (and normalizes, for MACs);
--  the shell renders the reason.  The differential corpus proves
--  the decision boundary is identical to the verbatim Rust.

with Omnid.Net;

package Omnid.Valid with SPARK_Mode is

   use type Omnid.Net.U32;

   subtype Port_T is Natural range 1 .. 65535;

   Max_Input : constant := Omnid.Net.Max_Input;

   ------------------------------------------------------------------
   --  Character classes (expression functions, inlined in proof)
   ------------------------------------------------------------------

   function Is_Alnum (C : Character) return Boolean is
     (C in 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9');

   function Is_Hex (C : Character) return Boolean is
     (C in '0' .. '9' | 'a' .. 'f' | 'A' .. 'F');

   function Is_Graphic (C : Character) return Boolean is
     (C in '!' .. '~');

   ------------------------------------------------------------------
   --  Accept-language predicates (ghost, total)
   ------------------------------------------------------------------

   --  MAC grammar: exactly 6 pairs of hex digits joined by ':'
   --  (split(':').len() == 6, 2 chars each, ascii hexdigits — the
   --  fixed 17-byte layout with colons at fixed offsets).
   function Mac_Layout (S : String) return Boolean is
     (S'Length = 17
      and then S (S'First + 2) = ':'
      and then S (S'First + 5) = ':'
      and then S (S'First + 8) = ':'
      and then S (S'First + 11) = ':'
      and then S (S'First + 14) = ':'
      and then
      (for all K in S'Range =>
         (if K in S'First + 2 | S'First + 5 | S'First + 8
             | S'First + 11 | S'First + 14
          then True
          else Is_Hex (S (K)))))
   with
     Ghost;

   --  RFC 1123-ish hostname: 1..=253 bytes; '.'-separated labels of
   --  1..=63 bytes, alnum at each label end, alnum/'-' inside.
   --  Pointwise: a dot must have alnum on both sides (no empty or
   --  adjacent labels); a label-start char (first, or after a dot)
   --  and a label-end char (last, or before a dot) must be alnum;
   --  interior chars may be alnum or '-'.  The 63-byte label bound
   --  is "every 64-byte window contains a dot".
   function Hostname_Ok (S : String) return Boolean is
     (S'Length in 1 .. 253
      and then
      (for all K in S'Range =>
         (if S (K) = '.'
          then K > S'First
               and then K < S'Last
               and then Is_Alnum (S (K - 1))
               and then Is_Alnum (S (K + 1))
          elsif K = S'First or else S (K - 1) = '.'
          then Is_Alnum (S (K))
          elsif K = S'Last or else S (K + 1) = '.'
          then Is_Alnum (S (K))
          else Is_Alnum (S (K)) or else S (K) = '-'))
      and then
      (for all K in S'First .. S'Last - 63 =>
         (for some J in K .. K + 63 => S (J) = '.')))
   with
     Ghost;

   --  Strict port decimal (liberty L1): 1..5 digits, first digit
   --  1..9 (kills the zero port AND leading zeros), and the 5-digit
   --  form must be <= 65535 (Rust checked p != 0 && p <= 65535 on a
   --  u32::from_str parse; v1.x additionally took '+p'/'0p').
   function Port_Layout (S : String) return Boolean is
     (S'Length in 1 .. 5
      and then S (S'First) in '1' .. '9'
      and then
      (for all K in S'Range => Omnid.Net.Is_Digit (S (K)))
      and then
      (if S'Length = 5
       then 10000 * Omnid.Net.Digit_Val (S (S'First))
              + 1000 * Omnid.Net.Digit_Val (S (S'First + 1))
              + 100 * Omnid.Net.Digit_Val (S (S'First + 2))
              + 10 * Omnid.Net.Digit_Val (S (S'First + 3))
              + Omnid.Net.Digit_Val (S (S'First + 4)) <= 65535))
   with
     Ghost;

   --  md5 password: 1..=80 bytes, graphic ASCII, no '"' and no '\'
   --  (emitted inside a quoted bgpd.conf string).
   function Md5_Ok (S : String) return Boolean is
     (S'Length in 1 .. 80
      and then
      (for all K in S'Range =>
         (Is_Graphic (S (K))
          and then S (K) /= '"'
          and then S (K) /= '\')))
   with
     Ghost;

   --  secret file NAME: 1..=48 bytes, alnum start, then alnum or
   --  . - _, no '/' (not in the charset), no "..".
   function Secret_Name_Ok (S : String) return Boolean is
     (S'Length in 1 .. 48
      and then Is_Alnum (S (S'First))
      and then
      (for all K in S'Range =>
         (Is_Alnum (S (K))
          or else S (K) = '.'
          or else S (K) = '-'
          or else S (K) = '_'))
      and then
      (for all K in S'First .. S'Last - 1 =>
         (not (S (K) = '.' and then S (K + 1) = '.'))))
   with
     Ghost;

   --  secret REFERENCE: exactly SECRETS_DIR & '/' & valid name.
   Secrets_Dir : constant String := "/var/omnid/secrets";

   function Secret_Path_Ok (S : String) return Boolean is
     (S'Length >= Secrets_Dir'Length + 2
      and then S (S'First .. S'First + Secrets_Dir'Length - 1)
                 = Secrets_Dir
      and then S (S'First + Secrets_Dir'Length) = '/'
      and then
      Secret_Name_Ok (S (S'First + Secrets_Dir'Length + 1
                          .. S'Last)))
   with
     Ghost;

   --  WireGuard clone name: "wg" + 1..=13 digits.
   function Wg_Iface_Ok (S : String) return Boolean is
     (S'Length in 3 .. 15
      and then S (S'First) = 'w'
      and then S (S'First + 1) = 'g'
      and then
      (for all K in S'First + 2 .. S'Last =>
         Omnid.Net.Is_Digit (S (K))))
   with
     Ghost;

   --  pf table address (audit M7): 1..=255 bytes, charset
   --  [0-9a-zA-Z.:/_-] only — never escapable.
   function Pf_Table_Ok (S : String) return Boolean is
     (S'Length in 1 .. 255
      and then
      (for all K in S'Range =>
         (Is_Alnum (S (K))
          or else S (K) = '.'
          or else S (K) = ':'
          or else S (K) = '/'
          or else S (K) = '-'
          or else S (K) = '_')))
   with
     Ghost;

   --  management net (audit M7): 1..=64 bytes, charset
   --  [0-9a-zA-Z.:/] only.
   function Pf_Net_Ok (S : String) return Boolean is
     (S'Length in 1 .. 64
      and then
      (for all K in S'Range =>
         (Is_Alnum (S (K))
          or else S (K) = '.'
          or else S (K) = ':'
          or else S (K) = '/')))
   with
     Ghost;

   ------------------------------------------------------------------
   --  The validators (Ok = the predicate, both directions)
   ------------------------------------------------------------------

   --  model.rs:554 valid_mac — accept + NORMALIZE to lowercase.
   --  The canonical form: normalizing again is the identity.
   type Mac_Result (Ok : Boolean := False) is record
      case Ok is
         when True =>
            Text : String (1 .. 17);
         when False =>
            null;
      end case;
   end record;

   function Valid_Mac (S : String) return Mac_Result
   with
     Pre => S'First >= 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1,
     Post =>
       Valid_Mac'Result.Ok = Mac_Layout (S)
       and then
       (if Valid_Mac'Result.Ok
        then
          --  the normalized image, elementwise
          (for all K in 1 .. 17 =>
             (if K in 3 | 6 | 9 | 12 | 15
              then Valid_Mac'Result.Text (K) = ':'
              else Valid_Mac'Result.Text (K)
                     = (if S (S'First + K - 1) in 'A' .. 'F'
                        then Character'Val
                               (Character'Pos (S (S'First + K - 1))
                                + 32)
                        else S (S'First + K - 1))))
          --  CANONICAL FORM, stated without self-recursion (GNATprove
          --  proves recursive calls weakly): the image satisfies the
          --  layout and contains no uppercase hex.  A caller chains
          --  these with the element formula above to get full
          --  idempotence: Valid_Mac (Text).Text = Text.
          and then Mac_Layout (Valid_Mac'Result.Text)
          and then
          (for all K in 1 .. 17 =>
             Valid_Mac'Result.Text (K) not in 'A' .. 'F'));

   function Valid_Hostname (S : String) return Boolean
   with
     Pre => S'First >= 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1,
     Post => Valid_Hostname'Result = Hostname_Ok (S);

   --  Strict port parse: value pinned positionally (the same
   --  case-formula pattern as Omnid.Net.Parse_Octet, up to 5
   --  digits and the 65535 cap).
   function Parse_Port (S : String) return Omnid.Net.Ipv4_Result
   with
     Pre => S'First >= 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1,
     Post =>
       Parse_Port'Result.Ok = Port_Layout (S)
       and then
       (if Parse_Port'Result.Ok
        then Parse_Port'Result.Value in 1 .. 65535
             and then
             (case S'Length is
                 when 1 =>
                    Parse_Port'Result.Value
                      = Omnid.Net.Digit_Val (S (S'First)),
                 when 2 =>
                    Parse_Port'Result.Value
                      = 10 * Omnid.Net.Digit_Val (S (S'First))
                        + Omnid.Net.Digit_Val (S (S'Last)),
                 when 3 =>
                    Parse_Port'Result.Value
                      = 100 * Omnid.Net.Digit_Val (S (S'First))
                        + 10 * Omnid.Net.Digit_Val (S (S'First + 1))
                        + Omnid.Net.Digit_Val (S (S'First + 2)),
                 when 4 =>
                    Parse_Port'Result.Value
                      = 1000 * Omnid.Net.Digit_Val (S (S'First))
                        + 100 * Omnid.Net.Digit_Val (S (S'First + 1))
                        + 10 * Omnid.Net.Digit_Val (S (S'First + 2))
                        + Omnid.Net.Digit_Val (S (S'First + 3)),
                 when 5 =>
                    Parse_Port'Result.Value
                      = 10000 * Omnid.Net.Digit_Val (S (S'First))
                        + 1000 * Omnid.Net.Digit_Val (S (S'First + 1))
                        + 100 * Omnid.Net.Digit_Val (S (S'First + 2))
                        + 10 * Omnid.Net.Digit_Val (S (S'First + 3))
                        + Omnid.Net.Digit_Val (S (S'First + 4)),
                 when others => False));

   --  model.rs:612 parse_endpoint — "host:port" split at the LAST
   --  colon (rsplit_once).  Result: the colon position (the host is
   --  the ORIGINAL text before it — v1 semantics; the typed
   --  Endpoint record is v2.0 model work) and the port value.
   type Endpoint_Result (Ok : Boolean := False) is record
      case Ok is
         when True =>
            Colon : Natural;   --  position of the LAST ':'
            Port  : Port_T;
         when False =>
            null;
      end case;
   end record;

   function Parse_Endpoint (S : String) return Endpoint_Result
   with
     --  1-based only: every caller (C-ABI buffers, argv, the
     --  Model layer) is 1-based, and the literal-1 slice terms in
     --  the Post are what callers can actually instantiate (the
     --  S'First spelling of the same slice does not transfer).
     Pre => S'First = 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1,
     Post =>
       (if Parse_Endpoint'Result.Ok
        then
          Parse_Endpoint'Result.Colon in S'Range
          and then S (Parse_Endpoint'Result.Colon) = ':'
          and then
          (for all K in Parse_Endpoint'Result.Colon + 1 .. S'Last =>
             S (K) /= ':')
          and then
          (Omnid.Net.Parse_Ipv4
               (S (1 .. Parse_Endpoint'Result.Colon - 1)).Ok
           or else
           Hostname_Ok
             (S (1 .. Parse_Endpoint'Result.Colon - 1)))
          and then
          Port_Layout
            (S (Parse_Endpoint'Result.Colon + 1 .. S'Last))
          and then
          (Parse_Port
             (S (Parse_Endpoint'Result.Colon + 1 .. S'Last)).Ok)
          and then
          Parse_Endpoint'Result.Port
            = Natural
                (Parse_Port
                   (S (Parse_Endpoint'Result.Colon + 1 .. S'Last)).Value))
       and then
       (if not Parse_Endpoint'Result.Ok
        then (for all Q in S'Range =>
                (if S (Q) = ':'
                 then not
                      (Omnid.Net.Parse_Ipv4 (S (1 .. Q - 1)).Ok
                       or else
                       Hostname_Ok (S (1 .. Q - 1)))
                      or else
                      not Port_Layout (S (Q + 1 .. S'Last)))));

   function Valid_Md5_Password (S : String) return Boolean
   with
     Pre => S'First >= 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1,
     Post => Valid_Md5_Password'Result = Md5_Ok (S);

   function Valid_Secret_Name (S : String) return Boolean
   with
     Pre => S'First >= 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1,
     Post => Valid_Secret_Name'Result = Secret_Name_Ok (S);

   function Valid_Secret_Path (S : String) return Boolean
   with
     Pre => S'First >= 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1,
     Post => Valid_Secret_Path'Result = Secret_Path_Ok (S);

   function Valid_Wg_Iface_Name (S : String) return Boolean
   with
     Pre => S'First >= 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1,
     Post => Valid_Wg_Iface_Name'Result = Wg_Iface_Ok (S);

   function Valid_Pf_Table_Entry (S : String) return Boolean
   with
     Pre => S'First >= 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1,
     Post => Valid_Pf_Table_Entry'Result = Pf_Table_Ok (S);

   function Valid_Pf_Net (S : String) return Boolean
   with
     Pre => S'First >= 1
            and then S'Last <= Max_Input
            and then S'Last >= S'First - 1,
     Post => Valid_Pf_Net'Result = Pf_Net_Ok (S);

end Omnid.Valid;
