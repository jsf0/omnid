with Ada.Strings.Unbounded;
with Interfaces;
with Omnid.Jsonx;
with Omnid.Model;
with Omnid.Net;
with Omnid.Privsep;
with Omnid.Valid;
with Omnid.Wgcrypt;

package body Omnid.Cfg is

   package US renames Ada.Strings.Unbounded;

   ----------------
   -- Empty_Config --
   ----------------

   function Empty_Config return Config_T is
   begin
      return (Sysctl     => Knob_Maps.Empty_Map,
              Interfaces => Iface_Maps.Empty_Map,
              others     => <>);
   end Empty_Config;

   ------------------
   -- Sysctl_Config --
   ------------------

   function Sysctl_Config (Pairs : in out Knob_Maps.Map)
     return Config_T is
   begin
      return (Sysctl     => Pairs,
              Interfaces => Iface_Maps.Empty_Map,
              others     => <>);
   end Sysctl_Config;

   ----------------------------------------------------------------
   --  Check — model.rs Config::check() (1177-1770).  Helper specs
   --  first (several bodies use each other), then bodies, then the
   --  transcription.  Error TEXTS are the reference's byte for
   --  byte; the DECISIONS run the proved/port W4 validators
   --  in-language wherever they exist.
   ----------------------------------------------------------------

   --  Rust {:?} over the reachable printable-ASCII language
   function Dq (S : String) return String renames Jsonx.Jstr;

   function Errv (Msg : String) return Check_Result_T;
   function Okv return Check_Result_T;

   --  decimal images (Rust {} — no leading space)
   function Uimg (V : Interfaces.Unsigned_32) return String;
   function Uimg16 (V : Interfaces.Unsigned_16) return String;

   --  charset helpers
   function Every_Char (S : String;
                 Ok : access function
                        (C : Character) return Boolean)
     return Boolean;
   function Is_Alnum (C : Character) return Boolean;
   function All_Alpha_Num (S : String) return Boolean;
   function All_Lower_Or_Digit (S : String) return Boolean;
   function All_Graphic (S : String) return Boolean;
   function All_Graphic_Or_Space (S : String) return Boolean;
   function All_Lower_Dash (S : String) return Boolean;
   function All_Host_Name (S : String) return Boolean;
   function All_Fqdn (S : String) return Boolean;

   function Contains_Sub (S : String; Lit : String)
     return Boolean;
   function Contains_Space (S : String) return Boolean;
   function Has (V : Str_Vector.Vector; S : String)
     return Boolean;
   function Labels_Count (S : String) return Natural;

   --  secret-path / secret-name reference error texts (decisions:
   --  the PROVED Omnid.Valid.Valid_Secret_Path / _Name)
   function Secret_Name_Err (S : String) return String;
   function Secret_Path_Err (S : String) return String;

   --  privsep.rs texts (decisions: the W4.2 ported validators)
   function Sysctl_Name_Err (S : String) return String;
   function Sysctl_Value_Err (S : String) return String;

   --  model.rs raw_line_lexeme + the four raw-line checkers
   function Lexeme_Err (Line : String; What : String;
                        Secret_Present : Boolean;
                        Secret_Word    : String) return String;
   function First_Token (Line : String) return String;
   function Bgpd_Raw_Err (Line : String; Is_Rule : Boolean)
     return String;
   function Bgpd_Nbr_Extra_Err (Line : String) return String;
   function Iked_Global_Err (Line : String) return String;
   function Iked_Extra_Err (Line : String) return String;

   --  model.rs ip_in_prefix
   function Ip_In_Prefix (Addr, Net : Interfaces.Unsigned_32;
                          Plen : Natural) return Boolean;

   --  model.rs valid_mac -> the normalized image ("" = invalid);
   --  decision: the PROVED Omnid.Model.Parse_Mac
   function Mac_Image (S : String) return String;

   --  split_once('#') position (0 = no '#')
   function Hash_Pos (S : String) return Natural;

   --  the iked selector discipline (model.rs:1491)
   function Selector_Err (S : String) return String;

   ----------------------------------------------------------------
   --  helper bodies
   ----------------------------------------------------------------

   function Errv (Msg : String) return Check_Result_T is
     (Ok => False, Err => US.To_Unbounded_String (Msg));

   function Okv return Check_Result_T is
     (Ok => True, Err => US.Null_Unbounded_String);

   function Uimg (V : Interfaces.Unsigned_32) return String is
      Img : constant String := Interfaces.Unsigned_32'Image (V);
   begin
      if Img (Img'First) = ' ' then
         return Img (Img'First + 1 .. Img'Last);
      end if;
      return Img;
   end Uimg;

   function Uimg16 (V : Interfaces.Unsigned_16) return String is
      Img : constant String := Interfaces.Unsigned_16'Image (V);
   begin
      if Img (Img'First) = ' ' then
         return Img (Img'First + 1 .. Img'Last);
      end if;
      return Img;
   end Uimg16;

   function Every_Char (S : String;
                 Ok : access function
                        (C : Character) return Boolean)
     return Boolean is
   begin
      for I in S'Range loop
         if not Ok (S (I)) then
            return False;
         end if;
      end loop;
      return True;
   end Every_Char;

   function Is_Alnum (C : Character) return Boolean is
     ((C in 'a' .. 'z') or else (C in 'A' .. 'Z')
      or else (C in '0' .. '9'));

   function Is_Alpha_Num_Or_Underscore
     (C : Character) return Boolean is
   begin
      return Is_Alnum (C) or else C = '_';
   end Is_Alpha_Num_Or_Underscore;

   function Is_Lower_Or_Digit (C : Character)
     return Boolean is
     ((C in 'a' .. 'z') or else (C in '0' .. '9'));

   function Is_Graphic_Char (C : Character) return Boolean is
     (C in '!' .. '~');

   function Is_Graphic_Or_Space (C : Character)
     return Boolean is
     (C in '!' .. '~' or else C = ' ');

   function Is_Lower_Dash_Char (C : Character)
     return Boolean is
   begin
      return Is_Lower_Or_Digit (C) or else C = '-';
   end Is_Lower_Dash_Char;

   function Is_Host_Name_Char (C : Character)
     return Boolean is
   begin
      return Is_Alnum (C) or else C = '-' or else C = '_'
        or else C = '.';
   end Is_Host_Name_Char;

   function Is_Fqdn_Char (C : Character) return Boolean is
   begin
      return Is_Alnum (C) or else C = '-' or else C = '.';
   end Is_Fqdn_Char;

   function All_Alpha_Num (S : String) return Boolean is
   begin
      return Every_Char (S, Is_Alnum'Access);
   end All_Alpha_Num;

   function All_Lower_Or_Digit (S : String) return Boolean is
   begin
      return Every_Char (S, Is_Lower_Or_Digit'Access);
   end All_Lower_Or_Digit;

   function All_Graphic (S : String) return Boolean is
   begin
      return Every_Char (S, Is_Graphic_Char'Access);
   end All_Graphic;

   function All_Graphic_Or_Space (S : String)
     return Boolean is
   begin
      return Every_Char (S, Is_Graphic_Or_Space'Access);
   end All_Graphic_Or_Space;

   function All_Lower_Dash (S : String) return Boolean is
   begin
      return Every_Char (S, Is_Lower_Dash_Char'Access);
   end All_Lower_Dash;

   function All_Host_Name (S : String) return Boolean is
   begin
      return Every_Char (S, Is_Host_Name_Char'Access);
   end All_Host_Name;

   function All_Fqdn (S : String) return Boolean is
   begin
      return Every_Char (S, Is_Fqdn_Char'Access);
   end All_Fqdn;

   function Contains_Sub (S : String; Lit : String)
     return Boolean is
   begin
      if S'Length < Lit'Length then
         return False;
      end if;
      for I in S'First .. S'Last - Lit'Length + 1 loop
         if S (I .. I + Lit'Length - 1) = Lit then
            return True;
         end if;
      end loop;
      return False;
   end Contains_Sub;

   function Contains_Space (S : String) return Boolean is
   begin
      for I in S'Range loop
         if S (I) = ' ' or else S (I) = ASCII.HT
           or else S (I) = ASCII.LF or else S (I) = ASCII.CR
         then
            return True;
         end if;
      end loop;
      return False;
   end Contains_Space;

   function Has (V : Str_Vector.Vector; S : String)
     return Boolean is
      Cur : Str_Vector.Cursor := Str_Vector.First (V);
      use type Str_Vector.Cursor;
   begin
      while Cur /= Str_Vector.No_Element loop
         if Str_Vector.Element (Cur) = S then
            return True;
         end if;
         Str_Vector.Next (Cur);
      end loop;
      return False;
   end Has;

   function Labels_Count (S : String) return Natural is
      N : Natural := 0;
   begin
      if S'Length = 0 then
         return 0;
      end if;
      for I in S'Range loop
         if S (I) = '.' then
            N := N + 1;
         end if;
      end loop;
      return N + 1;
   end Labels_Count;

   function Secret_Name_Err (S : String) return String is
   begin
      if S'Length = 0 or else S'Length > 48
        or else Contains_Sub (S, "..")
        or else Contains_Sub (S, "/")
      then
         return "bad secret name " & Dq (S);
      end if;
      if not Is_Alnum (S (S'First)) then
         return "bad secret name " & Dq (S)
           & " (must start alphanumeric)";
      end if;
      for I in S'Range loop
         if not (Is_Alnum (S (I)) or else S (I) = '.'
                 or else S (I) = '-' or else S (I) = '_')
         then
            return "bad secret name " & Dq (S);
         end if;
      end loop;
      return "";
   end Secret_Name_Err;

   function Secret_Path_Err (S : String) return String is
      Dir : constant String := "/var/omnid/secrets";
   begin
      if Valid.Valid_Secret_Path (S) then
         return "";
      end if;
      --  render the reference's two arms: not-under-dir, then
      --  the name error (same accept language)
      if S'Length < Dir'Length + 1
        or else S (S'First .. S'First + Dir'Length - 1) /= Dir
        or else S (S'First + Dir'Length) /= '/'
      then
         return "secret path must be under " & Dir
           & " (got " & Dq (S) & ")";
      end if;
      declare
         Rest : constant String :=
           S (S'First + Dir'Length + 1 .. S'Last);
      begin
         return Secret_Name_Err (Rest);
      end;
   end Secret_Path_Err;

   function Sysctl_Name_Err (S : String) return String is
   begin
      if not Privsep.Valid_Sysctl_Name (S) then
         return "bad sysctl name " & Dq (S);
      end if;
      return "";
   end Sysctl_Name_Err;

   function Sysctl_Value_Err (S : String) return String is
   begin
      if Privsep.Valid_Sysctl_Value (S) then
         return "";
      end if;
      if S'Length = 0 or else S'Length > 128 then
         return "bad sysctl value " & Dq (S)
           & " (want 1..=128 bytes)";
      end if;
      if S (S'First) = '-' then
         return "bad sysctl value " & Dq (S)
           & " (no leading dash)";
      end if;
      if Contains_Sub (S, "=") then
         return "bad sysctl value " & Dq (S)
           & " (no '=' inside values)";
      end if;
      return "bad sysctl value " & Dq (S)
        & " (printable ASCII only, no spaces)";
   end Sysctl_Value_Err;

   function Lexeme_Err (Line : String; What : String;
                        Secret_Present : Boolean;
                        Secret_Word    : String) return String is
   begin
      if Line'Length = 0 or else Line'Length > 512 then
         return What & ": must be 1..=512 bytes (got "
           & Uimg (Interfaces.Unsigned_32 (Line'Length)) & ")";
      end if;
      if Contains_Sub (Line, (1 => ASCII.LF))
        or else Contains_Sub (Line, (1 => ASCII.CR))
      then
         return What
           & ": one statement per entry (no embedded newlines)";
      end if;
      if not All_Graphic_Or_Space (Line) then
         return What & ": printable ASCII only";
      end if;
      if Line (Line'First) = '#'
        or else Line (Line'First) = '-'
      then
         return What & ": no comment or dash-leading lines";
      end if;
      if Secret_Present
        and then Contains_Sub (Line, Secret_Word)
      then
         return What & ": the " & Dq (Secret_Word)
           & " keyword is banned in raw lines"
           & " — secrets travel via the secret store only";
      end if;
      return "";
   end Lexeme_Err;

   function First_Token (Line : String) return String is
      I : Natural := Line'First;
      J : Natural := Line'First;
   begin
      while I <= Line'Last
        and then (Line (I) = ' ' or else Line (I) = ASCII.HT)
      loop
         I := I + 1;
      end loop;
      J := I;
      while J <= Line'Last
        and then Line (J) /= ' '
        and then Line (J) /= ASCII.HT
      loop
         J := J + 1;
      end loop;
      if I > Line'Last then
         return "";
      end if;
      return Line (I .. J - 1);
   end First_Token;

   function Bgpd_Raw_Err (Line : String; Is_Rule : Boolean)
     return String is
      E   : constant String :=
        Lexeme_Err (Line, "bgpd raw line", True, "md5sig");
      Tok : constant String := First_Token (Line);
   begin
      if E /= "" then
         return E;
      end if;
      if Is_Rule then
         if Tok /= "allow" and then Tok /= "deny"
           and then Tok /= "match"
         then
            return "bgpd.policy rules must start with"
              & " allow|deny|match (bgpd.conf(5) FILTER), got "
              & Dq (Tok);
         end if;
      else
         if Tok = "neighbor" or else Tok = "AS"
           or else Tok = "router-id" or else Tok = "network"
           or else Tok = "fib-update"
         then
            return "bgpd.policy defines: " & Dq (Tok)
              & " is owned by the typed [bgpd] sections";
         end if;
      end if;
      return "";
   end Bgpd_Raw_Err;

   function Bgpd_Nbr_Extra_Err (Line : String)
     return String is
      E   : constant String :=
        Lexeme_Err (Line, "bgpd raw line", True, "md5sig");
      Tok : constant String := First_Token (Line);
   begin
      if E /= "" then
         return E;
      end if;
      if Tok = "remote-as" or else Tok = "descr"
        or else Tok = "local-address" or else Tok = "multihop"
        or else Tok = "route-reflector"
      then
         return "bgpd.neighbors extra: " & Dq (Tok)
           & " is owned by the typed neighbor fields";
      end if;
      return "";
   end Bgpd_Nbr_Extra_Err;

   function Iked_Global_Err (Line : String) return String is
      E   : constant String :=
        Lexeme_Err (Line, "iked globals", False, "");
      Tok : constant String := First_Token (Line);
   begin
      if E /= "" then
         return E;
      end if;
      if Tok = "user" or else Tok = "psk"
        or else Tok = "include" or else Tok = "ikev2"
      then
         return "iked.globals: " & Dq (Tok)
           & " is not allowed as a raw global (user/psk are"
           & " secrets — use the secret store; policies are"
           & " typed)";
      end if;
      return "";
   end Iked_Global_Err;

   function Iked_Extra_Err (Line : String) return String is
      E   : constant String :=
        Lexeme_Err (Line, "iked policy clause", True, "psk");
      Tok : constant String := First_Token (Line);
   begin
      if E /= "" then
         return E;
      end if;
      if Tok /= "ikesa" and then Tok /= "childsa"
        and then Tok /= "lifetime" and then Tok /= "config"
        and then Tok /= "iface" and then Tok /= "tag"
        and then Tok /= "tap"
      then
         return "iked.policies extra: " & Dq (Tok)
           & " is not a known iked policy clause position (want"
           & " ikesa|childsa|lifetime|config|iface|tag|tap)";
      end if;
      return "";
   end Iked_Extra_Err;

   function Ip_In_Prefix (Addr, Net : Interfaces.Unsigned_32;
                          Plen : Natural) return Boolean is
      use type Interfaces.Unsigned_32;
   begin
      if Plen = 0 then
         return True;
      end if;
      declare
         Mask : Interfaces.Unsigned_32;
      begin
         if Plen >= 32 then
            Mask := 16#FFFF_FFFF#;
         else
            Mask := Interfaces.Shift_Left
              (16#FFFF_FFFF#, 32 - Plen);
         end if;
         return (Addr and Mask) = (Net and Mask);
      end;
   end Ip_In_Prefix;

   function Mac_Image (S : String) return String is
      R : constant Model.Mac_Value_Result := Model.Parse_Mac (S);
   begin
      if R.Ok then
         return Model.Image_Mac (R.Mac);
      end if;
      return "";
   end Mac_Image;

   function Hash_Pos (S : String) return Natural is
   begin
      for I in S'Range loop
         if S (I) = '#' then
            return I;
         end if;
      end loop;
      return 0;
   end Hash_Pos;

   function Unbound_Include_Colon (Line : String) return Natural is
      J : Natural := Line'First;
   begin
      while J <= Line'Last
        and then (Line (J) = ' ' or else Line (J) = ASCII.HT)
      loop
         J := J + 1;
      end loop;
      if J > Line'Last or else Line'Last - J + 1 < 7
        or else Line (J .. J + 6) /= "include"
      then
         return 0;
      end if;
      J := J + 7;
      while J <= Line'Last
        and then (Line (J) = ' ' or else Line (J) = ASCII.HT)
      loop
         J := J + 1;
      end loop;
      if J <= Line'Last and then Line (J) = ':' then
         return J;
      end if;
      return 0;
   end Unbound_Include_Colon;

   function Unbound_Native_Include (S : String) return Boolean is
      Pos : Natural := S'First;
   begin
      while Pos <= S'Last loop
         declare
            E : Natural := Pos;
         begin
            while E <= S'Last and then S (E) /= ASCII.LF loop
               E := E + 1;
            end loop;
            if Unbound_Include_Colon (S (Pos .. E - 1)) > 0 then
               return True;
            end if;
            Pos := E + 1;
         end;
      end loop;
      return False;
   end Unbound_Native_Include;

   function Unbound_Resource_Name_Ok (S : String) return Boolean is
   begin
      if S'Length = 0 or else S'Length > 64
        or else not Is_Alnum (S (S'First))
      then
         return False;
      end if;
      for C of S loop
         if not Is_Alnum (C) and then C /= '.' and then C /= '_'
           and then C /= '-'
         then
            return False;
         end if;
      end loop;
      return True;
   end Unbound_Resource_Name_Ok;

   function Unbound_Managed_Name
     (Line : String; Colon : Positive) return String
   is
      A : Natural := Colon + 1;
      Z : Natural := Line'Last;
   begin
      while A <= Z and then (Line (A) = ' ' or else Line (A) = ASCII.HT)
      loop
         A := A + 1;
      end loop;
      if A > Z then
         return "";
      end if;
      while Z > A
        and then (Line (Z) = ' ' or else Line (Z) = ASCII.HT
          or else Line (Z) = ASCII.CR)
      loop
         Z := Z - 1;
      end loop;
      if Z > A and then Line (A) = '"' and then Line (Z) = '"' then
         A := A + 1;
         Z := Z - 1;
      end if;
      if Z < A or else Z - A + 1 < 14
        or else Line (A .. A + 10) /= "{{resource:"
        or else Line (Z - 1 .. Z) /= "}}"
      then
         return "";
      end if;
      declare
         Name : constant String := Line (A + 11 .. Z - 2);
      begin
         if not Unbound_Resource_Name_Ok (Name) then
            return "";
         end if;
         return Name;
      end;
   end Unbound_Managed_Name;

   function Unbound_File_Marker (S : String; From : Positive) return Natural is
   begin
      if From > S'Last or else S'Last - From + 1 < 7 then
         return 0;
      end if;
      for I in From .. S'Last - 6 loop
         if S (I .. I + 6) = "{{file:" then
            return I;
         end if;
      end loop;
      return 0;
   end Unbound_File_Marker;

   function Expand_Unbound_Native_At
     (U : Unbound_Section_T; File_Root : String) return Text_Result_T
   is
      Src : constant String := US.To_String (U.Native_Config);
      Pos : Natural := Src'First;
      Acc : US.Unbounded_String;
      Rc  : Rec_Maps.Cursor := Rec_Maps.First (U.Native_Resources);
      use type Rec_Maps.Cursor;
      --  Keep the banner and all verification reads below the separate
      --  16 MiB artifact read cap, even at this expansion boundary.
      Max_Expanded : constant Natural := 15 * 1024 * 1024;
      Expansion_Overflow : exception;
      procedure Append_Checked (S : String) is
      begin
         if S'Length > Max_Expanded - US.Length (Acc) then
            raise Expansion_Overflow;
         end if;
         US.Append (Acc, S);
      end Append_Checked;
   begin
      while Rc /= Rec_Maps.No_Element loop
         declare
            Name : constant String := Rec_Maps.Key (Rc);
         begin
            if not Unbound_Resource_Name_Ok (Name) then
               return
                 (Ok => False, Text => US.Null_Unbounded_String,
                  Err => US.To_Unbounded_String
                    ("unbound.resources: bad resource name " & Dq (Name)));
            end if;
            if Unbound_Native_Include (Rec_Maps.Element (Rc)) then
               return
                 (Ok => False, Text => US.Null_Unbounded_String,
                  Err => US.To_Unbounded_String
                    ("unbound.resources " & Dq (Name)
                     & ": nested include is not supported"));
            end if;
         end;
         Rec_Maps.Next (Rc);
      end loop;
      Rc := Rec_Maps.First (U.Native_Files);
      while Rc /= Rec_Maps.No_Element loop
         declare
            Name : constant String := Rec_Maps.Key (Rc);
         begin
            if not Unbound_Resource_Name_Ok (Name) then
               return
                 (Ok => False, Text => US.Null_Unbounded_String,
                  Err => US.To_Unbounded_String
                    ("unbound.files: bad file name " & Dq (Name)));
            end if;
         end;
         Rec_Maps.Next (Rc);
      end loop;
      while Pos <= Src'Last loop
         declare
            E : Natural := Pos;
         begin
            while E <= Src'Last and then Src (E) /= ASCII.LF loop
               E := E + 1;
            end loop;
            declare
               Line  : constant String := Src (Pos .. E - 1);
               Colon : constant Natural := Unbound_Include_Colon (Line);
            begin
               if Colon > 0 then
                  declare
                     Name : constant String :=
                       Unbound_Managed_Name (Line, Colon);
                  begin
                     if Name'Length = 0 then
                        return
                          (Ok => False, Text => US.Null_Unbounded_String,
                           Err => US.To_Unbounded_String
                             ("unbound.config: include is not supported "
                              & "unless it uses {{resource:name}}"));
                     end if;
                     if not Rec_Maps.Contains (U.Native_Resources, Name) then
                        return
                          (Ok => False, Text => US.Null_Unbounded_String,
                           Err => US.To_Unbounded_String
                             ("unbound.config: unknown managed resource "
                              & Dq (Name)));
                     end if;
                     declare
                        Content : constant String :=
                          Rec_Maps.Element (U.Native_Resources, Name);
                     begin
                        if Unbound_Native_Include (Content) then
                           return
                             (Ok => False, Text => US.Null_Unbounded_String,
                              Err => US.To_Unbounded_String
                                ("unbound.resources " & Dq (Name)
                                 & ": nested include is not supported"));
                        end if;
                        Append_Checked (Content);
                        if Content'Length > 0
                          and then Content (Content'Last) /= ASCII.LF
                        then
                           Append_Checked ((1 => ASCII.LF));
                        end if;
                     end;
                  end;
               else
                  Append_Checked (Line);
                  if E <= Src'Last then
                     Append_Checked ((1 => ASCII.LF));
                  end if;
               end if;
            end;
            Pos := E + 1;
         end;
      end loop;
      declare
         Expanded : constant String := US.To_String (Acc);
         Scan     : Natural := Expanded'First;
      begin
         Acc := US.Null_Unbounded_String;
         while Scan <= Expanded'Last loop
            declare
               Marker : constant Natural := Unbound_File_Marker (Expanded, Scan);
            begin
               if Marker = 0 then
                  Append_Checked (Expanded (Scan .. Expanded'Last));
                  Scan := Expanded'Last + 1;
               else
                  if Marker > Scan then
                     Append_Checked (Expanded (Scan .. Marker - 1));
                  end if;
                  declare
                     Close : Natural := 0;
                     J     : Natural := Marker + 7;
                  begin
                     while J < Expanded'Last loop
                        if Expanded (J .. J + 1) = "}}" then
                           Close := J;
                           exit;
                        end if;
                        J := J + 1;
                     end loop;
                     if Close = 0 or else Close = Marker + 7 then
                        return
                          (Ok => False, Text => US.Null_Unbounded_String,
                           Err => US.To_Unbounded_String
                             ("unbound.config: malformed {{file:name}} "
                              & "reference"));
                     end if;
                     declare
                        Name : constant String :=
                          Expanded (Marker + 7 .. Close - 1);
                     begin
                        if not Unbound_Resource_Name_Ok (Name) then
                           return
                             (Ok => False,
                              Text => US.Null_Unbounded_String,
                              Err => US.To_Unbounded_String
                                ("unbound.config: malformed {{file:name}} "
                                 & "reference"));
                        end if;
                        if not Rec_Maps.Contains (U.Native_Files, Name) then
                           return
                             (Ok => False,
                              Text => US.Null_Unbounded_String,
                              Err => US.To_Unbounded_String
                                ("unbound.config: unknown external file "
                                 & Dq (Name)));
                        end if;
                        Append_Checked
                          (File_Root & "/unbound-file-" & Name);
                     end;
                     Scan := Close + 2;
                  end;
               end if;
            end;
         end loop;
         return (Ok => True, Text => Acc, Err => US.Null_Unbounded_String);
      end;
   exception
      when Expansion_Overflow =>
         return
           (Ok => False, Text => US.Null_Unbounded_String,
            Err => US.To_Unbounded_String
              ("expanded native Unbound config exceeds 15728640 bytes"));
   end Expand_Unbound_Native_At;

   function Expand_Unbound_Native
     (U : Unbound_Section_T) return Text_Result_T
   is
   begin
      return Expand_Unbound_Native_At (U, "/var/unbound/etc");
   end Expand_Unbound_Native;

   function Selector_Err (S : String) return String is
   begin
      if S'Length = 0 or else S'Length > 64
        or else S (S'First) = '-'
      then
         return "bad selector " & Dq (S);
      end if;
      for I in S'Range loop
         if not (Is_Alnum (S (I)) or else S (I) = '.'
                 or else S (I) = ':' or else S (I) = '/'
                 or else S (I) = '-' or else S (I) = '_')
         then
            return "bad selector " & Dq (S);
         end if;
      end loop;
      return "";
   end Selector_Err;

   ----------------------------------------------------------------
   --  The bgpd native safety lexer, shared by the document fence, the
   --  nested-include detector, and the managed-include expansion so the
   --  three cannot drift apart.  Derived from OpenBSD 8.0
   --  usr.sbin/bgpd/parse.y (lgetc/igetc/yylex): a backslash quotes the
   --  following byte, backslash-LF splices both bytes away and reading
   --  continues, comments run to a real LF, and quoted strings are raw
   --  except a backslash removed only before the active quote, space,
   --  tab, or LF.
   ----------------------------------------------------------------
   function Bgpd_Is_Alnum (Ch : Character) return Boolean is
     (Ch in 'a' .. 'z' or else Ch in 'A' .. 'Z'
      or else Ch in '0' .. '9');

   function Bgpd_Is_Punctuation (Ch : Character) return Boolean is
     (Ch in '!' .. '/' or else Ch in ':' .. '@'
      or else Ch in '[' .. '`' or else Ch in '{' .. '~');

   --  parse.y's allowed_in_string, after lgetc(0) has processed
   --  backslashes.  Quotes only open a quoted string at token start;
   --  inside an unquoted token they are ordinary punctuation.
   function Bgpd_Allowed_In_String (Ch : Character) return Boolean is
     (Bgpd_Is_Alnum (Ch)
      or else (Bgpd_Is_Punctuation (Ch)
               and then Ch /= '(' and then Ch /= ')'
               and then Ch /= '{' and then Ch /= '}'
               and then Ch /= '<' and then Ch /= '>'
               and then Ch /= '!' and then Ch /= '='
               and then Ch /= '/' and then Ch /= '#'
               and then Ch /= ','));

   function Bgpd_String_Start (Ch : Character) return Boolean is
     (Bgpd_Is_Alnum (Ch) or else Ch = ':' or else Ch = '_'
      or else Ch = '*');

   --  Verbatim lgetc(0) semantics for the characters relevant to these
   --  scanners: a backslash quotes the following byte, except that
   --  backslash-LF splices both bytes away and reading continues.
   function Bgpd_Read_Unquoted
     (Doc : String; Pos : in out Natural; Ch : out Character)
      return Boolean
   is
   begin
      while Pos <= Doc'Last loop
         Ch := Doc (Pos);
         Pos := Pos + 1;
         if Ch = '\' then
            if Pos > Doc'Last then
               return False;
            end if;
            Ch := Doc (Pos);
            Pos := Pos + 1;
            if Ch /= ASCII.LF then
               return True;
            end if;
         else
            return True;
         end if;
      end loop;
      return False;
   end Bgpd_Read_Unquoted;

   --  In a quoted string lgetc(quotec) is raw.  yylex removes a
   --  backslash only before the active quote, space, tab, or LF; before
   --  every other byte it keeps the backslash and pushes that byte back.
   --  Consequently ANY nonempty run of backslashes before a quote leaves
   --  the quote inside the string; parity does not toggle quote state.
   procedure Bgpd_Skip_Quoted
     (Doc : String; Pos : in out Natural; Quote : Character)
   is
      Ch   : Character;
      Next : Character;
   begin
      while Pos <= Doc'Last loop
         Ch := Doc (Pos);
         Pos := Pos + 1;
         if Ch = ASCII.LF then
            null;
         elsif Ch = '\' then
            if Pos > Doc'Last then
               return;
            end if;
            Next := Doc (Pos);
            Pos := Pos + 1;
            if Next = Quote or else Next = ' '
              or else Next = ASCII.HT or else Next = ASCII.LF
            then
               null;
            else
               Pos := Pos - 1;
            end if;
         elsif Ch = Quote then
            return;
         end if;
      end loop;
   end Bgpd_Skip_Quoted;

   --  Outer reader with yylex's lungetc pushback: the token-terminating
   --  byte is consumed once and returned exactly once.  Every token
   --  terminator is a character that is not Bgpd_String_Start, so a
   --  pending byte can never start a token and fresh reads always mark
   --  token starts exactly.
   function Bgpd_Read_Outer
     (Doc         : String;
      Pos         : in out Natural;
      Pending     : in out Character;
      Has_Pending : in out Boolean;
      Ch          : out Character)
      return Boolean
   is
   begin
      if Has_Pending then
         Ch := Pending;
         Has_Pending := False;
         return True;
      end if;
      return Bgpd_Read_Unquoted (Doc, Pos, Ch);
   end Bgpd_Read_Outer;

   --  The restricted first-class directives.  Managed includes arrived,
   --  so `include` is no longer restricted; authentication (md5sig,
   --  ipsec) and output/control path policy (socket, dump) remain
   --  deferred (bgpd.conf(5)).
   function Bgpd_Restricted (Text : String) return Boolean is
     (Text = "md5sig" or else Text = "ipsec"
      or else Text = "socket" or else Text = "dump");

   Bgpd_Macro_Err : constant String :=
     "bgpd native config: unquoted macro references are deferred; "
     & "macro expansion is not supported";

   Bgpd_Include_Err : constant String :=
     "bgpd.config: include is not supported unless it uses "
     & "{{resource:name}}";

   function Check_Bgpd_Native_Document
     (Document : String) return Check_Result_T
   is
      Pos         : Natural := Document'First;
      Pending     : Character := ASCII.NUL;
      Has_Pending : Boolean := False;
      Token       : US.Unbounded_String;
   begin
      if Document'Length = 0 then
         return Errv ("bgpd native mode requires config");
      end if;
      --  igetc discards START_EXPAND and DONE_EXPAND before tokenization.
      --  Fence them before the safety lexer, including in comments/quotes,
      --  so discarded bytes cannot splice a restricted token back together.
      for I in Document'Range loop
         if Document (I) = ASCII.SOH or else Document (I) = ASCII.STX then
            return Errv
              ("bgpd native config: expansion sentinel bytes are not supported");
         end if;
      end loop;
      declare
         Ch : Character;
      begin
         while Bgpd_Read_Outer (Document, Pos, Pending, Has_Pending, Ch) loop
            if Ch = '$' then
               return Errv (Bgpd_Macro_Err);
            elsif Ch = '#' then
               --  Comments consume lgetc(0), so a spliced LF continues the
               --  comment while a real LF terminates it.
               while Bgpd_Read_Unquoted (Document, Pos, Ch) loop
                  exit when Ch = ASCII.LF;
               end loop;
            elsif Ch = '"' or else Ch = ''' then
               Bgpd_Skip_Quoted (Document, Pos, Ch);
            elsif Bgpd_String_Start (Ch) then
               Token := US.To_Unbounded_String ((1 => Ch));
               declare
                  Next : Character;
               begin
                  loop
                     exit when not Bgpd_Read_Unquoted (Document, Pos, Next);
                     if Next = '$' then
                        return Errv (Bgpd_Macro_Err);
                     elsif Bgpd_Allowed_In_String (Next) then
                        US.Append (Token, Next);
                     else
                        Pending := Next;
                        Has_Pending := True;
                        exit;
                     end if;
                  end loop;
               end;
               declare
                  Text : constant String := US.To_String (Token);
               begin
                  if Bgpd_Restricted (Text) then
                     return Errv
                       ("bgpd native config: " & Text
                        & " is not supported; secret/session handling "
                        & "and output/control path policy are deferred");
                  end if;
               end;
            end if;
         end loop;
      end;
      return Okv;
   end Check_Bgpd_Native_Document;

   ----------------------------------------------------------------
   --  Managed bgpd include resources
   ----------------------------------------------------------------
   function Bgpd_Resource_Name_Ok (S : String) return Boolean is
   begin
      if S'Length = 0 or else S'Length > 64
        or else not Bgpd_Is_Alnum (S (S'First))
      then
         return False;
      end if;
      for C of S loop
         if not Bgpd_Is_Alnum (C) and then C /= '.' and then C /= '_'
           and then C /= '-'
         then
            return False;
         end if;
      end loop;
      return True;
   end Bgpd_Resource_Name_Ok;

   --  True when the bgpd lexer sees an `include` token anywhere outside
   --  comments and quoted strings.  Resource content containing any
   --  include token is a nested include, which omnid does not expand.
   function Bgpd_Native_Include_Document (Document : String) return Boolean is
      Pos         : Natural := Document'First;
      Pending     : Character := ASCII.NUL;
      Has_Pending : Boolean := False;
      Token       : US.Unbounded_String;
   begin
      declare
         Ch : Character;
      begin
         while Bgpd_Read_Outer (Document, Pos, Pending, Has_Pending, Ch) loop
            if Ch = '#' then
               declare
                  C : Character;
               begin
                  while Bgpd_Read_Unquoted (Document, Pos, C) loop
                     exit when C = ASCII.LF;
                  end loop;
               end;
            elsif Ch = '"' or else Ch = ''' then
               Bgpd_Skip_Quoted (Document, Pos, Ch);
            elsif Bgpd_String_Start (Ch) then
               Token := US.To_Unbounded_String ((1 => Ch));
               declare
                  Next : Character;
               begin
                  loop
                     exit when not Bgpd_Read_Unquoted (Document, Pos, Next);
                     if Bgpd_Allowed_In_String (Next) then
                        US.Append (Token, Next);
                     else
                        Pending := Next;
                        Has_Pending := True;
                        exit;
                     end if;
                  end loop;
               end;
               if US.To_String (Token) = "include" then
                  return True;
               end if;
            end if;
         end loop;
      end;
      return False;
   end Bgpd_Native_Include_Document;

   --  The strict managed include form, validated on the raw bytes at and
   --  after the INCLUDE token's terminating byte:
   --     include WS* QUOTE {{resource:NAME}} QUOTE WS*/CR* (LF|EOF)
   --  bgpd.conf(5)'s `include : INCLUDE STRING` makes the reference a
   --  quoted string in practice: '{' is neither a word start nor
   --  allowed_in_string, so an unquoted {{resource:name}} cannot lex as
   --  a STRING and bgpd would reject it.  Both quote characters are
   --  accepted because yylex treats them alike.  NAME's charset excludes
   --  '}' and LF, so the first "}}" closes the reference unambiguously.
   --  Returns the resource name, or the null string when the form does
   --  not match; Statement_End is the last byte of the include statement (its LF
   --  included) and Next is the first byte after the statement.
   function Bgpd_Managed_Include_Name
     (Doc  : String;
      From : Natural;
      Statement_End : out Natural;
      Next : out Natural)
      return US.Unbounded_String
   is
      A     : Natural := From;
      Quote : Character := ASCII.NUL;
      Close : Natural := 0;
      Name  : US.Unbounded_String;
   begin
      Statement_End := 0;
      Next := 0;
      while A <= Doc'Last
        and then (Doc (A) = ' ' or else Doc (A) = ASCII.HT)
      loop
         A := A + 1;
      end loop;
      if A <= Doc'Last and then (Doc (A) = '"' or else Doc (A) = ''') then
         Quote := Doc (A);
         A := A + 1;
      else
         return US.Null_Unbounded_String;
      end if;
      if A + 10 > Doc'Last or else Doc (A .. A + 10) /= "{{resource:" then
         return US.Null_Unbounded_String;
      end if;
      declare
         First : constant Natural := A + 11;
      begin
         A := First;
         while A + 1 <= Doc'Last loop
            if Doc (A .. A + 1) = "}}" then
               Close := A;
               exit;
            end if;
            A := A + 1;
         end loop;
         if Close = 0 then
            return US.Null_Unbounded_String;
         end if;
         Name := US.To_Unbounded_String (Doc (First .. Close - 1));
         if not Bgpd_Resource_Name_Ok (US.To_String (Name)) then
            return US.Null_Unbounded_String;
         end if;
         A := Close + 2;
         if A > Doc'Last or else Doc (A) /= Quote then
            return US.Null_Unbounded_String;
         end if;
         A := A + 1;
      end;
      while A <= Doc'Last
        and then (Doc (A) = ' ' or else Doc (A) = ASCII.HT
                  or else Doc (A) = ASCII.CR)
      loop
         A := A + 1;
      end loop;
      if A <= Doc'Last and then Doc (A) /= ASCII.LF then
         return US.Null_Unbounded_String;
      end if;
      if A <= Doc'Last then
         Statement_End := A;        --  the statement's LF is part of the span
         Next := A + 1;
      else
         Statement_End := Doc'Last; --  EOF: the span ends with the document
         Next := Doc'Last + 1;
      end if;
      return Name;
   end Bgpd_Managed_Include_Name;

   function Expand_Bgpd_Native (B : Bgpd_Section_T) return Text_Result_T is
      Src : constant String := US.To_String (B.Native_Config);
      Rc  : Rec_Maps.Cursor := Rec_Maps.First (B.Native_Resources);
      use type Rec_Maps.Cursor;
      --  Keep the banner and all verification reads below the separate
      --  16 MiB artifact read cap, even at this expansion boundary.
      Max_Expanded : constant Natural := 15 * 1024 * 1024;
      Expansion_Overflow : exception;
   begin
      --  Resource map sanity: names and nested includes.  Every declared
      --  resource is checked even when unreferenced, so a bad table
      --  cannot hide behind an unreferenced entry.
      while Rc /= Rec_Maps.No_Element loop
         declare
            Name : constant String := Rec_Maps.Key (Rc);
         begin
            if not Bgpd_Resource_Name_Ok (Name) then
               return
                 (Ok => False, Text => US.Null_Unbounded_String,
                  Err => US.To_Unbounded_String
                    ("bgpd.resources: bad resource name " & Dq (Name)));
            end if;
            if Bgpd_Native_Include_Document (Rec_Maps.Element (Rc)) then
               return
                 (Ok => False, Text => US.Null_Unbounded_String,
                  Err => US.To_Unbounded_String
                    ("bgpd.resources " & Dq (Name)
                     & ": nested include is not supported"));
            end if;
         end;
         Rec_Maps.Next (Rc);
      end loop;
      --  igetc discards START_EXPAND and DONE_EXPAND before tokenization.
      --  Fence them before the safety lexer, including in comments and
      --  quoted strings, exactly as the document fence does.
      for I in Src'Range loop
         if Src (I) = ASCII.SOH or else Src (I) = ASCII.STX then
            return
              (Ok => False, Text => US.Null_Unbounded_String,
               Err => US.To_Unbounded_String
                 ("bgpd native config: expansion sentinel bytes are not"
                  & " supported"));
         end if;
      end loop;
      declare
         Pos                : Natural := Src'First;
         Copy_From          : Natural := Src'First;
         Pending            : Character := ASCII.NUL;
         Has_Pending        : Boolean := False;
         At_Statement_Start : Boolean := True;
         Token              : US.Unbounded_String;
         Acc                : US.Unbounded_String;
         Ch                 : Character;
         procedure Append_Checked (S : String) is
         begin
            if S'Length > Max_Expanded - US.Length (Acc) then
               raise Expansion_Overflow;
            end if;
            US.Append (Acc, S);
         end Append_Checked;
      begin
         loop
            exit when Pos > Src'Last and then not Has_Pending;
            if not Has_Pending and then At_Statement_Start
              and then Pos <= Src'Last
              and then Src'Last - Pos >= 6
              and then Src (Pos .. Pos + 6) = "include"
              and then (Pos + 7 > Src'Last
                        or else Src (Pos + 7) = ' '
                        or else Src (Pos + 7) = ASCII.HT
                        or else Src (Pos + 7) = ASCII.CR
                        or else Src (Pos + 7) = ASCII.LF)
            then
               --  Only the literal statement-start keyword is expandable.
               --  Escaped, spliced, embedded, and non-initial include tokens
               --  take the generic rejection path below.  Copy the raw prefix
               --  rather than rebuilding it from lexer-normalized tokens.
               declare
                  Token_Start : constant Natural := Pos;
                  Stmt_End    : Natural;
                  Stmt_Next   : Natural;
                  Res_Name    : constant US.Unbounded_String :=
                    Bgpd_Managed_Include_Name
                      (Src, Pos + 7, Stmt_End, Stmt_Next);
               begin
                  if US.Length (Res_Name) = 0 then
                     return
                       (Ok => False,
                        Text => US.Null_Unbounded_String,
                        Err => US.To_Unbounded_String
                          (Bgpd_Include_Err));
                  end if;
                  declare
                     Key : constant String := US.To_String (Res_Name);
                  begin
                     if not Rec_Maps.Contains (B.Native_Resources, Key) then
                        return
                          (Ok => False,
                           Text => US.Null_Unbounded_String,
                           Err => US.To_Unbounded_String
                             ("bgpd.config: unknown managed resource "
                              & Dq (Key)));
                     end if;
                     if Token_Start > Copy_From then
                        Append_Checked
                          (Src (Copy_From .. Token_Start - 1));
                     end if;
                     declare
                        Content : constant String :=
                          Rec_Maps.Element (B.Native_Resources, Key);
                     begin
                        Append_Checked (Content);
                        if Content'Length > 0
                          and then Content (Content'Last) /= ASCII.LF
                        then
                           Append_Checked ((1 => ASCII.LF));
                        end if;
                     end;
                  end;
                  Copy_From := Stmt_Next;
                  Pos := Stmt_Next;
                  At_Statement_Start := True;
               end;
            else
               exit when not Bgpd_Read_Outer
                 (Src, Pos, Pending, Has_Pending, Ch);
               if Ch = '$' then
                  return
                    (Ok => False, Text => US.Null_Unbounded_String,
                     Err => US.To_Unbounded_String (Bgpd_Macro_Err));
               elsif Ch = ASCII.LF then
                  At_Statement_Start := True;
               elsif Ch = '#' then
                  declare
                     C : Character;
                  begin
                     while Bgpd_Read_Unquoted (Src, Pos, C) loop
                        exit when C = ASCII.LF;
                     end loop;
                     At_Statement_Start := True;
                  end;
               elsif Ch = '"' or else Ch = ''' then
                  Bgpd_Skip_Quoted (Src, Pos, Ch);
                  At_Statement_Start := False;
               elsif Bgpd_String_Start (Ch) then
                  Token := US.To_Unbounded_String ((1 => Ch));
                  declare
                     Next : Character;
                  begin
                     loop
                        exit when not Bgpd_Read_Unquoted (Src, Pos, Next);
                        if Next = '$' then
                           return
                             (Ok => False,
                              Text => US.Null_Unbounded_String,
                              Err => US.To_Unbounded_String (Bgpd_Macro_Err));
                        elsif Bgpd_Allowed_In_String (Next) then
                           US.Append (Token, Next);
                        else
                           Pending := Next;
                           Has_Pending := True;
                           exit;
                        end if;
                     end loop;
                  end;
                  declare
                     Text : constant String := US.To_String (Token);
                  begin
                     if Text = "include" then
                        return
                          (Ok => False, Text => US.Null_Unbounded_String,
                           Err => US.To_Unbounded_String
                             (Bgpd_Include_Err));
                     elsif Bgpd_Restricted (Text) then
                        return
                          (Ok => False, Text => US.Null_Unbounded_String,
                           Err => US.To_Unbounded_String
                             ("bgpd native config: " & Text
                              & " is not supported; secret/session handling "
                              & "and output/control path policy are deferred"));
                     else
                        At_Statement_Start := False;
                     end if;
                  end;
               elsif Ch /= ' ' and then Ch /= ASCII.HT
                 and then Ch /= ASCII.CR
               then
                  At_Statement_Start := False;
               end if;
            end if;
         end loop;
         if Copy_From <= Src'Last then
            Append_Checked (Src (Copy_From .. Src'Last));
         end if;
         --  The inlined resource content was never walked by the scanner
         --  above; re-fence the complete expanded document so validation
         --  and generation cannot disagree about it.
         declare
            F : constant Check_Result_T :=
              Check_Bgpd_Native_Document (US.To_String (Acc));
         begin
            if not F.Ok then
               return
                 (Ok => False, Text => US.Null_Unbounded_String,
                  Err => F.Err);
            end if;
         end;
         return
           (Ok => True, Text => Acc, Err => US.Null_Unbounded_String);
      end;
   exception
      when Expansion_Overflow =>
         return
           (Ok => False, Text => US.Null_Unbounded_String,
            Err => US.To_Unbounded_String
              ("expanded native bgpd config exceeds 15728640 bytes"));
   end Expand_Bgpd_Native;

   ----------------------------------------------------------------
   --  Check — the model.rs transcription
   ----------------------------------------------------------------
   function Check (C : Config_T) return Check_Result_T is
      use type Interfaces.Unsigned_16;
      use type Interfaces.Unsigned_32;

      Cur  : Table_Maps.Cursor;
      CurI : Iface_Maps.Cursor;
      CurR : Route_Maps.Cursor;
      CurW : Wg_Maps.Cursor;
      CurS : Subnet_Maps.Cursor;
      CurH : Host_Maps.Cursor;
      CurM : Rec_Maps.Cursor;
      CurK : Knob_Maps.Cursor;
      use type Table_Maps.Cursor;
      use type Iface_Maps.Cursor;
      use type Route_Maps.Cursor;
      use type Wg_Maps.Cursor;
      use type Subnet_Maps.Cursor;
      use type Host_Maps.Cursor;
      use type Rec_Maps.Cursor;
      use type Knob_Maps.Cursor;

   begin
      --  ---- firewall tables (model.rs:1178-1190)
      Cur := Table_Maps.First (C.Firewall.Tables);
      while Cur /= Table_Maps.No_Element loop
         declare
            Name  : constant String := Table_Maps.Key (Cur);
            Addrs : constant Str_Vector.Vector :=
              Table_Maps.Element (Cur);
            A : Str_Vector.Cursor :=
              Str_Vector.First (Addrs);
            use type Str_Vector.Cursor;
         begin
            if Name'Length = 0 or else Name'Length > 63
              or else not Every_Char (Name,
                Is_Alpha_Num_Or_Underscore'Access)
            then
               return Errv ("invalid table name " & Dq (Name));
            end if;
            if Str_Vector.Is_Empty (Addrs) then
               return Errv ("table <" & Name
                & "> has no addresses");
            end if;
            while A /= Str_Vector.No_Element loop
               declare
                  Addr : constant String :=
                    Str_Vector.Element (A);
               begin
                  if not Valid.Valid_Pf_Table_Entry (Addr) then
                     return Errv ("bad pf table address "
                                  & Dq (Addr));
                  end if;
               end;
               Str_Vector.Next (A);
            end loop;
         end;
         Table_Maps.Next (Cur);
      end loop;

      --  ---- management (model.rs:1191-1197)
      if C.Management.Protect
        and then U16_Vector.Is_Empty (C.Management.Ports)
      then
         return Errv
           ("management.protect is true but no ports configured");
      end if;
      if C.Management.Protect
        and then Str_Vector.Is_Empty (C.Management.Nets)
      then
          return Errv
            ("management.protect is true but no nets configured");
      end if;
      declare
         N : Str_Vector.Cursor :=
           Str_Vector.First (C.Management.Nets);
         use type Str_Vector.Cursor;
      begin
         while N /= Str_Vector.No_Element loop
            declare
               Net_S : constant String :=
                 Str_Vector.Element (N);
            begin
               if not Valid.Valid_Pf_Net (Net_S) then
                  return Errv ("bad management net " & Dq (Net_S));
               end if;
            end;
            Str_Vector.Next (N);
         end loop;
      end;

      --  ---- interfaces (model.rs:1198-1253)
      CurI := Iface_Maps.First (C.Interfaces);
      while CurI /= Iface_Maps.No_Element loop
         declare
            Name : constant String := Iface_Maps.Key (CurI);
            Icfg : constant Iface_T := Iface_Maps.Element (CurI);
            Ips  : constant Str_Vector.Vector := Icfg.Ips;
         begin
            if Name'Length = 0 or else Name'Length > 15
              or else not All_Lower_Or_Digit (Name)
            then
               return Errv ("invalid interface name " & Dq (Name));
            end if;
            if Icfg.Description_Present
              and then not Privsep.Valid_Desc
                (US.To_String (Icfg.Description))
            then
               return Errv ("interfaces." & Name
                & ": bad description");
            end if;
            if Icfg.Dhcp
              and then not Str_Vector.Is_Empty (Ips)
            then
               return Errv ("interfaces." & Name
                 & ": dhcp = true requires empty ips (the DHCP"
                 & " address is volatile and owned by dhcpleased)");
            end if;
            if Icfg.Wireless_Present then
               declare
                  W : constant Wireless_Cfg_T := Icfg.Wireless;
                  Nwid : constant String :=
                    US.To_String (W.Nwid);
                  Key  : constant String :=
                    US.To_String (W.Wpakey);
                  Kfile : constant String :=
                    US.To_String (W.Wpakey_File);
               begin
                  if Nwid'Length = 0 or else Nwid'Length > 32
                    or else Nwid (Nwid'First) = '-'
                    or else not All_Graphic (Nwid)
                  then
                     return Errv ("interfaces." & Name
                       & ".wireless: bad nwid (1-32 printable"
                       & " bytes, no spaces)");
                  end if;
                  if W.Wpakey_Present
                    and then not W.Wpakey_File_Present
                  then
                     if Key'Length < 8 or else Key'Length > 63
                       or else not All_Graphic (Key)
                     then
                        return Errv ("interfaces." & Name
                          & ".wireless: bad wpakey (8-63"
                          & " printable bytes)");
                     end if;
                  elsif (not W.Wpakey_Present)
                    and then W.Wpakey_File_Present
                  then
                     declare
                        E : constant String :=
                          Secret_Path_Err (Kfile);
                     begin
                        if E /= "" then
                           return Errv ("interfaces." & Name
                             & ".wireless: " & E);
                        end if;
                     end;
                  else
                     return Errv ("interfaces." & Name
                       & ".wireless: exactly one of wpakey /"
                       & " wpakey_file required");
                  end if;
                  if W.Chan = 0 or else W.Chan > 255 then
                     return Errv ("interfaces." & Name
                       & ".wireless: bad chan "
                       & Uimg16 (W.Chan));
                  end if;
                  if W.Mode_Present then
                     declare
                        M : constant String :=
                          US.To_String (W.Mode);
                     begin
                        if M'Length = 0 or else M'Length > 8
                          or else not All_Alpha_Num (M)
                        then
                           return Errv ("interfaces." & Name
                             & ".wireless: bad mode " & Dq (M));
                        elsif M /= "11a" and then M /= "11b"
                          and then M /= "11g" and then M /= "11n"
                          and then M /= "11ac"
                        then
                           return Errv ("interfaces." & Name
                             & ".wireless: bad mode " & Dq (M)
                             & " (want 11a, 11b, 11g, 11n or 11ac)");
                        end if;
                     end;
                  end if;
               end;
            end if;
            declare
               V : Str_Vector.Cursor := Str_Vector.First (Ips);
               use type Str_Vector.Cursor;
            begin
               while V /= Str_Vector.No_Element loop
                  declare
                     Ip : constant String :=
                       Str_Vector.Element (V);
                  begin
                     if not Net.Parse_Addr_Prefix (Ip).Ok then
                        return Errv ("interfaces." & Name
                          & ": bad address " & Dq (Ip));
                     end if;
                  end;
                  Str_Vector.Next (V);
               end loop;
            end;
         end;
         Iface_Maps.Next (CurI);
      end loop;

      --  ---- routing (model.rs:1254-1273)
      CurR := Route_Maps.First (C.Routing.Static_Routes);
      while CurR /= Route_Maps.No_Element loop
         declare
            Prefix : constant String := Route_Maps.Key (CurR);
            Rte    : constant Static_Route_T :=
              Route_Maps.Element (CurR);
         begin
            if not Net.Parse_Addr_Prefix (Prefix).Ok then
               return Errv ("routing.static: bad prefix "
                & Dq (Prefix));
            end if;
            if Rte.Gateway_Present
              and then not Rte.Interface_Present
            then
               declare
                  G : constant String :=
                    US.To_String (Rte.Gateway);
               begin
                  if not Net.Parse_Ipv4 (G).Ok then
                     return Errv ("routing.static " & Prefix
                       & ": bad gateway " & Dq (G));
                  end if;
               end;
            elsif (not Rte.Gateway_Present)
              and then Rte.Interface_Present
            then
               declare
                  Ifn : constant String :=
                    US.To_String (Rte.Ifn);
               begin
                  if Ifn'Length = 0 or else Ifn'Length > 15
                    or else not All_Lower_Or_Digit (Ifn)
                  then
                     return Errv ("routing.static " & Prefix
                       & ": bad interface name " & Dq (Ifn));
                  end if;
               end;
            else
               return Errv ("routing.static " & Prefix
                 & ": exactly one of gateway or interface"
                 & " required");
            end if;
         end;
         Route_Maps.Next (CurR);
      end loop;

      --  ---- wireguard (model.rs:1274-1355)
      CurW := Wg_Maps.First (C.Wireguard);
      while CurW /= Wg_Maps.No_Element loop
         declare
            Name : constant String := Wg_Maps.Key (CurW);
            W    : constant Wg_Section_T :=
              Wg_Maps.Element (CurW);
            Pkey  : constant String :=
              US.To_String (W.Private_Key);
            Pfile : constant String :=
              US.To_String (W.Private_Key_File);
            Seen  : Str_Vector.Vector;
            Peers : constant Wg_Peer_Vector.Vector := W.Peers;
            Pc    : Wg_Peer_Vector.Cursor;
            use type Wg_Peer_Vector.Cursor;
            use type Str_Vector.Vector;
         begin
            if not Valid.Valid_Wg_Iface_Name (Name) then
               return Errv ("wireguard: bad interface name "
                & Dq (Name) & " (expected wgN)");
            end if;
            if not Iface_Maps.Contains (C.Interfaces, Name) then
               return Errv ("wireguard." & Name
                 & ": no matching [interfaces." & Name
                 & "] section (existence and addresses are"
                 & " managed there; add it with create = true)");
            end if;
            if W.Private_Key_Present
              and then not W.Private_Key_File_Present
            then
               if not Model.Valid_Wg_Key (Pkey) then
                  return Errv ("wireguard." & Name
                    & ": bad private key (want 44-char base64,"
                    & " 32 bytes)");
               end if;
            elsif (not W.Private_Key_Present)
              and then W.Private_Key_File_Present
            then
               declare
                  E : constant String := Secret_Path_Err (Pfile);
               begin
                  if E /= "" then
                     return Errv ("wireguard." & Name & ": " & E);
                  end if;
               end;
            else
               return Errv ("wireguard." & Name
                 & ": exactly one of private_key /"
                 & " private_key_file required");
            end if;
            --  self-peer reject (embedded key form only)
            if W.Private_Key_Present
              and then not W.Private_Key_File_Present
            then
               declare
                  Pub : String (1 .. 44);
               begin
                  if Wgcrypt.Wg_Public_From_Private (Pkey, Pub)
                  then
                     for K in 0 ..
                       Natural (Wg_Peer_Vector.Length (Peers)) - 1
                     loop
                        declare
                           Peer : constant Wg_Peer_T :=
                             Wg_Peer_Vector.Element
                               (Peers, Positive (K + 1));
                        begin
                           if US.To_String (Peer.Public_Key)
                             = Pub
                           then
                              return Errv
                                ("wireguard." & Name
                                 & ".peers[" & Uimg
                                   (Interfaces.Unsigned_32 (K))
                                 & "]: peer public key equals"
                                 & " the interface's own public"
                                 & " key (self-peer; the kernel"
                                 & " drops it)");
                           end if;
                        end;
                     end loop;
                  end if;
               end;
            end if;
            if W.Listen_Port_Present
              and then W.Listen_Port = 0
            then
               return Errv ("wireguard." & Name
                 & ": listen_port must be 1-65535");
            end if;
            Pc := Wg_Peer_Vector.First (Peers);
            while Pc /= Wg_Peer_Vector.No_Element loop
               declare
                  Peer : constant Wg_Peer_T :=
                    Wg_Peer_Vector.Element (Pc);
                  I : constant Natural :=
                    Natural (Wg_Peer_Vector.To_Index (Pc)) - 1;
                  Idx_S : constant String :=
                    Uimg (Interfaces.Unsigned_32 (I));
                  Pk : constant String :=
                    US.To_String (Peer.Public_Key);
                  Eps : constant String :=
                    US.To_String (Peer.Endpoint);
                  Psk : constant String :=
                    US.To_String (Peer.Preshared_Key);
                  Psf : constant String :=
                    US.To_String (Peer.Preshared_Key_File);
                  Dsc : constant String :=
                    US.To_String (Peer.Description);
                  V : Str_Vector.Cursor :=
                    Str_Vector.First (Peer.Allowed_Ips);
                  use type Str_Vector.Cursor;
               begin
                  if not Model.Valid_Wg_Key (Pk) then
                     return Errv ("wireguard." & Name
                       & ".peers[" & Idx_S & "]: bad public key");
                  end if;
                  if Has (Seen, Pk) then
                     return Errv ("wireguard." & Name
                       & ".peers[" & Idx_S
                       & "]: duplicate public key");
                  end if;
                  Str_Vector.Append (Seen, Pk);
                  if Str_Vector.Is_Empty (Peer.Allowed_Ips) then
                     return Errv ("wireguard." & Name & ".peers["
                       & Idx_S & "]: at least one allowed_ips entry"
                       & " required");
                  end if;
                  while V /= Str_Vector.No_Element loop
                     declare
                        Aip : constant String :=
                          Str_Vector.Element (V);
                     begin
                        if not Net.Parse_Addr_Prefix (Aip).Ok
                        then
                           return Errv ("wireguard." & Name
                             & ".peers[" & Idx_S
                             & "]: bad allowed_ip " & Dq (Aip));
                        end if;
                     end;
                     Str_Vector.Next (V);
                  end loop;
                  if Peer.Endpoint_Present then
                     if not Model.Parse_Endpoint (Eps).Ok then
                        return Errv ("wireguard." & Name
                          & ".peers[" & Idx_S
                          & "]: bad endpoint " & Dq (Eps)
                          & " (want ""a.b.c.d:port"" or"
                          & " ""hostname:port"")");
                     end if;
                  end if;
                  if Peer.Preshared_Key_Present
                    and then not Peer.Preshared_Key_File_Present
                  then
                     if not Model.Valid_Wg_Key (Psk) then
                        return Errv ("wireguard." & Name
                          & ".peers[" & Idx_S
                          & "]: bad preshared_key");
                     end if;
                  elsif (not Peer.Preshared_Key_Present)
                    and then Peer.Preshared_Key_File_Present
                  then
                     declare
                        E : constant String :=
                          Secret_Path_Err (Psf);
                     begin
                        if E /= "" then
                           return Errv ("wireguard." & Name
                             & ".peers[" & Idx_S & "]: " & E);
                        end if;
                     end;
                  elsif (not Peer.Preshared_Key_Present)
                    and then
                      (not Peer.Preshared_Key_File_Present)
                  then
                     null;
                  else
                     return Errv ("wireguard." & Name
                       & ".peers[" & Idx_S
                       & "]: exactly one of preshared_key /"
                       & " preshared_key_file (both set)");
                  end if;
                  if Peer.Keepalive_Present then
                     if Peer.Keepalive = 0
                       or else Peer.Keepalive > 3600
                     then
                        return Errv ("wireguard." & Name
                          & ".peers[" & Idx_S
                          & "]: persistent_keepalive must be"
                          & " 1-3600");
                     end if;
                  end if;
                  if Peer.Description_Present then
                     if Dsc'Length = 0 or else Dsc'Length > 128
                       or else Dsc (Dsc'First) = '-'
                       or else not All_Graphic_Or_Space (Dsc)
                     then
                        return Errv ("wireguard." & Name
                          & ".peers[" & Idx_S
                          & "]: bad description");
                     end if;
                  end if;
               end;
               Wg_Peer_Vector.Next (Pc);
            end loop;
         end;
         Wg_Maps.Next (CurW);
      end loop;

      --  ---- bgpd (model.rs:1356-1470)
      if C.Bgpd.Present then
         declare
            B : constant Bgpd_Section_T := C.Bgpd;
         begin
            if B.Mode_Native then
               --  Fib_Update is deliberately absent: true is the legacy
               --  parser default and is not evidence of a direct-model
               --  typed/native conflict.  Explicit TOML keys are rejected
               --  by the parser before this value-level guard.
               if US.Length (B.Router_Id) > 0 or else B.Local_As /= 0
                 or else not Bgpd_Neighbor_Vector.Is_Empty (B.Neighbors)
                 or else not Str_Vector.Is_Empty (B.Networks)
                 or else not Str_Vector.Is_Empty (B.Policy.Defines)
                 or else not Str_Vector.Is_Empty (B.Policy.Rules)
               then
                  return Errv
                    ("bgpd: native and typed configuration are "
                     & "mutually exclusive");
               end if;
               if US.Length (B.Native_Config) = 0 then
                  return Errv ("bgpd native mode requires config");
               end if;
               declare
                  N : constant Check_Result_T :=
                    Check_Bgpd_Native_Document
                      (US.To_String (B.Native_Config));
               begin
                  if not N.Ok then
                     return N;
                  end if;
               end;
               declare
                  X : constant Text_Result_T := Expand_Bgpd_Native (B);
               begin
                  if not X.Ok then
                     return Errv (US.To_String (X.Err));
                  end if;
               end;
            elsif US.Length (B.Native_Config) > 0
              or else not Rec_Maps.Is_Empty (B.Native_Resources)
            then
               return Errv ("bgpd.config requires native mode");
            end if;
            if not B.Mode_Native then
            if not Net.Parse_Ipv4 (US.To_String (B.Router_Id)).Ok
            then
               return Errv ("bgpd: bad router_id "
                 & Dq (US.To_String (B.Router_Id))
                 & " (want an IPv4)");
            end if;
            if B.Local_As = 0 then
               return Errv ("bgpd: bad local_as "
                & Uimg (B.Local_As));
            end if;
            declare
               Seen_Remotes : Str_Vector.Vector;
               Nc : Bgpd_Neighbor_Vector.Cursor :=
                 Bgpd_Neighbor_Vector.First (B.Neighbors);
               use type Bgpd_Neighbor_Vector.Cursor;
               use type Str_Vector.Vector;
            begin
               while Nc /= Bgpd_Neighbor_Vector.No_Element loop
                  declare
                     N : constant Bgpd_Neighbor_T :=
                       Bgpd_Neighbor_Vector.Element (Nc);
                     II : constant String :=
                       Uimg (Interfaces.Unsigned_32
                         (Natural
                            (Bgpd_Neighbor_Vector.To_Index (Nc))
                          - 1));
                     Rem_S : constant String :=
                       US.To_String (N.Remote);
                     Dsc : constant String :=
                       US.To_String (N.Description);
                     Ecur : Str_Vector.Cursor;
                     use type Str_Vector.Cursor;
                  begin
                     if not Net.Valid_Ip46 (Rem_S) then
                        return Errv ("bgpd.neighbors[" & II
                          & "]: bad remote address " & Dq (Rem_S)
                          & " (want IPv4 or IPv6)");
                     end if;
                     if N.Remote_As = 0 then
                        return Errv ("bgpd.neighbors[" & II
                          & "]: bad remote_as "
                          & Uimg (N.Remote_As));
                     end if;
                     if Has (Seen_Remotes, Rem_S) then
                        return Errv ("bgpd.neighbors[" & II
                          & "]: duplicate neighbor " & Rem_S);
                     end if;
                     Str_Vector.Append (Seen_Remotes, Rem_S);
                     if N.Description_Present then
                        if Dsc'Length = 0
                          or else Dsc'Length > 64
                          or else not All_Graphic_Or_Space (Dsc)
                          or else Contains_Sub (Dsc, """")
                          or else Contains_Sub (Dsc, "\")
                        then
                           return Errv ("bgpd.neighbors[" & II
                             & "]: bad description");
                        end if;
                     end if;
                     if N.Md5_Key_File_Present
                       and then not N.Md5_Password_File_Present
                     then
                        declare
                           E : constant String :=
                             Secret_Path_Err
                               (US.To_String (N.Md5_Key_File));
                        begin
                           if E /= "" then
                              return Errv ("bgpd.neighbors["
                                & II & "]: " & E);
                           end if;
                        end;
                     elsif (not N.Md5_Key_File_Present)
                       and then N.Md5_Password_File_Present
                     then
                        declare
                           E : constant String :=
                             Secret_Path_Err
                               (US.To_String
                                  (N.Md5_Password_File));
                        begin
                           if E /= "" then
                              return Errv ("bgpd.neighbors["
                                & II & "]: " & E);
                           end if;
                        end;
                     elsif (not N.Md5_Key_File_Present)
                       and then
                       (not N.Md5_Password_File_Present)
                     then
                        null;
                     else
                        return Errv ("bgpd.neighbors[" & II
                          & "]: exactly one of md5_key_file /"
                          & " md5_password_file (both set)");
                     end if;
                     if N.Multihop_Present then
                        if N.Multihop > 255 then
                           return Errv ("bgpd.neighbors[" & II
                             & "]: multihop must be 1-255");
                        elsif N.Multihop < 2 then
                           return Errv ("bgpd.neighbors[" & II
                             & "]: multihop must be 2-255");
                        end if;
                     end if;
                     if N.Local_Address_Present
                       and then not Net.Valid_Ip46
                         (US.To_String (N.Local_Address))
                     then
                        return Errv ("bgpd.neighbors[" & II
                          & "]: bad local_address "
                          & Dq (US.To_String (N.Local_Address))
                          & " (want IPv4 or IPv6)");
                     end if;
                     if N.Cluster_Id_Present then
                        if not Net.Parse_Ipv4
                          (US.To_String (N.Cluster_Id)).Ok
                        then
                           return Errv ("bgpd.neighbors[" & II
                             & "]: bad cluster_id "
                             & Dq (US.To_String (N.Cluster_Id))
                             & " (want an IPv4)");
                        end if;
                        if not N.Route_Reflector then
                           return Errv ("bgpd.neighbors[" & II
                             & "]: cluster_id is only meaningful"
                             & " with route_reflector = true");
                        end if;
                     end if;
                     Ecur := Str_Vector.First (N.Extra);
                     while Ecur /= Str_Vector.No_Element loop
                        declare
                           J : constant Natural :=
                             Natural
                               (Str_Vector.To_Index (Ecur)) - 1;
                           Line : constant String :=
                             Str_Vector.Element (Ecur);
                           E : constant String :=
                             Bgpd_Nbr_Extra_Err (Line);
                        begin
                           if E /= "" then
                              return Errv ("bgpd.neighbors["
                                & II & "].extra[" & Uimg
                                  (Interfaces.Unsigned_32 (J))
                                & "]: " & E);
                           end if;
                        end;
                        Str_Vector.Next (Ecur);
                     end loop;
                  end;
                  Bgpd_Neighbor_Vector.Next (Nc);
               end loop;
            end;
            declare
               Vc : Str_Vector.Cursor :=
                 Str_Vector.First (B.Networks);
               use type Str_Vector.Cursor;
            begin
               while Vc /= Str_Vector.No_Element loop
                  declare
                     I : constant Natural :=
                       Natural (Str_Vector.To_Index (Vc)) - 1;
                     P : constant String :=
                       Str_Vector.Element (Vc);
                  begin
                     if not Net.Parse_Addr_Prefix (P).Ok then
                        return Errv ("bgpd.networks[" & Uimg
                          (Interfaces.Unsigned_32 (I))
                          & "]: bad prefix " & Dq (P));
                     end if;
                  end;
                  Str_Vector.Next (Vc);
               end loop;
            end;
            declare
               Dc : Str_Vector.Cursor :=
                 Str_Vector.First (B.Policy.Defines);
               use type Str_Vector.Cursor;
            begin
               while Dc /= Str_Vector.No_Element loop
                  declare
                     I : constant Natural :=
                       Natural (Str_Vector.To_Index (Dc)) - 1;
                     Line : constant String :=
                       Str_Vector.Element (Dc);
                     E : constant String :=
                       Bgpd_Raw_Err (Line, False);
                  begin
                     if E /= "" then
                        return Errv ("bgpd.policy.defines["
                          & Uimg (Interfaces.Unsigned_32 (I))
                          & "]: " & E);
                     end if;
                  end;
                  Str_Vector.Next (Dc);
               end loop;
            end;
            declare
               Rc : Str_Vector.Cursor :=
                 Str_Vector.First (B.Policy.Rules);
               use type Str_Vector.Cursor;
            begin
               while Rc /= Str_Vector.No_Element loop
                  declare
                     I : constant Natural :=
                       Natural (Str_Vector.To_Index (Rc)) - 1;
                     Line : constant String :=
                       Str_Vector.Element (Rc);
                     E : constant String :=
                       Bgpd_Raw_Err (Line, True);
                  begin
                     if E /= "" then
                        return Errv ("bgpd.policy.rules["
                          & Uimg (Interfaces.Unsigned_32 (I))
                          & "]: " & E);
                     end if;
                  end;
                  Str_Vector.Next (Rc);
               end loop;
            end;
            end if;
         end;
      end if;

      --  ---- iked (model.rs:1471-1559)
      if C.Iked.Present then
         declare
            Isec : constant Iked_Section_T := C.Iked;
            Gc : Str_Vector.Cursor :=
              Str_Vector.First (Isec.Globals);
            use type Str_Vector.Cursor;
         begin
            while Gc /= Str_Vector.No_Element loop
               declare
                  J : constant Natural :=
                    Natural (Str_Vector.To_Index (Gc)) - 1;
                  Line : constant String :=
                    Str_Vector.Element (Gc);
                  E : constant String := Iked_Global_Err (Line);
               begin
                  if E /= "" then
                     return Errv ("iked.globals[" & Uimg
                       (Interfaces.Unsigned_32 (J)) & "]: "
                       & E);
                  end if;
               end;
               Str_Vector.Next (Gc);
            end loop;
            declare
               Seen_Names : Str_Vector.Vector;
               Pc : Policy_Vector.Cursor :=
                 Policy_Vector.First (Isec.Policies);
               use type Policy_Vector.Cursor;
               use type Str_Vector.Vector;
            begin
               while Pc /= Policy_Vector.No_Element loop
                  declare
                     Pol : constant Iked_Policy_T :=
                       Policy_Vector.Element (Pc);
                     K : constant Natural :=
                       Natural (Policy_Vector.To_Index (Pc)) - 1;
                     KS : constant String :=
                       Uimg (Interfaces.Unsigned_32 (K));
                     Nam : constant String :=
                       US.To_String (Pol.Name);
                  begin
                     if Nam'Length = 0 or else Nam'Length > 64
                       or else not All_Graphic_Or_Space (Nam)
                       or else Contains_Sub (Nam, """")
                       or else Contains_Sub (Nam, "\")
                     then
                        return Errv ("iked.policies[" & KS
                          & "]: bad name " & Dq (Nam));
                     end if;
                     if Has (Seen_Names, Nam) then
                        return Errv ("iked.policies[" & KS
                          & "]: duplicate policy name "
                          & Dq (Nam));
                     end if;
                     Str_Vector.Append (Seen_Names, Nam);
                     if Pol.Proto_Present then
                        declare
                           P : constant String :=
                             US.To_String (Pol.Proto);
                        begin
                           if P /= "esp" and then P /= "ah" then
                              return Errv ("iked.policies[" & KS
                                & "]: proto must be"
                                & " ""esp"" or ""ah""");
                           end if;
                        end;
                     end if;
                     if Selector_Err
                         (US.To_String (Pol.From_Sel)) /= ""
                     then
                        return Errv ("iked.policies[" & KS
                          & "]: from: " & Selector_Err
                            (US.To_String (Pol.From_Sel)));
                     end if;
                     if Selector_Err
                         (US.To_String (Pol.To_Sel)) /= ""
                     then
                        return Errv ("iked.policies[" & KS
                          & "]: to: " & Selector_Err
                            (US.To_String (Pol.To_Sel)));
                     end if;
                     if Pol.Local_Present then
                        declare
                           E : constant String :=
                             Selector_Err
                               (US.To_String (Pol.Local));
                        begin
                           if E /= "" then
                              return Errv ("iked.policies["
                                & KS & "]: local: " & E);
                           end if;
                        end;
                     end if;
                     if Pol.Peer_Present then
                        declare
                           E : constant String :=
                             Selector_Err
                               (US.To_String (Pol.Peer));
                        begin
                           if E /= "" then
                              return Errv ("iked.policies["
                                & KS & "]: peer: " & E);
                           end if;
                        end;
                     end if;
                     if Pol.Srcid_Present then
                        declare
                           E : constant String :=
                             Selector_Err
                               (US.To_String (Pol.Srcid));
                        begin
                           if E /= "" then
                              return Errv ("iked.policies["
                                & KS & "]: srcid: " & E);
                           end if;
                        end;
                     end if;
                     if Pol.Dstid_Present then
                        declare
                           E : constant String :=
                             Selector_Err
                               (US.To_String (Pol.Dstid));
                        begin
                           if E /= "" then
                              return Errv ("iked.policies["
                                & KS & "]: dstid: " & E);
                           end if;
                        end;
                     end if;
                     if Pol.Psk_File_Present then
                        declare
                           E : constant String :=
                             Secret_Path_Err
                               (US.To_String (Pol.Psk_File));
                        begin
                           if E /= "" then
                              return Errv ("iked.policies["
                                & KS & "]: " & E);
                           end if;
                        end;
                     end if;
                     declare
                        Ec : Str_Vector.Cursor :=
                          Str_Vector.First (Pol.Extra);
                     begin
                        while Ec /= Str_Vector.No_Element loop
                           declare
                              J : constant Natural :=
                                Natural
                                  (Str_Vector.To_Index (Ec)) - 1;
                              Line : constant String :=
                                Str_Vector.Element (Ec);
                              E : constant String :=
                                Iked_Extra_Err (Line);
                           begin
                              if E /= "" then
                                 return Errv
                                   ("iked.policies[" & KS
                                    & "].extra[" & Uimg
                                      (Interfaces.Unsigned_32
                                         (J)) & "]: " & E);
                              end if;
                           end;
                           Str_Vector.Next (Ec);
                        end loop;
                     end;
                  end;
                  Policy_Vector.Next (Pc);
               end loop;
            end;
         end;
      end if;

      --  ---- dhcpd (model.rs:1560-1699)
      if C.Dhcpd.Present then
         declare
            D : constant Dhcpd_Section_T := C.Dhcpd;
            use type Interfaces.Unsigned_64;
         begin
            if D.Enabled
              and then Str_Vector.Is_Empty (D.Listen)
            then
               return Errv ("dhcpd: enabled but no listen"
                 & " interfaces configured");
            end if;
            if D.Enabled
              and then Subnet_Maps.Is_Empty (D.Subnets)
            then
               return Errv ("dhcpd: enabled but no subnets"
                 & " configured");
            end if;
            declare
               Lc : Str_Vector.Cursor :=
                 Str_Vector.First (D.Listen);
               use type Str_Vector.Cursor;
            begin
               while Lc /= Str_Vector.No_Element loop
                  declare
                     Ifn : constant String :=
                       Str_Vector.Element (Lc);
                  begin
                     if Ifn'Length = 0 or else Ifn'Length > 15
                       or else not All_Lower_Or_Digit (Ifn)
                     then
                        return Errv ("dhcpd: bad listen"
                          & " interface " & Dq (Ifn));
                     end if;
                  end;
                  Str_Vector.Next (Lc);
               end loop;
            end;
            if D.Domain_Present then
               declare
                  Dom : constant String :=
                    US.To_String (D.Domain);
               begin
                  if Dom'Length = 0 or else Dom'Length > 128
                    or else not All_Graphic_Or_Space (Dom)
                    or else Contains_Sub (Dom, """")
                    or else Contains_Sub (Dom, "\")
                    or else Contains_Sub (Dom, "'")
                    or else Contains_Space (Dom)
                  then
                     return Errv ("dhcpd: bad domain " & Dq (Dom));
                  end if;
               end;
            end if;
            declare
               Vc : Str_Vector.Cursor :=
                 Str_Vector.First (D.Dns);
               use type Str_Vector.Cursor;
            begin
               while Vc /= Str_Vector.No_Element loop
                  declare
                     Ns : constant String :=
                       Str_Vector.Element (Vc);
                  begin
                     if not Net.Parse_Ipv4 (Ns).Ok then
                        return Errv ("dhcpd: bad dns server "
                          & Dq (Ns));
                     end if;
                  end;
                  Str_Vector.Next (Vc);
               end loop;
            end;
            if (D.Default_Lease_Present
              and then D.Default_Lease > 4294967295)
              or else (D.Max_Lease_Present
                and then D.Max_Lease > 4294967295)
            then
                return Errv ("dhcpd: lease times must be"
                  & " <= 4294967295");
            end if;
            if (D.Default_Lease_Present
              and then D.Default_Lease < 10)
              or else (D.Max_Lease_Present
                and then D.Max_Lease < 10)
              or else (D.Default_Lease_Present
                and then D.Max_Lease_Present
                and then D.Default_Lease > D.Max_Lease)
            then
                return Errv ("dhcpd: lease times must be"
                  & " >= 10 and default <= max");
            end if;
            CurS := Subnet_Maps.First (D.Subnets);
            while CurS /= Subnet_Maps.No_Element loop
               declare
                  Prefix : constant String :=
                    Subnet_Maps.Key (CurS);
                  Sub : constant Dhcpd_Subnet_T :=
                    Subnet_Maps.Element (CurS);
                  Ap : constant Net.Prefix_Result :=
                    Net.Parse_Addr_Prefix (Prefix);
               begin
                  if not Ap.Ok then
                     return Errv ("dhcpd.subnets: bad prefix "
                       & Dq (Prefix));
                  end if;
                  if Sub.Shared_Present then
                     declare
                        Sn : constant String :=
                          US.To_String (Sub.Shared);
                     begin
                        if Sn'Length = 0
                          or else Sn'Length > 24
                          or else not All_Lower_Dash (Sn)
                          or else Sn (Sn'First) = '-'
                          or else Sn (Sn'Last) = '-'
                        then
                           return Errv ("dhcpd.subnets "
                             & Prefix
                             & ": bad shared_network name "
                             & Dq (Sn));
                        end if;
                     end;
                  end if;
                  if Sub.Router_Present then
                     declare
                        R : constant String :=
                          US.To_String (Sub.Router);
                        Ri : constant Net.Ipv4_Result :=
                          Net.Parse_Ipv4 (R);
                     begin
                        if not (Ri.Ok
                          and then Ip_In_Prefix
                                     (Ri.Value, Ap.Addr,
                                      Natural (Ap.Len)))
                        then
                           return Errv ("dhcpd.subnets " & Prefix
                             & ": router " & R
                             & " not inside the subnet");
                        end if;
                     end;
                  end if;
                  declare
                     Vc : Str_Vector.Cursor :=
                       Str_Vector.First (Sub.Dns);
                     use type Str_Vector.Cursor;
                  begin
                     while Vc /= Str_Vector.No_Element loop
                        declare
                           Ns : constant String :=
                             Str_Vector.Element (Vc);
                        begin
                           if not Net.Parse_Ipv4 (Ns).Ok then
                              return Errv ("dhcpd.subnets "
                                & Prefix
                                & ": bad dns server " & Dq (Ns));
                           end if;
                        end;
                        Str_Vector.Next (Vc);
                     end loop;
                  end;
                  if not Str_Vector.Is_Empty (Sub.Range_Pair)
                  then
                     if Natural (Str_Vector.Length (Sub.Range_Pair))
                       /= 2
                     then
                        return Errv ("dhcpd.subnets " & Prefix
                          & ": range needs exactly two"
                          & " addresses");
                     end if;
                     declare
                        Lo : constant Net.Ipv4_Result :=
                          Net.Parse_Ipv4
                            (Str_Vector.Element
                               (Sub.Range_Pair, 1));
                        Hi : constant Net.Ipv4_Result :=
                          Net.Parse_Ipv4
                            (Str_Vector.Element
                               (Sub.Range_Pair, 2));
                     begin
                        if not (Lo.Ok and then Hi.Ok) then
                           return Errv ("dhcpd.subnets " & Prefix
                             & ": bad range addresses");
                        end if;
                        if not (Lo.Value <= Hi.Value
                          and then Ip_In_Prefix
                                     (Lo.Value, Ap.Addr,
                                      Natural (Ap.Len))
                          and then Ip_In_Prefix
                                     (Hi.Value, Ap.Addr,
                                      Natural (Ap.Len)))
                        then
                           return Errv ("dhcpd.subnets " & Prefix
                             & ": range endpoints not inside"
                             & " the subnet");
                        end if;
                     end;
                  end if;
               end;
               Subnet_Maps.Next (CurS);
            end loop;
            declare
               Seen_Macs  : Str_Vector.Vector;
               Seen_Addrs : Str_Vector.Vector;
            begin
               CurH := Host_Maps.First (D.Hosts);
               while CurH /= Host_Maps.No_Element loop
                  declare
                     Name : constant String :=
                       Host_Maps.Key (CurH);
                     H : constant Dhcpd_Host_T :=
                       Host_Maps.Element (CurH);
                     Mac : constant String :=
                       Mac_Image (US.To_String (H.Mac));
                     Addr : constant String :=
                       US.To_String (H.Address);
                  begin
                     if Name'Length = 0 or else Name'Length > 64
                       or else not All_Host_Name (Name)
                     then
                        return Errv ("dhcpd.hosts: bad host name "
                          & Dq (Name));
                     end if;
                     if Mac = "" then
                        return Errv ("dhcpd.hosts " & Name
                          & ": bad MAC " & Dq
                            (US.To_String (H.Mac)));
                     end if;
                     if Has (Seen_Macs, Mac) then
                        return Errv ("dhcpd.hosts " & Name
                          & ": duplicate MAC " & Mac);
                     end if;
                     Str_Vector.Append (Seen_Macs, Mac);
                     if Has (Seen_Addrs, Addr) then
                        return Errv ("dhcpd.hosts " & Name
                          & ": duplicate address " & Addr);
                     end if;
                     Str_Vector.Append (Seen_Addrs, Addr);
                     declare
                        Ri : constant Net.Ipv4_Result :=
                          Net.Parse_Ipv4 (Addr);
                        Inside : Boolean := False;
                        Sc : Subnet_Maps.Cursor :=
                          Subnet_Maps.First (D.Subnets);
                     begin
                        if not Ri.Ok then
                           return Errv ("dhcpd.hosts " & Name
                             & ": bad address " & Dq (Addr));
                        end if;
                        while Sc /= Subnet_Maps.No_Element loop
                           declare
                              Sp : constant Net.Prefix_Result :=
                                Net.Parse_Addr_Prefix
                                  (Subnet_Maps.Key (Sc));
                           begin
                              if Sp.Ok then
                                 if Ip_In_Prefix
                                      (Ri.Value, Sp.Addr,
                                       Natural (Sp.Len))
                                 then
                                    Inside := True;
                                 end if;
                              end if;
                           end;
                           Subnet_Maps.Next (Sc);
                        end loop;
                        if not Inside then
                           return Errv ("dhcpd.hosts " & Name
                             & ": address " & Addr
                             & " is outside every configured"
                             & " subnet");
                        end if;
                     end;
                  end;
                  Host_Maps.Next (CurH);
               end loop;
            end;
         end;
      end if;

      --  ---- unbound (model.rs:1700-1739)
      if C.Unbound.Present then
         declare
            U : constant Unbound_Section_T := C.Unbound;
            Lc : Str_Vector.Cursor :=
              Str_Vector.First (U.Listen);
            use type Str_Vector.Cursor;
         begin
            if U.Mode_Native
              and then (U.Dnssec or else U.Tls_Upstream
                or else not Str_Vector.Is_Empty (U.Listen)
                or else not Str_Vector.Is_Empty (U.Access_Nets)
                or else not Str_Vector.Is_Empty (U.Forwarders)
                or else not Rec_Maps.Is_Empty (U.Records))
            then
               return Errv
                 ("unbound: native and typed configuration are "
                  & "mutually exclusive");
            end if;
            if not U.Mode_Native
              and then (US.Length (U.Native_Config) > 0
                or else not Rec_Maps.Is_Empty (U.Native_Resources)
                or else not Rec_Maps.Is_Empty (U.Native_Files))
            then
               return Errv ("unbound.config requires native mode");
            end if;
            if U.Mode_Native then
               declare
                  X : constant Text_Result_T := Expand_Unbound_Native (U);
               begin
                  if not X.Ok then
                     return Errv (US.To_String (X.Err));
                  end if;
               end;
            end if;
            if not U.Mode_Native then
            if U.Enabled
              and then Str_Vector.Is_Empty (U.Forwarders)
            then
               return Errv ("unbound: enabled but no forwarders"
                 & " configured");
            end if;
            while Lc /= Str_Vector.No_Element loop
               declare
                  Ifn : constant String :=
                    Str_Vector.Element (Lc);
               begin
                  if Ifn'Length = 0 or else Ifn'Length > 15
                    or else not All_Lower_Or_Digit (Ifn)
                  then
                     return Errv ("unbound: bad listen"
                       & " interface " & Dq (Ifn));
                  end if;
                  if Ifn = "lo" then
                     return Errv ("unbound: listen interface"
                       & " 'lo' is not addressable; use the"
                       & " always-present loopback listener");
                  end if;
               end;
               Str_Vector.Next (Lc);
            end loop;
            declare
               Vc : Str_Vector.Cursor :=
                 Str_Vector.First (U.Access_Nets);
            begin
               while Vc /= Str_Vector.No_Element loop
                  declare
                     Netx : constant String :=
                       Str_Vector.Element (Vc);
                  begin
                     if not Net.Parse_Addr_Prefix (Netx).Ok then
                        return Errv ("unbound: bad access net "
                          & Dq (Netx));
                     end if;
                  end;
                  Str_Vector.Next (Vc);
               end loop;
            end;
            declare
               Vc : Str_Vector.Cursor :=
                 Str_Vector.First (U.Forwarders);
            begin
               while Vc /= Str_Vector.No_Element loop
                  declare
                     Fw : constant String :=
                       Str_Vector.Element (Vc);
                     Hp : constant Natural := Hash_Pos (Fw);
                     Ip : constant String :=
                       (if Hp = 0 then Fw
                        else Fw (Fw'First .. Hp - 1));
                  begin
                     if not Net.Parse_Ipv4 (Ip).Ok then
                        return Errv ("unbound: bad forwarder "
                          & Dq (Fw));
                     end if;
                     if Hp /= 0 then
                        declare
                           T : constant String :=
                             Fw (Hp + 1 .. Fw'Last);
                        begin
                           if not Valid.Valid_Hostname (T) then
                              return Errv ("unbound: bad"
                                & " forwarder TLS name "
                                & Dq (T) & " in " & Dq (Fw));
                           end if;
                        end;
                     elsif U.Tls_Upstream then
                        return Errv ("unbound: tls_upstream"
                          & " requires a #tls-name on every"
                          & " forwarder (no name = no"
                          & " certificate validation): "
                          & Dq (Fw));
                     end if;
                  end;
                  Str_Vector.Next (Vc);
               end loop;
            end;
            CurM := Rec_Maps.First (U.Records);
            while CurM /= Rec_Maps.No_Element loop
               declare
                  Name : constant String := Rec_Maps.Key (CurM);
                  Addr : constant String :=
                    Rec_Maps.Element (CurM);
               begin
                  if Name'Length = 0 or else Name'Length > 255
                    or else Name (Name'First) = '.'
                    or else Name (Name'Last) = '.'
                    or else Contains_Sub (Name, "..")
                    or else Labels_Count (Name) < 2
                    or else not All_Fqdn (Name)
                  then
                     return Errv ("unbound.records: bad FQDN "
                       & Dq (Name));
                  end if;
                  if not Net.Parse_Ipv4 (Addr).Ok then
                     return Errv ("unbound.records " & Name
                       & ": bad address " & Dq (Addr));
                  end if;
               end;
               Rec_Maps.Next (CurM);
            end loop;
            end if;
         end;
      end if;

      --  ---- sysctl (model.rs:1741-1764)
      if not Knob_Maps.Is_Empty (C.Sysctl) then
         CurK := Knob_Maps.First (C.Sysctl);
         while CurK /= Knob_Maps.No_Element loop
            declare
               Name : constant String := Knob_Maps.Key (CurK);
               Val  : constant String := Knob_Maps.Element (CurK);
               E    : constant String := Sysctl_Name_Err (Name);
            begin
               if E /= "" then
                  return Errv ("sysctl: " & E);
               end if;
               declare
                  Ev : constant String :=
                    Sysctl_Value_Err (Val);
               begin
                  if Ev /= "" then
                     return Errv ("sysctl " & Name & ": " & Ev);
                  end if;
               end;
            end;
            Knob_Maps.Next (CurK);
         end loop;
      end if;

      return Okv;
   end Check;

end Omnid.Cfg;
