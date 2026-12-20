with Omnid.Boundary.Fields;
--  Omnid.Iface body — see omnid-iface.ads for the port map.
--
--  Proof-relevant note: this is the plain-Ada W4 shell lane (no
--  gnatprove obligations); the PROVED core carries the addr-prefix
--  parse (BF.Parse_Addr_Prefix), the secret path fence
--  (Omnid.Valid.Valid_Secret_Path) and the artifact hash
--  (Omnid.Sha256 via Sys.Sha256_Hex).
with Ada.Containers;
with Ada.Strings.Unbounded;
with Interfaces;
with Omnid.Cfg;
with Omnid.Jsonx;
with Omnid.Sys;
with Omnid.Artifact_Read;

package body Omnid.Iface is
   use type Omnid.Artifact_Read.Comparison;
   use type Omnid.Artifact_Read.Status;
   package BF renames Omnid.Boundary.Fields;

   use type Replies.Observation_Kind;
   use type Replies.Row_Kind;
   package Sys   renames Omnid.Sys;
   package Apv   renames Ap_Vector;
   package Strv  renames Cfg.Str_Vector;
   package Ifm   renames Cfg.Iface_Maps;

   use type Interfaces.Unsigned_32;
   use type Interfaces.Unsigned_16;
   use type Interfaces.Unsigned_8;
   use type Interfaces.Unsigned_64;
   use type US.Unbounded_String;
   use type Sys.Read_Kind;


   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;


   function Err (S : String) return Str_Result is
     ((Ok => False, Err => +S));

   ----------------------------------------------------------------
   --  generic string helpers (the wg/resolver semantics)
   ----------------------------------------------------------------
   function Starts_With (S : String; Lit : String) return Boolean is
     (S'Length >= Lit'Length
        and then S (S'First .. S'First + Lit'Length - 1) = Lit);

   function Has_Sub (S : String; Lit : String) return Boolean is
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
   end Has_Sub;

   --  first index of Lit in S, 0 when absent
   function Find_Sub (S : String; Lit : String) return Integer is
   begin
      if S'Length < Lit'Length then
         return 0;
      end if;
      for I in S'First .. S'Last - Lit'Length + 1 loop
         if S (I .. I + Lit'Length - 1) = Lit then
            return I;
         end if;
      end loop;
      return 0;
   end Find_Sub;

   function Is_Ws (C : Character) return Boolean is
     (C = ' ' or else C = ASCII.HT or else C = ASCII.LF
        or else C = ASCII.CR or else C = ASCII.VT or else C = ASCII.FF);

   --  Rust str::trim_start / trim / trim_end (char::is_whitespace
   --  over the corpus domain)
   function Trim_Start (S : String) return String is
      I : Integer := S'First;
   begin
      while I <= S'Last and then Is_Ws (S (I)) loop
         I := I + 1;
      end loop;
      return S (I .. S'Last);
   end Trim_Start;

   function Trim_End (S : String) return String is
      J : Integer := S'Last;
   begin
      while J >= S'First and then Is_Ws (S (J)) loop
         J := J - 1;
      end loop;
      return S (S'First .. J);
   end Trim_End;

   function Trim (S : String) return String is
     (Trim_End (Trim_Start (S)));

   --  Rust str::split_whitespace over the token domain
   function Tokens (S : String) return Cfg.Str_Vector.Vector is
      V   : Cfg.Str_Vector.Vector;
      I   : Integer := S'First;
      J   : Integer;
   begin
      while I <= S'Last loop
         while I <= S'Last and then Is_Ws (S (I)) loop
            I := I + 1;
         end loop;
         exit when I > S'Last;
         J := I;
         while J <= S'Last and then not Is_Ws (S (J)) loop
            J := J + 1;
         end loop;
         Strv.Append (V, S (I .. J - 1));
         I := J;
      end loop;
      return V;
   end Tokens;

   function Tlen (V : Cfg.Str_Vector.Vector) return Natural is
     (Natural (Strv.Length (V)));

   function Tk (V : Cfg.Str_Vector.Vector; I : Positive) return String is
     (Strv.Element (V, I));

   ----------------------------------------------------------------
   --  number images / parses (the Rust Display/from_str forms)
   ----------------------------------------------------------------
   function Img_U32 (V : Interfaces.Unsigned_32) return String is
      S : constant String := Interfaces.Unsigned_32'Image (V);
   begin
      if S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end Img_U32;

   function Img_U16 (V : Interfaces.Unsigned_16) return String is
      S : constant String := Interfaces.Unsigned_16'Image (V);
   begin
      if S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end Img_U16;

   function Img_U8 (V : Interfaces.Unsigned_8) return String is
      S : constant String := Interfaces.Unsigned_8'Image (V);
   begin
      if S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end Img_U8;

   function Bool_Img (B : Boolean) return String is
     (if B then "true" else "false");

   function Is_Digit (C : Character) return Boolean is
     (C in '0' .. '9');

   --  u32::from_str / u16::from_str semantics: optional single
   --  leading '+' or '-', ASCII digits only, magnitude must fit
   function Parse_U32_Base
     (S    : String;
      Base : Positive;
      Cap  : Interfaces.Unsigned_64;
      V    : out Interfaces.Unsigned_32) return Boolean
   is
      use Interfaces;
      I   : Integer := S'First;
      Neg : Boolean := False;
      X   : Unsigned_64 := 0;
      D   : Unsigned_64;
   begin
      V := 0;
      if S'Length = 0 then
         return False;
      end if;
      if S (I) = '+' then
         I := I + 1;
      elsif S (I) = '-' then
         Neg := True;
         I := I + 1;
      end if;
      if I > S'Last then
         return False;
      end if;
      for J in I .. S'Last loop
         if Is_Digit (S (J)) then
            D := Unsigned_64 (Character'Pos (S (J)) - Character'Pos ('0'));
         elsif S (J) in 'a' .. 'f' and then Base = 16 then
            D := Unsigned_64 (Character'Pos (S (J))
                    - Character'Pos ('a') + 10);
         elsif S (J) in 'A' .. 'F' and then Base = 16 then
            D := Unsigned_64 (Character'Pos (S (J))
                    - Character'Pos ('A') + 10);
         else
            return False;
         end if;
         X := X * Unsigned_64 (Base) + D;
         if X > Cap then
            return False;
         end if;
      end loop;
      if Neg and then X /= 0 then
         return False;   --  unsigned cannot carry a negative value
      end if;
      V := Unsigned_32 (X);
      return True;
   end Parse_U32_Base;

   function Parse_U32 (S : String; V : out Interfaces.Unsigned_32)
     return Boolean is
     (Parse_U32_Base (S, 10, 2**32 - 1, V));

   function Parse_U16 (S : String; V : out Interfaces.Unsigned_16)
     return Boolean
   is
      W : Interfaces.Unsigned_32;
   begin
      if Parse_U32_Base (S, 10, 2**16 - 1, W) then
         V := Interfaces.Unsigned_16 (W);
         return True;
      end if;
      return False;
   end Parse_U16;

   function Parse_Hex_U32 (S : String; V : out Interfaces.Unsigned_32)
     return Boolean is
     (Parse_U32_Base (S, 16, 2**32 - 1, V));

   function Count_Ones (V : Interfaces.Unsigned_32) return Natural is
      use Interfaces;
      X : Unsigned_32 := V;
      N : Natural := 0;
   begin
      while X /= 0 loop
         N := N + Natural (X mod 2);
         X := Shift_Right (X, 1);
      end loop;
      return N;
   end Count_Ones;

   function Trailing_Zeros (V : Interfaces.Unsigned_32) return Natural is
      use Interfaces;
      X : Unsigned_32 := V;
      N : Natural := 0;
   begin
      while X /= 0 and then (X and 1) = 0 loop
         N := N + 1;
         X := Shift_Right (X, 1);
      end loop;
      if X = 0 then
         return 32;   --  Rust u32::trailing_zeros of 0
      end if;
      return N;
   end Trailing_Zeros;

   ----------------------------------------------------------------
   --  the Rust {:?} Debug renderers (printable ASCII + the common
   --  escapes — the wg Dq)
   ----------------------------------------------------------------
   function Dq (S : String) return String is
      Acc : US.Unbounded_String;
   begin
      US.Append (Acc, '"');
      for I in S'Range loop
         if S (I) = '\' then
            US.Append (Acc, "\\");
         elsif S (I) = '"' then
            US.Append (Acc, "\");
            US.Append (Acc, '"');
         elsif S (I) = ASCII.LF then
            US.Append (Acc, "\n");
         elsif S (I) = ASCII.CR then
            US.Append (Acc, "\r");
         elsif S (I) = ASCII.HT then
            US.Append (Acc, "\t");
         else
            US.Append (Acc, S (I));
         end if;
      end loop;
      US.Append (Acc, '"');
      return US.To_String (Acc);
   end Dq;

   function Opt_U32_Image (Present : Boolean; V : Interfaces.Unsigned_32)
     return String is
     (if Present then "Some(" & Img_U32 (V) & ")" else "None");

   function Opt_U16_Image (Present : Boolean; V : Interfaces.Unsigned_16)
     return String is
     (if Present then "Some(" & Img_U16 (V) & ")" else "None");

   function Opt_Str_Image (Present : Boolean; S : US.Unbounded_String)
     return String is
     (if Present then "Some(" & Dq (US.To_String (S)) & ")" else "None");

   --  the {:?} of the addrs Vec<(String, u8)>
   function Addrs_Debug_Image (V : Ap_Vector.Vector) return String is
      Acc : US.Unbounded_String;
      use Apv;
      C : Cursor := First (V);
      First_El : Boolean := True;
   begin
      US.Append (Acc, "[");
      while Has_Element (C) loop
         declare
            E : constant Addr_Prefix_T := Element (C);
         begin
            if not First_El then
               US.Append (Acc, ", ");
            end if;
            First_El := False;
            US.Append (Acc, "(" & Dq (US.To_String (E.Addr))
                         & ", " & Img_U8 (E.Prefix) & ")");
         end;
         C := Next (C);
      end loop;
      US.Append (Acc, "]");
      return US.To_String (Acc);
   end Addrs_Debug_Image;

   function Wlan_Debug_Image (W : Wlan_State_T) return String is
     ("WlanState { nwid: " & Dq (US.To_String (W.Nwid))
      & ", chan: " & Opt_U16_Image (W.Chan_Present, W.Chan)
      & ", wpakey: " & Bool_Img (W.Wpakey)
      & ", mode: " & Opt_Str_Image (W.Mode_Present, W.Mode)
      & ", hostap: " & Bool_Img (W.Hostap) & " }");

   function Opt_Wlan_Image (Present : Boolean; W : Wlan_State_T)
     return String is
     (if Present
      then "Some(" & Wlan_Debug_Image (W) & ")"
      else "None");

   ----------------------------------------------------------------
   --  netmask_hex_to_prefix (iface.rs:61)
   ----------------------------------------------------------------
   function Netmask_Hex_To_Prefix (Hex : String) return Prefix_R is
      F : Integer := Hex'First;
      V : Interfaces.Unsigned_32;
   begin
      --  trim_start_matches("0x") — REPEATED
      while F + 1 <= Hex'Last
        and then Hex (F) = '0'
        and then Hex (F + 1) = 'x'
      loop
         F := F + 2;
      end loop;
      if not Parse_Hex_U32 (Hex (F .. Hex'Last), V) then
         return (Ok => False, Val => 0);
      end if;
      if V = 0 then
         return (Ok => True, Val => 0);
      end if;
      declare
         Ones : constant Natural := Count_Ones (V);
         Tz   : constant Natural := Trailing_Zeros (V);
      begin
         if Ones + Tz = 32 then
            return (Ok => True, Val => Interfaces.Unsigned_8 (Ones));
         end if;
         return (Ok => False, Val => 0);
      end;
   end Netmask_Hex_To_Prefix;

   ----------------------------------------------------------------
   --  unquote_nwid (iface.rs:200)
   ----------------------------------------------------------------
   function Unquote_Nwid (S : String) return String is
      --  strip_prefix('"') AND strip_suffix('"') both, else S
      Inner : constant String :=
        (if S'Length >= 2
           and then S (S'First) = '"'
           and then S (S'Last) = '"'
         then S (S'First + 1 .. S'Last - 1)
         else S);
      Acc : US.Unbounded_String;
      I   : Integer := Inner'First;
   begin
      while I <= Inner'Last loop
         if Inner (I) = '\' then
            if I < Inner'Last then
               case Inner (I + 1) is
                  when 'n' =>
                     US.Append (Acc, (1 => ASCII.LF));
                  when 't' =>
                     US.Append (Acc, (1 => ASCII.HT));
                  when '"' =>
                     US.Append (Acc, (1 => '"'));
                  when '\' =>
                     US.Append (Acc, (1 => '\'));
                  when others =>
                     US.Append (Acc, (1 => Inner (I + 1)));
               end case;
               I := I + 2;
            else
               I := I + 1;   --  trailing backslash dropped
            end if;
         else
            US.Append (Acc, (1 => Inner (I)));
            I := I + 1;
         end if;
      end loop;
      return US.To_String (Acc);
   end Unquote_Nwid;

   ----------------------------------------------------------------
   --  parse_ifconfig_output (iface.rs:76)
   ----------------------------------------------------------------
   procedure Parse_Header_Line (Line : String; St : in out Iface_State_T)
   is
      use Interfaces;
   begin
      --  flags (split("flags=").nth(1) — the text after the FIRST)
      declare
         F : constant Integer := Find_Sub (Line, "flags=");
      begin
         if F > 0 then
            declare
               Rest : constant String := Line (F + 6 .. Line'Last);
            begin
               if Has_Sub (Rest, "<UP") then
                  St.Up := True;
               end if;
               if Has_Sub (Rest, "AUTOCONF4") then
                  St.Autoconf := True;
               end if;
            end;
         end if;
      end;
      --  mtu (find("mtu ") — the FIRST; digits from pos+4)
      declare
         M : constant Integer := Find_Sub (Line, "mtu ");
         V : Interfaces.Unsigned_32;
         J : Integer := M + 4;
      begin
         if M > 0 then
            if J > Line'Last then
               return;   --  "mtu " at end of line: empty mtu_str
            end if;
            while J <= Line'Last and then Is_Digit (Line (J)) loop
               J := J + 1;
            end loop;
            if Parse_U32 (Line (M + 4 .. J - 1), V) then
               St.Mtu_Present := True;
               St.Mtu := V;
            end if;
         end if;
      end;
   end Parse_Header_Line;

   procedure Parse_Ieee80211 (Line : String; St : in out Iface_State_T)
   is
      Rest0 : constant String := Line (Line'First + 10 .. Line'Last);
      Rest  : constant String := Trim_Start (Rest0);
   begin
      --  st.wlan.get_or_insert_with(WlanState::default)
      St.Wlan_Present := True;
      if Starts_With (Rest, "nwid ") then
         declare
            After : constant String := Rest (Rest'First + 5 .. Rest'Last);
            --  end = min over the found delimiter offsets,
            --  after.len() when none
            End_Last : Integer := After'Last;
            procedure Consider (Lit : String) is
               F : constant Integer := Find_Sub (After, Lit);
            begin
               if F > 0 and then F - 1 < End_Last then
                  End_Last := F - 1;
               end if;
            end Consider;
         begin
            Consider (" chan ");
            Consider (" bssid ");
            Consider (" nwkey");
            Consider (" wpakey");
            declare
               Raw : constant String := After (After'First .. End_Last);
            begin
               if Raw'Length > 0 and then Raw (Raw'First) = '"' then
                  St.Wlan.Nwid := +Unquote_Nwid (Raw);
               else
                  St.Wlan.Nwid := +Raw;
               end if;
            end;
         end;
      end if;
      --  the whole-rest token scan (nwid words included)
      declare
         T : constant Cfg.Str_Vector.Vector := Tokens (Rest);
         N : constant Natural := Tlen (T);
         V : Interfaces.Unsigned_16;
      begin
         for I in 1 .. N loop
            if Tk (T, I) = "chan" then
               if I + 1 <= N then
                  if Parse_U16 (Tk (T, I + 1), V) then
                     St.Wlan.Chan_Present := True;
                     St.Wlan.Chan := V;
                  end if;
               end if;
            elsif Tk (T, I) = "wpakey" then
               St.Wlan.Wpakey := True;
            end if;
         end loop;
      end;
   end Parse_Ieee80211;

   procedure Parse_Media
     (Line            : String;
      Media_Mode      : in out US.Unbounded_String;
      Media_Mode_Ok   : in out Boolean;
      Media_Hostap    : in out Boolean)
   is
      T : constant Cfg.Str_Vector.Vector :=
        Tokens (Line (Line'First + 6 .. Line'Last));
      N : constant Natural := Tlen (T);
   begin
      for I in 1 .. N loop
         if Tk (T, I) = "mode" then
            if I + 1 <= N then
               Media_Mode_Ok := True;
               Media_Mode := +Tk (T, I + 1);
            end if;
         end if;
         if Tk (T, I) = "hostap" then
            Media_Hostap := True;
         end if;
      end loop;
   end Parse_Media;

   procedure Parse_Inet (Line : String; St : in out Iface_State_T) is
      T : constant Cfg.Str_Vector.Vector :=
        Tokens (Line (Line'First + 5 .. Line'Last));
      N : constant Natural := Tlen (T);
      Addr_Present : Boolean := False;
      Addr         : US.Unbounded_String := US.Null_Unbounded_String;
      Mask_Present : Boolean := False;
      Mask         : US.Unbounded_String := US.Null_Unbounded_String;
   begin
      if N >= 1 then
         Addr_Present := True;
         Addr := +Tk (T, 1);
      end if;
      declare
         I : Natural := 2;
      begin
         while I <= N loop
            if Tk (T, I) = "netmask" then
               if I + 1 <= N then
                  Mask_Present := True;
                  Mask := +Tk (T, I + 1);
               end if;
               exit;
            end if;
            I := I + 1;
         end loop;
      end;
      if Addr_Present and Mask_Present then
         declare
            P : constant Prefix_R :=
              Netmask_Hex_To_Prefix (US.To_String (Mask));
         begin
            if P.Ok then
               declare
                  E : constant Addr_Prefix_T :=
                    (Addr => Addr, Prefix => P.Val);
               begin
                  Apv.Append (St.Addrs, E);
               end;
            end if;
         end;
      end if;
   end Parse_Inet;

   function Parse_Lines (Out_Text : String; Start : Integer;
                         Initial : Iface_State_T; Checked : Boolean)
     return Iface_State_T
   is
      St : Iface_State_T := Initial;
      Media_Mode   : US.Unbounded_String := US.Null_Unbounded_String;
      Media_Mode_Ok : Boolean := False;
      Media_Hostap : Boolean := False;
      Pos : Integer := Start;
      Idx : Natural := 0;
   begin
      while Pos <= Out_Text'Last loop
         declare
            Endl : Integer := Pos;
         begin
            while Endl <= Out_Text'Last
              and then Out_Text (Endl) /= ASCII.LF
            loop
               Endl := Endl + 1;
            end loop;
            declare
               Raw : constant String := Out_Text (Pos .. Endl - 1);
               Core : constant String :=
                 (if Raw'Length > 0
                    and then Raw (Raw'Last) = ASCII.CR
                  then Raw (Raw'First .. Raw'Last - 1)
                  else Raw);
               L : constant String := Trim_Start (Core);
            begin
               if not Checked and then Idx = 0 then
                  Parse_Header_Line (L, St);
               end if;
               if Starts_With (L, "description: ") then
                  St.Desc_Present := True;
                  St.Desc := +Trim (L (L'First + 13 .. L'Last));
               elsif Starts_With (L, "ieee80211:") then
                  Parse_Ieee80211 (L, St);
               elsif Starts_With (L, "media:") then
                  Parse_Media (L, Media_Mode, Media_Mode_Ok,
                               Media_Hostap);
               elsif Checked then
                  declare
                     Row : constant Replies.Inet_Row := Replies.Decode_Inet (L);
                  begin
                     case Replies.Row_Status (Row) is
                        when Replies.Inet =>
                           Apv.Append (St.Addrs, Addr_Prefix_T'
                             (Addr => +Replies.Address (Row), Prefix => Interfaces.Unsigned_8 (Replies.Prefix (Row))));
                        when Replies.Malformed => raise Program_Error with "inconsistent checked inet row";
                        when Replies.Other => null;
                     end case;
                  end;
               elsif Starts_With (L, "inet ") then
                  Parse_Inet (L, St);
               end if;
            end;
            Idx := Idx + 1;
            Pos := Endl + 1;
         end;
      end loop;
      --  fold the media-derived wireless fields (media line order
      --  independent; creates the wlan state only if the media
      --  line actually looked wireless)
      if Media_Mode_Ok or else Media_Hostap then
         St.Wlan_Present := True;
         if Media_Mode_Ok then
            St.Wlan.Mode_Present := True;
            St.Wlan.Mode := Media_Mode;
         end if;
         if Media_Hostap then
            St.Wlan.Hostap := True;
         end if;
      end if;
      return St;
   end Parse_Lines;

   --  Legacy diagnostic/parser corpus only. State never consumes an unchecked header.
   function Parse_Ifconfig_Output (Out_Text : String) return Iface_State_T is
     (Parse_Lines (Out_Text, Out_Text'First, (others => <>), False));

   ----------------------------------------------------------------
   --  Debug_Image / Hash_Line (iface.rs Debug + :262)
   ----------------------------------------------------------------
   function Debug_Image (S : Iface_State_T) return String is
     ("IfaceState { addrs: " & Addrs_Debug_Image (S.Addrs)
      & ", mtu: " & Opt_U32_Image (S.Mtu_Present, S.Mtu)
      & ", description: " & Opt_Str_Image (S.Desc_Present, S.Desc)
      & ", up: " & Bool_Img (S.Up)
      & ", autoconf: " & Bool_Img (S.Autoconf)
      & ", wlan: " & Opt_Wlan_Image (S.Wlan_Present, S.Wlan)
      & " }");

   function Hash_Line (S : Iface_State_T) return String is
      Addrs : constant String :=
        (if S.Autoconf
         then "count:" & Img_U32 (Interfaces.Unsigned_32
                                   (Apv.Length (S.Addrs)))
         else Addrs_Debug_Image (S.Addrs));
   begin
      return "addrs=" & Addrs
        & ",mtu=" & Opt_U32_Image (S.Mtu_Present, S.Mtu)
        & ",desc=" & Opt_Str_Image (S.Desc_Present, S.Desc)
        & ",up=" & Bool_Img (S.Up)
        & ",autoconf=" & Bool_Img (S.Autoconf)
        & ",wlan=" & Opt_Wlan_Image (S.Wlan_Present, S.Wlan);
   end Hash_Line;

   ----------------------------------------------------------------
   --  state (iface.rs:235) / state_line (:247)
   ----------------------------------------------------------------
   function State
     (Name    : String;
      If_Show : access function (N : String) return Run_R)
     return State_Result
   is
      R : constant Run_R := If_Show (Name);
      Data : constant String := US.To_String (R.Outp);
      E : constant Replies.Evidence := Replies.Inspect
        (Name, R.Ok, R.Code, Data, US.To_String (R.Err));
   begin
      if Replies.Kind (E) /= Replies.Present then
         return (Status => Replies.Kind (E), St => (others => <>),
                 Err => (if Replies.Kind (E) = Replies.Absent then
                   +("ifconfig " & Name & ": ifconfig: device not found")
                   elsif not R.Ok then R.Err elsif R.Code /= 0 then
                   +("ifconfig " & Name & ": " & Trim (US.To_String (R.Err)))
                   else +("ifconfig " & Name & ": incomplete or mismatched output")));
      end if;
      return (Status => Replies.Present,
              St => Parse_Lines (Data, Replies.Body_First (E),
                       (Up => Replies.Is_Up (E), Autoconf => Replies.Is_Autoconf (E),
                        Mtu_Present => Replies.Has_Mtu (E), Mtu => Replies.Mtu (E), others => <>), True),
              Err => US.Null_Unbounded_String);
   end State;

   function Hostname_Artifact_Path (Artifacts : String; Name : String)
     return String is
     (Artifacts & "/hostname." & Name);

   function State_Line
     (Name      : String;
      Artifacts : String;
      If_Show   : access function (N : String) return Run_R)
     return Str_Result
   is
      St   : constant State_Result := State (Name, If_Show);
      Line : US.Unbounded_String;
   begin
      if St.Status = Replies.Present then
         Line := +Hash_Line (St.St);
      elsif St.Status = Replies.Absent then
         Line := +"<missing>";
      else
         return (Ok => False, Err => St.Err);
      end if;
      declare
         Hp : constant String :=
           Hostname_Artifact_Path (Artifacts, Name);
         Rr : constant Sys.Read_Result := Sys.Read_Regfile_Capped (Hp, Sys.Artifact_Read_Cap);
      begin
         if Rr.Kind = Sys.Read_Ok then
            declare
               H : constant Sys.Hash_Result :=
                 Sys.Sha256_Hex (US.To_String (Rr.Content));
            begin
               if H.Ok then
                  US.Append (Line, ",hostname-if:" & H.Hex);
               else
                  return Err ("hostname artifact exceeds hash limit");
               end if;
            end;
         elsif Rr.Kind /= Sys.Read_Absent then
            return Err ("cannot read hostname artifact: " & Sys.Read_Kind'Image (Rr.Kind));
         end if;
      end;
      return (Ok => True, Err => Line);
   end State_Line;

   ----------------------------------------------------------------
   --  the secret-store port (model.rs read_secret_file; local
   --  copy — the fourth consumer, W4.6 consolidates)
   ----------------------------------------------------------------
   Secrets_Dir : constant String := "/var/omnid/secrets";

   function Is_Alnum (C : Character) return Boolean is
     (C in '0' .. '9' or else C in 'a' .. 'z' or else C in 'A' .. 'Z');

   procedure Secret_Path_Error (F : String; R : out Str_Result) is
   begin
      if F'Length < Secrets_Dir'Length + 1
        or else F (F'First .. F'First + Secrets_Dir'Length - 1)
                   /= Secrets_Dir
        or else F (F'First + Secrets_Dir'Length) /= '/'
      then
         R := Err ("secret path must be under "
           & Secrets_Dir & " (got " & Dq (F) & ")");
         return;
      end if;
      declare
         Name : constant String :=
           F (F'First + Secrets_Dir'Length + 1 .. F'Last);
      begin
         if Name'Length = 0 or else Name'Length > 48
           or else Has_Sub (Name, "..") or else Has_Sub (Name, "/")
         then
            R := Err ("bad secret name " & Dq (Name));
         elsif not Is_Alnum (Name (Name'First)) then
            R := Err ("bad secret name " & Dq (Name)
              & " (must start alphanumeric)");
         else
            for I in Name'Range loop
               if not Is_Alnum (Name (I))
                 and then Name (I) /= '.'
                 and then Name (I) /= '-'
                 and then Name (I) /= '_'
               then
                  R := Err ("bad secret name " & Dq (Name));
                  return;
               end if;
            end loop;
            R := (Ok => True, Err => US.Null_Unbounded_String);
         end if;
      end;
   end Secret_Path_Error;

   function Read_Secret_File (F : String) return Str_Result is
      Path_Check : constant BF.Admission := BF.Admit (BF.Secret_Path, F);
   begin
      if not BF.Accepted (Path_Check) then
         declare
            R : Str_Result;
         begin
            Secret_Path_Error (F, R);
            return R;
         end;
      end if;
      declare
         RR : constant Sys.Read_Result := Sys.Read_Regfile_Capped (BF.Bytes (Path_Check), Sys.Secret_Read_Cap);
      begin
         if RR.Kind = Sys.Read_Absent then
            return Err ("secret file " & F
              & " missing (create it with `omnid secret set`)");
         elsif RR.Kind = Sys.Read_Too_Big then
            return Err ("secret file " & F & " too large");
         elsif RR.Kind /= Sys.Read_Ok then
            return Err ("secret file " & F
              & ": read error (" & Sys.Read_Kind'Image (RR.Kind)
              & ")");
         end if;
         declare
            T : constant String := Trim (US.To_String (RR.Content));
         begin
            if T'Length = 0 then
               return Err ("secret file " & F & " is empty");
            end if;
            if T'Length > 4096 then
               return Err ("secret file " & F & " too large");
            end if;
            return (Ok => True, Err => +T);
         end;
      end;
   end Read_Secret_File;

   ----------------------------------------------------------------
   --  resolve_wireless (model.rs:1046)
   ----------------------------------------------------------------
   function Resolve_Wireless (W : Cfg.Wireless_Cfg_T)
     return Resolve_Result
   is
      Out_W : Cfg.Wireless_Cfg_T := W;
   begin
      if W.Wpakey_Present and then not W.Wpakey_File_Present then
         Out_W.Wpakey_File_Present := False;
         return (Ok => True, W => Out_W, Err => US.Null_Unbounded_String);
      elsif (not W.Wpakey_Present) and then W.Wpakey_File_Present then
         declare
            V : constant Str_Result :=
              Read_Secret_File (US.To_String (W.Wpakey_File));
            T : constant String := (if V.Ok
                                    then US.To_String (V.Err)
                                    else "");
         begin
            if not V.Ok then
               return (Ok => False, W => W, Err => V.Err);
            end if;
            if T'Length < 8 or else T'Length > 63
              or else (for some I in T'Range =>
                         Character'Pos (T (I)) < 16#21#
                         or else Character'Pos (T (I)) > 16#7E#)
            then
               return (Ok => False, W => W,
                 Err => +(US.To_String (W.Wpakey_File)
                   & ": bad wpakey content (8-63 printable bytes)"));
            end if;
            Out_W.Wpakey_Present := True;
            Out_W.Wpakey := +T;
            Out_W.Wpakey_File_Present := False;
            return (Ok => True, W => Out_W,
                    Err => US.Null_Unbounded_String);
         end;
      else
         return (Ok => False, W => W,
           Err => +"wireless: exactly one of wpakey / wpakey_file"
                  & " required");
      end if;
   end Resolve_Wireless;

   ----------------------------------------------------------------
   --  generate_hostname (iface.rs:288) — RESOLVED configs only;
   --  the text rides in Err (the wg Report_Text convention)
   ----------------------------------------------------------------
   function Generate_Hostname (W : Cfg.Wireless_Cfg_T)
     return Str_Result
   is
      S : US.Unbounded_String;
   begin
      if not W.Wpakey_Present then
         return Err ("wireless: wpakey unresolved");
      end if;
      US.Append (S,
        "# GENERATED BY omnid -- DO NOT EDIT. Hand edits are"
        & " detected by" & ASCII.LF
        & "# `omnid audit` and reverted with `omnid audit --fix`."
        & ASCII.LF);
      US.Append (S, "nwid " & US.To_String (W.Nwid)
        & " wpakey " & US.To_String (W.Wpakey)
        & " chan " & Img_U16 (W.Chan)
        & " media autoselect");
      if W.Mode_Present then
         US.Append (S, " mode " & US.To_String (W.Mode));
      end if;
      if W.Hostap then
         US.Append (S, " mediaopt hostap");
      end if;
      US.Append (S, " up" & ASCII.LF);
      return (Ok => True, Err => S);
   end Generate_Hostname;

   ----------------------------------------------------------------
   --  sync_hostname_artifact (iface.rs:316) — write iff changed
   ----------------------------------------------------------------
   procedure Sync_Hostname_Artifact
     (Artifacts : String;
      Name     : String;
      W_Present : Boolean;
      W        : Cfg.Wireless_Cfg_T;
      Changed  : out Boolean;
      R        : out Str_Result)
   is
      Path : constant String :=
        Hostname_Artifact_Path (Artifacts, Name);
      Text : US.Unbounded_String := US.Null_Unbounded_String;
   begin
      Changed := False;
      if W_Present then
         declare
            Rr : constant Resolve_Result := Resolve_Wireless (W);
            G  : Str_Result;
         begin
            if not Rr.Ok then
               R := (Ok => False, Err => Rr.Err);
               return;
            end if;
            G := Generate_Hostname (Rr.W);
            if not G.Ok then
               R := G;
               return;
            end if;
            Text := G.Err;
         end;
      end if;
      declare
         Current : constant Omnid.Artifact_Read.Result := Omnid.Artifact_Read.Read (Path);
      begin
         if Current.State = Omnid.Artifact_Read.Unreadable then
            R := (Ok => False, Err => +"wireless artifact is unreadable"); return;
         end if;
         if Current.Text = Text then
            R := (Ok => True, Err => US.Null_Unbounded_String);
            return;
         end if;
      end;
      declare
         W2 : constant Sys.Op_Status :=
           Sys.Atomic_Write (Path, US.To_String (Text), 8#600#);
      begin
         if not W2.Ok then
            R := (Ok => False, Err => W2.Err);
            return;
         end if;
      end;
      Changed := True;
      R := (Ok => True, Err => US.Null_Unbounded_String);
   end Sync_Hostname_Artifact;

   ----------------------------------------------------------------
   --  desired_addrs (iface.rs:334) — through the PROVED core
   ----------------------------------------------------------------
   function Addr_Image (V : Interfaces.Unsigned_32) return String is
      use Interfaces;
      function Octet (N : Natural) return String is
        (Img_U8 (Unsigned_8 ((V / (2 ** (8 * (3 - N)))) mod 256)));
   begin
      return Octet (0) & "." & Octet (1) & "."
        & Octet (2) & "." & Octet (3);
   end Addr_Image;

   function Desired_Addrs (Icfg : Cfg.Iface_T)
     return Ap_Vector.Vector
   is
      V : Ap_Vector.Vector;
      use Strv;
      C : Cursor := First (Icfg.Ips);
   begin
      while Has_Element (C) loop
         declare
            Ip : constant String := Element (C);
         begin
            declare
               R : constant BF.Prefix_Result :=
                 BF.Parse_Addr_Prefix (Ip);
            begin
               if R.Ok then
                  declare
                     E : constant Addr_Prefix_T :=
                       (Addr => +Addr_Image (R.Addr),
                        Prefix => Interfaces.Unsigned_8 (R.Len));
                  begin
                     Apv.Append (V, E);
                  end;
               end if;
            end;
         end;
         C := Next (C);
      end loop;
      return V;
   end Desired_Addrs;

   ----------------------------------------------------------------
   --  cfg_iface (iface.rs:342) + the addrs membership helpers
   ----------------------------------------------------------------
   procedure Cfg_Iface
     (C       : Cfg.Config_T;
      Name    : String;
      Present : out Boolean;
      I       : out Cfg.Iface_T)
   is
      use Ifm;
      Csr : constant Cursor := Find (C.Interfaces, Name);
   begin
      if Has_Element (Csr) then
         Present := True;
         I := Element (Csr);
      else
         Present := False;
         I := (others => <>);
      end if;
   end Cfg_Iface;

   function Has_Addr (V : Ap_Vector.Vector; Addr : String)
     return Boolean
   is
      use Apv;
      C : Cursor := First (V);
   begin
      while Has_Element (C) loop
         if US.To_String (Element (C).Addr) = Addr then
            return True;
         end if;
         C := Next (C);
      end loop;
      return False;
   end Has_Addr;

   function Has_Pair
     (V      : Ap_Vector.Vector;
      Addr   : String;
      Prefix : Interfaces.Unsigned_8) return Boolean
   is
      use Apv;
      C : Cursor := First (V);
   begin
      while Has_Element (C) loop
         declare
            E : constant Addr_Prefix_T := Element (C);
         begin
            if US.To_String (E.Addr) = Addr
              and then E.Prefix = Prefix
            then
               return True;
            end if;
         end;
         C := Next (C);
      end loop;
      return False;
   end Has_Pair;

   function Wlan_Matches
     (Live : Wlan_State_T;
      Want : Cfg.Wireless_Cfg_T) return Boolean
   is
     (US.To_String (Live.Nwid) = US.To_String (Want.Nwid)
        and then Live.Wpakey
        and then Live.Chan_Present
        and then Live.Chan = Want.Chan
        and then Live.Mode_Present = Want.Mode_Present
        and then (not Want.Mode_Present
                    or else US.To_String (Live.Mode)
                               = US.To_String (Want.Mode))
        and then Live.Hostap = Want.Hostap);

   ----------------------------------------------------------------
   --  validate (iface.rs:348)
   ----------------------------------------------------------------
   function Validate
     (C       : Cfg.Config_T;
      If_Show : access function (N : String) return Run_R)
     return Str_Result
   is
      use Ifm;
      Csr : Cursor := First (C.Interfaces);
   begin
      while Has_Element (Csr) loop
         declare
            Name : constant String := Key (Csr);
            I    : constant Cfg.Iface_T := Element (Csr);
            St   : constant State_Result := State (Name, If_Show);
         begin
            if St.Status = Replies.Unknown or else (St.Status = Replies.Absent and then not I.Create) then
               return (Ok => False, Err => St.Err);
            end if;
         end;
         Csr := Next (Csr);
      end loop;
      return (Ok => True, Err => US.Null_Unbounded_String);
   end Validate;

   ----------------------------------------------------------------
   --  apply (iface.rs:367)
   ----------------------------------------------------------------
   function Apply
     (C            : Cfg.Config_T;
      Old          : Cfg.Config_T;
      Artifacts    : String;
      If_Show      : access function (N : String) return Run_R;
      If_Create    : access function (N : String) return Run_R;
      If_Destroy   : access function (N : String) return Run_R;
      If_Up        : access function (N : String) return Run_R;
      If_Down      : access function (N : String) return Run_R;
      If_Alias     : access function (N : String;
                                       Addr : String;
                                       Prefix : Interfaces.Unsigned_8)
                                       return Run_R;
      If_Del_Addr  : access function (N : String;
                                       Addr : String) return Run_R;
      If_Mtu       : access function (N : String;
                                       Mtu : Interfaces.Unsigned_32)
                                       return Run_R;
      If_Desc      : access function (N : String;
                                       Desc : String) return Run_R;
      If_Autoconf  : access function (N : String;
                                       On : Boolean) return Run_R;
      If_Wlan_Apply : access function (N : String;
                                        Path : String) return Run_R)
     return Str_Result
   is
      use Ifm;

      Old_Present : Boolean;
      Old_Icfg    : Cfg.Iface_T;
   begin
      --  loop 1: the managed (candidate-config) interfaces
      declare
         Csr : Cursor := First (C.Interfaces);
      begin
         while Has_Element (Csr) loop
            declare
               Name : constant String := Key (Csr);
               Icfg : constant Cfg.Iface_T := Element (Csr);
               Cur  : State_Result := State (Name, If_Show);
            begin
               if Cur.Status = Replies.Absent and then Icfg.Create then
                  declare
                     R : constant Run_R := If_Create (Name);
                  begin
                     if not R.Ok then
                        return (Ok => False, Err => R.Err);
                     end if;
                     if R.Code /= 0 then
                        return Err ("ifconfig " & Name
                          & ": create: "
                          & Trim (US.To_String (R.Err)));
                     end if;
                  end;
                  Cur := State (Name, If_Show);
               end if;
               if Cur.Status /= Replies.Present then
                  return (Ok => False, Err => Cur.Err);
               end if;

               Cfg_Iface (Old, Name, Old_Present, Old_Icfg);
               declare
                  Desired     : constant Ap_Vector.Vector :=
                    Desired_Addrs (Icfg);
                  Old_Desired : Ap_Vector.Vector;
                  A : Apv.Cursor;
               begin
                  if Old_Present then
                     Old_Desired := Desired_Addrs (Old_Icfg);
                  end if;

                  --  removals (managed-subset / strict)
                  A := Apv.First (Cur.St.Addrs);
                  while Apv.Has_Element (A) loop
                     declare
                        Addr : constant String :=
                          US.To_String (Apv.Element (A).Addr);
                        Remove : constant Boolean :=
                          (if Icfg.Strict
                           then not Has_Addr (Desired, Addr)
                           else Has_Addr (Old_Desired, Addr)
                             and then not Has_Addr (Desired, Addr));
                     begin
                        if Remove then
                           declare
                              R : constant Run_R :=
                                If_Del_Addr (Name, Addr);
                           begin
                              if not R.Ok then
                                 return (Ok => False, Err => R.Err);
                              end if;
                              if R.Code /= 0 then
                                 return Err ("ifconfig " & Name
                                   & ": delete " & Addr & ": "
                                   & Trim (US.To_String (R.Err)));
                              end if;
                           end;
                        end if;
                     end;
                     A := Apv.Next (A);
                  end loop;

                  --  additions
                  declare
                     D : Apv.Cursor := Apv.First (Desired);
                  begin
                     while Apv.Has_Element (D) loop
                        declare
                           E : constant Addr_Prefix_T :=
                             Apv.Element (D);
                        begin
                           if not Has_Pair (Cur.St.Addrs,
                                           US.To_String (E.Addr),
                                           E.Prefix)
                           then
                              declare
                                 R : constant Run_R :=
                                   If_Alias (Name,
                                             US.To_String (E.Addr),
                                             E.Prefix);
                              begin
                                 if not R.Ok then
                                    return (Ok => False, Err => R.Err);
                                 end if;
                                 if R.Code /= 0 then
                                    return Err ("ifconfig " & Name
                                      & ": add "
                                      & US.To_String (E.Addr) & "/"
                                      & Img_U8 (E.Prefix) & ": "
                                      & Trim (US.To_String (R.Err)));
                                 end if;
                              end;
                           end if;
                        end;
                        D := Apv.Next (D);
                     end loop;
                  end;

                  --  mtu
                  if Icfg.Mtu_Present
                    and then (not Cur.St.Mtu_Present
                                or else Cur.St.Mtu /= Icfg.Mtu)
                  then
                     declare
                        R : constant Run_R :=
                          If_Mtu (Name, Icfg.Mtu);
                     begin
                        if not R.Ok then
                           return (Ok => False, Err => R.Err);
                        end if;
                        if R.Code /= 0 then
                           return Err ("ifconfig " & Name
                             & ": mtu " & Img_U32 (Icfg.Mtu) & ": "
                             & Trim (US.To_String (R.Err)));
                        end if;
                     end;
                  end if;

                  --  description
                  if Icfg.Description_Present
                    and then (not Cur.St.Desc_Present
                                or else Cur.St.Desc /= Icfg.Description)
                  then
                     declare
                        R : constant Run_R :=
                          If_Desc (Name,
                                   US.To_String (Icfg.Description));
                     begin
                        if not R.Ok then
                           return (Ok => False, Err => R.Err);
                        end if;
                        if R.Code /= 0 then
                           return Err ("ifconfig " & Name
                             & ": description: "
                             & Trim (US.To_String (R.Err)));
                        end if;
                     end;
                  end if;

                  --  link state
                  if Icfg.Up_Present and then Icfg.Up
                    and then not Cur.St.Up
                  then
                     declare
                        R : constant Run_R := If_Up (Name);
                     begin
                        if not R.Ok then
                           return (Ok => False, Err => R.Err);
                        end if;
                        if R.Code /= 0 then
                           return Err ("ifconfig " & Name
                             & ": up: "
                             & Trim (US.To_String (R.Err)));
                        end if;
                     end;
                  elsif Icfg.Up_Present and then not Icfg.Up
                    and then Cur.St.Up
                  then
                     declare
                        R : constant Run_R := If_Down (Name);
                     begin
                        if not R.Ok then
                           return (Ok => False, Err => R.Err);
                        end if;
                        if R.Code /= 0 then
                           return Err ("ifconfig " & Name
                             & ": down: "
                             & Trim (US.To_String (R.Err)));
                        end if;
                     end;
                  end if;

                  --  dhcp (dhcpleased autoconf)
                  if Icfg.Dhcp and then not Cur.St.Autoconf then
                     declare
                        R : constant Run_R :=
                          If_Autoconf (Name, True);
                     begin
                        if not R.Ok then
                           return (Ok => False, Err => R.Err);
                        end if;
                        if R.Code /= 0 then
                           return Err ("ifconfig " & Name
                             & ": inet autoconf: "
                             & Trim (US.To_String (R.Err)));
                        end if;
                     end;
                  elsif (not Icfg.Dhcp)
                    and then Cur.St.Autoconf
                    and then Old_Present
                    and then Old_Icfg.Dhcp
                  then
                     declare
                        R : constant Run_R :=
                          If_Autoconf (Name, False);
                     begin
                        if not R.Ok then
                           return (Ok => False, Err => R.Err);
                        end if;
                        if R.Code /= 0 then
                           return Err ("ifconfig " & Name
                             & ": inet -autoconf: "
                             & Trim (US.To_String (R.Err)));
                        end if;
                     end;
                  end if;

                  --  wireless: the artifact sync + live apply
                  declare
                     Changed : Boolean;
                     R       : Str_Result;
                  begin
                     Sync_Hostname_Artifact
                       (Artifacts, Name,
                        Icfg.Wireless_Present, Icfg.Wireless,
                        Changed, R);
                     if not R.Ok then
                        return R;
                     end if;
                     if Icfg.Wireless_Present then
                        declare
                           Cur2 : constant State_Result :=
                             State (Name, If_Show);
                           S2   : Iface_State_T;
                           Need_Live : Boolean;
                        begin
                           if Cur2.Status = Replies.Unknown then
                              return (Ok => False, Err => Cur2.Err);
                           elsif Cur2.Status = Replies.Present then
                              S2 := Cur2.St;
                           else
                              S2 := (others => <>);
                           end if;
                           if S2.Wlan_Present then
                              Need_Live := not Wlan_Matches
                                (S2.Wlan, Icfg.Wireless);
                           else
                              Need_Live := False;
                           end if;
                           if S2.Wlan_Present
                             and then (Changed or else Need_Live)
                           then
                              declare
                                 Rr : constant Run_R :=
                                   If_Wlan_Apply
                                     (Name,
                                      Hostname_Artifact_Path
                                        (Artifacts, Name));
                              begin
                                 if not Rr.Ok then
                                    return (Ok => False,
                                            Err => Rr.Err);
                                 end if;
                                 if Rr.Code /= 0 then
                                    return Err ("ifconfig " & Name
                                      & ": wireless: "
                                      & Trim (US.To_String
                                                (Rr.Err)));
                                 end if;
                              end;
                           end if;
                        end;
                     end if;
                  end;

                  --  managed-subset wireless teardown (the section
                  --  was removed while the iface stays managed)
                  if (not Icfg.Wireless_Present)
                    and then Old_Present
                    and then Old_Icfg.Wireless_Present
                  then
                     declare
                        Changed : Boolean;
                        R       : Str_Result;
                     begin
                        Sync_Hostname_Artifact
                          (Artifacts, Name, False,
                           (others => <>), Changed, R);
                        if not R.Ok then
                           return R;
                        end if;
                     end;
                  end if;
               end;
            end;
            Csr := Next (Csr);
         end loop;
      end;

      --  loop 2: interfaces that leave the config
      declare
         Csr : Cursor := First (Old.Interfaces);
      begin
         while Has_Element (Csr) loop
            declare
               Name : constant String := Key (Csr);
               Ocfg : constant Cfg.Iface_T := Element (Csr);
               Skip : constant Boolean :=
                 Contains (C.Interfaces, Name);
            begin
               if not Skip then
                  if Ocfg.Wireless_Present then
                     declare
                        Changed : Boolean;
                        R       : Str_Result;
                     begin
                        Sync_Hostname_Artifact
                          (Artifacts, Name, False,
                           (others => <>), Changed, R);
                        if not R.Ok then
                           return R;
                        end if;
                     end;
                  end if;
                  declare
                     St : constant State_Result :=
                       State (Name, If_Show);
                  begin
                     if St.Status = Replies.Unknown then
                        return (Ok => False, Err => St.Err);
                     elsif St.Status = Replies.Present then
                        if Ocfg.Create then
                           declare
                              R : constant Run_R :=
                                If_Destroy (Name);
                           begin
                              if not R.Ok then
                                 return (Ok => False, Err => R.Err);
                              end if;
                              if R.Code /= 0 then
                                 return Err ("ifconfig " & Name
                                   & ": destroy: "
                                   & Trim (US.To_String (R.Err)));
                              end if;
                           end;
                        else
                           if Ocfg.Dhcp and then St.St.Autoconf then
                              declare
                                 R : constant Run_R :=
                                   If_Autoconf (Name, False);
                              begin
                                 if not R.Ok then
                                    return (Ok => False,
                                            Err => R.Err);
                                 end if;
                                 if R.Code /= 0 then
                                    return Err ("ifconfig "
                                      & Name
                                      & ": inet -autoconf: "
                                      & Trim (US.To_String
                                                (R.Err)));
                                 end if;
                              end;
                           end if;
                           declare
                              Old_Desired : constant Ap_Vector.Vector
                                := Desired_Addrs (Ocfg);
                              A : Apv.Cursor := Apv.First (St.St.Addrs);
                           begin
                              while Apv.Has_Element (A) loop
                                 declare
                                    Addr : constant String :=
                                      US.To_String
                                        (Apv.Element (A).Addr);
                                 begin
                                    if Has_Addr (Old_Desired, Addr)
                                    then
                                       declare
                                          R : constant Run_R :=
                                            If_Del_Addr (Name, Addr);
                                       begin
                                          if not R.Ok then
                                             return (Ok => False,
                                                     Err => R.Err);
                                          end if;
                                          if R.Code /= 0 then
                                             return Err ("ifconfig "
                                               & Name & ": delete "
                                               & Addr & ": "
                                               & Trim (US.To_String
                                                         (R.Err)));
                                          end if;
                                       end;
                                    end if;
                                 end;
                                 A := Apv.Next (A);
                              end loop;
                           end;
                        end if;
                     end if;
                  end;
               end if;
            end;
            Csr := Next (Csr);
         end loop;
      end;

      return (Ok => True, Err => US.Null_Unbounded_String);
   end Apply;

   ----------------------------------------------------------------
   --  verify (iface.rs:538)
   ----------------------------------------------------------------
   function Verify
     (C         : Cfg.Config_T;
      Artifacts : String;
      If_Show   : access function (N : String) return Run_R)
     return Str_Result
   is
      use Ifm;
      Csr : Cursor := First (C.Interfaces);
   begin
      while Has_Element (Csr) loop
         declare
            Name : constant String := Key (Csr);
            Icfg : constant Cfg.Iface_T := Element (Csr);
            Cur  : constant State_Result := State (Name, If_Show);
         begin
            if Cur.Status /= Replies.Present then
               return (Ok => False, Err => Cur.Err);
            end if;
            declare
               Desired : constant Ap_Vector.Vector :=
                 Desired_Addrs (Icfg);
               D : Apv.Cursor := Apv.First (Desired);
            begin
               while Apv.Has_Element (D) loop
                  declare
                     E : constant Addr_Prefix_T :=
                       Apv.Element (D);
                  begin
                     if not Has_Pair (Cur.St.Addrs,
                                      US.To_String (E.Addr),
                                      E.Prefix)
                     then
                        return Err ("verify iface " & Name
                          & ": address "
                          & US.To_String (E.Addr) & "/"
                          & Img_U8 (E.Prefix) & " missing");
                     end if;
                  end;
                  D := Apv.Next (D);
               end loop;
               if Icfg.Strict then
                  declare
                     A : Apv.Cursor := Apv.First (Cur.St.Addrs);
                  begin
                     while Apv.Has_Element (A) loop
                        declare
                           Addr : constant String :=
                             US.To_String (Apv.Element (A).Addr);
                        begin
                           if not Has_Addr (Desired, Addr) then
                              return Err ("verify iface " & Name
                                & ": unmanaged address " & Addr
                                & " present (strict)");
                           end if;
                        end;
                        A := Apv.Next (A);
                     end loop;
                  end;
               end if;
            end;
            if Icfg.Mtu_Present
              and then (not Cur.St.Mtu_Present
                        or else Cur.St.Mtu /= Icfg.Mtu)
            then
               return Err ("verify iface " & Name
                 & ": mtu "
                 & Opt_U32_Image (Cur.St.Mtu_Present, Cur.St.Mtu)
                 & " != " & Img_U32 (Icfg.Mtu));
            end if;
            if Icfg.Description_Present
              and then (not Cur.St.Desc_Present
                        or else Cur.St.Desc /= Icfg.Description)
            then
               return Err ("verify iface " & Name
                 & ": description mismatch");
            end if;
            if Icfg.Up_Present and then Icfg.Up
              and then not Cur.St.Up
            then
               return Err ("verify iface " & Name
                 & ": link should be up");
            end if;
            if Icfg.Up_Present and then not Icfg.Up
              and then Cur.St.Up
            then
               return Err ("verify iface " & Name
                 & ": link should be down");
            end if;
            if Icfg.Dhcp and then not Cur.St.Autoconf then
               return Err ("verify iface " & Name
                 & ": dhcp autoconf should be armed");
            end if;
            if Icfg.Wireless_Present then
               declare
                  Path : constant String :=
                    Hostname_Artifact_Path (Artifacts, Name);
                  Disk : constant Omnid.Artifact_Read.Result := Omnid.Artifact_Read.Read (Path);
                  Rr   : constant Resolve_Result :=
                    Resolve_Wireless (Icfg.Wireless);
               begin
                  if not Rr.Ok then
                     return (Ok => False, Err => Rr.Err);
                  end if;
                  declare
                     G : constant Str_Result :=
                       Generate_Hostname (Rr.W);
                  begin
                     if not G.Ok then
                        return G;
                     end if;
                     if Disk.State = Omnid.Artifact_Read.Unreadable then
                        return Err ("verify iface " & Name & ": wireless artifact is unreadable");
                     end if;
                     if Disk.Text /= G.Err then
                        return Err ("verify iface " & Name
                          & ": wireless artifact mismatch");
                     end if;
                  end;
                  if Cur.St.Wlan_Present
                    and then not Wlan_Matches
                      (Cur.St.Wlan, Icfg.Wireless)
                  then
                     return Err ("verify iface " & Name
                       & ": wireless state mismatch (nwid "
                       & Dq (US.To_String (Cur.St.Wlan.Nwid)) & "/"
                       & Dq (US.To_String (Icfg.Wireless.Nwid))
                       & " chan "
                       & Opt_U16_Image (Cur.St.Wlan.Chan_Present,
                                        Cur.St.Wlan.Chan) & "/"
                       & Img_U16 (Icfg.Wireless.Chan)
                       & " mode "
                       & Opt_Str_Image (Cur.St.Wlan.Mode_Present,
                                        Cur.St.Wlan.Mode) & "/"
                       & Opt_Str_Image (Icfg.Wireless.Mode_Present,
                                        Icfg.Wireless.Mode)
                       & " hostap "
                       & Bool_Img (Cur.St.Wlan.Hostap) & "/"
                       & Bool_Img (Icfg.Wireless.Hostap) & ")");
                  end if;
               end;
            end if;
         end;
         Csr := Next (Csr);
      end loop;
      return (Ok => True, Err => US.Null_Unbounded_String);
   end Verify;

   ----------------------------------------------------------------
   --  drift (iface.rs:602) — the JSON array, keys SORTED
   ----------------------------------------------------------------
   function Jstr (S : String) return String renames
     Omnid.Jsonx.Jstr;

   function Obj_Error_Iface (Name : String; E : String) return String is
     ("{""error"":" & Jstr (E) & ",""iface"":" & Jstr (Name) & "}");

   function Obj_Iface_Issues (Name : String; Issues : String)
     return String is
     ("{""iface"":" & Jstr (Name) & ",""issues"":" & Issues & "}");

   function Missing_List (V : Ap_Vector.Vector) return String is
      Acc : US.Unbounded_String;
      use Apv;
      C : Cursor := First (V);
      First_El : Boolean := True;
   begin
      --  the missing list is desired-ordered (Vec<&String>)
      while Has_Element (C) loop
         if not First_El then
            US.Append (Acc, ",");
         end if;
         First_El := False;
         US.Append (Acc, Jstr (US.To_String (Element (C).Addr)));
         C := Next (C);
      end loop;
      return "[" & US.To_String (Acc) & "]";
   end Missing_List;

   function Drift
     (C         : Cfg.Config_T;
      Old       : Cfg.Config_T;
      Artifacts : String;
      If_Show   : access function (N : String) return Run_R)
     return String
   is
      use Ifm;
      use Ada.Containers;

      Entries : Cfg.Str_Vector.Vector;

      procedure Push (S : String) is
      begin
         Strv.Append (Entries, S);
      end Push;

      Old_Present : Boolean;
      Old_Icfg    : Cfg.Iface_T;

      --------------------
      --  loop 1 (iface.rs:604): address/mtu/description issues
      --------------------
      procedure Loop_One is
         Csr : Cursor := First (C.Interfaces);
      begin
         while Has_Element (Csr) loop
            declare
               Name : constant String := Key (Csr);
               Icfg : constant Cfg.Iface_T := Element (Csr);
               St   : constant State_Result :=
                 State (Name, If_Show);
            begin
               if St.Status /= Replies.Present then
                  Push (Obj_Error_Iface
                    (Name, US.To_String (St.Err)));
               else
                  declare
                     Desired : constant Ap_Vector.Vector :=
                       Desired_Addrs (Icfg);
                     Missing : Ap_Vector.Vector;
                     D : Apv.Cursor := Apv.First (Desired);
                  begin
                     while Apv.Has_Element (D) loop
                        if not Has_Addr (St.St.Addrs,
                                         US.To_String
                                           (Apv.Element (D).Addr))
                        then
                           Apv.Append (Missing, Apv.Element (D));
                        end if;
                        D := Apv.Next (D);
                     end loop;

                     --  the issues map, keys SORTED (serde_json
                     --  BTreeMap): desc_mismatch,
                     --  missing_addrs, mtu_mismatch
                     declare
                        Parts   : Cfg.Str_Vector.Vector;
                        Has_Any : Boolean := False;
                     begin
                        if Icfg.Description_Present
                          and then (not St.St.Desc_Present
                                    or else St.St.Desc
                                    /= Icfg.Description)
                        then
                           Strv.Append (Parts,
                             """desc_mismatch"":true");
                           Has_Any := True;
                        end if;
                        if Natural (Apv.Length (Missing)) > 0 then
                           Strv.Append (Parts,
                             """missing_addrs"":"
                             & Missing_List (Missing));
                           Has_Any := True;
                        end if;
                        if Icfg.Mtu_Present
                          and then (not St.St.Mtu_Present
                                    or else St.St.Mtu /= Icfg.Mtu)
                        then
                           Strv.Append (Parts,
                             """mtu_mismatch"":true");
                           Has_Any := True;
                        end if;
                        if Has_Any then
                           declare
                              Acc : US.Unbounded_String;
                              P : Strv.Cursor := Strv.First (Parts);
                              First_P : Boolean := True;
                           begin
                              while Strv.Has_Element (P) loop
                                 if not First_P then
                                    US.Append (Acc, ",");
                                 end if;
                                 First_P := False;
                                 US.Append (Acc, Strv.Element (P));
                                 P := Strv.Next (P);
                              end loop;
                              Push (Obj_Iface_Issues
                                (Name, "{"
                                 & US.To_String (Acc) & "}"));
                           end;
                        end if;
                     end;
                  end;
               end if;
            end;
            Csr := Next (Csr);
         end loop;
      end Loop_One;

      --------------------
      --  loop 2 (iface.rs:639): dhcp + wireless issues
      --------------------
      procedure Loop_Two is
         Csr : Cursor := First (C.Interfaces);
      begin
         while Has_Element (Csr) loop
            declare
               Name : constant String := Key (Csr);
               Icfg : constant Cfg.Iface_T := Element (Csr);
               St   : constant State_Result :=
                 State (Name, If_Show);
            begin
               if St.Status /= Replies.Present then
                  Push (Obj_Error_Iface
                    (Name, US.To_String (St.Err)));
               else
                  if Icfg.Dhcp and then not St.St.Autoconf then
                     Push (Obj_Iface_Issues (Name,
                       "{""dhcp"":"
                       & Jstr ("autoconf not armed") & "}"));
                  end if;
                  if Icfg.Wireless_Present then
                     declare
                        Path : constant String :=
                          Hostname_Artifact_Path
                            (Artifacts, Name);
                        Disk : constant Omnid.Artifact_Read.Result := Omnid.Artifact_Read.Read (Path);
                        Rr : constant Resolve_Result :=
                          Resolve_Wireless (Icfg.Wireless);
                        Want : US.Unbounded_String;
                        Want_Ok : Boolean;
                     begin
                        Want_Ok := False;
                        if Rr.Ok then
                           declare
                              G : constant Str_Result :=
                                Generate_Hostname (Rr.W);
                           begin
                              if G.Ok then
                                 Want_Ok := True;
                                 Want := G.Err;
                              end if;
                           end;
                        end if;
                        if not Rr.Ok then
                           Push (Obj_Iface_Issues (Name,
                             "{""wireless"":" & Jstr
                               (US.To_String (Rr.Err)) & "}"));
                        elsif not Want_Ok then
                           Push (Obj_Iface_Issues (Name,
                             "{""wireless"":" & Jstr
                               ("wireless: wpakey unresolved")
                             & "}"));
                        elsif Disk.State = Omnid.Artifact_Read.Unreadable then
                           Push (Obj_Iface_Issues (Name,
                             "{""wireless"":""hostname artifact unreadable""}"));
                        elsif Disk.Text /= Want then
                           Push (Obj_Iface_Issues (Name,
                             "{""wireless"":" & Jstr
                               ("hostname artifact drift") & "}"));
                        elsif St.St.Wlan_Present
                          and then not Wlan_Matches
                            (St.St.Wlan, Icfg.Wireless)
                        then
                           Push (Obj_Iface_Issues (Name,
                             "{""wireless"":" & Jstr
                               ("state mismatch") & "}"));
                        end if;
                     end;
                  else
                     Cfg_Iface (Old, Name, Old_Present, Old_Icfg);
                     if Old_Present
                       and then Old_Icfg.Wireless_Present
                     then
                        declare
                           Path : constant String :=
                             Hostname_Artifact_Path
                               (Artifacts, Name);
                           Disk : constant Omnid.Artifact_Read.Result := Omnid.Artifact_Read.Read (Path);
                        begin
                           if Disk.State = Omnid.Artifact_Read.Unreadable then
                              Push (Obj_Iface_Issues (Name,
                                "{""wireless"":""torn-down artifact unreadable""}"));
                           elsif Disk.Text /= US.Null_Unbounded_String then
                              Push (Obj_Iface_Issues (Name,
                                "{""wireless"":" & Jstr
                                  ("torn-down artifact not empty")
                                & "}"));
                           end if;
                        end;
                     end if;
                  end if;
               end if;
            end;
            Csr := Next (Csr);
         end loop;
      end Loop_Two;

   begin
      Loop_One;
      Loop_Two;
      declare
         Acc : US.Unbounded_String;
         C : Strv.Cursor := Strv.First (Entries);
         First_El : Boolean := True;
      begin
         US.Append (Acc, "[");
         while Strv.Has_Element (C) loop
            if not First_El then
               US.Append (Acc, ",");
            end if;
            First_El := False;
            US.Append (Acc, Strv.Element (C));
            C := Strv.Next (C);
         end loop;
         US.Append (Acc, "]");
         return US.To_String (Acc);
      end;
   end Drift;

end Omnid.Iface;