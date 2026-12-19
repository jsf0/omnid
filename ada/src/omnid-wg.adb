--  Omnid.Wg body — the verbatim transcription of
--  src/adapters/wg.rs (v0.7-v0.9) + model.rs's key/psk resolvers.
with Ada.Directories;
with Ada.Strings.Unbounded;
with Ada.Containers;
with Interfaces;
with Omnid.Cfg;
with Omnid.Jsonx;
with Omnid.Model;
with Omnid.Net;
with Omnid.Sys;
with Omnid.Valid;
with Omnid.Wgcrypt;

package body Omnid.Wg is
   use type Replies.Observation_Kind;

   package Sv    renames Cfg.Str_Vector;
   package Pv    renames Cfg.Wg_Peer_Vector;
   package Wmaps renames Wg_Peer_Maps;
   package Sys   renames Omnid.Sys;

   use type US.Unbounded_String;
   use type Ada.Containers.Count_Type;
   use type Sys.Read_Kind;
   use type Cfg.Str_Vector.Vector;
   use type Interfaces.Unsigned_16;
   use type Interfaces.Unsigned_32;
   use type Interfaces.Unsigned_64;

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   function Err (Msg : String) return Str_Result is
   begin
      return (Ok => False, Err => +Msg);
   end Err;

   ----------------------------------------------------------------
   --  local helpers
   ----------------------------------------------------------------
   function Trim_Ws (S : String) return String is
      First : Positive := S'First;
      Last  : Natural  := S'Last;
      function Ws (C : Character) return Boolean is
        (C = ' ' or else C = ASCII.HT or else C = ASCII.LF
         or else C = ASCII.VT or else C = ASCII.FF
         or else C = ASCII.CR);
   begin
      while First <= Last and then Ws (S (First)) loop
         First := First + 1;
      end loop;
      while Last >= First and then Ws (S (Last)) loop
         Last := Last - 1;
      end loop;
      if First > Last then
         return "";
      end if;
      return S (First .. Last);
   end Trim_Ws;

   function Trim_Start (S : String) return String is
      First : Positive := S'First;
      function Ws (C : Character) return Boolean is
        (C = ' ' or else C = ASCII.HT or else C = ASCII.LF
         or else C = ASCII.VT or else C = ASCII.FF
         or else C = ASCII.CR);
   begin
      while First <= S'Last and then Ws (S (First)) loop
         First := First + 1;
      end loop;
      if First > S'Last then
         return "";
      end if;
      return S (First .. S'Last);
   end Trim_Start;

   function Img (N : Natural) return String is
      S : constant String := Natural'Image (N);
   begin
      if S'Length > 0 and then S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end Img;

   function Img_U64 (N : Interfaces.Unsigned_64) return String is
      S : constant String := Interfaces.Unsigned_64'Image (N);
   begin
      if S'Length > 0 and then S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end Img_U64;

   function Img_U16 (N : Interfaces.Unsigned_16) return String is
      S : constant String := Interfaces.Unsigned_16'Image (N);
   begin
      if S'Length > 0 and then S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end Img_U16;

   function Img_U32 (N : Interfaces.Unsigned_32) return String is
      S : constant String := Interfaces.Unsigned_32'Image (N);
   begin
      if S'Length > 0 and then S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end Img_U32;

   --  Rust {:?} Debug of a &str (corpus domain: printable ASCII
   --  plus the common escapes)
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

   function Starts_With (S : String; P : String) return Boolean is
     (S'Length >= P'Length
      and then S (S'First .. S'First + P'Length - 1) = P);

   function Ends_With (S : String; P : String) return Boolean is
     (S'Length >= P'Length
      and then S (S'Last - P'Length + 1 .. S'Last) = P);

   --  Rust u16/u32 FromStr: optional '+', digits only, no
   --  overflow, non-empty (no '-'; corpus is plain digits)
   function Parse_U16 (S : String; V : out Interfaces.Unsigned_16)
     return Boolean
   is
      First : constant Integer :=
        (if S'Length > 0 and then S (S'First) = '+'
         then S'First + 1 else S'First);
      Acc  : Interfaces.Unsigned_32 := 0;
   begin
      V := 0;
      if First > S'Last then
         return False;
      end if;
      for I in First .. S'Last loop
         if S (I) not in '0' .. '9' then
            return False;
         end if;
         Acc := Acc * 10
           + (Interfaces.Unsigned_32 (Character'Pos (S (I)))
              - Interfaces.Unsigned_32 (Character'Pos ('0')));
         if Acc > 65535 then
            return False;
         end if;
      end loop;
      V := Interfaces.Unsigned_16 (Acc);
      return True;
   end Parse_U16;

   function Parse_U32 (S : String; V : out Interfaces.Unsigned_32)
     return Boolean
   is
      First : constant Integer :=
        (if S'Length > 0 and then S (S'First) = '+'
         then S'First + 1 else S'First);
      Acc  : Interfaces.Unsigned_64 := 0;
   begin
      V := 0;
      if First > S'Last then
         return False;
      end if;
      for I in First .. S'Last loop
         if S (I) not in '0' .. '9' then
            return False;
         end if;
         Acc := Acc * 10
           + (Interfaces.Unsigned_64 (Character'Pos (S (I)))
              - Interfaces.Unsigned_64 (Character'Pos ('0')));
         if Acc > 4294967295 then
            return False;
         end if;
      end loop;
      V := Interfaces.Unsigned_32 (Acc);
      return True;
   end Parse_U32;

   --  insertion sort (few aips): Rust String sort = byte order
   procedure Sort_Aips (V : in out Cfg.Str_Vector.Vector) is
   begin
      for I in 2 .. Natural (Sv.Length (V)) loop
         declare
            Key : constant String := Sv.Element (V, I);
            J   : Integer := I - 1;
         begin
            while J >= 1 and then Sv.Element (V, J) > Key loop
               J := J - 1;
            end loop;
            Sv.Insert (V, J + 1, Key);
            Sv.Delete (V, I + 1);
         end;
      end loop;
   end Sort_Aips;

   --  the 8-char public-key prefix (model-checked keys are 44
   --  chars; a shorter key panics in Rust — out of corpus, the
   --  Ada takes the whole string: kinds-only divergence)
   function Prefix8 (S : String) return String is
   begin
      if S'Length <= 8 then
         return S;
      end if;
      return S (S'First .. S'First + 7);
   end Prefix8;

   Max_Core_Input : constant := Omnid.Valid.Max_Input;

   function Core_Msg (S : String) return String is
      Msg : constant String (1 .. S'Length) := S;
   begin
      return Msg;
   end Core_Msg;

   ----------------------------------------------------------------
   --  the secret-store port (model.rs read_secret_file; local
   --  copy — the third adapter, W4.6 consolidates)
   ----------------------------------------------------------------
   Secrets_Dir : constant String := "/var/omnid/secrets";

   function Is_Alnum (C : Character) return Boolean is
     (C in '0' .. '9' or else C in 'a' .. 'z' or else C in 'A' .. 'Z');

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
      Path_Ok : Boolean;
   begin
      if F'Length <= Max_Core_Input then
         Path_Ok := Omnid.Valid.Valid_Secret_Path (Core_Msg (F));
      else
         Path_Ok := False;
      end if;
      if not Path_Ok then
         declare
            R : Str_Result;
         begin
            Secret_Path_Error (F, R);
            return R;
         end;
      end if;
      declare
         RR : constant Sys.Read_Result := Sys.Read_Regfile_Capped (F, Sys.Secret_Read_Cap);
      begin
         if RR.Kind = Sys.Read_Absent then
            return Err ("secret file " & F
              & " missing (create it with `omnid secret set`)");
         elsif RR.Kind = Sys.Read_Too_Big then
            return Err ("secret file " & F & " too large");
         elsif RR.Kind /= Sys.Read_Ok then
            return Err ("secret file " & F
              & ": read error (" & Sys.Read_Kind'Image (RR.Kind) & ")");
         end if;
         declare
            T : constant String := Trim_Ws (US.To_String (RR.Content));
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

   --  resolve_psk (model.rs): exactly-one-of, file via the store
   function Resolve_Psk (P : Cfg.Wg_Peer_T) return Str_Result is
   begin
      if P.Preshared_Key_Present
        and then not P.Preshared_Key_File_Present
      then
         return (Ok => True, Err => P.Preshared_Key);
      elsif not P.Preshared_Key_Present
        and then P.Preshared_Key_File_Present
      then
         return Read_Secret_File (US.To_String (P.Preshared_Key_File));
      elsif not P.Preshared_Key_Present
        and then not P.Preshared_Key_File_Present
      then
         return (Ok => True, Err => US.Null_Unbounded_String);
      else
         return Err ("peers: exactly one of preshared_key / "
           & "preshared_key_file required");
      end if;
   end Resolve_Psk;

   --  resolve_private_key (model.rs): exactly-one-of
   function Resolve_Private_Key (W : Cfg.Wg_Section_T)
     return Str_Result
   is
   begin
      if W.Private_Key_Present and then not W.Private_Key_File_Present
      then
         return (Ok => True, Err => W.Private_Key);
      elsif not W.Private_Key_Present
        and then W.Private_Key_File_Present
      then
         return Read_Secret_File (US.To_String (W.Private_Key_File));
      else
         return Err ("wireguard: exactly one of private_key / "
           & "private_key_file required");
      end if;
   end Resolve_Private_Key;

   ----------------------------------------------------------------
   --  the endpoint helpers: the DECISION in the PROVED core
   ----------------------------------------------------------------
   function Last_Colon (S : String) return Natural is
   begin
      for I in reverse S'Range loop
         if S (I) = ':' then
            return I;
         end if;
      end loop;
      return 0;
   end Last_Colon;

   --  parse_endpoint (model.rs): the v1 semantics — host is the
   --  ORIGINAL text before the LAST ':'; accept/port from the
   --  PROVED core (the strict L1 grammar)
   function Parse_Endpoint_Ok
     (S    : String;
      Host : out US.Unbounded_String;
      Port : out Interfaces.Unsigned_16) return Boolean
   is
      R : constant Omnid.Model.Endpoint_Result :=
        Omnid.Model.Parse_Endpoint (Core_Msg (S));
      C : constant Natural := Last_Colon (S);
   begin
      Host := US.Null_Unbounded_String;
      Port := 0;
      if not R.Ok or else C = 0 then
         return False;
      end if;
      Host := +S (S'First .. C - 1);
      Port := Interfaces.Unsigned_16 (R.Port);
      return True;
   end Parse_Endpoint_Ok;

   --  endpoint_host_is_ip: parse_ipv4 in the PROVED core
   function Endpoint_Host_Is_Ip (H : String) return Boolean is
   begin
      if H'Length > Max_Core_Input then
         return False;
      end if;
      return Omnid.Net.Parse_Ipv4 (Core_Msg (H)).Ok;
   end Endpoint_Host_Is_Ip;

   ----------------------------------------------------------------
   --  expected_pubkey (wg.rs:216): resolve, then X25519
   ----------------------------------------------------------------
   function Expected_Pubkey (W : Cfg.Wg_Section_T)
     return Str_Result
   is
      Key : constant Str_Result := Resolve_Private_Key (W);
      Pub : String (1 .. 44);
   begin
      if not Key.Ok then
         return Key;
      end if;
      if not Omnid.Wgcrypt.Wg_Public_From_Private
        (US.To_String (Key.Err), Pub)
      then
         return Err ("private key is not valid base64(32)");
      end if;
      return (Ok => True, Err => +Pub);
   end Expected_Pubkey;

   ----------------------------------------------------------------
   --  Debug renderers (Rust {:?} byte-parity)
   ----------------------------------------------------------------
   function Dbg_Opt_U16 (Present : Boolean;
                          V       : Interfaces.Unsigned_16)
     return String is
     ((if Present then "Some(" & Img_U16 (V) & ")" else "None"));

   function Dbg_Opt_U32 (Present : Boolean;
                          V       : Interfaces.Unsigned_32)
     return String is
     ((if Present then "Some(" & Img_U32 (V) & ")" else "None"));

   function Dbg_Opt_Str (Present : Boolean; V : String)
     return String is
     ((if Present then "Some(" & Dq (V) & ")" else "None"));

   function Dbg_Ep (E : Ep_R) return String is
     ((if E.Present
      then "Some((" & Dq (US.To_String (E.Host)) & ", "
        & Img_U16 (E.Port) & "))"
      else "None"));

   function Dbg_Vec (V : Cfg.Str_Vector.Vector) return String is
      Acc : US.Unbounded_String;
   begin
      US.Append (Acc, '[');
      for I in 1 .. Natural (Sv.Length (V)) loop
         if I > 1 then
            US.Append (Acc, ", ");
         end if;
         US.Append (Acc, Dq (Sv.Element (V, I)));
      end loop;
      US.Append (Acc, ']');
      return US.To_String (Acc);
   end Dbg_Vec;

   function Dbg_Peer (Key : String; P : Wg_Peer_State_T)
     return String
   is
   begin
      return Dq (Key) & ": WgPeerState { descr: "
        & Dbg_Opt_Str (P.Descr_Present, US.To_String (P.Descr))
        & ", psk: " & (if P.Psk then "true" else "false")
        & ", pka: " & Dbg_Opt_U32 (P.Pka_Present, P.Pka)
        & ", endpoint: " & Dbg_Ep (P.Endpoint)
        & ", aips: " & Dbg_Vec (P.Aips) & " }";
   end Dbg_Peer;

   function Debug_Image (S : Wg_Iface_State_T) return String is
      Acc : US.Unbounded_String;
   begin
      US.Append (Acc, "WgIfaceState { port: ");
      US.Append (Acc, Dbg_Opt_U16 (S.Port_Present, S.Port));
      US.Append (Acc, ", pubkey: ");
      US.Append (Acc, Dbg_Opt_Str (S.Pubkey_Present,
                                    US.To_String (S.Pubkey)));
      US.Append (Acc, ", peers: {");
      declare
         Cur : Wg_Peer_Maps.Cursor := S.Peers.First;
         First_Peer : Boolean := True;
      begin
         while Wg_Peer_Maps.Has_Element (Cur) loop
            if not First_Peer then
               US.Append (Acc, ", ");
            end if;
            First_Peer := False;
            US.Append (Acc, Dbg_Peer (Wg_Peer_Maps.Key (Cur),
                                       Wg_Peer_Maps.Element (Cur)));
            Wg_Peer_Maps.Next (Cur);
         end loop;
      end;
      US.Append (Acc, "} }");
      return US.To_String (Acc);
   end Debug_Image;

   ----------------------------------------------------------------
   --  parse_wg_output (wg.rs:86)
   ----------------------------------------------------------------
   procedure Parse_One_Detail
     (St  : in out Wg_Iface_State_T;
      Cur : String;
      T   : String)
   is
   begin
      if not St.Peers.Contains (Cur) then
         return;
      end if;
      declare
         P : Wg_Peer_State_T := St.Peers.Element (Cur);
      begin
         if Starts_With (T, "wgdescr: ") then
            P.Descr_Present := True;
            P.Descr := +Trim_Ws
              (T (T'First + 9 .. T'Last));
         elsif T = "wgpsk (present)" then
            P.Psk := True;
         elsif Starts_With (T, "wgpka ") then
            declare
               Last : Natural := T'Last;
               N : Interfaces.Unsigned_32;
            begin
               --  strip ALL trailing " (sec)" (Rust
               --  trim_end_matches: repeated)
               loop
                  exit when Last - T'First + 1 < 6;
                  exit when T (Last - 5 .. Last) /= " (sec)";
                  Last := Last - 6;
               end loop;
               declare
                  V : constant String := T (T'First + 6 .. Last);
               begin
                  if Parse_U32 (Trim_Ws (V), N) then
                     P.Pka_Present := True;
                     P.Pka := N;
                  end if;
               end;
            end;
         elsif Starts_With (T, "wgendpoint ") then
            declare
               V    : constant String := Trim_Ws
                 (T (T'First + 11 .. T'Last));
               Tok1 : US.Unbounded_String := US.Null_Unbounded_String;
               Tok2 : US.Unbounded_String := US.Null_Unbounded_String;
               N    : Interfaces.Unsigned_16;
               Pos  : Integer := V'First;
               Idx  : Natural := 0;
            begin
               --  split_whitespace: first two tokens
               while Pos <= V'Last loop
                  exit when Idx = 2;
                  while Pos <= V'Last
                    and then (V (Pos) = ' ' or else V (Pos) = ASCII.HT)
                  loop
                     Pos := Pos + 1;
                  end loop;
                  exit when Pos > V'Last;
                  declare
                     Start : constant Integer := Pos;
                  begin
                     while Pos <= V'Last
                       and then V (Pos) /= ' '
                       and then V (Pos) /= ASCII.HT
                     loop
                        Pos := Pos + 1;
                     end loop;
                     Idx := Idx + 1;
                     if Idx = 1 then
                        Tok1 := +V (Start .. Pos - 1);
                     else
                        Tok2 := +V (Start .. Pos - 1);
                     end if;
                  end;
               end loop;
               if Idx = 2
                 and then Parse_U16 (US.To_String (Tok2), N)
               then
                  P.Endpoint.Present := True;
                  P.Endpoint.Host := Tok1;
                  P.Endpoint.Port := N;
               end if;
            end;
         elsif Starts_With (T, "wgaip ") then
            Sv.Append (P.Aips, Trim_Ws (T (T'First + 6 .. T'Last)));
         end if;
         --  "tx:", "rx:", "last handshake", "wgendpoint unable
         --  to print": ignored (non-deterministic or unparseable)
         declare
            Cpos : constant Wg_Peer_Maps.Cursor :=
              St.Peers.Find (Cur);
         begin
            St.Peers.Replace_Element (Cpos, P);
         end;
      end;
   end Parse_One_Detail;

   function Parse_Wg_Output (Out_Text : String)
     return Wg_Iface_State_T
   is
      St  : Wg_Iface_State_T;
      Cur : US.Unbounded_String := US.Null_Unbounded_String;
      Cur_Present : Boolean := False;
      Pos : Integer := Out_Text'First;
   begin
      if Out_Text'Length = 0 then
         return St;
      end if;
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
               Line : constant String := Out_Text (Pos .. Endl - 1);
               Core : constant String :=
                 (if Line'Length > 0
                    and then Line (Line'Last) = ASCII.CR
                  then Line (Line'First .. Line'Last - 1)
                  else Line);
            begin
               if Starts_With (Core, ASCII.HT & "" & ASCII.HT & "")
               then
                  --  peer-scoped detail lines (two tabs)
                  if Cur_Present then
                     Parse_One_Detail
                       (St, US.To_String (Cur), Trim_Ws (Core));
                  end if;
               else
                  --  interface-level lines
                  declare
                     T : constant String := Trim_Start (Core);
                  begin
                     if Starts_With (T, "wgport ") then
                        declare
                           N : Interfaces.Unsigned_16;
                        begin
                           if Parse_U16 (Trim_Ws
                               (T (T'First + 7 .. T'Last)), N)
                           then
                              St.Port_Present := True;
                              St.Port := N;
                           end if;
                        end;
                     elsif Starts_With (T, "wgpubkey ") then
                        St.Pubkey_Present := True;
                        St.Pubkey := +Trim_Ws
                          (T (T'First + 9 .. T'Last));
                     elsif Starts_With (T, "wgpeer ") then
                        declare
                           K : constant String := Trim_Ws
                             (T (T'First + 7 .. T'Last));
                        begin
                           if not St.Peers.Contains (K) then
                              St.Peers.Insert
                                (K, Wg_Peer_State_T'(others => <>));
                           end if;
                           Cur := +K;
                           Cur_Present := True;
                        end;
                     end if;
                  end;
               end if;
            end;
            Pos := Endl + 1;
         end;
      end loop;
      --  deterministic aips (sorted; handshake/tx excluded)
      declare
         Cur : Wg_Peer_Maps.Cursor := St.Peers.First;
      begin
         while Wg_Peer_Maps.Has_Element (Cur) loop
            declare
               P : Wg_Peer_State_T :=
                 St.Peers.Element (Wg_Peer_Maps.Key (Cur));
            begin
               Sort_Aips (P.Aips);
               St.Peers.Replace_Element (Cur, P);
            end;
            Wg_Peer_Maps.Next (Cur);
         end loop;
      end;
      return St;
   end Parse_Wg_Output;

   ----------------------------------------------------------------
   --  state (wg.rs:139)
   ----------------------------------------------------------------
   function State
     (Name    : String;
      If_Show : access function (N : String) return Run_R)
     return State_Result
   is
      R : constant Run_R := If_Show (Name);
      Data : constant String := US.To_String (R.Outp);
      E : constant Replies.Evidence := Replies.Inspect (Name, R.Ok, R.Code, Data, US.To_String (R.Err));
   begin
      if Replies.Kind (E) /= Replies.Present then
         return (Status => Replies.Kind (E), St => (others => <>),
                 Err => (if Replies.Kind (E) = Replies.Absent then
                   +("ifconfig " & Name & ": ifconfig: device not found")
                   elsif not R.Ok then R.Rpc elsif R.Code /= 0 then
                   +("ifconfig " & Name & ": " & Trim_Ws (US.To_String (R.Err)))
                   else +("ifconfig " & Name & ": incomplete or mismatched output")));
      end if;
      return (Status => Replies.Present,
              St => Parse_Wg_Output (Data (Replies.Body_First (E) .. Data'Last)),
              Err => US.Null_Unbounded_String);
   end State;

   function State_Line
     (Name    : String;
      If_Show : access function (N : String) return Run_R)
     return Str_Result
   is
      R : constant State_Result := State (Name, If_Show);
   begin
      if R.Status = Replies.Unknown then
         return (Ok => False, Err => R.Err);
      elsif R.Status = Replies.Absent then
         return (Ok => True, Err => +"<missing>");
      end if;
      return (Ok => True, Err => +Debug_Image (R.St));
   end State_Line;

   ----------------------------------------------------------------
   --  validate (wg.rs:226)
   ----------------------------------------------------------------
   function Validate (C : Cfg.Config_T) return Str_Result is
      pragma Unreferenced (C);
   begin
      return (Ok => True, Err => US.Null_Unbounded_String);
   end Validate;

   ----------------------------------------------------------------
   --  write_secret / sweep_secrets (wg.rs:235/244)
   ----------------------------------------------------------------
   --  the Err field carries the PATH on success (the Str_Result
   --  idiom; the atomic-write error propagates like the Rust `?`)
   function Write_Secret
     (Tmp     : String;
      Tag     : String;
      Content : String) return Str_Result
   is
      Path : constant String := Tmp & "/wg-" & Tag & "-"
        & Img_U64 (Sys.Now_Ms);
      W : constant Sys.Op_Status :=
        Sys.Atomic_Write (Path, Content, 8#600#);
   begin
      if not W.Ok then
         return Err (US.To_String (W.Err));
      end if;
      return (Ok => True, Err => +Path);
   end Write_Secret;

   procedure Quiet_Delete (Path : String) is
   begin
      begin
         Ada.Directories.Delete_File (Path);
      exception
         when others => null;
      end;
   end Quiet_Delete;

   procedure Sweep_Secrets (Tmp : String) is
   begin
      if not Ada.Directories.Exists (Tmp) then
         return;
      end if;
      declare
         Search : Ada.Directories.Search_Type;
      begin
         Ada.Directories.Start_Search
           (Search, Tmp, "wg-key-*");
         while Ada.Directories.More_Entries (Search) loop
            declare
               Ent : Ada.Directories.Directory_Entry_Type;
            begin
               Ada.Directories.Get_Next_Entry (Search, Ent);
               Quiet_Delete (Tmp & "/"
                 & Ada.Directories.Simple_Name (Ent));
            end;
         end loop;
         Ada.Directories.End_Search (Search);
      exception
         when others =>
            begin
               Ada.Directories.End_Search (Search);
            exception
               when others => null;
            end;
      end;
      declare
         Search : Ada.Directories.Search_Type;
      begin
         Ada.Directories.Start_Search
           (Search, Tmp, "wg-psk-*");
         while Ada.Directories.More_Entries (Search) loop
            declare
               Ent : Ada.Directories.Directory_Entry_Type;
            begin
               Ada.Directories.Get_Next_Entry (Search, Ent);
               Quiet_Delete (Tmp & "/"
                 & Ada.Directories.Simple_Name (Ent));
            end;
         end loop;
         Ada.Directories.End_Search (Search);
      exception
         when others =>
            begin
               Ada.Directories.End_Search (Search);
            exception
               when others => null;
            end;
      end;
   end Sweep_Secrets;

   ----------------------------------------------------------------
   --  peer_plan / peer_matches / endpoints_match (wg.rs:165-214)
   ----------------------------------------------------------------
   type Peer_Plan_T is record
      PsK_Present   : Boolean := False;
      Psk           : US.Unbounded_String;
      Ep            : Ep_R;
      Aips          : Cfg.Str_Vector.Vector;
      Pka_Present   : Boolean := False;
      Pka           : Interfaces.Unsigned_32 := 0;
      Descr_Present : Boolean := False;
      Descr         : US.Unbounded_String;
   end record;

   type Plan_Result is record
      Ok   : Boolean := False;
      Err  : US.Unbounded_String;
      Plan : Peer_Plan_T;
   end record;

   function Peer_Plan (Peer : Cfg.Wg_Peer_T) return Plan_Result is
      R    : constant Str_Result := Resolve_Psk (Peer);
      Pl   : Peer_Plan_T;
      Aips : Cfg.Str_Vector.Vector;
   begin
      if not R.Ok then
         return (Ok => False, Err => R.Err, Plan => Pl);
      end if;
      for I in 1 .. Natural (Sv.Length (Peer.Allowed_Ips)) loop
         Sv.Append (Aips, Trim_Ws (Sv.Element (Peer.Allowed_Ips, I)));
      end loop;
      Sort_Aips (Aips);
      --  v0.9.0: resolve from the secret store when referenced --
      --  presence-only comparison, but the file must be readable
      --  (fail-closed)
      Pl.PsK_Present := R.Err /= US.Null_Unbounded_String;
      Pl.Psk := R.Err;
      if Peer.Endpoint_Present then
         declare
            Host : US.Unbounded_String;
            Port : Interfaces.Unsigned_16;
         begin
            if not Parse_Endpoint_Ok
              (US.To_String (Peer.Endpoint), Host, Port)
            then
               return (Ok => False,
                       Err => +"bad endpoint " & Dq
                         (US.To_String (Peer.Endpoint)),
                       Plan => Pl);
            end if;
            Pl.Ep.Present := True;
            Pl.Ep.Host := Host;
            Pl.Ep.Port := Port;
         end;
      end if;
      Pl.Aips := Aips;
      Pl.Pka_Present := Peer.Keepalive_Present;
      Pl.Pka := Peer.Keepalive;
      Pl.Descr_Present := Peer.Description_Present;
      Pl.Descr := Peer.Description;
      return (Ok => True, Err => US.Null_Unbounded_String,
              Plan => Pl);
   end Peer_Plan;

   function Endpoints_Match (Live, Want : Ep_R) return Boolean is
   begin
      if not Live.Present and then not Want.Present then
         return True;
      end if;
      if Live.Present and then Want.Present then
         if Endpoint_Host_Is_Ip (US.To_String (Want.Host)) then
            return US.To_String (Live.Host)
              = US.To_String (Want.Host)
              and then Live.Port = Want.Port;
         else
            return Live.Port = Want.Port;   --  hostname: port only
         end if;
      end if;
      return False;
   end Endpoints_Match;

   function Peer_Matches (Live : Wg_Peer_State_T;
                          Want : Peer_Plan_T) return Boolean is
   begin
      return Live.Psk = Want.PsK_Present
        and then Endpoints_Match (Live.Endpoint, Want.Ep)
        and then Live.Aips = Want.Aips
        and then (Live.Pka_Present = Want.Pka_Present
                  and then (if Live.Pka_Present
                            then Live.Pka = Want.Pka))
        and then ((Live.Descr_Present = Want.Descr_Present)
                  and then (if Live.Descr_Present
                            then Live.Descr = Want.Descr));
   end Peer_Matches;
   ----------------------------------------------------------------
   --  apply_one (wg.rs:256)
   ----------------------------------------------------------------
   function Apply_One
     (Name    : String;
      W       : Cfg.Wg_Section_T;
      Old_W   : Cfg.Wg_Section_T;
      Old_Present : Boolean;
      Strict  : Boolean;
      Tmp     : String;
      If_Show : access function (N : String) return Run_R;
      Wg_Key  : access function (Iface : String;
                                  Path  : String) return Run_R;
      Wg_Port : access function (Iface : String;
                                  Port  : Interfaces.Unsigned_16)
                                  return Run_R;
      Wg_Peer_Del : access function (Iface : String;
                                       Peer  : String) return Run_R;
      Wg_Peer_Add : access function (A : Peer_Add_Args)
                                      return Run_R;
      Wg_Peer_Descr : access function (Iface : String;
                                         Peer  : String;
                                         Descr : String)
                                         return Run_R)
     return Str_Result
   is
      Live : constant State_Result := State (Name, If_Show);
   begin
      if Live.Status /= Replies.Present then
         return Err (US.To_String (Live.Err));
      end if;
      Sweep_Secrets (Tmp);

      --  private key: compare the DERIVED public key against the
      --  kernel's; hand wg(8) a 0600 FILE — never argv (audit H1)
      declare
         Want_Pub : constant Str_Result := Expected_Pubkey (W);
      begin
         if not Want_Pub.Ok then
            return Want_Pub;
         end if;
         if (not Live.St.Pubkey_Present)
           or else US.To_String (Live.St.Pubkey)
                    /= US.To_String (Want_Pub.Err)
         then
            if W.Private_Key_Present
              and then not W.Private_Key_File_Present
            then
               declare
                  WS : constant Str_Result :=
                    Write_Secret (Tmp, "key",
                                  US.To_String (W.Private_Key));
                  R   : Run_R;
               begin
                  if not WS.Ok then
                     return WS;
                  end if;
                  declare
                     Path : constant String :=
                       US.To_String (WS.Err);
                  begin
                     R := Wg_Key (Name, Path);
                     Quiet_Delete (Path);   --  even on error
                  end;
                  if not R.Ok then
                     return Err (US.To_String (R.Rpc));
                  end if;
                  if R.Code /= 0 then
                     return Err ("wg set " & Name
                       & " private-key: "
                       & Trim_Ws (US.To_String (R.Err)));
                  end if;
               end;
            elsif not W.Private_Key_Present
              and then W.Private_Key_File_Present
            then
               declare
                  R : constant Run_R :=
                    Wg_Key (Name, US.To_String (W.Private_Key_File));
               begin
                  if not R.Ok then
                     return Err (US.To_String (R.Rpc));
                  end if;
                  if R.Code /= 0 then
                     return Err ("wg set " & Name
                       & " private-key "
                       & US.To_String (W.Private_Key_File)
                       & ": " & Trim_Ws (US.To_String (R.Err)));
                  end if;
               end;
            else
               return Err ("wg " & Name
                 & ": private_key/private_key_file both or "
                 & "neither set");
            end if;
         end if;
         --  self-peer guard (the kernel silently drops a
         --  self-peer; the model check covers only the embedded
         --  form — here the resolved value is available)
         for I in 1 .. Natural (Pv.Length (W.Peers)) loop
            if US.To_String (Pv.Element (W.Peers, I).Public_Key)
              = US.To_String (Want_Pub.Err)
            then
               return Err ("wg " & Name & ": peer public key "
                 & "equals the interface's own public key "
                 & "(self-peer)");
            end if;
         end loop;
      end;

      --  listen port
      if W.Listen_Port_Present then
         if (not Live.St.Port_Present)
           or else Live.St.Port /= W.Listen_Port
         then
            declare
               R : constant Run_R :=
                 Wg_Port (Name, W.Listen_Port);
            begin
               if not R.Ok then
                  return Err (US.To_String (R.Rpc));
               end if;
               if R.Code /= 0 then
                  return Err ("wg set " & Name
                    & " listen-port " & Img_U16 (W.Listen_Port)
                    & ": " & Trim_Ws (US.To_String (R.Err)));
               end if;
            end;
         end if;
      end if;

      --  peers: add missing, replace changed, remove gone
      for I in 1 .. Natural (Pv.Length (W.Peers)) loop
         declare
            Peer : constant Cfg.Wg_Peer_T :=
              Pv.Element (W.Peers, I);
            PR : constant Plan_Result := Peer_Plan (Peer);
         begin
            if not PR.Ok then
               return Err (US.To_String (PR.Err));
            end if;
            --  hostname endpoints re-apply EVERY time (wg(8)
            --  re-resolves; the kernel never does)
            declare
               Hostname_Ep : constant Boolean :=
                 PR.Plan.Ep.Present
                 and then not Endpoint_Host_Is_Ip
                   (US.To_String (PR.Plan.Ep.Host));
               Pub : constant String :=
                 US.To_String (Peer.Public_Key);
               Found : constant Boolean :=
                 Live.St.Peers.Contains (Pub);
               --  wg(8) reports PSK presence, not its value.  Conservatively
               --  reapply every PSK-bearing peer so embedded and file-based
               --  rotations always reach the kernel; Verify still documents
               --  that live secret equality cannot be observed.
               Matched : constant Boolean :=
                 Found and then Peer_Matches
                   (Live.St.Peers.Element (Pub), PR.Plan)
                   and then not PR.Plan.PsK_Present;
            begin
               if Matched and then not Hostname_Ep then
                  null;   --  continue: nothing to do
               else
                  if Found then
                     declare
                        R : constant Run_R :=
                          Wg_Peer_Del (Name, Pub);
                     begin
                        if not R.Ok then
                           return Err (US.To_String (R.Rpc));
                        end if;
                        if R.Code /= 0 then
                           return Err ("wg set " & Name
                             & " peer remove: "
                             & Trim_Ws (US.To_String (R.Err)));
                        end if;
                     end;
                  end if;
                  --  the PSK travels as a FILE PATH (ps(1)
                  --  hygiene, like the key); the file form hands
                  --  wg(8) the PERSISTENT secret path, embedded
                  --  keeps the tmp handoff
                  declare
                     Psk_Path : US.Unbounded_String :=
                       US.Null_Unbounded_String;
                     Psk_File_Present : Boolean := False;
                  begin
                     if Peer.Preshared_Key_Present
                       and then not Peer.Preshared_Key_File_Present
                     then
                        declare
                           WS : constant Str_Result :=
                             Write_Secret (Tmp, "psk",
                                           US.To_String
                                             (Peer.Preshared_Key));
                        begin
                           if not WS.Ok then
                              return WS;
                           end if;
                           Psk_Path := WS.Err;
                        end;
                        Psk_File_Present := True;
                     elsif Peer.Preshared_Key_Present
                       and then Peer.Preshared_Key_File_Present
                     then
                        return Err ("wg " & Name & ": peer "
                          & Prefix8 (Pub)
                          & " psk fields both set");
                     elsif not Peer.Preshared_Key_Present
                       and then Peer.Preshared_Key_File_Present
                     then
                        Psk_Path := Peer.Preshared_Key_File;
                     end if;
                     declare
                        Args : Peer_Add_Args;
                        R : Run_R;
                     begin
                        Args.Name := +Name;
                        Args.Peer := +Pub;
                        Args.Psk_Present :=
                          Psk_Path /= US.Null_Unbounded_String;
                        Args.Psk_Path := Psk_Path;
                        Args.Ep := PR.Plan.Ep;
                        Args.Aips := PR.Plan.Aips;
                        Args.Pka_Present := PR.Plan.Pka_Present;
                        Args.Pka := PR.Plan.Pka;
                        R := Wg_Peer_Add (Args);
                        if Psk_File_Present then
                           Quiet_Delete
                             (US.To_String (Psk_Path));
                        end if;
                        if not R.Ok then
                           return Err (US.To_String (R.Rpc));
                        end if;
                        if R.Code /= 0 then
                           return Err ("wg set " & Name
                             & " peer " & Prefix8 (Pub)
                             & ": "
                             & Trim_Ws (US.To_String (R.Err)));
                        end if;
                     end;
                  end;
                  --  the description: OpenBSD ifconfig wgdescr
                  --  extension (not a secret)
                  if Peer.Description_Present then
                     declare
                        R : constant Run_R :=
                          Wg_Peer_Descr
                            (Name, Pub,
                             US.To_String (Peer.Description));
                     begin
                        if not R.Ok then
                           return Err (US.To_String (R.Rpc));
                        end if;
                        if R.Code /= 0 then
                           return Err ("ifconfig " & Name
                             & ": wgdescr: "
                             & Trim_Ws (US.To_String (R.Err)));
                        end if;
                     end;
                  end if;
               end if;
            end;
         end;
      end loop;

      --  removal loop (managed-subset): live peers not in the
      --  desired config go only if strict or previously managed
      declare
         Cur : Wg_Peer_Maps.Cursor := Live.St.Peers.First;
      begin
         while Wg_Peer_Maps.Has_Element (Cur) loop
            declare
               Pub : constant String := Wg_Peer_Maps.Key (Cur);
               In_Config : Boolean := False;
               Was_Managed : Boolean := False;
            begin
               for I in 1 .. Natural (Pv.Length (W.Peers)) loop
                  if US.To_String
                    (Pv.Element (W.Peers, I).Public_Key) = Pub
                  then
                     In_Config := True;
                  end if;
               end loop;
               if not In_Config and then Old_Present then
                  for I in 1 .. Natural (Pv.Length (Old_W.Peers)) loop
                     if US.To_String
                       (Pv.Element (Old_W.Peers, I).Public_Key) = Pub
                     then
                        Was_Managed := True;
                     end if;
                  end loop;
               end if;
               if not In_Config and then (Strict or Was_Managed) then
                  declare
                     R : constant Run_R := Wg_Peer_Del (Name, Pub);
                  begin
                     if not R.Ok then
                        return Err (US.To_String (R.Rpc));
                     end if;
                     if R.Code /= 0 then
                        return Err ("wg set " & Name
                          & " peer remove: "
                          & Trim_Ws (US.To_String (R.Err)));
                     end if;
                  end;
               end if;
            end;
            Wg_Peer_Maps.Next (Cur);
         end loop;
      end;

      return (Ok => True, Err => US.Null_Unbounded_String);
   end Apply_One;

   ----------------------------------------------------------------
   --  apply (wg.rs:390)
   ----------------------------------------------------------------
   function Apply
     (C            : Cfg.Config_T;
      Old          : Cfg.Config_T;
      Tmp          : String;
      If_Show      : access function (N : String) return Run_R;
      Wg_Key       : access function (Iface : String;
                                       Path  : String) return Run_R;
      Wg_Port      : access function (Iface : String;
                                       Port  : Interfaces.Unsigned_16)
                                       return Run_R;
      Wg_Peer_Del  : access function (Iface : String;
                                        Peer  : String) return Run_R;
      Wg_Peer_Add  : access function (A : Peer_Add_Args)
                                       return Run_R;
      Wg_Peer_Descr : access function (Iface : String;
                                         Peer  : String;
                                         Descr : String)
                                         return Run_R)
     return Str_Result
   is
      use Cfg.Wg_Maps;
      Cur : Cursor := C.Wireguard.First;
   begin
      while Has_Element (Cur) loop
         declare
            Name : constant String := Key (Cur);
            Old_Present : constant Boolean :=
              Old.Wireguard.Contains (Name);
            R : constant Str_Result :=
              Apply_One
                (Name, Element (Cur),
                 (if Old_Present
                  then Old.Wireguard.Element (Name)
                  else Cfg.Wg_Section_T'(others => <>)),
                 Old_Present,
                 Element (Cur).Strict, Tmp,
                 If_Show, Wg_Key, Wg_Port,
                 Wg_Peer_Del, Wg_Peer_Add, Wg_Peer_Descr);
         begin
            if not R.Ok then
               return R;
            end if;
         end;
         Next (Cur);
      end loop;
      --  interfaces leaving the config: remove the peers the old
      --  config managed, if the interface still exists
      declare
         Ocur : Cursor := Old.Wireguard.First;
      begin
         while Has_Element (Ocur) loop
            declare
               Name : constant String := Key (Ocur);
            begin
               if not C.Wireguard.Contains (Name) then
                  declare
                     R : constant State_Result :=
                       State (Name, If_Show);
                  begin
                     if R.Status = Replies.Unknown then
                        return (Ok => False, Err => R.Err);
                     elsif R.Status = Replies.Present then
                        for I in 1 .. Natural
                          (Pv.Length (Element (Ocur).Peers))
                        loop
                           declare
                              Pub : constant String :=
                                US.To_String
                                  (Pv.Element
                                     (Element (Ocur).Peers, I)
                                   .Public_Key);
                           begin
                              if R.St.Peers.Contains (Pub) then
                                 declare
                                    D : constant Run_R :=
                                      Wg_Peer_Del (Name, Pub);
                                 begin
                                    if not D.Ok then
                                       return Err
                                         (US.To_String (D.Rpc));
                                    end if;
                                    if D.Code /= 0 then
                                       return Err
                                         ("wg set " & Name
                                          & " peer remove: "
                                          & Trim_Ws
                                            (US.To_String
                                               (D.Err)));
                                    end if;
                                 end;
                              end if;
                           end;
                        end loop;
                     end if;
                  end;
               end if;
            end;
            Next (Ocur);
         end loop;
      end;
      return (Ok => True, Err => US.Null_Unbounded_String);
   end Apply;

   ----------------------------------------------------------------
   --  verify (wg.rs:416)
   ----------------------------------------------------------------
   function Verify
     (C       : Cfg.Config_T;
      If_Show : access function (N : String) return Run_R)
     return Str_Result
   is
      use Cfg.Wg_Maps;
      Cur : Cursor := C.Wireguard.First;
   begin
      while Has_Element (Cur) loop
         declare
            Name : constant String := Key (Cur);
            W    : constant Cfg.Wg_Section_T := Element (Cur);
            Live : constant State_Result := State (Name, If_Show);
            Want_Pub : Str_Result;
         begin
            if Live.Status /= Replies.Present then
               return Err (US.To_String (Live.Err));
            end if;
            Want_Pub := Expected_Pubkey (W);
            if not Want_Pub.Ok then
               return Want_Pub;
            end if;
            if (not Live.St.Pubkey_Present)
              or else US.To_String (Live.St.Pubkey)
                       /= US.To_String (Want_Pub.Err)
            then
               return Err ("verify wg " & Name
                 & ": public key does not match configured "
                 & "private key");
            end if;
            if W.Listen_Port_Present then
               if (not Live.St.Port_Present)
                 or else Live.St.Port /= W.Listen_Port
               then
                  return Err ("verify wg " & Name
                    & ": listen port "
                    & Dbg_Opt_U16 (Live.St.Port_Present,
                                   Live.St.Port)
                    & " != " & Img_U16 (W.Listen_Port));
               end if;
            end if;
            for I in 1 .. Natural (Pv.Length (W.Peers)) loop
               declare
                  Peer : constant Cfg.Wg_Peer_T :=
                    Pv.Element (W.Peers, I);
                  Pub : constant String :=
                    US.To_String (Peer.Public_Key);
                  PR : constant Plan_Result := Peer_Plan (Peer);
               begin
                  if not PR.Ok then
                     return Err (US.To_String (PR.Err));
                  end if;
                  if not Live.St.Peers.Contains (Pub) then
                     return Err ("verify wg " & Name & ": peer "
                       & Prefix8 (Pub) & " missing");
                  end if;
                  declare
                     Cur2 : constant Wg_Peer_State_T :=
                       Live.St.Peers.Element (Pub);
                  begin
                     if not Peer_Matches (Cur2, PR.Plan) then
                        return Err ("verify wg " & Name
                          & ": peer " & Prefix8 (Pub)
                          & " params mismatch (psk "
                          & (if Cur2.Psk then "true" else "false")
                          & "/" & (if PR.Plan.PsK_Present
                                   then "true" else "false")
                          & " endpoint "
                          & Dbg_Ep (Cur2.Endpoint)
                          & "/" & Dbg_Ep (PR.Plan.Ep)
                          & " aips "
                          & Dbg_Vec (Cur2.Aips)
                          & "/" & Dbg_Vec (PR.Plan.Aips)
                          & " pka "
                          & Dbg_Opt_U32 (Cur2.Pka_Present,
                                         Cur2.Pka)
                          & "/" & Dbg_Opt_U32 (PR.Plan.Pka_Present,
                                               PR.Plan.Pka)
                          & " descr "
                          & Dbg_Opt_Str (Cur2.Descr_Present,
                                         US.To_String
                                           (Cur2.Descr))
                          & "/" & Dbg_Opt_Str
                            (PR.Plan.Descr_Present,
                             US.To_String (PR.Plan.Descr))
                          & ")");
                     end if;
                  end;
               end;
            end loop;
            if W.Strict then
               declare
                  Pcur : Wg_Peer_Maps.Cursor :=
                    Live.St.Peers.First;
               begin
                  while Wg_Peer_Maps.Has_Element (Pcur) loop
                     declare
                        Pub : constant String :=
                          Wg_Peer_Maps.Key (Pcur);
                        In_Config : Boolean := False;
                     begin
                        for I in 1 .. Natural
                          (Pv.Length (W.Peers))
                        loop
                           if US.To_String
                             (Pv.Element (W.Peers, I).Public_Key)
                             = Pub
                           then
                              In_Config := True;
                           end if;
                        end loop;
                        if not In_Config then
                           return Err ("verify wg " & Name
                             & ": unmanaged peer "
                             & Prefix8 (Pub)
                             & " present (strict)");
                        end if;
                     end;
                     Wg_Peer_Maps.Next (Pcur);
                  end loop;
               end;
            end if;
         end;
         Next (Cur);
      end loop;
      return (Ok => True, Err => US.Null_Unbounded_String);
   end Verify;

   ----------------------------------------------------------------
   --  drift (wg.rs:467)
   ----------------------------------------------------------------
   function Drift
     (C       : Cfg.Config_T;
      Old     : Cfg.Config_T;
      If_Show : access function (N : String) return Run_R)
     return String
   is
      pragma Unreferenced (Old);
      use Cfg.Wg_Maps;
      Acc   : US.Unbounded_String;
      Count : Natural := 0;

      procedure Emit (Text : String) is
      begin
         if Count > 0 then
            US.Append (Acc, ",");
         end if;
         US.Append (Acc, Text);
         Count := Count + 1;
      end Emit;

      function Jarr (V : Cfg.Str_Vector.Vector) return String is
         A : US.Unbounded_String;
      begin
         US.Append (A, '[');
         for I in 1 .. Natural (Sv.Length (V)) loop
            if I > 1 then
               US.Append (A, ", ");
            end if;
            US.Append (A, Omnid.Jsonx.Jstr (Sv.Element (V, I)));
         end loop;
         US.Append (A, ']');
         return US.To_String (A);
      end Jarr;

   begin
      declare
         Cur : Cursor := C.Wireguard.First;
      begin
         while Has_Element (Cur) loop
            declare
               Name : constant String := Key (Cur);
               W    : constant Cfg.Wg_Section_T := Element (Cur);
               Want_Pub : constant Str_Result :=
                 Expected_Pubkey (W);
               Live : constant State_Result :=
                 State (Name, If_Show);
            begin
               if Live.Status /= Replies.Present then
                  Emit ("{"
                    & Omnid.Jsonx.Jstr ("error") & ":"
                    & Omnid.Jsonx.Jstr (US.To_String (Live.Err))
                    & "," & Omnid.Jsonx.Jstr ("iface") & ":"
                    & Omnid.Jsonx.Jstr (Name) & "}");
               else
                  declare
                     Key_Mismatch : Boolean := False;
                     Port_Mismatch : Boolean := False;
                     Missing : Cfg.Str_Vector.Vector;
                     Changed : Cfg.Str_Vector.Vector;
                     Extra   : Cfg.Str_Vector.Vector;
                     Iss : US.Unbounded_String;
                     Niss : Natural := 0;

                     procedure Add_Issue (K : String; V : String) is
                     begin
                        if Niss > 0 then
                           US.Append (Iss, ",");
                        end if;
                        US.Append (Iss, Omnid.Jsonx.Jstr (K)
                          & ":" & V);
                        Niss := Niss + 1;
                     end Add_Issue;

                  begin
                     if not (Want_Pub.Ok
                             and then Live.St.Pubkey_Present
                             and then US.To_String
                                        (Live.St.Pubkey)
                               = US.To_String (Want_Pub.Err))
                     then
                        Key_Mismatch := True;
                     end if;
                     if W.Listen_Port_Present then
                        if (not Live.St.Port_Present)
                          or else Live.St.Port /= W.Listen_Port
                        then
                           Port_Mismatch := True;
                        end if;
                     end if;
                     for I in 1 .. Natural (Pv.Length (W.Peers)) loop
                        declare
                           Peer : constant Cfg.Wg_Peer_T :=
                             Pv.Element (W.Peers, I);
                           Pub : constant String :=
                             US.To_String (Peer.Public_Key);
                        begin
                           if not Live.St.Peers.Contains (Pub) then
                              Sv.Append (Missing, Prefix8 (Pub));
                           else
                              declare
                                 PR : constant Plan_Result :=
                                   Peer_Plan (Peer);
                              begin
                                 if PR.Ok
                                   and then not Peer_Matches
                                     (Live.St.Peers.Element (Pub),
                                      PR.Plan)
                                 then
                                    Sv.Append (Changed,
                                               Prefix8 (Pub));
                                 end if;
                              end;
                           end if;
                        end;
                     end loop;
                     if W.Strict then
                        declare
                           Pcur : Wg_Peer_Maps.Cursor :=
                             Live.St.Peers.First;
                        begin
                           while Wg_Peer_Maps.Has_Element (Pcur) loop
                              declare
                                 Pub : constant String :=
                                   Wg_Peer_Maps.Key (Pcur);
                                 In_Config : Boolean := False;
                              begin
                                 for I in 1 .. Natural
                                   (Pv.Length (W.Peers))
                                 loop
                                    if US.To_String
                                      (Pv.Element (W.Peers, I)
                                       .Public_Key) = Pub
                                    then
                                       In_Config := True;
                                    end if;
                                 end loop;
                                 if not In_Config then
                                    Sv.Append (Extra,
                                               Prefix8 (Pub));
                                 end if;
                              end;
                              Wg_Peer_Maps.Next (Pcur);
                           end loop;
                        end;
                     end if;
                     --  the issues object: serde_json Map =
                     --  BTreeMap -> ALPHABETICAL keys
                     if not Sv.Is_Empty (Changed) then
                        Add_Issue ("changed_peers", Jarr (Changed));
                     end if;
                     if Key_Mismatch then
                        Add_Issue ("key_mismatch", "true");
                     end if;
                     if not Sv.Is_Empty (Missing) then
                        Add_Issue ("missing_peers", Jarr (Missing));
                     end if;
                     if Port_Mismatch then
                        Add_Issue ("port_mismatch", "true");
                     end if;
                     if not Sv.Is_Empty (Extra) then
                        Add_Issue ("unmanaged_peers", Jarr (Extra));
                     end if;
                     if Niss > 0 then
                        Emit ("{"
                          & Omnid.Jsonx.Jstr ("iface") & ":"
                          & Omnid.Jsonx.Jstr (Name) & ","
                          & Omnid.Jsonx.Jstr ("issues") & ":{"
                          & US.To_String (Iss) & "}}");
                     end if;
                  end;
               end if;
            end;
            Next (Cur);
         end loop;
      end;
      return "[" & US.To_String (Acc) & "]";
   end Drift;
end Omnid.Wg;
