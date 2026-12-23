with Omnid.Checked_Config;
with Omnid.Boundary.Fields;
--  Omnid.Store body — the store.rs transcription.  See the spec
--  header for the on-disk format compatibility requirement.
with Ada.Containers;
with Ada.Environment_Variables;
with Ada.Exceptions;
with Ada.Directories;
with Ada.Strings;
with Ada.Strings.Fixed;
with Ada.Strings.Unbounded;
with Interfaces;
with Interfaces.C;
with Omnid.Csys;
with Omnid.Sys;
with Omnid.Boundary.Restore;
with Omnid.Boundary.Public_Values;
with Omnid.Boundary.Ifconfig;

package body Omnid.Store is
   package BF renames Omnid.Boundary.Fields;

   package IC   renames Interfaces.C;
   package SF   renames Ada.Strings.Fixed;
   package Sys  renames Omnid.Sys;
   package Csys renames Omnid.Csys;

   function "+" (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;
   function U (S : US.Unbounded_String) return String
     renames US.To_String;

   use type IC.int;
   use type IC.unsigned;
   use type IC.unsigned_long_long;
   use type Interfaces.Unsigned_64;
   use type Ada.Containers.Count_Type;
   use type Sys.Read_Kind;
   use type Csys.Open_Flags_T;

   ----------------------------------------------------------------
   --  layout (store.rs:71-119)
   ----------------------------------------------------------------

   function Join (Root, Sub : String) return String is
   begin
      if Root'Length = 0 then
         return Sub;
      end if;
      if Root (Root'Last) = '/' then
         return Root & Sub;
      end if;
      return Root & "/" & Sub;
   end Join;

   function New_Store return Store_T is
   begin
      return At_Root ("/");
   end New_Store;

   function At_Root (Root : String) return Store_T is
      Etc : constant String := Join (Root, "etc/omnid");
      Var : constant String := Join (Root, "var/omnid");
   begin
      return Store_T'
        (Conf         => +Join (Etc, "omnid.conf"),
         Candidate    => +Join (Etc, "omnid.conf.candidate"),
         Committed    => +Join (Var, "committed.conf"),
         Hist_Dir     => +Join (Var, "history"),
         Artifacts    => +Join (Var, "artifacts"),
         Pending_Path => +Join (Var, "pending.json"),
         State_Path   => +Join (Var, "state.json"),
         Wal          => +Join (Var, "wal"),
         Tmp          => +Join (Var, "tmp"),
         Sock         => +Join (Var, "sock"),
         Lock         => +Join (Var, "lock"),
         Secrets      => +Join (Var, "secrets"),
         Quarantine   => +Join (Var, "quarantine"));
   end At_Root;

   --  Path::parent(): everything before the last component
   function Parent_Of (Path : String) return String is
      use Ada.Strings;
      Slash : constant Natural :=
        SF.Index (Path, "/", Going => Backward);
   begin
      if Slash = 0 then
         return "";
      end if;
      if Slash = Path'First then
         return "/";
      end if;
      return Path (Path'First .. Slash - 1);
   end Parent_Of;

   function Leaf_Of (Path : String) return String is
      use Ada.Strings;
      Slash : constant Natural :=
        SF.Index (Path, "/", Going => Backward);
   begin
      if Slash = 0 then
         return Path;
      elsif Slash = Path'Last then
         return "";
      end if;
      return Path (Slash + 1 .. Path'Last);
   end Leaf_Of;

   procedure Mk_Dir_All (Path : String) is
   begin
      begin
         Ada.Directories.Create_Path (Path);
      exception
         when others => null;   --  let _ = create_dir_all
      end;
   end Mk_Dir_All;

   procedure Chmod_Quiet (Path : String; Mode : Integer) is
   begin
      if Csys.C_Chmod (IC.To_C (Path), IC.int (Mode)) < 0 then
         null;   --  best effort and idempotent
      end if;
   end Chmod_Quiet;

   procedure Ensure (S : Store_T) is
   begin
      Mk_Dir_All (Parent_Of (U (S.Conf)));   --  /etc/omnid
      Mk_Dir_All (U (S.Hist_Dir));
      Mk_Dir_All (U (S.Artifacts));
      Mk_Dir_All (U (S.Tmp));
      Mk_Dir_All (U (S.Wal));
      Mk_Dir_All (U (S.Quarantine));
      Mk_Dir_All (U (S.Secrets));
      --  audit v0.9.1 I-4: 0750 for the listing-sensitive dirs
      --  (local users must not LIST interface/peer names), 0700
      --  for the secret store
      Chmod_Quiet (Parent_Of (U (S.Conf)), 8#750#);
      Chmod_Quiet (Parent_Of (U (S.Secrets)), 8#750#);
      Chmod_Quiet (U (S.Artifacts), 8#750#);
      Chmod_Quiet (U (S.Secrets), 8#700#);
   end Ensure;

   function Secret_Path (S : Store_T; Name : String) return Path_Result is
      D : constant BF.Admission := BF.Admit (BF.Secret_Name, Name);
   begin
      if not BF.Accepted (D) then return (False, US.Null_Unbounded_String); end if;
      return (True, +Join (U (S.Secrets), BF.Bytes (D)));
   end Secret_Path;

   ----------------------------------------------------------------
   --  reads/writes over the W4.1 sys layer (store.rs:131-172)
   ----------------------------------------------------------------

   function Read_Candidate (S : Store_T) return Sys.Read_Result is
   begin
      return Sys.Read_Regfile_Capped (U (S.Candidate), Sys.Config_Read_Cap);
   end Read_Candidate;

   function Read_Committed (S : Store_T) return Sys.Read_Result is
   begin
      return Sys.Read_Regfile_Capped (U (S.Committed), Sys.Config_Read_Cap);
   end Read_Committed;

   function Write_Committed
     (S : Store_T; Text : String) return Sys.Op_Status
   is
   begin
      return Sys.Atomic_Write (U (S.Committed), Text, 8#600#);
   end Write_Committed;

   function Publish
     (S : Store_T; Text : String) return Sys.Op_Status
   is
   begin
      return Sys.Atomic_Write (U (S.Conf), Text, 8#600#);
   end Publish;

   function Migrate (S : Store_T) return Boolean is
      use type Sys.Read_Kind;
   begin
      --  Only genuine absence enters migration. Never turn a failed stat/read
      --  or a readable but invalid legacy file into an authoritative baseline.
      if Read_Committed (S).Kind /= Sys.Read_Absent then return False; end if;
      declare R : constant Sys.Read_Result := Sys.Read_Regfile_Capped (U (S.Conf), Sys.Config_Read_Cap); begin
         if R.Kind /= Sys.Read_Ok or else US.Length (R.Content) = 0 then return False; end if;
         declare A : constant Checked_Config.Admission := Checked_Config.Decode (U (R.Content)); begin
            return Checked_Config.Accepted (A) and then Write_Committed
              (S, Checked_Config.Bytes (Checked_Config.Value (A))).Ok;
         end;
      end;
   end Migrate;

   function Write_Candidate
     (S : Store_T; Text : String) return Sys.Op_Status
   is
   begin
      return Sys.Atomic_Write (U (S.Candidate), Text, 8#600#);
   end Write_Candidate;

   ----------------------------------------------------------------
   --  JSON: the serde_json::to_string_pretty byte format.  The
   --  serializer emits exactly what the RUNNING Rust daemon reads
   --  and writes; the parser accepts what serde_json accepts.
   ----------------------------------------------------------------

   function Json_Escape (S : String) return String is
      Acc : US.Unbounded_String;
      Hex : constant String := "0123456789abcdef";
   begin
      for I in S'Range loop
         declare
            C : constant Character := S (I);
            B : constant Natural := Character'Pos (C);
         begin
            case C is
               when '"' =>
                  US.Append (Acc, "\""");
               when '\' =>
                  US.Append (Acc, "\");
               when ASCII.LF =>
                  US.Append (Acc, "\n");
               when ASCII.CR =>
                  US.Append (Acc, "\r");
               when ASCII.HT =>
                  US.Append (Acc, "\t");
               when ASCII.BS =>
                  US.Append (Acc, "\b");
               when ASCII.FF =>
                  US.Append (Acc, "\f");
               when others =>
                  if B < 16#20# then
                     US.Append (Acc, "\u00");
                     US.Append (Acc, Hex (B / 16 + 1));
                     US.Append (Acc, Hex (B mod 16 + 1));
                  else
                     US.Append (Acc, (1 => C));
                  end if;
            end case;
         end;
      end loop;
      return U (Acc);
   end Json_Escape;

   function Q (S : String) return String is
     ('"' & Json_Escape (S) & '"');

   function U64_Img (N : Interfaces.Unsigned_64) return String is
      S : constant String := Interfaces.Unsigned_64'Image (N);
   begin
      if S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end U64_Img;

   function Pretty_Hist (V : Hist_Vector) return String is
      Acc : US.Unbounded_String;
   begin
      if V.Length = 0 then
         return "[]";
      end if;
      US.Append (Acc, "[" & ASCII.LF);
      for I in 1 .. Natural (V.Length) loop
         declare
            E : constant Hist_Entry_T := V.Element (I);
         begin
            if I > 1 then
               US.Append (Acc, "," & ASCII.LF);
            end if;
            US.Append (Acc, "  {" & ASCII.LF);
            US.Append (Acc, "    ""seq"": " & U64_Img (E.Seq)
                       & "," & ASCII.LF);
            US.Append (Acc, "    ""ts"": " & U64_Img (E.Ts)
                       & "," & ASCII.LF);
            US.Append (Acc, "    ""txn_id"": " & Q (U (E.Txn_Id))
                       & "," & ASCII.LF);
            US.Append (Acc, "    ""comment"": " & Q (U (E.Comment))
                       & "," & ASCII.LF);
            US.Append (Acc, "    ""file"": " & Q (U (E.File))
                       & "," & ASCII.LF);
            US.Append (Acc, "    ""sha256"": " & Q (U (E.Sha256))
                       & ASCII.LF);
            US.Append (Acc, "  }");
         end;
      end loop;
      US.Append (Acc, ASCII.LF & "]");
      return U (Acc);
   end Pretty_Hist;

   function Pretty_Pending (P : Pending_T) return String is
   begin
      return "{" & ASCII.LF
        & "  ""txn_id"": " & Q (U (P.Txn_Id)) & "," & ASCII.LF
        & "  ""deadline"": " & U64_Img (P.Deadline) & ","
        & ASCII.LF
        & "  ""prev_state_hash"": " & Q (U (P.Prev_State_Hash))
        & "," & ASCII.LF
        & "  ""prev_blob"": " & Q (U (P.Prev_Blob)) & ","
        & ASCII.LF
        & "  ""ts"": " & U64_Img (P.Ts) & ASCII.LF
        & "}";
   end Pretty_Pending;

   function Pretty_Str_Vec (V : String_Vector) return String is
      Acc : US.Unbounded_String;
   begin
      if V.Length = 0 then
         return "[]";
      end if;
      US.Append (Acc, "[" & ASCII.LF);
      for I in 1 .. Natural (V.Length) loop
         if I > 1 then
            US.Append (Acc, "," & ASCII.LF);
         end if;
         US.Append (Acc, "    " & Q (V.Element (I)));
      end loop;
      US.Append (Acc, ASCII.LF & "  ]");
      return U (Acc);
   end Pretty_Str_Vec;

   function Pretty_State (St : State_File_T) return String is
   begin
      return "{" & ASCII.LF
        & "  ""txn_id"": " & Q (U (St.Txn_Id)) & "," & ASCII.LF
        & "  ""state_hash"": " & Q (U (St.State_Hash)) & ","
        & ASCII.LF
        & "  ""blob_sha"": " & Q (U (St.Blob_Sha)) & "," & ASCII.LF
        & "  ""ts"": " & U64_Img (St.Ts) & "," & ASCII.LF
        & "  ""universe_ifaces"": "
        & Pretty_Str_Vec (St.Universe_Ifaces) & "," & ASCII.LF
        & "  ""universe_prefixes"": "
        & Pretty_Str_Vec (St.Universe_Prefixes) & "," & ASCII.LF
        & "  ""universe_wg"": "
        & Pretty_Str_Vec (St.Universe_Wg) & ASCII.LF
        & "}";
   end Pretty_State;

   ----------------------------------------------------------------

   --  Shift helper (Cp >> N) for the UTF-8 encoder
   function Shift (V : Natural; Bits : Natural) return Natural is
      R : Natural := V;
   begin
      for I in 1 .. Bits loop
         R := R / 2;
      end loop;
      return R;
   end Shift;


   --  UTF-8 append (for \u escapes)
   ----------------------------------------------------------------

   procedure Append_Utf8 (Acc : in out US.Unbounded_String; Cp : Natural)
   is
      B : String (1 .. 4);
   begin
      if Cp < 16#80# then
         US.Append (Acc, (1 => Character'Val (Cp)));
      elsif Cp < 16#800# then
         B (1) := Character'Val (16#C0# + Shift (Cp, 6));
         B (2) := Character'Val (16#80# + (Cp mod 64));
         US.Append (Acc, B (1 .. 2));
      elsif Cp < 16#10000# then
         B (1) := Character'Val (16#E0# + Shift (Cp, 12));
         B (2) := Character'Val (16#80# + (Shift (Cp, 6) mod 64));
         B (3) := Character'Val (16#80# + (Cp mod 64));
         US.Append (Acc, B (1 .. 3));
      elsif Cp <= 16#10FFFF# then
         B (1) := Character'Val (16#F0# + Shift (Cp, 18));
         B (2) := Character'Val (16#80# + (Shift (Cp, 12) mod 64));
         B (3) := Character'Val (16#80# + (Shift (Cp, 6) mod 64));
         B (4) := Character'Val (16#80# + (Cp mod 64));
         US.Append (Acc, B (1 .. 4));
      end if;
   end Append_Utf8;



   ----------------------------------------------------------------
   --  the JSON scanner (a cursor over 1-based text; strict JSON,
   --  serde_json semantics: unknown fields skipped, duplicate
   --  keys rejected, trailing garbage rejected, strict numbers)
   ----------------------------------------------------------------

   procedure Skip_Ws (T : String; P : in out Natural) is
   begin
      while P <= T'Last
        and then (T (P) = ' ' or else T (P) = ASCII.HT
                  or else T (P) = ASCII.LF or else T (P) = ASCII.CR)
      loop
         P := P + 1;
      end loop;
   end Skip_Ws;

   function Hex_Val (C : Character) return Integer is
   begin
      case C is
         when '0' .. '9' =>
            return Character'Pos (C) - Character'Pos ('0');
         when 'a' .. 'f' =>
            return Character'Pos (C) - Character'Pos ('a') + 10;
         when 'A' .. 'F' =>
            return Character'Pos (C) - Character'Pos ('A') + 10;
         when others =>
            return -1;
      end case;
   end Hex_Val;

   --  parse a JSON string (with the full \u escape set); the
   --  result is the decoded text
   procedure Parse_Str
     (T : String; P : in out Natural; Out_S : out US.Unbounded_String;
      Ok : out Boolean)
   is
      Acc : US.Unbounded_String;
   begin
      Ok := False;
      Out_S := US.Null_Unbounded_String;
      if P > T'Last or else T (P) /= '"' then
         return;
      end if;
      P := P + 1;
      loop
         exit when P > T'Last;
         declare
            C : constant Character := T (P);
         begin
            if C = '"' then
               --  Decoded JSON strings cross the store trust boundary as
               --  UTF-8.  Reject any invalid sequence, including a surrogate
               --  produced by a decoder path rather than raw input bytes.
               if not Sys.Valid_Utf8 (U (Acc)) then
                  return;
               end if;
               P := P + 1;
               Out_S := Acc;
               Ok := True;
               return;
            end if;
            if Character'Pos (C) < 16#20# then
               return;   --  raw control char: serde rejects
            end if;
            if C = '\' then
               P := P + 1;
               exit when P > T'Last;
               declare
                  E : constant Character := T (P);
               begin
                  case E is
                     when '"' =>
                        US.Append (Acc, """");
                        P := P + 1;
                     when '\' =>
                        US.Append (Acc, "\");
                        P := P + 1;
                     when '/' =>
                        US.Append (Acc, "/");
                        P := P + 1;
                     when 'b' =>
                        US.Append (Acc, (1 => ASCII.BS));
                        P := P + 1;
                     when 'f' =>
                        US.Append (Acc, (1 => ASCII.FF));
                        P := P + 1;
                     when 'n' =>
                        US.Append (Acc, (1 => ASCII.LF));
                        P := P + 1;
                     when 'r' =>
                        US.Append (Acc, (1 => ASCII.CR));
                        P := P + 1;
                     when 't' =>
                        US.Append (Acc, (1 => ASCII.HT));
                        P := P + 1;
                     when 'u' =>
                        P := P + 1;
                        if P + 3 > T'Last then
                           return;
                        end if;
                        declare
                           V : Natural := 0;
                           K : Integer;
                        begin
                           for J in 0 .. 3 loop
                              K := Hex_Val (T (P + J));
                              if K < 0 then
                                 return;
                              end if;
                              V := V * 16 + K;
                           end loop;
                           P := P + 4;
                           if V in 16#D800# .. 16#DBFF# then
                              --  high surrogate: need the low half
                              if P + 5 > T'Last
                                or else T (P) /= '\'
                                or else T (P + 1) /= 'u'
                              then
                                 return;
                              end if;
                              declare
                                 V2 : Natural := 0;
                              begin
                                 for J in 0 .. 3 loop
                                    K := Hex_Val (T (P + 2 + J));
                                    if K < 0 then
                                       return;
                                    end if;
                                    V2 := V2 * 16 + K;
                                 end loop;
                                 if V2 not in 16#DC00# .. 16#DFFF#
                                 then
                                    return;
                                 end if;
                                 P := P + 6;
                                 declare
                                    Cp : constant Natural :=
                                      16#10000#
                                      + (V - 16#D800#) * 16#400#
                                      + (V2 - 16#DC00#);
                                 begin
                                    Append_Utf8 (Acc, Cp);
                                 end;
                              end;
                           elsif V in 16#DC00# .. 16#DFFF# then
                              --  An isolated low surrogate is not a Unicode
                              --  scalar value and must not become UTF-8.
                              return;
                           else
                              Append_Utf8 (Acc, V);
                           end if;
                        end;
                     when others =>
                        return;   --  bad escape
                  end case;
               end;
            else
               US.Append (Acc, (1 => C));
               P := P + 1;
            end if;
         end;
      end loop;
   end Parse_Str;

   procedure Parse_U64
     (T : String; P : in out Natural; V : out Interfaces.Unsigned_64;
      Ok : out Boolean)
   is
      Acc : Interfaces.Unsigned_64 := 0;
      N   : Natural := 0;
      D   : Natural;
   begin
      Ok := False;
      V := 0;
      while P <= T'Last loop
         declare
            C : constant Character := T (P);
         begin
            exit when C not in '0' .. '9';
            D := Character'Pos (C) - Character'Pos ('0');
            --  strict JSON: no leading zeros, no overflow
            if N = 1 and then Acc = 0 then
               return;
            end if;
            if Acc > (Interfaces.Unsigned_64'Last - Interfaces.Unsigned_64 (D)) / 10
            then
               return;
            end if;
            Acc := Acc * 10 + Interfaces.Unsigned_64 (D);
            N := N + 1;
            P := P + 1;
         end;
      end loop;
      if N = 0 then
         return;
      end if;
      --  a fraction or exponent is not a u64 (serde rejects too)
      if P <= T'Last
        and then (T (P) = '.' or else T (P) = 'e'
                  or else T (P) = 'E')
      then
         return;
      end if;
      V := Acc;
      Ok := True;
   end Parse_U64;

   procedure Skip_Value (T : String; P : in out Natural; Ok : out Boolean);
   procedure Skip_Nested
     (T : String; P : in out Natural; Ok : out Boolean; Depth : Natural);
   procedure Skip_Number (T : String; P : in out Natural; Ok : out Boolean);

   procedure Skip_Literal
     (T : String; P : in out Natural; Lit : String; Ok : out Boolean)
   is
   begin
      if P + Lit'Length - 1 <= T'Last
        and then T (P .. P + Lit'Length - 1) = Lit
      then
         P := P + Lit'Length;
         Ok := True;
      else
         Ok := False;
      end if;
   end Skip_Literal;

   procedure Skip_Number (T : String; P : in out Natural; Ok : out Boolean) is
   begin
      Ok := False;
      if T (P) = '-' then
         P := P + 1;
         if P > T'Last then
            return;
         end if;
      end if;
      if T (P) = '0' then
         P := P + 1;
      elsif T (P) in '1' .. '9' then
         P := P + 1;
         while P <= T'Last and then T (P) in '0' .. '9' loop
            P := P + 1;
         end loop;
      else
         return;
      end if;
      if P <= T'Last and then T (P) = '.' then
         P := P + 1;
         if P > T'Last or else T (P) not in '0' .. '9' then
            return;
         end if;
         while P <= T'Last and then T (P) in '0' .. '9' loop
            P := P + 1;
         end loop;
      end if;
      if P <= T'Last and then (T (P) = 'e' or else T (P) = 'E') then
         P := P + 1;
         if P <= T'Last and then (T (P) = '+' or else T (P) = '-') then
            P := P + 1;
         end if;
         if P > T'Last or else T (P) not in '0' .. '9' then
            return;
         end if;
         while P <= T'Last and then T (P) in '0' .. '9' loop
            P := P + 1;
         end loop;
      end if;
      Ok := True;
   end Skip_Number;

   procedure Skip_Nested
     (T : String; P : in out Natural; Ok : out Boolean; Depth : Natural)
   is
      S : US.Unbounded_String;
   begin
      Ok := False;
      Skip_Ws (T, P);
      if P > T'Last then
         return;
      end if;
      case T (P) is
         when '"' =>
            Parse_Str (T, P, S, Ok);
         when '{' =>
            if Depth >= 64 then
               return;
            end if;
            P := P + 1;
            Skip_Ws (T, P);
            if P <= T'Last and then T (P) = '}' then
               P := P + 1;
               Ok := True;
               return;
            end if;
            loop
               if P > T'Last or else T (P) /= '"' then
                  return;
               end if;
               Parse_Str (T, P, S, Ok);
               if not Ok then
                  return;
               end if;
               Skip_Ws (T, P);
               if P > T'Last or else T (P) /= ':' then
                  Ok := False;
                  return;
               end if;
               P := P + 1;
               Skip_Nested (T, P, Ok, Depth + 1);
               if not Ok then
                  return;
               end if;
               Skip_Ws (T, P);
               if P <= T'Last and then T (P) = '}' then
                  P := P + 1;
                  Ok := True;
                  exit;
               end if;
               if P > T'Last or else T (P) /= ',' then
                  Ok := False;
                  return;
               end if;
               P := P + 1;
               Skip_Ws (T, P);
            end loop;
         when '[' =>
            if Depth >= 64 then
               return;
            end if;
            P := P + 1;
            Skip_Ws (T, P);
            if P <= T'Last and then T (P) = ']' then
               P := P + 1;
               Ok := True;
               return;
            end if;
            loop
               Skip_Nested (T, P, Ok, Depth + 1);
               if not Ok then
                  return;
               end if;
               Skip_Ws (T, P);
               if P <= T'Last and then T (P) = ']' then
                  P := P + 1;
                  Ok := True;
                  exit;
               end if;
               if P > T'Last or else T (P) /= ',' then
                  Ok := False;
                  return;
               end if;
               P := P + 1;
            end loop;
         when '-' | '0' .. '9' =>
            Skip_Number (T, P, Ok);
         when 't' =>
            Skip_Literal (T, P, "true", Ok);
         when 'f' =>
            Skip_Literal (T, P, "false", Ok);
         when 'n' =>
            Skip_Literal (T, P, "null", Ok);
         when others =>
            null;
      end case;
   end Skip_Nested;

   procedure Skip_Value (T : String; P : in out Natural; Ok : out Boolean) is
   begin
      --  N6: unknown fields are ignored semantically, never grammatically.
      Skip_Nested (T, P, Ok, 0);
   end Skip_Value;

   --  a small helper to iterate object fields: parse key, expect
   --  ':'; the caller dispatches on the key
   procedure Next_Key
     (T : String; P : in out Natural; Key : out US.Unbounded_String;
      Ok : out Boolean)
   is
      S : US.Unbounded_String;
   begin
      Ok := False;
      Key := US.Null_Unbounded_String;
      Parse_Str (T, P, S, Ok);
      if not Ok then
         return;
      end if;
      Skip_Ws (T, P);
      if P > T'Last or else T (P) /= ':' then
         Ok := False;
         return;
      end if;
      P := P + 1;
      Skip_Ws (T, P);
      Key := S;
   end Next_Key;

   ----------------------------------------------------------------
   --  shape parsers (missing required field => parse error, the
   --  serde(default) universe vecs => optional)
   ----------------------------------------------------------------

   procedure Parse_Hist_Obj
     (T : String; P : in out Natural; E : out Hist_Entry_T;
      Ok : out Boolean)
   is
      Have_Seq, Have_Ts, Have_Txn, Have_Com, Have_File, Have_Sha
        : Boolean := False;
      Key : US.Unbounded_String;
      KOk : Boolean;
      V   : Interfaces.Unsigned_64;
      S   : US.Unbounded_String;
   begin
      Ok := False;
      Skip_Ws (T, P);
      if P > T'Last or else T (P) /= '{' then
         return;
      end if;
      P := P + 1;
      Skip_Ws (T, P);
      if P <= T'Last and then T (P) = '}' then
         P := P + 1;
         Ok := False;   --  all fields required
         return;
      end if;
      loop
         Next_Key (T, P, Key, KOk);
         if not KOk then
            return;
         end if;
         declare
            K : constant String := U (Key);
         begin
            if K = "seq" and then not Have_Seq then
               Parse_U64 (T, P, V, Ok);
               E.Seq := V;
               Have_Seq := Ok;
            elsif K = "ts" and then not Have_Ts then
               Parse_U64 (T, P, V, Ok);
               E.Ts := V;
               Have_Ts := Ok;
            elsif K = "txn_id" and then not Have_Txn then
               Parse_Str (T, P, S, Ok);
               E.Txn_Id := S;
               Have_Txn := Ok;
            elsif K = "comment" and then not Have_Com then
               Parse_Str (T, P, S, Ok);
               E.Comment := S;
               Have_Com := Ok;
            elsif K = "file" and then not Have_File then
               Parse_Str (T, P, S, Ok);
               E.File := S;
               Have_File := Ok;
            elsif K = "sha256" and then not Have_Sha then
               Parse_Str (T, P, S, Ok);
               E.Sha256 := S;
               Have_Sha := Ok;
            else
               if K = "seq" or K = "ts" or K = "txn_id"
                 or K = "comment" or K = "file" or K = "sha256"
               then
                  return;   --  duplicate key: serde rejects
               end if;
               Skip_Value (T, P, Ok);   --  unknown: ignored
            end if;
            if not Ok then
               return;
            end if;
         end;
         Skip_Ws (T, P);
         exit when P <= T'Last and then T (P) = '}';
         if P > T'Last or else T (P) /= ',' then
            return;
         end if;
         P := P + 1;
         Skip_Ws (T, P);
      end loop;
      P := P + 1;   --  '}'
      Ok := Have_Seq and Have_Ts and Have_Txn and Have_Com
        and Have_File and Have_Sha;
   end Parse_Hist_Obj;

   procedure Parse_Hist_Text
     (T : String; V : out Hist_Vector; Ok : out Boolean)
   is
      P : Natural := 1;
      E : Hist_Entry_T;
   begin
      Ok := False;
      V.Clear;
      Skip_Ws (T, P);
      if P > T'Last or else T (P) /= '[' then
         return;
      end if;
      P := P + 1;
      Skip_Ws (T, P);
      if P <= T'Last and then T (P) = ']' then
         P := P + 1;
         Skip_Ws (T, P);
         Ok := P > T'Last;
         return;
      end if;
      loop
         Parse_Hist_Obj (T, P, E, Ok);
         if not Ok then
            return;
         end if;
         V.Append (E);
         Skip_Ws (T, P);
         if P <= T'Last and then T (P) = ']' then
            P := P + 1;
            exit;
         end if;
         if P > T'Last or else T (P) /= ',' then
            return;
         end if;
         P := P + 1;
         Skip_Ws (T, P);
      end loop;
      Skip_Ws (T, P);
      Ok := P > T'Last;
   end Parse_Hist_Text;

   procedure Parse_Pending_Text
     (T : String; Pn : out Pending_T; Ok : out Boolean)
   is
      P : Natural := 1;
      Have_Txn, Have_Dl, Have_Hash, Have_Blob, Have_Ts
        : Boolean := False;
      Key : US.Unbounded_String;
      KOk : Boolean;
      V   : Interfaces.Unsigned_64;
      S   : US.Unbounded_String;
   begin
      Ok := False;
      Skip_Ws (T, P);
      if P > T'Last or else T (P) /= '{' then
         return;
      end if;
      P := P + 1;
      Skip_Ws (T, P);
      if P <= T'Last and then T (P) = '}' then
         P := P + 1;
         Ok := False;
         return;
      end if;
      loop
         Next_Key (T, P, Key, KOk);
         if not KOk then
            return;
         end if;
         declare
            K : constant String := U (Key);
         begin
            if K = "txn_id" and then not Have_Txn then
               Parse_Str (T, P, S, Ok);
               Pn.Txn_Id := S;
               Have_Txn := Ok;
            elsif K = "deadline" and then not Have_Dl then
               Parse_U64 (T, P, V, Ok);
               Pn.Deadline := V;
               Have_Dl := Ok;
            elsif K = "prev_state_hash" and then not Have_Hash then
               Parse_Str (T, P, S, Ok);
               Pn.Prev_State_Hash := S;
               Have_Hash := Ok;
            elsif K = "prev_blob" and then not Have_Blob then
               Parse_Str (T, P, S, Ok);
               Pn.Prev_Blob := S;
               Have_Blob := Ok;
            elsif K = "ts" and then not Have_Ts then
               Parse_U64 (T, P, V, Ok);
               Pn.Ts := V;
               Have_Ts := Ok;
            else
               if K = "txn_id" or K = "deadline"
                 or K = "prev_state_hash" or K = "prev_blob"
                 or K = "ts"
               then
                  return;
               end if;
               Skip_Value (T, P, Ok);
            end if;
            if not Ok then
               return;
            end if;
         end;
         Skip_Ws (T, P);
         exit when P <= T'Last and then T (P) = '}';
         if P > T'Last or else T (P) /= ',' then
            return;
         end if;
         P := P + 1;
         Skip_Ws (T, P);
      end loop;
      P := P + 1;
      Skip_Ws (T, P);
      Ok := Have_Txn and then Have_Dl and then Have_Hash and then Have_Blob and then Have_Ts and then P > T'Last
        and then Omnid.Boundary.Public_Values.Txn_Id (U (Pn.Txn_Id))
        and then Omnid.Boundary.Public_Values.Hash (U (Pn.Prev_State_Hash))
        and then U (Pn.Prev_Blob)'Length <= Sys.Config_Read_Cap;
   end Parse_Pending_Text;

   procedure Parse_Str_Vec_Value
     (T : String; P : in out Natural; V : out String_Vector;
      Ok : out Boolean)
   is
      S : US.Unbounded_String;
   begin
      Ok := False;
      V.Clear;
      Skip_Ws (T, P);
      if P > T'Last or else T (P) /= '[' then
         return;
      end if;
      P := P + 1;
      Skip_Ws (T, P);
      if P <= T'Last and then T (P) = ']' then
         P := P + 1;
         Ok := True;
         return;
      end if;
      loop
         Parse_Str (T, P, S, Ok);
         if not Ok then
            return;
         end if;
         V.Append (U (S));
         Skip_Ws (T, P);
         if P <= T'Last and then T (P) = ']' then
            P := P + 1;
            exit;
         end if;
         if P > T'Last or else T (P) /= ',' then
            return;
         end if;
         P := P + 1;
         Skip_Ws (T, P);
      end loop;
      Ok := True;
   end Parse_Str_Vec_Value;

   procedure Parse_State_Text
     (T : String; St : out State_File_T; Ok : out Boolean)
   is
      P : Natural := 1;
      Have_Txn, Have_Hash, Have_Blob, Have_Ts : Boolean := False;
      Have_Ifaces, Have_Prefixes, Have_Wg : Boolean := False;
      Key : US.Unbounded_String;
      KOk : Boolean;
      V   : Interfaces.Unsigned_64;
      S   : US.Unbounded_String;
   begin
      Ok := False;
      Skip_Ws (T, P);
      if P > T'Last or else T (P) /= '{' then
         return;
      end if;
      P := P + 1;
      Skip_Ws (T, P);
      if P <= T'Last and then T (P) = '}' then
         P := P + 1;
         Ok := False;
         return;
      end if;
      loop
         Next_Key (T, P, Key, KOk);
         if not KOk then
            return;
         end if;
         declare
            K : constant String := U (Key);
         begin
            if K = "txn_id" and then not Have_Txn then
               Parse_Str (T, P, S, Ok);
               St.Txn_Id := S;
               Have_Txn := Ok;
            elsif K = "state_hash" and then not Have_Hash then
               Parse_Str (T, P, S, Ok);
               St.State_Hash := S;
               Have_Hash := Ok;
            elsif K = "blob_sha" and then not Have_Blob then
               Parse_Str (T, P, S, Ok);
               St.Blob_Sha := S;
               Have_Blob := Ok;
            elsif K = "ts" and then not Have_Ts then
               Parse_U64 (T, P, V, Ok);
               St.Ts := V;
               Have_Ts := Ok;
            elsif K = "universe_ifaces" and then not Have_Ifaces then
               Parse_Str_Vec_Value (T, P, St.Universe_Ifaces, Ok); Have_Ifaces := Ok;
            elsif K = "universe_prefixes" and then not Have_Prefixes then
               Parse_Str_Vec_Value (T, P, St.Universe_Prefixes, Ok); Have_Prefixes := Ok;
            elsif K = "universe_wg" and then not Have_Wg then
               Parse_Str_Vec_Value (T, P, St.Universe_Wg, Ok); Have_Wg := Ok;
            else
               if K = "txn_id" or K = "state_hash"
                 or K = "blob_sha" or K = "ts"
               then
                  return;
               end if;
               Skip_Value (T, P, Ok);
            end if;
            if not Ok then
               return;
            end if;
         end;
         Skip_Ws (T, P);
         exit when P <= T'Last and then T (P) = '}';
         if P > T'Last or else T (P) /= ',' then
            return;
         end if;
         P := P + 1;
         Skip_Ws (T, P);
      end loop;
      P := P + 1;
      Skip_Ws (T, P);
      --  the universe vecs are serde(default): absent => empty
      Ok := Have_Txn and then Have_Hash and then Have_Blob and then Have_Ts and then P > T'Last
        and then Omnid.Boundary.Public_Values.Txn_Id (U (St.Txn_Id))
        and then Omnid.Boundary.Public_Values.Hash (U (St.State_Hash))
        and then Omnid.Boundary.Public_Values.Hash (U (St.Blob_Sha));
      if Ok then
         for I in 1 .. Natural (St.Universe_Ifaces.Length) loop
            if not Omnid.Boundary.Ifconfig.Valid_Name (St.Universe_Ifaces.Element (I)) then Ok := False; return; end if;
         end loop;
         for I in 1 .. Natural (St.Universe_Wg.Length) loop
            if not Omnid.Boundary.Ifconfig.Valid_Name (St.Universe_Wg.Element (I)) then Ok := False; return; end if;
         end loop;
         for I in 1 .. Natural (St.Universe_Prefixes.Length) loop
            if not BF.Parse_Addr_Prefix (St.Universe_Prefixes.Element (I)).Ok then Ok := False; return; end if;
         end loop;
      end if;
   end Parse_State_Text;

   ----------------------------------------------------------------
   --  history (store.rs:174-240)
   ----------------------------------------------------------------

   --  a history blob name is daemon-generated ("<seq>.conf") — a
   --  single path token, no separators, no "..", nothing else
   function Valid_Hist_File (Name : String) return Boolean is
   begin
      if Name'Length = 0 or else Name'Length > 128 then
         return False;
      end if;
      if Name = "." or else Name = ".." then
         return False;
      end if;
      for I in Name'Range loop
         declare
            C : constant Character := Name (I);
         begin
            if not ((C in 'a' .. 'z') or else (C in 'A' .. 'Z')
                    or else (C in '0' .. '9')
                    or else C = '.' or else C = '_'
                    or else C = '-')
            then
               return False;
            end if;
         end;
      end loop;
      return True;
   end Valid_Hist_File;

   function History (S : Store_T) return Hist_Result is
      Rd : Sys.Read_Result;
      V  : Hist_Vector;
      Ok : Boolean;
   begin
      Rd := Sys.Read_Regfile_Capped
        (Join (U (S.Hist_Dir), "index.json"), Sys.History_Read_Cap);
      if Rd.Kind = Sys.Read_Absent then
         return Hist_Result'(Ok => True, Present => False, Entries => V);
      elsif Rd.Kind /= Sys.Read_Ok then
         return Hist_Result'(Ok => False, Present => False, Entries => V);
      end if;
      Parse_Hist_Text (U (Rd.Content), V, Ok);
      if not Ok then
         V.Clear;
         return Hist_Result'(Ok => False, Present => False, Entries => V);
      end if;
      --  v1.0.2: the index is child-writable; a traversal file
      --  name poisoned `rollback` into deploying attacker files
      --  (live-proven).  Refuse the WHOLE index.
      for I in 1 .. Natural (V.Length) loop
         declare
            E : constant Hist_Entry_T := V.Element (I);
         begin
            --  N2: strict order and exact sequence/file correspondence make
            --  duplicate or reusable rollback identities unrepresentable.
            if not Valid_Hist_File (U (E.File))
              or else E.Seq = 0
              or else U (E.File) /= Omnid.Boundary.Restore.Filename (E.Seq)
              or else not Omnid.Boundary.Public_Values.Txn_Id (U (E.Txn_Id))
              or else not Omnid.Boundary.Public_Values.Hash (U (E.Sha256))
              or else not Omnid.Boundary.Public_Values.Comment (U (E.Comment))
              or else (I > 1
                and then E.Seq <= V.Element (I - 1).Seq)
            then
               V.Clear;
               return Hist_Result'(Ok => False, Present => False, Entries => V);
            end if;
         end;
      end loop;
      return Hist_Result'(Ok => True, Present => True, Entries => V);
   end History;

   function Append_History
     (S     : Store_T;
      Item : Hist_Entry_T;
      Blob  : String) return Sys.Op_Status
   is
      H    : constant Hist_Result := History (S);
      V    : Hist_Vector := H.Entries;
      W    : Sys.Op_Status;
      Digest : constant Sys.Hash_Result := Sys.Sha256_Hex (Blob);
   begin
      --  A missing index is legitimately empty; a corrupt or unreadable
      --  index is not.  Never reset it and never write a sequence-derived
      --  blob name: doing so can overwrite 1.conf and destroy rollback
      --  continuity precisely when recovery data is most needed.
      if not H.Ok then
         V.Clear;
         return Sys.Op_Status'
           (False, +"history index corrupt; refusing to replace rollback history");
      end if;
      --  Revalidate the new entry BEFORE opening its sequence-derived blob.
      --  Zero is reserved for exhaustion and every append must extend history.
      if Item.Seq = 0
        or else U (Item.File) /= Omnid.Boundary.Restore.Filename (Item.Seq)
        or else not Omnid.Boundary.Public_Values.Txn_Id (U (Item.Txn_Id))
        or else not Omnid.Boundary.Public_Values.Comment (U (Item.Comment))
        or else not Digest.Ok or else Digest.Hex /= U (Item.Sha256)
        or else (V.Length > 0
          and then Item.Seq <= V.Element (Natural (V.Length)).Seq)
      then
         return Sys.Op_Status'
           (False, +"history append invalid; refusing to replace rollback history");
      end if;
      W := Sys.Atomic_Write
        (Join (U (S.Hist_Dir), U (Item.File)), Blob, 8#600#);
      if not W.Ok then
         return W;
      end if;
      V.Append (Item);
      declare
         Text : constant String := Pretty_Hist (V);
      begin
         return Sys.Atomic_Write
           (Join (U (S.Hist_Dir), "index.json"), Text, 8#600#);
      end;
   end Append_History;

   function History_Blob
     (S : Store_T; File : String) return Sys.Read_Result
   is
   begin
      --  v1.0.2: the same traversal-free name check at the read
      --  site itself (defense in depth)
      if not Valid_Hist_File (File) then
         return Sys.Read_Result'
        (Sys.Read_Bad_Path, US.Null_Unbounded_String);
      end if;
      return Sys.Read_Regfile_Capped
        (Join (U (S.Hist_Dir), File), Sys.Config_Read_Cap);
   end History_Blob;

   function Next_Seq (S : Store_T) return Interfaces.Unsigned_64 is
      H : constant Hist_Result := History (S);
   begin
      if not H.Ok or else H.Entries.Length = 0 then
         return 1;
      end if;
      --  Zero is not a valid sequence. Append_History rejects it, making it
      --  a fail-closed exhaustion sentinel rather than a reusable blob name.
      if H.Entries.Element (Natural (H.Entries.Length)).Seq =
        Interfaces.Unsigned_64'Last
      then
         return 0;
      end if;
      return H.Entries.Element (Natural (H.Entries.Length)).Seq + 1;
   end Next_Seq;

   ----------------------------------------------------------------
   --  pending / state (store.rs:242-279)
   ----------------------------------------------------------------

   function Read_Pending (S : Store_T) return Pending_Result is
      Rd : Sys.Read_Result;
      Pn : Pending_T;
      Ok : Boolean;
   begin
      --  v1.0.2: only a MISSING file is "no pending"; tampered or
      --  corrupt must be LOUD (the commit-confirm safety net)
      Rd := Sys.Read_Regfile_Capped (U (S.Pending_Path), Sys.State_Read_Cap);
      if Rd.Kind = Sys.Read_Absent then
         return Pending_Result'(True, False, Pn);
      elsif Rd.Kind /= Sys.Read_Ok then
         return Pending_Result'(False, False, Pn);
      end if;
      Parse_Pending_Text (U (Rd.Content), Pn, Ok);
      if not Ok then
         return Pending_Result'(False, False, Pn);
      end if;
      return Pending_Result'(True, True, Pn);
   end Read_Pending;

   function Write_Pending
     (S : Store_T; P : Pending_T) return Sys.Op_Status
   is
      Text : constant String := Pretty_Pending (P);
   begin
      return Sys.Atomic_Write (U (S.Pending_Path), Text, 8#600#);
   end Write_Pending;

   function Clear_Pending (S : Store_T) return Sys.Op_Status is
      St : Csys.Stat_T;
      W  : constant Sys.Op_Status :=
        Sys.Unlink_Durable (U (S.Pending_Path));
   begin
      if not W.Ok then
         return W;
      end if;
      if Csys.C_Lstat (IC.To_C (U (S.Pending_Path)), St) = 0 then
         return Sys.Op_Status'(False, +"pending clear: path still exists");
      end if;
      if Csys.C_Errno.all = Csys.E_Noent then
         return Sys.Op_Status'(True, US.Null_Unbounded_String);
      end if;
      return Sys.Op_Status'
        (False, +("pending clear verification: errno "
                  & Integer'Image (Integer (Csys.C_Errno.all))));
   end Clear_Pending;

   function Read_State (S : Store_T) return State_Result is
      Rd : Sys.Read_Result;
      St : State_File_T;
      Ok : Boolean;
   begin
      Rd := Sys.Read_Regfile_Capped (U (S.State_Path), Sys.State_Read_Cap);
      if Rd.Kind = Sys.Read_Absent then
         return State_Result'(True, False, St);
      elsif Rd.Kind /= Sys.Read_Ok then
         return State_Result'(False, False, St);
      end if;
      Parse_State_Text (U (Rd.Content), St, Ok);
      if not Ok then
         return State_Result'(False, False, St);
      end if;
      return State_Result'(True, True, St);
   end Read_State;

   function Write_State
     (S : Store_T; St : State_File_T) return Sys.Op_Status
   is
      Text : constant String := Pretty_State (St);
   begin
      return Sys.Atomic_Write (U (S.State_Path), Text, 8#600#);
   end Write_State;

   ----------------------------------------------------------------
   --  with_lock (store.rs:284-339)
   ----------------------------------------------------------------
   function With_Lock (S : Store_T; Op : access procedure)
     return Sys.Op_Status
   is
      Dir_Fd, Fd : IC.int := -1;
      Dir_St, File_St, Path_St : Csys.Stat_T;
      Lock_Leaf : constant String := Leaf_Of (U (S.Lock));
      Dir_Acquired, File_Acquired : Boolean := False;
      Dir_Errored, File_Errored : Boolean := False;
      Deadline : Interfaces.Unsigned_64 := Sys.Monotonic_Ms + 25_000;
      Backoff  : Duration := 0.05;
      --  Public callers always receive the generic lock error.  Isolated
      --  tests may opt into the exception text; production must not set it.
      function Lock_Debug return Boolean is
      begin
         return Ada.Environment_Variables.Value ("OMNID_TEST_DEBUG_LOCK") = "1";
      exception
         when others => return False;
      end Lock_Debug;

      function Managed_Owner (Uid : IC.unsigned) return Boolean is
        (Csys.C_Geteuid = 0 or else Uid = Csys.C_Geteuid);

      procedure Acquire_Lock
        (Lock_Fd : IC.int;
         Limit   : Interfaces.Unsigned_64;
         Wait    : in out Duration;
         Got     : out Boolean;
         Failed  : out Boolean)
      is
      begin
         Got := False;
         Failed := False;
         loop
            if Csys.C_Flock (Lock_Fd, Csys.Lock_Ex_Nb) = 0 then
               Got := True;
               return;
            end if;
            --  EWOULDBLOCK (EAGAIN=35 on OpenBSD): another holder.
            if Csys.C_Errno.all /= Csys.E_Again then
               Failed := True;
               return;
            end if;
            --  v0.13.3: a DEADLINE, not an infinite retry — fail
            --  inside the client's socket timeout window
            exit when Sys.Monotonic_Ms >= Limit;
            delay Wait;
            Wait := Duration'Min (Wait * 2.0, 2.0);
         end loop;
      end Acquire_Lock;

      procedure Close_All is
      begin
         if Fd >= 0 then
            if File_Acquired and then Csys.C_Flock (Fd, Csys.Lock_Un) /= 0 then
               null;
            end if;
            Csys.C_Close (Fd);
            Fd := -1;
            File_Acquired := False;
         end if;
         if Dir_Fd >= 0 then
            if Dir_Acquired and then Csys.C_Flock (Dir_Fd, Csys.Lock_Un) /= 0 then
               null;
            end if;
            Csys.C_Close (Dir_Fd);
            Dir_Fd := -1;
            Dir_Acquired := False;
         end if;
      end Close_All;
   begin
      loop
         Backoff := 0.05;
         --  The directory is the stable mutex: replacing the legacy lock
      --  pathname cannot give a second store caller a different lock.
      --  Keep the file lock as well for compatibility with the root history
      --  helper and existing file-lock users when the pathname is unchanged.
      --  The helper needs the same stable directory lock to close its own
      --  replacement race; that helper-side change is outside this fix.
      Dir_Fd := Csys.C_Open
        (IC.To_C (Parent_Of (U (S.Lock))),
         Csys.O_Rdonly or Csys.O_Nofollow or Csys.O_Nonblock, 0);
      if Dir_Fd < 0 then
         return Sys.Op_Status'(False, +"open lock directory failed");
      end if;
      if Csys.C_Fstat (Dir_Fd, Dir_St) /= 0
        or else (Dir_St.Mode and Csys.S_Ifmt) /= Csys.S_Ifdir
        or else not Managed_Owner (Dir_St.Uid)
      then
         Close_All;
         return Sys.Op_Status'(False, +"invalid lock directory");
      end if;

      Fd := Csys.C_Openat
        (Dir_Fd, IC.To_C (Lock_Leaf),
         Csys.O_Rdwr or Csys.O_Creat or Csys.O_Nofollow or Csys.O_Nonblock,
         8#600#);
      if Fd < 0 then
         Close_All;
         return Sys.Op_Status'(False, +"open lock file failed");
      end if;
      if Csys.C_Fstat (Fd, File_St) /= 0
        or else (File_St.Mode and Csys.S_Ifmt) /= Csys.S_Ifreg
        or else File_St.Nlink /= 1
        or else not Managed_Owner (File_St.Uid)
      then
         Close_All;
         return Sys.Op_Status'(False, +"invalid lock file");
      end if;

      Acquire_Lock (Dir_Fd, Deadline, Backoff, Dir_Acquired, Dir_Errored);
      if not Dir_Acquired then
         Close_All;
         if Dir_Errored then
            return Sys.Op_Status'(False, +"flock failed");
         end if;
         return Sys.Op_Status'
           (False,
            +"control-plane lock held for >25s by another operation");
      end if;

      Backoff := 0.05;
      Acquire_Lock (Fd, Deadline, Backoff, File_Acquired, File_Errored);
      if not File_Acquired then
         Close_All;
         if File_Errored then
            return Sys.Op_Status'(False, +"flock failed");
         end if;
         return Sys.Op_Status'
           (False,
            +"control-plane lock held for >25s by another operation");
      end if;

      --  Fail closed if the pathname was replaced between open and lock
      --  acquisition.  The directory lock remains the exclusion boundary
      --  for store callers even if a replacement happens later.
      if Csys.C_Lstat (IC.To_C (U (S.Lock)), Path_St) /= 0
        or else Path_St.Dev /= File_St.Dev
        or else Path_St.Ino /= File_St.Ino
      then
         Close_All;
         if Sys.Monotonic_Ms >= Deadline then
            return Sys.Op_Status'(False, +"lock pathname changed");
         end if;
         delay 0.05;
      else
         --  v1.0.1: an EXCEPTION inside the op must never leak either fd
         --  (and with it either flock) — one panicking op must not wedge every
         --  mutating op with LOCK-HELD until restart.
         begin
            Op.all;
            Close_All;
            return Sys.Op_Status'(True, US.Null_Unbounded_String);
         exception
            when E : others =>
               Close_All;
               if Lock_Debug then
                  return Sys.Op_Status'(False, +("lock exception: " & Ada.Exceptions.Exception_Message (E)));
               end if;
               return Sys.Op_Status'
                 (False,
                  +("operation raised under the control-plane lock"
                    & " (lock released) — this is a BUG in omnid:"
                    & " report the op that triggered it"));
         end;
      end if;
      end loop;
      return Sys.Op_Status'(False, +"lock pathname changed");
   exception
      --  Path conversion, C_Lstat, and lock acquisition are fallible too.
      --  This outer boundary covers them as well as the operation callback.
      when others =>
         Close_All;
         return Sys.Op_Status'
           (False, +"lock operation raised; locks released");
   end With_Lock;

end Omnid.Store;