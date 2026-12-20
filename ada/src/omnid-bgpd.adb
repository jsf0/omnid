with Omnid.Boundary.Artifacts;
with Ada.Unchecked_Deallocation;
with Omnid.Boundary.Fields;
--  Omnid.Bgpd body — the verbatim transcription of
--  src/adapters/bgpd.rs (v0.10/v0.11) + model.rs's md5 resolvers.
with Ada.Strings.Unbounded;
with Ada.Containers;
with Interfaces;
with Omnid.Cfg;
with Omnid.Jsonx;
with Omnid.Sys;
with Omnid.Artifact_Read;

package body Omnid.Bgpd is
   use type Omnid.Artifact_Read.Comparison;
   use type Omnid.Artifact_Read.Status;
   package BF renames Omnid.Boundary.Fields;

   package Sv  renames Cfg.Str_Vector;
   package Bv  renames Cfg.Bgpd_Neighbor_Vector;
   package Sys renames Omnid.Sys;

   use type US.Unbounded_String;
   use type Ada.Containers.Count_Type;
   use type Sys.Read_Kind;
   use type Interfaces.Unsigned_32;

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

   --  Rust str::trim: ASCII whitespace both ends (Rust trims
   --  Unicode; the corpus is ASCII — recorded protocol limit)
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

   --  Rust integer Display: no leading space
   function Img (N : Natural) return String is
      S : constant String := Natural'Image (N);
   begin
      if S'Length > 0 and then S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end Img;

   function U32_Image (V : Interfaces.Unsigned_32) return String is
      S : constant String := Interfaces.Unsigned_32'Image (V);
   begin
      if S'Length > 0 and then S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end U32_Image;

   --  Rust {:?} of a &str (the corpus domain: printable ASCII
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

   function Is_Hex_Digit (C : Character) return Boolean is
     (C in '0' .. '9' or else C in 'a' .. 'f' or else C in 'A' .. 'F');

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

   function Starts_With (S : String; P : String) return Boolean is
     (S'Length >= P'Length
      and then S (S'First .. S'First + P'Length - 1) = P);

   --  rebase to the 1-based core domain (the W4.2 idiom)


   ----------------------------------------------------------------
   --  read_secret_file (model.rs:999), the shared guarded read
   --  (local copy; the W4.6 cleanup consolidates): the path
   --  fence DECISION runs the PROVED core (Omnid.Valid.Valid_
   --  Secret_Path, the v1.0.2 traversal fence); the error text
   --  is rendered by the reference arm.
   ----------------------------------------------------------------
   Secrets_Dir : constant String := "/var/omnid/secrets";

   procedure Secret_Path_Error (F : String; R : out Str_Result) is
   begin
      --  render the reference error (valid_secret_path_rust)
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
            --  the Rust propagates sys::read_regfile's Err text;
            --  the Ada sys layer is kinds-only — recorded
            --  divergence (out of corpus)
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

   ----------------------------------------------------------------
   --  valid_md5_content (bgpd.rs:46)
   ----------------------------------------------------------------
   function Valid_Md5_Content (V : String) return Str_Result is
   begin
      if V'Length = 0 or else V'Length > 128
        or else V'Length mod 2 /= 0
      then
         return Err ("md5 key must be a non-empty even-length hex "
           & "string");
      end if;
      for I in V'Range loop
         if not Is_Hex_Digit (V (I)) then
            return Err ("md5 key must contain only hex digits");
         end if;
      end loop;
      return (Ok => True, Err => US.Null_Unbounded_String);
   end Valid_Md5_Content;

   ----------------------------------------------------------------
   --  the md5 resolvers (model.rs): resolve_md5_key /
   --  resolve_md5_password — the password CONTENT decision runs
   --  the PROVED core (Omnid.Valid.Valid_Md5_Password); the
   --  error text by the reference arm.
   ----------------------------------------------------------------
   function Resolve_Md5_Key (F : String) return Str_Result is
      V : constant Str_Result := Read_Secret_File (F);
   begin
      if not V.Ok then
         return V;
      end if;
      declare
         T : constant String := US.To_String (V.Err);
      begin
         if T'Length = 0 or else T'Length > 128
           or else T'Length mod 2 /= 0
         then
            return Err (F & ": md5 key must be a non-empty "
              & "even-length hex string");
         end if;
         for I in T'Range loop
            if not Is_Hex_Digit (T (I)) then
               return Err (F & ": md5 key must contain only hex "
                 & "digits");
            end if;
         end loop;
         return (Ok => True, Err => +T);
      end;
   end Resolve_Md5_Key;

   function Resolve_Md5_Password (F : String) return Str_Result is
      V : constant Str_Result := Read_Secret_File (F);
   begin
      if not V.Ok then
         return V;
      end if;
      declare
         T  : constant String := US.To_String (V.Err);
         Vetted : constant BF.Admission := BF.Admit (BF.Bgp_Password, T);
      begin
         --  the content DECISION: the proved core
         if not BF.Accepted (Vetted) then
            --  render the reference error (valid_md5_password_
            --  rust): length first, then charset
            if T'Length = 0 or else T'Length > 80 then
               return Err (F & ": md5 password must be 1..=80 bytes");
            end if;
            return Err (F & ": md5 password must be printable "
              & "ASCII without quotes or backslashes");
         end if;
         return (Ok => True, Err => +BF.Bytes (Vetted));
      end;
   end Resolve_Md5_Password;

   ----------------------------------------------------------------
   --  emit_neighbor (bgpd.rs:56): one `neighbor <addr> { ... }`
   --  block (tab-indented clauses, typed fields in the fixed
   --  order, the md5 clause, then the raw extras).
   ----------------------------------------------------------------
   procedure Emit_Neighbor
     (N         : Cfg.Bgpd_Neighbor_T;
      Md5_Clause : US.Unbounded_String;   --  Null = none
      Acc       : in out US.Unbounded_String)
   is
   begin
      US.Append (Acc, ASCII.LF & "neighbor ");
      US.Append (Acc, US.To_String (N.Remote));
      US.Append (Acc, " {" & ASCII.LF);
      US.Append (Acc, ASCII.HT & "remote-as "
        & U32_Image (N.Remote_As) & ASCII.LF);
      if N.Description_Present then
         US.Append (Acc, ASCII.HT & "descr ");
         US.Append (Acc, '"');
         US.Append (Acc, US.To_String (N.Description));
         US.Append (Acc, '"' & ASCII.LF);
      end if;
      if N.Local_Address_Present then
         US.Append (Acc, ASCII.HT & "local-address "
           & US.To_String (N.Local_Address) & ASCII.LF);
      end if;
      if N.Multihop_Present then
         US.Append (Acc, ASCII.HT & "multihop "
           & U32_Image (N.Multihop) & ASCII.LF);
      end if;
      if N.Route_Reflector then
         if N.Cluster_Id_Present then
            US.Append (Acc, ASCII.HT & "route-reflector "
              & US.To_String (N.Cluster_Id) & ASCII.LF);
         else
            US.Append (Acc, ASCII.HT & "route-reflector" & ASCII.LF);
         end if;
      end if;
      if Md5_Clause /= US.Null_Unbounded_String then
         US.Append (Acc, ASCII.HT);
         US.Append (Acc, US.To_String (Md5_Clause));
         US.Append (Acc, ASCII.LF);
      end if;
      for I in 1 .. Natural (Sv.Length (N.Extra)) loop
         US.Append (Acc, ASCII.HT & Sv.Element (N.Extra, I)
           & ASCII.LF);
      end loop;
      US.Append (Acc, "}" & ASCII.LF);
   end Emit_Neighbor;

   ----------------------------------------------------------------
   --  generate (bgpd.rs:93)
   ----------------------------------------------------------------
   function Generate (C : Cfg.Config_T) return Str_Result is
      B   : Cfg.Bgpd_Section_T renames C.Bgpd;
      Acc : US.Unbounded_String;
   begin
      if not B.Present then
         return (Ok => True, Err => US.Null_Unbounded_String);
      end if;
      if B.Mode_Native then
         declare
            package BA renames Omnid.Boundary.Artifacts;
            Len : constant Natural := US.Length (B.Native_Config);
            Size : constant Natural := BA.Bgp_Size (Len, Len > 0 and then US.Element (B.Native_Config, Len) = ASCII.LF);
            type Buffer is access String;
            procedure Free is new Ada.Unchecked_Deallocation (String, Buffer);
            Buf : Buffer := null;
            N : Natural; Ok : Boolean;
         begin
            if Size = 0 then return Err (US.To_String (Cfg.Check_Bgpd_Native_Size (B.Native_Config).Err)); end if;
            Buf := new String (1 .. Size);
            BA.Render_Bgp (US.To_String (B.Native_Config), Buf.all, N, Ok);
            if not Ok then Free (Buf); return Err ("native BGP rendering failed"); end if;
            Acc := +Buf (1 .. N);
            Free (Buf);
            return (True, Acc);
         exception when others => Free (Buf); raise;
         end;
      end if;
      US.Append (Acc, Cfg.Bgpd_Artifact_Banner);
      --  v0.11: operator defines first (bgpd.conf(5) section
      --  order: sets/macros before filters that reference them)
      if not Sv.Is_Empty (B.Policy.Defines) then
         US.Append (Acc, ASCII.LF
           & "# -- operator defines ([bgpd.policy]) --" & ASCII.LF);
         for I in 1 .. Natural (Sv.Length (B.Policy.Defines)) loop
            US.Append (Acc, Sv.Element (B.Policy.Defines, I));
            US.Append (Acc, ASCII.LF);
         end loop;
      end if;
      US.Append (Acc, "AS " & U32_Image (B.Local_As) & ASCII.LF);
      US.Append (Acc, "router-id " & US.To_String (B.Router_Id)
        & ASCII.LF);
      US.Append (Acc, "fib-update "
        & (if B.Fib_Update then "yes" else "no") & ASCII.LF);
      for I in 1 .. Natural (Bv.Length (B.Neighbors)) loop
         declare
            N : constant Cfg.Bgpd_Neighbor_T :=
              Bv.Element (B.Neighbors, I);
            Clause : US.Unbounded_String := US.Null_Unbounded_String;
         begin
            --  TCP-MD5: exactly one of key (hex) / password (any
            --  passphrase); resolution fail-closed — the literal
            --  lives only in the 0600 artifact
            if N.Md5_Key_File_Present
              and then not N.Md5_Password_File_Present
            then
               declare
                  R : constant Str_Result :=
                    Resolve_Md5_Key (US.To_String (N.Md5_Key_File));
                  Lit : constant String := "tcp md5sig key " & '"'
                    & US.To_String (R.Err) & '"';
               begin
                  if not R.Ok then
                     return R;
                  end if;
                  Clause := +Lit;
               end;
            elsif not N.Md5_Key_File_Present
              and then N.Md5_Password_File_Present
            then
               declare
                  R : constant Str_Result :=
                    Resolve_Md5_Password
                      (US.To_String (N.Md5_Password_File));
                  Lit : constant String :=
                    "tcp md5sig password " & '"'
                    & US.To_String (R.Err) & '"';
               begin
                  if not R.Ok then
                     return R;
                  end if;
                  Clause := +Lit;
               end;
            end if;
            Emit_Neighbor (N, Clause, Acc);
         end;
      end loop;
      for I in 1 .. Natural (Sv.Length (B.Networks)) loop
         US.Append (Acc, ASCII.LF & "network "
           & Sv.Element (B.Networks, I) & ASCII.LF);
      end loop;
      --  the generated minimal filter (bgpd.conf(5) FILTER:
      --  default-deny — without these nothing is originated and
      --  nothing from a neighbor is accepted)
      if not Sv.Is_Empty (B.Networks)
        or else not Bv.Is_Empty (B.Neighbors)
      then
         US.Append (Acc, ASCII.LF & "# -- filter (generated): "
           & "announce our networks and accept our" & ASCII.LF);
         US.Append (Acc, "# neighbors; bgpd's default-deny "
           & "covers all else --" & ASCII.LF);
         for I in 1 .. Natural (Sv.Length (B.Networks)) loop
            US.Append (Acc, "allow to any prefix "
              & Sv.Element (B.Networks, I) & ASCII.LF);
         end loop;
         for I in 1 .. Natural (Bv.Length (B.Neighbors)) loop
            US.Append (Acc, "allow from "
              & US.To_String (Bv.Element (B.Neighbors, I).Remote)
              & ASCII.LF);
         end loop;
      end if;
      --  operator filter rules LAST (first-to-last evaluation,
      --  last match wins — operator rules override the
      --  generated defaults)
      if not Sv.Is_Empty (B.Policy.Rules) then
         US.Append (Acc, ASCII.LF
           & "# -- operator filter rules ([bgpd.policy]) --"
           & ASCII.LF);
         for I in 1 .. Natural (Sv.Length (B.Policy.Rules)) loop
            US.Append (Acc, Sv.Element (B.Policy.Rules, I));
            US.Append (Acc, ASCII.LF);
         end loop;
      end if;
      return (Ok => True, Err => Acc);
   end Generate;

   ----------------------------------------------------------------
   --  validate (bgpd.rs:166)
   ----------------------------------------------------------------
   function Prepare
     (C      : Cfg.Config_T;
      Tmpdir : String;
      Test   : access function (Path, Content : String) return Run_R)
     return Prepared
   is
      function Bad (Msg : String) return Prepared is
        ((Valid => False, Fault => +Msg, others => <>));
   begin
      if not C.Bgpd.Present then
         return (Valid => True, Section => C.Bgpd, others => <>);
      end if;
      declare
         G : constant Str_Result := Generate (C);
      begin
         if not G.Ok then
            return Bad (US.To_String (G.Err));
         end if;
         declare
            P : constant String := Tmpdir & "/bgpd-validate.conf";
            W : constant Sys.Op_Status :=
              Sys.Atomic_Write (P, US.To_String (G.Err), 8#600#);
            R : Run_R;
         begin
            if not W.Ok then
               return Bad (US.To_String (W.Err));
            end if;
            R := Test (P, US.To_String (G.Err));
            if not R.Ok then
               return Bad (US.To_String (R.Rpc));
            end if;
            if R.Code = 0 then
               return (Valid => True, Section => C.Bgpd, Data => G.Err, others => <>);
            end if;
            if C.Bgpd.Mode_Native then
               --  The parser may quote native values or included paths.
               --  Keep them out of RPC replies and transaction events.
               return Bad ("bgpd -n rejected the config (exit "
                 & Img (R.Code) & "; native diagnostics withheld)");
            end if;
            declare
               Detail : US.Unbounded_String :=
                 +Trim_Ws (US.To_String (R.Err));
            begin
               if US.Length (Detail) = 0 then
                  Detail := +Trim_Ws (US.To_String (R.Outp));
               end if;
               return Bad ("bgpd -n rejected the config: "
                 & US.To_String (Detail));
            end;
         end;
      end;
   end Prepare;

   function Outcome (A : Prepared) return Str_Result is ((A.Valid, A.Fault));
   function Matches (A : Prepared; C : Cfg.Config_T) return Boolean is
      use type Cfg.Bgpd_Section_T;
   begin return A.Valid and then A.Section = C.Bgpd; end Matches;
   function Validate (C : Cfg.Config_T; Tmpdir : String;
                      Test : access function (Path, Content : String) return Run_R) return Str_Result is
     (Outcome (Prepare (C, Tmpdir, Test)));

   ----------------------------------------------------------------
   --  the service-control helpers (bgpd.rs:194-225)
   ----------------------------------------------------------------
   function Do_Stop (Stop : access function return Run_R)
     return Str_Result
   is
      D : constant Run_R := Stop.all;
   begin
      if not D.Ok then
         return Err (US.To_String (D.Rpc));
      end if;
      if D.Code /= 0 then
         return Err ("bgpd stop: " & Trim_Ws (US.To_String (D.Err)));
      end if;
      return (Ok => True, Err => US.Null_Unbounded_String);
   end Do_Stop;

   function Do_Start
     (Running : access function return Bool_R;
      Start   : access function return Run_R;
      Native  : Boolean)
     return Str_Result
   is
      S : constant Run_R := Start.all;
   begin
      if not S.Ok then
         return Err (US.To_String (S.Rpc));
      end if;
      --  bgpd daemonizes; a nonzero exit is pre-daemonize
      if S.Code /= 0 then
         if Native then
            return Err ("bgpd start: exit " & Img (S.Code)
                        & " (native diagnostics withheld)");
         end if;
         return Err ("bgpd start: " & Trim_Ws (US.To_String (S.Err)));
      end if;
      for Attempt in 1 .. 8 loop
         declare
            W : constant Bool_R := Running.all;
         begin
            if not W.Ok then
               return Err (US.To_String (W.Err));
            end if;
            if W.Value then
               return (Ok => True, Err => US.Null_Unbounded_String);
            end if;
         end;
         delay 0.25;
      end loop;
      return Err ("bgpd did not come up after start");
   end Do_Start;

   --  reload via SIGHUP: pkill exit 1 (nothing matched — the
   --  daemon died in between) is IGNORED; verify catches that
   --  state mismatch.  The RPC Err still propagates.
   function Do_Reload (Reload : access function return Run_R)
     return Str_Result
   is
      S : constant Run_R := Reload.all;
   begin
      if not S.Ok then
         return Err (US.To_String (S.Rpc));
      end if;
      --  bounded wait for the reload to land
      delay 0.3;
      return (Ok => True, Err => US.Null_Unbounded_String);
   end Do_Reload;

   ----------------------------------------------------------------
   --  md5_clause_of (bgpd.rs:234): the `tcp md5sig ...` clause
   --  inside `neighbor <addr> { ... }`, if any.  Rust .lines()
   --  semantics: LF-separated, one trailing CR stripped, NO
   --  phantom line for a trailing LF.
   ----------------------------------------------------------------
   type Opt_Str is record
      Present : Boolean := False;
      Value   : US.Unbounded_String := US.Null_Unbounded_String;
   end record;

   function Md5_Clause_Of (Text : String; Addr : String)
     return Opt_Str
   is
      Header : constant String := "neighbor " & Addr & " {";
      Pos    : Integer := Text'First;
      In_Block : Boolean := False;
   begin
      if Text'Length = 0 then
         return (Present => False, Value => US.Null_Unbounded_String);
      end if;
      while Pos <= Text'Last loop
         --  the line: up to (not including) the next LF
         declare
            Endl : Integer := Pos;
         begin
            while Endl <= Text'Last and then Text (Endl) /= ASCII.LF
            loop
               Endl := Endl + 1;
            end loop;
            declare
               Line : constant String := Text (Pos .. Endl - 1);
               --  strip ONE trailing CR (the .lines() rule)
               Core : constant String :=
                 (if Line'Length > 0 and then Line (Line'Last) = ASCII.CR
                  then Line (Line'First .. Line'Last - 1)
                  else Line);
               T : constant String := Trim_Ws (Core);
            begin
               if not In_Block then
                  if T = Header then
                     In_Block := True;
                  end if;
               elsif T = "}" then
                  return (Present => False,
                          Value   => US.Null_Unbounded_String);
               elsif Starts_With (T, "tcp md5sig ") then
                  return (Present => True, Value => +T);
               end if;
            end;
            Pos := Endl + 1;
         end;
      end loop;
      return (Present => False, Value => US.Null_Unbounded_String);
   end Md5_Clause_Of;

   --  changed_md5_peers (bgpd.rs:254)
   function Changed_Md5_Peers
     (Old_Text : String;
      New_Text : String;
      B        : Cfg.Bgpd_Section_T) return Cfg.Str_Vector.Vector
   is
      Out_V : Cfg.Str_Vector.Vector;
   begin
      for I in 1 .. Natural (Bv.Length (B.Neighbors)) loop
         declare
            N : constant Cfg.Bgpd_Neighbor_T :=
              Bv.Element (B.Neighbors, I);
            A : constant Opt_Str :=
              Md5_Clause_Of (Old_Text, US.To_String (N.Remote));
            B2 : constant Opt_Str :=
              Md5_Clause_Of (New_Text, US.To_String (N.Remote));
            Differs : Boolean;
         begin
            if A.Present /= B2.Present then
               Differs := True;
            else
               Differs := (A.Value /= B2.Value);
            end if;
            if Differs then
               Sv.Append (Out_V, US.To_String (N.Remote));
            end if;
         end;
      end loop;
      return Out_V;
   end Changed_Md5_Peers;

   ----------------------------------------------------------------
   --  apply (bgpd.rs:264)
   ----------------------------------------------------------------
   function Apply
     (Artifact        : Prepared;
      Old             : Cfg.Config_T;
      Boot_Artifact   : String;
      Running         : access function return Bool_R;
      Stop            : access function return Run_R;
      Start           : access function return Run_R;
      Reload          : access function return Run_R;
      Neighbor_Reset  : access function (Peer : String) return Run_R)
     return Str_Result
   is
      Was_Managed : constant Boolean := Old.Bgpd.Present;
      Mode_Transition : constant Boolean :=
        (Old.Bgpd.Present and then Old.Bgpd.Mode_Native)
        /= (Artifact.Section.Present and then Artifact.Section.Mode_Native);
   begin
      if not Artifact.Valid then return Outcome (Artifact); end if;
      if not Artifact.Section.Present then
         --  leaving the config entirely: stop if we managed it
         if Was_Managed then
            declare
               R : constant Bool_R := Running.all;
            begin
               if not R.Ok then
                  return Err (US.To_String (R.Err));
               end if;
               if R.Value then
                  declare
                     D : constant Str_Result := Do_Stop (Stop);
                  begin
                     if not D.Ok then
                        return D;
                     end if;
                  end;
               end if;
            end;
         end if;
         return (Ok => True, Err => US.Null_Unbounded_String);
      end if;
      --  Some(b): write the artifact, converge the service
      declare
         G : constant Str_Result := (True, Artifact.Data);
      begin
         if not G.Ok then
            return G;
         end if;
         declare
            Current : constant Omnid.Artifact_Read.Result := Omnid.Artifact_Read.Read (Boot_Artifact);
            Artifact_Changed : constant Boolean := Current.State = Omnid.Artifact_Read.Absent or else Current.Text /= G.Err;
            Restart_Native : constant Boolean := Artifact.Section.Enabled and then
              (Mode_Transition or else (Artifact.Section.Mode_Native and Artifact_Changed));
            W : Sys.Op_Status;
         begin
            if Current.State = Omnid.Artifact_Read.Unreadable then return Err ("apply bgpd: installed artifact is unreadable"); end if;
            if Restart_Native then
               --  Stop before publishing. If stop fails and the old process
               --  is still running, the previous artifact keeps drift visible
               --  and the next repair retries the restart.
               declare
                  R : constant Bool_R := Running.all;
               begin
                  if not R.Ok then
                     return Err (US.To_String (R.Err));
                  end if;
                  if R.Value then
                     declare
                        A : constant Str_Result := Do_Stop (Stop);
                     begin
                        if not A.Ok then
                           return A;
                        end if;
                     end;
                  end if;
               end;
            end if;
            W := Sys.Atomic_Write (Boot_Artifact, US.To_String (G.Err), 8#600#);
            if not W.Ok then
               return Err (US.To_String (W.Err));
            end if;
            if Restart_Native then
               return Do_Start (Running, Start, Artifact.Section.Mode_Native);
            end if;
            declare
               R : constant Bool_R := Running.all;
            begin
               if not R.Ok then
                  return Err (US.To_String (R.Err));
               end if;
               if Artifact.Section.Enabled then
                  if not R.Value then
                     declare
                        A : constant Str_Result :=
                          Do_Start (Running, Start, Artifact.Section.Mode_Native);
                     begin
                        if not A.Ok then
                           return A;
                        end if;
                     end;
                  elsif Artifact_Changed then
                     --  RELOAD, not restart: established sessions
                     --  and learned routes survive the config
                     --  change
                     declare
                        A : constant Str_Result :=
                          Do_Reload (Reload);
                     begin
                        if not A.Ok then
                           return A;
                        end if;
                     end;
                     --  `tcp md5sig` changes take effect only at a
                     --  session reset.  The artifact is written before
                     --  the reload, so a failed reset must restore the
                     --  previous artifact as durable pending work;
                     --  otherwise the next audit sees the new hash and
                     --  falsely reports convergence without retrying.
                     declare
                        Peers : constant Cfg.Str_Vector.Vector :=
                          Changed_Md5_Peers
                            (US.To_String (Current.Text),
                             US.To_String (G.Err),
                             Artifact.Section);

                        function Restore_Failed_Rotation
                          (Detail : String) return Str_Result
                        is
                           W_Old : constant Sys.Op_Status :=
                             Sys.Atomic_Write
                               (Boot_Artifact,
                                US.To_String (Current.Text), 8#600#);
                           Rollback_Reset_Failed : Boolean := False;
                        begin
                           if not W_Old.Ok then
                              return Err
                                (Detail & "; previous artifact restore "
                                 & "failed: " & US.To_String (W_Old.Err));
                           end if;
                           declare
                              A_Old : constant Str_Result :=
                                Do_Reload (Reload);
                           begin
                              if not A_Old.Ok then
                                 return Err
                                   (Detail & "; previous artifact was "
                                    & "restored, but its reload failed: "
                                    & US.To_String (A_Old.Err));
                              end if;
                           end;
                           --  If some peers reset before the failure,
                           --  put them back on the previous credentials
                           --  too.  Persistent outages leave the old
                           --  artifact in place, so a later audit retries
                           --  the complete rotation instead of skipping it.
                           for J in 1 .. Natural (Sv.Length (Peers)) loop
                              declare
                                 Old_Peer : constant String :=
                                   Sv.Element (Peers, J);
                                 Old_RR   : constant Run_R :=
                                   Neighbor_Reset (Old_Peer);
                              begin
                                 if (not Old_RR.Ok
                                     or else Old_RR.Code /= 0)
                                   and then not Rollback_Reset_Failed
                                 then
                                    Rollback_Reset_Failed := True;
                                    Sys.Syslog
                                      (3, "bgpd: previous-session reset "
                                       & "also failed for " & Old_Peer);
                                 end if;
                              end;
                           end loop;
                           if Rollback_Reset_Failed then
                              return Err
                                (Detail & "; previous artifact restored; "
                                 & "one or more previous-session resets "
                                 & "also failed; rotation remains pending");
                           end if;
                           return Err
                             (Detail & "; previous artifact and sessions "
                              & "restored; rotation remains pending");
                        end Restore_Failed_Rotation;
                     begin
                        for I in 1 .. Natural (Sv.Length (Peers)) loop
                           declare
                              Peer : constant String :=
                                Sv.Element (Peers, I);
                              RR : constant Run_R :=
                                Neighbor_Reset (Peer);
                           begin
                              if not RR.Ok then
                                 return Restore_Failed_Rotation
                                   ("bgpd: md5 changed for " & Peer
                                    & " but session reset failed: "
                                    & US.To_String (RR.Rpc));
                              elsif RR.Code = 0 then
                                 Sys.Syslog (5,
                                   "bgpd: md5 changed for " & Peer
                                   & "; session reset");
                              else
                                 declare
                                    Detail : US.Unbounded_String :=
                                      +Trim_Ws
                                        (US.To_String (RR.Err));
                                 begin
                                    if US.Length (Detail) = 0 then
                                       Detail :=
                                         +Trim_Ws
                                           (US.To_String (RR.Outp));
                                    end if;
                                    return Restore_Failed_Rotation
                                      ("bgpd: md5 changed for " & Peer
                                       & " but session reset failed (exit "
                                       & Img (RR.Code) & ": "
                                       & US.To_String (Detail) & ")");
                                 end;
                              end if;
                           end;
                        end loop;
                     end;
                  end if;
               elsif R.Value then
                  declare
                     A : constant Str_Result := Do_Stop (Stop);
                  begin
                     if not A.Ok then
                        return A;
                     end if;
                  end;
               end if;
            end;
         end;
      end;
      return (Ok => True, Err => US.Null_Unbounded_String);
   end Apply;

   ----------------------------------------------------------------
   --  verify (bgpd.rs:333)
   ----------------------------------------------------------------
   function Verify
     (C             : Cfg.Config_T;
      Boot_Artifact : String;
      Running       : access function return Bool_R;
      Snapshot      : access constant Prepared := null)
     return Str_Result
   is
   begin
      if Snapshot /= null and then not Matches (Snapshot.all, C) then return Err ("wrong BGP snapshot"); end if;
      if not C.Bgpd.Present then
         return (Ok => True, Err => US.Null_Unbounded_String);
      end if;
      declare
         R : constant Bool_R := Running.all;
      begin
         if not R.Ok then
            return Err (US.To_String (R.Err));
         end if;
         if C.Bgpd.Enabled and then not R.Value then
            return Err ("verify bgpd: should be enabled/running "
              & "but is not");
         end if;
         if (not C.Bgpd.Enabled) and then R.Value then
            return Err ("verify bgpd: should be stopped but a "
              & "bgpd process is running");
         end if;
      end;
      declare
         Want : constant Str_Result := (if Snapshot /= null then (True, Snapshot.Data) else Generate (C));
      begin
         if not Want.Ok then
            return Want;
         end if;
         declare
            Have : constant Sys.Read_Result := Sys.Read_Regfile_Capped (Boot_Artifact, Sys.Artifact_Read_Cap);
         begin
            if Have.Kind /= Sys.Read_Ok and then Have.Kind /= Sys.Read_Absent then
               return Err ("verify bgpd: installed artifact is unreadable");
            end if;
            if Want.Err /= Have.Content then
               return Err ("verify bgpd: installed artifact "
                 & "differs from the committed config");
            end if;
         end;
      end;
      return (Ok => True, Err => US.Null_Unbounded_String);
   end Verify;

   ----------------------------------------------------------------
   --  state_line (bgpd.rs:354)
   ----------------------------------------------------------------
   function Observe
     (Boot_Artifact : String;
      Running       : access function return Bool_R)
     return Omnid.Service_Evidence.Result is
      R : constant Bool_R := Running.all;
      F : constant Sys.Read_Result := Sys.Read_Regfile_Capped (Boot_Artifact, Sys.Artifact_Read_Cap);
   begin
      return Service_Evidence.Line ("bgpd=running:", R.Ok, R.Value, F);
   end Observe;

   function State_Line
     (Boot_Artifact : String;
      Running       : access function return Bool_R)
     return String is
      R : constant Service_Evidence.Result := Observe (Boot_Artifact, Running);
   begin return (if R.Ok then US.To_String (R.Text) else "<unknown>"); end State_Line;

   ----------------------------------------------------------------
   --  drift (bgpd.rs:365)
   ----------------------------------------------------------------
   function Drift
     (C             : Cfg.Config_T;
      Old           : Cfg.Config_T;
      Boot_Artifact : String;
      Running       : access function return Bool_R)
     return String
   is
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

   begin
      if not C.Bgpd.Present and then not Old.Bgpd.Present then
         return "[]";
      end if;
      declare
         Want_Running : constant Boolean :=
           (if C.Bgpd.Present then C.Bgpd.Enabled else False);
         R : constant Bool_R := Running.all;
         Is_Running : constant Boolean :=
           (R.Ok and then R.Value);
      begin
         if Want_Running /= Is_Running then
            Emit ("{"
              & Omnid.Jsonx.Jstr ("actual_running") & ":"
              & (if Is_Running then "true" else "false") & ","
              & Omnid.Jsonx.Jstr ("desired_running") & ":"
              & (if Want_Running then "true" else "false") & ","
              & Omnid.Jsonx.Jstr ("service") & ":"
              & Omnid.Jsonx.Jstr ("bgpd") & "}");
         end if;
      end;
      if C.Bgpd.Present then
         declare
            G : constant Str_Result := Generate (C);
         begin
            if G.Ok then
               declare
                  Have : constant Omnid.Artifact_Read.Comparison := Omnid.Artifact_Read.Compare (Boot_Artifact, US.To_String (G.Err));
               begin
                  if Have = Omnid.Artifact_Read.Unknown then
                     Emit ("{" & Omnid.Jsonx.Jstr ("artifact") & ":" & Omnid.Jsonx.Jstr (Artifact_Name) & "," & Omnid.Jsonx.Jstr ("observation") & ":" & Omnid.Jsonx.Jstr ("unreadable") & "}");
                  elsif Have = Omnid.Artifact_Read.Differs then
                     Emit ("{"
                       & Omnid.Jsonx.Jstr ("artifact") & ":"
                       & Omnid.Jsonx.Jstr (Artifact_Name) & ","
                       & Omnid.Jsonx.Jstr ("mismatch") & ":true}");
                  end if;
               end;
            else
               --  an unreadable/invalid md5 secret IS drift —
               --  fixed by `audit --fix` (which reloads) or by
               --  restoring the secret
               Emit ("{"
                 & Omnid.Jsonx.Jstr ("artifact") & ":"
                 & Omnid.Jsonx.Jstr (Artifact_Name) & ","
                 & Omnid.Jsonx.Jstr ("error") & ":"
                 & Omnid.Jsonx.Jstr (US.To_String (G.Err)) & "}");
            end if;
         end;
      end if;
      return "[" & US.To_String (Acc) & "]";
   end Drift;

end Omnid.Bgpd;