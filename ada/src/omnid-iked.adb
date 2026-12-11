--  Omnid.Iked body — the verbatim transcription of
--  src/adapters/iked.rs (v0.12.0) + model.rs's resolve_iked_psk.
with Ada.Strings.Unbounded;
with Ada.Containers;
with Omnid.Cfg;
with Omnid.Jsonx;
with Omnid.Sys;
with Omnid.Valid;

package body Omnid.Iked is

   package Sv  renames Cfg.Str_Vector;
   package Pv  renames Cfg.Policy_Vector;
   package Sys renames Omnid.Sys;

   use type US.Unbounded_String;
   use type Ada.Containers.Count_Type;
   use type Sys.Read_Kind;
   use type Cfg.Str_Vector.Vector;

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

   --  Rust str::trim: ASCII whitespace both ends.  (Rust trims
   --  Unicode whitespace; the corpus is ASCII — recorded as a
   --  protocol limit of the differential, out-of-corpus input.)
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

   --  Rust {:?} of a &str, for the corpus domain (printable ASCII
   --  plus the common escapes; Rust also renders other control
   --  characters as \u{..} — out of corpus, kinds-only there)
   function Dq (S : String) return String is
      Acc : US.Unbounded_String;
   begin
      US.Append (Acc, '"');
      for I in S'Range loop
         if S (I) = '\' then
            US.Append (Acc, "\\");
         elsif S (I) = '"' then
            --  backslash + quote: no escapes in Ada strings —
            --  build it from character literals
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

   --  Rust e.split(' ').next().unwrap_or(""): the run before the
   --  FIRST SPACE (space only, not any whitespace); "" for the
   --  empty string or a leading space
   function First_Token (E : String) return String is
   begin
      for I in E'Range loop
         if E (I) = ' ' then
            declare
               T : constant String := E (E'First .. I - 1);
            begin
               return T;
            end;
         end if;
      end loop;
      declare
         T : constant String := E;
      begin
         return T;
      end;
   end First_Token;

   --  rebase to the 1-based core domain (the W4.2 idiom)
   Max_Core_Input : constant := Omnid.Valid.Max_Input;

   function Core_Msg (S : String) return String is
      Msg : constant String (1 .. S'Length) := S;
   begin
      return Msg;
   end Core_Msg;

   ----------------------------------------------------------------
   --  resolve_iked_psk (model.rs:818) — IN THE BODY: the path
   --  fence DECISION runs the PROVED core (Omnid.Valid.Valid_
   --  Secret_Path, the v1.0.2 traversal fence; error text is
   --  rendered by the reference arm), then read_secret_file's
   --  guarded read + the even-length-hex content rules.
   ----------------------------------------------------------------
   Secrets_Dir : constant String := "/var/omnid/secrets";

   function Resolve_Iked_Psk (F : String) return Str_Result is
      Path_Ok : Boolean;
   begin
      --  the fence: the proved core owns the decision
      if F'Length <= Max_Core_Input then
         Path_Ok := Omnid.Valid.Valid_Secret_Path (Core_Msg (F));
      else
         Path_Ok := False;
      end if;
      if not Path_Ok then
         --  render the reference error (valid_secret_path_rust):
         --  prefix, then name; the arms are disjoint
         if F'Length < Secrets_Dir'Length + 1
           or else F (F'First .. F'First + Secrets_Dir'Length - 1)
                      /= Secrets_Dir
           or else F (F'First + Secrets_Dir'Length) /= '/'
         then
            return Err ("secret path must be under "
              & Secrets_Dir & " (got " & Dq (F) & ")");
         end if;
         declare
            Name : constant String :=
              F (F'First + Secrets_Dir'Length + 1 .. F'Last);
         begin
            if Name'Length = 0 or else Name'Length > 48
              or else Has_Sub (Name, "..") or else Has_Sub (Name, "/")
            then
               return Err ("bad secret name " & Dq (Name));
            elsif not Is_Alnum (Name (Name'First)) then
               return Err ("bad secret name " & Dq (Name)
                 & " (must start alphanumeric)");
            else
               for I in Name'Range loop
                  if not Is_Alnum (Name (I))
                    and then Name (I) /= '.'
                    and then Name (I) /= '-'
                    and then Name (I) /= '_'
                  then
                     return Err ("bad secret name " & Dq (Name));
                  end if;
               end loop;
            end if;
         end;
      end if;
      --  read_secret_file (model.rs:999): the guarded read
      declare
         R : constant Sys.Read_Result := Sys.Read_Regfile_Capped (F, Sys.Secret_Read_Cap);
      begin
         if R.Kind = Sys.Read_Absent then
            return Err ("secret file " & F
              & " missing (create it with `omnid secret set`)");
         elsif R.Kind = Sys.Read_Too_Big then
            return Err ("secret file " & F & " too large");
         elsif R.Kind /= Sys.Read_Ok then
            --  the Rust propagates sys::read_regfile's Err text;
            --  the Ada sys layer is kinds-only — recorded
            --  divergence (out of corpus; never fires live with
            --  a well-formed store)
            return Err ("secret file " & F
              & ": read error (" & Sys.Read_Kind'Image (R.Kind) & ")");
         end if;
         declare
            T : constant String :=
              Trim_Ws (US.To_String (R.Content));
         begin
            if T'Length = 0 then
               return Err ("secret file " & F & " is empty");
            end if;
            if T'Length > 4096 then
               return Err ("secret file " & F & " too large");
            end if;
            --  the content rules: even-length bare hex, <= 2048
            if T'Length mod 2 /= 0 or else T'Length > 2048 then
               return Err (F & ": psk must be an even-length hex "
                 & "string of up to 2048 chars ("
                 & Img (T'Length) & " got)");
            end if;
            for I in T'Range loop
               if not Is_Hex_Digit (T (I)) then
                  return Err (F & ": psk must contain only hex "
                    & "digits (bare hex; the 0x prefix is added "
                    & "by omnid)");
               end if;
            end loop;
            return (Ok => True, Err => +T);
         end;
      end;
   end Resolve_Iked_Psk;

   ----------------------------------------------------------------
   --  emit_policy (iked.rs:67): one policy as a single-line
   --  iked.conf statement, every clause in its grammar position
   --  (iked.conf(5) is STRICTLY POSITIONAL, parse.y ikev2rule).
   ----------------------------------------------------------------
   function Emit_Policy (P : Cfg.Iked_Policy_T) return Str_Result is
      Sas       : Cfg.Str_Vector.Vector;
      Lifetimes : Cfg.Str_Vector.Vector;
      Cfgs      : Cfg.Str_Vector.Vector;
      Ifaces    : Cfg.Str_Vector.Vector;
      Filters   : Cfg.Str_Vector.Vector;
      Acc       : US.Unbounded_String;
   begin
      --  bucket every extra by its first token
      for I in 1 .. Natural (Sv.Length (P.Extra)) loop
         declare
            E : constant String := Sv.Element (P.Extra, I);
            T : constant String := First_Token (E);
         begin
            if T = "ikesa" or else T = "childsa" then
               Sv.Append (Sas, E);
            elsif T = "lifetime" then
               Sv.Append (Lifetimes, E);
            elsif T = "config" then
               Sv.Append (Cfgs, E);
            elsif T = "iface" then
               Sv.Append (Ifaces, E);
            elsif T = "tag" or else T = "tap" then
               Sv.Append (Filters, E);
            else
               return Err ("iked: extra clause " & Dq (T)
                 & " is not a known policy body position "
                 & "(iked.conf(5) is positional; allowed first "
                 & "tokens: ikesa, childsa, lifetime, config, "
                 & "iface, tag, tap)");
            end if;
         end;
      end loop;
      --  hosts -> peers
      US.Append (Acc, "ikev2 ");
      US.Append (Acc, '"');
      US.Append (Acc, US.To_String (P.Name));
      US.Append (Acc, '"');
      if P.Proto_Present then
         US.Append (Acc, ' ');
         US.Append (Acc, US.To_String (P.Proto));
      end if;
      US.Append (Acc, " from ");
      US.Append (Acc, US.To_String (P.From_Sel));
      US.Append (Acc, " to ");
      US.Append (Acc, US.To_String (P.To_Sel));
      if P.Local_Present then
         US.Append (Acc, " local ");
         US.Append (Acc, US.To_String (P.Local));
      end if;
      if P.Peer_Present then
         US.Append (Acc, " peer ");
         US.Append (Acc, US.To_String (P.Peer));
      end if;
      --  ike_sas -> child_sas (operator order preserved per bucket)
      for I in 1 .. Natural (Sv.Length (Sas)) loop
         US.Append (Acc, ' ');
         US.Append (Acc, Sv.Element (Sas, I));
      end loop;
      --  ids
      if P.Srcid_Present then
         US.Append (Acc, " srcid ");
         US.Append (Acc, US.To_String (P.Srcid));
      end if;
      if P.Dstid_Present then
         US.Append (Acc, " dstid ");
         US.Append (Acc, US.To_String (P.Dstid));
      end if;
      --  lifetimes
      for I in 1 .. Natural (Sv.Length (Lifetimes)) loop
         US.Append (Acc, ' ');
         US.Append (Acc, Sv.Element (Lifetimes, I));
      end loop;
      --  ikeauth: the PSK literal (hex takes the 0x prefix; the
      --  store holds the bare hex).  Fail-closed on a bad/missing
      --  secret — the commit dies at generate.
      if P.Psk_File_Present then
         declare
            R : constant Str_Result :=
              Resolve_Iked_Psk (US.To_String (P.Psk_File));
         begin
            if not R.Ok then
               return R;
            end if;
            US.Append (Acc, " psk 0x");
            US.Append (Acc, US.To_String (R.Err));
         end;
      end if;
      --  ikecfg -> iface -> filters
      for I in 1 .. Natural (Sv.Length (Cfgs)) loop
         US.Append (Acc, ' ');
         US.Append (Acc, Sv.Element (Cfgs, I));
      end loop;
      for I in 1 .. Natural (Sv.Length (Ifaces)) loop
         US.Append (Acc, ' ');
         US.Append (Acc, Sv.Element (Ifaces, I));
      end loop;
      for I in 1 .. Natural (Sv.Length (Filters)) loop
         US.Append (Acc, ' ');
         US.Append (Acc, Sv.Element (Filters, I));
      end loop;
      US.Append (Acc, ASCII.LF);
      return (Ok => True, Err => Acc);
   end Emit_Policy;

   ----------------------------------------------------------------
   --  generate (iked.rs:150)
   ----------------------------------------------------------------
   function Generate (C : Cfg.Config_T) return Str_Result is
      Acc : US.Unbounded_String;
   begin
      if not C.Iked.Present then
         return (Ok => True, Err => US.Null_Unbounded_String);
      end if;
      US.Append (Acc, "# GENERATED BY omnid -- DO NOT EDIT. Hand "
        & "edits are detected by" & ASCII.LF);
      US.Append (Acc, "# `omnid audit` and reverted with `omnid "
        & "audit --fix`." & ASCII.LF);
      --  raw globals first (iked.conf(5): globals before policies)
      for I in 1 .. Natural (Sv.Length (C.Iked.Globals)) loop
         US.Append (Acc, Sv.Element (C.Iked.Globals, I));
         US.Append (Acc, ASCII.LF);
      end loop;
      for I in 1 .. Natural (Pv.Length (C.Iked.Policies)) loop
         declare
            R : constant Str_Result :=
              Emit_Policy (Pv.Element (C.Iked.Policies, I));
         begin
            if not R.Ok then
               return R;
            end if;
            US.Append (Acc, US.To_String (R.Err));
         end;
      end loop;
      return (Ok => True, Err => Acc);
   end Generate;

   ----------------------------------------------------------------
   --  validate (iked.rs:173): `iked -n` over the artifact text
   ----------------------------------------------------------------
   function Validate
     (C    : Cfg.Config_T;
      Test : access function (Text : String) return Run_R)
     return Str_Result
   is
   begin
      if not C.Iked.Present then
         return (Ok => True, Err => US.Null_Unbounded_String);
      end if;
      declare
         G : constant Str_Result := Generate (C);
      begin
         if not G.Ok then
            return G;
         end if;
         declare
            R : constant Run_R :=
              Test (US.To_String (G.Err));
         begin
            if not R.Ok then
               return Err (US.To_String (R.Rpc));
            end if;
            if R.Code = 0 then
               return (Ok => True, Err => US.Null_Unbounded_String);
            end if;
            declare
               Detail : US.Unbounded_String :=
                 +Trim_Ws (US.To_String (R.Err));
            begin
               if US.Length (Detail) = 0 then
                  Detail := +Trim_Ws (US.To_String (R.Outp));
               end if;
               return Err ("iked -n rejected the config: "
                 & US.To_String (Detail));
            end;
         end;
      end;
   end Validate;

   ----------------------------------------------------------------
   --  the service-control helpers (iked.rs:199-232)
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
         return Err ("iked stop: " & Trim_Ws (US.To_String (D.Err)));
      end if;
      return (Ok => True, Err => US.Null_Unbounded_String);
   end Do_Stop;

   function Do_Start
     (Running : access function return Bool_R;
      Start   : access function return Run_R)
     return Str_Result
   is
      S : constant Run_R := Start.all;
   begin
      if not S.Ok then
         return Err (US.To_String (S.Rpc));
      end if;
      --  iked daemonizes; a nonzero exit is a pre-daemonize
      --  failure (config, privileges, sockets)
      if S.Code /= 0 then
         return Err ("iked start: " & Trim_Ws (US.To_String (S.Err)));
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
      return Err ("iked did not come up after start");
   end Do_Start;

   --  reload via ikectl (NOT SIGHUP — iked's children would die)
   function Do_Reload (Reload : access function return Run_R)
     return Str_Result
   is
      S : constant Run_R := Reload.all;
   begin
      if not S.Ok then
         return Err (US.To_String (S.Rpc));
      end if;
      if S.Code /= 0 then
         return Err ("ikectl reload: " & Trim_Ws (US.To_String (S.Err)));
      end if;
      --  bounded wait for the reload to land
      delay 0.3;
      return (Ok => True, Err => US.Null_Unbounded_String);
   end Do_Reload;

   ----------------------------------------------------------------
   --  apply (iked.rs:237)
   ----------------------------------------------------------------
   function Apply
     (C             : Cfg.Config_T;
      Old           : Cfg.Config_T;
      Boot_Artifact : String;
      Running       : access function return Bool_R;
      Show          : access function return Show_R;
      Deploy        : access function (Text : String) return Run_R;
      Stop          : access function return Run_R;
      Start         : access function return Run_R;
      Reload        : access function return Run_R) return Str_Result
   is
      pragma Unreferenced (Boot_Artifact);
      Was_Managed : constant Boolean := Old.Iked.Present;
   begin
      if not C.Iked.Present then
         --  leaving the config entirely: stop the service if we
         --  managed it (managed-subset teardown)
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
      --  Some(i): write the artifact, converge the service
      declare
         G : constant Str_Result := Generate (C);
      begin
         if not G.Ok then
            return G;
         end if;
         declare
            S      : constant Show_R := Show.all;
            Current : US.Unbounded_String;
         begin
            if not S.Ok then
               return Err (US.To_String (S.Rpc));
            end if;
            if S.Present then
               Current := S.Content;
            else
               Current := US.Null_Unbounded_String;
            end if;
            declare
               Artifact_Changed : constant Boolean := Current /= G.Err;
               --  the artifact is root-owned forever
               --  (check_secrecy) — the PARENT installs it in
               --  place; tmp+rename is unusable (a rename would
               --  re-own the file to the child)
               D : constant Run_R :=
                 Deploy (US.To_String (G.Err));
            begin
               if not D.Ok then
                  return Err (US.To_String (D.Rpc));
               end if;
               if D.Code /= 0 then
                  return Err ("iked artifact deploy: "
                    & Trim_Ws (US.To_String (D.Err)));
               end if;
               declare
                  R : constant Bool_R := Running.all;
               begin
                  if not R.Ok then
                     return Err (US.To_String (R.Err));
                  end if;
                  if C.Iked.Enabled then
                     if not R.Value then
                        declare
                           A : constant Str_Result :=
                             Do_Start (Running, Start);
                        begin
                           if not A.Ok then
                              return A;
                           end if;
                        end;
                     elsif Artifact_Changed then
                        declare
                           A : constant Str_Result :=
                             Do_Reload (Reload);
                        begin
                           if not A.Ok then
                              return A;
                           end if;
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
      end;
      return (Ok => True, Err => US.Null_Unbounded_String);
   end Apply;

   ----------------------------------------------------------------
   --  verify (iked.rs:283)
   ----------------------------------------------------------------
   function Verify
     (C             : Cfg.Config_T;
      Boot_Artifact : String;
      Running       : access function return Bool_R;
      Show          : access function return Show_R)
     return Str_Result
   is
      pragma Unreferenced (Boot_Artifact);
   begin
      if not C.Iked.Present then
         return (Ok => True, Err => US.Null_Unbounded_String);
      end if;
      declare
         R : constant Bool_R := Running.all;
      begin
         if not R.Ok then
            return Err (US.To_String (R.Err));
         end if;
         if C.Iked.Enabled and then not R.Value then
            return Err ("verify iked: should be enabled/running "
              & "but is not");
         end if;
         if (not C.Iked.Enabled) and then R.Value then
            return Err ("verify iked: should be stopped but an "
              & "iked process is running");
         end if;
      end;
      declare
         Want : constant Str_Result := Generate (C);
      begin
         if not Want.Ok then
            return Want;
         end if;
         declare
            S    : constant Show_R := Show.all;
            Have : US.Unbounded_String;
         begin
            if not S.Ok then
               return Err (US.To_String (S.Rpc));
            end if;
            if S.Present then
               Have := S.Content;
            end if;
            if Want.Err /= Have then
               return Err ("verify iked: installed artifact "
                 & "differs from the committed config");
            end if;
         end;
      end;
      return (Ok => True, Err => US.Null_Unbounded_String);
   end Verify;

   ----------------------------------------------------------------
   --  state_line (iked.rs:304)
   ----------------------------------------------------------------
   function State_Line
     (Boot_Artifact : String;
      Running       : access function return Bool_R;
      Show          : access function return Show_R)
     return String
   is
      pragma Unreferenced (Boot_Artifact);
      R : constant Bool_R := Running.all;
      Is_Running : constant Boolean := (R.Ok and then R.Value);
      Artifact   : US.Unbounded_String;
   begin
      declare
         S : constant Show_R := Show.all;
      begin
         if S.Ok and then S.Present then
            declare
               H : constant Sys.Hash_Result :=
                 Sys.Sha256_Hex (US.To_String (S.Content));
            begin
               if H.Ok then
                  Artifact := +H.Hex;
               else
                  Artifact := +"<none>";
               end if;
            end;
         else
            Artifact := +"<none>";
         end if;
      end;
      return "iked=running:"
        & (if Is_Running then "true" else "false")
        & ",artifact:" & US.To_String (Artifact);
   end State_Line;

   ----------------------------------------------------------------
   --  drift (iked.rs:316)
   ----------------------------------------------------------------
   function Drift
     (C             : Cfg.Config_T;
      Old           : Cfg.Config_T;
      Boot_Artifact : String;
      Running       : access function return Bool_R;
      Show          : access function return Show_R)
     return String
   is
      pragma Unreferenced (Boot_Artifact);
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
      if not C.Iked.Present and then not Old.Iked.Present then
         return "[]";
      end if;
      declare
         Want_Running : constant Boolean :=
           (if C.Iked.Present then C.Iked.Enabled else False);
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
              & Omnid.Jsonx.Jstr ("iked") & "}");
         end if;
      end;
      if C.Iked.Present then
         declare
            G : constant Str_Result := Generate (C);
         begin
            if G.Ok then
               declare
                  S    : constant Show_R := Show.all;
                  Have : US.Unbounded_String;
               begin
                  --  .ok().flatten().unwrap_or_default(): a Show
                  --  error reads as absence
                  if S.Ok and then S.Present then
                     Have := S.Content;
                  end if;
                  if G.Err /= Have then
                     Emit ("{"
                       & Omnid.Jsonx.Jstr ("artifact") & ":"
                       & Omnid.Jsonx.Jstr (Artifact_Name) & ","
                       & Omnid.Jsonx.Jstr ("mismatch") & ":true}");
                  end if;
               end;
            else
               --  an unreadable/invalid PSK secret IS drift —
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

end Omnid.Iked;
