--  Omnid.Resolver body — the verbatim transcription of
--  src/adapters/resolver.rs (v1.0.4 bd1694b).
with Ada.Directories;
with Ada.Strings.Unbounded;
with Ada.Containers;
with Omnid.Cfg;
with Omnid.Sys;
with Omnid.Artifact_Read;

package body Omnid.Resolver is
   use type Omnid.Artifact_Read.Comparison;
   use type Omnid.Artifact_Read.Status;

   package Maps renames Cfg.Iface_Maps;

   use type US.Unbounded_String;
   use type Ada.Containers.Count_Type;
   use type Sys.Read_Kind;

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   function Err (Msg : String) return Str_Result is
   begin
      return (Ok => False, Err => +Msg);
   end Err;

   ----------------------------------------------------------------
   --  local helpers (declared before use — the W4.3 lesson)
   ----------------------------------------------------------------

   --  the end index (inclusive of the LF) of the line starting at
   --  From, or Text'Last + 1 for a final line without LF
   function Line_End (Text : String; From : Positive) return Natural is
   begin
      for I in From .. Text'Last loop
         if Text (I) = ASCII.LF then
            return I;
         end if;
      end loop;
      return Text'Last + 1;
   end Line_End;

   function Hex2 (V : Natural) return String is
      Hex : constant String := "0123456789abcdef";
   begin
      return (1 => Hex (V / 16 + 1), 2 => Hex (V mod 16 + 1));
   end Hex2;

   --  serde_json string escaping + quotes (the W4.3 rules)
   function Jstr (S : String) return String is
      Acc : US.Unbounded_String;
   begin
      US.Append (Acc, """");
      for I in S'Range loop
         declare
            C : constant Character := S (I);
         begin
            case C is
               when '"' =>
                  US.Append (Acc, "\""");   --  backslash + quote
               when ASCII.SO =>
                  US.Append (Acc, "\b");
               when ASCII.FF =>
                  US.Append (Acc, "\f");
               when ASCII.LF =>
                  US.Append (Acc, "\n");
               when ASCII.CR =>
                  US.Append (Acc, "\r");
               when ASCII.HT =>
                  US.Append (Acc, "\t");
               when '\' =>
                  US.Append (Acc, "\");
               when others =>
                  if Character'Pos (C) < 16#20# then
                     US.Append (Acc,
                       "\u00" & Hex2 (Character'Pos (C)));
                  else
                     US.Append (Acc, (1 => C));
                  end if;
            end case;
         end;
      end loop;
      US.Append (Acc, """");
      return US.To_String (Acc);
   end Jstr;

   --  Rust str::trim
   function Trim_Ascii (S : String) return String is
      First : Positive := S'First;
      Last  : Natural  := S'Last;
   begin
      while First <= Last
        and then (S (First) = ' ' or else S (First) = ASCII.HT
                  or else S (First) = ASCII.LF
                  or else S (First) = ASCII.CR)
      loop
         First := First + 1;
      end loop;
      while Last >= First
        and then (S (Last) = ' ' or else S (Last) = ASCII.HT
                  or else S (Last) = ASCII.LF
                  or else S (Last) = ASCII.CR)
      loop
         Last := Last - 1;
      end loop;
      if First > Last then
         return "";
      end if;
      return S (First .. Last);
   end Trim_Ascii;

   --  does Haystack contain Needle?
   function Contains (Haystack : String; Needle : String)
     return Boolean is
   begin
      if Needle'Length = 0 then
         return True;
      end if;
      if Haystack'Length < Needle'Length then
         return False;
      end if;
      for I in Haystack'First .. Haystack'Last - Needle'Length + 1 loop
         if Haystack (I .. I + Needle'Length - 1) = Needle then
            return True;
         end if;
      end loop;
      return False;
   end Contains;

   --  index of the first occurrence of Needle (0 when absent)
   function Index_Str (Haystack : String; Needle : String)
     return Natural is
   begin
      if Needle'Length = 0 then
         return Haystack'First;
      end if;
      if Haystack'Length < Needle'Length then
         return 0;
      end if;
      for I in Haystack'First .. Haystack'Last - Needle'Length + 1 loop
         if Haystack (I .. I + Needle'Length - 1) = Needle then
            return I;
         end if;
      end loop;
      return 0;
   end Index_Str;

   --  count the lines of S (Rust .lines().count(); a trailing LF
   --  does NOT add an empty line)
   function Line_Count (S : String) return Natural is
      N : Natural := 0;
      Pos : Positive := S'First;
   begin
      if S'Length = 0 then
         return 0;
      end if;
      loop
         N := N + 1;
         declare
            E : constant Natural := Line_End (S, Pos);
         begin
            --  Rust .lines(): a trailing LF does NOT add a line —
            --  the final line (with or without LF) is counted by
            --  the N increment above, then we stop
            exit when E > S'Last;
            exit when E = S'Last;
            Pos := E + 1;
         end;
      end loop;
      return N;
   end Line_Count;

   --  the I-th (1-based) line of S (Rust .lines() semantics)
   function Line_At (S : String; I : Positive) return String is
      N  : Natural := 0;
      Pos : Positive := S'First;
   begin
      loop
         N := N + 1;
         declare
            E : constant Natural := Line_End (S, Pos);
         begin
            if N = I then
               if E > S'Last then
                  return S (Pos .. S'Last);
               end if;
               return S (Pos .. E - 1);
            end if;
            exit when E > S'Last;
            Pos := E + 1;
         end;
      end loop;
      return "";
   end Line_At;

   ----------------------------------------------------------------
   --  dhcp_ifaces (resolver.rs:53): interfaces under omnid-managed
   --  DHCP, sorted (the ordered map iterates sorted).
   ----------------------------------------------------------------
   function Dhcp_Ifaces (C : Cfg.Config_T) return String is
      --  the joined "em0, em1" list (sorted map iteration)
      use Maps;
      Acc : US.Unbounded_String;
      Cur : Maps.Cursor := C.Interfaces.First;
      First : Boolean := True;
   begin
      while Has_Element (Cur) loop
         if Element (Cur).Dhcp then
            if not First then
               US.Append (Acc, ", ");
            end if;
            US.Append (Acc, Key (Cur));
            First := False;
         end if;
         Next (Cur);
      end loop;
      return US.To_String (Acc);
   end Dhcp_Ifaces;

   function Dhcp_Iface_Count (C : Cfg.Config_T)
     return Ada.Containers.Count_Type is
      use Maps;
      N : Ada.Containers.Count_Type := 0;
      Cur : Maps.Cursor := C.Interfaces.First;
   begin
      while Has_Element (Cur) loop
         if Element (Cur).Dhcp then
            N := N + 1;
         end if;
         Next (Cur);
      end loop;
      return N;
   end Dhcp_Iface_Count;

   --  exact element membership in a ", "-joined list (Rust
   --  Vec.iter().any(|m| m == tok) — NOT substring containment)
   function Is_Member (List : String; Tok : String) return Boolean is
      Len : constant Natural := List'Length;
      Tl  : constant Natural := Tok'Length;
   begin
      if Tl = 0 or else Len < Tl then
         return False;
      end if;
      if Len = Tl then
         return List = Tok;
      end if;
      --  List = Tok & ", " & rest
      if List (List'First .. List'First + Tl - 1) = Tok
        and then List (List'First + Tl
                       .. List'First + Tl + 1) = ", "
      then
         return True;
      end if;
      --  rest & ", " & Tok (at the end)
      if List (List'Last - Tl - 1 .. List'Last - Tl) = ", "
        and then List (List'Last - Tl + 1 .. List'Last) = Tok
      then
         return True;
      end if;
      --  interior: ", " & Tok & ", "
      for I in List'First + Tl + 2 .. List'Last - Tl - 1 loop
         if List (I - Tl - 2 .. I - Tl - 1) = ", "
           and then List (I - Tl .. I - 1) = Tok
           and then List (I .. I + 1) = ", "
         then
            return True;
         end if;
      end loop;
      return False;
   end Is_Member;

   --  split the "# resolvd:" tail of a line into whitespace tokens
   procedure Collect_Unmanaged
     (Line      : String;
      Managed   : String;
      Acc       : in out US.Unbounded_String;
      Acc_Count : in out Natural;
      First_Tok : in out US.Unbounded_String)
   is
      --  Line is the text after '# resolvd:'
      Pos : Natural := Line'First;
   begin
      while Pos <= Line'Last loop
         --  skip whitespace
         while Pos <= Line'Last
           and then (Line (Pos) = ' ' or else Line (Pos) = ASCII.HT)
         loop
            Pos := Pos + 1;
         end loop;
         exit when Pos > Line'Last;
         --  take the token
         declare
            Start : constant Natural := Pos;
            Tok   : String (1 .. Line'Last - Pos + 1);
            Len   : Natural := 0;
         begin
            while Pos <= Line'Last
              and then Line (Pos) /= ' '
              and then Line (Pos) /= ASCII.HT
            loop
               Len := Len + 1;
               Tok (Len) := Line (Pos);
               Pos := Pos + 1;
            end loop;
            --  not managed and not already collected
            if not Is_Member (Managed, Tok (1 .. Len))
              and then not Is_Member
                (US.To_String (Acc), Tok (1 .. Len))
            then
               if Acc_Count > 0 then
                  US.Append (Acc, ", ");
               end if;
               if Acc_Count = 0 then
                  First_Tok := +Tok (1 .. Len);
               end if;
               US.Append (Acc, Tok (1 .. Len));
               Acc_Count := Acc_Count + 1;
            end if;
         end;
      end loop;
   end Collect_Unmanaged;

   ----------------------------------------------------------------
   --  generate_dhcpleased
   ----------------------------------------------------------------
   function Generate_Dhcpleased (C : Cfg.Config_T) return String is
      use Maps;
      Acc : US.Unbounded_String;
      Cur : Maps.Cursor := C.Interfaces.First;
   begin
      if Dhcp_Iface_Count (C) > 0 then
         US.Append (Acc, "# GENERATED BY omnid -- DO NOT EDIT."
                    & ASCII.LF);
         while Has_Element (Cur) loop
            if Element (Cur).Dhcp then
               US.Append (Acc, "interface " & Key (Cur) & " {"
                          & ASCII.LF & ASCII.HT & "ignore dns"
                          & ASCII.LF & "}" & ASCII.LF);
            end if;
            Next (Cur);
         end loop;
      end if;
      return US.To_String (Acc);
   end Generate_Dhcpleased;

   ----------------------------------------------------------------
   --  desired_resolv
   ----------------------------------------------------------------
   function Desired_Resolv (C : Cfg.Config_T) return Opt_R is
   begin
      if not (C.Unbound.Present and then C.Unbound.Enabled) then
         return (Present => False, Text => US.Null_Unbounded_String);
      end if;
      return (Present => True,
              Text    => +"nameserver 127.0.0.1"
                & ASCII.LF & "lookup file bind" & ASCII.LF);
   end Desired_Resolv;

   ----------------------------------------------------------------
   --  resolv_prefix_ok (resolver.rs:97): the desired content must
   --  LEAD the live file verbatim; extra trailing lines tolerated.
   ----------------------------------------------------------------
   function Resolv_Prefix_Ok (Live : String; Want : String)
     return Boolean is
      Live_Lines : constant Natural := Line_Count (Live);
      Want_Lines : constant Natural := Line_Count (Want);
   begin
      if Live_Lines < Want_Lines then
         return False;
      end if;
      for I in 1 .. Want_Lines loop
         if Line_At (Live, I) /= Line_At (Want, I) then
            return False;
         end if;
      end loop;
      return True;
   end Resolv_Prefix_Ok;

   ----------------------------------------------------------------
   --  private helpers used above (declared late; see the forward
   --  declarations are NOT needed — they are nested-safe)
   ----------------------------------------------------------------

   --  resolv_show().unwrap_or_default(): Ok(None)/Err -> ""
   function Live_Default (Show : access function return Show_R)
     return US.Unbounded_String is
      R : constant Show_R := Show.all;
   begin
      if R.Ok and then R.Found then
         return R.Value;
      end if;
      return US.Null_Unbounded_String;
   end Live_Default;


   ----------------------------------------------------------------
   --  validate
   ----------------------------------------------------------------
   function Validate
     (C       : Cfg.Config_T;
      Show    : access function return Show_R;
      Running : access function return Bool_R)
     return Str_Result
   is
      use Maps;
      Ifaces : constant String := Dhcp_Ifaces (C);
      Count  : constant Ada.Containers.Count_Type :=
        Dhcp_Iface_Count (C);
   begin
      if Count > 0 then
         declare
            R : constant Bool_R := Running.all;
         begin
            if not R.Ok then
               return Err (US.To_String (R.Err));
            end if;
            if not R.Value then
               return Err ("interfaces " & Ifaces
                 & " (dhcp = true) require dhcpleased, but it is "
                 & "not running (rcctl start dhcpleased)");
            end if;
         end;
      end if;
      --  v0.13.1: the resolvd-war refusal
      if C.Unbound.Present and then C.Unbound.Enabled then
         declare
            Managed : constant String := Dhcp_Ifaces (C);
            Live    : constant String :=
              US.To_String (Live_Default (Show));
            Acc       : US.Unbounded_String;
            N         : Natural := 0;
            First_Tok : US.Unbounded_String :=
              US.Null_Unbounded_String;
            Pos       : Positive := Live'First;
         begin
            --  for every line containing "# resolvd:"
            while Pos <= Live'Last + 1 loop
               declare
                  E   : constant Natural :=
                    (if Pos > Live'Last then Live'Last + 1
                     else Line_End (Live, Pos));
                  Lin : constant String :=
                    Live (Pos .. E - 1);
                  Idx : constant Natural :=
                    Index_Str (Lin, "# resolvd:");
               begin
                  if Idx >= Lin'First then
                     Collect_Unmanaged
                       (Lin (Idx + 10 .. Lin'Last),
                        Managed, Acc, N, First_Tok);
                  end if;
                  exit when E > Live'Last;
                  Pos := E + 1;
               end;
            end loop;
            if N > 0 then
               --  First_Tok is Rust's unmanaged[0] — the raw
               --  collected token, not a re-split of the joined
               --  list (the re-split kept the trailing comma)
               return Err ("unbound is enabled but resolvd is "
                 & "still learning WAN DNS from unmanaged DHCP "
                 & "on " & US.To_String (Acc) & " — resolvd "
                 & "rewrites /etc/resolv.conf with its servers "
                 & "first, so the local unbound can never hold "
                 & "it. Manage the WAN interface (e.g. "
                 & "[interfaces." & US.To_String (First_Tok)
                 & "] dhcp = true -> 'ignore dns' in "
                 & "dhcpleased.conf) or disable [unbound].");
            end if;
         end;
      end if;
      return (Ok => True, Err => US.Null_Unbounded_String);
   end Validate;

   ----------------------------------------------------------------
   --  apply
   ----------------------------------------------------------------
   function Apply
     (C                  : Cfg.Config_T;
      Old                : Cfg.Config_T;
      Dhcpleased_Artifact : String;
      Resolv_Artifact     : String;
      Resolv_Seed         : String;
      Show                : access function return Show_R;
      Running             : access function return Bool_R;
      Deploy              : access function (Path : String)
                                  return Deploy_R) return Str_Result
   is
      pragma Unreferenced (Old);
   begin
      --  dhcpleased.conf artifact (only while any dhcp iface
      --  exists; otherwise the installer seed stays)
      if Dhcp_Iface_Count (C) > 0 then
         declare
            Text : constant String := Generate_Dhcpleased (C);
            Current : constant Omnid.Artifact_Read.Result := Omnid.Artifact_Read.Read (Dhcpleased_Artifact);
         begin
            if Current.State = Omnid.Artifact_Read.Unreadable then return Err ("apply resolver: dhcpleased artifact is unreadable"); end if;
            if Current.Text /= +Text then
               declare
                  W : constant Sys.Op_Status :=
                    Sys.Atomic_Write (Dhcpleased_Artifact,
                                      Text, 8#600#);
               begin
                  if not W.Ok then
                     return Err (US.To_String (W.Err));
                  end if;
               end;
            end if;
         end;
      end if;

      --  resolv.conf: managed only while unbound is enabled
      declare
         Want : constant Opt_R := Desired_Resolv (C);
      begin
         if not Want.Present then
            --  Unmanaged now: one-shot restore of the operator's
            --  content when the live file still points at the
            --  local resolver
            if Ada.Directories.Exists (Resolv_Seed) then
               declare
                  Live : constant String :=
                    US.To_String (Live_Default (Show));
               begin
                  if Contains (Live, "nameserver 127.0.0.1") then
                     declare
                        Seed_R : constant Sys.Read_Result :=
                          Sys.Read_Regfile_Capped (Resolv_Seed, Sys.Resolver_Read_Cap);
                     begin
                        if Seed_R.Kind = Sys.Read_Absent then
                           --  Ok(None) -> "resolv seed X: missing"
                           return Err ("resolv seed "
                             & Resolv_Seed & ": missing");
                        elsif Seed_R.Kind /= Sys.Read_Ok then
                           --  Err(e) -> "resolv seed: {e}" — the
                           --  sys.rs error-text domain (W4.1);
                           --  not differentially asserted
                           return Err ("resolv seed: "
                             & Sys.Read_Kind'Image (Seed_R.Kind));
                        end if;
                        declare
                           W : constant Sys.Op_Status :=
                             Sys.Atomic_Write
                               (Resolv_Artifact,
                                US.To_String (Seed_R.Content),
                                8#600#);
                        begin
                           if not W.Ok then
                              return Err (US.To_String (W.Err));
                           end if;
                        end;
                        declare
                           D : constant Deploy_R :=
                             Deploy (Resolv_Artifact);
                        begin
                           if not D.Ok then
                              return Err (US.To_String (D.Rpc));
                           end if;
                           if D.Code /= 0 then
                              return Err ("resolv restore: "
                                & Trim_Ascii
                                    (US.To_String (D.Err)));
                           end if;
                        end;
                     end;
                  end if;
               end;
            end if;
            return (Ok => True, Err => US.Null_Unbounded_String);
         else
            declare
               Live : constant String :=
                 US.To_String (Live_Default (Show));
            begin
               if not Resolv_Prefix_Ok
                 (Live, US.To_String (Want.Text))
               then
                  declare
                     W : constant Sys.Op_Status :=
                       Sys.Atomic_Write
                         (Resolv_Artifact,
                          US.To_String (Want.Text), 8#600#);
                  begin
                     if not W.Ok then
                        return Err (US.To_String (W.Err));
                     end if;
                  end;
                  declare
                     D : constant Deploy_R :=
                       Deploy (Resolv_Artifact);
                  begin
                     if not D.Ok then
                        return Err (US.To_String (D.Rpc));
                     end if;
                     if D.Code /= 0 then
                        return Err ("resolv deploy: "
                          & Trim_Ascii (US.To_String (D.Err)));
                     end if;
                  end;
               end if;
               return (Ok => True, Err => US.Null_Unbounded_String);
            end;
         end if;
      end;
   end Apply;

   ----------------------------------------------------------------
   --  verify
   ----------------------------------------------------------------
   function Verify
     (C                  : Cfg.Config_T;
      Dhcpleased_Artifact : String;
      Resolv_Seed         : String;
      Show                : access function return Show_R;
      Running             : access function return Bool_R)
     return Str_Result
   is
      Count : constant Ada.Containers.Count_Type :=
        Dhcp_Iface_Count (C);
   begin
      if Count > 0 then
         declare
            R : constant Bool_R := Running.all;
         begin
            if not R.Ok then
               return Err (US.To_String (R.Err));
            end if;
            if not R.Value then
               return Err ("verify resolver: dhcpleased is not "
                 & "running (required by dhcp = true interfaces)");
            end if;
         end;
         declare
            Want : constant String := Generate_Dhcpleased (C);
            Have : constant Omnid.Artifact_Read.Comparison := Omnid.Artifact_Read.Compare (Dhcpleased_Artifact, Want);
         begin
            if Have = Omnid.Artifact_Read.Unknown then return Err ("verify resolver: dhcpleased artifact is unreadable"); end if;
            if Have = Omnid.Artifact_Read.Differs then
               return Err ("verify resolver: dhcpleased.conf artifact differs from the committed config");
            end if;
         end;
      end if;
      declare
         Want : constant Opt_R := Desired_Resolv (C);
      begin
         if not Want.Present then
            return (Ok => True, Err => US.Null_Unbounded_String);
         end if;
         declare
            Live : constant String :=
              US.To_String (Live_Default (Show));
         begin
            if not Resolv_Prefix_Ok
              (Live, US.To_String (Want.Text))
            then
               return Err ("verify resolver: /etc/resolv.conf "
                 & "does not lead with the local unbound");
            end if;
         end;
      end;
      return (Ok => True, Err => US.Null_Unbounded_String);
   end Verify;

   ----------------------------------------------------------------
   --  state_line (the v0.13.1 artifact-hash form)
   ----------------------------------------------------------------
   function Observe
     (Resolv_Artifact : String;
      Running         : access function return Bool_R)
     return Omnid.Service_Evidence.Result is
      R : constant Bool_R := Running.all;
      F : constant Sys.Read_Result := Sys.Read_Regfile_Capped (Resolv_Artifact, Sys.Resolver_Read_Cap);
   begin
      return Service_Evidence.Line ("resolver=dhcpleased:", R.Ok, R.Value, F);
   end Observe;

   function State_Line
     (Resolv_Artifact : String;
      Running         : access function return Bool_R)
     return String is
      R : constant Service_Evidence.Result := Observe (Resolv_Artifact, Running);
   begin return (if R.Ok then US.To_String (R.Text) else "<unknown>"); end State_Line;

   ----------------------------------------------------------------
   --  drift
   ----------------------------------------------------------------
   function Drift
     (C                  : Cfg.Config_T;
      Dhcpleased_Artifact : String;
      Resolv_Seed         : String;
      Show                : access function return Show_R;
      Running             : access function return Bool_R)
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
      if Dhcp_Iface_Count (C) > 0 then
         declare
            R : constant Bool_R := Running.all;
         begin
            if not (R.Ok and then R.Value) then
               --  json!({"service": "dhcpleased", "running":
               --  false}) -> keys sorted: running,service
               Emit ("{" & Jstr ("running") & ":false,"
                      & Jstr ("service") & ":"
                      & Jstr ("dhcpleased") & "}");
            end if;
         end;
         declare
            Want : constant String := Generate_Dhcpleased (C);
            Have : constant Omnid.Artifact_Read.Comparison := Omnid.Artifact_Read.Compare (Dhcpleased_Artifact, Want);
         begin
            if Have = Omnid.Artifact_Read.Unknown then
               Emit ("{" & Jstr ("artifact") & ":" & Jstr (Dhcpleased_Artifact_Name) & "," & Jstr ("observation") & ":" & Jstr ("unreadable") & "}");
            elsif Have = Omnid.Artifact_Read.Differs then
               Emit ("{" & Jstr ("artifact") & ":"
                      & Jstr (Dhcpleased_Artifact_Name) & ","
                      & Jstr ("mismatch") & ":true}");
            end if;
         end;
      end if;
      declare
         Want : constant Opt_R := Desired_Resolv (C);
      begin
         if Want.Present then
            declare
               Live : constant String :=
                 US.To_String (Live_Default (Show));
            begin
               if not Resolv_Prefix_Ok
                 (Live, US.To_String (Want.Text))
               then
                  Emit ("{" & Jstr ("file") & ":"
                         & Jstr (Resolv_System_Conf) & ","
                         & Jstr ("mismatch") & ":true}");
               end if;
            end;
         end if;
      end;
      return "[" & US.To_String (Acc) & "]";
   end Drift;

end Omnid.Resolver;