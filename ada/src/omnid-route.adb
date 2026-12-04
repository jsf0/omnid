--  Omnid.Route body — the verbatim transcription of
--  src/adapters/route.rs (v1.0.4 bd1694b).
with Ada.Strings.Unbounded;
with Ada.Containers;
with Omnid.Cfg;

package body Omnid.Route is

   package Rmaps renames Cfg.Route_Maps;
   package Imaps renames Cfg.Iface_Maps;

   use type US.Unbounded_String;
   use type Ada.Containers.Count_Type;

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

   function Line_End (Text : String; From : Positive) return Natural is
   begin
      for I in From .. Text'Last loop
         if Text (I) = ASCII.LF then
            return I;
         end if;
      end loop;
      return Text'Last + 1;
   end Line_End;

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

   --  strip a Prefix from the head of S (None when absent)
   function Strip_Prefix (S : String; Prefix : String)
     return String is
   begin
      if S'Length >= Prefix'Length
        and then S (S'First .. S'First + Prefix'Length - 1) = Prefix
      then
         return S (S'First + Prefix'Length .. S'Last);
      end if;
      return "";
   end Strip_Prefix;

   function Strip_Prefix_Ok (S : String; Prefix : String)
     return Boolean is
   begin
      return S'Length >= Prefix'Length
        and then S (S'First .. S'First + Prefix'Length - 1) = Prefix;
   end Strip_Prefix_Ok;

   --  Rust str::trim_end_matches(pat): strip ALL trailing pat
   function Trim_End_Matches (S : String; Pat : String)
     return String is
      Last : Natural := S'Last;
      Plen : constant Natural := Pat'Length;
   begin
      if Plen = 0 then
         return S;
      end if;
      while Last >= S'First + Plen - 1
        and then S (Last - Plen + 1 .. Last) = Pat
      loop
         Last := Last - Plen;
      end loop;
      if Last < S'First then
         return "";
      end if;
      return S (S'First .. Last);
   end Trim_End_Matches;

   function Ends_With (S : String; Pat : String) return Boolean is
   begin
      return S'Length >= Pat'Length
        and then S (S'Last - Pat'Length + 1 .. S'Last) = Pat;
   end Ends_With;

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
                  US.Append (Acc, "\\");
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

   ----------------------------------------------------------------
   --  get (route.rs:51)
   ----------------------------------------------------------------
   function Get (Prefix : String;
                Rg : access function (Q : String) return Run_R)
   return Get_R is
      None_R : constant Get_R :=
        (Ok => True, Present => False,
         Gateway_Present => False, Gateway => US.Null_Unbounded_String,
         Ifc => US.Null_Unbounded_String,
         If_Addr_Present => False, If_Addr => US.Null_Unbounded_String,
         Err => US.Null_Unbounded_String);

      Host_Form : constant Boolean := Ends_With (Prefix, "/32");
      Want_Addr : constant String :=
        Trim_End_Matches (Prefix, "/32");

      R    : constant Run_R := Rg (Prefix);
      Outp : constant String := US.To_String (R.Outp);
      Errs : constant String := US.To_String (R.Err);

      Destination : US.Unbounded_String := US.Null_Unbounded_String;
      Gateway     : US.Unbounded_String := US.Null_Unbounded_String;
      Gateway_Seen : Boolean := False;
      Ifc   : US.Unbounded_String := US.Null_Unbounded_String;
      If_Addr     : US.Unbounded_String := US.Null_Unbounded_String;
      If_Addr_Seen : Boolean := False;

      Pos : Positive := Outp'First;
   begin
      if not R.Ok then
         return (Ok => False, Present => False,
                 Gateway_Present => False,
                 Gateway => US.Null_Unbounded_String,
                 Ifc => US.Null_Unbounded_String,
                 If_Addr_Present => False,
                 If_Addr => US.Null_Unbounded_String,
                 Err => R.Rpc);
      end if;
      if R.Code /= 0 then
         if R.Code < 0 then
            --  helper died to a signal — parent-side pledge problem
            return (Ok => False, Present => False,
                    Gateway_Present => False,
                    Gateway => US.Null_Unbounded_String,
                    Ifc => US.Null_Unbounded_String,
                    If_Addr_Present => False,
                    If_Addr => US.Null_Unbounded_String,
                    Err => +"route get " & Prefix
                      & ": helper killed by signal");
         end if;
         --  route(8) prints "not in table" on STDOUT (stderr may be
         --  empty) — check both
         if Contains (Outp, "not in table")
           or else Contains (Errs, "not in table")
         then
            return None_R;
         end if;
         return (Ok => False, Present => False,
                 Gateway_Present => False,
                 Gateway => US.Null_Unbounded_String,
                 Ifc => US.Null_Unbounded_String,
                 If_Addr_Present => False,
                 If_Addr => US.Null_Unbounded_String,
                 Err => +"route get " & Prefix & ": "
                   & Trim_Ascii (Errs));
      end if;
      --  parse the get-output lines
      while Pos <= Outp'Last + 1 loop
         declare
            E   : constant Natural :=
              (if Pos > Outp'Last then Outp'Last + 1
               else Line_End (Outp, Pos));
            T   : constant String :=
              Trim_Ascii (Outp (Pos .. E - 1));
         begin
            if Strip_Prefix_Ok (T, "destination: ") then
               Destination :=
                 +Trim_Ascii (Strip_Prefix (T, "destination: "));
            elsif Strip_Prefix_Ok (T, "gateway: ") then
               Gateway := +Trim_Ascii (Strip_Prefix (T, "gateway: "));
               Gateway_Seen := True;
            elsif Strip_Prefix_Ok (T, "interface: ") then
               Ifc :=
                 +Trim_Ascii (Strip_Prefix (T, "interface: "));
            elsif Strip_Prefix_Ok (T, "if address: ") then
               If_Addr :=
                 +Trim_Ascii (Strip_Prefix (T, "if address: "));
               If_Addr_Seen := True;
            end if;
            exit when E > Outp'Last;
            Pos := E + 1;
         end;
      end loop;
      if Host_Form and then Destination /= +Want_Addr then
         --  fell through to the default (or a covering) route
         return None_R;
      end if;
      return (Ok => True, Present => True,
              Gateway_Present => Gateway_Seen,
              Gateway => Gateway,
              Ifc => Ifc,
              If_Addr_Present => If_Addr_Seen,
              If_Addr => If_Addr,
              Err => US.Null_Unbounded_String);
   end Get;

   ----------------------------------------------------------------
   --  get_line (route.rs:93)
   ----------------------------------------------------------------
   function Get_Line (Prefix : String;
                     Rg : access function (Q : String) return Run_R)
     return Str_Result
   is
      R : constant Get_R := Get (Prefix, Rg);
   begin
      if not R.Ok then
         return (Ok => False, Err => R.Err);
      end if;
      if not R.Present then
         return (Ok => True, Err => +"absent");
      end if;
      return (Ok => True,
              Err => +(US.To_String (R.Gateway)
                & ":" & US.To_String (R.Ifc)
                & ":" & US.To_String (R.If_Addr)));
   end Get_Line;

   ----------------------------------------------------------------
   --  union_prefixes (route.rs:100)
   ----------------------------------------------------------------
   function Union_Prefixes (C : Cfg.Config_T; Old : Cfg.Config_T)
     return String
   is
      use Rmaps;
      Acc : US.Unbounded_String;
      --  Rust: cfg keys (sorted) + old-only keys, then .sort() —
      --  the end state is FULLY sorted; a merge of the two sorted
      --  key sets produces the same list
      procedure Emit_Sorted is
         A : Rmaps.Cursor := C.Routing.Static_Routes.First;
         B : Rmaps.Cursor := Old.Routing.Static_Routes.First;
      begin
         Acc := US.Null_Unbounded_String;
         loop
            if not Has_Element (A) and then not Has_Element (B) then
               exit;
            elsif Has_Element (A)
              and then (not Has_Element (B) or else Key (A) < Key (B))
            then
               if US.Length (Acc) > 0 then
                  US.Append (Acc, ", ");
               end if;
               US.Append (Acc, Key (A));
               Next (A);
            elsif Has_Element (B) then
               --  old-only (skip if still in the new config)
               if not Rmaps.Contains
                 (C.Routing.Static_Routes, Key (B))
               then
                  if US.Length (Acc) > 0 then
                     US.Append (Acc, ", ");
                  end if;
                  US.Append (Acc, Key (B));
               end if;
               Next (B);
            end if;
         end loop;
      end Emit_Sorted;
   begin
      Emit_Sorted;
      return US.To_String (Acc);
   end Union_Prefixes;

   ----------------------------------------------------------------
   --  primary_addr (route.rs:148)
   ----------------------------------------------------------------
   function Primary_Addr
     (Ifn : String;
      Iface_State : access function (Ifn : String) return Iface_R)
     return Str_Result
   is
      R : constant Iface_R := Iface_State (Ifn);
   begin
      if not R.Ok then
         return (Ok => False, Err => R.Err);
      end if;
      if Cfg.Ipv4_Vector.Is_Empty (R.Addrs) then
         return (Ok => False,
                 Err => +"routing: interface " & Ifn
                   & " has no IPv4 address");
      end if;
      return (Ok => True,
              Err => +R.Addrs.First_Element);
   end Primary_Addr;

   ----------------------------------------------------------------
   --  matches (route.rs:165) + expected_ifa (route.rs:180)
   ----------------------------------------------------------------
   function Matches
     (Live        : Get_R;
      Route       : Cfg.Static_Route_T;
      Expected_Ifa : String) return Boolean
   is
      Ifn : constant String :=
        US.To_String (Route.Ifn);
   begin
      if Route.Gateway_Present then
         return Live.Gateway_Present
           and then Live.Gateway = Route.Gateway;
      end if;
      if Route.Interface_Present then
         return (not Live.Gateway_Present)
           and then US.To_String (Live.Ifc) = Ifn
           and then (if Live.If_Addr_Present
                     then US.To_String (Live.If_Addr) = Expected_Ifa
                     else Expected_Ifa'Length = 0);
      end if;
      return False;
   end Matches;

   function Expected_Ifa
     (Route : Cfg.Static_Route_T;
      Iface_State : access function (Ifn : String) return Iface_R)
     return String
   is
   begin
      if not Route.Interface_Present then
         return "";
      end if;
      declare
         R : constant Str_Result :=
           Primary_Addr (US.To_String (Route.Ifn), Iface_State);
      begin
         if R.Ok then
            return US.To_String (R.Err);
         end if;
         return "";
      end;
   end Expected_Ifa;

   ----------------------------------------------------------------
   --  add_gateway (route.rs:187): the (gateway-token, iface?) pair
   ----------------------------------------------------------------
   function Add_Gateway
     (Route : Cfg.Static_Route_T;
      Iface_State : access function (Ifn : String) return Iface_R)
     return Str_Result
   is
   begin
      if Route.Gateway_Present then
         return (Ok => True, Err => Route.Gateway);
      end if;
      if not Route.Interface_Present then
         return Err ("route has neither gateway nor interface");
      end if;
      declare
         R : constant Str_Result :=
           Primary_Addr (US.To_String (Route.Ifn), Iface_State);
      begin
         if not R.Ok then
            return R;
         end if;
         return (Ok => True, Err => R.Err);
      end;
   end Add_Gateway;

   ----------------------------------------------------------------
   --  validate (route.rs:117)
   ----------------------------------------------------------------
   function Validate
     (C           : Cfg.Config_T;
      Iface_State : access function (Ifn : String) return Iface_R)
     return Str_Result
   is
      use Rmaps;
      use Imaps;
      Cur : Rmaps.Cursor := C.Routing.Static_Routes.First;
   begin
      while Has_Element (Cur) loop
         declare
            Prefix : constant String := Key (Cur);
            Route  : constant Cfg.Static_Route_T := Element (Cur);
         begin
            if Route.Interface_Present then
               declare
                  Ifn : constant String :=
                    US.To_String (Route.Ifn);
                  Ic  : constant Imaps.Cursor :=
                    C.Interfaces.Find (Ifn);
                  Will_Exist : constant Boolean :=
                    (Has_Element (Ic)
                     and then Element (Ic).Create
                     and then not Cfg.Ipv4_Vector.Is_Empty
                                   (Element (Ic).Ips));
                  St  : constant Iface_R := Iface_State (Ifn);
               begin
                  if St.Ok
                    and then not Cfg.Ipv4_Vector.Is_Empty (St.Addrs)
                  then
                     null;   --  live and addressed
                  elsif Will_Exist then
                     null;   --  the interfaces adapter creates it
                  elsif St.Ok then
                     return Err ("routing.static " & Prefix
                       & ": interface " & Ifn
                       & " has no IPv4 address (needed as the "
                       & "-iface gateway)");
                  else
                     return Err ("routing.static " & Prefix
                       & ": interface " & Ifn
                       & " does not exist (declare [interfaces."
                       & Ifn & "] with create = true, or fix the "
                       & "name)");
                  end if;
               end;
            end if;
            Next (Cur);
         end;
      end loop;
      return (Ok => True, Err => US.Null_Unbounded_String);
   end Validate;

   ----------------------------------------------------------------
   --  apply (route.rs:201)
   ----------------------------------------------------------------
   function Apply
     (C           : Cfg.Config_T;
      Old         : Cfg.Config_T;
      Rg          : access function (Q : String) return Run_R;
      Ra          : access function (Q : String;
                                     Gw : String;
                                     Iface : Boolean)
                                  return Run_R;
      Rd          : access function (Q : String) return Run_R;
      Iface_State : access function (Ifn : String) return Iface_R)
     return Str_Result
   is
      use Rmaps;
      Cur : Rmaps.Cursor := C.Routing.Static_Routes.First;
      Old_Cur : Rmaps.Cursor := Old.Routing.Static_Routes.First;
   begin
      --  ensure desired routes present in the desired form
      while Has_Element (Cur) loop
         declare
            Prefix : constant String := Key (Cur);
            Route  : constant Cfg.Static_Route_T := Element (Cur);
            Exp_Ifa : constant String :=
              Expected_Ifa (Route, Iface_State);
            Live : constant Get_R := Get (Prefix, Rg);
         begin
            if not Live.Ok then
               return (Ok => False, Err => Live.Err);
            end if;
            if Live.Present
              and then Matches (Live, Route, Exp_Ifa)
            then
               Next (Cur);
            else
               if Live.Present then
                  --  present but wrong: replace
                  declare
                     D : constant Run_R := Rd (Prefix);
                  begin
                     if not D.Ok then
                        return (Ok => False, Err => D.Rpc);
                     end if;
                     if D.Code /= 0 then
                        return Err ("route delete " & Prefix
                          & " (replace): "
                          & Trim_Ascii (US.To_String (D.Err)));
                     end if;
                  end;
               end if;
               declare
                  Gw    : constant Str_Result :=
                    Add_Gateway (Route, Iface_State);
                  Iface : Boolean := False;
                  Gw_S  : US.Unbounded_String;
               begin
                  if not Gw.Ok then
                     return Gw;
                  end if;
                  Gw_S := Gw.Err;
                  if not Route.Gateway_Present then
                     Iface := True;   --  the interface route form
                  end if;
                  declare
                     A : constant Run_R := Ra (Prefix,
                                               US.To_String (Gw_S),
                                               Iface);
                  begin
                     if not A.Ok then
                        return (Ok => False, Err => A.Rpc);
                     end if;
                     if A.Code /= 0 then
                        return Err ("route add " & Prefix & ": "
                          & Trim_Ascii (US.To_String (A.Err)));
                     end if;
                  end;
                  Next (Cur);
               end;
            end if;
         end;
      end loop;
      --  delete routes that were in the old config only
      while Has_Element (Old_Cur) loop
         if not Rmaps.Contains
           (C.Routing.Static_Routes, Key (Old_Cur))
         then
            declare
               Prefix : constant String := Key (Old_Cur);
               Live   : constant Get_R := Get (Prefix, Rg);
            begin
               if not Live.Ok then
                  return (Ok => False, Err => Live.Err);
               end if;
               if Live.Present then
                  declare
                     D : constant Run_R := Rd (Prefix);
                  begin
                     if not D.Ok then
                        return (Ok => False, Err => D.Rpc);
                     end if;
                     if D.Code /= 0 then
                        return Err ("route delete " & Prefix
                          & ": " & Trim_Ascii (US.To_String (D.Err)));
                     end if;
                  end;
               end if;
            end;
         end if;
         Next (Old_Cur);
      end loop;
      return (Ok => True, Err => US.Null_Unbounded_String);
   end Apply;

   ----------------------------------------------------------------
   --  verify (route.rs:233)
   ----------------------------------------------------------------
   function Verify
     (C           : Cfg.Config_T;
      Rg          : access function (Q : String) return Run_R;
      Iface_State : access function (Ifn : String) return Iface_R)
     return Str_Result
   is
      use Rmaps;
      Cur : Rmaps.Cursor := C.Routing.Static_Routes.First;
   begin
      while Has_Element (Cur) loop
         declare
            Prefix : constant String := Key (Cur);
            Route  : constant Cfg.Static_Route_T := Element (Cur);
            Exp_Ifa : constant String :=
              Expected_Ifa (Route, Iface_State);
            Live : constant Get_R := Get (Prefix, Rg);
         begin
            if not Live.Ok then
               return (Ok => False, Err => Live.Err);
            end if;
            if Live.Present
              and then Matches (Live, Route, Exp_Ifa)
            then
               null;   --  in sync
            elsif Live.Present then
               --  Rust: live gateway={:?} — the Option Debug form
               declare
                  Gw_Dbg : constant String :=
                    (if Live.Gateway_Present
                     then "Some(" & Jstr (US.To_String (Live.Gateway))
                       & ")"
                     else "None");
               begin
                  return Err ("verify route " & Prefix
                    & ": live gateway=" & Gw_Dbg
                    & " interface=" & US.To_String (Live.Ifc)
                    & " != desired");
               end;
            else
               return Err ("verify route " & Prefix & ": missing");
            end if;
            Next (Cur);
         end;
      end loop;
      return (Ok => True, Err => US.Null_Unbounded_String);
   end Verify;

   ----------------------------------------------------------------
   --  Option<String> as JSON
   ----------------------------------------------------------------
   function Opt_Str (Present : Boolean; S : String) return String is
   begin
      if Present then
         return Jstr (S);
      else
         return "null";
      end if;
   end Opt_Str;

   ----------------------------------------------------------------
   --  drift (route.rs:252)
   ----------------------------------------------------------------
   function Drift
     (C           : Cfg.Config_T;
      Old         : Cfg.Config_T;
      Rg          : access function (Q : String) return Run_R;
      Iface_State : access function (Ifn : String) return Iface_R)
     return String
   is
      use Rmaps;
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

      procedure Check (Prefix : String) is
         Route : constant Cfg.Static_Route_T :=
           (if Rmaps.Contains (C.Routing.Static_Routes, Prefix)
            then Rmaps.Element (C.Routing.Static_Routes, Prefix)
            else (Gateway_Present   => False,
                  Gateway           => US.Null_Unbounded_String,
                  Interface_Present => False,
                  Ifn              => US.Null_Unbounded_String));
         Live  : constant Get_R := Get (Prefix, Rg);
         Ok_F  : Boolean;
      begin
         --  get(prefix).ok().flatten() — RPC errors read as absent
         declare
            L : Get_R := (if Live.Ok then Live
                          else (Ok => True, Present => False,
                                Gateway_Present => False,
                                Gateway => US.Null_Unbounded_String,
                                Ifc => US.Null_Unbounded_String,
                                If_Addr_Present => False,
                                If_Addr => US.Null_Unbounded_String,
                                Err => US.Null_Unbounded_String));
         begin
            if Rmaps.Contains (C.Routing.Static_Routes, Prefix)
              and then L.Present
            then
               Ok_F := Matches (L, Route,
                                Expected_Ifa (Route, Iface_State));
            elsif not Rmaps.Contains (C.Routing.Static_Routes, Prefix)
              and then not L.Present
            then
               Ok_F := True;   --  (None, None)
            else
               Ok_F := False;
            end if;
            if not Ok_F then
               --  json!({"prefix", "desired", "actual"}) — keys
               --  sorted by serde_json: actual, desired, prefix
               declare
                  Desired : constant String :=
                    (if Rmaps.Contains
                       (C.Routing.Static_Routes, Prefix)
                     then
                       "{" & Jstr ("gateway") & ":"
                       & Opt_Str (Route.Gateway_Present,
                                  US.To_String (Route.Gateway))
                       & "," & Jstr ("interface") & ":"
                       & Opt_Str (Route.Interface_Present,
                                  US.To_String (Route.Ifn))
                       & "}"
                     else "null");
                  Actual : constant String :=
                    (if L.Present
                     then
                       "{" & Jstr ("gateway") & ":"
                       & Opt_Str (L.Gateway_Present,
                                  US.To_String (L.Gateway))
                       & "," & Jstr ("if_address") & ":"
                       & Opt_Str (L.If_Addr_Present,
                                  US.To_String (L.If_Addr))
                       & "," & Jstr ("interface") & ":"
                       & Jstr (US.To_String (L.Ifc))
                       & "}"
                     else "null");
               begin
                  Emit ("{" & Jstr ("actual") & ":" & Actual
                        & "," & Jstr ("desired") & ":" & Desired
                        & "," & Jstr ("prefix") & ":"
                        & Jstr (Prefix) & "}");
               end;
            end if;
         end;
      end Check;

      --  iterate the sorted union (both maps iterate sorted; the
      --  merge in Union_Prefixes' Emit_Sorted)
      A : Rmaps.Cursor := C.Routing.Static_Routes.First;
      B : Rmaps.Cursor := Old.Routing.Static_Routes.First;
   begin
      loop
         if not Has_Element (A) and then not Has_Element (B) then
            exit;
         elsif Has_Element (A)
           and then (not Has_Element (B) or else Key (A) < Key (B))
         then
            Check (Key (A));
            Next (A);
         elsif Has_Element (B) then
            if not Rmaps.Contains
              (C.Routing.Static_Routes, Key (B))
            then
               Check (Key (B));
            end if;
            Next (B);
         end if;
      end loop;
      return "[" & US.To_String (Acc) & "]";
   end Drift;

end Omnid.Route;
