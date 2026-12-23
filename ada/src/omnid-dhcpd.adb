with Omnid.Boundary.Fields;
--  Omnid.Dhcpd body — the verbatim transcription of
--  src/adapters/dhcpd.rs (v1.0.4 bd1694b).
with Ada.Strings.Unbounded;
with Ada.Containers;
with Interfaces;
with Interfaces.C;
with Omnid.Cfg;
with Omnid.Csys;
with Omnid.Jsonx;
with Omnid.Sys;
with Omnid.Artifact_Read;

package body Omnid.Dhcpd is
   use type Omnid.Artifact_Read.Comparison;
   use type Omnid.Artifact_Read.Status;
   package BF renames Omnid.Boundary.Fields;

   package Sv    renames Cfg.Str_Vector;
   package Sys   renames Omnid.Sys;

   use type Interfaces.Unsigned_64;
   use type Interfaces.C.int;
   use type Omnid.Csys.Open_Flags_T;
   use type Interfaces.Unsigned_32;

   --  Keep each privileged DHCP validation read on its own final leaf.
   protected Validation_Name_Lock is
      procedure Next (Slot : out Interfaces.Unsigned_64);
   private
      Counter : Interfaces.Unsigned_64 := 0;
   end Validation_Name_Lock;

   protected body Validation_Name_Lock is
      procedure Next (Slot : out Interfaces.Unsigned_64) is
      begin
         Slot := Counter;
         Counter := Counter + 1;
      end Next;
   end Validation_Name_Lock;

   function Img (N : Interfaces.Unsigned_64) return String is
      S : constant String := N'Image;
   begin
      if S'Length > 0 and then S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end Img;

   function Img (N : Interfaces.C.int) return String is
      S : constant String := N'Image;
   begin
      if S'Length > 0 and then S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end Img;

   function Validation_Path (Tmpdir : String) return String is
      Slot : Interfaces.Unsigned_64;
      Pid : constant Interfaces.C.int := Omnid.Csys.C_Getpid;
   begin
      Validation_Name_Lock.Next (Slot);
      return Tmpdir & "/dhcpd-validate-" & Img (Sys.Now_Ms) & "-"
        & Img (Pid) & "-" & Img (Slot) & ".conf";
   end Validation_Path;

   procedure Cleanup_Validation_File (P : US.Unbounded_String) is
   begin
      declare
         W : constant Sys.Op_Status := Sys.Unlink_Durable (US.To_String (P));
         pragma Unreferenced (W);
      begin
         null;
      end;
   exception
      --  Best-effort cleanup must not strand the validation flock.
      when others => null;
   end Cleanup_Validation_File;

   --  Only the directory-lock holder uses the legacy pathname.  A
   --  contender uses a unique leaf, so nesting never waits on itself.
   function Acquire_Validation_Lock
     (Tmpdir : String; Fd : out Interfaces.C.int; Unique : out Boolean)
     return Sys.Op_Status
   is
      Rc : Interfaces.C.int;
   begin
      Fd := -1;
      Unique := False;
      if Tmpdir'Length = 0 then
         return (Ok => False,
                 Err => US.To_Unbounded_String ("empty validation directory"));
      end if;
      Fd := Omnid.Csys.C_Open
        (Interfaces.C.To_C (Tmpdir),
         Omnid.Csys.O_Rdonly or Omnid.Csys.O_Nofollow
           or Omnid.Csys.O_Nonblock,
         0);
      if Fd < 0 then
         return (Ok => False,
                 Err => US.To_Unbounded_String
                   ("cannot open validation directory"));
      end if;
      Rc := Omnid.Csys.C_Flock (Fd, Omnid.Csys.Lock_Ex_Nb);
      if Rc = 0 then
         return (Ok => True, Err => US.Null_Unbounded_String);
      elsif Omnid.Csys.C_Errno.all = Omnid.Csys.E_Again then
         Omnid.Csys.C_Close (Fd);
         Fd := -1;
         Unique := True;
         return (Ok => True, Err => US.Null_Unbounded_String);
      end if;
      Omnid.Csys.C_Close (Fd);
      Fd := -1;
      return (Ok => False,
              Err => US.To_Unbounded_String
                ("cannot lock validation directory"));
   exception
      when others =>
         if Fd >= 0 then
            Omnid.Csys.C_Close (Fd);
            Fd := -1;
         end if;
         raise;
   end Acquire_Validation_Lock;

   procedure Release_Validation_Lock (Fd : in out Interfaces.C.int) is
      Old : constant Interfaces.C.int := Fd;
   begin
      Fd := -1;
      if Old >= 0 then
         if Omnid.Csys.C_Flock (Old, Omnid.Csys.Lock_Un) /= 0 then
            null;
         end if;
         Omnid.Csys.C_Close (Old);
      end if;
   exception
      when others =>
         if Old >= 0 then
            begin
               Omnid.Csys.C_Close (Old);
            exception
               when others => null;
            end;
         end if;
   end Release_Validation_Lock;

   use type US.Unbounded_String;
   use type Ada.Containers.Count_Type;
   use type Sys.Read_Kind;
   use type Cfg.Str_Vector.Vector;
   use Interfaces;

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   function Err (Msg : String) return Str_Result is
   begin
      return (Ok => False, Err => +Msg);
   end Err;

   ----------------------------------------------------------------
   --  local helpers (declared before use)
   ----------------------------------------------------------------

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

   function U32_Image (V : Interfaces.Unsigned_32) return String is
      --  no leading space (Rust u32 Display)
      S : constant String := Interfaces.Unsigned_32'Image (V);
   begin
      if S'Length > 0 and then S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end U32_Image;

   function U64_Image (V : Interfaces.Unsigned_64) return String is
      --  no leading space (Rust u64 Display; W4.7b lease times)
      S : constant String := Interfaces.Unsigned_64'Image (V);
   begin
      if S'Length > 0 and then S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end U64_Image;

   --  netmask_str (dhcpd.rs:45): the dotted netmask of a plen
   function Netmask_Str (Plen : Natural) return String is
      Mask : Interfaces.Unsigned_32;
   begin
      if Plen = 0 then
         Mask := 0;
      elsif Plen >= 32 then
         Mask := 16#FFFF_FFFF#;
      else
         Mask := Shift_Left (16#FFFF_FFFF#, 32 - Plen);
      end if;
      return U32_Image (Shift_Right (Mask, 24))
        & "." & U32_Image (Shift_Right (Mask, 16) and 16#FF#)
        & "." & U32_Image (Shift_Right (Mask, 8) and 16#FF#)
        & "." & U32_Image (Mask and 16#FF#);
   end Netmask_Str;

   --  the dotted form of a big-endian u32 address
   function Addr_Image (A : Interfaces.Unsigned_32) return String is
   begin
      return U32_Image (Shift_Right (A, 24))
        & "." & U32_Image (Shift_Right (A, 16) and 16#FF#)
        & "." & U32_Image (Shift_Right (A, 8) and 16#FF#)
        & "." & U32_Image (A and 16#FF#);
   end Addr_Image;

   --  the PROVED core parse (the W4.2 rebasing pattern)

   --  parse_addr_prefix via the proved core: "10.10.0.0/24" ->
   --  ("10.10.0.0", 24)
   function Parse_Prefix (Prefix : String)
     return Str_Result
   is
      R : constant BF.Prefix_Result :=
        BF.Parse_Addr_Prefix (Prefix);
   begin
      if R.Ok then
         return (Ok => True,
                 Err => +Addr_Image (R.Addr));
      end if;
      return Err ("dhcpd.subnets: bad prefix " & '"'
        & Prefix & '"');
   end Parse_Prefix;

   ----------------------------------------------------------------
   --  emit_subnet (dhcpd.rs:64): one subnet block at the given
   --  indent level (0 = top level, 1 = inside shared-network)
   ----------------------------------------------------------------
   procedure Emit_Subnet
     (Acc    : in out US.Unbounded_String;
      Prefix : String;
      Sub    : Cfg.Dhcpd_Subnet_T;
      Indent : Natural;
      Ok     : out Boolean;
      Errmsg : out US.Unbounded_String)
   is
      Ap : constant Str_Result := Parse_Prefix (Prefix);
      Pad   : constant String (1 .. Indent + 1) :=
        (others => ASCII.HT);
      Close : constant String (1 .. Indent) :=
        (others => ASCII.HT);
   begin
      Ok := True;
      Errmsg := US.Null_Unbounded_String;
      if not Ap.Ok then
         Ok := False;
         Errmsg := Ap.Err;
         return;
      end if;
      --  plen: recover from the parsed prefix (re-parse for the
      --  length — the core returns it; use the second parse)
      declare
         R : constant BF.Prefix_Result :=
           BF.Parse_Addr_Prefix (Prefix);
         Plen : constant Natural := Natural (R.Len);
      begin
         US.Append (Acc, ASCII.LF & Close & "subnet "
           & US.To_String (Ap.Err)
           & " netmask " & Netmask_Str (Plen) & " {" & ASCII.LF);
         if Sub.Router_Present then
            US.Append (Acc, Pad & "option routers "
              & US.To_String (Sub.Router) & ";" & ASCII.LF);
         end if;
         if not Sv.Is_Empty (Sub.Dns) then
            US.Append (Acc, Pad & "option domain-name-servers ");
            for I in 1 .. Natural (Sv.Length (Sub.Dns)) loop
               if I > 1 then
                  US.Append (Acc, ", ");
               end if;
               US.Append (Acc, Sv.Element (Sub.Dns, I));
            end loop;
            US.Append (Acc, ";" & ASCII.LF);
         end if;
         if Sv.Length (Sub.Range_Pair) = 2 then
            US.Append (Acc, Pad & "range "
              & Sv.Element (Sub.Range_Pair, 1) & " "
              & Sv.Element (Sub.Range_Pair, 2) & ";" & ASCII.LF);
         end if;
         US.Append (Acc, Close & "}" & ASCII.LF);
      end;
   end Emit_Subnet;

   ----------------------------------------------------------------
   --  generate (dhcpd.rs:89)
   ----------------------------------------------------------------
   function Generate (C : Cfg.Config_T) return Str_Result is
      use Cfg.Subnet_Maps;
      use Cfg.Host_Maps;
      D : Cfg.Dhcpd_Section_T renames C.Dhcpd;
      Acc : US.Unbounded_String;
   begin
      if not C.Dhcpd.Present then
         return (Ok => True, Err => US.Null_Unbounded_String);
      end if;
      US.Append (Acc, "# GENERATED BY omnid -- DO NOT EDIT. Hand "
        & "edits are detected by" & ASCII.LF);
      US.Append (Acc, "# `omnid audit` and reverted with `omnid "
        & "audit --fix`." & ASCII.LF);
      if D.Domain_Present then
         US.Append (Acc, "option domain-name " & '"'
           & US.To_String (D.Domain) & '"' & ";" & ASCII.LF);
      end if;
      if not Sv.Is_Empty (D.Dns) then
         US.Append (Acc, "option domain-name-servers ");
         for I in 1 .. Natural (Sv.Length (D.Dns)) loop
            if I > 1 then
               US.Append (Acc, ", ");
            end if;
            US.Append (Acc, Sv.Element (D.Dns, I));
         end loop;
         US.Append (Acc, ";" & ASCII.LF);
      end if;
      if D.Default_Lease_Present then
         US.Append (Acc, "default-lease-time "
           & U64_Image (D.Default_Lease) & ";" & ASCII.LF);
      end if;
      if D.Max_Lease_Present then
         US.Append (Acc, "max-lease-time "
           & U64_Image (D.Max_Lease) & ";" & ASCII.LF);
      end if;
      --  v0.8.0: shared-network grouping.  Plain subnets first
      --  (map iteration order), then shared groups in sorted sn
      --  order (Rust's BTreeMap<&str, Vec>), members in map
      --  iteration order.
      declare
         Cur : Cfg.Subnet_Maps.Cursor := D.Subnets.First;
      begin
         while Has_Element (Cur) loop
            if not Element (Cur).Shared_Present then
               declare
                  Ok : Boolean;
                  Em : US.Unbounded_String;
               begin
                  Emit_Subnet (Acc, Key (Cur), Element (Cur),
                               0, Ok, Em);
                  if not Ok then
                     return (Ok => False, Err => Em);
                  end if;
               end;
            end if;
            Next (Cur);
         end loop;
      end;
      --  the shared groups: collect distinct sn names in sorted
      --  order (ordered insertion into a vector)
      declare
         Snames : Cfg.Str_Vector.Vector;
         Cur    : Cfg.Subnet_Maps.Cursor := D.Subnets.First;
      begin
         while Has_Element (Cur) loop
            if Element (Cur).Shared_Present then
               declare
                  Sn   : constant String :=
                    US.To_String (Element (Cur).Shared);
                  Seen : Boolean := False;
               begin
                  --  insertion-sorted (few names; linear ok)
                  for I in 1 .. Natural (Sv.Length (Snames)) loop
                     if Sv.Element (Snames, I) = Sn then
                        Seen := True;
                     end if;
                  end loop;
                  if not Seen then
                     --  keep the vector sorted
                     declare
                        Pos : Positive := 1;
                     begin
                           while Natural (Pos)
                             <= Natural (Sv.Length (Snames))
                             and then
                               Sv.Element (Snames, Pos) < Sn
                           loop
                              Pos := Pos + 1;
                           end loop;
                           Sv.Insert (Snames, Pos, Sn);
                        end;
                  end if;
               end;
            end if;
            Next (Cur);
         end loop;
         for G in 1 .. Natural (Sv.Length (Snames)) loop
            US.Append (Acc, ASCII.LF & "shared-network "
              & Sv.Element (Snames, G) & " {" & ASCII.LF);
            declare
               Cur2 : Cfg.Subnet_Maps.Cursor := D.Subnets.First;
            begin
               while Has_Element (Cur2) loop
                  if Element (Cur2).Shared_Present
                    and then US.To_String (Element (Cur2).Shared)
                      = Sv.Element (Snames, G)
                  then
                     declare
                        Ok : Boolean;
                        Em : US.Unbounded_String;
                     begin
                        Emit_Subnet (Acc, Key (Cur2),
                                     Element (Cur2), 1, Ok, Em);
                        if not Ok then
                           return (Ok => False, Err => Em);
                        end if;
                     end;
                  end if;
                  Next (Cur2);
               end loop;
            end;
            US.Append (Acc, "}" & ASCII.LF);
         end loop;
      end;
      --  host reservations (map order)
      declare
         Cur : Cfg.Host_Maps.Cursor := D.Hosts.First;
      begin
         while Has_Element (Cur) loop
            US.Append (Acc, ASCII.LF & "host " & Key (Cur)
              & " {" & ASCII.LF);
            US.Append (Acc, ASCII.HT & "hardware ethernet "
              & US.To_String (Element (Cur).Mac) & ";" & ASCII.LF);
            US.Append (Acc, ASCII.HT & "fixed-address "
              & US.To_String (Element (Cur).Address) & ";"
              & ASCII.LF);
            US.Append (Acc, "}" & ASCII.LF);
            Next (Cur);
         end loop;
      end;
      return (Ok => True, Err => Acc);
   end Generate;

   ----------------------------------------------------------------
   --  validate (dhcpd.rs:145)
   ----------------------------------------------------------------
   function Validate_Text
     (Text, Tmpdir : String; Test : access function (P : String) return Run_R) return Str_Result is
      Fd : Interfaces.C.int := -1;
      Unique : Boolean := False;
      P : US.Unbounded_String := US.Null_Unbounded_String;
      L : Sys.Op_Status;
      W : Sys.Op_Status;
   begin
      L := Acquire_Validation_Lock (Tmpdir, Fd, Unique);
      if not L.Ok then return Err (US.To_String (L.Err)); end if;
      begin
         if Unique then
            P := +Validation_Path (Tmpdir);
         else
            P := +(Tmpdir & "/dhcpd-validate.conf");
         end if;
         W := Sys.Atomic_Write (US.To_String (P), Text, 8#600#);
         if not W.Ok then
            Release_Validation_Lock (Fd);
            if Unique then
               Cleanup_Validation_File (P);
            end if;
            return Err (US.To_String (W.Err));
         end if;
         declare
            function Run_Validation return Str_Result is
               R : constant Run_R := Test (US.To_String (P));
            begin
               if not R.Ok then return Err (US.To_String (R.Rpc)); end if;
               if R.Code = 0 then
                  return (Ok => True, Err => US.Null_Unbounded_String);
               end if;
               declare
                  Detail : US.Unbounded_String :=
                    +Trim_Ascii (US.To_String (R.Err));
               begin
                  if US.Length (Detail) = 0 then
                     Detail := +Trim_Ascii (US.To_String (R.Outp));
                  end if;
                  return Err ("dhcpd -n rejected the config: "
                              & US.To_String (Detail));
               end;
            end Run_Validation;
            R : Str_Result;
         begin
            R := Run_Validation;
            --  Preserve the legacy lock-holder artifact for read-back;
            --  remove only the contender's private file.
            Release_Validation_Lock (Fd);
            if Unique then
               Cleanup_Validation_File (P);
            end if;
            return R;
         end;
      exception
         when others =>
            --  Path construction and Atomic_Write are covered as well as
            --  the validator callback; every exception releases the lock.
            Release_Validation_Lock (Fd);
            if Unique and then P /= US.Null_Unbounded_String then
               Cleanup_Validation_File (P);
            end if;
            raise;
      end;
   end Validate_Text;

   function Validate
     (C      : Cfg.Config_T;
      Tmpdir : String;
      Test   : access function (P : String) return Run_R) return Str_Result is
   begin
      if not C.Dhcpd.Present then return (Ok => True, Err => US.Null_Unbounded_String); end if;
      declare G : constant Str_Result := Generate (C); begin
         if not G.Ok then return G; end if;
         return Validate_Text (US.To_String (G.Err), Tmpdir, Test);
      end;
   end Validate;

   ----------------------------------------------------------------
   --  apply (dhcpd.rs:200)
   ----------------------------------------------------------------
   function Apply
     (C             : Cfg.Config_T;
      Old           : Cfg.Config_T;
      Boot_Artifact : String;
      Running       : access function return Bool_R;
      Stop          : access function return Run_R;
      Start         : access function
                       (Listen : Cfg.Str_Vector.Vector)
                       return Run_R;
      Artifact       : access constant US.Unbounded_String := null) return Str_Result
   is
      Was_Managed : constant Boolean := Old.Dhcpd.Present;
   begin
      if not C.Dhcpd.Present then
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
                     D : constant Run_R := Stop.all;
                  begin
                     if not D.Ok then
                        return Err (US.To_String (D.Rpc));
                     end if;
                     if D.Code /= 0 then
                        return Err ("dhcpd stop: "
                          & Trim_Ascii (US.To_String (D.Err)));
                     end if;
                  end;
               end if;
            end;
         end if;
         return (Ok => True, Err => US.Null_Unbounded_String);
      end if;
      --  Some(d): write the artifact, converge the service
      declare
         G : constant Str_Result := (if Artifact /= null then (Ok => True, Err => Artifact.all) else Generate (C));
      begin
         if not G.Ok then
            return G;
         end if;
         declare
            Current : constant Omnid.Artifact_Read.Result := Omnid.Artifact_Read.Read (Boot_Artifact);
            Artifact_Changed : constant Boolean := Current.State = Omnid.Artifact_Read.Absent or else Current.Text /= G.Err;
            W : Sys.Op_Status;
         begin
            if Current.State = Omnid.Artifact_Read.Unreadable then return Err ("apply dhcpd: installed artifact is unreadable"); end if;
            W := Sys.Atomic_Write (Boot_Artifact, US.To_String (G.Err), 8#600#);
            if not W.Ok then
               return Err (US.To_String (W.Err));
            end if;
            --  the listen set is argv, not artifact: a pure
            --  listen change must still restart.  Absent old
            --  section -> listen counts as changed.
            declare
               Listen_Changed : constant Boolean :=
                 (if Old.Dhcpd.Present
                  then Old.Dhcpd.Listen /= C.Dhcpd.Listen
                  else True);
            begin
               declare
                  R : constant Bool_R := Running.all;
               begin
                  if not R.Ok then
                     return Err (US.To_String (R.Err));
                  end if;
                  if C.Dhcpd.Enabled then
                     if Artifact_Changed or else Listen_Changed
                       or else not R.Value
                     then
                        if R.Value then
                           declare
                              D : constant Run_R := Stop.all;
                           begin
                              if not D.Ok then
                                 return Err
                                   (US.To_String (D.Rpc));
                              end if;
                              if D.Code /= 0 then
                                 return Err ("dhcpd stop: "
                                   & Trim_Ascii
                                       (US.To_String (D.Err)));
                              end if;
                           end;
                        end if;
                        --  start_service(d) + the bounded wait
                        declare
                           S : constant Run_R :=
                             Start (C.Dhcpd.Listen);
                        begin
                           if not S.Ok then
                              return Err
                                (US.To_String (S.Rpc));
                           end if;
                           if S.Code /= 0 then
                              return Err ("dhcpd start: "
                                & Trim_Ascii
                                    (US.To_String (S.Err)));
                           end if;
                           for Attempt in 1 .. 8 loop
                              declare
                                 W2 : constant Bool_R :=
                                   Running.all;
                              begin
                                 if W2.Ok and then W2.Value then
                                    return (Ok => True,
                                            Err =>
                                              US.Null_Unbounded_String);
                                 end if;
                                 if not W2.Ok then
                                    return Err
                                      (US.To_String (W2.Err));
                                 end if;
                              end;
                              delay 0.25;
                           end loop;
                           return Err ("dhcpd did not come up "
                             & "after start");
                        end;
                     end if;
                  elsif R.Value then
                     declare
                        D : constant Run_R := Stop.all;
                     begin
                        if not D.Ok then
                           return Err (US.To_String (D.Rpc));
                        end if;
                        if D.Code /= 0 then
                           return Err ("dhcpd stop: "
                             & Trim_Ascii (US.To_String (D.Err)));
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
   --  verify (dhcpd.rs:248)
   ----------------------------------------------------------------
   function Verify
     (C             : Cfg.Config_T;
      Boot_Artifact : String;
      Running       : access function return Bool_R;
      Artifact       : access constant US.Unbounded_String := null)
     return Str_Result
   is
   begin
      if not C.Dhcpd.Present then
         return (Ok => True, Err => US.Null_Unbounded_String);
      end if;
      declare
         R : constant Bool_R := Running.all;
      begin
         if not R.Ok then
            return Err (US.To_String (R.Err));
         end if;
         if C.Dhcpd.Enabled and then not R.Value then
            return Err ("verify dhcpd: should be enabled/running "
              & "but is not");
         end if;
         if (not C.Dhcpd.Enabled) and then R.Value then
            return Err ("verify dhcpd: should be stopped but a "
              & "dhcpd process is running");
         end if;
      end;
      declare
         G : constant Str_Result := (if Artifact /= null then (Ok => True, Err => Artifact.all) else Generate (C));
      begin
         if not G.Ok then
            return G;
         end if;
         declare
            Have : constant Sys.Read_Result := Sys.Read_Regfile_Capped (Boot_Artifact, Sys.Artifact_Read_Cap);
         begin
            if Have.Kind /= Sys.Read_Ok and then Have.Kind /= Sys.Read_Absent then
               return Err ("verify dhcpd: installed artifact is unreadable");
            end if;
            if G.Err /= Have.Content then
               return Err ("verify dhcpd: installed artifact "
                 & "differs from the committed config");
            end if;
         end;
      end;
      return (Ok => True, Err => US.Null_Unbounded_String);
   end Verify;

   ----------------------------------------------------------------
   --  state_line (dhcpd.rs:270)
   ----------------------------------------------------------------
   function Observe
     (Boot_Artifact : String;
      Running       : access function return Bool_R)
     return Omnid.Service_Evidence.Result is
      R : constant Bool_R := Running.all;
      F : constant Sys.Read_Result := Sys.Read_Regfile_Capped (Boot_Artifact, Sys.Artifact_Read_Cap);
   begin
      return Service_Evidence.Line ("dhcpd=running:", R.Ok, R.Value, F);
   end Observe;

   function State_Line
     (Boot_Artifact : String;
      Running       : access function return Bool_R)
     return String is
      R : constant Service_Evidence.Result := Observe (Boot_Artifact, Running);
   begin return (if R.Ok then US.To_String (R.Text) else "<unknown>"); end State_Line;

   ----------------------------------------------------------------
   --  drift (dhcpd.rs:282)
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
      if not C.Dhcpd.Present and then not Old.Dhcpd.Present then
         return "[]";
      end if;
      declare
         Want_Running : constant Boolean :=
           (if C.Dhcpd.Present then C.Dhcpd.Enabled else False);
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
                  & Omnid.Jsonx.Jstr ("dhcpd") & "}");
         end if;
      end;
      if C.Dhcpd.Present then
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
            end if;
         end;
      end if;
      return "[" & US.To_String (Acc) & "]";
   end Drift;

end Omnid.Dhcpd;