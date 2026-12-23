with Omnid.Bgpd;
with Omnid.Boundary.Directory_Entries;
with Omnid.Boundary.Restore;
with Omnid.Checked_Config;
with Omnid.Boundary.Transactions;
with Ada.Containers;
with Ada.Containers.Indefinite_Vectors;
with Ada.Directories;
with Ada.Exceptions;
with Ada.Strings.Unbounded;
with Interfaces;
with Omnid.Bgpd;
with Omnid.Cfg;
with Omnid.Dhcpd;
with Omnid.Diff;
with Omnid.Event;
with Omnid.Iked;
with Omnid.Jsonx;
with Omnid.Pf;
with Omnid.Boundary.Disclosure;
with Ada.Finalization;
with Ada.Unchecked_Deallocation;
with Omnid.Registry;
with Omnid.Store;
with Omnid.Sys;
with Omnid.Artifact_Read;
with Omnid.Toml;
with Omnid.Unbound;
with Omnid.Wg;

package body Omnid.Txn is
   use type Omnid.Artifact_Read.Comparison;
   use type Omnid.Artifact_Read.Status;
   package Tx_Port renames Omnid.Boundary.Transactions;
   package CC renames Omnid.Checked_Config;

   type Restore_Access is access Omnid.Boundary.Restore.Snapshot;
   procedure Release_Restore is new Ada.Unchecked_Deallocation
     (Omnid.Boundary.Restore.Snapshot, Restore_Access);
   type Restore_Owner is new Ada.Finalization.Limited_Controlled with record
      Item : Restore_Access;
   end record;
   overriding procedure Finalize (Owner : in out Restore_Owner);
   overriding procedure Finalize (Owner : in out Restore_Owner) is
   begin
      Release_Restore (Owner.Item);
   end Finalize;

   package Cfg renames Omnid.Cfg;
   package Ev  renames Omnid.Event;

   use type Interfaces.Unsigned_64;
   use type Ada.Strings.Unbounded.Unbounded_String;
   use type Sys.Read_Kind;
   use type Omnid.Boundary.Restore.Status;

   --  forward decls (used across the body)
   function Find_Sub (S : String; Lit : String)
     return Natural;
   function Join_Vec (V : Cfg.Str_Vector.Vector;
                      Sep : String) return String;

   --  the Cfg and Sys string-vector instances are distinct
   --  generic instances of the same shape; the store's state
   --  file carries the Sys one, the registry the Cfg one.
   --  Element-wise copy in both directions.
   function To_Sys_Vec (V : Cfg.Str_Vector.Vector)
     return Sys.String_Vector;
   function To_Cfg_Vec (V : Sys.String_Vector)
     return Cfg.Str_Vector.Vector;

   function Txt (U : US.Unbounded_String) return String
     renames US.To_String;
   function "+" (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   ----------------------------------------------------------------
   --  small helpers
   ----------------------------------------------------------------
   function Join (A, B : String) return String is
     (if A'Length = 0 then B
      elsif A (A'Last) = '/' then A & B
      else A & "/" & B);

   function U64_Img (V : Interfaces.Unsigned_64) return String is
      S : constant String := Interfaces.Unsigned_64'Image (V);
   begin
      if S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end U64_Img;

   function To_Sys_Vec (V : Cfg.Str_Vector.Vector)
     return Sys.String_Vector is
      R : Sys.String_Vector;
      C : Cfg.Str_Vector.Cursor := Cfg.Str_Vector.First (V);
      use type Cfg.Str_Vector.Cursor;
   begin
      while C /= Cfg.Str_Vector.No_Element loop
         Sys.String_Vectors.Append
           (R, Cfg.Str_Vector.Element (C));
         Cfg.Str_Vector.Next (C);
      end loop;
      return R;
   end To_Sys_Vec;

   function To_Cfg_Vec (V : Sys.String_Vector)
     return Cfg.Str_Vector.Vector is
      R : Cfg.Str_Vector.Vector;
      C : Sys.String_Vectors.Cursor :=
        Sys.String_Vectors.First (V);
      use type Sys.String_Vectors.Cursor;
   begin
      while C /= Sys.String_Vectors.No_Element loop
         Cfg.Str_Vector.Append
           (R, Sys.String_Vectors.Element (C));
         Sys.String_Vectors.Next (C);
      end loop;
      return R;
   end To_Cfg_Vec;

   --  "t" + 12 lowercase hex digits of now_ms (txn.rs:31)
   function New_Txn_Id return String is
      Hex : constant String := "0123456789abcdef";
      Buf : String (1 .. 12);
      X   : Interfaces.Unsigned_64 := Sys.Now_Ms;
   begin
      for I in reverse 1 .. 12 loop
         Buf (I) := Hex (Natural (X mod 16) + 1);
         X := X / 16;
      end loop;
      return "t" & Buf;
   end New_Txn_Id;

   --  sha256 text over the PROVED core.  Never encode hash failure as
   --  an ordinary string: two failures are not the same blob identity.
   Hash_Unavailable : exception;
   Pending_Clear_Failed : exception;

   function Sha (Text : String) return String is
      R : constant Sys.Hash_Result := Sys.Sha256_Hex (Text);
   begin
      if R.Ok then
         return R.Hex;
      end if;
      raise Hash_Unavailable with "blob exceeds the 1 MiB SHA input bound";
   end Sha;

   --  store read collapse: the store.rs read_candidate/
   --  read_committed error wrapping ("read candidate: not found"
   --  and friends).  The Kind-to-text arms beyond not-found are a
   --  recorded divergence (sys error text is shell territory); the
   --  differential corpus only reaches Ok / not-found.
   type Str_Or_Err is record
      Ok   : Boolean;
      Text : US.Unbounded_String;
      Err  : US.Unbounded_String;
   end record;

   function Collapse (R : Sys.Read_Result; What : String)
     return Str_Or_Err is
   begin
      case R.Kind is
         when Sys.Read_Ok =>
            return (Ok => True, Text => R.Content, Err => +"");
         when Sys.Read_Absent =>
            return (Ok => False, Text => +"",
                    Err => +("read " & What & ": not found"));
         when others =>
            return (Ok => False, Text => +"",
                    Err => +("read " & What & ": "
                      & Sys.Read_Kind'Image (R.Kind)));
      end case;
   end Collapse;

   --  One owned projection buffer per request, freed on every return/unwind.
   --  Never put a document-sized array on a daemon task stack.
   type Line_Buffer is access String;
   procedure Release_Line is new Ada.Unchecked_Deallocation (String, Line_Buffer);
   type Buffer_Owner is new Ada.Finalization.Limited_Controlled with record
      Data : Line_Buffer := null;
   end record;
   overriding procedure Finalize (Owner : in out Buffer_Owner);
   overriding procedure Finalize (Owner : in out Buffer_Owner) is
   begin
      Release_Line (Owner.Data);
   end Finalize;

   function Redact_Secrets_Checked (Text : String) return Redact_Result is
      package Disclosure renames Omnid.Boundary.Disclosure;
      Owner : Buffer_Owner;
      Acc : US.Unbounded_String := US.Null_Unbounded_String;
      I   : Integer := Text'First;
      E   : Integer;
      Line_End : Integer;

      function Failure (Message : String) return Redact_Result is
      begin
         return (Ok => False, Err => US.To_Unbounded_String (Message));
      end Failure;

      function Append_Bounded (S : String) return Boolean is
      begin
         if S'Length > Max_Redact_Output
           or else US.Length (Acc) > Max_Redact_Output - S'Length
         then
            return False;
         end if;
         US.Append (Acc, S);
         return True;
      end Append_Bounded;
   begin
      if Text'Length = 0 then
         return (Ok => True, Text => US.Null_Unbounded_String);
      end if;
      if Text'First < 1 then
         return Failure ("redaction input has an unsupported string base");
      end if;
      if Text'Length > Max_Redact_Input then
         return Failure ("redaction input exceeds the 2 MiB bound");
      end if;
      if Text'Last > Disclosure.Max_Index then
         return Failure ("redaction input index exceeds the core bound");
      end if;

      Owner.Data := new String'(1 .. Text'Length + Disclosure.Extra => ASCII.NUL);
      while I <= Text'Last loop
         E := I;
         while E <= Text'Last and then Text (E) /= ASCII.LF loop
            E := E + 1;
         end loop;
         Line_End := E - 1;
         if Line_End >= I and then Text (Line_End) = ASCII.CR then
            Line_End := Line_End - 1;
         end if;
         if Line_End >= I then
            declare
               Len : Natural;
               Ok : Boolean;
            begin
               Disclosure.Emit_Line (Text (I .. Line_End), Owner.Data.all, Len, Ok);
               if not Ok or else not Append_Bounded (Owner.Data (1 .. Len)) then
                  return Failure ("redaction output exceeds its bound");
               end if;
            end;
         end if;
         if not Append_Bounded (String'(1 => ASCII.LF)) then
            return Failure ("redaction output exceeds its bound");
         end if;
         exit when E > Text'Last;
         I := E + 1;
      end loop;
      return (Ok => True, Text => Acc);
   end Redact_Secrets_Checked;

   function Redact_Secrets (Text : String) return String is
      R : constant Redact_Result := Redact_Secrets_Checked (Text);
   begin
      if R.Ok then
         return Txt (R.Text);
      end if;
      return "";
   end Redact_Secrets;

   --  one-decimal image (the masked commit duration; {:.1} shape)
   function F1 (X : Long_Float) return String is
      D : constant Long_Float :=
        Long_Float'Rounding (X * 10.0);
      W : constant Natural := Natural (D) / 10;
      F : constant Natural := Natural (D) mod 10;
   begin
      return U64_Img (Interfaces.Unsigned_64 (W))
        & "." & U64_Img (Interfaces.Unsigned_64 (F));
   end F1;

   ----------------------------------------------------------------
   --  json construction helpers (the json! macro's arms)
   ----------------------------------------------------------------
   procedure Set_Str (O : in out Jx.Json_Value;
                     K, V : String) is
   begin
      Jx.Set (O, K, Jx.Jstrv (V));
   end Set_Str;

   procedure Set_Int (O : in out Jx.Json_Value; K : String;
                      V : Interfaces.Unsigned_64) is
   begin
      Jx.Set (O, K, Jx.Jintv (V));
   end Set_Int;

   procedure Set_Bool (O : in out Jx.Json_Value; K : String;
                       V : Boolean) is
   begin
      Jx.Set (O, K, Jx.Jboolv (V));
   end Set_Bool;

   procedure Set_Null (O : in out Jx.Json_Value; K : String) is
   begin
      Jx.Set (O, K, Jx.Jnullv);
   end Set_Null;

   function Errv_Json (Stage, Detail : String)
     return Jx.Json_Value is
      O : Jx.Json_Value := Jx.Jobjv;
   begin
      Set_Bool (O, "ok", False);
      Set_Str (O, "stage", Stage);
      Set_Str (O, "detail", Detail);
      return O;
   end Errv_Json;

   --  chars().take(200)
   function Take200 (S : String) return String is
     (if S'Length <= 200 then S
      else S (S'First .. S'First + 199));

   ----------------------------------------------------------------
   --  parse_cfg / rescue_blob / the artifact paths
   ----------------------------------------------------------------
   function Parse_Cfg (Text : String; Strict_Fields : Boolean := False)
     return Parse_Cfg_R is
      A : constant CC.Admission := CC.Decode (Text, Strict_Fields);
   begin
      if CC.Accepted (A) then return (True, CC.Model (CC.Value (A))); end if;
      return (False, CC.Error (A));
   end Parse_Cfg;

   function Rescue_Blob return String is
      Cfg_R : Cfg.Config_T := Cfg.Empty_Config;
      Rules : Cfg.Str_Vector.Vector;
      Ports : Cfg.U16_Vector.Vector;
      Nets  : Cfg.Str_Vector.Vector;
   begin
      --  model.rs Management::default() = the serde defaults
      --  (the W4.7a pitfall: Empty_Config alone diverges)
      Cfg_R.Management := (Protect => True,
                           Ports   => Ports,
                           Nets    => Nets);
      Cfg.Str_Vector.Append (Rules, "block log all");
      Cfg_R.Firewall := (Rules  => Rules,
                         Tables => Cfg.Table_Maps.Empty_Map);
      --  seed the serde defaults the oracle's Management::default
      --  carries (protect + ports [22] + the two nets)
      Cfg.U16_Vector.Append (Cfg_R.Management.Ports, 22);
      Cfg.Str_Vector.Append (Cfg_R.Management.Nets, "0.0.0.0/0");
      Cfg.Str_Vector.Append (Cfg_R.Management.Nets, "::/0");
      return Toml.Render (Cfg_R);
   end Rescue_Blob;

   function Store_Paths (S : St.Store_T)
     return Reg.Store_Paths_T is
      Art : constant String := Txt (S.Artifacts);
   begin
      return Reg.Store_Paths_T'
        (Artifacts             => +Art,
         Boot_Artifact         => +Join (Art, "pf-boot.conf"),
         Dhcpd_Boot_Artifact   => +Join (Art, "dhcpd.conf"),
         Unbound_Boot_Artifact => +Join (Art, "unbound.conf"),
         Bgpd_Boot_Artifact    => +Join (Art, "bgpd.conf"),
         Iked_Boot_Artifact    => +Join (Art, "iked.conf"),
         Sysctl_Boot_Artifact => +Join (Art, "sysctl.conf"),
         Dhcpleased_Artifact   => +Join (Art, "dhcpleased.conf"),
         Resolv_Artifact       => +Join (Art, "resolv.conf"),
         Resolv_Seed           => +Join (Art, "resolv.conf.seed"),
         Tmp                   => S.Tmp);
   end Store_Paths;

   function Boot_Artifact (S : St.Store_T) return String is
      (Join (Txt (S.Artifacts), "pf-boot.conf"));

   function Dhcpd_Boot_Artifact (S : St.Store_T)
     return String is
      (Join (Txt (S.Artifacts), "dhcpd.conf"));

   function Unbound_Boot_Artifact (S : St.Store_T)
     return String is
      (Join (Txt (S.Artifacts), "unbound.conf"));

   function Sysctl_Boot_Artifact (S : St.Store_T)
     return String is
      (Join (Txt (S.Artifacts), "sysctl.conf"));

   function Dhcpleased_Artifact (S : St.Store_T)
     return String is
      (Join (Txt (S.Artifacts), "dhcpleased.conf"));

   function Resolv_Artifact (S : St.Store_T)
     return String is
      (Join (Txt (S.Artifacts), "resolv.conf"));

   function Resolv_Seed (S : St.Store_T) return String is
      (Join (Txt (S.Artifacts), "resolv.conf.seed"));

   ----------------------------------------------------------------
   --  the deploy machinery (private)
   ----------------------------------------------------------------
   type Deploy_R is record
      Ok       : Boolean := False;
      --  A refused baseline/snapshot has made no system mutation to revert.
      Refused_Preflight : Boolean := False;
      --  Err arm
      Stage    : US.Unbounded_String;
      Detail   : US.Unbounded_String;
      --  Ok arm
      Seq      : Interfaces.Unsigned_64 := 0;
      Txn_Id   : US.Unbounded_String;
      Pre_Hash : US.Unbounded_String;
      Post_Hash : US.Unbounded_String;
   end record;

   type Rung_T is record
      Desired, Old   : US.Unbounded_String;
      Expect_Present : Boolean := False;
      Expect         : US.Unbounded_String;
      Labelv         : US.Unbounded_String;
   end record;

   package Rung_Vectors is new
     Ada.Containers.Indefinite_Vectors
       (Index_Type => Positive, Element_Type => Rung_T);

   type Revert_R is record
      Ok          : Boolean := False;
      Rung        : US.Unbounded_String;
      Detail      : US.Unbounded_String;
      Seq         : Interfaces.Unsigned_64 := 0;
      Seq_Present : Boolean := False;
      Txn_Id      : US.Unbounded_String;
      State_Hash  : US.Unbounded_String;
   end record;

   function Revert_Json (R : Revert_R) return Jx.Json_Value is
      O : Jx.Json_Value := Jx.Jobjv;
   begin
      if R.Ok then
         Set_Bool (O, "ok", True);
         Set_Str (O, "rung", Txt (R.Rung));
         if R.Seq_Present then
            Set_Int (O, "seq", R.Seq);
         else
            Set_Int (O, "seq", 0);
         end if;
         Set_Str (O, "txn_id", Txt (R.Txn_Id));
         Set_Str (O, "state_hash", Txt (R.State_Hash));
      else
         Set_Bool (O, "ok", False);
         Set_Str (O, "rung", "none");
         Set_Str (O, "detail",
           "all revert rungs failed; manual intervention required");
      end if;
      return O;
   end Revert_Json;

   --  WAL cleanup is a state transition, not a best-effort afterthought.
   --  A failure leaves conservative crash evidence and is made visible.
   procedure Cleanup_Wal (S : St.Store_T; Txn : String) is
      Path : constant String := Join (Txt (S.Wal), Txn & ".json");
      W    : constant Sys.Op_Status := Sys.Unlink_Durable (Path);
   begin
      if not W.Ok then
         declare
            D : Jx.Json_Value := Jx.Jobjv;
         begin
            Set_Str (D, "wal", Path);
            Ev.Emit ("WAL_CLEANUP_FAIL",
              "verified deploy left crash-recovery WAL in place; "
              & "startup will conservatively reconverge: " & Txt (W.Err),
              Jx.To_Compact (D), Ev.Warn);
            Jx.Free_Json (D);
         end;
      end if;
   end Cleanup_Wal;

   --  record (txn.rs:103): history entry, canonical mirror,
   --  candidate sync, state file, WAL cleanup.  Err arm = ("store").
   function Record_Deploy
     (S        : St.Store_T;
      Candidate : CC.Snapshot;
      Authority : Tx_Port.Ticket;
      Comment  : String;
      Ifs      : Cfg.Str_Vector.Vector;
      Pfxs     : Cfg.Str_Vector.Vector;
      Wgs      : Cfg.Str_Vector.Vector;
      Keep_Wal : Boolean)
     return Deploy_R is
      Blob : constant String := CC.Bytes (Candidate);
      Txn : constant String := Tx_Port.Transaction_Id (Authority);
      Post_Hash : constant String := Tx_Port.Live_Id (Authority);
      Seq : constant Interfaces.Unsigned_64 := St.Next_Seq (S);
      E   : constant St.Hist_Entry_T :=
        (Seq     => Seq,
         Ts      => Sys.Now,
         Txn_Id  => +Txn,
         Comment => +Comment,
         File    => + (U64_Img (Seq) & ".conf"),
         Sha256  => +Sha (Blob));
      use type Cfg.Str_Vector.Vector;
      W : Sys.Op_Status;
   begin
      if Tx_Port.Blob_Id (Authority) /= Txt (E.Sha256) then
         return (Ok => False, Stage => +"verify", Detail => +"publication candidate identity differs", others => <>);
      end if;
      W := St.Append_History (S, E, Blob);
      if not W.Ok then
         return (Ok => False, Stage => +"store",
                 Detail => W.Err, others => <>);
      end if;
      declare
         Wc : constant Sys.Op_Status := St.Write_Committed (S, Blob);
      begin
         if not Wc.Ok then
            return (Ok => False, Stage => +"store",
                    Detail => Wc.Err, others => <>);
         end if;
      end;
      declare
         Wp : constant Sys.Op_Status := St.Publish (S, Blob);
      begin
         if not Wp.Ok then
            return (Ok => False, Stage => +"store",
                    Detail => Wp.Err, others => <>);
         end if;
      end;
      declare
         Wcand : constant Sys.Op_Status := St.Write_Candidate (S, Blob);
      begin
         if not Wcand.Ok then
            return (Ok => False, Stage => +"store",
                    Detail => Wcand.Err, others => <>);
         end if;
      end;
      declare
         Stt : constant St.State_File_T :=
           (Txn_Id     => +Txn,
            State_Hash => +Post_Hash,
            Blob_Sha   => E.Sha256,
            Ts         => E.Ts,
            Universe_Ifaces   => To_Sys_Vec (Ifs),
            Universe_Prefixes => To_Sys_Vec (Pfxs),
            Universe_Wg       => To_Sys_Vec (Wgs));
         Ws : constant Sys.Op_Status := St.Write_State (S, Stt);
      begin
         if not Ws.Ok then
            return (Ok => False, Stage => +"store",
                    Detail => Ws.Err, others => <>);
         end if;
      end;
      if not Keep_Wal then
         Cleanup_Wal (S, Txn);
      end if;
      return (Ok => True, Seq => Seq, Txn_Id => +Txn,
              Pre_Hash => +"", Post_Hash => +Post_Hash,
              others => <>);
   end Record_Deploy;

   --  run_deploy (txn.rs:177): the unified commit/revert pipeline
   function Deploy_Snapshot
     (S : St.Store_T; Ops : Reg.Ops_Bundle; Candidate : CC.Snapshot;
      Old : Cfg.Config_T; Old_Blob, Comment : String; Expect_Present : Boolean;
      Expect : String; Wal_Required, Keep_Wal : Boolean) return Deploy_R is
      Desired_Blob : constant String := CC.Bytes (Candidate);
      Cf : constant Cfg.Config_T := CC.Model (Candidate);
      Txn : constant String := New_Txn_Id;
      Native : aliased Reg.Prepared_Set;
      Flow : Tx_Port.Run := Tx_Port.Start (Txn, Sha (Desired_Blob));
      Sp   : constant Reg.Store_Paths_T :=
        Store_Paths (S);
      Uv   : constant Reg.Universe_T :=
        Reg.Universe (Cf, Old);
      Pre  : constant Reg.Str_Result :=
        Reg.Combined_Hash_Universe
          (C       => Cf,
           Ifaces  => Uv.Ifaces,
           Wgs     => Uv.Wgs,
           Prefixes => Uv.Prefixes,
           Paths   => Sp,
           Ops     => Ops);
   begin
      if not Pre.Ok then
         return (Ok => False, Refused_Preflight => True, Stage => +"snapshot",
                 Detail => Pre.Err, others => <>);
      end if;
      --  validate
      declare
         V : constant Reg.Str_Result :=
           Reg.Validate_Prepared (Cf, Txn, Txt (S.Tmp), Ops, Native);
      begin
         Tx_Port.Validated (Flow, V.Ok);
         if not V.Ok then
            return (Ok => False, Stage => +"validate",
                    Detail => V.Err, others => <>);
         end if;
      end;
      declare
         Wal_Path : constant String :=
           Join (Txt (S.Wal), Txn & ".json");
         W : Jx.Json_Value := Jx.Jobjv;
      begin
         Set_Str (W, "txn_id", Txn);
         Set_Int (W, "ts", Sys.Now);
         Set_Str (W, "stage", "apply");
         Set_Str (W, "pre_state_hash", Txt (Pre.Err));
         Set_Str (W, "old_blob_sha", Sha (Old_Blob));
         declare
            Wtxt : constant String := Jx.To_Pretty (W);
         begin
         Jx.Free_Json (W);
         declare
            Aw : constant Sys.Op_Status :=
              Sys.Atomic_Write (Wal_Path, Wtxt, 8#600#);
         begin
         if not Aw.Ok then
            if Wal_Required then
               return (Ok => False, Stage => +"wal",
                       Detail => +("cannot write WAL "
                         & Wal_Path
                         & ": "
                         & Txt (Aw.Err)
                         & " (crash-recovery evidence is part"
                         & " of the deploy contract)"),
                       others => <>);
            end if;
            declare
               D : Jx.Json_Value := Jx.Jobjv;
            begin
               Set_Str (D, "wal", Wal_Path);
               Ev.Emit ("WAL_WRITE_FAIL",
                 "revert rung: WAL write failed; continuing"
                 & " without crash-recovery evidence: "
                 & Txt (Aw.Err),
                 Jx.To_Compact (D), Ev.Warn);
            end;
         end if;
         end;
         --  apply / verify
         declare
            A : constant Reg.Str_Result :=
              Reg.Apply_Prepared (Cf, Old, Txn, Sp, Ops, Native'Access);
         begin
            Tx_Port.Applied (Flow, A.Ok);
            if not A.Ok then
               Cleanup_Wal (S, Txn);
               return (Ok => False, Stage => +"apply",
                       Detail => A.Err, others => <>);
            end if;
         end;
         declare
            V : constant Reg.Str_Result :=
              Reg.Verify_Prepared (Cf, Txn, Sp, Ops, Native'Access);
         begin
            Tx_Port.Verified (Flow, V.Ok);
            if not V.Ok then
               Cleanup_Wal (S, Txn);
               return (Ok => False, Stage => +"verify",
                       Detail => V.Err, others => <>);
            end if;
         end;
         declare
            Post : constant Reg.Str_Result :=
              Reg.Combined_Hash_Universe
                (C        => Cf,
                 Ifaces   => Uv.Ifaces,
                 Wgs      => Uv.Wgs,
                 Prefixes => Uv.Prefixes,
                 Paths    => Sp,
                 Ops      => Ops);
         begin
            if not Post.Ok then
               return (Ok => False, Stage => +"verify",
                       Detail => Post.Err, others => <>);
            end if;
            declare
               Permit : constant Tx_Port.Permission := Tx_Port.Publish (Flow, Txt (Post.Err), Expect_Present, Expect);
            begin
            if not Tx_Port.Permitted (Permit) then
               Cleanup_Wal (S, Txn);
               return (Ok => False, Stage => +"verify",
                       Detail => +("post-deploy state hash " & Txt (Post.Err)
                         & " != pre-transaction hash " & Expect), others => <>);
            end if;
            declare
               R : constant Deploy_R :=
                 Record_Deploy
                   (S         => S,
                    Candidate => Candidate,
                    Authority => Tx_Port.Value (Permit),
                    Comment   => Comment,
                    Ifs       => Uv.Ifaces,
                    Pfxs      => Uv.Prefixes,
                    Wgs       => Uv.Wgs,
                    Keep_Wal  => Keep_Wal);
            begin
               if not R.Ok then
                  return R;
               end if;
               return (Ok => True,
                       Seq       => R.Seq,
                       Txn_Id    => +Txn,
                       Pre_Hash  => Pre.Err,
                       Post_Hash => Post.Err,
                       others    => <>);
            end;
            end;  -- publication permit
         end;     -- post-apply observation
         end;     -- Wtxt block
      end;        -- WAL
   end Deploy_Snapshot;

   function Run_Deploy
     (S             : St.Store_T;
      Ops           : Reg.Ops_Bundle;
      Desired_Blob  : String;
      Old_Blob      : String;
      Comment       : String;
      Expect_Present : Boolean;
      Expect        : String;
      Wal_Required  : Boolean;
      Keep_Wal      : Boolean;
      Recovery_Baseline : Boolean := False) return Deploy_R is
      Candidate : constant CC.Admission := CC.Decode (Desired_Blob);
   begin
      if not CC.Accepted (Candidate) then
         return (Ok => False, Stage => +"parse", Detail => CC.Error (Candidate), others => <>);
      end if;
      declare Prior : constant CC.Admission := CC.Decode (Old_Blob); begin
         if not CC.Accepted (Prior) and then not Recovery_Baseline then
            return (Ok => False, Refused_Preflight => True, Stage => +"store",
                    Detail => +"committed baseline is invalid", others => <>);
         end if;
         return Deploy_Snapshot
           (S, Ops, CC.Value (Candidate),
            (if CC.Accepted (Prior) then CC.Model (CC.Value (Prior)) else Cfg.Empty_Config),
            Old_Blob, Comment, Expect_Present, Expect, Wal_Required, Keep_Wal);
      end;
   end Run_Deploy;

   --  revert_ladder (txn.rs:275): each rung a full verified deploy;
   --  rescue appended automatically as the final rung
   function Revert_Ladder
     (S      : St.Store_T;
      Ops    : Reg.Ops_Bundle;
      Rungs  : Rung_Vectors.Vector;
      Reason : String) return Revert_R is
      All_Rungs : Rung_Vectors.Vector := Rungs;
      use type Rung_Vectors.Vector;
      Committed : constant Str_Or_Err :=
        Collapse (St.Read_Committed (S), "committed");
   begin
      Rung_Vectors.Append
        (All_Rungs,
         (Desired       => +Rescue_Blob,
          Old           => (if Committed.Ok then Committed.Text
                            else +""),
          Expect_Present => False,
          Expect         => +"",
          Labelv         => +"rescue"));
      declare
         C : Rung_Vectors.Cursor :=
           Rung_Vectors.First (All_Rungs);
         use type Rung_Vectors.Cursor;
      begin
         while C /= Rung_Vectors.No_Element loop
            declare
               Rg : constant Rung_T :=
                 Rung_Vectors.Element (C);
               Lb : constant String := Txt (Rg.Labelv);
               D  : constant Deploy_R :=
                 Run_Deploy
                   (S              => S,
                    Ops            => Ops,
                    Desired_Blob   => Txt (Rg.Desired),
                    Old_Blob       => Txt (Rg.Old),
                    Comment        =>
                      "auto-revert [" & Lb & "] " & Reason,
                    Expect_Present => Rg.Expect_Present,
                    Expect         => Txt (Rg.Expect),
                    Wal_Required   => False,
                    Keep_Wal       => False,
                     Recovery_Baseline => True);
            begin
               if D.Ok then
                  declare
                     Evd : Jx.Json_Value := Jx.Jobjv;
                  begin
                     Set_Str (Evd, "rung", Lb);
                     Set_Int (Evd, "seq", D.Seq);
                     Set_Str (Evd, "txn_id", Txt (D.Txn_Id));
                     Set_Str (Evd, "state_hash",
                              Txt (D.Post_Hash));
                     Ev.Emit ("REVERT_OK",
                       "revert rung '" & Lb
                       & "' deployed and verified",
                       Jx.To_Compact (Evd), Ev.Note);
                  end;
                  return (Ok => True, Rung => +Lb,
                          Seq => D.Seq, Seq_Present => True,
                          Txn_Id => D.Txn_Id,
                          State_Hash => D.Post_Hash,
                          others => <>);
               end if;
               declare
                  Evd : Jx.Json_Value := Jx.Jobjv;
               begin
                  Set_Str (Evd, "rung", Lb);
                  Set_Str (Evd, "stage", Txt (D.Stage));
                  Set_Str (Evd, "detail", Txt (D.Detail));
                  Ev.Emit ("REVERT_RUNG_FAIL",
                    "revert rung '" & Lb & "' failed at "
                    & Txt (D.Stage) & ": " & Txt (D.Detail),
                    Jx.To_Compact (Evd), Ev.Warn);
               end;
            end;
            Rung_Vectors.Next (C);
         end loop;
      end;
      declare
         Evd : Jx.Json_Value := Jx.Jobjv;
      begin
         Set_Str (Evd, "reason", Reason);
         Ev.Emit ("REVERT_FAILED_ALL",
           "ALL revert rungs failed"
           & " - MANUAL CONSOLE INTERVENTION MAY BE REQUIRED",
           Jx.To_Compact (Evd), Ev.Crit);
      end;
      return (Ok => False, Rung => +"none",
              Detail => +("all revert rungs failed;"
                & " manual intervention required"),
              others => <>);
   end Revert_Ladder;

   ----------------------------------------------------------------
   --  drift report value + per-key flags (for status/audit)
   ----------------------------------------------------------------
   type Drift_Flags is record
      Iface, Wg, Route, Sysctl, Dhcpd, Unbound,
      Bgpd, Iked, Resolver : Boolean := False;
   end record;

   function Drift_Value
     (C     : Cfg.Config_T;
      Old   : Cfg.Config_T;
      Paths : Reg.Store_Paths_T;
      Ops   : Reg.Ops_Bundle) return Jx.Json_Value is
   begin
      return Jx.Parse
        (Reg.Drift_Report (C, Old, Paths, Ops));
   end Drift_Value;

   function Key_Nonempty (V : Jx.Json_Value; Key : String)
     return Boolean is
      use type Jx.Json_Object_Maps.Cursor;
      use type Jx.Json_Vectors.Cursor;
      use type Jx.Json_Kind;
      C : Jx.Json_Object_Maps.Cursor;
      M : Jx.Json_Value;
   begin
      if V.Kind /= Jx.J_Obj then
         return False;
      end if;
      C := Jx.Json_Object_Maps.Find (V.O, Key);
      if C = Jx.Json_Object_Maps.No_Element then
         return False;
      end if;
      M := Jx.Json_Object_Maps.Element (C).all;
      return M.Kind = Jx.J_Arr
        and then not Jx.Json_Vectors.Is_Empty (M.A);
   end Key_Nonempty;

   function Flags_Of (V : Jx.Json_Value) return Drift_Flags is
   begin
      return Drift_Flags'
        (Iface    => Key_Nonempty (V, "interfaces"),
         Wg       => Key_Nonempty (V, "wireguard"),
         Route    => Key_Nonempty (V, "routes"),
         Sysctl   => Key_Nonempty (V, "sysctl"),
         Dhcpd    => Key_Nonempty (V, "dhcpd"),
         Unbound  => Key_Nonempty (V, "unbound"),
         Bgpd     => Key_Nonempty (V, "bgpd"),
         Iked     => Key_Nonempty (V, "iked"),
         Resolver => Key_Nonempty (V, "resolver"));
   end Flags_Of;

   ----------------------------------------------------------------
   --  commit / confirm
   ----------------------------------------------------------------
   function Commit
     (S               : St.Store_T;
      Ops             : Reg.Ops_Bundle;
      Confirm_Present : Boolean;
      Confirm_Secs    : Interfaces.Unsigned_64;
      Comment         : String) return Jx.Json_Value
   is
      T0 : constant Interfaces.Unsigned_64 := Sys.Monotonic_Ms;
      Res : Jx.Json_Value := Jx.Jobjv;

      procedure Locked is
         Cand : constant Str_Or_Err :=
           Collapse (St.Read_Candidate (S), "candidate");
         Raw_Old : constant Sys.Read_Result := St.Read_Committed (S);
         Old  : constant Str_Or_Err :=
           Collapse (Raw_Old, "committed");
         Now  : constant Interfaces.Unsigned_64 := Sys.Now;
         D    : Deploy_R;
      begin
         --  A corrupt pending record is not an absent timer.  Refuse every
         --  new commit before apply so it cannot silently replace or clear
         --  the only commit-confirm safety net.
         declare
            Existing_Pending : constant St.Pending_Result :=
              St.Read_Pending (S);
         begin
            if not Existing_Pending.Ok then
               Res := Errv_Json
                 ("pending", "pending unreadable; commit refused");
               return;
            end if;
         end;
         if Confirm_Present
           and then Confirm_Secs > Interfaces.Unsigned_64'Last - Now
         then
            Res := Errv_Json
              ("confirm", "confirm_secs overflows the on-disk deadline");
            return;
         end if;
         if not Cand.Ok then
            Res := Errv_Json ("candidate", Txt (Cand.Err));
            return;
         end if;
         if Raw_Old.Kind /= Sys.Read_Ok
           and then Raw_Old.Kind /= Sys.Read_Absent
         then
            --  Only genuine absence is a first run. A read error must not
            --  erase the previous-config revert rung and continue anyway.
            Res := Errv_Json ("store", Txt (Old.Err));
            return;
         end if;
         if Raw_Old.Kind = Sys.Read_Ok and then US.Length (Raw_Old.Content) = 0 then
            Res := Errv_Json ("store", "committed baseline is empty"); return;
         end if;
         D := Run_Deploy
           (S, Ops, Txt (Cand.Text),
            (if Old.Ok then Txt (Old.Text) else ""),
            Comment, False, "", True, True);
         if D.Refused_Preflight then
            Res := Errv_Json (Txt (D.Stage), Txt (D.Detail)); return;
         end if;
         if not D.Ok then
            declare
               Short : constant String :=
                 Take200 (Txt (D.Detail));
               Rungs : Rung_Vectors.Vector;
               Rb    : Revert_R;
            begin
               declare
                  Dv : Jx.Json_Value := Jx.Jobjv;
               begin
                  Set_Str (Dv, "stage", Txt (D.Stage));
                  Set_Str (Dv, "detail", Txt (D.Detail));
                  Ev.Emit ("APPLY_FAIL",
                    "commit failed at stage " & Txt (D.Stage)
                    & "; auto-revert engaged: " & Short,
                    Jx.To_Compact (Dv), Ev.Err);
               end;
               if Old.Ok and then Txt (Old.Text) /= "" then
                  Rung_Vectors.Append (Rungs,
                    (Desired       => Old.Text,
                     Old           => Cand.Text,
                     Expect_Present => False,
                     Expect        => +"",
                     Labelv        => +"previous"));
               end if;
               Rb := Revert_Ladder (S, Ops, Rungs,
                                    "commit failure");
               if Rb.Ok then
                  declare
                     Dv : Jx.Json_Value := Jx.Jobjv;
                  begin
                     Set_Str (Dv, "rung", Txt (Rb.Rung));
                     Set_Int (Dv, "seq", Rb.Seq);
                     Ev.Emit ("AUTO_REVERTED",
                       "auto-revert succeeded; box is at the"
                       & " previous committed state; no action"
                       & " needed",
                       Jx.To_Compact (Dv), Ev.Note);
                  end;
               else
                  Ev.Emit ("AUTO_REVERT_FAILED",
                    "auto-revert failed"
                    & " - MANUAL CONSOLE INTERVENTION MAY BE"
                    & " REQUIRED",
                    "{}", Ev.Crit);
               end if;
               declare
                  O : Jx.Json_Value := Jx.Jobjv;
               begin
                  Set_Bool (O, "ok", False);
                  Set_Str (O, "stage", Txt (D.Stage));
                  Set_Str (O, "detail", Txt (D.Detail));
                  Jx.Set (O, "revert", Revert_Json (Rb));
                  Res := O;
               end;
            end;
            return;
         end if;
         --  deploy ok
         declare
            Dur_S : constant Long_Float :=
              Long_Float (Sys.Monotonic_Ms - T0) / 1000.0;
            Dv : Jx.Json_Value := Jx.Jobjv;
            O  : Jx.Json_Value := Jx.Jobjv;
         begin
            Set_Int (Dv, "seq", D.Seq);
            Set_Str (Dv, "txn_id", Txt (D.Txn_Id));
            Set_Str (Dv, "state_hash", Txt (D.Post_Hash));
            Jx.Set (Dv, "duration_s",
              Jx.Jfloat_Img (F1 (Dur_S)));
            if Confirm_Present then
               declare
                  P : constant St.Pending_T :=
                    (Txn_Id          => D.Txn_Id,
                     Deadline        => Now + Confirm_Secs,
                     Prev_State_Hash => D.Pre_Hash,
                     Prev_Blob       =>
                       (if Old.Ok then Old.Text else +""),
                     Ts              => Now);
               begin
                  declare
                     W : constant Sys.Op_Status := St.Write_Pending (S, P);
                  begin
                     if not W.Ok then
                        declare
                           Rungs : Rung_Vectors.Vector;
                           Rb : Revert_R;
                        begin
                           if Old.Ok and then Txt (Old.Text) /= "" then
                              Rung_Vectors.Append (Rungs,
                                (Desired => Old.Text,
                                 Old => Cand.Text,
                                 Expect_Present => False,
                                 Expect => +"",
                                 Labelv => +"previous"));
                           end if;
                           Rb := Revert_Ladder
                             (S, Ops, Rungs, "pending timer persistence failed");
                           Res := Errv_Json
                             ("store", Txt (W.Err)
                              & "; automatic revert: " & Txt (Rb.Detail));
                           return;
                        end;
                     end if;
                  end;
                  --  Only now is the new commit both recorded and its
                  --  requested confirmation deadline durable.  Earlier WAL
                  --  removal would leave a crash window with no timer.
                  Cleanup_Wal (S, Txt (D.Txn_Id));
                  --  COMMIT_OK is emitted only after the requested
                  --  commit-confirm timer is durably armed.
                  Ev.Emit ("COMMIT_OK",
                    "commit seq " & U64_Img (D.Seq)
                    & " applied and verified in " & F1 (Dur_S) & "s",
                    Jx.To_Compact (Dv), Ev.Note);
                  declare
                     Dv2 : Jx.Json_Value := Jx.Jobjv;
                  begin
                     Set_Int (Dv2, "seq", D.Seq);
                     Set_Str (Dv2, "txn_id", Txt (D.Txn_Id));
                     Set_Int (Dv2, "confirm_secs", Confirm_Secs);
                     Set_Int (Dv2, "deadline", P.Deadline);
                     Ev.Emit ("CONFIRM_ARMED",
                       "commit-confirm armed: run 'omnid"
                       & " confirm' within "
                       & U64_Img (Confirm_Secs)
                       & " s or it auto-reverts",
                       Jx.To_Compact (Dv2), Ev.Info);
                  end;
                  Set_Bool (O, "ok", True);
                  Set_Int (O, "seq", D.Seq);
                  Set_Str (O, "txn_id", Txt (D.Txn_Id));
                  Set_Str (O, "state_hash", Txt (D.Post_Hash));
                  Set_Int (O, "confirm_deadline", P.Deadline);
                  Set_Int (O, "confirm_secs", Confirm_Secs);
               end;
            else
               declare
                  W : constant Sys.Op_Status := St.Clear_Pending (S);
               begin
                  if not W.Ok then
                     --  The new deploy is already live and recorded.  Do
                     --  not return a bare error and leave it committed while
                     --  an older timer remains armed.  Re-deploy the previous
                     --  blob through the verified ladder before returning
                     --  the pending-clear error.
                     declare
                        Rungs : Rung_Vectors.Vector;
                        Rb    : Revert_R;
                        O     : Jx.Json_Value := Jx.Jobjv;
                     begin
                        if Old.Ok and then Txt (Old.Text) /= "" then
                           Rung_Vectors.Append
                             (Rungs,
                              (Desired       => Old.Text,
                               Old           => Cand.Text,
                               Expect_Present => False,
                               Expect        => +"",
                               Labelv        => +"previous"));
                        end if;
                        Rb := Revert_Ladder
                          (S, Ops, Rungs,
                           "pending clear failed after non-confirming commit");
                        Set_Bool (O, "ok", False);
                        Set_Str (O, "stage", "store");
                        Set_Str (O, "detail",
                          Txt (W.Err) & "; automatic revert: "
                          & (if Rb.Ok then "verified rung " & Txt (Rb.Rung)
                             else Txt (Rb.Detail)));
                        Jx.Set (O, "revert", Revert_Json (Rb));
                        Res := O;
                        --  Keep the new WAL as crash evidence.  In
                        --  particular, do not report COMMIT_OK or remove it
                        --  until the old timer and live state are consistent.
                        return;
                     end;
                  end if;
               end;
               --  A non-confirmed commit disarms any older timer before
               --  dropping its own crash-recovery evidence.
               Cleanup_Wal (S, Txt (D.Txn_Id));
               Ev.Emit ("COMMIT_OK",
                 "commit seq " & U64_Img (D.Seq)
                 & " applied and verified in " & F1 (Dur_S) & "s",
                 Jx.To_Compact (Dv), Ev.Note);
               Set_Bool (O, "ok", True);
               Set_Int (O, "seq", D.Seq);
               Set_Str (O, "txn_id", Txt (D.Txn_Id));
               Set_Str (O, "state_hash", Txt (D.Post_Hash));
            end if;
            Res := O;
         end;
      end Locked;

      R : constant Sys.Op_Status := St.With_Lock (S, Locked'Access);
   begin
      if not R.Ok then
         return Errv_Json ("lock", Txt (R.Err));
      end if;
      return Res;
   end Commit;

   function Confirm (S : St.Store_T) return Jx.Json_Value is
      Res : Jx.Json_Value := Jx.Jobjv;
      procedure Locked is
         P : constant St.Pending_Result := St.Read_Pending (S);
         O : Jx.Json_Value := Jx.Jobjv;
      begin
         if not P.Ok then
            --  corrupt pending is LOUD but textless here; the
            --  corpus never plants one (protocol limit)
            Res := Errv_Json ("store", "pending corrupt");
            return;
         end if;
         if not P.Present then
            Res := Errv_Json
              ("confirm", "no pending commit-confirm");
            return;
         end if;
         declare
            W : constant Sys.Op_Status := St.Clear_Pending (S);
         begin
            if not W.Ok then
               Res := Errv_Json ("store", Txt (W.Err));
               return;
            end if;
         end;
         declare
            Dv : Jx.Json_Value := Jx.Jobjv;
         begin
            Set_Str (Dv, "txn_id", Txt (P.P.Txn_Id));
            Ev.Emit ("CONFIRM_ACK",
              "commit-confirm " & Txt (P.P.Txn_Id)
              & " confirmed; timer disarmed",
              Jx.To_Compact (Dv), Ev.Info);
         end;
         Set_Bool (O, "ok", True);
         Set_Str (O, "confirmed", Txt (P.P.Txn_Id));
         Set_Int (O, "was_deadline", P.P.Deadline);
         Res := O;
      end Locked;
      R : constant Sys.Op_Status := St.With_Lock (S, Locked'Access);
   begin
      if not R.Ok then
         return Errv_Json ("lock", Txt (R.Err));
      end if;
      return Res;
   end Confirm;

   ----------------------------------------------------------------
   --  rollback / expiry_revert / crash_recovery
   ----------------------------------------------------------------
   function Rollback
     (S         : St.Store_T;
      Ops       : Reg.Ops_Bundle;
      N_Present : Boolean;
      N         : Interfaces.Unsigned_64) return Jx.Json_Value
   is
      Res : Jx.Json_Value := Jx.Jobjv;

      procedure Pending_Arm (P : St.Pending_T) is
         Cur : constant Str_Or_Err :=
           Collapse (St.Read_Committed (S), "committed");
         Cur_Txt : constant String :=
           (if Cur.Ok then Txt (Cur.Text) else "");
         D : constant Deploy_R :=
           Run_Deploy
             (S, Ops, Txt (P.Prev_Blob), Cur_Txt,
              "manual rollback of pending commit",
              True, Txt (P.Prev_State_Hash), True, False);
      begin
         declare
            Evd : Jx.Json_Value := Jx.Jobjv;
         begin
            Set_Str (Evd, "txn_id", Txt (P.Txn_Id));
            Ev.Emit ("ROLLBACK_PENDING",
              "rollback: reverting the pending commit-confirm"
              & " now",
              Jx.To_Compact (Evd), Ev.Info);
         end;
         if D.Ok then
            begin
               if not St.Clear_Pending (S).Ok then
                  raise Pending_Clear_Failed with "pending clear failed";
               end if;
            end;
            declare
               Dv : Jx.Json_Value := Jx.Jobjv;
               O  : Jx.Json_Value := Jx.Jobjv;
            begin
               Set_Int (Dv, "seq", D.Seq);
               Set_Str (Dv, "state_hash", Txt (D.Post_Hash));
               Ev.Emit ("ROLLBACK_OK",
                 "rollback of the pending commit applied and"
                 & " verified",
                 Jx.To_Compact (Dv), Ev.Note);
               Set_Bool (O, "ok", True);
               Set_Bool (O, "revert_verified", True);
               Set_Int (O, "seq", D.Seq);
               Set_Str (O, "txn_id", Txt (D.Txn_Id));
               Set_Str (O, "state_hash", Txt (D.Post_Hash));
               Res := O;
            end;
         else
            declare
               Rungs : Rung_Vectors.Vector;
               Rb    : Revert_R;
            begin
               declare
                  Evd : Jx.Json_Value := Jx.Jobjv;
               begin
                  Set_Str (Evd, "stage", Txt (D.Stage));
                  Set_Str (Evd, "detail", Txt (D.Detail));
                  Ev.Emit ("ROLLBACK_FAIL",
                    "rollback of pending commit failed at stage "
                    & Txt (D.Stage),
                    Jx.To_Compact (Evd), Ev.Err);
               end;
               Rung_Vectors.Append (Rungs,
                 (Desired       => P.Prev_Blob,
                  Old           => +Cur_Txt,
                  Expect_Present => True,
                  Expect        => P.Prev_State_Hash,
                  Labelv        => +"pending-previous"));
               Rb := Revert_Ladder
                 (S, Ops, Rungs,
                  "rollback of pending commit failed");
               begin
                  if not St.Clear_Pending (S).Ok then
                     raise Pending_Clear_Failed with "pending clear failed";
                  end if;
               end;
               declare
                  O : Jx.Json_Value := Jx.Jobjv;
               begin
                  Set_Bool (O, "ok", False);
                  Set_Str (O, "stage", Txt (D.Stage));
                  Set_Str (O, "detail", Txt (D.Detail));
                  Jx.Set (O, "revert", Revert_Json (Rb));
                  Res := O;
               end;
            end;
         end if;
      end Pending_Arm;

      procedure Locked is
      begin
         --  A numbered rollback also clears pending.json after its deploy;
         --  never let that clear destroy an unreadable safety net.
         declare
            Existing_Pending : constant St.Pending_Result :=
              St.Read_Pending (S);
         begin
            if not Existing_Pending.Ok then
               Res := Errv_Json
                 ("pending", "pending unreadable; rollback refused");
               return;
            end if;
         end;
         if not N_Present then
            declare
               P : constant St.Pending_Result :=
                 St.Read_Pending (S);
            begin
               if not P.Ok then
                  Res := Errv_Json
                    ("store", "pending corrupt");
               elsif not P.Present then
                  Res := Errv_Json
                    ("rollback",
                     "no pending commit and no N given");
               else
                  Pending_Arm (P.P);
               end if;
            end;
            return;
         end if;
         --  the N arm
         declare
            H : constant St.Hist_Result := St.History (S);
         begin
            if not H.Ok then
               Res := Errv_Json
                 ("store", "history index corrupt");
               return;
            end if;
            if St.Hist_Vectors.Is_Empty (H.Entries) then
               Res := Errv_Json
                 ("rollback", "no history to roll back to");
               return;
            end if;
            declare
               Len : constant Interfaces.Unsigned_64 :=
                 Interfaces.Unsigned_64
                   (St.Hist_Vectors.Length (H.Entries));
               Ix : constant Tx_Port.Index_Result := Tx_Port.Index_Of (Len, N);
            begin
               if not Ix.Ok then
                  Res := Errv_Json
                    ("rollback",
                     "rollback " & U64_Img (N)
                     & " predates history ("
                     & U64_Img (Len) & " entries)");
                  return;
               end if;
               declare
                  Idx : constant Positive := Ix.Item;
                  E : constant St.Hist_Entry_T :=
                    St.Hist_Vectors.Element (H.Entries, Idx);
                  Blob_R : constant Sys.Read_Result :=
                    St.History_Blob (S, Txt (E.File));
                  Owner : Restore_Owner;
                  Cur : constant Str_Or_Err :=
                    Collapse
                      (St.Read_Committed (S), "committed");
                  Cur_Txt : constant String :=
                    (if Cur.Ok then Txt (Cur.Text) else "");
                  D : Deploy_R;
               begin
                  Owner.Item := new Omnid.Boundary.Restore.Snapshot (US.Length (Blob_R.Content));
                  Omnid.Boundary.Restore.Admit
                    (E.Seq, Txt (E.File), Txt (E.Sha256), Txt (Blob_R.Content),
                     Blob_R.Kind = Sys.Read_Ok, Owner.Item.all);
                  if Omnid.Boundary.Restore.Kind (Owner.Item.all) /= Omnid.Boundary.Restore.Historical then
                     Res := Errv_Json
                       ("store", "rollback blob failed sequence, filename, readability, or digest admission");
                     return;
                  end if;
                  D := Run_Deploy
                    (S, Ops, Omnid.Boundary.Restore.Bytes (Owner.Item.all), Cur_Txt,
                     "rollback " & U64_Img (N) & " to seq "
                     & U64_Img (E.Seq),
                     False, "", True, False);
                  if D.Ok then
                     begin
                        if not St.Clear_Pending (S).Ok then
                           raise Pending_Clear_Failed with "pending clear failed";
                        end if;
                     end;
                     declare
                        Dv : Jx.Json_Value := Jx.Jobjv;
                        O  : Jx.Json_Value := Jx.Jobjv;
                     begin
                        Set_Int (Dv, "seq", D.Seq);
                        Set_Int (Dv, "rolled_back_to_seq",
                                 E.Seq);
                        Set_Str (Dv, "state_hash",
                                 Txt (D.Post_Hash));
                        Ev.Emit ("ROLLBACK_OK",
                          "rollback " & U64_Img (N)
                          & " applied; box is at seq "
                          & U64_Img (E.Seq),
                          Jx.To_Compact (Dv), Ev.Note);
                        Set_Bool (O, "ok", True);
                        Set_Int (O, "rolled_back_to_seq",
                                 E.Seq);
                        Set_Bool (O, "revert_verified", True);
                        Set_Int (O, "seq", D.Seq);
                        Set_Str (O, "txn_id", Txt (D.Txn_Id));
                        Set_Str (O, "state_hash",
                                 Txt (D.Post_Hash));
                        Res := O;
                     end;
                  else
                     declare
                        Rungs : Rung_Vectors.Vector;
                        Rb    : Revert_R;
                     begin
                        declare
                           Evd : Jx.Json_Value := Jx.Jobjv;
                        begin
                           Set_Str (Evd, "stage", Txt (D.Stage));
                           Set_Str (Evd, "detail",
                                    Txt (D.Detail));
                           Ev.Emit ("ROLLBACK_FAIL",
                             "rollback " & U64_Img (N)
                             & " failed at stage "
                             & Txt (D.Stage),
                             Jx.To_Compact (Evd), Ev.Err);
                        end;
                        Rung_Vectors.Append (Rungs,
                          (Desired       => +Cur_Txt,
                           Old           => +Cur_Txt,
                           Expect_Present => False,
                           Expect        => +"",
                           Labelv        => +"LKG"));
                        Rb := Revert_Ladder
                          (S, Ops, Rungs, "rollback failed");
                        declare
                           O : Jx.Json_Value := Jx.Jobjv;
                        begin
                           Set_Bool (O, "ok", False);
                           Set_Str (O, "stage", Txt (D.Stage));
                           Set_Str (O, "detail",
                                    Txt (D.Detail));
                           Jx.Set (O, "revert",
                                   Revert_Json (Rb));
                           Res := O;
                        end;
                     end;
                  end if;
               end;
            end;
         end;
      end Locked;

      R : constant Sys.Op_Status := St.With_Lock (S, Locked'Access);
   begin
      if not R.Ok then
         return Errv_Json ("lock", Txt (R.Err));
      end if;
      return Res;
   end Rollback;

   function Expiry_Revert
     (S : St.Store_T; Ops : Reg.Ops_Bundle)
     return Jx.Json_Value
   is
      Res : Jx.Json_Value := Jx.Jobjv;
      procedure Locked is
         P : constant St.Pending_Result := St.Read_Pending (S);
         Cur : Str_Or_Err := (Ok => False, Text => +"",
                              Err => +"");
         Cur_Txt : US.Unbounded_String := +"";
         D : Deploy_R;
      begin
         if not P.Ok then
            Res := Errv_Json ("store", "pending corrupt");
            return;
         end if;
         if not P.Present then
            Res := Errv_Json ("expiry", "no pending");
            return;
         end if;
         if P.P.Deadline > Sys.Now then
            Res := Errv_Json ("expiry", "not yet due");
            return;
         end if;
         declare
            Evd : Jx.Json_Value := Jx.Jobjv;
         begin
            Set_Str (Evd, "txn_id", Txt (P.P.Txn_Id));
            Ev.Emit ("CONFIRM_EXPIRED",
              "commit-confirm " & Txt (P.P.Txn_Id)
              & " expired without 'omnid confirm'; reverting to"
              & " the pre-commit state",
              Jx.To_Compact (Evd), Ev.Warn);
         end;
         Cur := Collapse (St.Read_Committed (S), "committed");
         if Cur.Ok then
            Cur_Txt := Cur.Text;
         end if;
         D := Run_Deploy
           (S, Ops, Txt (P.P.Prev_Blob), Txt (Cur_Txt),
            "commit-confirm expiry",
            True, Txt (P.P.Prev_State_Hash), True, False);
         if D.Ok then
            begin
               if not St.Clear_Pending (S).Ok then
                  raise Pending_Clear_Failed with "pending clear failed";
               end if;
            end;
            declare
               Dv : Jx.Json_Value := Jx.Jobjv;
               O  : Jx.Json_Value := Jx.Jobjv;
            begin
               Set_Int (Dv, "seq", D.Seq);
               Set_Str (Dv, "state_hash", Txt (D.Post_Hash));
               Ev.Emit ("EXPIRY_REVERT_OK",
                 "expiry revert applied and verified; box is"
                 & " at the pre-commit state",
                 Jx.To_Compact (Dv), Ev.Note);
               Set_Bool (O, "ok", True);
               Set_Bool (O, "revert_verified", True);
               Set_Int (O, "seq", D.Seq);
               Set_Str (O, "txn_id", Txt (D.Txn_Id));
               Set_Str (O, "state_hash", Txt (D.Post_Hash));
               Res := O;
            end;
         else
            declare
               Rungs : Rung_Vectors.Vector;
               Rb    : Revert_R;
            begin
               declare
                  Evd : Jx.Json_Value := Jx.Jobjv;
               begin
                  Set_Str (Evd, "stage", Txt (D.Stage));
                  Set_Str (Evd, "detail", Txt (D.Detail));
                  Ev.Emit ("EXPIRY_REVERT_FAILED",
                    "expiry revert failed at stage "
                    & Txt (D.Stage),
                    Jx.To_Compact (Evd), Ev.Err);
               end;
               Rung_Vectors.Append (Rungs,
                 (Desired       => P.P.Prev_Blob,
                  Old           => Cur_Txt,
                  Expect_Present => True,
                  Expect        => P.P.Prev_State_Hash,
                  Labelv        => +"pending-previous"));
               Rb := Revert_Ladder
                 (S, Ops, Rungs, "expiry revert failure");
               --  v1.0.2: the ladder is TERMINAL — clear the
               --  pending so it never re-fires every tick
               begin
                  if not St.Clear_Pending (S).Ok then
                     raise Pending_Clear_Failed with "pending clear failed";
                  end if;
               end;
               declare
                  O : Jx.Json_Value := Jx.Jobjv;
               begin
                  Set_Bool (O, "ok", False);
                  Set_Str (O, "stage", Txt (D.Stage));
                  Set_Str (O, "detail", Txt (D.Detail));
                  Jx.Set (O, "revert", Revert_Json (Rb));
                  Res := O;
               end;
            end;
         end if;
      end Locked;
      R : constant Sys.Op_Status := St.With_Lock (S, Locked'Access);
   begin
      if not R.Ok then
         return Errv_Json ("lock", Txt (R.Err));
      end if;
      return Res;
   end Expiry_Revert;

   function Crash_Recovery
     (S : St.Store_T; Ops : Reg.Ops_Bundle)
     return Jx.Json_Value is
      Res : Jx.Json_Value := Jx.Jobjv;
      Leftovers : Cfg.Str_Vector.Vector;
      use type Cfg.Str_Vector.Vector;
   begin
      declare Listing : constant Sys.Directory_Result := Sys.List_Managed (Txt (S.Wal), Omnid.Boundary.Directory_Entries.Wal_Recovery); begin
         if not Listing.Ok then return Errv_Json ("store", "WAL listing rejected: " & Txt (Listing.Err)); end if;
         for C in Listing.Entries.Iterate loop
            Cfg.Str_Vector.Append (Leftovers, Join (Txt (S.Wal), Sys.Name_Size_Maps.Key (C)));
         end loop;
      end;
      if Cfg.Str_Vector.Is_Empty (Leftovers) then
         Set_Bool (Res, "ok", True);
         Set_Bool (Res, "recovered", False);
         return Res;
      end if;
      declare
         Dv : Jx.Json_Value := Jx.Jobjv;
      begin
         Set_Int (Dv, "wal_entries",
           Interfaces.Unsigned_64
             (Cfg.Str_Vector.Length (Leftovers)));
         Ev.Emit ("CRASH_RECOVERY",
           "startup crash recovery: "
           & U64_Img (Interfaces.Unsigned_64
                        (Cfg.Str_Vector.Length (Leftovers)))
           & " leftover WAL entries"
           & " - re-deploying the committed config",
           Jx.To_Compact (Dv), Ev.Warn);
      end;
      Wg.Sweep_Secrets (Txt (S.Tmp));
      declare
         Committed : constant Str_Or_Err :=
           Collapse (St.Read_Committed (S), "committed");
         Rungs : Rung_Vectors.Vector;
         Rb : Revert_R;
      begin
         --  An unreadable baseline cannot be verified as the recovery
         --  target.  Keep every WAL entry for the next startup attempt.
         if not Committed.Ok then
            Set_Bool (Res, "ok", False);
            Set_Bool (Res, "recovered", False);
            Set_Str (Res, "stage", "store");
            Set_Str (Res, "detail",
              Txt (Committed.Err) & "; WAL preserved");
            return Res;
         end if;
         Rung_Vectors.Append (Rungs,
           (Desired       => Committed.Text,
            Old           => Committed.Text,
            Expect_Present => False,
            Expect        => +"",
            Labelv        => +"LKG"));
         Rb := Revert_Ladder (S, Ops, Rungs, "crash recovery");
         Jx.Set (Res, "revert", Revert_Json (Rb));
         --  A rescue rung is a safe fallback, not proof that the committed
         --  configuration was restored.  Only the LKG rung authorizes WAL
         --  deletion.
         if not Rb.Ok or else Rb.Rung /= +"LKG" then
            Set_Bool (Res, "ok", False);
            Set_Bool (Res, "recovered", False);
            Set_Str (Res, "stage", "recovery");
            Set_Str (Res, "detail",
              "committed configuration was not verified; WAL preserved");
            return Res;
         end if;
         --  WAL evidence is deleted only after the verified LKG deploy.
         --  Unlink errors are part of the recovery result, never ignored.
         declare
            C : Cfg.Str_Vector.Cursor :=
              Cfg.Str_Vector.First (Leftovers);
            use type Cfg.Str_Vector.Cursor;
         begin
            while C /= Cfg.Str_Vector.No_Element loop
               declare
                  Path : constant String := Cfg.Str_Vector.Element (C);
                  W : constant Sys.Op_Status := Sys.Unlink_Durable (Path);
               begin
                  if not W.Ok then
                     Set_Bool (Res, "ok", False);
                     Set_Bool (Res, "recovered", False);
                     Set_Str (Res, "stage", "wal");
                     Set_Str (Res, "detail",
                       "WAL unlink failed for " & Path & ": " & Txt (W.Err));
                     return Res;
                  end if;
               end;
               Cfg.Str_Vector.Next (C);
            end loop;
         end;
         Set_Bool (Res, "ok", True);
         Set_Bool (Res, "recovered", True);
         return Res;
      end;
   exception
      when E : others =>
         --  In particular, a failed adapter callback must not turn into an
         --  unhandled startup exception or discard the recovery evidence.
         declare
            O : Jx.Json_Value := Errv_Json
              ("recovery", Ada.Exceptions.Exception_Message (E)
               & "; WAL evidence retained");
         begin
            Set_Bool (O, "recovered", False);
            if not Cfg.Str_Vector.Is_Empty (Leftovers) then
               Set_Int (O, "wal_entries",
                 Interfaces.Unsigned_64 (Cfg.Str_Vector.Length (Leftovers)));
            end if;
            return O;
         end;
   end Crash_Recovery;

   ----------------------------------------------------------------
   --  check / diff / status / history
   ----------------------------------------------------------------
   function Check
     (S : St.Store_T; Ops : Reg.Ops_Bundle)
     return Jx.Json_Value is
      Cand : constant Str_Or_Err :=
        Collapse (St.Read_Candidate (S), "candidate");
      O : Jx.Json_Value := Jx.Jobjv;
   begin
      if not Cand.Ok then
         return Errv_Json ("candidate", Txt (Cand.Err));
      end if;
      declare
         P : constant Parse_Cfg_R :=
           Parse_Cfg (Txt (Cand.Text));
      begin
         if not P.Ok then
            return Errv_Json ("parse", Txt (P.Err));
         end if;
         declare
            V : constant Reg.Str_Result :=
              Reg.Validate (P.Conf, Txt (S.Tmp), Ops);
         begin
            if not V.Ok then
               return Errv_Json ("validate", Txt (V.Err));
            end if;
            declare
               Committed : constant Str_Or_Err :=
                 Collapse
                   (St.Read_Committed (S), "committed");
               Changed : Boolean := True;
            begin
               if Committed.Ok then
                  declare
                     Pc : constant Parse_Cfg_R :=
                       Parse_Cfg (Txt (Committed.Text));
                  begin
                     if Pc.Ok then
                        Changed :=
                          Toml.Render (Pc.Conf)
                          /= Toml.Render (P.Conf);
                     end if;
                  end;
               end if;
               Set_Bool (O, "ok", True);
               Set_Bool (O, "candidate_valid", True);
               Set_Bool (O, "differs_from_committed", Changed);
               return O;
            end;
         end;
      end;
   end Check;

   function Diff (S : St.Store_T) return Jx.Json_Value is
      Raw_Cand : Sys.Read_Result :=
        (Kind => Sys.Read_Absent, others => <>);
      Raw_Committed : Sys.Read_Result :=
        (Kind => Sys.Read_Absent, others => <>);
      Cand : Str_Or_Err;
      Committed : Str_Or_Err;
      procedure Snapshot is
      begin
         Raw_Cand := St.Read_Candidate (S);
         Raw_Committed := St.Read_Committed (S);
      end Snapshot;
      Locked : constant Sys.Op_Status := St.With_Lock (S, Snapshot'Access);
   begin
      if not Locked.Ok then
         return Errv_Json ("lock", Txt (Locked.Err));
      end if;
      Cand := Collapse (Raw_Cand, "candidate");
      Committed := Collapse (Raw_Committed, "committed");
      if not Cand.Ok then
         return Errv_Json ("candidate", Txt (Cand.Err));
      end if;
      declare
         P : constant Parse_Cfg_R :=
           Parse_Cfg (Txt (Cand.Text));
      begin
         if not P.Ok then
            --  TOML diagnostics can include excerpts of stored native data.
            return Errv_Json ("parse", "stored candidate configuration is invalid");
         end if;
         declare
            Cand_Norm : constant Cfg.Text_Result_T :=
              Toml.Render_For_Display (P.Conf);
            Committed_Norm : US.Unbounded_String := +"";
            D : Omnid.Diff.Str_Result;
            O : Jx.Json_Value := Jx.Jobjv;
         begin
            if Raw_Committed.Kind /= Sys.Read_Ok
              and then Raw_Committed.Kind /= Sys.Read_Absent
            then
               return Errv_Json ("store", Txt (Committed.Err));
            end if;
            if not Cand_Norm.Ok then
               return Errv_Json ("redact", Txt (Cand_Norm.Err));
            end if;
            if Committed.Ok then
               declare
                  Pc : constant Parse_Cfg_R :=
                    Parse_Cfg (Txt (Committed.Text));
               begin
                  if not Pc.Ok then
                     return Errv_Json
                       ("parse", "stored committed configuration is invalid");
                  end if;
                  declare
                     Display : constant Cfg.Text_Result_T :=
                       Toml.Render_For_Display (Pc.Conf);
                  begin
                     if not Display.Ok then
                        return Errv_Json ("redact", Txt (Display.Err));
                     end if;
                     Committed_Norm := Display.Text;
                  end;
               end;
            end if;
            D := Omnid.Diff.Unified
              (Txt (Committed_Norm), Txt (Cand_Norm.Text));
            if not D.Ok then
               return Errv_Json ("diff", Txt (D.Text));
            end if;
            --  status compares stored bytes, while diff compares the
            --  normalized configuration (e.g. a UTF-8 BOM is ignored).
            if not D.Changed and then Committed.Ok
              and then Cand.Text /= Committed.Text
            then
               D.Text := +("  (no changes: candidate text differs, "
                 & "but the normalized configuration matches)" & ASCII.LF);
            end if;
            declare
               R : constant Redact_Result :=
                 Redact_Secrets_Checked (Txt (D.Text));
            begin
               if not R.Ok then
                  Jx.Free_Json (O);
                  return Errv_Json ("redact", Txt (R.Err));
               end if;
               Set_Bool (O, "ok", True);
               Set_Bool (O, "changed", D.Changed);
               Set_Str (O, "detail", Txt (R.Text));
               return O;
            end;
         end;
      end;
   end Diff;

   function Status
     (S : St.Store_T; Ops : Reg.Ops_Bundle)
     return Jx.Json_Value is
      Raw_Committed : Sys.Read_Result :=
        (Kind => Sys.Read_Absent, others => <>);
      Raw_Cand : Sys.Read_Result :=
        (Kind => Sys.Read_Absent, others => <>);
      Committed : Str_Or_Err;
      Cand      : Str_Or_Err;
      H         : St.Hist_Result;
      Stt       : St.State_Result;
      Pnd       : St.Pending_Result;
      procedure Snapshot is
      begin
         Raw_Committed := St.Read_Committed (S);
         Raw_Cand := St.Read_Candidate (S);
         H := St.History (S);
         Stt := St.Read_State (S);
         Pnd := St.Read_Pending (S);
      end Snapshot;
      Locked : constant Sys.Op_Status := St.With_Lock (S, Snapshot'Access);
      Sp        : constant Reg.Store_Paths_T := Store_Paths (S);
      Matches   : Boolean := False;
      Flags     : Drift_Flags;
      O         : Jx.Json_Value := Jx.Jobjv;
   begin
      if not Locked.Ok then
         return Errv_Json ("lock", Txt (Locked.Err));
      end if;
      Committed := Collapse (Raw_Committed, "committed");
      Cand := Collapse (Raw_Cand, "candidate");
      if Raw_Committed.Kind /= Sys.Read_Ok
        and then Raw_Committed.Kind /= Sys.Read_Absent
      then
         return Errv_Json ("store", Txt (Committed.Err));
      end if;
      --  Do not project an unreadable timer as JSON null/absence.  An
      --  explicit error is also valid on the public status reply path.
      if not Pnd.Ok then
         return Errv_Json
           ("pending", "pending unreadable; commit-confirm state requires repair");
      end if;
      --  state_matches_live: recompute over the RECORDED universe and
      --  committed config so managed external files enter the preimage.
      if Stt.Ok and then Stt.Present and then Committed.Ok then
         declare
            Pc : constant Parse_Cfg_R :=
              Parse_Cfg (Txt (Committed.Text));
         begin
            if Pc.Ok then
               declare
                  Hx : constant Reg.Str_Result :=
                    Reg.Combined_Hash_Universe
                      (C        => Pc.Conf,
                       Ifaces   => To_Cfg_Vec
                                     (Stt.St.Universe_Ifaces),
                       Wgs      => To_Cfg_Vec
                                     (Stt.St.Universe_Wg),
                       Prefixes => To_Cfg_Vec
                                     (Stt.St.Universe_Prefixes),
                       Paths    => Sp,
                       Ops      => Ops);
               begin
                  if Hx.Ok and then Txt (Hx.Err) = Txt (Stt.St.State_Hash)
                  then
                     Matches := True;
                  end if;
               end;
            end if;
         end;
      end if;
      --  drift flags (parse+check the committed config first)
      if Committed.Ok then
         declare
            Pc : constant Parse_Cfg_R :=
              Parse_Cfg (Txt (Committed.Text));
         begin
            if Pc.Ok then
               declare
                  Pold : constant Toml.Parse_Result_T :=
                    Toml.Parse (Txt (Committed.Text));
                  Old  : constant Cfg.Config_T :=
                    (if Pold.Ok then Pold.Conf
                     else Cfg.Empty_Config);
               begin
                  Flags := Flags_Of
                    (Drift_Value (Pc.Conf, Old, Sp, Ops));
               end;
            end if;
         end;
      end if;
      Set_Bool (O, "ok", True);
      --  pf_enabled: null on RPC/pfctl failure
      declare
         Pe : constant Pf.Bool_R :=
           Pf.Is_Enabled (Ops.Pf_Info);
      begin
         if Pe.Ok then
            Set_Bool (O, "pf_enabled", Pe.Value);
         else
            Set_Null (O, "pf_enabled");
         end if;
      end;
      if Committed.Ok then
         Set_Str (O, "committed_sha256",
                  Sha (Txt (Committed.Text)));
      else
         Set_Null (O, "committed_sha256");
      end if;
      if H.Ok and then not St.Hist_Vectors.Is_Empty (H.Entries)
      then
         Set_Str
           (O, "committed_comment",
            Txt (St.Hist_Vectors.Last_Element (H.Entries).Comment));
      else
         Set_Null (O, "committed_comment");
      end if;
      if not H.Ok then
         Set_Str (O, "history_status", "unreadable");
         Set_Null (O, "history_len");
      else
         if H.Present then
            Set_Str (O, "history_status", "present");
         else
            Set_Str (O, "history_status", "absent");
         end if;
         Set_Int (O, "history_len",
                  Interfaces.Unsigned_64
                    (St.Hist_Vectors.Length (H.Entries)));
      end if;
      if Cand.Ok then
         Set_Str (O, "candidate_sha256",
                  Sha (Txt (Cand.Text)));
      else
         Set_Null (O, "candidate_sha256");
      end if;
      if Committed.Ok and then Cand.Ok then
         Set_Bool (O, "candidate_differs",
                   Sha (Txt (Committed.Text))
                   /= Sha (Txt (Cand.Text)));
      else
         Set_Bool (O, "candidate_differs", True);
      end if;
      Set_Bool (O, "state_matches_live", Matches);
      Set_Bool (O, "iface_drift", Flags.Iface);
      Set_Bool (O, "wg_drift", Flags.Wg);
      Set_Bool (O, "route_drift", Flags.Route);
      Set_Bool (O, "sysctl_drift", Flags.Sysctl);
      Set_Bool (O, "dhcpd_drift", Flags.Dhcpd);
      Set_Bool (O, "unbound_drift", Flags.Unbound);
      Set_Bool (O, "bgpd_drift", Flags.Bgpd);
      Set_Bool (O, "iked_drift", Flags.Iked);
      Set_Bool (O, "resolver_drift", Flags.Resolver);
      if Pnd.Ok and then Pnd.Present then
         declare
            Pv : Jx.Json_Value := Jx.Jobjv;
         begin
            Set_Str (Pv, "txn_id", Txt (Pnd.P.Txn_Id));
            Set_Int (Pv, "deadline", Pnd.P.Deadline);
            if Pnd.P.Deadline > Sys.Now then
               Set_Int (Pv, "seconds_remaining",
                        Pnd.P.Deadline - Sys.Now);
            else
               Set_Int (Pv, "seconds_remaining", 0);
            end if;
            Jx.Set (O, "pending", Pv);
         end;
      else
         Set_Null (O, "pending");
      end if;
      return O;
   end Status;

   function History (S : St.Store_T) return Jx.Json_Value is
      H : constant St.Hist_Result := St.History (S);
      O : Jx.Json_Value := Jx.Jobjv;
      Entries : Jx.Json_Value := Jx.Jarrv;
      use type Jx.Json_Object_Maps.Cursor;
      use type Jx.Json_Vectors.Cursor;
   begin
      if not H.Ok then
         --  textless corrupt arm (protocol limit; the corpus
         --  never plants a corrupt index)
         return Errv_Json ("store", "history index corrupt");
      end if;
      declare
         C : St.Hist_Vectors.Cursor :=
           St.Hist_Vectors.First (H.Entries);
         use type St.Hist_Vectors.Cursor;
      begin
         while C /= St.Hist_Vectors.No_Element loop
            declare
               E : constant St.Hist_Entry_T :=
                 St.Hist_Vectors.Element (C);
               Ev : Jx.Json_Value := Jx.Jobjv;
            begin
               Set_Int (Ev, "seq", E.Seq);
               Set_Int (Ev, "ts", E.Ts);
               Set_Str (Ev, "txn_id", Txt (E.Txn_Id));
               Set_Str (Ev, "comment", Txt (E.Comment));
               Set_Str (Ev, "sha256", Txt (E.Sha256));
               Jx.Append (Entries, Ev);
            end;
            St.Hist_Vectors.Next (C);
         end loop;
      end;
      Set_Bool (O, "ok", True);
      Jx.Set (O, "entries", Entries);
      return O;
   end History;

   ----------------------------------------------------------------
   --  audit / repair
   ----------------------------------------------------------------
   --  repair_locked (txn.rs:892): re-deploy the committed config;
   --  the lock is already held by the caller
   function Repair_Locked
     (S : St.Store_T; Ops : Reg.Ops_Bundle)
     return Str_Or_Err is
      Committed : constant Str_Or_Err :=
        Collapse (St.Read_Committed (S), "committed");
      Stt : constant St.State_Result := St.Read_State (S);
      Txn : US.Unbounded_String;
      Uv : Reg.Universe_T;
      Sp : constant Reg.Store_Paths_T := Store_Paths (S);
   begin
      if not Committed.Ok then
         return Committed;
      end if;
      declare
         Pc : constant Parse_Cfg_R :=
           Parse_Cfg (Txt (Committed.Text));
      begin
      if not Pc.Ok then
         return (Ok => False, Text => +"",
                 Err => Pc.Err);
      end if;
      declare
         Old : constant Cfg.Config_T := Pc.Conf;
         Native : aliased Reg.Prepared_Set;
      begin
         if Stt.Ok and then Stt.Present then
            Txn := Stt.St.Txn_Id;
         else
            Txn := +New_Txn_Id;
         end if;
         --  reuse the recorded universe when present so the
         --  repaired hash stays comparable
         if Stt.Ok and then Stt.Present
           and then
           ((not Sys.String_Vectors.Is_Empty
                 (Stt.St.Universe_Ifaces))
            or else (not Sys.String_Vectors.Is_Empty
                 (Stt.St.Universe_Prefixes))
            or else (not Sys.String_Vectors.Is_Empty
                 (Stt.St.Universe_Wg)))
         then
            Uv := Reg.Universe_T'
              (Ifaces   => To_Cfg_Vec (Stt.St.Universe_Ifaces),
               Wgs      => To_Cfg_Vec (Stt.St.Universe_Wg),
               Prefixes => To_Cfg_Vec
                 (Stt.St.Universe_Prefixes));
         else
            Uv := Reg.Universe (Pc.Conf, Old);
         end if;
         declare
            Prepared : constant Reg.Str_Result := Reg.Validate_Prepared (Pc.Conf, Txt (Txn), Txt (S.Tmp), Ops, Native);
         begin
            if not Prepared.Ok then return (Ok => False, Text => +"", Err => Prepared.Err); end if;
         end;
         declare
            A : constant Reg.Str_Result :=
              Reg.Apply_Prepared (Pc.Conf, Old, Txt (Txn), Sp, Ops, Native'Access);
         begin
            if not A.Ok then
               return (Ok => False, Text => +"", Err => A.Err);
            end if;
         end;
         declare
            V : constant Reg.Str_Result :=
              Reg.Verify_Prepared (Pc.Conf, Txt (Txn), Sp, Ops, Native'Access);
         begin
            if not V.Ok then
               return (Ok => False, Text => +"", Err => V.Err);
            end if;
         end;
         declare
            Post : constant Reg.Str_Result :=
              Reg.Combined_Hash_Universe
                (C        => Pc.Conf,
                 Ifaces   => Uv.Ifaces,
                 Wgs      => Uv.Wgs,
                 Prefixes => Uv.Prefixes,
                 Paths    => Sp,
                 Ops      => Ops);
         begin
            if not Post.Ok then
               return (Ok => False, Text => +"", Err => Post.Err);
            end if;
            declare
               Stt2 : constant St.State_File_T :=
                 (Txn_Id     => Txn,
                  State_Hash => Post.Err,
                  Blob_Sha   => +Sha (Txt (Committed.Text)),
                  Ts         => Sys.Now,
                  Universe_Ifaces   => To_Sys_Vec (Uv.Ifaces),
                  Universe_Prefixes => To_Sys_Vec (Uv.Prefixes),
                  Universe_Wg       => To_Sys_Vec (Uv.Wgs));
               Ws : constant Sys.Op_Status := St.Write_State (S, Stt2);
            begin
               if not Ws.Ok then
                  return (Ok => False, Text => +"",
                          Err => Ws.Err);
               end if;
            end;
            declare
               Dv : Jx.Json_Value := Jx.Jobjv;
            begin
               Set_Str (Dv, "live_hash_after_fix",
                        Txt (Post.Err));
               Ev.Emit ("REPAIR_OK",
                 "committed config re-deployed and verified;"
                 & " live state matches committed",
                 Jx.To_Compact (Dv), Ev.Note);
            end;
            return (Ok => True, Text => Post.Err, Err => +"");
         end;
      end;
      end;   --  Pc block
   end Repair_Locked;

   function Audit
     (S   : St.Store_T;
      Ops : Reg.Ops_Bundle;
      Fix : Boolean) return Jx.Json_Value
   is
      --  A fresh, valid live hash plus zero semantic drift establishes
      --  convergence without reapplying adapters.  Missing state and any
      --  unknown observation continue through the full repair/error paths.
      function Refresh_State_Hash
        (S : St.Store_T; Current : St.State_File_T; Live_Hash : String)
        return Str_Or_Err
      is
         Updated : St.State_File_T := Current;
         W : Sys.Op_Status;
      begin
         Updated.State_Hash := +Live_Hash;
         W := St.Write_State (S, Updated);
         if W.Ok then
            return (Ok => True, Text => +Live_Hash, Err => +"");
         end if;
         return (Ok => False, Text => +"", Err => W.Err);
      end Refresh_State_Hash;

      Res : Jx.Json_Value := Jx.Jobjv;

      procedure Locked is
         Committed : constant Str_Or_Err :=
           Collapse (St.Read_Committed (S), "committed");
         Old : Cfg.Config_T;
         Stt : constant St.State_Result := St.Read_State (S);
         Txn : US.Unbounded_String;
         Sp  : constant Reg.Store_Paths_T := Store_Paths (S);
         Expected : US.Unbounded_String;
         Current  : Omnid.Artifact_Read.Result;
         File_Drift : Boolean;
         Running_Drift : Boolean := False;
         Live_Hash : US.Unbounded_String;
         Semantic_Drift : Boolean;
         Dv : Jx.Json_Value;
         Flags : Drift_Flags;
         Any_Drift : Boolean;
      begin
         if not Committed.Ok then
            Res := Errv_Json ("store", Txt (Committed.Err));
            return;
         end if;
         declare
            Pc : constant Parse_Cfg_R :=
              Parse_Cfg (Txt (Committed.Text));
         begin
         if not Pc.Ok then
            Res := Errv_Json
              ("store",
               "committed config corrupt: " & Txt (Pc.Err));
            return;
         end if;
         Old := Pc.Conf;
         if Stt.Ok and then Stt.Present then
            Txn := Stt.St.Txn_Id;
         else
            Txn := +New_Txn_Id;
         end if;
         Expected := +Pf.Generate (Pc.Conf, Txt (Txn));
         Current := Omnid.Artifact_Read.Read (Boot_Artifact (S));
         if Current.State = Omnid.Artifact_Read.Unreadable then
            Res := Errv_Json ("audit", "PF artifact is unreadable"); return;
         end if;
         File_Drift := Current.Text /= Expected;
         --  running drift: the recorded state hash vs a fresh
         --  hash over the recorded universe
         if not Stt.Ok then
            Res := Errv_Json ("store", "state file corrupt");
            return;
         end if;
         if Stt.Present then
            declare
               Hx : constant Reg.Str_Result :=
                 Reg.Combined_Hash_Universe
                   (C        => Pc.Conf,
                    Ifaces   => To_Cfg_Vec
                                  (Stt.St.Universe_Ifaces),
                    Wgs      => To_Cfg_Vec
                                  (Stt.St.Universe_Wg),
                    Prefixes => To_Cfg_Vec
                                  (Stt.St.Universe_Prefixes),
                    Paths    => Sp,
                    Ops      => Ops);
            begin
               --  "unknown" is never healthy.  A failed live-state read
               --  must make audit (including --quiet/cron use) fail closed
               --  instead of silently reporting zero drift.
               if not Hx.Ok then
                  Res := Errv_Json
                    ("audit", "live state hash unavailable: " & Txt (Hx.Err));
                  return;
               end if;
               Live_Hash := Hx.Err;
               Running_Drift :=
                 Txt (Live_Hash) /= Txt (Stt.St.State_Hash);
            end;
         else
            --  A committed blob without a recorded live-state identity has
            --  not been shown to converge; repair will establish one.
            Running_Drift := True;
         end if;
         Dv := Drift_Value (Pc.Conf, Old, Sp, Ops);
         Flags := Flags_Of (Dv);
         Semantic_Drift :=
           File_Drift
           or else Flags.Iface or else Flags.Wg
           or else Flags.Route or else Flags.Sysctl
           or else Flags.Dhcpd or else Flags.Unbound
           or else Flags.Bgpd or else Flags.Iked
           or else Flags.Resolver;
         Any_Drift := Semantic_Drift or else Running_Drift;
         if Fix and then Any_Drift then
            declare
               Evd : Jx.Json_Value := Jx.Jobjv;
            begin
               Set_Bool (Evd, "file_drift", File_Drift);
               Set_Bool (Evd, "running_drift", Running_Drift);
               Set_Bool (Evd, "iface_drift", Flags.Iface);
               Set_Bool (Evd, "wg_drift", Flags.Wg);
               Set_Bool (Evd, "route_drift", Flags.Route);
               Set_Bool (Evd, "sysctl_drift", Flags.Sysctl);
               Set_Bool (Evd, "dhcpd_drift", Flags.Dhcpd);
               Set_Bool (Evd, "unbound_drift", Flags.Unbound);
               Set_Bool (Evd, "bgpd_drift", Flags.Bgpd);
               Set_Bool (Evd, "iked_drift", Flags.Iked);
               Set_Bool (Evd, "resolver_drift", Flags.Resolver);
               Ev.Emit ("AUDIT_FIX",
                 (if Semantic_Drift then
                    "audit --fix: live state drifted from"
                    & " committed; re-deploying the committed config"
                  else
                    "audit --fix: recorded state hash is stale;"
                    & " refreshing it without adapter effects"),
                 Jx.To_Compact (Evd), Ev.Warn);
            end;
            declare
               Rp : constant Str_Or_Err :=
                 (if not Semantic_Drift and then Stt.Present then
                    Refresh_State_Hash (S, Stt.St, Txt (Live_Hash))
                  else
                    Repair_Locked (S, Ops));
               O : Jx.Json_Value := Jx.Jobjv;
            begin
               if Rp.Ok then
                  Set_Bool (O, "ok", True);
                  Set_Bool (O, "file_drift", File_Drift);
                  Set_Bool (O, "running_drift", Running_Drift);
                  Set_Bool (O, "iface_drift", Flags.Iface);
                  Set_Bool (O, "wg_drift", Flags.Wg);
                  Set_Bool (O, "route_drift", Flags.Route);
                  Set_Bool (O, "sysctl_drift", Flags.Sysctl);
                  Set_Bool (O, "dhcpd_drift", Flags.Dhcpd);
                  Set_Bool (O, "unbound_drift", Flags.Unbound);
                  Set_Bool (O, "bgpd_drift", Flags.Bgpd);
                  Set_Bool (O, "iked_drift", Flags.Iked);
                  Set_Bool (O, "resolver_drift", Flags.Resolver);
                  Jx.Set (O, "adapters", Dv);
                  --  fixed = the repair result document
                  declare
                     F : Jx.Json_Value := Jx.Jobjv;
                  begin
                     Set_Bool (F, "fixed", True);
                     Set_Str (F, "live_hash_after_fix",
                              Txt (Rp.Text));
                     Jx.Set (O, "fixed", F);
                  end;
                  Res := O;
               else
                  declare
                     Evd : Jx.Json_Value := Jx.Jobjv;
                  begin
                     Set_Str (Evd, "detail", Txt (Rp.Err));
                     Ev.Emit ("AUDIT_FIX_FAILED",
                       "audit --fix re-deploy failed: "
                       & Txt (Rp.Err),
                       Jx.To_Compact (Evd), Ev.Err);
                  end;
                  Res := Errv_Json ("repair", Txt (Rp.Err));
               end if;
            end;
            return;
         end if;
         declare
            O : Jx.Json_Value := Jx.Jobjv;
         begin
            Set_Bool (O, "ok", True);
            Set_Bool (O, "file_drift", File_Drift);
            Set_Bool (O, "running_drift", Running_Drift);
            Set_Bool (O, "iface_drift", Flags.Iface);
            Set_Bool (O, "wg_drift", Flags.Wg);
            Set_Bool (O, "route_drift", Flags.Route);
            Set_Bool (O, "sysctl_drift", Flags.Sysctl);
            Set_Bool (O, "dhcpd_drift", Flags.Dhcpd);
            Set_Bool (O, "unbound_drift", Flags.Unbound);
            Set_Bool (O, "bgpd_drift", Flags.Bgpd);
            --  Retain the legacy wire shape for clean/no-IKE audits;
            --  most importantly, never report real IKE drift as false.
            if Flags.Iked then
               Set_Bool (O, "iked_drift", True);
            end if;
            Set_Bool (O, "resolver_drift", Flags.Resolver);
            Jx.Set (O, "adapters", Dv);
            Set_Bool (O, "fixed", False);
            Res := O;
         end;
      end;
      end Locked;

      R : constant Sys.Op_Status := St.With_Lock (S, Locked'Access);
   begin
      if not R.Ok then
         return Errv_Json ("lock", Txt (R.Err));
      end if;
      return Res;
   end Audit;

   ----------------------------------------------------------------
   --  repair_if_drift / quarantine_canonical / load
   ----------------------------------------------------------------
   function Repair_If_Drift
     (S : St.Store_T; Ops : Reg.Ops_Bundle)
     return Jx.Json_Value
   is
      Res : Jx.Json_Value := Jx.Jobjv;

      procedure Locked is
         Committed : constant Str_Or_Err :=
           Collapse (St.Read_Committed (S), "committed");
         Stt : constant St.State_Result := St.Read_State (S);
         Txn : US.Unbounded_String;
         Expected : US.Unbounded_String;
         Actual : Omnid.Artifact_Read.Result;
         Drifted : Cfg.Str_Vector.Vector;
         use type Cfg.Str_Vector.Vector;
         Want_Sha : US.Unbounded_String := +"";
         Have_Sha : US.Unbounded_String := +"";
      begin
         if not Committed.Ok then
            Res := Errv_Json ("store", Txt (Committed.Err));
            return;
         end if;
         declare
            Pc : constant Parse_Cfg_R :=
              Parse_Cfg (Txt (Committed.Text));
         begin
         if not Pc.Ok then
            Res := Errv_Json
              ("store",
               "committed config corrupt: " & Txt (Pc.Err));
            return;
         end if;
         if Stt.Ok and then Stt.Present then
            Txn := Stt.St.Txn_Id;
         else
            Txn := +New_Txn_Id;
         end if;
         Expected := +Pf.Generate (Pc.Conf, Txt (Txn));
         Actual := Omnid.Artifact_Read.Read (Boot_Artifact (S));
         if Actual.State = Omnid.Artifact_Read.Unreadable then
            Res := Errv_Json ("audit", "PF artifact is unreadable"); return;
         end if;
         if Actual.Text /= Expected then
            Cfg.Str_Vector.Append (Drifted, "pf");
            Want_Sha :=
              +(Sha (Txt (Expected))
                (Sha (Txt (Expected))'First
                 .. Sha (Txt (Expected))'First + 11));
            Have_Sha :=
              +(Sha (Txt (Actual.Text))
                (Sha (Txt (Actual.Text))'First
                 .. Sha (Txt (Actual.Text))'First + 11));
         end if;
         if Cfg.Str_Vector.Is_Empty (Drifted) then
            --  dhcpd / unbound / bgpd artifacts: read directly;
            --  iked is root-owned — compare through the parent
            --  RPC.  Only MANAGED sections are watched.
            --  dhcpd
            if Pc.Conf.Dhcpd.Present then
               declare
                  G : constant Dhcpd.Str_Result :=
                    Dhcpd.Generate (Pc.Conf);
               begin
                  if not G.Ok then
                     Res := Errv_Json
                       ("store",
                        "dhcpd regeneration failed: "
                        & Txt (G.Err));
                     return;
                  end if;
                  declare
                     Observation : constant Omnid.Artifact_Read.Comparison :=
                       Omnid.Artifact_Read.Compare (Dhcpd_Boot_Artifact (S), Txt (G.Err));
                  begin
                     if Observation = Omnid.Artifact_Read.Unknown then
                        Res := Errv_Json ("audit", "DHCPD artifact is unreadable"); return;
                     elsif Observation = Omnid.Artifact_Read.Differs then
                        Cfg.Str_Vector.Append (Drifted, "dhcpd");
                     end if;
                  end;
               end;
            end if;
            --  unbound
            if Pc.Conf.Unbound.Present then
               declare
                  G : constant Unbound.Str_Result :=
                    Unbound.Generate (Pc.Conf);
               begin
                  if not G.Ok then
                     Res := Errv_Json
                       ("store",
                        "unbound regeneration failed: "
                        & Txt (G.Err));
                     return;
                  end if;
                  declare
                     Observation : constant Omnid.Artifact_Read.Comparison :=
                       Omnid.Artifact_Read.Compare (Unbound_Boot_Artifact (S), Txt (G.Err));
                  begin
                     if Observation = Omnid.Artifact_Read.Unknown then
                        Res := Errv_Json ("audit", "Unbound artifact is unreadable"); return;
                     elsif Observation = Omnid.Artifact_Read.Differs then
                        Cfg.Str_Vector.Append (Drifted, "unbound");
                     end if;
                  end;
               end;
            end if;
            --  bgpd
            if Pc.Conf.Bgpd.Present then
               declare
                  G : constant Bgpd.Str_Result :=
                    Bgpd.Generate (Pc.Conf);
               begin
                  if not G.Ok then
                     Res := Errv_Json
                       ("store",
                        "bgpd regeneration failed: "
                        & Txt (G.Err));
                     return;
                  end if;
                  declare
                     Observation : constant Omnid.Artifact_Read.Comparison :=
                       Omnid.Artifact_Read.Compare (Join (Txt (S.Artifacts), "bgpd.conf"), Txt (G.Err));
                  begin
                     if Observation = Omnid.Artifact_Read.Unknown then
                        Res := Errv_Json ("audit", "BGPD artifact is unreadable"); return;
                     elsif Observation = Omnid.Artifact_Read.Differs then
                        Cfg.Str_Vector.Append (Drifted, "bgpd");
                     end if;
                  end;
               end;
            end if;
            --  iked (root-owned artifact: compare via the RPC)
            if Pc.Conf.Iked.Present then
               declare
                  G : constant Iked.Str_Result :=
                    Iked.Generate (Pc.Conf);
                  Sh : constant Iked.Show_R := Ops.Iked_Show.all;
               begin
                  if not G.Ok then
                     Res := Errv_Json
                       ("store",
                        "iked regeneration failed: "
                        & Txt (G.Err));
                     return;
                  end if;
                  if not Sh.Ok then
                     Res := Errv_Json ("audit", "IKED artifact is unreadable"); return;
                  elsif not Sh.Present or else Sh.Content /= G.Err then
                     Cfg.Str_Vector.Append (Drifted, "iked");
                  end if;
               end;
            end if;
            if Cfg.Str_Vector.Is_Empty (Drifted) then
               Res := Jx.Jobjv;
               Set_Bool (Res, "ok", True);
               Set_Str (Res, "action", "none");
               return;
            end if;
         end if;
         --  drift detected: WHICH artifact is in the event, with
         --  sha prefixes — never contents
         declare
            Evd : Jx.Json_Value := Jx.Jobjv;
            Arr : Jx.Json_Value := Jx.Jarrv;
            C : Cfg.Str_Vector.Cursor :=
              Cfg.Str_Vector.First (Drifted);
            use type Cfg.Str_Vector.Cursor;
         begin
            while C /= Cfg.Str_Vector.No_Element loop
               Jx.Append (Arr,
                 Jx.Jstrv (Cfg.Str_Vector.Element (C)));
               Cfg.Str_Vector.Next (C);
            end loop;
            Jx.Set (Evd, "artifacts", Arr);
            if Txt (Want_Sha) /= "" then
               Set_Str (Evd, "want_sha", Txt (Want_Sha));
               Set_Str (Evd, "have_sha", Txt (Have_Sha));
            end if;
            Ev.Emit ("DRIFT_DETECTED",
              "managed artifact drift: "
              & Join_Vec (Drifted, "+")
              & "; auto-repairing to committed",
              Jx.To_Compact (Evd), Ev.Warn);
         end;
         declare
            Rp : constant Str_Or_Err :=
              Repair_Locked (S, Ops);
         begin
            if Rp.Ok then
               Res := Jx.Jobjv;
               Set_Bool (Res, "ok", True);
               Set_Str (Res, "action", "repair");
               declare
                  F : Jx.Json_Value := Jx.Jobjv;
               begin
                  Set_Bool (F, "fixed", True);
                  Set_Str (F, "live_hash_after_fix",
                           Txt (Rp.Text));
                  Jx.Set (Res, "result", F);
               end;
            else
               declare
                  Evd : Jx.Json_Value := Jx.Jobjv;
               begin
                  Set_Str (Evd, "detail", Txt (Rp.Err));
                  Ev.Emit ("DRIFT_REPAIR_FAILED",
                    "drift auto-repair failed: "
                    & Txt (Rp.Err),
                    Jx.To_Compact (Evd), Ev.Err);
               end;
               Res := Jx.Jobjv;
               Set_Bool (Res, "ok", False);
               Set_Str (Res, "action", "repair");
               Set_Str (Res, "detail", Txt (Rp.Err));
            end if;
         end;
      end;
      end Locked;

      R : constant Sys.Op_Status := St.With_Lock (S, Locked'Access);
   begin
      if not R.Ok then
         return Errv_Json ("lock", Txt (R.Err));
      end if;
      return Res;
   end Repair_If_Drift;

   function Quarantine_Canonical
     (S : St.Store_T) return Jx.Json_Value is
      Res : Jx.Json_Value := Jx.Jobjv;
      procedure Locked is
         Canon_R : constant Sys.Read_Result :=
           Sys.Read_Regfile_Capped (Txt (S.Conf), Sys.Config_Read_Cap);
         Canonical : US.Unbounded_String;
         Committed : Str_Or_Err;
      begin
         if Canon_R.Kind = Sys.Read_Absent then
            Res := Jx.Jobjv;
            Set_Bool (Res, "ok", True);
            Set_Str (Res, "action", "none");
            return;
         elsif Canon_R.Kind /= Sys.Read_Ok then
            --  A present-but-unreadable canonical file is drift with an
            --  unknown cause, not "nothing to quarantine".
            Res := Errv_Json
              ("store", "canonical read failed: "
               & Sys.Read_Kind'Image (Canon_R.Kind));
            return;
         end if;
         Canonical := Canon_R.Content;
         Committed :=
           Collapse (St.Read_Committed (S), "committed");
         if not Committed.Ok then
            Res := Jx.Jobjv;
            Set_Bool (Res, "ok", True);
            Set_Str (Res, "action", "none");
            return;
         end if;
         if Canonical = Committed.Text then
            Res := Jx.Jobjv;
            Set_Bool (Res, "ok", True);
            Set_Str (Res, "action", "none");
            return;
         end if;
         declare
            Qpath : constant String :=
              Join (Txt (S.Quarantine),
                    U64_Img (Sys.Now) & ".conf");
         begin
            declare
               W : constant Sys.Op_Status := Sys.Atomic_Write
                 (Qpath, Txt (Canonical), 8#600#);
            begin
               if not W.Ok then
                  Sys.Syslog
                    (3, "quarantine: stash failed: " & Txt (W.Err));
                  Res := Jx.Jobjv;
                  Set_Bool (Res, "ok", False);
                  Set_Str (Res, "detail", Txt (W.Err));
                  return;
               end if;
            end;
            declare
               W : constant Sys.Op_Status := Sys.Atomic_Write
                 (Txt (S.Conf), Txt (Committed.Text), 8#600#);
            begin
               if not W.Ok then
                  Res := Jx.Jobjv;
                  Set_Bool (Res, "ok", False);
                  Set_Str (Res, "detail", Txt (W.Err));
                  return;
               end if;
            end;
            declare
               Evd : Jx.Json_Value := Jx.Jobjv;
            begin
               Set_Str (Evd, "stash", Qpath);
               Ev.Emit ("QUARANTINE",
                 "canonical config was hand-modified;"
                 & " committed version restored; your edits"
                 & " are stashed at " & Qpath,
                 Jx.To_Compact (Evd), Ev.Warn);
            end;
            Res := Jx.Jobjv;
            Set_Bool (Res, "ok", True);
            Set_Str (Res, "action", "quarantine");
            Set_Str (Res, "stashed", Qpath);
         end;
      end Locked;
      R : constant Sys.Op_Status := St.With_Lock (S, Locked'Access);
   begin
      if not R.Ok then
         return Errv_Json ("lock", Txt (R.Err));
      end if;
      return Res;
   end Quarantine_Canonical;

   function Load_Unlocked
     (S : St.Store_T; Content : String) return Jx.Json_Value is
      O : Jx.Json_Value := Jx.Jobjv;
   begin
      if Content'Length = 0 then
         return Errv_Json
           ("load", "no config content provided");
      end if;
      if Content'Length > Sys.Max_Hash_Input then
         return Errv_Json
           ("load", "config exceeds the 1 MiB blob identity bound");
      end if;
      declare
         P : constant Parse_Cfg_R := Parse_Cfg (Content, Strict_Fields => True);
      begin
         if not P.Ok then
            return Errv_Json ("parse", Txt (P.Err));
         end if;
         declare
            W : constant Sys.Op_Status := St.Write_Candidate (S, Content);
         begin
            if not W.Ok then
               return Errv_Json ("store", Txt (W.Err));
            end if;
         end;
         Set_Bool (O, "ok", True);
         Set_Str (O, "hint",
           "omnid commit to apply (or omnid diff to review)");
         return O;
      end;
   end Load_Unlocked;

   function Load
     (S : St.Store_T; Content : String) return Jx.Json_Value is
      Res : Jx.Json_Value := Jx.Jobjv;
      procedure Locked is
      begin
         Res := Load_Unlocked (S, Content);
      end Locked;
      R : constant Sys.Op_Status := St.With_Lock (S, Locked'Access);
   begin
      if not R.Ok then
         return Errv_Json ("lock", Txt (R.Err));
      end if;
      return Res;
   end Load;

   ----------------------------------------------------------------
   --  body-local string helpers (used above)
   ----------------------------------------------------------------
   function Find_Sub (S : String; Lit : String)
     return Natural is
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

   function Join_Vec (V : Cfg.Str_Vector.Vector;
                      Sep : String) return String is
      Acc : US.Unbounded_String;
      use type Cfg.Str_Vector.Vector;
      C : Cfg.Str_Vector.Cursor := Cfg.Str_Vector.First (V);
      use type Cfg.Str_Vector.Cursor;
      First_Item : Boolean := True;
   begin
      while C /= Cfg.Str_Vector.No_Element loop
         if not First_Item then
            US.Append (Acc, Sep);
         end if;
         US.Append (Acc, Cfg.Str_Vector.Element (C));
         First_Item := False;
         Cfg.Str_Vector.Next (C);
      end loop;
      return US.To_String (Acc);
   end Join_Vec;

end Omnid.Txn;
