--  w4_store_test — the W4.3 differential harness (Ada side).
--  Run on r1 (root).  Every line must be byte-identical to the
--  oracle's store mode — including the RAW serialized JSON bytes
--  (the on-disk format compatibility the port must prove).
--
--  Fixtures live under /tmp/omnid-store-ada-<pid>* and are
--  removed; the flock tests fork short-lived children; nothing
--  outside /tmp is touched.
with Ada.Containers;
with Ada.Directories;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Interfaces.C;
with Omnid.Csys;
with Omnid.Store;
with Omnid.Sys;

procedure W4_Store_Test is

   package IC   renames Interfaces.C;
   package US   renames Ada.Strings.Unbounded;
   package Sys  renames Omnid.Sys;
   package Csys renames Omnid.Csys;
   package St   renames Omnid.Store;

   use type IC.int;
   use type IC.long;
   use type IC.unsigned;
   use type Interfaces.Unsigned_64;
   use type Csys.Open_Flags_T;
   use type Ada.Containers.Count_Type;
   use type Sys.Read_Kind;

   procedure PP (S : String) renames Ada.Text_IO.Put_Line;

   function U (S : US.Unbounded_String) return String
     renames US.To_String;

   function "+" (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   function Dec (N : Interfaces.Unsigned_64) return String is
      S : constant String := Interfaces.Unsigned_64'Image (N);
   begin
      if S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end Dec;

   function B (Ok : Boolean) return String is
   begin
      if Ok then
         return "ok";
      end if;
      return "err";
   end B;

   Root : constant String :=
     "/tmp/omnid-store-ada-"
     & Dec (Interfaces.Unsigned_64 (Csys.C_Getpid));

   procedure W (Fd : IC.int; S : String) is
      Done : Natural := 0;
      N    : IC.long;
   begin
      while Done < S'Length loop
         N := Csys.C_Write
           (Fd, S (S'First + Done)'Address,
            IC.size_t (S'Length - Done));
         exit when N <= 0;
         Done := Done + Integer (N);
      end loop;
   end W;

   procedure Write_File_Raw (Path, Content : String) is
      Fd : IC.int;
   begin
      Fd := Csys.C_Open
        (IC.To_C (Path),
         Csys.O_Wronly or Csys.O_Creat or Csys.O_Trunc, 8#600#);
      if Fd < 0 then
         return;
      end if;
      W (Fd, Content);
      Csys.C_Close (Fd);
   end Write_File_Raw;

   function Read_File (Path : String) return String is
      Rd : constant Sys.Read_Result :=
        Sys.Read_File_Capped (Path, 2 * 1024 * 1024);
   begin
      if Rd.Kind = Sys.Read_Ok then
         return U (Rd.Content);
      end if;
      return "";
   end Read_File;

   function File_Mode (Path : String) return Integer is
      Stt : Csys.Stat_T;
   begin
      if Csys.C_Lstat (IC.To_C (Path), Stt) /= 0 then
         return -1;
      end if;
      return Integer (Stt.Mode and 8#777#);
   end File_Mode;

   procedure Rm_Quiet (Path : String) is
   begin
      begin
         Ada.Directories.Delete_Tree (Path);
      exception
         when others => null;
      end;
   end Rm_Quiet;

   --  with_lock ops record into these
   Got_1   : Natural := 0;
   Got_2   : Natural := 0;
   Panic_Op_Got : Boolean := False;

   procedure Op_Set_1 is
   begin
      Got_1 := 7;
   end Op_Set_1;

   procedure Op_Panic is
   begin
      Panic_Op_Got := True;
      raise Constraint_Error;
   end Op_Panic;

   procedure Op_Set_2 is
   begin
      Got_2 := 9;
   end Op_Set_2;

begin
   PP ("start=store");

   declare
      S : constant St.Store_T := St.At_Root (Root);
   begin
      St.Ensure (S);
      PP ("s.ensure=ok");
      PP ("s.mode.etc=" & Dec (Interfaces.Unsigned_64
             (File_Mode (Root & "/etc/omnid"))));
      PP ("s.mode.var=" & Dec (Interfaces.Unsigned_64
             (File_Mode (Root & "/var/omnid"))));
      PP ("s.mode.artifacts=" & Dec (Interfaces.Unsigned_64
             (File_Mode (Root & "/var/omnid/artifacts"))));
      PP ("s.mode.secrets=" & Dec (Interfaces.Unsigned_64
             (File_Mode (Root & "/var/omnid/secrets"))));

      --  fresh reads
      if St.Read_Candidate (S).Kind = Sys.Read_Absent then
         PP ("s.read.candidate.fresh=absent");
      else
         PP ("s.read.candidate.fresh=other");
      end if;
      if St.Read_Committed (S).Kind = Sys.Read_Absent then
         PP ("s.read.committed.fresh=absent");
      else
         PP ("s.read.committed.fresh=other");
      end if;
      if St.Migrate (S) then
         PP ("s.migrate.fresh=yes");
      else
         PP ("s.migrate.fresh=no");
      end if;

      --  committed write/read/publish
      PP ("s.write.committed="
          & B (St.Write_Committed (S, "blob0").Ok));
      declare
         Rd : constant Sys.Read_Result := St.Read_Committed (S);
      begin
         if Rd.Kind = Sys.Read_Ok then
            PP ("s.read.committed=ok," & U (Rd.Content));
         else
            PP ("s.read.committed=err");
         end if;
      end;
      PP ("s.publish=" & B (St.Publish (S, "blob0").Ok));
      PP ("s.mode.committed=" & Dec (Interfaces.Unsigned_64
            (File_Mode (Root & "/var/omnid/committed.conf"))));
      if St.Migrate (S) then
         PP ("s.migrate.after=yes");
      else
         PP ("s.migrate.after=no");
      end if;

      --  candidate
      PP ("s.write.candidate="
          & B (St.Write_Candidate (S, "cand text").Ok));
      declare
         Rd : constant Sys.Read_Result := St.Read_Candidate (S);
      begin
         if Rd.Kind = Sys.Read_Ok then
            PP ("s.read.candidate=ok," & U (Rd.Content));
         else
            PP ("s.read.candidate=err");
         end if;
      end;

      --  history roundtrip
      PP ("s.next_seq.fresh=" & Dec (St.Next_Seq (S)));
      declare
         E : constant St.Hist_Entry_T :=
           (Seq => 1, Ts => 1, Txn_Id => +"deadbeef",
            Comment => +"test", File => +"1.conf",
            Sha256 => +"x");
      begin
         PP ("s.append.hist1="
             & B (St.Append_History (S, E, "blob1").Ok));
      end;
      PP ("s.next_seq.after=" & Dec (St.Next_Seq (S)));
      declare
         H : constant St.Hist_Result := St.History (S);
      begin
         if H.Ok then
            PP ("s.hist.len=" & Dec (Interfaces.Unsigned_64
                  (Natural (H.Entries.Length))));
         else
            PP ("s.hist.len=err");
         end if;
      end;
      declare
         Rd : constant Sys.Read_Result :=
           St.History_Blob (S, "1.conf");
      begin
         if Rd.Kind = Sys.Read_Ok then
            PP ("s.hist.blob=ok," & U (Rd.Content));
         else
            PP ("s.hist.blob=err");
         end if;
      end;
      --  the RAW index bytes: the on-disk format compatibility
      PP ("s.index.bytes=" & Read_File
          (Root & "/var/omnid/history/index.json"));

      --  escaping round: a control char, non-ASCII and a quote in
      --  the comment (exercises the JSON escapes both ways)
      declare
         E : constant St.Hist_Entry_T :=
           (Seq => 2, Ts => 2, Txn_Id => +"beef02",
            Comment => +("c" & ASCII.SOH & "é" & '"' & "x"),
            File => +"2.conf", Sha256 => +"y");
      begin
         PP ("s.append.hist2="
             & B (St.Append_History (S, E, "blob2").Ok));
      end;
      PP ("s.index2.bytes=" & Read_File
          (Root & "/var/omnid/history/index.json"));
      declare
         H : constant St.Hist_Result := St.History (S);
      begin
         if H.Ok and then H.Entries.Length = 2 then
            declare
               E2 : constant St.Hist_Entry_T :=
                 H.Entries.Element (2);
            begin
               PP ("s.hist.comment2=ok,"
                   & U (E2.Comment));
            end;
         else
            PP ("s.hist.comment2=err");
         end if;
      end;

      --  the traversal fence (v1.0.2)
      if St.History_Blob (S, "../../etc/omnid/evil.toml").Kind
        = Sys.Read_Bad_Path
      then
         PP ("s.blob.trav1=err");
      else
         PP ("s.blob.trav1=other");
      end if;
      if St.History_Blob (S, "/etc/master.passwd").Kind
        = Sys.Read_Bad_Path
      then
         PP ("s.blob.trav2=err");
      else
         PP ("s.blob.trav2=other");
      end if;
      if St.History_Blob (S, "..").Kind = Sys.Read_Bad_Path then
         PP ("s.blob.trav3=err");
      else
         PP ("s.blob.trav3=other");
      end if;
      --  ...and poisoning the whole index at parse time
      Write_File_Raw
        (Root & "/var/omnid/history/index.json",
         "[{""seq"":2,""ts"":1,""txn_id"":""t2"",""comment"":""evil"","
         & """file"":""../../evil"",""sha256"":""x""}]");
      declare
         H : constant St.Hist_Result := St.History (S);
      begin
         PP ("s.hist.poisoned=" & B (H.Ok));
      end;
      PP ("s.next_seq.poisoned=" & Dec (St.Next_Seq (S)));
      --  append over a poisoned index (unwrap_or_default)
      declare
         E : constant St.Hist_Entry_T :=
           (Seq => 1, Ts => 1, Txn_Id => +"t3",
            Comment => +"fresh", File => +"3.conf",
            Sha256 => +"z");
      begin
         PP ("s.append.after_poison="
             & B (St.Append_History (S, E, "blob3").Ok));
      end;
      declare
         H : constant St.Hist_Result := St.History (S);
      begin
         if H.Ok then
            PP ("s.hist.after_poison_len=" & Dec
                (Interfaces.Unsigned_64
                   (Natural (H.Entries.Length))));
         else
            PP ("s.hist.after_poison_len=err");
         end if;
      end;

      --  pending roundtrip (v1.0.2: corrupt is LOUD)
      declare
         R : constant St.Pending_Result := St.Read_Pending (S);
      begin
         if R.Ok and then not R.Present then
            PP ("s.pending.fresh=absent");
         else
            PP ("s.pending.fresh=other");
         end if;
      end;
      declare
         P : constant St.Pending_T :=
           (Txn_Id => +"t", Deadline => 99,
            Prev_State_Hash => +"h", Prev_Blob => +"b", Ts => 1);
      begin
         PP ("s.write.pending=" & B (St.Write_Pending (S, P).Ok));
      end;
      PP ("s.pending.bytes=" & Read_File
          (Root & "/var/omnid/pending.json"));
      declare
         R : constant St.Pending_Result := St.Read_Pending (S);
      begin
         if R.Ok and then R.Present then
            PP ("s.pending.read=ok," & Dec (R.P.Deadline)
                & "," & U (R.P.Txn_Id));
         else
            PP ("s.pending.read=err");
         end if;
      end;
      PP ("s.clear.pending=" & B (St.Clear_Pending (S).Ok));
      declare
         R : constant St.Pending_Result := St.Read_Pending (S);
      begin
         if R.Ok and then not R.Present then
            PP ("s.pending.cleared=absent");
         else
            PP ("s.pending.cleared=other");
         end if;
      end;
      Write_File_Raw (Root & "/var/omnid/pending.json", "not json");
      declare
         R : constant St.Pending_Result := St.Read_Pending (S);
      begin
         PP ("s.pending.corrupt=" & B (R.Ok and then not R.Present));
      end;

      --  state roundtrip (with the serde-default universe vecs)
      declare
         R : constant St.State_Result := St.Read_State (S);
      begin
         if R.Ok and then not R.Present then
            PP ("s.state.fresh=absent");
         else
            PP ("s.state.fresh=other");
         end if;
      end;
      declare
         Ifs : Sys.String_Vector;
         Wgs : Sys.String_Vector;
         Sf  : St.State_File_T :=
           (Txn_Id => +"tx1", State_Hash => +"sh1",
            Blob_Sha => +"bs1", Ts => 77,
            Universe_Ifaces => Sys.String_Vectors.Empty_Vector,
            Universe_Prefixes => Sys.String_Vectors.Empty_Vector,
            Universe_Wg => Sys.String_Vectors.Empty_Vector,
            others => <>);
      begin
         Ifs.Append ("lo0");
         Ifs.Append ("wg0");
         Wgs.Append ("wg0");
         Sf.Universe_Ifaces := Ifs;
         Sf.Universe_Wg := Wgs;
         PP ("s.write.state=" & B (St.Write_State (S, Sf).Ok));
      end;
      PP ("s.state.bytes=" & Read_File
          (Root & "/var/omnid/state.json"));
      declare
         R : constant St.State_Result := St.Read_State (S);
      begin
         if R.Ok and then R.Present then
            PP ("s.state.read=ok," & U (R.St.Txn_Id) & ","
                & Dec (Interfaces.Unsigned_64
                  (Natural (R.St.Universe_Ifaces.Length)))
                & "," & Dec (Interfaces.Unsigned_64
                  (Natural (R.St.Universe_Prefixes.Length)))
                & "," & Dec (Interfaces.Unsigned_64
                  (Natural (R.St.Universe_Wg.Length))));
         else
            PP ("s.state.read=err");
         end if;
      end;
      Write_File_Raw (Root & "/var/omnid/state.json", "{oops");
      declare
         R : constant St.State_Result := St.Read_State (S);
      begin
         PP ("s.state.corrupt=" & B (R.Ok and then not R.Present));
      end;

      --  with_lock: the v1.0.1 panic-safety + the v0.13.3 deadline
      declare
         T0 : constant Interfaces.Unsigned_64 := Sys.Now_Ms;
         R  : constant Sys.Op_Status :=
           St.With_Lock (S, Op_Set_1'Access);
      begin
         if R.Ok and then Got_1 = 7
           and then Sys.Now_Ms - T0 < 1_000
         then
            PP ("s.lock.op1=ok,fast");
         elsif R.Ok and then Got_1 = 7 then
            PP ("s.lock.op1=ok,slow");
         else
            PP ("s.lock.op1=err");
         end if;
      end;
      begin
         if St.With_Lock (S, Op_Panic'Access).Ok then
            PP ("s.lock.panic=ok_BAD");
         else
            PP ("s.lock.panic=err");
         end if;
      exception
         when others =>
            PP ("s.lock.panic=LEAKED");
      end;
      declare
         T0 : constant Interfaces.Unsigned_64 := Sys.Now_Ms;
         R  : constant Sys.Op_Status :=
           St.With_Lock (S, Op_Set_2'Access);
      begin
         --  the regression the pentest test guards: the lock must
         --  be FREE immediately after the panic, not 25s later
         if R.Ok and then Got_2 = 9
           and then Sys.Now_Ms - T0 < 1_000
         then
            PP ("s.lock.op2=ok,fast");
         elsif R.Ok and then Got_2 = 9 then
            PP ("s.lock.op2=ok,slow");
         else
            PP ("s.lock.op2=err");
         end if;
      end;

      --  contention: a forked child holds the lock ~1s; with_lock
      --  must retry through the backoff and acquire, not deadline
      declare
         Pid : constant IC.int := Csys.C_Fork;
      begin
         if Pid = 0 then
            --  child: open, flock, sleep ~1s, exit
            declare
               Fd : constant IC.int :=
                 Csys.C_Open
                   (IC.To_C (Root & "/var/omnid/lock"),
                    Csys.O_Rdwr or Csys.O_Creat, 8#600#);
            begin
               if Fd >= 0 then
                  if Csys.C_Flock (Fd, Csys.Lock_Ex_Nb) = 0
                  then
                     null;
                  end if;
                  delay 1.0;
                  Csys.C_Close (Fd);
               end if;
            end;
            Csys.C_Exit (0);
         else
            delay 0.3;   --  let the child take the lock first
            declare
               T0 : constant Interfaces.Unsigned_64 := Sys.Now_Ms;
               R  : constant Sys.Op_Status :=
                 St.With_Lock (S, Op_Set_2'Access);
               El : constant Interfaces.Unsigned_64 :=
                 Sys.Now_Ms - T0;
               Status : IC.int := 0;
            begin
               if Csys.C_Waitpid (Pid, Status, 0) < 0 then
                  null;
               end if;
               if R.Ok and then El >= 500 and then El < 5_000 then
                  PP ("s.lock.contended=ok,fast");
               elsif R.Ok then
                  PP ("s.lock.contended=ok,other");
               else
                  PP ("s.lock.contended=err");
               end if;
            end;
         end if;
      end;

      --  secret_path (the PROVED core decides the name grammar)
      if St.Secret_Path (S, "key1").Ok then
         PP ("s.secret.valid=ok");
      else
         PP ("s.secret.valid=err");
      end if;
      if St.Secret_Path (S, "../evil").Ok then
         PP ("s.secret.invalid=ok_BAD");
      else
         PP ("s.secret.invalid=err");
      end if;
   end;

   --  the legacy-layout migration (a SECOND store: conf exists,
   --  committed absent)
   declare
      Root2 : constant String := Root & "-legacy";
      S     : constant St.Store_T := St.At_Root (Root2);
   begin
      St.Ensure (S);
      declare
         W : constant Sys.Op_Status :=
           Sys.Atomic_Write (Root2 & "/etc/omnid/omnid.conf",
                             "legacy", 8#600#);
      begin
         if W.Ok then
            null;
         end if;
      end;
      if St.Migrate (S) then
         PP ("s.migrate.legacy=yes");
      else
         PP ("s.migrate.legacy=no");
      end if;
      declare
         Rd : constant Sys.Read_Result := St.Read_Committed (S);
      begin
         if Rd.Kind = Sys.Read_Ok then
            PP ("s.migrate.legacy.blob=ok," & U (Rd.Content));
         else
            PP ("s.migrate.legacy.blob=err");
         end if;
      end;
   end;

   Rm_Quiet (Root);
   Rm_Quiet (Root & "-legacy");
   PP ("end=store");
end W4_Store_Test;
