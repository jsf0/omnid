--  w4_sys_test — the W4.1 differential harness (Ada side).
--  Original parity modes: main / harden-child / harden-parent; targeted
--  regression modes: daemon-fds / iked-root-write.
--  Every line in the original parity modes must be byte-identical to the
--  Rust oracle (ada/tests/sys_oracle) EXCEPT the asserted divergence
--  (sha256.over1m), which run_sys.sh checks per side. Regression modes have
--  explicit per-side assertions in run_sys.sh.
--
--  Fixture discipline: everything lives under /tmp/w4sys-<pid>,
--  the process is unpledged in "main" mode, and the harden modes
--  touch nothing outside /dev (the pledge/unveil probes only OPEN,
--  never write, system files — the pf device is opened rw and
--  closed with no ioctl).
with Ada.Command_Line;
with Ada.Directories;
with Ada.Strings.Fixed;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Interfaces.C;
with Interfaces.C.Strings;
with System;
with Omnid.Csys;
with Omnid.Sys;
with Omnid.Artifact_Read;

procedure W4_Sys_Test is

   package IC  renames Interfaces.C;
   package ICS renames Interfaces.C.Strings;
   package US  renames Ada.Strings.Unbounded;
   package SF  renames Ada.Strings.Fixed;
   package Csys renames Omnid.Csys;
   package Sys renames Omnid.Sys;

   use type IC.int;
   use type IC.long;
   use type IC.unsigned;
   use type Csys.Open_Flags_T;
   use type Interfaces.Unsigned_32;
   use type Omnid.Artifact_Read.Status;
   use type Interfaces.Unsigned_64;
   use type Sys.Read_Kind;
   use type Sys.Line_Kind;

   Mode : constant String :=
     (if Ada.Command_Line.Argument_Count >= 1
      then Ada.Command_Line.Argument (1)
      else "main");

   function Dec (N : Integer) return String is
      S : constant String := Integer'Image (N);
   begin
      if S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end Dec;

   function Hex (S : String) return String is
      D : constant String := "0123456789abcdef";
      R : String (1 .. S'Length * 2);
      B : Natural;
   begin
      for I in S'Range loop
         B := Character'Pos (S (I));
         R (2 * (I - S'First) + 1) := D (B / 16 + 1);
         R (2 * (I - S'First) + 2) := D (B mod 16 + 1);
      end loop;
      return R;
   end Hex;

   function U (S : US.Unbounded_String) return String
     renames US.To_String;

   function Kind_Img (K : Sys.Read_Kind) return String is
   begin
      case K is
         when Sys.Read_Ok         => return "ok";
         when Sys.Read_Absent    => return "absent";
         when Sys.Read_Open_Err  => return "open_err";
         when Sys.Read_Too_Big   => return "too_big";
         when Sys.Read_Not_Utf8  => return "not_utf8";
         when Sys.Read_Not_Regular => return "not_regular";
         when Sys.Read_Io_Err    => return "io_err";
         when Sys.Read_Bad_Path  => return "bad_path";
         when Sys.Read_Exec_Err  => return "exec_err";
         when Sys.Read_Bad_Exit => return "bad_exit";
      end case;
   end Kind_Img;

   procedure P (S : String) renames Ada.Text_IO.Put_Line;

   ----------------------------------------------------------------
   --  raw fixture helpers (harness machinery, not the port)
   ----------------------------------------------------------------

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

   procedure Write_File_Raw (Path, Content : String; Mode : Integer) is
      Fd   : IC.int;
   begin
      Fd := Csys.C_Open
        (IC.To_C (Path),
         Csys.O_Wronly or Csys.O_Creat or Csys.O_Trunc, IC.int (Mode));
      if Fd < 0 then
         return;
      end if;
      W (Fd, Content);
      Csys.C_Close (Fd);
   end Write_File_Raw;

   function Read_Back (Path : String) return String is
      R : constant Sys.Read_Result := Sys.Read_File_Capped (Path, 2**20);
   begin
      if R.Kind = Sys.Read_Ok then
         return U (R.Content);
      end if;
      return "";
   end Read_Back;

   function File_Mode (Path : String) return Integer is
      St : Csys.Stat_T;
   begin
      if Csys.C_Lstat (IC.To_C (Path), St) /= 0 then
         return -1;
      end if;
      return Integer (St.Mode and 8#777#);
   end File_Mode;

   function File_Exists (Path : String) return Boolean is
      St : Csys.Stat_T;
   begin
      return Csys.C_Lstat (IC.To_C (Path), St) = 0;
   end File_Exists;

   function Tmpnew_Count (Dir : String) return Natural is
      use Ada.Directories;
      Search : Search_Type;
      Ent    : Directory_Entry_Type;
      Count  : Natural := 0;
   begin
      begin
         Start_Search (Search, Dir, "");
      exception
         when others => return 0;
      end;
      while More_Entries (Search) loop
         Get_Next_Entry (Search, Ent);
         if SF.Index (Simple_Name (Ent), ".tmpnew-") /= 0 then
            Count := Count + 1;
         end if;
      end loop;
      End_Search (Search);
      return Count;
   exception
      when others => return 0;
   end Tmpnew_Count;

begin
   ----------------------------------------------------------------
   --  main mode
   ----------------------------------------------------------------
   if Mode = "main" then
      P ("start=main");

      --  sha256 (the PROVED core underneath)
      declare
         A : constant Sys.Hash_Result := Sys.Sha256_Hex ("abc");
      begin
         if A.Ok then
            P ("sha256.abc=" & A.Hex);
         else
            P ("sha256.abc=ERR");
         end if;
      end;
      declare
         E : constant Sys.Hash_Result := Sys.Sha256_Hex ("");
      begin
         if E.Ok then
            P ("sha256.empty=" & E.Hex);
         else
            P ("sha256.empty=ERR");
         end if;
      end;
      --  1 MiB (just at the recorded bound) and 1 MiB + 1 (the
      --  asserted divergence)
      declare
         Big  : String (1 .. Sys.Max_Hash_Input) := (others => 'a');
         B    : constant Sys.Hash_Result := Sys.Sha256_Hex (Big);
         Over : String (1 .. Sys.Max_Hash_Input + 1) := (others => 'a');
         O    : constant Sys.Hash_Result := Sys.Sha256_Hex (Over);
      begin
         if B.Ok then
            P ("sha256.million_a=" & B.Hex);
         else
            P ("sha256.million_a=ERR");
         end if;
         if O.Ok then
            P ("sha256.over1m=ok,64");
         else
            P ("sha256.over1m=TOO_BIG");
         end if;
      end;

      --  time sanity
      declare
         T  : constant Interfaces.Unsigned_64 := Sys.Now;
         Ms : constant Interfaces.Unsigned_64 := Sys.Now_Ms;
      begin
         if T > 0 and then T < 4_102_444_800 then
            P ("now.sane=yes");
         else
            P ("now.sane=no");
         end if;
         if Ms > 0 and then Ms >= T * 1_000 then
            P ("now_ms.sane=yes");
         else
            P ("now_ms.sane=no");
         end if;
      end;

      --  Run: sysctl capture (code + stdout, stderr empty)
      declare
         Args : Sys.String_Vector;
         R    : Sys.Run_Result;
      begin
         Args.Append ("-n");
         Args.Append ("kern.osrelease");
         R := Sys.Run ("/sbin/sysctl", Args);
         if R.Ok then
            P ("run.osrelease.code=" & Dec (R.Code));
            declare
               Out_S : constant String := U (R.Stdout);
               Last  : Natural := Out_S'Last;
            begin
               while Last >= Out_S'First
                 and then (Out_S (Last) = ASCII.LF
                             or else Out_S (Last) = ' ')
               loop
                  Last := Last - 1;
               end loop;
               if Last < Out_S'First then
                  P ("run.osrelease.stdout=");
               else
                  P ("run.osrelease.stdout="
                     & Out_S (Out_S'First .. Last));
               end if;
            end;
            if U (R.Stderr) = "" then
               P ("run.osrelease.stderr_empty=yes");
            else
               P ("run.osrelease.stderr_empty=no");
            end if;
         else
            P ("run.osrelease.code=ERR");
         end if;
      end;

      --  Run: missing binary -> exec failure
      declare
         Args : Sys.String_Vector;
         R    : Sys.Run_Result;
      begin
         R := Sys.Run ("/nonexistent/omnid-no-such", Args);
         if R.Ok then
            P ("run.missing=ok");
         else
            P ("run.missing=err");
         end if;
      end;

      --  Run: printf with invalid UTF-8 bytes -> lossy capture
      declare
         Args : Sys.String_Vector;
         R    : Sys.Run_Result;
      begin
         Args.Append ("\377ab\303\310");
         R := Sys.Run ("/usr/bin/printf", Args);
         if R.Ok and then R.Code = 0 then
            P ("run.printf.code=0");
            P ("run.printf.out_hex=" & Hex (U (R.Stdout)));
         else
            P ("run.printf.code=ERR");
         end if;
      end;

      --  fixtures
      declare
         Dir : constant String :=
           "/tmp/w4sys-" & Dec (Integer (Csys.C_Getpid));
      begin
         Csys.C_Mkdir (IC.To_C (Dir), 8#700#);

         --  read_file_capped
         Write_File_Raw (Dir & "/exact", (1 .. 100 => 'x'), 8#600#);
         Write_File_Raw (Dir & "/small", "hi", 8#600#);
         declare
            NB : String (1 .. 2);
         begin
            NB (1) := Character'Val (16#FF#);
            NB (2) := 'x';
            Write_File_Raw (Dir & "/notutf8", NB, 8#600#);
         end;
         declare
            R : constant Sys.Read_Result :=
              Sys.Read_File_Capped (Dir & "/exact", 100);
         begin
            if R.Kind = Sys.Read_Ok then
               P ("readcapped.exact100=ok,"
                  & Dec (U (R.Content)'Length));
            else
               P ("readcapped.exact100=err:" & Kind_Img (R.Kind));
            end if;
         end;
         declare
            R : constant Sys.Read_Result :=
              Sys.Read_File_Capped (Dir & "/exact", 99);
         begin
            if R.Kind = Sys.Read_Ok then
               P ("readcapped.over=ok");
            else
               P ("readcapped.over=err:" & Kind_Img (R.Kind));
            end if;
         end;
         declare
            R : constant Sys.Read_Result :=
              Sys.Read_File_Capped (Dir & "/missing-file", 100);
         begin
            if R.Kind = Sys.Read_Ok then
               P ("readcapped.missing=ok");
            else
               P ("readcapped.missing=err:" & Kind_Img (R.Kind));
            end if;
         end;
         declare
            R : constant Sys.Read_Result :=
              Sys.Read_File_Capped (Dir & "/notutf8", 100);
         begin
            if R.Kind = Sys.Read_Ok then
               P ("readcapped.notutf8=ok");
            else
               P ("readcapped.notutf8=err:" & Kind_Img (R.Kind));
            end if;
         end;
         declare
            R : constant Sys.Read_Result :=
              Sys.Read_File_Capped (Dir & "/small", 64 * 1024);
         begin
            if R.Kind = Sys.Read_Ok then
               P ("readcapped.small=ok,"
                  & Dec (U (R.Content)'Length));
            else
               P ("readcapped.small=err:" & Kind_Img (R.Kind));
            end if;
         end;

         --  read_regfile (the planted-FIFO class, live)
         Csys.C_Mkfifo (IC.To_C (Dir & "/planted.fifo"), 8#600#);
         declare
            R : constant Sys.Read_Result :=
              Sys.Read_Regfile (Dir & "/missing-file");
         begin
            if R.Kind = Sys.Read_Ok then
               P ("regfile.missing=present");
            else
               P ("regfile.missing=" & Kind_Img (R.Kind));
            end if;
         end;
         declare
            R : constant Sys.Read_Result :=
              Sys.Read_Regfile (Dir & "/small");
         begin
            if R.Kind = Sys.Read_Ok then
               P ("regfile.regular=present," & U (R.Content));
            else
               P ("regfile.regular=" & Kind_Img (R.Kind));
            end if;
         end;
         declare
            T0 : constant Interfaces.Unsigned_64 := Sys.Now_Ms;
            R  : Sys.Read_Result;
         begin
            R := Sys.Read_Regfile (Dir & "/planted.fifo");
            if R.Kind = Sys.Read_Not_Regular then
               P ("regfile.fifo=err:not_regular");
            else
               P ("regfile.fifo=err:" & Kind_Img (R.Kind));
            end if;
            if Sys.Now_Ms - T0 < 5_000 then
               P ("regfile.fifo_fast=yes");
            else
               P ("regfile.fifo_fast=no");
            end if;
         end;
         declare
            R : constant Sys.Read_Result := Sys.Read_Regfile (Dir);
         begin
            if R.Kind = Sys.Read_Ok then
               P ("regfile.dir=present");
            else
               P ("regfile.dir=" & Kind_Img (R.Kind));
            end if;
         end;

         --  read_file_or_default
         declare
            D1 : constant Omnid.Artifact_Read.Result :=
              Omnid.Artifact_Read.Read (Dir & "/missing-file");
         begin
            P ("readfile_or_default.missing=ok," & Dec (U (D1.Text)'Length));
         end;
         declare
            D2 : constant Omnid.Artifact_Read.Result :=
              Omnid.Artifact_Read.Read (Dir & "/small");
         begin
            P ("readfile_or_default.regular=ok," & Dec (U (D2.Text)'Length));
         end;
         declare
            D3 : constant Omnid.Artifact_Read.Result :=
              Omnid.Artifact_Read.Read (Dir & "/planted.fifo");
         begin
            if D3.State = Omnid.Artifact_Read.Unreadable then
               P ("readfile_or_default.fifo=err:unreadable");
            else
               P ("readfile_or_default.fifo=ok," & Dec (U (D3.Text)'Length));
            end if;
         end;

         --  atomic_write: slots 0,1 (replace), 2 (mode644),
         --  3 (stale-tmp collision retry)
         declare
            A1 : constant Sys.Op_Status :=
              Sys.Atomic_Write (Dir & "/a.conf", "first", 8#600#);
         begin
            if A1.Ok then
               P ("atomic.first=ok");
            else
               P ("atomic.first=err");
            end if;
         end;
         declare
            A2 : constant Sys.Op_Status :=
              Sys.Atomic_Write (Dir & "/a.conf", "second", 8#600#);
         begin
            if A2.Ok then
               P ("atomic.replace=ok," & Read_Back (Dir & "/a.conf"));
            else
               P ("atomic.replace=err");
            end if;
         end;
         declare
            A3 : constant Sys.Op_Status :=
              Sys.Atomic_Write (Dir & "/c.conf", "m", 8#644#);
         begin
            if A3.Ok then
               P ("atomic.mode644=ok," & Dec (File_Mode (Dir & "/c.conf")));
            else
               P ("atomic.mode644=err");
            end if;
         end;
         --  the stale tmp collides with slot 3 exactly
         Write_File_Raw
           (Dir & "/b.conf.tmpnew-"
              & Dec (Integer (Csys.C_Getpid)) & "-3",
            "junk", 8#600#);
         declare
            A4 : constant Sys.Op_Status :=
              Sys.Atomic_Write (Dir & "/b.conf", "third", 8#600#);
         begin
            if A4.Ok then
               P ("atomic.stale_tmp=ok," & Read_Back (Dir & "/b.conf"));
            else
               P ("atomic.stale_tmp=err");
            end if;
         end;

         --  sweep_tmpnew
         Write_File_Raw (Dir & "/stale.tmpnew-123-4", "x", 8#600#);
         Write_File_Raw (Dir & "/real.key", "k", 8#600#);
         Sys.Sweep_Tmpnew (Dir);
         if not File_Exists (Dir & "/stale.tmpnew-123-4") then
            P ("sweep.stale_gone=yes");
         else
            P ("sweep.stale_gone=no");
         end if;
         if File_Exists (Dir & "/real.key") then
            P ("sweep.real_kept=yes");
         else
            P ("sweep.real_kept=no");
         end if;
         P ("atomic.no_leftovers=" & Dec (Tmpnew_Count (Dir)));

         --  cleanup (mirrors the oracle's `let _ = remove_dir_all`:
         --  every step is best-effort, nothing may raise)
         begin
            Ada.Directories.Delete_File (Dir & "/planted.fifo");
         exception
            when others => null;
         end;
         begin
            Ada.Directories.Delete_File (Dir & "/exact");
         exception
            when others => null;
         end;
         begin
            Ada.Directories.Delete_File (Dir & "/small");
         exception
            when others => null;
         end;
         begin
            Ada.Directories.Delete_File (Dir & "/notutf8");
         exception
            when others => null;
         end;
         begin
            Ada.Directories.Delete_File (Dir & "/a.conf");
         exception
            when others => null;
         end;
         begin
            Ada.Directories.Delete_File (Dir & "/b.conf");
         exception
            when others => null;
         end;
         begin
            Ada.Directories.Delete_File (Dir & "/c.conf");
         exception
            when others => null;
         end;
         begin
            Ada.Directories.Delete_File (Dir & "/real.key");
         exception
            when others => null;
         end;
         begin
            Ada.Directories.Delete_Directory (Dir);
         exception
            when others => null;
         end;
      end;

      --  socketpair: read_line_capped (BufRead semantics)
      declare
         Fds   : Csys.Fd_Pair_T;
         Conn  : Sys.Conn_State;
      begin
         if Csys.C_Socketpair
           (Csys.Af_Unix, Csys.Sock_Stream, 0, Fds) /= 0
         then
            P ("readline.pair1=err:io_err");
         else
            Sys.Conn_Open (Conn, Fds (1));
            W (Fds (0), "hello" & ASCII.LF & "world" & ASCII.LF);
            declare
               L1 : constant Sys.Line_Result :=
                 Sys.Read_Line_Capped (Conn, 100);
               L2 : constant Sys.Line_Result :=
                 Sys.Read_Line_Capped (Conn, 100);
            begin
               if L1.Kind = Sys.Line_Ok then
                  P ("readline.pair1=ok,hex:" & Hex (U (L1.Line)));
               else
                  P ("readline.pair1=err:too_long");
               end if;
               if L2.Kind = Sys.Line_Ok then
                  P ("readline.pair2=ok,hex:" & Hex (U (L2.Line)));
               else
                  P ("readline.pair2=err:too_long");
               end if;
            end;

            --  exact-cap line WITH trailing LF: ok, 100 bytes
            declare
               Ys : constant String (1 .. 99) := (others => 'y');
            begin
               W (Fds (0), Ys & ASCII.LF);
               declare
                  L : constant Sys.Line_Result :=
                    Sys.Read_Line_Capped (Conn, 100);
               begin
                  if L.Kind = Sys.Line_Ok then
                     P ("readline.exact_cap_nl=ok,hex:"
                        & Hex (U (L.Line)));
                  else
                     P ("readline.exact_cap_nl=err:too_long");
                  end if;
               end;
            end;

            --  exactly cap bytes with NO LF: protocol violation
            declare
               Xs : constant String (1 .. 100) := (others => 'x');
            begin
               W (Fds (0), Xs);
               declare
                  L : constant Sys.Line_Result :=
                    Sys.Read_Line_Capped (Conn, 100);
               begin
                  if L.Kind = Sys.Line_Ok then
                     P ("readline.cap_no_nl=ok");
                  else
                     P ("readline.cap_no_nl=err:too_long");
                  end if;
               end;
            end;

            --  line longer than the cap
            declare
               Zs : constant String (1 .. 150) := (others => 'z');
            begin
               W (Fds (0), Zs & ASCII.LF);
               declare
                  L : constant Sys.Line_Result :=
                    Sys.Read_Line_Capped (Conn, 100);
               begin
                  if L.Kind = Sys.Line_Ok then
                     P ("readline.over_cap=ok");
                  else
                     P ("readline.over_cap=err:too_long");
                  end if;
               end;
            end;

            --  EOF mid-line, under the cap: partial line is Ok
            W (Fds (0), "tail");
            Csys.C_Close (Fds (0));
            declare
               L : constant Sys.Line_Result :=
                 Sys.Read_Line_Capped (Conn, 100);
            begin
               if L.Kind = Sys.Line_Ok then
                  P ("readline.eof_partial=ok,hex:" & Hex (U (L.Line)));
               else
                  P ("readline.eof_partial=err:too_long");
               end if;
            end;
            Csys.C_Close (Fds (1));
         end if;
      end;

      --  socketpair: timeouts + peer credentials
      declare
         Fds : Csys.Fd_Pair_T;
      begin
         if Csys.C_Socketpair
           (Csys.Af_Unix, Csys.Sock_Stream, 0, Fds) /= 0
         then
            P ("peer.root=err");
            P ("socktime.rcv=err");
         else
            if Sys.Peer_Is_Root (Fds (1)) then
               P ("peer.root=yes");
            else
               P ("peer.root=no");
            end if;
            Sys.Set_Socket_Timeouts (Fds (1), 3);
            declare
               Tv  : Csys.Timeval_T;
               Len : aliased IC.unsigned := Csys.Timeval_T'Size / 8;
            begin
               if Csys.C_Getsockopt
                 (Fds (1), Csys.Sol_Socket, Csys.So_Rcvtimeo,
                  Tv'Address, Len'Access) = 0
                 and then Tv.Sec = 3
               then
                  P ("socktime.rcv=3");
               else
                  P ("socktime.rcv=other");
               end if;
            end;
            Csys.C_Close (Fds (0));
            Csys.C_Close (Fds (1));
         end if;
      end;

      --  sysctl (safe names only: reads, and a set of an unknown
      --  knob which the kernel refuses — no knob is ever written)
      declare
         R : constant Sys.Read_Result := Sys.Sysctl_Get ("kern.osrelease");
      begin
         if R.Kind = Sys.Read_Ok then
            P ("sysctl.get.osrelease=present," & U (R.Content));
         else
            P ("sysctl.get.osrelease=" & Kind_Img (R.Kind));
         end if;
      end;
      declare
         R : constant Sys.Read_Result :=
           Sys.Sysctl_Get ("omnid.no.such.knob");
      begin
         if R.Kind = Sys.Read_Absent then
            P ("sysctl.get.unknown=absent");
         else
            P ("sysctl.get.unknown=" & Kind_Img (R.Kind));
         end if;
      end;
      declare
         S : constant Sys.Op_Status :=
           Sys.Sysctl_Set ("omnid.no.such.knob", "1");
      begin
         if S.Ok then
            P ("sysctl.set.unknown=ok");
         else
            P ("sysctl.set.unknown=err");
         end if;
      end;

      --  resolv.conf read (hashed via the PROVED core)
      declare
         RR : constant Sys.Read_Result := Sys.Resolv_Read;
      begin
         if RR.Kind = Sys.Read_Ok then
            declare
               H : constant Sys.Hash_Result :=
                 Sys.Sha256_Hex (U (RR.Content));
            begin
               if H.Ok then
                  P ("resolv.read=ok,sha:" & H.Hex);
               else
                  P ("resolv.read=ok,sha:ERR");
               end if;
            end;
         else
            P ("resolv.read=" & Kind_Img (RR.Kind));
         end if;
      end;

      --  syslog: one probe line, then check it landed
      Sys.Syslog (3, "omnid w4-sys-test ADA probe");
      delay 1.0;
      declare
         R : constant Sys.Read_Result :=
           Sys.Read_File_Capped ("/var/log/messages", 10 * 2**20);
      begin
         if R.Kind = Sys.Read_Ok
           and then SF.Index (U (R.Content), "omnid w4-sys-test ADA probe")
             /= 0
         then
            P ("syslog.found=yes");
         else
            P ("syslog.found=no");
         end if;
      end;

      P ("end=main");

   ----------------------------------------------------------------
   --  harden-child mode (pledge/unveil live probes; nothing is
   --  written anywhere — /dev/null absorbs the write probe)
   ----------------------------------------------------------------
   elsif Mode = "harden-child" then
      P ("start=harden-child");
      declare
         H : constant Sys.Op_Status := Sys.Harden_Child;
      begin
         if H.Ok then
            P ("harden.child=ok");
         else
            P ("harden.child=err");
            P ("end=harden-child");
            return;
         end if;
      end;
      --  probe 1: a non-unveiled path must be refused
      declare
         Fd : constant IC.int :=
           Csys.C_Open (IC.To_C ("/etc/master.passwd"),
                        Csys.O_Rdonly, 0);
      begin
         if Fd < 0 then
            P ("probe.master.passwd=open_err");
         else
            Csys.C_Close (Fd);
            P ("probe.master.passwd=OPENED_BAD");
         end if;
      end;
      --  probe 2: /dev/null (unveiled rw) must accept a write
      declare
         Fd : constant IC.int :=
           Csys.C_Open (IC.To_C ("/dev/null"), Csys.O_Wronly, 0);
      begin
         if Fd >= 0 then
            W (Fd, "x");
            Csys.C_Close (Fd);
            P ("probe.devnull.write=ok");
         else
            P ("probe.devnull.write=open_err");
         end if;
      end;
      --  probe 3: exec must be refused (no exec promise)
      declare
         type Ptr_Array is
           array (Natural range 0 .. 1) of aliased ICS.chars_ptr;
         pragma Convention (C, Ptr_Array);
         Argv : Ptr_Array :=
           (0 => ICS.New_String ("/bin/sh"), 1 => ICS.Null_Ptr);
         Rc   : IC.int;
      begin
         Rc := Csys.C_Execv (IC.To_C ("/bin/sh"), Argv (0)'Address);
         if Rc = -1 then
            P ("probe.exec_sh=err");
         else
            P ("probe.exec_sh=EXECED_BAD");
         end if;
      end;
      P ("end=harden-child");

   ----------------------------------------------------------------
   --  harden-parent mode (the live daemon's exact set; /dev/pf is
   --  opened rw and closed with NO ioctl)
   ----------------------------------------------------------------
   elsif Mode = "harden-parent" then
      P ("start=harden-parent");
      declare
         H : constant Sys.Op_Status := Sys.Harden_Parent;
      begin
         if H.Ok then
            P ("harden.parent=ok");
         else
            P ("harden.parent=err");
            P ("end=harden-parent");
            return;
         end if;
      end;
      declare
         Fd : constant IC.int :=
           Csys.C_Open (IC.To_C ("/etc/master.passwd"),
                        Csys.O_Rdonly, 0);
      begin
         if Fd < 0 then
            P ("probe.master.passwd=open_err");
         else
            Csys.C_Close (Fd);
            P ("probe.master.passwd=OPENED_BAD");
         end if;
      end;
      declare
         Fd : constant IC.int :=
           Csys.C_Open (IC.To_C ("/dev/pf"), Csys.O_Rdwr, 0);
      begin
         if Fd >= 0 then
            Csys.C_Close (Fd);
            P ("probe.dev_pf=ok");
         else
            P ("probe.dev_pf=open_err");
         end if;
      end;
      P ("end=harden-parent");

   ----------------------------------------------------------------
   --  daemon-fds: a background child with redirected stdio must not
   --  hold the captured pipes open through the original descriptors.
   ----------------------------------------------------------------
   elsif Mode = "daemon-fds" then
      declare
         Args : Sys.String_Vector;
         T0   : constant Interfaces.Unsigned_64 := Sys.Now_Ms;
         R    : Sys.Run_Result;
      begin
         Args.Append ("-c");
         Args.Append ("sleep 5 >/dev/null 2>&1 &");
         R := Sys.Run ("/bin/sh", Args);
         P ("daemon_fds.ms=" & Interfaces.Unsigned_64'Image (Sys.Now_Ms - T0));
         if R.Ok then
            P ("daemon_fds.code=" & Dec (R.Code));
         else
            P ("daemon_fds.code=ERR");
         end if;
      end;

   ----------------------------------------------------------------
   --  iked-root-write: a stale child-owned validate file must be
   --  replaced, not merely truncated, before root runs iked -n.
   ----------------------------------------------------------------
   elsif Mode = "iked-root-write" then
      declare
         W    : constant Sys.Op_Status :=
           Sys.Iked_Validate_Write ("# W7 owner probe" & ASCII.LF);
         Args : Sys.String_Vector;
         St   : Csys.Stat_T;
         R    : Sys.Run_Result;
      begin
         P ("iked_write.ok=" & (if W.Ok then "yes" else "no"));
         if Csys.C_Lstat (IC.To_C (Sys.IKED_VALIDATE_TMP), St) = 0 then
            P ("iked_write.uid=" & Dec (Integer (St.Uid)));
         else
            P ("iked_write.uid=-1");
         end if;
         Args.Append ("-n");
         Args.Append ("-f");
         Args.Append (Sys.IKED_VALIDATE_TMP);
         R := Sys.Run ("/sbin/iked", Args);
         if R.Ok then
            P ("iked_write.code=" & Dec (R.Code));
         else
            P ("iked_write.code=ERR");
         end if;
      end;

   else
      P ("unknown mode");
   end if;
end W4_Sys_Test;
