--  Omnid.Sys body — the sys.rs transcription.  See the spec header for
--  scope and the two recorded divergences.  Every function cites the
--  sys.rs line it mirrors.
with Ada.Directories;
with Ada.Strings.Fixed;
with Ada.Strings.Unbounded;
with Interfaces;
with Interfaces.C;
with Interfaces.C.Strings;
with System;
with Omnid.Abi;
with Omnid.Abiio;
with Omnid.Csys;
with Omnid.Sha256;

package body Omnid.Sys is

   package IC renames Interfaces.C;
   package ICS renames Interfaces.C.Strings;
   package SF renames Ada.Strings.Fixed;
   package Abi renames Omnid.Abi;
   package Abiio renames Omnid.Abiio;
   package Csys renames Omnid.Csys;

   use type IC.int;
   use type IC.long;
   use type IC.unsigned;
   use type Csys.Open_Flags_T;
   use type Interfaces.Unsigned_32;
   use type IC.unsigned_long_long;
   use type Interfaces.Unsigned_64;

   function "+" (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   ----------------------------------------------------------------
   --  small shared helpers
   ----------------------------------------------------------------

   function Has_Nul (S : String) return Boolean is
   begin
      for I in S'Range loop
         if S (I) = ASCII.NUL then
            return True;
         end if;
      end loop;
      return False;
   end Has_Nul;

   function Replace_Nul (S : String) return String is
      R : String (S'Range) := S;
   begin
      for I in R'Range loop
         if R (I) = ASCII.NUL then
            R (I) := ' ';
         end if;
      end loop;
      return R;
   end Replace_Nul;

   function Trim_Whitespace (S : String) return String is
   begin
      return SF.Trim (S, Ada.Strings.Both);
   end Trim_Whitespace;

   function Strip (S : String) return String is
      --  'Image minus its leading space
   begin
      if S'Length > 0 and then S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end Strip;

   function Dec (N : Integer) return String is
   begin
      return Strip (Integer'Image (N));
   end Dec;

   function Dec (N : Interfaces.Unsigned_64) return String is
   begin
      return Strip (Interfaces.Unsigned_64'Image (N));
   end Dec;

   --  constructor for the error arm of Read_Result (a record
   --  aggregate must supply every component, defaults or not)
   function Err (K : Read_Kind) return Read_Result is
     (Read_Result'(Kind => K, Content => US.Null_Unbounded_String));

   function Strip_Trailing_LF (S : String) return String is
      Last : Natural := S'Last;
   begin
      while Last >= S'First and then S (Last) = ASCII.LF loop
         Last := Last - 1;
      end loop;
      if Last < S'First then
         return "";
      end if;
      return S (S'First .. Last);
   end Strip_Trailing_LF;

   ----------------------------------------------------------------
   --  UTF-8 (Rust String::from_utf8 / from_utf8_lossy semantics:
   --  strict validation — overlongs, surrogates and >U+10FFF refused;
   --  lossy replaces each MAXIMAL SUBPART with one U+FFFD, exactly
   --  the Unicode recommended practice std implements)
   ----------------------------------------------------------------

   --  expected sequence length for a valid start byte (0 = invalid
   --  as a start: 80..BF, C0, C1, F5..FF)
   function Seq_Len (B : Character) return Natural is
   begin
      case Character'Pos (B) is
         when 0 .. 16#7F# => return 1;
         when 16#C2# .. 16#DF# => return 2;
         when 16#E0# .. 16#EF# => return 3;
         when 16#F0# .. 16#F4# => return 4;
         when others => return 0;
      end case;
   end Seq_Len;

   function Is_Cont (B : Character) return Boolean is
   begin
      return Character'Pos (B) in 16#80# .. 16#BF#;
   end Is_Cont;

   --  strict codepoint validation at I; returns length (0 = invalid)
   function Valid_At (S : String; I : Natural) return Natural is
      B0 : constant Character := S (I);
      L  : constant Natural := Seq_Len (B0);
      P0 : constant Natural := Character'Pos (B0);
   begin
      if L = 0 or else I + L - 1 > S'Last then
         return 0;
      end if;
      if L = 1 then
         return 1;
      end if;
      --  continuation bytes must exist; range fences kill overlongs
      --  (C2.., E0+A0.., F0+90..) and surrogates/>(10FFFF (ED+80..9F
      --  only, F4+80..8F only) exactly like Rust's decoder
      case L is
         when 2 =>
            if not Is_Cont (S (I + 1)) then
               return 0;
            end if;
         when 3 =>
            if P0 = 16#E0# and then Character'Pos (S (I + 1)) not in
              16#A0# .. 16#BF#
            then
               return 0;
            elsif P0 = 16#ED# and then Character'Pos (S (I + 1)) not in
              16#80# .. 16#9F#
            then
               return 0;
            elsif P0 not in 16#E0# | 16#ED#
              and then not Is_Cont (S (I + 1))
            then
               return 0;
            end if;
            if not Is_Cont (S (I + 2)) then
               return 0;
            end if;
         when 4 =>
            if P0 = 16#F0# and then Character'Pos (S (I + 1)) not in
              16#90# .. 16#BF#
            then
               return 0;
            elsif P0 = 16#F4# and then Character'Pos (S (I + 1)) not in
              16#80# .. 16#8F#
            then
               return 0;
            elsif P0 not in 16#F0# | 16#F4#
              and then not Is_Cont (S (I + 1))
            then
               return 0;
            end if;
            if not Is_Cont (S (I + 2)) or else not Is_Cont (S (I + 3))
            then
               return 0;
            end if;
         when others =>
            return 0;
      end case;
      return L;
   end Valid_At;

   function Is_Valid_Utf8 (S : String) return Boolean is
      I : Natural := S'First;
      L : Natural;
   begin
      if S'Length = 0 then
         return True;
      end if;
      loop
         exit when I > S'Last;
         L := Valid_At (S, I);
         if L = 0 then
            return False;
         end if;
         I := I + L;
      end loop;
      return True;
   end Is_Valid_Utf8;

   Fffd : constant String :=
     (Character'Val (16#EF#), Character'Val (16#BF#), Character'Val (16#BD#));

   function Utf8_Lossy (S : String) return String is
      --  build into an unbounded then return the image
      Acc : US.Unbounded_String;
      I   : Natural := S'First;
      L   : Natural;
   begin
      while I <= S'Last loop
         L := Valid_At (S, I);
         if L > 0 then
            US.Append (Acc, S (I .. I + L - 1));
            I := I + L;
         else
            --  maximal subpart: the valid start byte plus whatever
            --  prefix of its continuations ARE continuation bytes
            declare
               Sub : Natural := 1;
               Exp : constant Natural := Seq_Len (S (I));
            begin
               if Exp >= 2 then
                  while Sub < Exp
                    and then I + Sub <= S'Last
                    and then Is_Cont (S (I + Sub))
                  loop
                     Sub := Sub + 1;
                  end loop;
               end if;
               US.Append (Acc, Fffd);
               I := I + Sub;
            end;
         end if;
      end loop;
      return US.To_String (Acc);
   end Utf8_Lossy;

   ----------------------------------------------------------------
   --  Now / Now_Ms (sys.rs:13, :20 — unwrap_or(0) on clock errors)
   ----------------------------------------------------------------

   function Now return Interfaces.Unsigned_64 is
      T : constant IC.long := Csys.C_Time (System.Null_Address);
   begin
      if T < 0 then
         return 0;
      end if;
      return Interfaces.Unsigned_64 (T);
   end Now;

   function Now_Ms return Interfaces.Unsigned_64 is
      Ts : Csys.Timespec_T;
   begin
      if Csys.C_Clock_Gettime (Csys.Clock_Realtime, Ts) /= 0 then
         return 0;
      end if;
      if Ts.Sec < 0 then
         return 0;
      end if;
      return Interfaces.Unsigned_64 (Ts.Sec) * 1_000
        + Interfaces.Unsigned_64 (Ts.Nsec / 1_000_000);
   end Now_Ms;

   ----------------------------------------------------------------
   --  Run (sys.rs:28) — the Command::output transcription:
   --  dual pipes, fork, dup2, execv, waitpid; a CLOEXEC sync pipe
   --  signals exec failure (the errno path std takes internally).
   --  NOTE (W4.1): stdout and stderr are drained sequentially, so a
   --  child emitting more than the pipe buffer (64 KiB) on stderr
   --  while the parent blocks on stdout could stall; the daemon's
   --  helper outputs are tiny.  Recorded; switch to poll(2) if a
   --  W4.6 adapter ever needs megabyte captures.
   ----------------------------------------------------------------

   function Monotonic_Ms return Interfaces.Unsigned_64 is
      T : Csys.Timespec_T;
   begin
      if Csys.C_Clock_Gettime (Csys.Clock_Monotonic, T) /= 0 then
         return 0;
      end if;
      return Interfaces.Unsigned_64 (T.Sec) * 1000
        + Interfaces.Unsigned_64 (T.Nsec) / 1_000_000;
   end Monotonic_Ms;

   function Run_With_Limits
     (Cmd : String; Args : String_Vector;
      Timeout_Ms, Output_Cap : Interfaces.Unsigned_64;
      Require_Utf8 : Boolean := False) return Run_Result is
      Out_Fds, Err_Fds, Sync_Fds : Csys.Fd_Pair_T;
      Pid : IC.int;
   begin
      if Has_Nul (Cmd) then
         return Run_Result'(False, +("exec " & Cmd & ": bad path"));
      end if;
      for Ic in 1 .. Natural (Args.Length) loop
         if Has_Nul (Args.Element (Ic)) then
            return Run_Result'
              (False, +("exec " & Cmd & ": invalid argument (NUL)"));
         end if;
      end loop;

      if Csys.C_Pipe (Out_Fds) /= 0 then
         return Run_Result'(False, +("exec " & Cmd & ": pipe failed"));
      end if;
      if Csys.C_Pipe (Err_Fds) /= 0 then
         Csys.C_Close (Out_Fds (0));
         Csys.C_Close (Out_Fds (1));
         return Run_Result'(False, +("exec " & Cmd & ": pipe failed"));
      end if;
      if Csys.C_Pipe (Sync_Fds) /= 0 then
         Csys.C_Close (Out_Fds (0));
         Csys.C_Close (Out_Fds (1));
         Csys.C_Close (Err_Fds (0));
         Csys.C_Close (Err_Fds (1));
         return Run_Result'(False, +("exec " & Cmd & ": pipe failed"));
      end if;

      Pid := Csys.C_Fork;
      if Pid < 0 then
         Csys.C_Close (Out_Fds (0));
         Csys.C_Close (Out_Fds (1));
         Csys.C_Close (Err_Fds (0));
         Csys.C_Close (Err_Fds (1));
         Csys.C_Close (Sync_Fds (0));
         Csys.C_Close (Sync_Fds (1));
         return Run_Result'(False, +("exec " & Cmd & ": fork failed"));
      elsif Pid = 0 then
         --  child: a dedicated process group lets deadline cleanup kill
         --  both the helper and any descendants retaining its pipes.
         if Csys.C_Setpgid (0, 0) /= 0 then
            Csys.C_Exit (126);
         end if;
         --  child: no stdio, just the raw descriptor dance
         Csys.C_Close (Out_Fds (0));
         Csys.C_Close (Err_Fds (0));
         Csys.C_Close (Sync_Fds (0));
         if Csys.C_Dup2 (Out_Fds (1), 1) < 0
           or else Csys.C_Dup2 (Err_Fds (1), 2) < 0
         then
            Csys.C_Exit (127);
         end if;
         --  Match Command::output: only the dup'd stdio descriptors survive
         --  exec.  Retaining the original write ends here lets a daemonized
         --  child hold our Drain open forever even after it redirects stdio.
         Csys.C_Close (Out_Fds (1));
         Csys.C_Close (Err_Fds (1));
         --  the sync write end dies with the exec (CLOEXEC) or
         --  carries one errno byte back if execv fails
         if Csys.C_Fcntl (Sync_Fds (1), Csys.F_Setfd, Csys.Fd_Cloexec)
           /= 0
         then
            Csys.C_Exit (126);
         end if;
         declare
            Argc : constant Natural := 1 + Natural (Args.Length);
            type Ptr_Array is
              array (Natural range 0 .. Argc) of aliased ICS.chars_ptr;
            pragma Convention (C, Ptr_Array);
            Argv   : Ptr_Array := (others => ICS.Null_Ptr);
            Path_C : constant IC.char_array := IC.To_C (Cmd);
            Rc     : IC.int;
            Ebuf   : String (1 .. 1);
         begin
            Argv (0) := ICS.New_String (Cmd);
            for I in 1 .. Natural (Args.Length) loop
               Argv (I) := ICS.New_String (Args.Element (I));
            end loop;
            Rc := Csys.C_Execv (Path_C, Argv (0)'Address);
            Ebuf (1) :=
              Character'Val
                (Interfaces.Unsigned_32 (Csys.C_Errno.all) and 16#FF#);
            if Abiio.Write (Sync_Fds (1), Ebuf, 0) <= 0 then
               null;   --  best effort: the parent reads EOF
            end if;
            Csys.C_Exit (127);
            return Run_Result'(False, +("unreachable"));   --  flow
         end;
      else
         --  Establish the group in the parent too, closing the race where
         --  a deadline fires before the child's own setpgid executes.
         if Csys.C_Setpgid (Pid, Pid) /= 0 then
            null;  -- child may already have exec'd after setting its group
         end if;
         --  parent: poll both streams plus the exec sync channel, cap
         --  output, and reap without ever entering an unbounded wait.
         Csys.C_Close (Out_Fds (1));
         Csys.C_Close (Err_Fds (1));
         Csys.C_Close (Sync_Fds (1));
         declare
            type Poll_Array is array (Natural range 0 .. 2)
              of aliased Csys.Pollfd_T;
            pragma Convention (C, Poll_Array);
            use type IC.short;
            Fds : Poll_Array;
            Open : array (Natural range 0 .. 2) of Boolean := (others => True);
            Buf : String (1 .. 4096);
            N : IC.long;
            Rc, W : IC.int;
            Stdout_B, Stderr_B : US.Unbounded_String;
            Status : IC.int := 0;
            Code : Integer;
            Reaped : Boolean := False;
            Started : constant Interfaces.Unsigned_64 := Monotonic_Ms;
            Failed : US.Unbounded_String;
         begin
            Fds (0).Fd := Out_Fds (0);
            Fds (1).Fd := Err_Fds (0);
            Fds (2).Fd := Sync_Fds (0);
            while not Reaped or else Open (0) or else Open (1) or else Open (2) loop
               if Monotonic_Ms - Started >= Timeout_Ms then
                  Failed := +("exec " & Cmd & ": timed out");
                  exit;
               end if;
               for I in 0 .. 2 loop
                  Fds (I).Events := (if Open (I) then Csys.Poll_In else 0);
                  Fds (I).Revents := 0;
               end loop;
               if Open (0) or else Open (1) or else Open (2) then
                  Rc := Csys.C_Poll (Fds (0)'Address, 3, 100);
               else
                  Rc := 0;
                  delay 0.05;
               end if;
               if Rc < 0 then
                  Failed := +("exec " & Cmd & ": poll failed");
                  exit;
               end if;
               if Rc > 0 then
                  for I in 0 .. 2 loop
                     if Open (I) and then Fds (I).Revents /= 0 then
                        N := Abiio.Read (Fds (I).Fd, Buf, Buf'Length);
                        if N > 0 then
                           if I = 2 then
                              Failed := +("exec " & Cmd & ": errno "
                                & Integer'Image (Character'Pos (Buf (1))));
                              exit;
                           elsif I = 0 then
                              if Interfaces.Unsigned_64 (US.Length (Stdout_B))
                                + Interfaces.Unsigned_64 (N) > Output_Cap
                              then
                                 Failed := +("exec " & Cmd & ": stdout too large");
                                 exit;
                              end if;
                              US.Append (Stdout_B, Buf (1 .. Integer (N)));
                           else
                              if Interfaces.Unsigned_64 (US.Length (Stderr_B))
                                + Interfaces.Unsigned_64 (N) > Output_Cap
                              then
                                 Failed := +("exec " & Cmd & ": stderr too large");
                                 exit;
                              end if;
                              US.Append (Stderr_B, Buf (1 .. Integer (N)));
                           end if;
                        elsif N = 0 then
                           Csys.C_Close (Fds (I).Fd);
                           Open (I) := False;
                        elsif Csys.C_Errno.all /= Csys.E_Again then
                           Failed := +("exec " & Cmd & ": read failed");
                           exit;
                        end if;
                     end if;
                  end loop;
               end if;
               exit when US.Length (Failed) > 0;
               if not Reaped then
                  W := Csys.C_Waitpid (Pid, Status, Csys.Wnohang);
                  if W = Pid then
                     Reaped := True;
                  elsif W < 0 then
                     Failed := +("exec " & Cmd & ": waitpid failed");
                  end if;
               end if;
            end loop;
            for I in 0 .. 2 loop
               if Open (I) then
                  Csys.C_Close (Fds (I).Fd);
               end if;
            end loop;
            if US.Length (Failed) > 0 then
               --  The direct child may already be reaped while a
               --  descendant retains a pipe; always kill the group.
               if Csys.C_Kill (-Pid, Csys.Sigkill) /= 0 then
                  if Csys.C_Kill (Pid, Csys.Sigkill) /= 0 then
                     null;  -- already exited; waitpid below collects it
                  end if;
               end if;
            end if;
            if not Reaped then
               if Csys.C_Waitpid (Pid, Status, 0) < 0 then
                  null;
               end if;
            end if;
            if US.Length (Failed) > 0 then
               return Run_Result'(False, Failed);
            end if;
            if (Interfaces.Unsigned_32 (Status) and 16#7F#) = 0 then
               Code := Integer ((Status / 256) mod 256);
            else
               Code := -1;
            end if;
            if Require_Utf8 then
               if not Is_Valid_Utf8 (US.To_String (Stdout_B)) or else
                 not Is_Valid_Utf8 (US.To_String (Stderr_B)) then
                  return Run_Result'(False, +"helper returned invalid UTF-8");
               end if;
               return Run_Result'(True, Code, Stdout_B, Stderr_B);
            end if;
            return Run_Result'
              (True, Code,
               +Utf8_Lossy (US.To_String (Stdout_B)),
               +Utf8_Lossy (US.To_String (Stderr_B)));
         end;
      end if;
   end Run_With_Limits;

   function Run (Cmd : String; Args : String_Vector) return Run_Result is
   begin
      return Run_With_Limits (Cmd, Args, 30_000, 16 * 2**20);
   end Run;

   ----------------------------------------------------------------
   --  Sha256_Hex (sys.rs:41) — the PROVED core underneath
   ----------------------------------------------------------------

   function Sha256_Hex (Data : String) return Hash_Result is
      H         : Omnid.Sha256.Digest_T := Omnid.Sha256.IV;
      Final     : String (1 .. 128) := (others => ASCII.NUL);
      Offset    : Natural := 0;
      Remaining : Natural := Data'Length;
      Bits      : Interfaces.Unsigned_64;
   begin
      --  Refuse before making any whole-document copy.  In particular,
      --  the admitted one-MiB boundary must not exhaust a worker stack.
      if Data'Length > Max_Hash_Input then
         return Hash_Result'(Ok => False);
      end if;
      while Remaining >= 64 loop
         H := Omnid.Sha256.Compress
           (H, Data (Data'First + Offset .. Data'First + Offset + 63));
         Offset := Offset + 64;
         Remaining := Remaining - 64;
      end loop;
      if Remaining > 0 then
         Final (1 .. Remaining) :=
           Data (Data'First + Offset .. Data'Last);
      end if;
      Final (Remaining + 1) := Character'Val (16#80#);
      declare
         Final_Length : constant Natural :=
           (if Remaining >= 56 then 128 else 64);
      begin
         Bits := Interfaces.Unsigned_64 (Data'Length) * 8;
         for J in 0 .. 7 loop
            Final (Final_Length - 7 + J) :=
              Character'Val
                (Natural (Bits / 2 ** (8 * (7 - J)) mod 256));
         end loop;
         Offset := 1;
         while Offset <= Final_Length loop
            H := Omnid.Sha256.Compress
              (H, Final (Offset .. Offset + 63));
            Offset := Offset + 64;
         end loop;
      end;
      declare
         Text : constant String := Omnid.Sha256.Image_Digest (H);
      begin
         return Hash_Result'(True, Text);
      end;
   end Sha256_Hex;

   ----------------------------------------------------------------
   --  Read_Line_Capped (sys.rs:57) — Take(BufRead, cap) semantics:
   --  the first cap bytes decide (LF at or under the cap = Ok with
   --  the LF included; cap consumed without one = Too_Long and those
   --  cap bytes are consumed, like Take does; EOF before LF and
   --  before the cap = Ok with the partial line)
   ----------------------------------------------------------------

   procedure Conn_Open (C : in out Conn_State; Fd : Interfaces.C.int) is
   begin
      C.Fd    := Fd;
      C.Start := 1;
      C.Valid := 0;
   end Conn_Open;

   function Read_Line_Capped
     (C   : in out Conn_State;
      Cap : Interfaces.Unsigned_64) return Line_Result
   is
      Acc : US.Unbounded_String;
      Consumed : Interfaces.Unsigned_64 := 0;
      N    : IC.long;
   begin
      if C.Fd < 0 then
         return Line_Result'(Line_Io_Err, +"connection not open");
      end if;
      loop
         --  Take is exhausted: cap bytes consumed without a LF
         --  (this also makes Cap = 0 the immediate Err the Rust is)
         if Consumed >= Cap then
            return Line_Result'(Line_Too_Long, Acc);
         end if;
         --  refill the internal buffer when exhausted
         if C.Start > C.Valid then
            N := Abiio.Read (C.Fd, C.Buf, C.Buf'Length);
            if N < 0 then
               return Line_Result'(Line_Io_Err, Acc);
            elsif N = 0 then
               --  EOF: partial line under the cap is Ok (read_line)
               return Line_Result'(Line_Ok, Acc);
            end if;
            C.Start := 1;
            C.Valid := Integer (N);
         end if;
         --  scan for LF within the cap budget
         for P in C.Start .. C.Valid loop
            if C.Buf (P) = ASCII.LF then
               declare
                  D : constant Interfaces.Unsigned_64 :=
                    Consumed + Interfaces.Unsigned_64 (P - C.Start + 1);
               begin
                  if D <= Cap then
                     US.Append (Acc, C.Buf (C.Start .. P));
                     Consumed  := D;
                     C.Start   := P + 1;
                     return Line_Result'(Line_Ok, Acc);
                  else
                     --  the LF lies beyond the cap: Take cuts first,
                     --  consuming exactly Cap - Consumed bytes
                     declare
                        Take : constant Interfaces.Unsigned_64 :=
                          Cap - Consumed;
                     begin
                        if Take <=
                          Interfaces.Unsigned_64 (C.Valid - C.Start + 1)
                        then
                           C.Start := C.Start + Integer (Take);
                        else
                           C.Start := C.Valid + 1;
                        end if;
                        Consumed := Consumed + Take;
                        return Line_Result'(Line_Too_Long, Acc);
                     end;
                  end if;
               end;
            end if;
         end loop;
         --  no LF in the buffered span
         declare
            Avail : constant Interfaces.Unsigned_64 :=
              Interfaces.Unsigned_64 (C.Valid - C.Start + 1);
         begin
            if Consumed + Avail <= Cap then
               US.Append (Acc, C.Buf (C.Start .. C.Valid));
               Consumed := Consumed + Avail;
               C.Start  := C.Valid + 1;   --  force a refill
            else
               --  the cap lands inside this span
               declare
                  Take : constant Interfaces.Unsigned_64 := Cap - Consumed;
               begin
                  C.Start := C.Start + Integer (Take);
                  Consumed := Cap;
                  return Line_Result'(Line_Too_Long, Acc);
               end;
            end if;
         end;
      end loop;
   end Read_Line_Capped;

   ----------------------------------------------------------------
   --  sockets (sys.rs:75, :98)
   ----------------------------------------------------------------

   procedure Set_Socket_Timeouts
     (Fd   : Interfaces.C.int;
      Secs : Interfaces.Unsigned_64)
   is
      Tv : Csys.Timeval_T;
   begin
      --  sec fits 64-bit; usec = 0 (best-effort, failures ignored)
      Tv.Sec  := IC.long (Secs and 16#7FFF_FFFF_FFFF_FFFF#);
      Tv.Usec := 0;
      --  best-effort: failures ignored (Rust: let _ = setsockopt);
      --  the length is sizeof(struct timeval) = 16, NOT socklen of
      --  an unsigned (the first bug read back garbage timeouts)
      if Csys.C_Setsockopt (Fd, Csys.Sol_Socket, Csys.So_Rcvtimeo,
                            Tv'Address, Csys.Timeval_T'Size / 8) /= 0
      then
         null;
      end if;
      if Csys.C_Setsockopt (Fd, Csys.Sol_Socket, Csys.So_Sndtimeo,
                            Tv'Address, Csys.Timeval_T'Size / 8) /= 0
      then
         null;
      end if;
   end Set_Socket_Timeouts;

   function Peer_Is_Root (Fd : Interfaces.C.int) return Boolean is
      Uid, Gid : IC.unsigned := 0;
   begin
      return Csys.C_Getpeereid (Fd, Uid, Gid) = 0 and then Uid = 0;
   end Peer_Is_Root;

   ----------------------------------------------------------------
   --  capped reads (sys.rs:156, :181, :222)
   ----------------------------------------------------------------

   function Read_File_Capped
     (Path : String;
      Cap  : Interfaces.Unsigned_64) return Read_Result
   is
      Fd      : IC.int := -1;
      Buf     : String (1 .. 4096);
      Acc     : US.Unbounded_String;
      N       : IC.long := 0;
   begin
      if Has_Nul (Path) then
         return Err (Read_Bad_Path);
      end if;
      Fd := Csys.C_Open (IC.To_C (Path), Csys.O_Rdonly, 0);
      if Fd < 0 then
         return Err (Read_Open_Err);
      end if;
      --  Read::take(cap + 1): read at most cap+1 bytes, then refuse
      --  anything over cap (audit v0.9.1 M-1: never allocate beyond
      --  cap+1, refuse even one byte larger).  The Rust take(cap+1)
      --  wraps at Cap = 2**64-1; that pathological cap is refused
      --  here instead (documented recorded simplification — every
      --  real caller passes a small constant).
      if Cap = Interfaces.Unsigned_64'Last then
         Csys.C_Close (Fd);
         return Err (Read_Too_Big);
      end if;
      declare
         Take_Limit : constant Interfaces.Unsigned_64 := Cap + 1;
         Total      : Interfaces.Unsigned_64 := 0;
      begin
         loop
            declare
               Remaining : constant Interfaces.Unsigned_64 :=
                 Interfaces.Unsigned_64'Min (Take_Limit - Total, 4096);
            begin
               exit when Remaining = 0;
               N := Abiio.Read (Fd, Buf, Natural (Remaining));
               exit when N <= 0;
               US.Append (Acc, Buf (1 .. Integer (N)));
               Total := Total + Interfaces.Unsigned_64 (N);
            end;
         end loop;
      end;
      Csys.C_Close (Fd);
      Fd := -1;
      --  N3: an I/O failure is not EOF and must never yield a valid prefix.
      if N < 0 then
         return Err (Read_Io_Err);
      end if;
      declare
         S : constant String := US.To_String (Acc);
      begin
         if Interfaces.Unsigned_64 (S'Length) > Cap then
            return Err (Read_Too_Big);
         elsif not Is_Valid_Utf8 (S) then
            return Err (Read_Not_Utf8);
         else
            return Read_Result'(Read_Ok, +S);
         end if;
      end;
   exception
      when others =>
         if Fd >= 0 then
            Csys.C_Close (Fd);
         end if;
         raise;
   end Read_File_Capped;

   Default_Regfile_Cap : constant Interfaces.Unsigned_64 := 16 * 1024 * 1024;

   function Read_Regfile_Capped
     (Path : String; Cap : Interfaces.Unsigned_64) return Read_Result
   is
      Fd    : IC.int := -1;
      St    : Csys.Stat_T;
      Buf   : String (1 .. 4096);
      Acc   : US.Unbounded_String;
      Total : Interfaces.Unsigned_64 := 0;
      N     : IC.long;
   begin
      --  O_NONBLOCK defeats planted-FIFO blocking. fstat checks the type
      --  and metadata size; the live byte total closes a growth race.
      if Has_Nul (Path) then
         return Err (Read_Bad_Path);
      end if;
      Fd := Csys.C_Open (IC.To_C (Path),
                         Csys.O_Rdonly or Csys.O_Nonblock, 0);
      if Fd < 0 then
         if Csys.C_Errno.all = Csys.E_Noent then
            return Err (Read_Absent);
         end if;
         return Err (Read_Open_Err);
      end if;
      if Csys.C_Fstat (Fd, St) /= 0 then
         Csys.C_Close (Fd);
         return Err (Read_Io_Err);
      end if;
      if (St.Mode and Csys.S_Ifmt) /= Csys.S_Ifreg then
         Csys.C_Close (Fd);
         return Err (Read_Not_Regular);
      end if;
      if not Abi.File_Size_Ok (Interfaces.Integer_64 (St.Size), Cap) then
         Csys.C_Close (Fd);
         return Err (Read_Too_Big);
      end if;
      loop
         N := Abiio.Read (Fd, Buf, Buf'Length);
         exit when N <= 0;
         declare
            Next : constant Abi.Total_Result :=
              Abi.Add_Within_Cap
                (Total, Interfaces.Unsigned_64 (N), Cap);
         begin
            if not Next.Ok then
               Csys.C_Close (Fd);
               return Err (Read_Too_Big);
            end if;
            US.Append (Acc, Buf (1 .. Integer (N)));
            Total := Next.Total;
         end;
      end loop;
      Csys.C_Close (Fd);
      Fd := -1;
      if N < 0 then
         return Err (Read_Io_Err);
      end if;
      --  N4: EOF before (or beyond) the validated metadata size is a
      --  changed/short snapshot, never a successful partial state read.
      if Total /= Interfaces.Unsigned_64 (St.Size) then
         return Err (Read_Io_Err);
      end if;
      declare
         S : constant String := US.To_String (Acc);
      begin
         if not Is_Valid_Utf8 (S) then
            return Err (Read_Not_Utf8);
         else
            return Read_Result'(Read_Ok, +S);
         end if;
      end;
   exception
      when others =>
         if Fd >= 0 then
            Csys.C_Close (Fd);
         end if;
         raise;
   end Read_Regfile_Capped;

   function Read_Regfile (Path : String) return Read_Result is
   begin
      return Read_Regfile_Capped (Path, Default_Regfile_Cap);
   end Read_Regfile;

   function Split_Path
     (Path : String;
      Dir  : out US.Unbounded_String;
      Name : out US.Unbounded_String) return Boolean;

   --  Open a path by walking each component from /.  Directory symlinks
   --  are rejected and the opened parent descriptor anchors the final
   --  file operation even if a child subsequently renames directories.
   function Openat_Path
     (Path : String; Flags : Csys.Open_Flags_T; Mode : IC.int) return IC.int
   is
      Dir, Name, Anchor : US.Unbounded_String;
      Current, Next, Result : IC.int;
      St : Csys.Stat_T;
      Start, Anchor_Length : Natural;
      Var_Omnid : constant String := "/var/omnid";
   begin
      if Path'Length < 2 or else Path (Path'First) /= '/'
        or else not Split_Path (Path, Dir, Name)
        or else US.Length (Name) = 0
      then
         return -1;
      end if;
      --  The hardened parent explicitly unveils /var/omnid and
      --  /var/omnid-priv, not /.  Start at the matching trusted anchor
      --  instead of attempting an always-denied open of /.  Every
      --  descendant component is still opened and fstat-validated with
      --  openat, so parent-symlink and rename races remain fail-closed.
      if Path'Length > PRIV_STAGE_DIR'Length
        and then Path
          (Path'First .. Path'First + PRIV_STAGE_DIR'Length) =
            PRIV_STAGE_DIR & "/"
      then
         Anchor := +PRIV_STAGE_DIR;
         Anchor_Length := PRIV_STAGE_DIR'Length;
      elsif Path'Length > Var_Omnid'Length
        and then Path (Path'First .. Path'First + Var_Omnid'Length) =
          Var_Omnid & "/"
      then
         Anchor := +Var_Omnid;
         Anchor_Length := Var_Omnid'Length;
      else
         Anchor := +"/";
         Anchor_Length := 0;
      end if;
      Current := Csys.C_Open
        (IC.To_C (US.To_String (Anchor)), Csys.O_Rdonly or Csys.O_Nofollow, 0);
      if Current < 0 then
         return -1;
      end if;
      Start := US.To_String (Dir)'First + Anchor_Length;
      while Start <= US.To_String (Dir)'Last loop
         while Start <= US.To_String (Dir)'Last
           and then US.To_String (Dir) (Start) = '/'
         loop
            Start := Start + 1;
         end loop;
         exit when Start > US.To_String (Dir)'Last;
         declare
            D : constant String := US.To_String (Dir);
            Last : Natural := Start;
         begin
            while Last <= D'Last and then D (Last) /= '/' loop
               Last := Last + 1;
            end loop;
            declare
               Component : constant String := D (Start .. Last - 1);
            begin
               if Component = "." or else Component = ".." then
                  Csys.C_Close (Current);
                  return -1;
               end if;
               Next := Csys.C_Openat
                 (Current, IC.To_C (Component),
                  Csys.O_Rdonly or Csys.O_Nofollow, 0);
               if Next < 0 then
                  Csys.C_Close (Current);
                  return -1;
               end if;
               if Csys.C_Fstat (Next, St) /= 0
                 or else (St.Mode and Csys.S_Ifmt) /= Csys.S_Ifdir
               then
                  Csys.C_Close (Next);
                  Csys.C_Close (Current);
                  return -1;
               end if;
               Csys.C_Close (Current);
               Current := Next;
            end;
            Start := Last + 1;
         end;
      end loop;
      Result := Csys.C_Openat
        (Current, IC.To_C (US.To_String (Name)), Flags, Mode);
      Csys.C_Close (Current);
      return Result;
   end Openat_Path;

   function Read_Privileged_Capped
     (Path : String; Cap : Interfaces.Unsigned_64;
      Root_Secret : Boolean) return Read_Result
   is
      Fd    : IC.int;
      St    : Csys.Stat_T;
      Buf   : String (1 .. 4096);
      Acc   : US.Unbounded_String;
      Total : Interfaces.Unsigned_64 := 0;
      N     : IC.long;
   begin
      if Has_Nul (Path) then
         return Err (Read_Bad_Path);
      end if;
      Fd := Openat_Path
        (Path, Csys.O_Rdonly or Csys.O_Nonblock or Csys.O_Nofollow, 0);
      if Fd < 0 then
         if Csys.C_Errno.all = Csys.E_Noent then
            return Err (Read_Absent);
         end if;
         return Err (Read_Open_Err);
      end if;
      if Csys.C_Fstat (Fd, St) /= 0 then
         Csys.C_Close (Fd);
         return Err (Read_Io_Err);
      end if;
      if (St.Mode and Csys.S_Ifmt) /= Csys.S_Ifreg
        or else St.Nlink /= 1
        or else (Root_Secret
          and then (St.Uid /= 0
            or else (St.Mode and 8#1777#) /= 8#600#))
      then
         Csys.C_Close (Fd);
         return Err (Read_Not_Regular);
      end if;
      if not Abi.File_Size_Ok (Interfaces.Integer_64 (St.Size), Cap) then
         Csys.C_Close (Fd);
         return Err (Read_Too_Big);
      end if;
      loop
         N := Abiio.Read (Fd, Buf, Buf'Length);
         exit when N <= 0;
         declare
            Next : constant Abi.Total_Result :=
              Abi.Add_Within_Cap
                (Total, Interfaces.Unsigned_64 (N), Cap);
         begin
            if not Next.Ok then
               Csys.C_Close (Fd);
               return Err (Read_Too_Big);
            end if;
            Total := Next.Total;
            US.Append (Acc, Buf (1 .. Integer (N)));
         end;
      end loop;
      Csys.C_Close (Fd);
      if N < 0 then
         return Err (Read_Io_Err);
      end if;
      if Total /= Interfaces.Unsigned_64 (St.Size) then
         return Err (Read_Io_Err);
      end if;
      declare
         S : constant String := US.To_String (Acc);
      begin
         if not Is_Valid_Utf8 (S) then
            return Err (Read_Not_Utf8);
         end if;
         return Read_Result'(Read_Ok, +S);
      end;
   end Read_Privileged_Capped;

   function Read_File_Or_Default (Path : String)
     return US.Unbounded_String
   is
      R : constant Read_Result :=
        Read_Regfile_Capped (Path, Config_Read_Cap);
   begin
      --  .ok().flatten().unwrap_or_default(): any Err reads as ""
      if R.Kind = Read_Ok then
         return R.Content;
      end if;
      return US.Null_Unbounded_String;
   end Read_File_Or_Default;

   function Valid_Utf8 (S : String) return Boolean is
   begin
      return Is_Valid_Utf8 (S);
   end Valid_Utf8;

   ----------------------------------------------------------------
   --  atomic writes (sys.rs:230, :236, :270, :304, :311)
   ----------------------------------------------------------------

   --  One genuinely atomic fetch-add per PROCESS.  Individual atomic
   --  reads/writes would still permit two tasks to receive the same slot.
   protected Tmpnew_Lock is
      procedure Next (Slot : out Interfaces.Unsigned_64);
   private
      Counter : Interfaces.Unsigned_64 := 0;
   end Tmpnew_Lock;

   protected body Tmpnew_Lock is
      procedure Next (Slot : out Interfaces.Unsigned_64) is
      begin
         Slot := Counter;
         Counter := Counter + 1;
      end Next;
   end Tmpnew_Lock;

   procedure Sweep_Tmpnew (Dir : String) is
      use Ada.Directories;
      Search : Search_Type;
      Ent    : Directory_Entry_Type;
   begin
      begin
         Start_Search (Search, Dir, "");
      exception
         when others =>
            return;   --  read_dir failed: nothing to sweep (if let Ok)
      end;
      while More_Entries (Search) loop
         Get_Next_Entry (Search, Ent);
         if SF.Index (Simple_Name (Ent), ".tmpnew-") /= 0 then
            begin
               Ada.Directories.Delete_File (Full_Name (Ent));
            exception
               when others => null;   --  let _ = remove_file
            end;
         end if;
      end loop;
      End_Search (Search);
   exception
      when others =>
         begin
            End_Search (Search);
         exception
            when others => null;
         end;
   end Sweep_Tmpnew;

   function Write_All (Fd : IC.int; Content : String) return Boolean is
      Done : Natural := 0;
      N    : IC.long;
   begin
      while Done < Content'Length loop
         N := Abiio.Write (Fd, Content, Done);
         if N <= 0 then
            return False;
         end if;
         Done := Done + Integer (N);
      end loop;
      return True;
   end Write_All;

   function Fsync_Dir (Dir : String) return Boolean is
      Fd : IC.int;
   begin
      if Has_Nul (Dir) then
         return False;
      end if;
      Fd := Csys.C_Open (IC.To_C (Dir), Csys.O_Rdonly, 0);
      if Fd < 0 then
         return False;
      end if;
      if Csys.C_Fsync (Fd) /= 0 then
         Csys.C_Close (Fd);
         return False;
      end if;
      Csys.C_Close (Fd);
      return True;
   end Fsync_Dir;

   --  sys.rs:270 — split the path the way file_name()/parent() do:
   --  no slash => dir "" ; trailing slash or "/" => bad path (a
   --  directory); else dir = everything before the last component.
   --  (W4.1 note: runs of "//" are not normalized lexically like
   --  Rust's Path::parent is; they name the same file either way,
   --  and the daemon never passes such paths.)
   function Split_Path
     (Path : String;
      Dir  : out US.Unbounded_String;
      Name : out US.Unbounded_String) return Boolean
   is
      use Ada.Strings;
      use Ada.Strings.Fixed;
      Slash : constant Natural := Index (Path, "/", Going => Backward);
   begin
      if Path'Length = 0 or else (Slash /= 0 and then Slash = Path'Last)
      then
         return False;   --  file_name() = None: "a/", "/" — bad path
      end if;
      if Slash = 0 then
         Dir  := US.Null_Unbounded_String;
         Name := +Path;
      else
         if Slash = Path'First then
            Dir := +"/";   --  "/a" -> "/"
         else
            Dir := +Path (Path'First .. Slash - 1);
         end if;
         Name := +Path (Slash + 1 .. Path'Last);
      end if;
      return True;
   end Split_Path;

   function Unlink_Durable (Path : String) return Op_Status is
      Dir, Name : US.Unbounded_String;
   begin
      if Has_Nul (Path) or else not Split_Path (Path, Dir, Name) then
         return Op_Status'(False, +("bad path " & Path));
      end if;
      if Csys.C_Unlink_Rc (IC.To_C (Path)) = 0 then
         if not Fsync_Dir (US.To_String (Dir)) then
            return Op_Status'
              (False, +("fsync after unlink " & Path & " failed"));
         end if;
         return Op_Status'(True, US.Null_Unbounded_String);
      end if;
      if Csys.C_Errno.all = Csys.E_Noent then
         return Op_Status'(True, US.Null_Unbounded_String);
      end if;
      return Op_Status'
        (False, +("unlink " & Path & ": errno "
                  & Integer'Image (Integer (Csys.C_Errno.all))));
   end Unlink_Durable;

   --  sys.rs:311 — create_new (O_EXCL) with the FINAL mode up front
   --  (audit H3: no create->chmod window), one stale-tmp retry
   --  (unlinked first — a planted file is refused, never truncated),
   --  fsync BEFORE the rename
   function Atomic_Write_Inner
     (Tmp     : String;
      Content : String;
      Mode    : IC.int) return Boolean
   is
      Fd : IC.int;
   begin
      Fd := Csys.C_Open (IC.To_C (Tmp),
                         Csys.O_Wronly or Csys.O_Creat or Csys.O_Excl,
                         Mode);
      if Fd < 0 and then Csys.C_Errno.all = Csys.E_Exist then
         --  stale tmp from a crashed writer; unlink and retry ONCE
         Csys.C_Unlink (IC.To_C (Tmp));
         Fd := Csys.C_Open (IC.To_C (Tmp),
                            Csys.O_Wronly or Csys.O_Creat
                              or Csys.O_Excl,
                            Mode);
      end if;
      if Fd < 0 then
         return False;
      end if;
      if not Write_All (Fd, Content) then
         Csys.C_Close (Fd);
         return False;
      end if;
      if Csys.C_Fsync (Fd) /= 0 then
         Csys.C_Close (Fd);
         return False;
      end if;
      --  the redundant chmod after fsync, exactly like the Rust
      --  order (covers a umask masking the create mode)
      if Csys.C_Fchmod (Fd, Mode) /= 0 then
         Csys.C_Close (Fd);
         return False;
      end if;
      Csys.C_Close (Fd);
      return True;
   end Atomic_Write_Inner;

   function Atomic_Write
     (Path    : String;
      Content : String;
      Mode    : Interfaces.C.unsigned) return Op_Status
   is
      Dir, Name : US.Unbounded_String;
      Pid : constant IC.int := Csys.C_Getpid;
   begin
      if Has_Nul (Path) or else not Split_Path (Path, Dir, Name) then
         return Op_Status'(False, +("bad path " & Path));
      end if;
      --  fetch_add(1, Relaxed): the OLD value names this tmp file,
      --  so the first write is <name>.tmpnew-<pid>-0 like the Rust
      declare
         Slot : Interfaces.Unsigned_64;
      begin
         Tmpnew_Lock.Next (Slot);
         declare
            Dir_S : constant String := US.To_String (Dir);
            Base  : constant String :=
              (if Dir_S = "" then ""
               elsif Dir_S (Dir_S'Last) = '/' then Dir_S
               else Dir_S & "/")
              & US.To_String (Name)
              & ".tmpnew-" & Dec (Integer (Pid)) & "-" & Dec (Slot);
      begin
         --  fsync of "" fails like File::open("") does — a bare
         --  filename fails the SAME way the Rust does (recorded)
         if not Atomic_Write_Inner (Base, Content, IC.int (Mode))
           or else Csys.C_Rename (IC.To_C (Base), IC.To_C (Path)) /= 0
           or else not Fsync_Dir (Dir_S)
         then
            Csys.C_Unlink (IC.To_C (Base));   --  crash leftovers are
            --  covered by sweep_tmpnew at startup
            return Op_Status'
              (False, +("atomic write " & Path & " failed"));
         end if;
            return Op_Status'(True, US.Null_Unbounded_String);
         end;
      end;
   end Atomic_Write;

   function Valid_Leaf (S : String) return Boolean is
   begin
      if S'Length = 0 or else S'Length > 64 then
         return False;
      end if;
      for C of S loop
         if C /= '.' and then C /= '_' and then C /= '-'
           and then C not in '0' .. '9'
           and then C not in 'a' .. 'z'
           and then C not in 'A' .. 'Z'
         then
            return False;
         end if;
      end loop;
      return True;
   end Valid_Leaf;

   function Ensure_Root_Dir (Path : String) return Boolean is
      St : Csys.Stat_T;
   begin
      if Has_Nul (Path) or else Path'Length = 0 then
         return False;
      end if;
      if Csys.C_Lstat (IC.To_C (Path), St) /= 0 then
         Csys.C_Mkdir (IC.To_C (Path), 8#700#);
      end if;
      return Csys.C_Lstat (IC.To_C (Path), St) = 0
        and then (St.Mode and Csys.S_Ifmt) = Csys.S_Ifdir
        and then St.Uid = 0
        and then (St.Mode and 8#1777#) = 8#700#;
   end Ensure_Root_Dir;

   function Stage_Privileged_At
     (Path, Stage_Dir, Leaf : String;
      Cap : Interfaces.Unsigned_64) return Stage_Result
   is
   begin
      if not Valid_Leaf (Leaf) or else not Ensure_Root_Dir (Stage_Dir) then
         return (False, US.Null_Unbounded_String,
                 +"invalid privileged staging directory or leaf");
      end if;
      declare
         R : constant Read_Result :=
           Read_Privileged_Capped (Path, Cap, False);
      begin
         if R.Kind /= Read_Ok then
            return (False, US.Null_Unbounded_String,
                    +"privileged source read failed");
         end if;
         declare
            Target : constant String := Stage_Dir & "/" & Leaf;
            W : constant Op_Status :=
              Atomic_Write (Target, US.To_String (R.Content), 8#600#);
         begin
            if W.Ok then
               return (True, +Target, US.Null_Unbounded_String);
            end if;
            return (False, US.Null_Unbounded_String, W.Err);
         end;
      end;
   end Stage_Privileged_At;

   function Stage_Privileged
     (Path, Leaf : String; Cap : Interfaces.Unsigned_64) return Stage_Result
   is
   begin
      return Stage_Privileged_At (Path, PRIV_STAGE_DIR, Leaf, Cap);
   end Stage_Privileged;

   ----------------------------------------------------------------
   --  Syslog (sys.rs:335 — the OpenBSD branch: openlog/syslog/
   --  closelog per call; NULs in the message become spaces)
   ----------------------------------------------------------------

   protected Syslog_Lock is
      entry Acquire;
      procedure Release;
   private
      Busy : Boolean := False;
   end Syslog_Lock;

   protected body Syslog_Lock is
      entry Acquire when not Busy is
      begin
         Busy := True;
      end Acquire;
      procedure Release is
      begin
         Busy := False;
      end Release;
   end Syslog_Lock;

   procedure Syslog (Level : Integer; Msg : String) is
      Ident  : constant IC.char_array := IC.To_C ("omnid");
      Format : constant IC.char_array := IC.To_C ("%s");
      Mc     : constant IC.char_array := IC.To_C (Replace_Nul (Msg));
   begin
      Syslog_Lock.Acquire;
      begin
         Csys.C_Openlog (Ident, Csys.Log_Pid, Csys.Log_Daemon);
         Csys.C_Syslog (IC.int (Level), Format, Mc);
         Csys.C_Closelog;
      exception
         when others =>
            Syslog_Lock.Release;
            raise;
      end;
      Syslog_Lock.Release;
   end Syslog;

   ----------------------------------------------------------------
   --  sysctl (sys.rs:394/:410 — exec sysctl(8); stderr is the
   --  authority: unknown names exit 0 with error text on stderr)
   ----------------------------------------------------------------

   function Sysctl_Get (Name : String) return Read_Result is
      Args : String_Vector;
      R    : Run_Result;
   begin
      Args.Append ("-n");
      Args.Append (Name);
      R := Run (SYSCTL, Args);
      if not R.Ok then
         return Err (Read_Exec_Err);
      end if;
      if Trim_Whitespace (US.To_String (R.Stderr)) /= "" then
         return Err (Read_Absent);
      end if;
      if R.Code /= 0 then
         return Err (Read_Bad_Exit);
      end if;
      return Read_Result'
        (Read_Ok, +Strip_Trailing_LF (US.To_String (R.Stdout)));
   end Sysctl_Get;

   function Sysctl_Set (Name, Value : String) return Op_Status is
      Args : String_Vector;
      R    : Run_Result;
      Err  : US.Unbounded_String;
   begin
      --  single argv element "name=value": no flag confusion is
      --  even representable (sysctl(8) syntax)
      Args.Append (Name & "=" & Value);
      R := Run (SYSCTL, Args);
      if not R.Ok then
         return Op_Status'(False, +("sysctl exec failed"));
      end if;
      Err := +Trim_Whitespace (US.To_String (R.Stderr));
      if R.Code /= 0 or else US.Length (Err) > 0 then
         if US.Length (Err) > 0 then
            return Op_Status'(False, Err);
         else
            return Op_Status'
              (False,
               +("sysctl " & Name & "=" & Value & ": exit"
                 & Integer'Image (R.Code)));
         end if;
      end if;
      return Op_Status'(True, US.Null_Unbounded_String);
   end Sysctl_Set;

   ----------------------------------------------------------------
   --  resolv.conf (sys.rs:427/:436 — read follows symlinks; the
   --  write is in-place O_TRUNC + fsync, never a rename)
   ----------------------------------------------------------------

   function Read_All_Utf8_Capped
     (Path : String; Cap : Interfaces.Unsigned_64) return Read_Result
   is
      Fd    : IC.int := -1;
      St    : Csys.Stat_T;
      Buf   : String (1 .. 4096);
      Acc   : US.Unbounded_String;
      Total : Interfaces.Unsigned_64 := 0;
      N     : IC.long := 0;
   begin
      if Has_Nul (Path) then
         return Err (Read_Bad_Path);
      end if;
      --  N5: follow resolver symlinks but never wait on a planted FIFO or
      --  consume another non-regular target. fstat validates the opened target.
      Fd := Csys.C_Open
        (IC.To_C (Path), Csys.O_Rdonly or Csys.O_Nonblock, 0);
      if Fd < 0 then
         return Err (Read_Open_Err);
      end if;
      if Csys.C_Fstat (Fd, St) /= 0 then
         Csys.C_Close (Fd);
         return Err (Read_Io_Err);
      end if;
      if (St.Mode and Csys.S_Ifmt) /= Csys.S_Ifreg then
         Csys.C_Close (Fd);
         return Err (Read_Not_Regular);
      end if;
      if not Abi.File_Size_Ok (Interfaces.Integer_64 (St.Size), Cap) then
         Csys.C_Close (Fd);
         return Err (Read_Too_Big);
      end if;
      loop
         N := Abiio.Read (Fd, Buf, Buf'Length);
         exit when N <= 0;
         declare
            Next : constant Abi.Total_Result :=
              Abi.Add_Within_Cap
                (Total, Interfaces.Unsigned_64 (N), Cap);
         begin
            if not Next.Ok then
               Csys.C_Close (Fd);
               return Err (Read_Too_Big);
            end if;
            US.Append (Acc, Buf (1 .. Integer (N)));
            Total := Next.Total;
         end;
      end loop;
      Csys.C_Close (Fd);
      Fd := -1;
      if N < 0 then
         return Err (Read_Io_Err);
      end if;
      --  N4: EOF before (or beyond) the validated metadata size is a
      --  changed/short snapshot, never a successful partial state read.
      if Total /= Interfaces.Unsigned_64 (St.Size) then
         return Err (Read_Io_Err);
      end if;
      declare
         S : constant String := US.To_String (Acc);
      begin
         if not Is_Valid_Utf8 (S) then
            return Err (Read_Not_Utf8);
         else
            return Read_Result'(Read_Ok, +S);
         end if;
      end;
   exception
      when others =>
         if Fd >= 0 then
            Csys.C_Close (Fd);
         end if;
         raise;
   end Read_All_Utf8_Capped;

   function Read_All_Utf8 (Path : String) return Read_Result is
   begin
      return Read_All_Utf8_Capped (Path, Resolver_Read_Cap);
   end Read_All_Utf8;

   function Resolv_Read return Read_Result is
   begin
      return Read_All_Utf8 ("/etc/resolv.conf");
   end Resolv_Read;

   function Resolv_Write (Content : String) return Op_Status is
      Fd : IC.int;
   begin
      --  no create: /etc is deliberately not creatable under the
      --  parent's veil
      Fd := Csys.C_Open (IC.To_C ("/etc/resolv.conf"),
                         Csys.O_Wronly or Csys.O_Trunc, 0);
      if Fd < 0 then
         return Op_Status'
           (False, +("open /etc/resolv.conf: errno "
                     & Integer'Image (Integer (Csys.C_Errno.all))));
      end if;
      if not Write_All (Fd, Content) then
         Csys.C_Close (Fd);
         return Op_Status'(False, +("write /etc/resolv.conf failed"));
      end if;
      if Csys.C_Fsync (Fd) /= 0 then
         Csys.C_Close (Fd);
         return Op_Status'(False, +("fsync /etc/resolv.conf failed"));
      end if;
      Csys.C_Close (Fd);
      return Op_Status'(True, US.Null_Unbounded_String);
   end Resolv_Write;

   ----------------------------------------------------------------
   --  iked artifacts (sys.rs:471-546) — the check_secrecy contract:
   --  the files must stay owned by root and be regular; wrong-owner
   --  or non-regular leftovers are unlinked and recreated (the
   --  create window is microseconds, and unlink is not veil-gated)
   ----------------------------------------------------------------

   function Iked_Root_Write (Path, Content : String) return Boolean is
      St       : Csys.Stat_T;
      Fd       : IC.int;
      Recreate : Boolean;
   begin
      --  Refuse a FIFO before any open-for-write can block waiting for a
      --  reader.  Wrong-owner, non-regular, multiply-linked and wrong-mode
      --  paths are recreated root-owned, as the original Rust parent
      --  did; unlink failure is loud and an EEXIST race is never truncated.
      Recreate :=
        Csys.C_Lstat (IC.To_C (Path), St) = 0
        and then ((St.Mode and Csys.S_Ifmt) /= Csys.S_Ifreg
          or else St.Uid /= 0
          or else St.Nlink /= 1
          or else (St.Mode and 8#1777#) /= 8#600#);
      if Recreate
        and then Csys.C_Unlink_Rc (IC.To_C (Path)) /= 0
        and then Csys.C_Errno.all /= Csys.E_Noent
      then
         return False;
      end if;

      --  O_NONBLOCK closes the lstat/open race too: a path replaced by a
      --  FIFO after the check reaches fstat rejection instead of wedging
      --  the privileged RPC loop.
      Fd := Openat_Path
        (Path, Csys.O_Wronly or Csys.O_Nofollow or Csys.O_Nonblock, 0);
      if Fd < 0 and then Csys.C_Errno.all = Csys.E_Noent then
         Fd := Openat_Path
           (Path,
            Csys.O_Wronly or Csys.O_Creat or Csys.O_Excl
              or Csys.O_Nofollow,
            8#600#);
      end if;
      if Fd < 0 then
         return False;
      end if;
      if Csys.C_Fstat (Fd, St) /= 0
        or else (St.Mode and Csys.S_Ifmt) /= Csys.S_Ifreg
        or else St.Uid /= 0
        or else St.Nlink /= 1
        or else (St.Mode and 8#1777#) /= 8#600#
      then
         Csys.C_Close (Fd);
         return False;
      end if;
      if Csys.C_Ftruncate (Fd, 0) /= 0 then
         Csys.C_Close (Fd);
         return False;
      end if;
      if not Write_All (Fd, Content) or else Csys.C_Fsync (Fd) /= 0 then
         Csys.C_Close (Fd);
         return False;
      end if;
      Csys.C_Close (Fd);
      return True;
   end Iked_Root_Write;

   function Iked_Validate_Write (Content : String) return Op_Status is
   begin
      if Iked_Root_Write (IKED_VALIDATE_TMP, Content) then
         return Op_Status'(True, US.Null_Unbounded_String);
      end if;
      return Op_Status'(False, +("write " & IKED_VALIDATE_TMP));
   end Iked_Validate_Write;

   function Iked_Artifact_Write (Content : String) return Op_Status is
   begin
      if Iked_Root_Write (IKED_ARTIFACT, Content) then
         return Op_Status'(True, US.Null_Unbounded_String);
      end if;
      return Op_Status'(False, +("write " & IKED_ARTIFACT));
   end Iked_Artifact_Write;

   function Iked_Artifact_Read return Read_Result is
   begin
      return Read_Privileged_Capped
        (IKED_ARTIFACT, 64 * 1024, True);
   end Iked_Artifact_Read;

   ----------------------------------------------------------------
   --  hardening (sys.rs:553 harden_child, :615 harden_parent) —
   --  every entry and promise below is transcribed from the Rust,
   --  comments included where the rationale is security-relevant
   ----------------------------------------------------------------

   procedure Unveil_All
     (Paths : String_Vector;
      Perms : String_Vector;
      Ok    : out Boolean)
   is
   begin
      Ok := True;
      for I in 1 .. Natural (Paths.Length) loop
         if Csys.C_Unveil (IC.To_C (Paths.Element (I)),
                           IC.To_C (Perms.Element (I))) /= 0
         then
            Ok := False;
            return;
         end if;
      end loop;
      --  unveil(NULL, NULL): freeze the veil (best-effort; the
      --  Rust ignores the return code too)
      if Csys.C_Unveil_Null
        (System.Null_Address, System.Null_Address) /= 0
      then
         null;
      end if;
   end Unveil_All;

   function Harden_Child return Op_Status is
      Paths : String_Vector;
      Perms : String_Vector;
      Ok    : Boolean;
   begin
      Paths.Append ("/etc/omnid");
      Perms.Append ("rwc");
      Paths.Append ("/var/omnid");
      Perms.Append ("rwc");
      Paths.Append ("/var/unbound/etc");
      Perms.Append ("r");  --  read-back of published non-secret files
      Paths.Append ("/dev/null");
      Perms.Append ("rw");
      Paths.Append ("/dev/log");
      Perms.Append ("rw");
      Unveil_All (Paths, Perms, Ok);
      if not Ok then
         return Op_Status'(False, +"unveil child set failed");
      end if;
      if Csys.C_Pledge
        (IC.To_C ("stdio rpath wpath cpath unix flock fattr"),
         System.Null_Address) /= 0
      then
         return Op_Status'(False, +"pledge failed");
      end if;
      return Op_Status'(True, US.Null_Unbounded_String);
   end Harden_Child;

   function Harden_Parent return Op_Status is
      Paths : String_Vector;
      Perms : String_Vector;
      Ok    : Boolean;
   begin
      Paths.Append ("/sbin/pfctl");
      Perms.Append ("rx");
      Paths.Append ("/sbin/ifconfig");
      Perms.Append ("rx");
      Paths.Append ("/sbin/route");
      Perms.Append ("rx");
      Paths.Append ("/usr/sbin/dhcpd");
      Perms.Append ("rx");
      Paths.Append ("/usr/sbin/unbound");
      Perms.Append ("rx");
      Paths.Append ("/usr/sbin/unbound-checkconf");
      Perms.Append ("rx");
      --  v0.10: bgpd self-manages its privsep; harness-verified
      --  under exactly this set (start, SIGHUP, control socket)
      Paths.Append ("/usr/sbin/bgpd");
      Perms.Append ("rx");
      --  v0.11.1: bgpctl + the control socket (file-level unveil)
      Paths.Append ("/usr/sbin/bgpctl");
      Perms.Append ("rx");
      Paths.Append ("/var/run/bgpd.sock.0");
      Perms.Append ("rw");
      --  v0.12: iked + ikectl + control socket + the parent-owned
      --  artifact and validate files (check_secrecy requires root)
      Paths.Append ("/sbin/iked");
      Perms.Append ("rx");
      Paths.Append ("/usr/sbin/ikectl");
      Perms.Append ("rx");
      Paths.Append ("/var/run/iked.sock");
      Perms.Append ("rw");
      Paths.Append ("/var/omnid/artifacts/iked.conf");
      Perms.Append ("rwc");
      Paths.Append (PRIV_STAGE_DIR);
      Perms.Append ("rwc");
      Paths.Append ("/var/bgpd");
      Perms.Append ("r");
      Paths.Append ("/usr/bin/pgrep");
      Perms.Append ("rx");
      Paths.Append ("/usr/bin/pkill");
      Perms.Append ("rx");
      --  wg(8): secrets via files, never argv
      Paths.Append ("/usr/local/bin/wg");
      Perms.Append ("rx");
      --  helpers read artifacts; the parent never writes them
      Paths.Append ("/var/omnid");
      Perms.Append ("r");
      Paths.Append ("/var/db");
      Perms.Append ("rwc");   --  dhcpd lease database
      Paths.Append ("/var/empty");
      Perms.Append ("r");     --  dhcpd chroot target
      Paths.Append ("/var/unbound");
      Perms.Append ("r");     --  unbound chroot + config symlink dir
      Paths.Append ("/var/unbound/etc");
      Perms.Append ("rwc");   --  publish non-secret external files
      --  v0.10.1: RFC5011 anchor dir must be writable by _unbound
      Paths.Append ("/var/unbound/db");
      Perms.Append ("rwc");
      --  resolv.conf: file-level (name-matched) so resolvd renames
      --  keep working — the whole reason it is managed in place
      Paths.Append ("/etc/resolv.conf");
      Perms.Append ("rwc");
      Paths.Append ("/etc/hosts");
      Perms.Append ("r");
      Paths.Append ("/etc/ssl/cert.pem");
      Perms.Append ("r");     --  unbound DoT CA bundle, pre-chroot
      Paths.Append ("/dev/pf");
      Perms.Append ("rw");
      Paths.Append ("/dev/null");
      Perms.Append ("rw");
      Paths.Append ("/dev/log");
      Perms.Append ("rw");
      Paths.Append ("/usr/lib");
      Perms.Append ("r");
      Paths.Append ("/usr/libexec");
      Perms.Append ("rx");
      Unveil_All (Paths, Perms, Ok);
      if not Ok then
         return Op_Status'(False, +"unveil parent set failed");
      end if;
      --  "unix": the parent's own socketpair on respawn; the exec'd
      --  helpers' children need inet/route; dhcpd needs ps/sendfd/
      --  id/getpw/cpath; unbound-checkconf needs dns; v0.12 adds
      --  wroute (iked's PF_KEY SADB/flow writes — SIGHUP is not
      --  usable with iked, only ikectl)
      if Csys.C_Pledge
        (IC.To_C
           ("stdio rpath wpath cpath exec proc inet route wroute" &
              " unix fattr ps sendfd id getpw dns"),
         System.Null_Address) /= 0
      then
         return Op_Status'(False, +"pledge failed");
      end if;
      return Op_Status'(True, US.Null_Unbounded_String);
   end Harden_Parent;

end Omnid.Sys;
