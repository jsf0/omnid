--  Omnid.Csys — the W4.1 thin C binding layer (Tier-2 shell pattern:
--  plain Ada, assumed contracts, unproven BY DESIGN per the plan-of-
--  record; the runtime check is the r1 differential vs the verbatim
--  Rust sys.rs, tests/run_sys.sh).
--
--  Every constant and record layout below was PROBE-EXTRACTED from
--  r1's own headers (OpenBSD 8.0 / amd64, cc-compiled probe, and
--  cross-checked against the 8.0 source tree sys/sys/stat.h) — none
--  are guessed.  Where a layout could drift, a compile-time size
--  check pins it.
--
--  Bindings mirror the libc calls sys.rs makes (directly or via
--  std/libc): open/read/write/close/fsync/fchmod/fstat/lstat/stat,
--  rename/unlink/mkfifo, pipe/fork/dup2/execv/waitpid/_exit,
--  fcntl(F_SETFD), socketpair/getsockopt/setsockopt/getpeereid,
--  syslog family, pledge/unveil, time/clock_gettime, __errno.
with Interfaces.C;
with System;

package Omnid.Csys is
   use type Interfaces.C.short;   --  unary minus: EVFILT_VNODE (-4)

   package IC renames Interfaces.C;

   ----------------------------------------------------------------
   --  fcntl.h (probe-verified — values copied as HEX exactly as the
   --  r1 C probe printed them: an earlier octal transcription
   --  (8#200# = 128 for 0x200 O_CREAT!) silently turned every
   --  create-open into a plain open and the differential read it
   --  as ENOENT.  The flags are a SUBTYPE of the base modular type
   --  so or/and work (Interfaces.C.int is signed — Ada's logical
   --  operators do not exist for it).
   ----------------------------------------------------------------
   subtype Open_Flags_T is Interfaces.Unsigned_32;

   O_Rdonly    : constant Open_Flags_T := 0;
   O_Wronly    : constant Open_Flags_T := 1;
   O_Rdwr      : constant Open_Flags_T := 2;
   O_Creat     : constant Open_Flags_T := 16#200#;   --  0x0200
   O_Excl      : constant Open_Flags_T := 16#800#;    --  0x0800
   O_Trunc     : constant Open_Flags_T := 16#400#;    --  0x0400
   O_Nonblock  : constant Open_Flags_T := 16#4#;     --  0x0004
   O_Nofollow  : constant Open_Flags_T := 16#100#;   --  0x0100
   O_Append    : constant Open_Flags_T := 16#8#;     --  0x0008

   F_Setfd     : constant IC.int := 2;
   Fd_Cloexec  : constant IC.int := 1;

   --  sys/file.h (probe-verified)
   Lock_Sh    : constant IC.int := 1;
   Lock_Ex    : constant IC.int := 2;
   Lock_Nb    : constant IC.int := 4;
   Lock_Un    : constant IC.int := 8;
   Lock_Ex_Nb : constant IC.int := 6;   --  LOCK_EX | LOCK_NB

   --  errno values used for control flow (sys/sys/errno.h; the
   --  flock-retry value probe-verified live on r1)
   E_Noent     : constant IC.int := 2;
   E_Exist     : constant IC.int := 17;
   E_Again     : constant IC.int := 35;   --  EWOULDBLOCK on OpenBSD

   ----------------------------------------------------------------
   --  sys/socket.h (probe-verified)
   ----------------------------------------------------------------
   Sol_Socket  : constant IC.int := 16#FFFF#;
   So_Rcvtimeo : constant IC.int := 16#1006#;
   So_Sndtimeo : constant IC.int := 16#1005#;
   Af_Unix     : constant IC.int := 1;
   Sock_Stream : constant IC.int := 1;
   Sock_Stream_Cloexec : constant IC.int := 16#8001#;  --  probe: |0x8000

   Sigpipe : constant IC.int := 13;
   Sigkill : constant IC.int := 9;
   Sigterm : constant IC.int := 15;
   Wnohang : constant IC.int := 1;

   ----------------------------------------------------------------
   --  sys/stat.h (probe-verified: st_mode FIRST — the OpenBSD layout)
   ----------------------------------------------------------------
   S_Ifmt      : constant IC.unsigned := 8#170000#;
   S_Ifreg     : constant IC.unsigned := 8#100000#;
   S_Ifdir     : constant IC.unsigned := 8#40000#;

   ----------------------------------------------------------------
   --  sys/socket.h + sys/un.h (probe-verified: sa_len is byte 0,
   --  sa_family is byte 1 — the OpenBSD sockaddr LAYOUT — and
   --  sun_path at offset 2; AF_UNIX=1, SOCK_STREAM=1.  NOTE from
   --  uipc_usrreq.c:1596: sa_len must EQUAL the bind length, or
   --  the kernel returns EINVAL)
   ----------------------------------------------------------------
   Af_Unix2    : constant IC.int := 1;
   Sock_Dgram2 : constant IC.int := 2;

   type Sockaddr_Un_T is record
      Len    : IC.unsigned_char;     --  sa_len (byte 0)
      Family : IC.unsigned_char;     --  sa_family (byte 1)
      Path   : String (1 .. 104);    --  sun_path (offset 2)
   end record;
   for Sockaddr_Un_T use record
      Len    at 0 range 0 .. 7;
      Family at 1 range 0 .. 7;
      Path   at 2 range 0 .. 831;
   end record;

   ----------------------------------------------------------------
   --  sys/syslog.h (probe-verified)
   ----------------------------------------------------------------
   Log_Pid     : constant IC.int := 16#1#;
   Log_Daemon  : constant IC.int := 16#18#;
   Log_Crit    : constant IC.int := 2;
   Log_Err     : constant IC.int := 3;
   Log_Warning : constant IC.int := 4;
   Log_Notice  : constant IC.int := 5;
   Log_Info    : constant IC.int := 6;

   ----------------------------------------------------------------
   --  misc
   ----------------------------------------------------------------
   Clock_Realtime : constant IC.int := 0;
   Clock_Monotonic : constant IC.int := 3;  --  OpenBSD sys/_time.h

   type Pollfd_T is record
      Fd      : IC.int;
      Events  : IC.short;
      Revents : IC.short;
   end record;
   for Pollfd_T use record
      Fd      at 0 range 0 .. 31;
      Events  at 4 range 0 .. 15;
      Revents at 6 range 0 .. 15;
   end record;
   pragma Compile_Time_Error (Pollfd_T'Size /= 64, "pollfd layout drift");
   Poll_In : constant IC.short := 1;

   ----------------------------------------------------------------
   --  C layouts (OpenBSD/amd64, probe-verified offsets)
   ----------------------------------------------------------------
   --  struct timespec { time_t tv_sec; long tv_nsec; } — 16 bytes
   type Timespec_T is record
      Sec  : IC.long;
      Nsec : IC.long;
   end record;
   for Timespec_T use record
      Sec  at 0 range 0 .. 63;
      Nsec at 8 range 0 .. 63;
   end record;
   pragma Compile_Time_Error (Timespec_T'Size /= 128,
                              "struct timespec layout drift");

   --  struct timeval { time_t tv_sec; suseconds_t tv_usec; } — 16 bytes
   type Timeval_T is record
      Sec  : IC.long;
      Usec : IC.long;
   end record;
   for Timeval_T use record
      Sec  at 0 range 0 .. 63;
      Usec at 8 range 0 .. 63;
   end record;
   pragma Compile_Time_Error (Timeval_T'Size /= 128,
                              "struct timeval layout drift");

   --  struct stat (OpenBSD 8.0 amd64: sizeof 128, st_mode at 0,
   --  st_uid at 20, st_size at 80 — probe + sys/sys/stat.h verified)
   type Stat_T is record
      Mode    : IC.unsigned;             --  mode_t        u32
      Dev     : IC.int;                  --  dev_t         i32
      Ino     : IC.unsigned_long_long;   --  ino_t         u64
      Nlink   : IC.unsigned;             --  nlink_t       u32
      Uid     : IC.unsigned;             --  uid_t         u32
      Gid     : IC.unsigned;             --  gid_t         u32
      Rdev    : IC.int;                  --  dev_t         i32
      Atim    : Timespec_T;
      Mtim    : Timespec_T;
      Ctim    : Timespec_T;
      Size    : IC.long;                 --  off_t         i64
      Blocks  : IC.long;                 --  blkcnt_t      i64
      Blksize : IC.int;                  --  blksize_t     i32
      S_Flags : IC.unsigned;              --  u_int32_t
      Gen     : IC.unsigned;              --  u_int32_t
      Birth   : Timespec_T;
   end record;
   for Stat_T use record
      Mode    at 0   range 0 .. 31;
      Dev     at 4   range 0 .. 31;
      Ino     at 8   range 0 .. 63;
      Nlink   at 16  range 0 .. 31;
      Uid     at 20  range 0 .. 31;
      Gid     at 24  range 0 .. 31;
      Rdev    at 28  range 0 .. 31;
      Atim    at 32  range 0 .. 127;
      Mtim    at 48  range 0 .. 127;
      Ctim    at 64  range 0 .. 127;
      Size    at 80  range 0 .. 63;
      Blocks  at 88  range 0 .. 63;
      Blksize at 96  range 0 .. 31;
      S_Flags at 100 range 0 .. 31;
      Gen     at 104 range 0 .. 31;
      Birth   at 112 range 0 .. 127;
   end record;
   pragma Compile_Time_Error (Stat_T'Size /= 1024,
                              "struct stat layout drift (want 128 bytes)");

   --  struct passwd (r1 daemon_abi_probe: sizeof 0x48, uid@0x10,
   --  gid@0x14).  Only uid/gid are consumed; all fields are laid out so
   --  the imported pointer has the target's real representation.
   type Passwd_T is record
      Name    : System.Address;
      Secret  : System.Address;
      Uid     : IC.unsigned;
      Gid     : IC.unsigned;
      Change  : IC.long;
      Class   : System.Address;
      Gecos   : System.Address;
      Dir     : System.Address;
      Shell   : System.Address;
      Expire  : IC.long;
   end record;
   for Passwd_T use record
      Name    at 0  range 0 .. 63;
      Secret  at 8  range 0 .. 63;
      Uid     at 16 range 0 .. 31;
      Gid     at 20 range 0 .. 31;
      Change  at 24 range 0 .. 63;
      Class   at 32 range 0 .. 63;
      Gecos   at 40 range 0 .. 63;
      Dir     at 48 range 0 .. 63;
      Shell   at 56 range 0 .. 63;
      Expire  at 64 range 0 .. 63;
   end record;
   pragma Compile_Time_Error (Passwd_T'Size /= 576,
                              "struct passwd layout drift");

   type Signal_Handler is access procedure (Sig : IC.int)
     with Convention => C;

   type Fd_Pair_T is array (Natural range 0 .. 1) of aliased IC.int;
   for Fd_Pair_T'Component_Size use 32;
   pragma Compile_Time_Error (Fd_Pair_T'Size /= 64,
                              "fd pair layout drift");

   ----------------------------------------------------------------
   --  libc bindings (thin; assumed contracts)
   ----------------------------------------------------------------
   function C_Time (T : System.Address) return IC.long
   with Import, Convention => C, External_Name => "time";

   function C_Clock_Gettime (Clk : IC.int; Tp : out Timespec_T)
     return IC.int
   with Import, Convention => C, External_Name => "clock_gettime";

   function C_Errno return not null access IC.int
   with Import, Convention => C, External_Name => "__errno";

   function C_Open
     (Path  : IC.char_array;
      Flags : Open_Flags_T;
      Mode  : IC.int) return IC.int
   with Import, Convention => C, External_Name => "open";

   function C_Openat
     (Dir_Fd : IC.int; Path : IC.char_array;
      Flags : Open_Flags_T; Mode : IC.int) return IC.int
   with Import, Convention => C, External_Name => "openat";

   function C_Read
     (Fd    : IC.int;
      Buf   : System.Address;
      Nbyte : IC.size_t) return IC.long
   with Import, Convention => C, External_Name => "read";

   function C_Poll
     (Fds : System.Address; Count : IC.int; Timeout_Ms : IC.int) return IC.int
   with Import, Convention => C, External_Name => "poll";

   function C_Write
     (Fd    : IC.int;
      Buf   : System.Address;
      Nbyte : IC.size_t) return IC.long
   with Import, Convention => C, External_Name => "write";

   procedure C_Close (Fd : IC.int)
   with Import, Convention => C, External_Name => "close";

   procedure C_Closefrom (Low_Fd : IC.int)
   with Import, Convention => C, External_Name => "closefrom";

   function C_Renameat (Old_Fd : IC.int; Old_Path : IC.char_array;
     New_Fd : IC.int; New_Path : IC.char_array) return IC.int
   with Import, Convention => C, External_Name => "renameat";
   function C_Unlinkat (Dir_Fd : IC.int; Path : IC.char_array; Flags : IC.int) return IC.int
   with Import, Convention => C, External_Name => "unlinkat";
   function C_Mkdirat (Dir_Fd : IC.int; Path : IC.char_array; Mode : IC.int) return IC.int
   with Import, Convention => C, External_Name => "mkdirat";
   function C_Getdents (Fd : IC.int; Buf : System.Address; Nbyte : IC.size_t) return IC.long
   with Import, Convention => C, External_Name => "getdents";
   function C_Lseek (Fd : IC.int; Offset : IC.long; Whence : IC.int) return IC.long
   with Import, Convention => C, External_Name => "lseek";
   function C_Geteuid return IC.unsigned
   with Import, Convention => C, External_Name => "geteuid";
   function C_Fsync (Fd : IC.int) return IC.int
   with Import, Convention => C, External_Name => "fsync";

   function C_Fchmod (Fd : IC.int; Mode : IC.int) return IC.int
   with Import, Convention => C, External_Name => "fchmod";

   function C_Chmod (Path : IC.char_array; Mode : IC.int) return IC.int
   with Import, Convention => C, External_Name => "chmod";

   function C_Flock (Fd : IC.int; Operation : IC.int) return IC.int
   with Import, Convention => C, External_Name => "flock";

   function C_Fstat (Fd : IC.int; Buf : out Stat_T) return IC.int
   with Import, Convention => C, External_Name => "fstat";

   function C_Ftruncate (Fd : IC.int; Length : IC.long) return IC.int
   with Import, Convention => C, External_Name => "ftruncate";

   function C_Lstat (Path : IC.char_array; Buf : out Stat_T)
     return IC.int
   with Import, Convention => C, External_Name => "lstat";

   function C_Stat (Path : IC.char_array; Buf : out Stat_T)
     return IC.int
   with Import, Convention => C, External_Name => "stat";

   function C_Rename (Old_Path, New_Path : IC.char_array)
     return IC.int
   with Import, Convention => C, External_Name => "rename";

   procedure C_Unlink (Path : IC.char_array)
   with Import, Convention => C, External_Name => "unlink";

   function C_Unlink_Rc (Path : IC.char_array) return IC.int
   with Import, Convention => C, External_Name => "unlink";

   procedure C_Mkfifo (Path : IC.char_array; Mode : IC.int)
   with Import, Convention => C, External_Name => "mkfifo";

   procedure C_Mkdir (Path : IC.char_array; Mode : IC.int)
   with Import, Convention => C, External_Name => "mkdir";

   function C_Getpid return IC.int
   with Import, Convention => C, External_Name => "getpid";

   function C_Getpwnam (Name : IC.char_array) return access Passwd_T
   with Import, Convention => C, External_Name => "getpwnam";

   function C_Setgroups (Count : IC.int; Groups : System.Address)
     return IC.int
   with Import, Convention => C, External_Name => "setgroups";

   function C_Setgid (Gid : IC.unsigned) return IC.int
   with Import, Convention => C, External_Name => "setgid";

   function C_Setuid (Uid : IC.unsigned) return IC.int
   with Import, Convention => C, External_Name => "setuid";

   function C_Setpgid (Pid, Pgid : IC.int) return IC.int
   with Import, Convention => C, External_Name => "setpgid";

   function C_Umask (Mode : IC.int) return IC.int
   with Import, Convention => C, External_Name => "umask";

   function C_Kill (Pid, Sig : IC.int) return IC.int
   with Import, Convention => C, External_Name => "kill";

   function C_Signal
     (Sig : IC.int; Handler : Signal_Handler) return System.Address
   with Import, Convention => C, External_Name => "signal";

   function C_Pipe (Fds : out Fd_Pair_T) return IC.int
   with Import, Convention => C, External_Name => "pipe";

   function C_Fork return IC.int
   with Import, Convention => C, External_Name => "fork";

   function C_Dup2 (Old_Fd, New_Fd : IC.int) return IC.int
   with Import, Convention => C, External_Name => "dup2";

   function C_Execv (Path : IC.char_array; Argv : System.Address)
     return IC.int
   with Import, Convention => C, External_Name => "execv";

   function C_Waitpid
     (Pid     : IC.int;
      Status  : out IC.int;
      Options : IC.int) return IC.int
   with Import, Convention => C, External_Name => "waitpid";

   procedure C_Exit (Code : IC.int)
   with Import, Convention => C, External_Name => "_exit";

   function C_Fcntl (Fd, Cmd, Arg : IC.int) return IC.int
   with Import, Convention => C, External_Name => "fcntl";

   function C_Socketpair
     (Domain, Typ, Proto : IC.int;
      Fds                 : out Fd_Pair_T) return IC.int
   with Import, Convention => C, External_Name => "socketpair";

   function C_Setsockopt
     (Fd         : IC.int;
      Level, Opt : IC.int;
      Val        : System.Address;
      Len        : IC.unsigned) return IC.int
   with Import, Convention => C, External_Name => "setsockopt";

   function C_Getsockopt
     (Fd         : IC.int;
      Level, Opt : IC.int;
      Val        : System.Address;
      Len        : not null access IC.unsigned) return IC.int
   with Import, Convention => C, External_Name => "getsockopt";

   function C_Getpeereid
     (Fd  : IC.int;
      Uid : out IC.unsigned;
      Gid : out IC.unsigned) return IC.int
   with Import, Convention => C, External_Name => "getpeereid";

   function C_Socket (Domain, Typ, Proto : IC.int) return IC.int
   with Import, Convention => C, External_Name => "socket";

   function C_Bind
     (Fd   : IC.int;
      Addr : System.Address;
      Len  : IC.unsigned) return IC.int
   with Import, Convention => C, External_Name => "bind";

   function C_Connect
     (Fd   : IC.int;
      Addr : System.Address;
      Len  : IC.unsigned) return IC.int
   with Import, Convention => C, External_Name => "connect";

   function C_Listen (Fd, Backlog : IC.int) return IC.int
   with Import, Convention => C, External_Name => "listen";

   function C_Accept
     (Fd   : IC.int;
      Addr : System.Address;
      Len  : IC.int) return IC.int
   with Import, Convention => C, External_Name => "accept";

   function C_Symlink (Target, Linkpath : IC.char_array) return IC.int
   with Import, Convention => C, External_Name => "symlink";

   procedure C_Openlog
     (Ident    : IC.char_array;
      Logopt   : IC.int;
      Facility : IC.int)
   with Import, Convention => C, External_Name => "openlog";

   procedure C_Syslog
     (Priority : IC.int; Format : IC.char_array; Message : IC.char_array)
   with Import, Convention => C, External_Name => "syslog";

   procedure C_Closelog
   with Import, Convention => C, External_Name => "closelog";

   --  pledge(2)/unveil(2): two forms each — the string form, and the
   --  address form for the NULL "lock it" call (unveil(NULL,NULL)
   --  freezes the veil; pledge's second arg is always NULL here).
   function C_Unveil
     (Path, Perms : IC.char_array) return IC.int
   with Import, Convention => C, External_Name => "unveil";

   function C_Unveil_Null (Path, Perms : System.Address) return IC.int
   with Import, Convention => C, External_Name => "unveil";

   function C_Pledge
     (Promises : IC.char_array;
      Paths    : System.Address) return IC.int
   with Import, Convention => C, External_Name => "pledge";

   ----------------------------------------------------------------
   --  kqueue (the W4.4 watcher surface; constants probe-extracted
   --  from r1's sys/event.h via the cc-compiled kqprobe, 2026-12-04)
   ----------------------------------------------------------------

   Evfilt_Vnode : constant IC.short := -4;

   Ev_Add      : constant IC.unsigned_short := 16#1#;     --  EV_ADD
   Ev_Clear    : constant IC.unsigned_short := 16#20#;   --  EV_CLEAR
   Ev_Eof      : constant IC.unsigned_short := 16#8000#;
   Ev_Error    : constant IC.unsigned_short := 16#4000#;

   Note_Delete : constant IC.unsigned := 16#1#;
   Note_Write  : constant IC.unsigned := 16#2#;
   Note_Extend : constant IC.unsigned := 16#4#;
   Note_Attrib : constant IC.unsigned := 16#8#;
   Note_Rename : constant IC.unsigned := 16#20#;
   Note_Revoke : constant IC.unsigned := 16#40#;

   --  struct kevent (probe: 32 bytes; ident@0 filter@8 flags@10
   --  fflags@12 data@16 udata@24)
   type Kevent_T is record
      Ident  : IC.size_t;           --  uintptr_t
      Filter : IC.short;             --  int16_t
      Flags  : IC.unsigned_short;   --  uint16_t
      Fflags : IC.unsigned;         --  uint32_t
      Data   : IC.long;              --  intptr_t
      Udata  : System.Address;       --  void *
   end record;
   for Kevent_T use record
      Ident  at 0  range 0 .. 63;
      Filter at 8  range 0 .. 15;
      Flags  at 10 range 0 .. 15;
      Fflags at 12 range 0 .. 31;
      Data   at 16 range 0 .. 63;
      Udata  at 24 range 0 .. 63;
   end record;
   pragma Compile_Time_Error (Kevent_T'Size /= 256,
                              "struct kevent layout drift");

   function C_Kqueue return IC.int
   with Import, Convention => C, External_Name => "kqueue";

   function C_Kevent
     (Kq         : IC.int;
      Changelist : access Kevent_T;
      Nchanges   : IC.int;
      Eventlist  : access Kevent_T;
      Nevents    : IC.int;
      Timeout    : access Timespec_T) return IC.int
   with Import, Convention => C, External_Name => "kevent";

end Omnid.Csys;