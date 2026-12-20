--  Omnid.Sys — the W4.1 shell port of src/sys.rs (v1.0.4 bd1694b),
--  function for function.  Plain Ada over the Omnid.Csys bindings:
--  the syscall layer is unproven BY DESIGN (plan-of-record W4 row 1,
--  "pragma Import bindings + assumed contracts; the oracle-pattern
--  from the study" — the runtime check is tests/run_sys.sh on r1,
--  diffing this against the VERBATIM Rust sys.rs).
--
--  Two deliberate divergences from the Rust, both asserted in the
--  differential (the established recorded-liberty pattern):
--    * Sha256_Hex is a wrapper over the PROVED Omnid.Sha256 core
--      (the first in-language W1->W4 integration), so it inherits
--      the core's recorded 1 MiB input bound; just-over is refused
--      where Rust would hash.  (This replaces the sha2 dependency
--      with proved code on the daemon's live path.)
--    * Now_Ms returns Unsigned_64, not u128 (Ada has no u128 in
--      Interfaces; ms since epoch fits 64 bits for ~584 Myr).
--  Everything else mirrors the Rust semantics exactly, including the
--  error KINDS (error text rendering is shell territory and is not
--  compared byte-for-byte).
with Interfaces;
with Interfaces.C;
with Ada.Containers.Indefinite_Vectors;
with Ada.Containers.Indefinite_Ordered_Maps;
with Omnid.Boundary.Directory_Entries;
with Ada.Strings.Unbounded;

package Omnid.Sys is

   package US renames Ada.Strings.Unbounded;
   package String_Vectors is new Ada.Containers.Indefinite_Vectors
     (Positive, String);
   subtype String_Vector is String_Vectors.Vector;
   use type Interfaces.Unsigned_64;
   package Name_Size_Maps is new Ada.Containers.Indefinite_Ordered_Maps
     (Key_Type => String, Element_Type => Interfaces.Unsigned_64);
   subtype Directory_Rule is Omnid.Boundary.Directory_Entries.Rule;
   type Directory_Result is record
      Ok : Boolean := False;
      Err : US.Unbounded_String;
      Entries : Name_Size_Maps.Map;
   end record;
   function List_Managed (Directory : String; Rule : Directory_Rule) return Directory_Result;
   function Ensure_Managed_Directory (Directory : String) return Boolean;
   function Managed_Size (Path : String) return Interfaces.C.long;

   use type Interfaces.Unsigned_64;
   use type Interfaces.C.int;

   PFCTL             : constant String := "/sbin/pfctl";
   SYSCTL            : constant String := "/sbin/sysctl";
   WG                : constant String := "/usr/local/bin/wg";
   PRIV_STAGE_DIR    : constant String := "/var/omnid-priv";
   IKED_ARTIFACT     : constant String := "/var/omnid/artifacts/iked.conf";
   IKED_VALIDATE_TMP : constant String :=
     "/var/omnid-priv/iked-validate.conf";

   --  mirrors Omnid.Sha256.Max_Hash_Input (the recorded bound)
   Max_Hash_Input : constant := 2**20;

   --  Per-domain regular-file allocation bounds. Large state/artifact
   --  values retain compatibility with existing deployments; config and
   --  secrets use their established wire/input bounds.
   Config_Read_Cap   : constant := Max_Hash_Input;
   Secret_Read_Cap   : constant := 4096;
   State_Read_Cap    : constant := 16 * 1024 * 1024;
   History_Read_Cap  : constant := 16 * 1024 * 1024;
   Artifact_Read_Cap : constant := 16 * 1024 * 1024;
   Event_Read_Cap    : constant := 2 * Max_Hash_Input + 64 * 1024; -- rotation plus one admitted record
   Resolver_Read_Cap : constant := 64 * 1024;

   ----------------------------------------------------------------
   --  time (sys.rs:13 now, :20 now_ms)
   ----------------------------------------------------------------
   function Now return Interfaces.Unsigned_64;       --  secs, 0 on err
   function Now_Ms return Interfaces.Unsigned_64;     --  msecs, 0 on err
   function Monotonic_Ms return Interfaces.Unsigned_64;  --  deadlines

   ----------------------------------------------------------------
   --  process exec (sys.rs:28 run)
   ----------------------------------------------------------------
   type Run_Result (Ok : Boolean := False) is record
      case Ok is
         when True =>
            Code   : Integer;   --  WIFEXITED ? exit code : -1
            Stdout : US.Unbounded_String;   --  lossy UTF-8 (Rust
            Stderr : US.Unbounded_String;   --  from_utf8_lossy)
         when False =>
            Err    : US.Unbounded_String;   --  exec failure text
      end case;
   end record;

   function Run (Cmd : String; Args : String_Vector) return Run_Result;
   function Run_With_Limits
     (Cmd : String; Args : String_Vector;
      Timeout_Ms, Output_Cap : Interfaces.Unsigned_64;
      Require_Utf8 : Boolean := False) return Run_Result;

   ----------------------------------------------------------------
   --  hashing (sys.rs:41 sha256_hex) — PROVED core underneath
   ----------------------------------------------------------------
   type Hash_Result (Ok : Boolean := False) is record
      case Ok is
         when True =>
            Hex : String (1 .. 64);
         when False =>
            null;   --  Data'Length > Max_Hash_Input (recorded bound)
      end case;
   end record;

   function Sha256_Hex (Data : String) return Hash_Result;

   ----------------------------------------------------------------
   --  capped line reads over a buffered connection (sys.rs:57
   --  read_line_capped; the internal buffer is the BufRead analog —
   --  a two-lines-at-once read must return the lines in order)
   ----------------------------------------------------------------
   type Conn_State is limited private;

   procedure Conn_Open (C : in out Conn_State; Fd : Interfaces.C.int);

   type Line_Kind is (Line_Ok, Line_Too_Long, Line_Io_Err);
   type Line_Result is record
      Kind : Line_Kind;
      Line : US.Unbounded_String;   --  LF included when present
   end record;

   function Read_Line_Capped
     (C   : in out Conn_State;
      Cap : Interfaces.Unsigned_64) return Line_Result;

   ----------------------------------------------------------------
   --  sockets (sys.rs:75 set_socket_timeouts, :98 peer_is_root)
   ----------------------------------------------------------------
   procedure Set_Socket_Timeouts
     (Fd   : Interfaces.C.int;
      Secs : Interfaces.Unsigned_64);
   function Peer_Is_Root (Fd : Interfaces.C.int) return Boolean;

   ----------------------------------------------------------------
   --  capped file reads (sys.rs:156 read_file_capped, :181
   --  read_regfile, :222 read_file_or_default)
   ----------------------------------------------------------------
   type Read_Kind is
     (Read_Ok,          --  content valid UTF-8
      Read_Absent,      --  ENOENT / unknown sysctl (Ok(None))
      Read_Open_Err,
      Read_Too_Big,     --  file exceeds the cap
      Read_Not_Utf8,
      Read_Not_Regular, --  planted FIFO/socket/dir refused
      Read_Io_Err,
      Read_Bad_Path,    --  interior NUL (Rust: CString/bad path err)
      Read_Exec_Err,    --  sysctl: the exec itself failed
      Read_Bad_Exit);   --  sysctl: nonzero exit with empty stderr

   type Read_Result is record
      Kind    : Read_Kind := Read_Ok;
      Content : US.Unbounded_String := US.Null_Unbounded_String;
   end record;

   function Read_File_Capped
     (Path : String;
      Cap  : Interfaces.Unsigned_64) return Read_Result;

   function Read_Regfile (Path : String) return Read_Result;
   function Read_Regfile_Capped
     (Path : String; Cap : Interfaces.Unsigned_64) return Read_Result;

   --  Watch descriptors are nonblocking, no-follow, regular files; the
   --  same opened object is retained for kqueue vnode monitoring.
   function Open_Watched_File (Path : String) return Interfaces.C.int;

   --  Privileged source-file read: anchored openat traversal rejects
   --  symlink components, then fstat on the opened inode enforces
   --  regular/single-link and a hard byte cap. Root_Secret additionally
   --  requires uid 0 and mode 0600.
   function Read_Privileged_Capped
     (Path : String; Cap : Interfaces.Unsigned_64;
      Root_Secret : Boolean) return Read_Result;

   -- Legacy differential-fixture compatibility only; forbidden in ada/src.
   -- Absent returns empty. Any other read failure raises instead of defaulting.
   function Read_File_Or_Default (Path : String) return US.Unbounded_String;


   --  UTF-8 validation shared with CLI secret stdin (read_to_string
   --  and String::from_utf8 semantics); does not normalize the bytes.
   function Valid_Utf8 (S : String) return Boolean;

   ----------------------------------------------------------------
   --  atomic durable writes (sys.rs:236 sweep_tmpnew, :270
   --  atomic_write) — audit H3 + v0.9.1 L-1/L-2 classes
   ----------------------------------------------------------------
   procedure Sweep_Tmpnew (Dir : String);

   type Op_Status is record
      Ok  : Boolean;
      Err : US.Unbounded_String;   --  diagnostics; text not compared
   end record;

   function Cleanup_Managed (Directory : String; Wireguard_Only : Boolean := False) return Op_Status;
   function Rename_Managed (From_Path, To_Path : String) return Op_Status;
   function Append_Managed (Path, Content : String) return Op_Status;
   function Atomic_Write
     (Path    : String;
      Content : String;
      Mode    : Interfaces.C.unsigned) return Op_Status;

   --  Unlink and fsync the containing directory before reporting a
   --  durable state transition.  ENOENT is success; all other errors
   --  remain loud so confirmation/cleanup cannot silently disarm itself.
   function Unlink_Durable (Path : String) return Op_Status;

   type Stage_Result is record
      Ok   : Boolean := False;
      Path : US.Unbounded_String;
      Err  : US.Unbounded_String;
   end record;

   --  Stage a validated source file in a root-owned 0700 directory. The
   --  _At form supports isolated fixtures; production uses PRIV_STAGE_DIR.
   function Stage_Privileged_At
     (Path, Stage_Dir, Leaf : String;
      Cap : Interfaces.Unsigned_64) return Stage_Result;
   --  Stage supplied immutable BGP bytes; no child-selected source pathname.
   function Stage_Bgpd_Bytes (Content : String; Stage_Dir : String := PRIV_STAGE_DIR) return Stage_Result;
   function Stage_Privileged
     (Path, Leaf : String; Cap : Interfaces.Unsigned_64) return Stage_Result;

   ----------------------------------------------------------------
   --  syslog (sys.rs:335, the OpenBSD branch)
   ----------------------------------------------------------------
   procedure Syslog (Level : Integer; Msg : String);

   ----------------------------------------------------------------
   --  sysctl via exec of sysctl(8) (sys.rs:394/:410 — the
   --  verified-on-8.0 semantics: unknown names exit 0 with the
   --  error text on stderr, so existence is judged from stderr)
   ----------------------------------------------------------------
   function Sysctl_Get (Name : String) return Read_Result;
   function Sysctl_Set (Name, Value : String) return Op_Status;

   ----------------------------------------------------------------
   --  resolv.conf (sys.rs:427/:436 — parent-side in-place write)
   ----------------------------------------------------------------
   function Read_All_Utf8_Capped
     (Path : String; Cap : Interfaces.Unsigned_64) return Read_Result;
   function Resolv_Read return Read_Result;
   function Resolv_Write (Content : String) return Op_Status;

   ----------------------------------------------------------------
   --  iked artifacts (sys.rs:471-546 — PARENT-owned, root:wheel
   --  0600, check_secrecy; non-regular files refused)
   ----------------------------------------------------------------
   function Iked_Validate_Write (Content : String) return Op_Status;
   function Iked_Artifact_Write (Content : String) return Op_Status;
   function Iked_Artifact_Read return Read_Result;

   ----------------------------------------------------------------
   --  hardening (sys.rs:553 harden_child, :615 harden_parent)
   ----------------------------------------------------------------
   function Harden_Child return Op_Status;
   function Harden_Parent return Op_Status;

private

   --  BufReader's default 8 KiB internal buffer
   Conn_Buffer_Size : constant := 8192;

   type Conn_State is limited record
      Fd    : Interfaces.C.int := -1;
      Buf   : String (1 .. Conn_Buffer_Size);
      Start : Natural := 1;   --  next unread byte in Buf
      Valid : Natural := 0;   --  last valid byte in Buf
   end record;

end Omnid.Sys;