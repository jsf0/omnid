--  Omnid.Store — the W4.3 shell port of src/store.rs (v1.0.4): the
--  datastore — canonical committed config, candidate, history,
--  pending commit-confirm state, state file, and the global flock
--  that serializes all mutations.  Plain Ada (Tier-2); the runtime
--  check is tests/run_store.sh on r1 vs the VERBATIM Rust store.rs.
--
--  ON-DISK FORMAT COMPATIBILITY is a hard requirement of this
--  module: pending.json, state.json and history/index.json are
--  serde_json::to_string_pretty documents that the RUNNING Rust
--  daemon reads and writes.  The Ada serializer emits that format
--  byte-for-byte (field order = declaration order, 2-space
--  indent, serde's string escapes) and the parser accepts what
--  serde accepts (unknown fields ignored, duplicate or missing
--  required keys rejected, strict JSON).  The differential prints
--  the RAW serialized bytes from both sides to prove it.
--
--  Proved-core integration: secret_path validates the name through
--  Omnid.Valid.Valid_Secret_Name (the W1(b) proved validator, in
--  language); the v1.0.2 traversal fence and the v1.0.1 panic-safe
--  with_lock are transcribed with their pentest comments.
with Interfaces;
with Ada.Containers.Indefinite_Vectors;
with Ada.Strings.Unbounded;
with Omnid.Sys;

package Omnid.Store is

   package US renames Ada.Strings.Unbounded;
   subtype String_Vector is Omnid.Sys.String_Vector;

   use type Interfaces.Unsigned_64;

   ----------------------------------------------------------------
   --  the on-disk records (store.rs:12-45)
   ----------------------------------------------------------------
   type Hist_Entry_T is record
      Seq     : Interfaces.Unsigned_64 := 0;
      Ts      : Interfaces.Unsigned_64 := 0;
      Txn_Id  : US.Unbounded_String;
      Comment : US.Unbounded_String;
      File    : US.Unbounded_String;
      Sha256  : US.Unbounded_String;
   end record;

   package Hist_Vectors is new Ada.Containers.Indefinite_Vectors
     (Positive, Hist_Entry_T);
   subtype Hist_Vector is Hist_Vectors.Vector;

   type Pending_T is record
      Txn_Id          : US.Unbounded_String;
      Deadline        : Interfaces.Unsigned_64 := 0;
      Prev_State_Hash : US.Unbounded_String;
      Prev_Blob       : US.Unbounded_String;
      Ts              : Interfaces.Unsigned_64 := 0;
   end record;

   type State_File_T is record
      Txn_Id     : US.Unbounded_String;
      State_Hash : US.Unbounded_String;
      Blob_Sha   : US.Unbounded_String;
      Ts         : Interfaces.Unsigned_64 := 0;
      --  the exact universe the state_hash covers (the serde
      --  defaults: a missing array field reads as empty)
      Universe_Ifaces   : String_Vector;
      Universe_Prefixes : String_Vector;
      Universe_Wg       : String_Vector;
   end record;

   ----------------------------------------------------------------
   --  the store layout (store.rs:47-92)
   ----------------------------------------------------------------
   type Store_T is record
      Conf, Candidate, Committed, Hist_Dir, Artifacts,
      Pending_Path, State_Path, Wal, Tmp, Sock, Lock, Secrets
        : US.Unbounded_String;
      Quarantine : US.Unbounded_String;   --  hist_dir.parent/quarantine
   end record;

   function New_Store return Store_T;            --  Store::at("/")
   function At_Root (Root : String) return Store_T;

   --  create the tree + tighten the directory modes (audit v0.9.1
   --  I-4: 0750 for the listing-sensitive dirs, 0700 secrets)
   procedure Ensure (S : Store_T);

   type Path_Result is record
      Ok   : Boolean;
      Path : US.Unbounded_String;   --  the secrets/<name> path
   end record;

   function Secret_Path (S : Store_T; Name : String)
     return Path_Result;

   function Read_Candidate (S : Store_T)
     return Omnid.Sys.Read_Result;
   function Read_Committed (S : Store_T)
     return Omnid.Sys.Read_Result;
   function Write_Committed
     (S : Store_T; Text : String) return Omnid.Sys.Op_Status;
   function Publish
     (S : Store_T; Text : String) return Omnid.Sys.Op_Status;
   function Migrate (S : Store_T) return Boolean;
   function Write_Candidate
     (S : Store_T; Text : String) return Omnid.Sys.Op_Status;

   ----------------------------------------------------------------
   --  history (store.rs:174-240): the index is child-writable, so
   --  the v1.0.2 traversal fence poisons the whole index at parse
   --  time AND re-checks at the read site
   ----------------------------------------------------------------
   type Hist_Result is record
      Ok      : Boolean;          --  Err => corrupt/unreadable index
      Present : Boolean;          --  meaningful only when Ok
      Entries : Hist_Vector;
   end record;

   function History (S : Store_T) return Hist_Result;
   function Append_History
     (S    : Store_T;
      Item : Hist_Entry_T;
      Blob : String) return Omnid.Sys.Op_Status;
   function History_Blob
     (S : Store_T; File : String) return Omnid.Sys.Read_Result;
   function Next_Seq (S : Store_T) return Interfaces.Unsigned_64;

   ----------------------------------------------------------------
   --  pending / state (store.rs:242-279).  v1.0.2: only a MISSING
   --  pending file is "no pending" — tampered or corrupt is LOUD.
   ----------------------------------------------------------------
   type Pending_Result is record
      Ok   : Boolean;   --  Err => corrupt (not silently absent)
      Present : Boolean;   --  present (when Ok)
      P    : Pending_T;
   end record;

   function Read_Pending (S : Store_T) return Pending_Result;
   function Write_Pending
     (S : Store_T; P : Pending_T) return Omnid.Sys.Op_Status;
   function Clear_Pending (S : Store_T)
     return Omnid.Sys.Op_Status;

   type State_Result is record
      Ok      : Boolean;
      Present : Boolean;
      St      : State_File_T;
   end record;

   function Read_State (S : Store_T) return State_Result;
   function Write_State
     (S : Store_T; St : State_File_T) return Omnid.Sys.Op_Status;

   ----------------------------------------------------------------
   --  with_lock (store.rs:284-339): the serialized mutation
   --  critical section.  flock(2) with the v0.13.3 25s DEADLINE
   --  (not an infinite retry) and exponential backoff, and the
   --  v1.0.1 panic-safety: an exception inside the op releases
   --  the lock and surfaces as Err — a raising op must never
   --  wedge every mutating op with LOCK-HELD until restart.
   ----------------------------------------------------------------
   --  access-to-procedure PARAMETER (anonymous, general): local
   --  procedures may be passed via 'Access; the v1.0.1 panic
   --  safety is the exception handler in the body
   function With_Lock (S : Store_T; Op : access procedure)
     return Omnid.Sys.Op_Status;

end Omnid.Store;
