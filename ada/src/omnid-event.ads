--  Omnid.Event — the W4.6.1 port of src/event.rs (the 3am
--  contract: every event carries a stable greppable token, a
--  one-line human sentence with the NEXT ACTION, and secret-free
--  structured data; severity discipline crit..debug; routing to
--  BOTH syslog and the append-only JSONL event log with 1 MiB
--  rotation, keep 5).
--
--  Function-for-function: Sev (as_str / syslog_level for
--  LOG_DAEMON / from_name, ordered debug..crit so a min-sev
--  filter is one >=), emit (the SORTED-key JSONL line — data, ev,
--  msg, sev, ts — via append_rotated, then the "EV=<token>
--  <msg> [k=v ...]" syslog mirror with compact_data; an
--  unwritable log never fails the commit — complain once),
--  append_rotated (mkdir parent, rotate when len >= max: the
--  .(keep-1) -> .keep shift then base -> .1), compact_data
--  (k=v pairs, string values raw, other values via their JSON
--  literal, empty and null dropped, spaces quoted), tail (last N,
--  newest last, min-sev filter, raw or rendered; absent or
--  non-regular log reads as EMPTY — the v1.0.2 fix; torn tail
--  lines skipped), render ("ts sev EV msg [k=v ...]"), rfc3339
--  (Hinnant civil_from_days; the four published known answers
--  asserted in the differential driver).
--
--  The log path: OMNID_EVENT_LOG env at elaboration, the
--  /var/omnid/log/events.jsonl default; the harness (and the
--  future main) can redirect per case via Set_Log_Path.
with Ada.Strings.Unbounded;
with Interfaces;

package Omnid.Event is

   package US renames Ada.Strings.Unbounded;

   Event_Log_Default : constant String := "/var/omnid/log/events.jsonl";
   --  rotate at 1 MiB, keep 5 generations
   Max_Bytes : constant := 1024 * 1024;
   Keep      : constant := 5;

   --  ordered debug..crit (rank grows with urgency)
   type Sev is (Debug, Info, Note, Warn, Err, Crit);

   function As_Str (S : Sev) return String;
   function Syslog_Level (S : Sev) return Integer;
   function From_Name (S : String) return Sev;   --  Debug if unknown

   --  the Option semantics of Rust's from_name (None when the
   --  name is not one of the six)
   function From_Name_Ok (S : String) return Boolean;

   ----------------------------------------------------------------
   --  emit (event.rs:102): Data is the ALREADY-SERIALIZED secret-
   --  free JSON object text ({"k": v, ...}, sorted keys).
   ----------------------------------------------------------------
   procedure Emit (Ev  : String;
                   Msg : String;
                   Data : String;
                   S    : Sev := Info);

   --  append_rotated (event.rs:130) — exposed for the harness
   procedure Append_Rotated (Path : String;
                              Line : String;
                              Max  : Interfaces.Unsigned_64;
                              Kep  : Interfaces.Unsigned_32);

   ----------------------------------------------------------------
   --  tail (event.rs:189): the last N events, newest last.
   --  Raw = the verbatim JSONL lines; rendered otherwise.
   ----------------------------------------------------------------
   type Tail_Result is record
      Ok : Boolean;
      Err : US.Unbounded_String;
      --  the lines, oldest..newest
      Lines : Ada.Strings.Unbounded.Unbounded_String;
      --  lines joined with LF, no trailing LF; empty when none
   end record;

   function Tail (N      : Natural;
                   Min    : Sev;
                   Raw    : Boolean) return Tail_Result;

   --  rfc3339 (event.rs:252): epoch seconds -> "YYYY-MM-DDTHH:MM:SSZ"
   function Rfc3339 (Secs : Interfaces.Unsigned_64) return String;

   --  the log path (OMNID_EVENT_LOG at elaboration, the default)
   function Log_Path return String;
   procedure Set_Log_Path (P : String);

end Omnid.Event;
