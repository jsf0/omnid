--  Omnid.Watcher body — the verbatim transcription of
--  src/watcher.rs watcher_loop (v1.0.4 bd1694b).
with Ada.Strings.Unbounded;
with Interfaces.C;
with System;
with Omnid.Abiio;
with Omnid.Csys;
with Omnid.Store;

package body Omnid.Watcher is
   package Abiio renames Omnid.Abiio;
   package Csys renames Omnid.Csys;
   package US   renames Ada.Strings.Unbounded;

   use type IC.int;
   use type IC.unsigned;
   use type IC.unsigned_short;
   use type Interfaces.Unsigned_32;
   use type Abiio.Io_Status;

   ----------------------------------------------------------------
   --  open_ro (watcher.rs:24-39): O_NONBLOCK + regular-file check —
   --  a planted FIFO at a watched path must not block the watcher
   --  thread forever (its death silently stops all drift
   --  enforcement).
   ----------------------------------------------------------------
   function Open_Ro (Path : String) return IC.int is
      Fd : constant IC.int :=
        Csys.C_Open (IC.To_C (Path),
                     Csys.O_Rdonly or Csys.O_Nonblock, 0);
   begin
      if Fd < 0 then
         return -1;
      end if;
      declare
         St : Csys.Stat_T;
      begin
         if Csys.C_Fstat (Fd, St) /= 0
           or else (St.Mode and Csys.S_Ifmt) /= Csys.S_Ifreg
         then
            Csys.C_Close (Fd);
            return -1;
         end if;
      end;
      return Fd;
   end Open_Ro;

   ----------------------------------------------------------------
   --  add_vnode_watch (watcher.rs:41-56)
   ----------------------------------------------------------------
   function Add_Vnode_Watch (Kq : IC.int; Fd : IC.int) return Boolean is
      Ev : aliased Csys.Kevent_T;
   begin
      if Fd < 0 then
         return False;
      end if;
      Ev :=
        (Ident  => IC.size_t (Fd),
         Filter => Csys.Evfilt_Vnode,
         Flags  => Csys.Ev_Add or Csys.Ev_Clear,
         Fflags => Csys.Note_Write or Csys.Note_Attrib
                    or Csys.Note_Delete or Csys.Note_Rename
                    or Csys.Note_Extend or Csys.Note_Revoke,
         Data   => 0,
         Udata  => System.Null_Address);
      return Abiio.Kevent_Add (Kq, Ev);
   end Add_Vnode_Watch;

   ----------------------------------------------------------------
   --  watcher_loop (watcher.rs:58-123)
   ----------------------------------------------------------------
   procedure Watcher_Loop
     (S          : Store.Store_T;
      Drift      : access function (Op_S : Store.Store_T)
                                 return Boolean;
      Quarantine : access procedure (Op_S : Store.Store_T);
      Audit      : access procedure (Op_S : Store.Store_T);
      Emit       : access procedure (Sev : Sev_T;
                                      Code : String;
                                      Msg  : String)) is
      Kq   : constant IC.int := Csys.C_Kqueue;
      Tick : Interfaces.Unsigned_32 := 0;
   begin
      if Kq < 0 then
         Emit (Warn, "WATCHER_DISABLED",
                  "kqueue() failed; continuous drift enforcement is "
                  & "OFF until the daemon restarts");
         return;
      end if;
      Emit (Info, "WATCHER_ARMED",
               "continuous drift enforcement armed (3s artifact "
               & "reaction, 30s live-state sweep)");

      loop
         --  (Re)arm vnode watches.  Fds live only for this cycle:
         --  closing them detaches the watches and we re-open next
         --  cycle (no stale handles after DELETE/RENAME).  Each
         --  file armed INDEPENDENTLY (v0.10.2): a missing
         --  canonical must not leave the pf boot artifact
         --  unwatched too (the old &&-guard disarmed both when
         --  either open failed).
         declare
            Artifact_Fd : constant IC.int :=
              Open_Ro (US.To_String (S.Artifacts) & "/pf-boot.conf");
            Canonical_Fd : constant IC.int :=
              Open_Ro (US.To_String (S.Conf));
         begin
            if Artifact_Fd >= 0 then
               if Add_Vnode_Watch (Kq, Artifact_Fd) then
                  null;
               end if;
            end if;
            if Canonical_Fd >= 0 then
               if Add_Vnode_Watch (Kq, Canonical_Fd) then
                  null;
               end if;
            end if;

            --  Block up to 3s.  kqueue events make reaction snappy;
            --  the timeout guarantees a content check at least
            --  every 3s, so an event lost while watches were
            --  detached (the T10 race) is caught by the next poll.
            --  Content comparison is the real drift detector.
            declare
               Evs : Abiio.Kevent_Array;
               Ts  : aliased Csys.Timespec_T := (Sec => 3, Nsec => 0);
               R   : constant Abiio.Chunk_Result :=
                 Abiio.Kevent_Read (Kq, Evs, 4, Ts'Access);
               N   : constant Natural := R.Count;
            begin
               if R.Kind /= Abiio.Io_Ok then
                  if Artifact_Fd >= 0 then
                     Csys.C_Close (Artifact_Fd);
                  end if;
                  if Canonical_Fd >= 0 then
                     Csys.C_Close (Canonical_Fd);
                  end if;
                  --  N7: an error is not an empty timeout. Return for the
                  --  daemon wrapper's supervised restart rather than spin.
                  Emit (Warn, "WATCHER_KEVENT_FAILED",
                        "kevent failed; stopping watcher for supervised restart");
                  return;
               end if;
               if Artifact_Fd >= 0 then
                  Csys.C_Close (Artifact_Fd);
               end if;
               if Canonical_Fd >= 0 then
                  Csys.C_Close (Canonical_Fd);
               end if;
               if N > 0 then
                  delay 0.5;   --  let coalesced writes settle
               end if;
            end;
         end;

         --  Clean cycles log NOTHING (the 3am log is not a
         --  heartbeat).  Drift and quarantine emit their own
         --  structured events from the txn halves.
         if Drift (S) then
            null;   --  `let _ =` — the Result is discarded
         end if;
         Quarantine (S);

         --  v0.13.1: LIVE-STATE SWEEP every 10th tick (~30s).
         Tick := Tick + 1;   --  Unsigned_32 is modular: wraps
         if Tick mod 10 = 0 then
            Audit (S);
         end if;
      end loop;
   end Watcher_Loop;

end Omnid.Watcher;
