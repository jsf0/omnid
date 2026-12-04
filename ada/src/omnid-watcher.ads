--  Omnid.Watcher — the W4.4 port of src/watcher.rs (the kqueue
--  watcher: continuous drift enforcement, 124 production LOC).
--
--  watcher.rs's own logic is here function-for-function: open_ro
--  (the v1.0.2 O_NONBLOCK + regular-file guard against planted
--  FIFOs), add_vnode_watch (EV_ADD|EV_CLEAR, the six NOTE_*
--  fflags), and the loop: per-cycle independent (re)arming (the
--  v0.10.2 fix — a missing canonical must not disarm the artifact
--  watch), fds closed every cycle, the 3s kevent timeout, the 500ms
--  settle after events, clean cycles logging nothing, and the
--  v0.13.1 tick counter with the every-10th-cycle live-state sweep.
--
--  SEAMS (the recorded-liberty pattern): watcher.rs calls
--  txn::{repair_if_drift, quarantine_canonical, audit} and
--  event::emit — modules of the later W4.5/W4.6 work.  They are
--  callback parameters here (the same idiom as Store.With_Lock's
--  anonymous access op).  The differential supplies RECORDING
--  callbacks on both sides (the Rust side runs the VERBATIM
--  watcher.rs against recording stub modules); the W4.6 Ada main
--  will wire Omnid.Txn and Omnid.Event when they exist.
--
--  Spawn is deferred to W4.6 (a GNAT task around Watcher_Loop);
--  the loop body is the verbatim transcription.
with Interfaces.C;
with Omnid.Store;

package Omnid.Watcher is

   package IC renames Interfaces.C;

   --  event.rs's Sev (watcher only ever emits Info/Warn)
   type Sev_T is (Info, Warn);

   --  txn/event seams.  repair_if_drift's Result is discarded by
   --  the caller (`let _ =`); Boolean stands in and is likewise
   --  ignored.  ANONYMOUS access-to-subprogram parameters (the
   --  Store.With_Lock idiom): a library-level named access type
   --  would reject the harness's local callbacks.
   procedure Watcher_Loop
     (S          : Store.Store_T;
      Drift      : access function (Op_S : Store.Store_T)
                                 return Boolean;
      Quarantine : access procedure (Op_S : Store.Store_T);
      Audit      : access procedure (Op_S : Store.Store_T);
      Emit       : access procedure (Sev : Sev_T;
                                      Code : String;
                                      Msg  : String));
   --  never returns normally (killed or stopped by the embedder);
   --  the v1.0.1-style contract is the callbacks': they must not
   --  raise (the Rust equivalents return Result, ignored).

private

   function Open_Ro (Path : String) return IC.int;
   --  v1.0.2: O_RDONLY|O_NONBLOCK + the regular-file check; a
   --  planted FIFO at a watched path must not hang the loop and
   --  must not be armed.  Returns -1 on refusal.

   function Add_Vnode_Watch (Kq : IC.int; Fd : IC.int) return Boolean;
   --  kevent(EV_ADD|EV_CLEAR, EVFILT_VNODE,
   --  NOTE_{WRITE,ATTRIB,DELETE,RENAME,EXTEND,REVOKE})

end Omnid.Watcher;
