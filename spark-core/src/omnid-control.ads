--  Omnid.Control — W5.1 bounded fixed-text control protocol.
--
--  A frame is OMNID/1 LF, followed by netstring fields and END LF.
--  Each netstring is <canonical decimal length>:<raw bytes>, so tokens,
--  TOML, comments and secrets need no escaping.  The first two fields
--  are the presented token and operation.  The operation table covers
--  every existing CLI verb: no-argument forms, raw TOML/secret payloads,
--  canonical unsigned integers, binary flags, commit comments, and log
--  severity/filter options.  See docs/CONTROL-PROTOCOL.md.
with Omnid.Auth;

package Omnid.Control with SPARK_Mode is

   --  The transport enforces the same 4 MiB request-content class as
   --  the existing CLI socket, with room for framing and small fields.
   Max_Frame_Length : constant := 4 * 1024 * 1024 + 4096;
   Max_Secret_Content : constant := 4096;

   type Operation is
     (Op_Unknown, Op_Status, Op_Check, Op_Load, Op_Rollback, Op_Commit,
      Op_Confirm, Op_Diff, Op_History, Op_Debug_Hash, Op_Secret_Ls,
      Op_Secret_Rm, Op_Secret_Set, Op_Audit, Op_Log);
   type Decision_Kind is (Accepted, Denied, Rejected);

   type Evaluation is record
      Decision : Decision_Kind := Rejected;
      Op       : Operation := Op_Unknown;
   end record;

   --  Total over every bounded 1-based byte string.  After syntactic
   --  framing, authentication precedes scalar argument validation.
   --  Accepted implies a known verb; Denied never dispatches anything
   --  (the function is pure).
   function Evaluate
     (Frame  : String;
      Stored : Omnid.Auth.Token) return Evaluation
   with
     Pre => Frame'First = 1
            and then Frame'Last >= Frame'First - 1
            and then Frame'Last <= Max_Frame_Length
            and then Frame'Length <= Max_Frame_Length,
     Post => (if Evaluate'Result.Decision = Accepted
              then Evaluate'Result.Op /= Op_Unknown);

end Omnid.Control;
