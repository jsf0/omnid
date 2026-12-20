with Interfaces;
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

   type Field_Span is record
      Ok    : Boolean := False;
      First : Natural := 0;
      Len   : Natural := 0;
      Next  : Natural := 0;
   end record;

   Max_Operation_Args : constant := 4;
   subtype Arg_Index is Positive range 1 .. Max_Operation_Args;
   type Span_Array is array (Arg_Index) of Field_Span;
   type Flag_Array is array (Arg_Index) of Boolean;
   type Evaluation is record
      Decision : Decision_Kind := Rejected;
      Op : Operation := Op_Unknown;
      Args : Span_Array := (others => (others => <>));
      Has_Number : Boolean := False;
      Number : Interfaces.Unsigned_64 := 0;
      Flags : Flag_Array := (others => False);
   end record;
   function Within (S : Field_Span; Last : Natural) return Boolean is
     (Last <= Max_Frame_Length and then S.Ok and then S.First >= 1
      and then S.Len <= Last and then S.First <= Last + 1 - S.Len);

   --  Return the Nth syntactically present netstring without assigning
   --  operation semantics.  Evaluate remains the authorization gate;
   --  these accessors let a validated forwarder reuse the same scanner.
   function Field (Frame : String; Index : Positive) return Field_Span
   with
     Pre => Frame'First = 1
            and then Frame'Last >= Frame'First - 1
            and then Frame'Last <= Max_Frame_Length
            and then Frame'Length <= Max_Frame_Length,
     Post =>
       (if Field'Result.Ok then
          Field'Result.First >= 1
          and then Field'Result.First <= Max_Frame_Length
          and then Field'Result.Len <= Max_Frame_Length
          and then Field'Result.Next >= 1
          and then Field'Result.Next <= Max_Frame_Length + 1
          and then Field'Result.First + Field'Result.Len <= Frame'Last + 1
          and then Field'Result.Next <= Frame'Last + 1
          and then Field'Result.Next =
            Field'Result.First + Field'Result.Len + 1);

   function Field_Bytes (Frame : String; Span : Field_Span) return String
   with
     Pre => Frame'First = 1
            and then Frame'Last >= Frame'First - 1
            and then Frame'Last <= Max_Frame_Length
            and then Frame'Length <= Max_Frame_Length
            and then Span.Ok
            and then Span.First >= 1
            and then Span.First <= Frame'Last + 1
            and then Span.Len <= Frame'Last
            and then Span.First + Span.Len <= Frame'Last + 1,
     Post => Field_Bytes'Result'Length = Span.Len
             and then
               (for all J in Field_Bytes'Result'Range =>
                  Field_Bytes'Result (J) =
                    Frame (Span.First + J - Field_Bytes'Result'First));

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
              then Evaluate'Result.Op /= Op_Unknown and then
                (for all A of Evaluate'Result.Args => (if A.Ok then Within (A, Frame'Length))));

end Omnid.Control;
