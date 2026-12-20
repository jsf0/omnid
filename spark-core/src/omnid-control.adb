with Interfaces;
package body Omnid.Control with SPARK_Mode is

   Prefix : constant String := "OMNID/1" & ASCII.LF;

   subtype Span_Result is Field_Span;


   --  Decode one canonical netstring at Cursor.  Next is the position
   --  immediately after its comma.  Every arithmetic operation is
   --  bounded by Max_Frame_Length, and every index is guarded first.
   function Scan_Field (Frame : String; Cursor : Natural)
     return Span_Result
   with
     Pre => Frame'First = 1
            and then Frame'Last >= Frame'First - 1
            and then Frame'Last <= Max_Frame_Length
            and then Frame'Length <= Max_Frame_Length
            and then Cursor >= 1
            and then Cursor <= Frame'Last + 1,
     Post =>
       (if Scan_Field'Result.Ok then
          Scan_Field'Result.First >= 1
          and then Scan_Field'Result.First <= Max_Frame_Length
          and then Scan_Field'Result.Len <= Max_Frame_Length
          and then Scan_Field'Result.Next >= 1
          and then Scan_Field'Result.Next <= Max_Frame_Length + 1
          and then Scan_Field'Result.First + Scan_Field'Result.Len
            <= Frame'Last + 1
          and then Scan_Field'Result.Next <= Frame'Last + 1
          and then Scan_Field'Result.Next =
            Scan_Field'Result.First + Scan_Field'Result.Len + 1)
   is
      Pos         : Natural := Cursor;
      Len         : Natural := 0;
      Digit_Count : Natural := 0;
      Digit_Pos   : Natural;
   begin
      while Pos <= Frame'Last
        and then Frame (Pos) in '0' .. '9'
      loop
         pragma Loop_Invariant (Pos >= Cursor);
         pragma Loop_Invariant (Pos <= Frame'Last);
         pragma Loop_Invariant (Digit_Count <= 8);
         Digit_Pos := Character'Pos (Frame (Pos)) - Character'Pos ('0');
         if Digit_Count = 8
           or else Len > (Max_Frame_Length - Digit_Pos) / 10
         then
            return (Ok => False, First => 0, Len => 0, Next => 0);
         end if;
         Len := Len * 10 + Digit_Pos;
         Digit_Count := Digit_Count + 1;
         Pos := Pos + 1;
      end loop;

      if Digit_Count = 0 or else Pos > Frame'Last
        or else Frame (Pos) /= ':'
      then
         return (Ok => False, First => 0, Len => 0, Next => 0);
      end if;
      if Digit_Count > 1 and then Frame (Cursor) = '0' then
         return (Ok => False, First => 0, Len => 0, Next => 0);
      end if;

      Pos := Pos + 1;
      if Pos > Frame'Last or else Len > Frame'Last - Pos then
         return (Ok => False, First => 0, Len => 0, Next => 0);
      end if;
      if Frame (Pos + Len) /= ',' then
         return (Ok => False, First => 0, Len => 0, Next => 0);
      end if;
      pragma Assert (Pos >= 1 and then Pos <= Max_Frame_Length);
      pragma Assert (Len <= Max_Frame_Length);
      pragma Assert (Pos + Len <= Frame'Last + 1);
      pragma Assert (Pos + Len + 1 <= Frame'Last + 1);
      return (Ok => True, First => Pos, Len => Len,
              Next => Pos + Len + 1);
   end Scan_Field;

   function Field (Frame : String; Index : Positive) return Field_Span is
      Pos   : Natural := Prefix'Length + 1;
      Found : Field_Span;
   begin
      if Frame'Length < Prefix'Length
        or else Frame (1 .. Prefix'Length) /= Prefix
      then
         return (Ok => False, First => 0, Len => 0, Next => 0);
      end if;
      for K in 1 .. Index loop
         pragma Loop_Invariant (K <= Index);
         pragma Loop_Invariant (Pos >= 1 and then Pos <= Frame'Last + 1);
         Found := Scan_Field (Frame, Pos);
         if not Found.Ok then
            return (Ok => False, First => 0, Len => 0, Next => 0);
         end if;
         if K = Index then
            return Found;
         end if;
         Pos := Found.Next;
      end loop;
      return (Ok => False, First => 0, Len => 0, Next => 0);
   end Field;

   function Field_Bytes (Frame : String; Span : Field_Span) return String is
   begin
      declare
         --  FLOW HYGIENE only: every element is overwritten below; the
         --  loop invariant must not depend on these initial NULs.
         Result : String (1 .. Span.Len) := (others => ASCII.NUL);
      begin
         for J in Result'Range loop
            pragma Loop_Invariant
              (for all K in Result'First .. J - 1 =>
                 Result (K) = Frame (Span.First + K - Result'First));
            Result (J) := Frame (Span.First + J - Result'First);
         end loop;
         return Result;
      end;
   end Field_Bytes;

   function Matches
     (Frame : String; Span : Span_Result; Text : String) return Boolean
   with
     Pre => Frame'First = 1
            and then Frame'Last >= Frame'First - 1
            and then Frame'Last <= Max_Frame_Length
            and then Frame'Length <= Max_Frame_Length
            and then Span.Ok
            and then Span.First >= 1
            and then Span.First <= Frame'Last + 1
            and then Span.Len <= Frame'Last
            and then Span.First + Span.Len <= Frame'Last + 1
            and then Text'First = 1
            and then Text'Last >= Text'First - 1
   is
   begin
      if Span.Len /= Text'Length then
         return False;
      end if;
      for J in 0 .. Text'Length - 1 loop
         pragma Loop_Invariant (J < Text'Length);
         if Frame (Span.First + J) /= Text (Text'First + J) then
            return False;
         end if;
      end loop;
      return True;
   end Matches;

   --  Strict L1 decimal grammar for wire integers: one canonical digit
   --  string, no sign or leading zeroes, and no modular wrap at u64 max.
   type Number_Result is record
      Ok : Boolean;
      Value : Interfaces.Unsigned_64;
   end record;
   function Canonical_U64 (Frame : String; Span : Span_Result)
     return Number_Result
   with
     Pre => Frame'First = 1
            and then Frame'Last >= Frame'First - 1
            and then Frame'Last <= Max_Frame_Length
            and then Frame'Length <= Max_Frame_Length
            and then Span.Ok
            and then Span.First >= 1
            and then Span.First <= Frame'Last + 1
            and then Span.Len <= Frame'Last
            and then Span.First + Span.Len <= Frame'Last + 1
   is
      use type Interfaces.Unsigned_64;
      Value : Interfaces.Unsigned_64 := 0;
      Digit : Interfaces.Unsigned_64;
   begin
      if Span.Len = 0 or else Span.Len > 20 then
         return (False, 0);
      end if;
      if Span.Len > 1 and then Frame (Span.First) = '0' then
         return (False, 0);
      end if;
      for J in 1 .. Span.Len loop
         pragma Loop_Invariant (J <= Span.Len);
         if Frame (Span.First + J - 1) not in '0' .. '9' then
            return (False, 0);
         end if;
         Digit := Interfaces.Unsigned_64
           (Character'Pos (Frame (Span.First + J - 1))
            - Character'Pos ('0'));
         if Value > (Interfaces.Unsigned_64'Last - Digit) / 10 then
            return (False, 0);
         end if;
         Value := Value * 10 + Digit;
      end loop;
      return (True, Value);
   end Canonical_U64;

   function Binary_Flag (Frame : String; Span : Span_Result)
     return Boolean
   with
     Pre => Frame'First = 1
            and then Frame'Last >= Frame'First - 1
            and then Frame'Last <= Max_Frame_Length
            and then Frame'Length <= Max_Frame_Length
            and then Span.Ok
            and then Span.First >= 1
            and then Span.First <= Frame'Last + 1
            and then Span.Len <= Frame'Last
            and then Span.First + Span.Len <= Frame'Last + 1
   is
   begin
      return Matches (Frame, Span, "0")
        or else Matches (Frame, Span, "1");
   end Binary_Flag;

   --------------
   -- Evaluate --
   --------------

   function Evaluate
     (Frame  : String;
      Stored : Omnid.Auth.Token) return Evaluation
   is
      Op : Operation := Op_Unknown;
   begin
      if Frame'Length < Prefix'Length
        or else Frame (1 .. Prefix'Length) /= Prefix
      then
         return (Decision => Rejected, Op => Op_Unknown, others => <>);
      end if;

      declare
         Tok : constant Span_Result := Scan_Field (Frame, Prefix'Length + 1);
      begin
         if not Tok.Ok then
            return (Decision => Rejected, Op => Op_Unknown, others => <>);
         end if;
         declare
            Verb : constant Span_Result := Scan_Field (Frame, Tok.Next);
         begin
            if not Verb.Ok then
               return (Decision => Rejected, Op => Op_Unknown, others => <>);
            end if;
            declare
               Expected : Natural := 0;
               Pos      : Natural := Verb.Next;
               Num : Number_Result := (False, 0);
               Flags : Flag_Array := (others => False);
               Args     : Span_Array :=
                 (others => (Ok => False, First => 0, Len => 0, Next => 0));
            begin
               if Matches (Frame, Verb, "status") then
                  Op := Op_Status;
               elsif Matches (Frame, Verb, "check") then
                  Op := Op_Check;
               elsif Matches (Frame, Verb, "load") then
                  Op := Op_Load;
                  Expected := 1;
               elsif Matches (Frame, Verb, "rollback") then
                  Op := Op_Rollback;
                  Expected := 1;
               elsif Matches (Frame, Verb, "commit") then
                  Op := Op_Commit;
                  Expected := 2;
               elsif Matches (Frame, Verb, "confirm") then
                  Op := Op_Confirm;
               elsif Matches (Frame, Verb, "diff") then
                  Op := Op_Diff;
               elsif Matches (Frame, Verb, "history") then
                  Op := Op_History;
               elsif Matches (Frame, Verb, "debug_hash") then
                  Op := Op_Debug_Hash;
               elsif Matches (Frame, Verb, "secret_ls") then
                  Op := Op_Secret_Ls;
               elsif Matches (Frame, Verb, "secret_rm") then
                  Op := Op_Secret_Rm;
                  Expected := 1;
               elsif Matches (Frame, Verb, "secret_set") then
                  Op := Op_Secret_Set;
                  Expected := 2;
               elsif Matches (Frame, Verb, "audit") then
                  Op := Op_Audit;
                  Expected := 2;
               elsif Matches (Frame, Verb, "log") then
                  Op := Op_Log;
                  Expected := 4;
               end if;

               for K in 1 .. Expected loop
                  pragma Loop_Invariant (K <= Expected);
                  pragma Loop_Invariant (for all A of Args => (if A.Ok then Within (A, Frame'Length)));
                  pragma Loop_Invariant
                    (Pos >= 1 and then Pos <= Frame'Last + 1);
                  pragma Loop_Invariant
                    (for all J in 1 .. K - 1 =>
                       (Args (J).Ok
                        and then Args (J).First >= 1
                        and then Args (J).First <= Frame'Last + 1
                        and then Args (J).Len <= Frame'Last
                        and then Args (J).First + Args (J).Len
                          <= Frame'Last + 1));
                  Args (K) := Scan_Field (Frame, Pos);
                  if not Args (K).Ok then
                     return (Decision => Rejected, Op => Op_Unknown, others => <>);
                  end if;
                  Pos := Args (K).Next;
               end loop;

               --  After the operation's declared argument count, END LF
               --  must be the only remaining bytes.
               if Pos > Frame'Last
                 or else Frame'Last - Pos /= 3
                 or else Frame (Pos .. Frame'Last) /= "END" & ASCII.LF
               then
                  return (Decision => Rejected, Op => Op_Unknown, others => <>);
               end if;

               if Tok.Len < 16
                 or else Tok.Len > Omnid.Auth.Max_Token_Length
               then
                  return (Decision => Denied, Op => Op, others => <>);
               end if;
               declare
                  Presented : Omnid.Auth.Token;
               begin
                  Presented.Len := Tok.Len;
                  for J in 1 .. Tok.Len loop
                     pragma Loop_Invariant (J <= Tok.Len);
                     Presented.Bytes (J) := Frame (Tok.First + J - 1);
                  end loop;
                  if not Omnid.Auth.Authenticate
                    (Presented, Stored).Authenticated
                  then
                     return (Decision => Denied, Op => Op, others => <>);
                  end if;
               end;
               if Op = Op_Unknown then
                  return (Decision => Rejected, Op => Op_Unknown, others => <>);
               end if;
               if Op = Op_Log or else ((Op in Op_Rollback | Op_Commit) and then Args (1).Len > 0) then
                  Num := Canonical_U64 (Frame, Args (1));
                  if not Num.Ok then return (Decision => Rejected, Op => Op, others => <>); end if;
               end if;
               if Op = Op_Secret_Set
                 and then Args (2).Len > Max_Secret_Content
               then
                  return (Decision => Rejected, Op => Op, others => <>);
               end if;
               if Op = Op_Audit
                 and then
                   (not Binary_Flag (Frame, Args (1))
                    or else not Binary_Flag (Frame, Args (2)))
               then
                  return (Decision => Rejected, Op => Op, others => <>);
               end if;
               if Op = Op_Log
                 and then
                   (not Binary_Flag (Frame, Args (2))
                    or else not Binary_Flag (Frame, Args (4))
                    or else
                      (Args (3).Len > 0
                       and then not Matches (Frame, Args (3), "warn")
                       and then not Matches (Frame, Args (3), "err")
                       and then not Matches (Frame, Args (3), "crit")))
               then
                  return (Decision => Rejected, Op => Op, others => <>);
               end if;
               if Op = Op_Audit then
                  Flags (1) := Matches (Frame, Args (1), "1");
                  Flags (2) := Matches (Frame, Args (2), "1");
               elsif Op = Op_Log then
                  Flags (2) := Matches (Frame, Args (2), "1");
                  Flags (4) := Matches (Frame, Args (4), "1");
               end if;
               return (Decision => Accepted, Op => Op, Args => Args,
                       Has_Number => Num.Ok, Number => Num.Value, Flags => Flags);
            end;
         end;
      end;
   end Evaluate;

end Omnid.Control;
