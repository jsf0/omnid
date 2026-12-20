with Omnid.Public_Event;
with Omnid.Boundary.Public_Output;
with Omnid.Boundary.Logs;
--  Omnid.Event body — see omnid-event.ads.
with Ada.Directories;
with Ada.Containers;
with Ada.Environment_Variables;
with Ada.Exceptions;
with Ada.Streams.Stream_IO;
with Ada.Strings.Unbounded;
with Interfaces;
with Interfaces.C;
with Omnid.Jsonx;
with Omnid.Sys;

package body Omnid.Event is

   package Sys renames Omnid.Sys;

   use type US.Unbounded_String;
   use type Interfaces.Unsigned_64;
   use type Interfaces.Unsigned_32;
   use type Interfaces.Integer_64;
   use type Interfaces.C.long;

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   function Txt (U : US.Unbounded_String) return String
     renames US.To_String;

   --  Entry-based mutual exclusion: the actual filesystem I/O remains
   --  outside protected actions (and is therefore legal/blocking), while
   --  every rotate+append sequence is serialized across daemon tasks.
   protected Append_Lock is
      entry Acquire;
      procedure Release;
   private
      Busy : Boolean := False;
   end Append_Lock;

   protected body Append_Lock is
      entry Acquire when not Busy is
      begin
         Busy := True;
      end Acquire;
      procedure Release is
      begin
         Busy := False;
      end Release;
   end Append_Lock;

   protected Complaint_Lock is
      procedure Claim (First : out Boolean);
   private
      Complained : Boolean := False;
   end Complaint_Lock;

   protected body Complaint_Lock is
      procedure Claim (First : out Boolean) is
      begin
         First := not Complained;
         Complained := True;
      end Claim;
   end Complaint_Lock;

   ----------------------------------------------------------------
   --  Sev (event.rs:52)
   ----------------------------------------------------------------
   function As_Str (S : Sev) return String is
     (case S is
         when Debug => "debug",
         when Info  => "info",
         when Note  => "note",
         when Warn  => "warn",
         when Err   => "err",
         when Crit  => "crit");

   function Syslog_Level (S : Sev) return Integer is
     (case S is
         when Debug => 7,
         when Info  => 6,
         when Note  => 5,
         when Warn  => 4,
         when Err   => 3,
         when Crit  => 2);

   function From_Name (S : String) return Sev is
   begin
      if S = "debug" then
         return Debug;
      elsif S = "info" then
         return Info;
      elsif S = "note" then
         return Note;
      elsif S = "warn" then
         return Warn;
      elsif S = "err" then
         return Err;
      elsif S = "crit" then
         return Crit;
      end if;
      return Debug;
   end From_Name;

   function From_Name_Ok (S : String) return Boolean is
     (S = "debug" or else S = "info" or else S = "note"
        or else S = "warn" or else S = "err" or else S = "crit");

   ----------------------------------------------------------------
   --  rfc3339 (event.rs:252) — Hinnant civil_from_days
   ----------------------------------------------------------------
   function Img_N (V : Interfaces.Integer_64; W : Positive)
     return String
   is
      S : constant String := Interfaces.Integer_64'Image (V);
      Raw : constant String :=
        (if S (S'First) = ' ' then S (S'First + 1 .. S'Last)
         else S);
   begin
      if Raw'Length >= W then
         return Raw;
      end if;
      declare
         R : String (1 .. W) := (others => '0');
      begin
         R (W - Raw'Length + 1 .. W) := Raw;
         return R;
      end;
   end Img_N;

   function Img2 (V : Interfaces.Integer_64) return String is
     (Img_N (V, 2));

   function Rfc3339 (Secs : Interfaces.Unsigned_64) return String
   is
      Days : constant Interfaces.Integer_64 :=
        Interfaces.Integer_64 (Secs / 86400);
      Rems : constant Interfaces.Unsigned_64 := Secs mod 86400;
      Z    : constant Interfaces.Integer_64 := Days + 719468;
      Era  : constant Interfaces.Integer_64 :=
        (if Z >= 0 then Z else Z - 146096) / 146097;
      Doe  : constant Interfaces.Integer_64 := Z - Era * 146097;
      Yoe  : constant Interfaces.Integer_64 :=
        (Doe - Doe / 1460 + Doe / 36524 - Doe / 146096) / 365;
      Y    : constant Interfaces.Integer_64 := Yoe + Era * 400;
      Doy  : constant Interfaces.Integer_64 :=
        Doe - (365 * Yoe + Yoe / 4 - Yoe / 100);
      Mp   : constant Interfaces.Integer_64 :=
        (5 * Doy + 2) / 153;
      D    : constant Interfaces.Integer_64 :=
        Doy - (153 * Mp + 2) / 5 + 1;
      M    : constant Interfaces.Integer_64 :=
        (if Mp < 10 then Mp + 3 else Mp - 9);
      Yr   : constant Interfaces.Integer_64 :=
        (if M <= 2 then Y + 1 else Y);
   begin
      return Img_N (Yr, 4) & "-" & Img2 (M) & "-" & Img2 (D)
        & "T" & Img2 (Interfaces.Integer_64 (Rems / 3600)) & ":"
        & Img2 (Interfaces.Integer_64 ((Rems / 60) mod 60)) & ":"
        & Img2 (Interfaces.Integer_64 (Rems mod 60))
        & "Z";
   end Rfc3339;

   function Rfc3339_Now return String is
   begin
      return Rfc3339 (Sys.Now);
   end Rfc3339_Now;

   ----------------------------------------------------------------
   --  the log path (OMNID_EVENT_LOG / the default)
   ----------------------------------------------------------------
   function Env_Or_Default return String is
   begin
      return Ada.Environment_Variables.Value ("OMNID_EVENT_LOG");
   exception
      when others =>
         return Event_Log_Default;
   end Env_Or_Default;

   Log_Path_Var : US.Unbounded_String := +Env_Or_Default;

   function Log_Path return String is
     (Txt (Log_Path_Var));

   procedure Set_Log_Path (P : String) is
   begin
      Log_Path_Var := +P;
   end Set_Log_Path;

   ----------------------------------------------------------------
   --  small helpers (find/trim/pad) + the light top-level
   --  JSON object field readers used by compact_data and tail
   ----------------------------------------------------------------

   function Find_Sub (S : String; Lit : String) return Integer is
   begin
      if S'Length < Lit'Length then
         return 0;
      end if;
      for I in S'First .. S'Last - Lit'Length + 1 loop
         if S (I .. I + Lit'Length - 1) = Lit then
            return I;
         end if;
      end loop;
      return 0;
   end Find_Sub;

   function Has_Space (S : String) return Boolean is
   begin
      for I in S'Range loop
         if S (I) = ' ' then
            return True;
         end if;
      end loop;
      return False;
   end Has_Space;

   function Pad5 (S : String) return String is
     (if S'Length >= 5 then S
      else S & (1 .. 5 - S'Length => ' '));

   function Trim_Ws (S : String) return String is
      F : Integer := S'First;
      L : Integer := S'Last;
   begin
      while F <= L
        and then (S (F) = ' ' or else S (F) = ASCII.HT
                  or else S (F) = ASCII.CR or else S (F) = ASCII.LF)
      loop
         F := F + 1;
      end loop;
      while L >= F
        and then (S (L) = ' ' or else S (L) = ASCII.HT
                  or else S (L) = ASCII.CR or else S (L) = ASCII.LF)
      loop
         L := L - 1;
      end loop;
      return S (F .. L);
   end Trim_Ws;

   function Top_Field (Line : String; Name : String)
     return US.Unbounded_String
   is
      Pat : constant String := """" & Name & """:";
      Pos : Integer := Line'First;
   begin
      --  only TOP-LEVEL occurrences: scan for the key at brace
      --  depth 1 (the corpus lines are flat, sorted-key objects)
      loop
         declare
            F : constant Integer :=
              Find_Sub (Line (Pos .. Line'Last), Pat);
         begin
            exit when F = 0;
            --  must be preceded by '{' or ',' (a top level
            --  position), not inside the data object
            if F = Line'First
              or else Line (F - 1) = '{'
              or else Line (F - 1) = ','
            then
               declare
                  V : Integer := F + Pat'Length;
                  Acc : US.Unbounded_String :=
                    US.Null_Unbounded_String;
               begin
                  if V <= Line'Last and then Line (V) = '"' then
                     V := V + 1;
                     while V <= Line'Last
                       and then Line (V) /= '"'
                     loop
                        if Line (V) = '\'
                          and then V < Line'Last
                        then
                           if Line (V + 1) = 'n' then
                              US.Append (Acc, (1 => ASCII.LF));
                           elsif Line (V + 1) = 't' then
                              US.Append (Acc, (1 => ASCII.HT));
                           else
                              US.Append (Acc, Line (V + 1));
                           end if;
                           V := V + 2;
                        else
                           US.Append (Acc, Line (V));
                           V := V + 1;
                        end if;
                     end loop;
                     return Acc;
                  end if;
                  --  non-string: the raw literal
                  while V <= Line'Last
                    and then Line (V) /= ','
                    and then Line (V) /= '}'
                  loop
                     US.Append (Acc, Line (V));
                     V := V + 1;
                  end loop;
                  return Acc;
               end;
            end if;
            Pos := F + Pat'Length;
         end;
      end loop;
      return US.Null_Unbounded_String;
   end Top_Field;

   function Top_Field_Obj (Line : String; Name : String)
     return US.Unbounded_String
   is
      Pat : constant String := """" & Name & """:";
      F : constant Integer := Find_Sub (Line, Pat);
   begin
      if F = 0 then
         return US.Null_Unbounded_String;
      end if;
      declare
         V : Integer := F + Pat'Length;
         Depth : Integer := 0;
         Acc : US.Unbounded_String :=
           US.Null_Unbounded_String;
      begin
         while V <= Line'Last loop
            declare
               C : constant Character := Line (V);
            begin
               if C = '{' then
                  Depth := Depth + 1;
               elsif C = '}' then
                  Depth := Depth - 1;
                  US.Append (Acc, C);
                  if Depth = 0 then
                     return Acc;
                  end if;
                  V := V + 1;
                  goto Next;
               end if;
               US.Append (Acc, C);
            end;
            V := V + 1;
            <<Next>>
            null;
         end loop;
         return Acc;
      end;
   end Top_Field_Obj;


      use type Sys.Read_Kind;

   function Img_U32 (V : Interfaces.Unsigned_32) return String is
      S : constant String := Interfaces.Unsigned_32'Image (V);
   begin
      if S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end Img_U32;

   ----------------------------------------------------------------
   --  append_rotated (event.rs:130)
   ----------------------------------------------------------------
   procedure Append_Rotated_Unlocked (Path : String;
                                      Line : String;
                                      Max  : Interfaces.Unsigned_64;
                                      Kep  : Interfaces.Unsigned_32)
   is
      use Ada.Directories;

      procedure Ensure_Dir (Dir : String) is
      begin
         if not Sys.Ensure_Managed_Directory (Dir) then raise Program_Error with "unsafe event-log directory"; end if;
      end Ensure_Dir;
   begin
      --  mkdir the parent (create_dir_all)
      for I in reverse Path'Range loop
         if Path (I) = '/' then
            if I > Path'First then
               declare
                  Dir : constant String :=
                    Path (Path'First .. I - 1);
               begin
                  if Dir'Length > 0 then
                     Ensure_Dir (Dir);
                  end if;
               end;
            end if;
            exit;
         end if;
      end loop;

      if Sys.Managed_Size (Path) >= 0 and then Interfaces.Unsigned_64 (Sys.Managed_Size (Path)) >= Max
      then
         --  events.jsonl.(keep-1) -> .keep ... .1 -> .2, then
         --  base -> .1
         declare
            I : Interfaces.Unsigned_32 := Kep - 1;
         begin
            loop
               declare
                  From : constant String :=
                    Path & "." & Img_U32 (I);
                  To   : constant String :=
                    Path & "." & Img_U32 (I + 1);
               begin
                  --  Rotation is part of the bounded-log contract.  A
                  --  failed rename must abort the append: appending anyway
                  --  grows the active file forever and can also lose the
                  --  audit trail during an incident.  Propagate the error;
                  --  Event.Emit reports it without failing the commit.
                  if Sys.Managed_Size (From) >= 0 then
                     if not Sys.Rename_Managed (From, To).Ok then raise Program_Error with "event rotation rename failed"; end if;
                  end if;
               end;
               exit when I = 1;
               I := I - 1;
            end loop;
            if Sys.Managed_Size (Path) >= 0 then
               if not Sys.Rename_Managed (Path, Path & ".1").Ok then raise Program_Error with "event rotation rename failed"; end if;
            end if;
         end;
      end if;

      if not Sys.Append_Managed (Path, Line & ASCII.LF).Ok then
         raise Program_Error with "event log append failed";
      end if;
   end Append_Rotated_Unlocked;

   procedure Append_Rotated (Path : String;
                             Line : String;
                             Max  : Interfaces.Unsigned_64;
                             Kep  : Interfaces.Unsigned_32)
   is
   begin
      Append_Lock.Acquire;
      begin
         Append_Rotated_Unlocked (Path, Line, Max, Kep);
      exception
         when others =>
            Append_Lock.Release;
            raise;
      end;
      Append_Lock.Release;
   end Append_Rotated;

   ----------------------------------------------------------------
   --  compact_data (event.rs:161) — k=v pairs from a JSON object
   ----------------------------------------------------------------
   function Compact_Data (Data : String) return US.Unbounded_String
   is
      Acc : US.Unbounded_String := US.Null_Unbounded_String;
      Any : Boolean := False;

      Pos : Integer := Data'First;

      procedure Skip_Ws is
      begin
         while Pos <= Data'Last
           and then (Data (Pos) = ' ' or else Data (Pos) = ASCII.HT)
         loop
            Pos := Pos + 1;
         end loop;
      end Skip_Ws;

      --  read a "..." span, Pos on the opening quote; leaves Pos
      --  past the closing quote; Out_Text = the unescaped content
      procedure Read_String (Out_Text : out US.Unbounded_String) is
      begin
         Out_Text := US.Null_Unbounded_String;
         if Pos > Data'Last or else Data (Pos) /= '"' then
            return;
         end if;
         Pos := Pos + 1;
         while Pos <= Data'Last and then Data (Pos) /= '"' loop
            if Data (Pos) = '\'
              and then Pos < Data'Last
            then
               if Data (Pos + 1) = 'n' then
                  US.Append (Out_Text, (1 => ASCII.LF));
               elsif Data (Pos + 1) = 't' then
                  US.Append (Out_Text, (1 => ASCII.HT));
               else
                  US.Append (Out_Text, Data (Pos + 1));
               end if;
               Pos := Pos + 2;
            else
               US.Append (Out_Text, Data (Pos));
               Pos := Pos + 1;
            end if;
         end loop;
         if Pos <= Data'Last then
            Pos := Pos + 1;   --  the closing quote
         end if;
      end Read_String;

      --  read a non-string value: the raw literal (numbers,
      --  true/false/null, nested {}[] with depth tracking)
      procedure Read_Raw (Out_Text : out US.Unbounded_String) is
         Depth : Integer := 0;
      begin
         Out_Text := US.Null_Unbounded_String;
         while Pos <= Data'Last loop
            declare
               C : constant Character := Data (Pos);
            begin
               if C = '{' or else C = '[' then
                  Depth := Depth + 1;
                  US.Append (Out_Text, C);
               elsif C = '}' or else C = ']' then
                  if Depth = 0
                    and then C = '}'
                  then
                     exit;   --  end of this object
                  end if;
                  Depth := Depth - 1;
                  US.Append (Out_Text, C);
               elsif C = ',' and then Depth = 0 then
                  exit;
               else
                  US.Append (Out_Text, C);
               end if;
            end;
            Pos := Pos + 1;
         end loop;
      end Read_Raw;

   begin
      if Data'Length = 0 or else Data (Data'First) /= '{' then
         --  as_object() is None: no mirror suffix
         return US.Null_Unbounded_String;
      end if;
      Pos := Data'First + 1;
      loop
         Skip_Ws;
         exit when Pos > Data'Last or else Data (Pos) = '}';
         declare
            Key : US.Unbounded_String;
            Val : US.Unbounded_String;
            Is_Str : Boolean;
         begin
            Read_String (Key);
            Skip_Ws;
            if Pos <= Data'Last and then Data (Pos) = ':' then
               Pos := Pos + 1;
            end if;
            Skip_Ws;
            if Pos <= Data'Last and then Data (Pos) = '"' then
               Is_Str := True;
               Read_String (Val);
            else
               Is_Str := False;
               Read_Raw (Val);
            end if;
            --  Value::String -> the content; other -> to_string();
            --  both reduce to Val here.  Empty and "null" drop.
            if Txt (Val)'Length > 0
              and then Txt (Val) /= "null"
            then
               if Any then
                  US.Append (Acc, " ");
               end if;
               Any := True;
               if Has_Space (Txt (Val)) then
                  US.Append (Acc, Txt (Key) & "="""
                    & Txt (Val) & """");
               else
                  US.Append (Acc, Txt (Key) & "=" & Txt (Val));
               end if;
            end if;
            pragma Unreferenced (Is_Str);
         end;
         Skip_Ws;
         if Pos <= Data'Last and then Data (Pos) = ',' then
            Pos := Pos + 1;
         else
            exit;
         end if;
      end loop;
      if not Any then
         return US.Null_Unbounded_String;
      end if;
      return Acc;
   end Compact_Data;

   ----------------------------------------------------------------
   --  emit (event.rs:102)
   ----------------------------------------------------------------
   procedure Write_Event (E : Omnid.Public_Event.Event; S : Sev) is
      package P renames Omnid.Public_Event;
      Ev : constant String := P.Tag (E);
      Msg : constant String := P.Message (E);
      Data : constant String := P.Data (E);
      Line : constant String :=
        "{""data"":" & Data
        & ",""ev"":" & Omnid.Jsonx.Jstr (Ev)
        & ",""msg"":" & Omnid.Jsonx.Jstr (Msg)
        & ",""sev"":" & Omnid.Jsonx.Jstr (As_Str (S))
        & ",""ts"":""" & Rfc3339_Now & """}";
      Extra : constant US.Unbounded_String :=
        Compact_Data (Data);
   begin
      begin
         Append_Rotated (Log_Path, Line,
                         Interfaces.Unsigned_64 (Max_Bytes),
                         Interfaces.Unsigned_32 (Keep));
      exception
         when E : others =>
            --  best effort: complain once per process, retaining the
            --  filesystem exception needed to diagnose an observability
            --  failure without exposing event content.
            declare
               First : Boolean;
            begin
               Complaint_Lock.Claim (First);
               if First then
                  Sys.Syslog (4, "event log append failed: "
                    & Ada.Exceptions.Exception_Message (E)
                    & " (further failures silent)");
               end if;
            end;
      end;
      --  the syslog mirror: EV=<token> <msg> [k=v ...]
      declare
         SB : US.Unbounded_String := +"EV=" & Ev & " " & Msg;
      begin
         if Txt (Extra)'Length > 0 then
            US.Append (SB, " " & Txt (Extra));
         end if;
         if Omnid.Boundary.Public_Output.Printable (Txt (SB), Omnid.Boundary.Public_Output.Field) then
            Sys.Syslog (Syslog_Level (S), Txt (SB));
         else
            Sys.Syslog (Syslog_Level (S), "EV=" & Ev & " " & Msg);
         end if;
      end;
   end Write_Event;

   procedure Emit (Ev : String; Msg : String; Data : String; S : Sev := Info) is
      E : constant Omnid.Public_Event.Event := Omnid.Public_Event.Prepare (Ev, Msg, Data);
   begin
      if Omnid.Public_Event.Accepted (E) then Write_Event (E, S);
      else Sys.Syslog (4, "omnid: invalid public event suppressed"); end if;
   end Emit;

   ----------------------------------------------------------------
   --  tail (event.rs:189)
   ----------------------------------------------------------------
   function Tail_Unlocked
     (N : Natural; Min : Sev; Raw : Boolean) return Tail_Result
   is
      package L renames Omnid.Boundary.Logs;
      package Jx renames Omnid.Jsonx;
      package J renames Omnid.Jsonx;
      use type L.Verdict; use type L.Read_Status;
      use type Jx.Json_Kind;
      use type Ada.Containers.Count_Type;
      Rr : constant Sys.Read_Result := Sys.Read_Regfile_Capped (Log_Path, Sys.Event_Read_Cap);
      Read_State : constant L.Read_Status :=
        (if Rr.Kind = Sys.Read_Absent then L.Absent elsif Rr.Kind = Sys.Read_Ok then L.Available else L.Unreadable);
      Wanted : constant Natural := Natural'Min (N, 4096);
      Lines_A : array (1 .. 4096) of US.Unbounded_String;
      Stored : Natural := 0;
      Minimum : constant L.Severity :=
        (case Min is when Debug => L.Debug, when Info => L.Info, when Note => L.Note,
         when Warn => L.Warn, when Err => L.Error, when Crit => L.Crit);
      function Get_String (V : Jx.Json_Value; Name : String) return US.Unbounded_String is
         C : constant Jx.Json_Object_Maps.Cursor := V.O.Find (Name);
         use type Jx.Json_Object_Maps.Cursor;
      begin
         if C = Jx.Json_Object_Maps.No_Element or else Jx.Json_Object_Maps.Element (C).Kind /= Jx.J_Str then
            return US.Null_Unbounded_String;
         end if;
         return Jx.Json_Object_Maps.Element (C).S;
      end Get_String;
      function Exact_Object (V : Jx.Json_Value) return Boolean is
         use type Jx.Json_Kind;
         use type Jx.Json_Object_Maps.Cursor;
      begin
         if V.Kind /= J.J_Obj or else V.O.Length /= 5 then return False; end if;
         for It in V.O.Iterate loop
            declare
               Name : constant String := Jx.Json_Object_Maps.Key (It);
               Value : constant Jx.Json_Ref := Jx.Json_Object_Maps.Element (It);
            begin
               if Name not in "data" | "ev" | "msg" | "sev" | "ts" then return False; end if;
               if Name = "data" then
                  if Value.Kind /= J.J_Obj then return False; end if;
               elsif Value.Kind /= J.J_Str then return False; end if;
            end;
         end loop;
         return True;
      end Exact_Object;
   begin
      if L.File_Policy (Read_State) = L.Empty then return (True, US.Null_Unbounded_String, US.Null_Unbounded_String); end if;
      if L.File_Policy (Read_State) = L.Unreadable then
         return (False, +"event log unreadable or not a bounded regular UTF-8 file", US.Null_Unbounded_String);
      end if;
      declare
         Text : constant String := Txt (Rr.Content);
         Pos : Natural := Text'First;
         Record_Number : Natural := 0;
      begin
         while Pos <= Text'Last loop
            declare
               Endl : Natural := Pos;
            begin
               while Endl <= Text'Last and then Text (Endl) /= ASCII.LF loop Endl := Endl + 1; end loop;
               declare
                  Line : constant String := Trim_Ws (Text (Pos .. Endl - 1));
               begin
                  if Line'Length /= 0 then
                     Record_Number := Record_Number + 1;
                     declare
                        P : Jx.Parse_Result := Jx.Parse_Ok (Line);
                     begin
                        if not P.Ok or else not Exact_Object (P.Value) then
                           Jx.Free_Json (P.Value);
                           return (False, +("event log record" & Natural'Image (Record_Number) & " has an invalid schema"), US.Null_Unbounded_String);
                        end if;
                        declare
                           Tag : constant String := Txt (Get_String (P.Value, "ev"));
                           Msg : constant String := Txt (Get_String (P.Value, "msg"));
                           Sev : constant String := Txt (Get_String (P.Value, "sev"));
                           Ts : constant String := Txt (Get_String (P.Value, "ts"));
                           Data_Text : constant String := Jx.To_Compact (P.Value.O.Element ("data").all);
                           Admitted : constant L.Verdict := L.Admit
                             (P.Ok and then Exact_Object (P.Value), Omnid.Public_Event.Acceptable_Data (Data_Text), Tag, Msg, Sev, Ts);
                        begin
                           if Admitted /= L.Accepted then
                              Jx.Free_Json (P.Value);
                              return (False, +("event log record" & Natural'Image (Record_Number) & " failed public-data admission"), US.Null_Unbounded_String);
                           end if;
                           if L.Passes (Sev, Minimum) and then Wanted > 0 then
                              declare Out_Line : US.Unbounded_String; begin
                                 if Raw then Out_Line := +Line;
                                 else
                                    Out_Line := +Ts & " " & Pad5 (Sev) & " " & Tag & " " & Msg;
                                    declare Compact : constant String := Txt (Compact_Data (Data_Text)); begin
                                       if Compact'Length > 0 then US.Append (Out_Line, " " & Compact); end if;
                                    end;
                                 end if;
                                 if Stored = 4096 then
                                    for K in 1 .. 4095 loop Lines_A (K) := Lines_A (K + 1); end loop;
                                    Stored := 4095;
                                 end if;
                                 Stored := Stored + 1; Lines_A (Stored) := Out_Line;
                              end;
                           end if;
                        end;
                        Jx.Free_Json (P.Value);
                     end;
                  end if;
               end;
               Pos := Endl + 1;
            end;
         end loop;
      end;
      declare Result_Text : US.Unbounded_String; begin
         for K in Natural'Max (1, Stored - Wanted + 1) .. Stored loop
            US.Append (Result_Text, Txt (Lines_A (K)) & ASCII.LF);
         end loop;
         return (True, US.Null_Unbounded_String, Result_Text);
      end;
   end Tail_Unlocked;

   function Tail (N : Natural; Min : Sev; Raw : Boolean) return Tail_Result
   is
      Result : Tail_Result;
   begin
      if N = 0 then
         return (Ok => True, Err => US.Null_Unbounded_String,
                 Lines => US.Null_Unbounded_String);
      end if;
      Append_Lock.Acquire;
      begin
         Result := Tail_Unlocked (N, Min, Raw);
      exception
         when others =>
            Append_Lock.Release;
            raise;
      end;
      Append_Lock.Release;
      return Result;
   end Tail;



   --  the raw {"...": <object>} span for the data field (so
   --  Compact_Data sees exactly the object text)

end Omnid.Event;