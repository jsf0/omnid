--  w4_event_test — the W4.6.1 event + diff differential harness
--  (Ada side).  Mirrors the oracle's event_mode case for case:
--  the rfc3339 known answers, the Sev matrix, emit variants over
--  the per-side OMNID_EVENT_LOG (ts masked IN-MODE, identically
--  on both sides), the syslog mirror grep, the 1 MiB rotation
--  with generation shift, the tail matrix over a seeded log, and
--  the LCS diff cases.
with Ada.Command_Line;
with Ada.Directories;
with Ada.Sequential_IO;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Omnid.Cfg;
with Omnid.Diff;
with Omnid.Event;
with Omnid.Sys;

procedure W4_Event_Test is

   package US    renames Ada.Strings.Unbounded;
   package Cfg   renames Omnid.Cfg;
   package Ev    renames Omnid.Event;
   package Df    renames Omnid.Diff;
   package Sys   renames Omnid.Sys;

   Root : constant String := Ada.Command_Line.Argument (1);
   Logdir : constant String := Root & "/log";
   Evlog : constant String := Logdir & "/events.jsonl";

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   function Txt (U : US.Unbounded_String) return String
     renames US.To_String;

   procedure P (Line : String) is
   begin
      Ada.Text_IO.Put_Line (Line);
   end P;

   function Dq (S : String) return String is
      Acc : US.Unbounded_String;
   begin
      US.Append (Acc, '"');
      for I in S'Range loop
         if S (I) = '\' then
            US.Append (Acc, "\\");
         elsif S (I) = '"' then
            US.Append (Acc, "\");
            US.Append (Acc, '"');
         elsif S (I) = ASCII.LF then
            US.Append (Acc, "\n");
         elsif S (I) = ASCII.CR then
            US.Append (Acc, "\r");
         elsif S (I) = ASCII.HT then
            US.Append (Acc, "\t");
         else
            US.Append (Acc, S (I));
         end if;
      end loop;
      US.Append (Acc, '"');
      return US.To_String (Acc);
   end Dq;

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

   function Has_Sub (S : String; Lit : String) return Boolean is
     (Find_Sub (S, Lit) > 0);

   --  the ts masker (identical both sides)
   function Mask (Line : String) return String is
      F : constant Integer := Find_Sub (Line, """ts"":""");
   begin
      if F = 0 then
         return Line;
      end if;
      declare
         Rest : constant String :=
           Line (F + 6 .. Line'Last);
         J : constant Integer := Find_Sub (Rest, """");
      begin
         if J = 0 then
            return Line;
         end if;
         return Line (Line'First .. F + 5) & "TS"
           & Rest (J .. Rest'Last);
      end;
   end Mask;

   package ChIO is new Ada.Sequential_IO (Character);
   function Read_Or_Empty (Path : String) return String is
      F   : ChIO.File_Type;
      Acc : US.Unbounded_String;
      C   : Character;
   begin
      if not Ada.Directories.Exists (Path) then
         return "";
      end if;
      ChIO.Open (F, ChIO.In_File, Path);
      while not ChIO.End_Of_File (F) loop
         ChIO.Read (F, C);
         US.Append (Acc, C);
      end loop;
      ChIO.Close (F);
      return US.To_String (Acc);
   exception
      when others =>
         return "";
   end Read_Or_Empty;

   function Split_Lines (S : String) return Cfg.Str_Vector.Vector is
      V   : Cfg.Str_Vector.Vector;
      Pos : Integer := S'First;
   begin
      while Pos <= S'Last loop
         declare
            Endl : Integer := Pos;
         begin
            while Endl <= S'Last and then S (Endl) /= ASCII.LF loop
               Endl := Endl + 1;
            end loop;
            Cfg.Str_Vector.Append (V, S (Pos .. Endl - 1));
            Pos := Endl + 1;
         end;
      end loop;
      return V;
   end Split_Lines;

   function Trim (S : String) return String is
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
   end Trim;

   procedure Dump (Tag : String; Path : String) is
   begin
      for L of Split_Lines (Read_Or_Empty (Path)) loop
         if Trim (L)'Length > 0 then
            P (Tag & ".log=" & Mask (L));
         end if;
      end loop;
   end Dump;



   --  split on LF (no strip — the raw line text)


   --  the {:?} of a Vec<String> over the joined tail lines
   function Vec_Debug_Joined (Joined : US.Unbounded_String)
     return String is
      Acc : US.Unbounded_String;
      use Cfg.Str_Vector;
      --  NOTE: the vector MUST be hoisted into a constant — a
      --  cursor into a function-result temporary (First (F (X)))
      --  points at an object finalized before the body runs, and
      --  the iteration reads a dead container (empty on GNAT 16)
      Sv : constant Cfg.Str_Vector.Vector :=
        Split_Lines (Txt (Joined));
      C : Cursor := First (Sv);
      F : Boolean := True;
   begin
      US.Append (Acc, "[");
      while Has_Element (C) loop
         if not F then
            US.Append (Acc, ", ");
         end if;
         F := False;
         US.Append (Acc, Dq (Element (C)));
         C := Next (C);
      end loop;
      US.Append (Acc, "]");
      return US.To_String (Acc);
   end Vec_Debug_Joined;

   procedure Write_Seed (Path : String; Content : String) is
      W : constant Sys.Op_Status :=
        Sys.Atomic_Write (Path, Content, 8#600#);
      pragma Unreferenced (W);
   begin
      null;
   end Write_Seed;

   procedure Insert_Sorted (V : in out Cfg.Str_Vector.Vector;
                            S : String)
   is
      use Cfg.Str_Vector;
      C   : Cursor := First (V);
      Pos : Positive := 1;
   begin
      while Has_Element (C) and then Element (C) < S loop
         C := Next (C);
         Pos := Pos + 1;
      end loop;
      if Has_Element (C) and then Element (C) = S then
         return;
      end if;
      Insert (V, Pos, S);
   end Insert_Sorted;

   function U64_Img (V : Interfaces.Unsigned_64) return String is
      S : constant String := Interfaces.Unsigned_64'Image (V);
   begin
      if S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end U64_Img;

   function U32_Img (V : Interfaces.Unsigned_32) return String is
      S : constant String := Interfaces.Unsigned_32'Image (V);
   begin
      if S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end U32_Img;

begin
   Ada.Directories.Create_Path (Logdir);

   --  ---- rfc.* : the published known answers
   P ("rfc.k0=" & Ev.Rfc3339 (0));
   P ("rfc.k1=" & Ev.Rfc3339 (1794281090));
   P ("rfc.k2=" & Ev.Rfc3339 (1709208000));
   P ("rfc.k3=" & Ev.Rfc3339 (1735689600));

   --  ---- sev.* : the matrix
   P ("sev.debug=" & Ev.As_Str (Ev.Debug) & "/"
     & U32_Img (Interfaces.Unsigned_32 (Ev.Syslog_Level (Ev.Debug))));
   P ("sev.info=" & Ev.As_Str (Ev.Info) & "/"
     & U32_Img (Interfaces.Unsigned_32 (Ev.Syslog_Level (Ev.Info))));
   P ("sev.note=" & Ev.As_Str (Ev.Note) & "/"
     & U32_Img (Interfaces.Unsigned_32 (Ev.Syslog_Level (Ev.Note))));
   P ("sev.warn=" & Ev.As_Str (Ev.Warn) & "/"
     & U32_Img (Interfaces.Unsigned_32 (Ev.Syslog_Level (Ev.Warn))));
   P ("sev.err=" & Ev.As_Str (Ev.Err) & "/"
     & U32_Img (Interfaces.Unsigned_32 (Ev.Syslog_Level (Ev.Err))));
   P ("sev.crit=" & Ev.As_Str (Ev.Crit) & "/"
     & U32_Img (Interfaces.Unsigned_32 (Ev.Syslog_Level (Ev.Crit))));
   --  the from_name none-arm (the port's total form maps unknown
   --  to Debug; the *_Ok probe carries the Option semantics)
   if Ev.From_Name_Ok ("bogus") then
      P ("sev.bogus=some");
   else
      P ("sev.bogus=none");
   end if;

   --  ---- e.* : emit variants (compact_data coverage); the data
   --  texts are the exact serde-serialized forms
   Ev.Emit ("W46TEST1", "str val case", "{""key"":""val""}",
            Ev.Note);
   Ev.Emit ("W46TEST2", "num case", "{""seq"":7}", Ev.Info);
   Ev.Emit ("W46TEST3", "null and empty",
            "{""a"":null,""b"":"""",""c"":""x""}", Ev.Warn);
   Ev.Emit ("W46TEST4", "spaces quoted",
            "{""d"":12,""k"":""a b""}", Ev.Err);
   Ev.Emit ("W46TEST5", "empty object", "{}", Ev.Crit);
   Ev.Emit ("W46TEST6", "not an object", "[1,2]", Ev.Debug);
   Dump ("e", Evlog);

   --  ---- e.syslog : the mirror line reaches the system log
   Ev.Emit ("W46TEST7", "mirror ok", "{""seq"":9}", Ev.Note);
   delay 1.0;
   declare
      Msgs : constant String := Read_Or_Empty ("/var/log/messages");
   begin
      if Has_Sub (Msgs, "EV=W46TEST7 mirror ok seq=9") then
         P ("e.syslog=yes");
      else
         P ("e.syslog=no");
      end if;
   end;

   --  ---- rot.* : the 1 MiB rotation, keep 5
   for G in 0 .. 5 loop
      declare
         Name : constant String :=
           (if G = 0 then "events.jsonl"
            else "events.jsonl." & U32_Img (Interfaces.Unsigned_32 (G)));
         Path : constant String := Logdir & "/" & Name;
      begin
         if Ada.Directories.Exists (Path) then
            Ada.Directories.Delete_File (Path);
         end if;
      end;
   end loop;
   declare
      Pad : constant String (1 .. 1000) := (others => 'x');
      Big : US.Unbounded_String := US.Null_Unbounded_String;
   begin
      for I in 0 .. 1099 loop
         US.Append (Big, "{""seq"":" & U32_Img (Interfaces.Unsigned_32 (I))
           & ",""pad"":""" & Pad & """}"
           & ASCII.LF);
      end loop;
      Write_Seed (Evlog, US.To_String (Big));
   end;
   Write_Seed (Logdir & "/events.jsonl.1", "{""old"":1}" & ASCII.LF);
   Write_Seed (Logdir & "/events.jsonl.2", "{""old"":2}" & ASCII.LF);
   Ev.Emit ("W46ROT", "rotation", "{""n"":1}", Ev.Info);
   declare
      Names : Cfg.Str_Vector.Vector;
      use Ada.Directories;
      Search : Search_Type;
      Ent : Directory_Entry_Type;
   begin
      Start_Search (Search, Logdir, "");
      while More_Entries (Search) loop
         Get_Next_Entry (Search, Ent);
         if Simple_Name (Ent) /= "." and then Simple_Name (Ent) /= ".."
         then
            Insert_Sorted (Names, Simple_Name (Ent));
         end if;
      end loop;
      End_Search (Search);
      declare
         use Cfg.Str_Vector;
         C : Cursor := First (Names);
      begin
         while Has_Element (C) loop
            declare
               Path : constant String :=
                 Logdir & "/" & Element (C);
               Sz : constant Interfaces.Unsigned_64 :=
                 Interfaces.Unsigned_64 (Size (Path));
            begin
               P ("rot.file=" & Element (C) & " size=" & U64_Img (Sz));
            end;
            C := Next (C);
         end loop;
      end;
   end;
   for G in 1 .. 3 loop
      declare
         Name : constant String :=
           "events.jsonl." & U32_Img (Interfaces.Unsigned_32 (G));
         First : US.Unbounded_String := US.Null_Unbounded_String;
      begin
         for L of Split_Lines (Read_Or_Empty (Logdir & "/" & Name)) loop
            First := +L;
            exit;
         end loop;
         P ("rot." & Name & ".first=" & Txt (First));
      end;
   end loop;
   Dump ("rot.live", Evlog);

   --  ---- t.* : tail over a seeded log
   declare
      Tp : constant String := Logdir & "/tail.jsonl";
   begin
      Ev.Set_Log_Path (Tp);
      Write_Seed (Tp,
        "{""data"":{""seq"":1},""ev"":""A"",""msg"":""first"",""sev"":""note"",""ts"":""2026-01-01T00:00:00Z""}" & ASCII.LF
        & "{""data"":{},""ev"":""B"",""msg"":""second"",""sev"":""info"",""ts"":""2026-01-01T00:00:01Z""}" & ASCII.LF
        & "{""ts"": ""t"", ""sev"": ""note""" & ASCII.LF
        & ASCII.LF
        & "{""data"":{""k"":""v v"",""n"":null},""ev"":""C"",""msg"":""third"",""sev"":""warn"",""ts"":""2026-01-01T00:00:02Z""}" & ASCII.LF
        & "{""data"":{""x"":""""},""ev"":""D"",""msg"":""fourth"",""sev"":""crit"",""ts"":""2026-01-01T00:00:03Z""}" & ASCII.LF);
      P ("t.all=" & Vec_Debug_Joined
        (Ev.Tail (10, Ev.Debug, False).Lines));
      P ("t.warn=" & Vec_Debug_Joined
        (Ev.Tail (10, Ev.Warn, False).Lines));
      P ("t.raw=" & Vec_Debug_Joined
        (Ev.Tail (10, Ev.Debug, True).Lines));
      P ("t.two=" & Vec_Debug_Joined
        (Ev.Tail (2, Ev.Debug, False).Lines));
      P ("t.zero=" & Vec_Debug_Joined
        (Ev.Tail (0, Ev.Debug, False).Lines));
      Ev.Set_Log_Path (Logdir & "/missing.jsonl");
      P ("t.absent=" & Vec_Debug_Joined
        (Ev.Tail (10, Ev.Debug, False).Lines));
      Ev.Set_Log_Path (Evlog);
   end;

   --  ---- dif.* : the LCS diff
   declare
      procedure Show (Tag : String; A, B : String) is
         R : constant Df.Str_Result := Df.Unified (A, B);
      begin
         if R.Ok then
            P (Tag & "=" & Dq (Txt (R.Text)));
         else
            P (Tag & "=err:" & Txt (R.Text));
         end if;
      end Show;
   begin
      Show ("dif.remadd", "a" & ASCII.LF & "b" & ASCII.LF & "c" & ASCII.LF,
            "a" & ASCII.LF & "c" & ASCII.LF & "d" & ASCII.LF);
      Show ("dif.same", "x" & ASCII.LF, "x" & ASCII.LF);
      Show ("dif.aempty", "", "a" & ASCII.LF & "b" & ASCII.LF);
      Show ("dif.bempty", "a" & ASCII.LF & "b" & ASCII.LF, "");
      Show ("dif.tie", "a" & ASCII.LF & "x" & ASCII.LF & "b" & ASCII.LF,
            "a" & ASCII.LF & "y" & ASCII.LF & "b" & ASCII.LF);
      Show ("dif.crlf", "a" & ASCII.CR & ASCII.LF & "b" & ASCII.CR & ASCII.LF,
            "a" & ASCII.CR & ASCII.LF & "c" & ASCII.CR & ASCII.LF);
      Show ("dif.multi",
            "l1" & ASCII.LF & "l2" & ASCII.LF & "l3" & ASCII.LF
            & "l4" & ASCII.LF & "l5" & ASCII.LF,
            "l1" & ASCII.LF & "l9" & ASCII.LF & "l3" & ASCII.LF
            & "l4" & ASCII.LF & "l5" & ASCII.LF);
   end;

end W4_Event_Test;
