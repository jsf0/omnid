--  Omnid.Diff body — see omnid-diff.ads.
with Ada.Strings.Unbounded;
with Interfaces;

package body Omnid.Diff is

   package US renames Ada.Strings.Unbounded;
   use type US.Unbounded_String;

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   use type Interfaces.Unsigned_32;

   Max_Table : constant := Max_Lines + 1;
   subtype Row_Range is Natural range 0 .. Max_Table;
   type Dp_Row is array (Row_Range) of Interfaces.Unsigned_32;
   type Dp_Table is array (Row_Range) of Dp_Row;

   --  .lines() semantics (the established idiom): LF split, one
   --  trailing CR of a CRLF terminator stripped, final lone CR
   --  kept, no phantom trailing line
   function Lines_Count (S : String) return Natural is
      N   : Natural := 0;
      Pos : Integer := S'First;
   begin
      if S'Length = 0 then
         return 0;
      end if;
      while Pos <= S'Last loop
         declare
            Endl : Integer := Pos;
         begin
            while Endl <= S'Last and then S (Endl) /= ASCII.LF loop
               Endl := Endl + 1;
            end loop;
            N := N + 1;
            Pos := Endl + 1;
         end;
      end loop;
      return N;
   end Lines_Count;

   procedure Get_Line
     (S    : String;
      Idx  : Positive;
      Line : out US.Unbounded_String)
   is
      Pos : Integer := S'First;
      K   : Natural := 0;
   begin
      Line := US.Null_Unbounded_String;
      while Pos <= S'Last loop
         declare
            Endl : Integer := Pos;
         begin
            while Endl <= S'Last and then S (Endl) /= ASCII.LF loop
               Endl := Endl + 1;
            end loop;
            K := K + 1;
            if K = Idx then
               declare
                  Raw : constant String := S (Pos .. Endl - 1);
                  Core : constant String :=
                    (if Raw'Length > 0
                       and then Raw (Raw'Last) = ASCII.CR
                     then Raw (Raw'First .. Raw'Last - 1)
                     else Raw);
               begin
                  Line := +Core;
                  return;
               end;
            end if;
            Pos := Endl + 1;
         end;
      end loop;
   end Get_Line;

   function Unified (A, B : String) return Str_Result
   is
      N : constant Natural := Lines_Count (A);
      M : constant Natural := Lines_Count (B);
   begin
      if N > Max_Lines or else M > Max_Lines then
         return (Ok => False, Changed => False,
                 Text => +"input exceeds Max_Lines");
      end if;
      declare
         Al : array (1 .. N) of US.Unbounded_String;
         Bl : array (1 .. M) of US.Unbounded_String;
         Dp : Dp_Table := (others => (others => 0));
         Acc : US.Unbounded_String;
         Dels : Natural := 0;
         Adds : Natural := 0;
         I : Natural := 0;
         J : Natural := 0;
      begin
         for K in 1 .. N loop
            Get_Line (A, K, Al (K));
         end loop;
         for K in 1 .. M loop
            Get_Line (B, K, Bl (K));
         end loop;

         --  O(n*m) LCS table (dp[i][j] = LCS of al[i..], bl[j..])
         for Di in reverse 0 .. N - 1 loop
            for Dj in reverse 0 .. M - 1 loop
               if Al (Di + 1) = Bl (Dj + 1) then
                  Dp (Di)(Dj) := Dp (Di + 1)(Dj + 1) + 1;
               else
                  Dp (Di)(Dj) :=
                    (if Dp (Di + 1)(Dj) >= Dp (Di)(Dj + 1)
                     then Dp (Di + 1)(Dj)
                     else Dp (Di)(Dj + 1));
               end if;
            end loop;
         end loop;

         --  the walk (the deletion-first tie-break ported exactly)
         while I < N and then J < M loop
            if Al (I + 1) = Bl (J + 1) then
               I := I + 1;
               J := J + 1;
            elsif Dp (I + 1)(J) >= Dp (I)(J + 1) then
               US.Append (Acc, "  - "
                 & US.To_String (Al (I + 1)) & ASCII.LF);
               Dels := Dels + 1;
               I := I + 1;
            else
               US.Append (Acc, "  + "
                 & US.To_String (Bl (J + 1)) & ASCII.LF);
               Adds := Adds + 1;
               J := J + 1;
            end if;
         end loop;
         while I < N loop
            US.Append (Acc, "  - "
              & US.To_String (Al (I + 1)) & ASCII.LF);
            Dels := Dels + 1;
            I := I + 1;
         end loop;
         while J < M loop
            US.Append (Acc, "  + "
              & US.To_String (Bl (J + 1)) & ASCII.LF);
            Adds := Adds + 1;
            J := J + 1;
         end loop;
         if Dels = 0 and then Adds = 0 then
            US.Append (Acc, "  (no changes)" & ASCII.LF);
         end if;
         return (Ok => True, Changed => Dels /= 0 or else Adds /= 0,
                 Text => Acc);
      end;
   end Unified;

end Omnid.Diff;
