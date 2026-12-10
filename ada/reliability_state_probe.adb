with Ada.Command_Line;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Omnid.Event;
with Omnid.Store;
with Omnid.Sys;

procedure Reliability_State_Probe is
   package St renames Omnid.Store;
   package Sys renames Omnid.Sys;
   package Ev renames Omnid.Event;
   package US renames Ada.Strings.Unbounded;
   use type Sys.Read_Kind;
   use type Interfaces.Unsigned_64;

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   Mode : constant String := Ada.Command_Line.Argument (1);
   Root : constant String := Ada.Command_Line.Argument (2);

   function Img (N : Interfaces.Unsigned_64) return String is
      S : constant String := Interfaces.Unsigned_64'Image (N);
   begin
      if S'Length > 0 and then S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end Img;

   procedure P (Line : String) is
   begin
      Ada.Text_IO.Put_Line (Line);
   end P;
begin
   if Mode = "history" then
      declare
         S : constant St.Store_T := St.At_Root (Root);
         E1 : constant St.Hist_Entry_T :=
           (Seq => 1, Ts => 1, Txn_Id => +"toriginal",
            Comment => +"original", File => +"1.conf", Sha256 => +"a");
         W1 : Sys.Op_Status;
      begin
         St.Ensure (S);
         W1 := St.Append_History (S, E1, "ORIGINAL-ROLLBACK-BLOB");
         P ("seed-ok=" & Boolean'Image (W1.Ok));
         declare
            Bad : constant Sys.Op_Status := Sys.Atomic_Write
              (US.To_String (S.Hist_Dir) & "/index.json", "{broken", 8#600#);
            Seq : constant Interfaces.Unsigned_64 := St.Next_Seq (S);
            E2 : constant St.Hist_Entry_T :=
              (Seq => Seq, Ts => 2, Txn_Id => +"treplacement",
               Comment => +"replacement", File => +(Img (Seq) & ".conf"),
               Sha256 => +"b");
            W2 : Sys.Op_Status;
         begin
            P ("corrupt-write-ok=" & Boolean'Image (Bad.Ok));
            P ("next-seq=" & Img (Seq));
            W2 := St.Append_History (S, E2, "REPLACEMENT-BLOB");
            P ("append-after-corrupt-ok=" & Boolean'Image (W2.Ok));
            declare
               Rd : constant Sys.Read_Result := St.History_Blob (S, "1.conf");
               H : constant St.Hist_Result := St.History (S);
            begin
               if Rd.Kind = Sys.Read_Ok then
                  P ("rollback-blob=" & US.To_String (Rd.Content));
               else
                  P ("rollback-blob=UNREADABLE");
               end if;
               P ("history-ok-after=" & Boolean'Image (H.Ok));
               if H.Ok then
                  P ("history-len-after="
                     & Img (Interfaces.Unsigned_64 (H.Entries.Length)));
               end if;
            end;
         end;
      end;
   elsif Mode = "event" then
      declare
         Raised : Boolean := False;
      begin
         begin
            Ev.Append_Rotated (Root, "APPEND-AFTER-FAILED-ROTATION", 20, 5);
         exception
            when others => Raised := True;
         end;
         P ("rotation-raised=" & Boolean'Image (Raised));
         declare
            Rd : constant Sys.Read_Result := Sys.Read_Regfile (Root);
         begin
            if Rd.Kind = Sys.Read_Ok then
               P ("active-log-bytes="
                  & Img (Interfaces.Unsigned_64 (US.Length (Rd.Content))));
            else
               P ("active-log=UNREADABLE");
            end if;
         end;
      end;
   else
      P ("unknown mode");
      Ada.Command_Line.Set_Exit_Status (2);
   end if;
end Reliability_State_Probe;
