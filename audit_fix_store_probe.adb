with Ada.Command_Line;
with Ada.Containers;
with Ada.Directories;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Omnid.Store;
with Omnid.Sys;

procedure Audit_Fix_Store_Probe is
   package US renames Ada.Strings.Unbounded;
   package St renames Omnid.Store;
   package Sys renames Omnid.Sys;

   use type Ada.Containers.Count_Type;

   function "+" (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   procedure Put (S : String) renames Ada.Text_IO.Put_Line;

   function Repeat (C : Character; N : Natural) return String is
      R : String (1 .. N) := (others => C);
   begin
      return R;
   end Repeat;

   function Repeat_Text (Text : String; N : Natural)
     return US.Unbounded_String
   is
      Acc : US.Unbounded_String;
   begin
      for I in 1 .. N loop
         US.Append (Acc, Text);
      end loop;
      return Acc;
   end Repeat_Text;

   procedure Pending_Low_Surrogate (Root : String) is
      S : constant St.Store_T := St.At_Root (Root);
      J : constant String := "{" & ASCII.LF
        & "  ""txn_id"": ""t000000000001""," & ASCII.LF
        & "  ""deadline"": 1," & ASCII.LF
        & "  ""prev_state_hash"": """ & Repeat ('0', 64) & """," & ASCII.LF
        & "  ""prev_blob"": ""\uDC00""," & ASCII.LF
        & "  ""ts"": 1" & ASCII.LF
        & "}" & ASCII.LF;
   begin
      St.Ensure (S);
      declare
         W : constant Sys.Op_Status :=
           Sys.Atomic_Write (US.To_String (S.Pending_Path), J, 8#600#);
         R : constant St.Pending_Result := St.Read_Pending (S);
      begin
         if not W.Ok then
            Put ("pending-write=failed,error=" & US.To_String (W.Err));
            Ada.Command_Line.Set_Exit_Status (2);
         elsif R.Ok and then R.Present then
            Put ("pending-low-surrogate=accepted");
            Ada.Command_Line.Set_Exit_Status (1);
         else
            Put ("pending-low-surrogate=rejected");
         end if;
      end;
   end Pending_Low_Surrogate;

   procedure Pending_Raw_Invalid (Root : String) is
      S : constant St.Store_T := St.At_Root (Root);
      J : constant String := "{" & ASCII.LF
        & "  ""txn_id"": ""t000000000001""," & ASCII.LF
        & "  ""deadline"": 1," & ASCII.LF
        & "  ""prev_state_hash"": """ & Repeat ('0', 64) & """," & ASCII.LF
        & "  ""prev_blob"": """ & (1 => Character'Val (16#FF#)) & """," & ASCII.LF
        & "  ""ts"": 1" & ASCII.LF
        & "}" & ASCII.LF;
   begin
      St.Ensure (S);
      declare
         W : constant Sys.Op_Status :=
           Sys.Atomic_Write (US.To_String (S.Pending_Path), J, 8#600#);
         R : constant St.Pending_Result := St.Read_Pending (S);
      begin
         Put ("pending-raw-invalid-write=" & W.Ok'Image
           & ",read_ok=" & R.Ok'Image);
         if not W.Ok or else R.Ok then
            Ada.Command_Line.Set_Exit_Status (1);
         end if;
      end;
   end Pending_Raw_Invalid;

   procedure Pending_Valid_Unicode (Root : String) is
      S : constant St.Store_T := St.At_Root (Root);
      J : constant String := "{" & ASCII.LF
        & "  ""txn_id"": ""t000000000001""," & ASCII.LF
        & "  ""deadline"": 1," & ASCII.LF
        & "  ""prev_state_hash"": """ & Repeat ('0', 64) & """," & ASCII.LF
        & "  ""prev_blob"": ""\uD83D\uDE00\u00E9""," & ASCII.LF
        & "  ""ts"": 1" & ASCII.LF
        & "}" & ASCII.LF;
   begin
      St.Ensure (S);
      declare
         W : constant Sys.Op_Status :=
           Sys.Atomic_Write (US.To_String (S.Pending_Path), J, 8#600#);
         R : constant St.Pending_Result := St.Read_Pending (S);
      begin
         Put ("pending-valid-unicode-write=" & W.Ok'Image
           & ",read_ok=" & R.Ok'Image
           & ",utf8=" & Boolean'(R.Ok and then R.Present
             and then Sys.Valid_Utf8 (US.To_String (R.P.Prev_Blob)))'Image);
         if not W.Ok or else not R.Ok or else not R.Present
           or else not Sys.Valid_Utf8 (US.To_String (R.P.Prev_Blob))
         then
            Ada.Command_Line.Set_Exit_Status (1);
         end if;
      end;
   end Pending_Valid_Unicode;

   procedure Touch (Path : String) is
      F : Ada.Text_IO.File_Type;
   begin
      Ada.Text_IO.Create (F, Ada.Text_IO.Out_File, Path);
      Ada.Text_IO.Put_Line (F, "x");
      Ada.Text_IO.Close (F);
   end Touch;

   procedure Lock_Hold (Root : String) is
      S : constant St.Store_T := St.At_Root (Root);

      procedure Hold_Op is
      begin
         Touch (Root & "/hold-entered");
         while not Ada.Directories.Exists (Root & "/release") loop
            delay 0.02;
         end loop;
      end Hold_Op;
   begin
      St.Ensure (S);
      declare
         R : constant Sys.Op_Status := St.With_Lock (S, Hold_Op'Access);
      begin
         Put ("lock-hold-status=" & R.Ok'Image
           & ",error=" & US.To_String (R.Err));
         if not R.Ok then
            Ada.Command_Line.Set_Exit_Status (2);
         end if;
      end;
   end Lock_Hold;

   procedure Lock_Try (Root : String) is
      S : constant St.Store_T := St.At_Root (Root);

      procedure Try_Op is
      begin
         Touch (Root & "/try-entered");
      end Try_Op;
   begin
      declare
         R : constant Sys.Op_Status := St.With_Lock (S, Try_Op'Access);
      begin
         Put ("lock-try-status=" & R.Ok'Image
           & ",error=" & US.To_String (R.Err));
         if not R.Ok then
            Ada.Command_Line.Set_Exit_Status (2);
         end if;
      end;
   end Lock_Try;

   procedure Lock_Once (Root : String) is
      S : constant St.Store_T := St.At_Root (Root);

      procedure No_Op is
      begin
         null;
      end No_Op;
   begin
      St.Ensure (S);
      declare
         R : constant Sys.Op_Status := St.With_Lock (S, No_Op'Access);
      begin
         Put ("lock-once-status=" & R.Ok'Image
           & ",error=" & US.To_String (R.Err));
         if not R.Ok then
            Ada.Command_Line.Set_Exit_Status (1);
         end if;
      end;
   end Lock_Once;

   procedure History_Boundary_Case
     (Root     : String;
      Comment  : US.Unbounded_String;
      Expected : Boolean;
      Txn      : String := "t000000000001")
   is
      S : constant St.Store_T := St.At_Root (Root);
      Blob : constant String := "[firewall]" & ASCII.LF & "rules = []" & ASCII.LF;
      Digest : constant Sys.Hash_Result := Sys.Sha256_Hex (Blob);
      E : constant St.Hist_Entry_T :=
        (Seq => 1, Ts => 1, Txn_Id => +Txn,
         Comment => Comment, File => +"1.conf", Sha256 => +Digest.Hex);
   begin
      St.Ensure (S);
      declare
         W : constant Sys.Op_Status := St.Append_History (S, E, Blob);
         Blob_Exists : constant Boolean := Ada.Directories.Exists
           (Root & "/var/omnid/history/1.conf");
         Index_Exists : constant Boolean := Ada.Directories.Exists
           (Root & "/var/omnid/history/index.json");
         Readback : Boolean := False;
      begin
         if W.Ok then
            declare
               H : constant St.Hist_Result := St.History (S);
            begin
               Readback := H.Ok and then H.Entries.Length = 1;
            end;
         end if;
         Put ("history-comment-bytes=" & US.Length (Comment)'Image
           & ",append=" & W.Ok'Image & ",expected=" & Expected'Image
           & ",blob_written=" & Blob_Exists'Image
           & ",index_written=" & Index_Exists'Image
           & ",readback=" & Readback'Image);
         if W.Ok /= Expected
           or else (not Expected and then (Blob_Exists or else Index_Exists))
           or else (Expected and then not Readback)
         then
            Ada.Command_Line.Set_Exit_Status (1);
         end if;
      end;
   end History_Boundary_Case;

   procedure History_Boundaries (Root : String) is
      EAcute : constant String :=
        (1 => Character'Val (16#C3#), 2 => Character'Val (16#A9#));
   begin
      History_Boundary_Case
        (Root & "/ascii-4096", +Repeat ('A', 4096), True);
      History_Boundary_Case
        (Root & "/ascii-4097", +Repeat ('A', 4097), False);
      History_Boundary_Case
        (Root & "/utf8-4096", Repeat_Text (EAcute, 2048), True);
      History_Boundary_Case
        (Root & "/utf8-4098", Repeat_Text (EAcute, 2049), False);
      History_Boundary_Case
        (Root & "/invalid-txn", +"ok", False, "bad");
   end History_Boundaries;

   procedure History_Too_Long (Root : String) is
      S : constant St.Store_T := St.At_Root (Root);
      Blob : constant String := "[firewall]" & ASCII.LF & "rules = []" & ASCII.LF;
      Digest : constant Sys.Hash_Result := Sys.Sha256_Hex (Blob);
      E : constant St.Hist_Entry_T :=
        (Seq => 1, Ts => 1, Txn_Id => +"t000000000001",
         Comment => +(Repeat ('A', 5000)), File => +"1.conf",
         Sha256 => +Digest.Hex);
   begin
      St.Ensure (S);
      declare
         W : constant Sys.Op_Status := St.Append_History (S, E, Blob);
         Blob_Exists : constant Boolean := Ada.Directories.Exists
           (Root & "/var/omnid/history/1.conf");
         Index_Exists : constant Boolean := Ada.Directories.Exists
           (Root & "/var/omnid/history/index.json");
      begin
         Put ("history-comment-5000-append=" & W.Ok'Image
           & ",blob_written=" & Blob_Exists'Image
           & ",index_written=" & Index_Exists'Image
           & ",error=" & US.To_String (W.Err));
         if W.Ok or else Blob_Exists or else Index_Exists then
            Ada.Command_Line.Set_Exit_Status (1);
         end if;
      end;
   end History_Too_Long;

   Mode : constant String := Ada.Command_Line.Argument (1);
   Root : constant String := Ada.Command_Line.Argument (2);
begin
   if Mode = "pending" then
      Pending_Low_Surrogate (Root);
   elsif Mode = "pending-raw" then
      Pending_Raw_Invalid (Root);
   elsif Mode = "pending-valid" then
      Pending_Valid_Unicode (Root);
   elsif Mode = "history" then
      History_Too_Long (Root);
   elsif Mode = "history-boundaries" then
      History_Boundaries (Root);
   elsif Mode = "lock-hold" then
      Lock_Hold (Root);
   elsif Mode = "lock-try" then
      Lock_Try (Root);
   elsif Mode = "lock-once" then
      Lock_Once (Root);
   else
      Ada.Command_Line.Set_Exit_Status (2);
   end if;
end Audit_Fix_Store_Probe;
