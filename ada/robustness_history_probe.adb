with Ada.Command_Line;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Omnid.Store;
with Omnid.Sys;

procedure Robustness_History_Probe is
   package US renames Ada.Strings.Unbounded;
   package St renames Omnid.Store;
   package Sys renames Omnid.Sys;
   use type Interfaces.Unsigned_64;
   use type US.Unbounded_String;

   Root : constant String := Ada.Command_Line.Argument (1);
   Mode : constant String := Ada.Command_Line.Argument (2);
   S : constant St.Store_T := St.At_Root (Root);
   W : Sys.Op_Status;

   procedure Put (Name, Content : String) is
   begin
      W := Sys.Atomic_Write (Name, Content, 8#600#);
      if not W.Ok then
         Ada.Text_IO.Put_Line ("write-failed " & US.To_String (W.Err));
         Ada.Command_Line.Set_Exit_Status (1);
      end if;
   end Put;

   procedure Append (Seq : Interfaces.Unsigned_64; File, Blob : String) is
      E : constant St.Hist_Entry_T :=
        (Seq => Seq, Ts => Seq,
         Txn_Id => US.To_Unbounded_String (File),
         Comment => US.To_Unbounded_String (File),
         File => US.To_Unbounded_String (File),
         Sha256 => US.To_Unbounded_String
           ("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
   begin
      W := St.Append_History (S, E, Blob);
      Ada.Text_IO.Put_Line
        ("append file=" & File & " ok=" & Boolean'Image (W.Ok)
         & " err=" & US.To_String (W.Err));
   end Append;

   H64 : constant String :=
     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
   Index_Name : constant String := US.To_String (S.Hist_Dir) & "/index.json";
begin
   St.Ensure (S);
   if Mode = "max" then
      Put (Index_Name,
        "[{""seq"":1,""ts"":1,""txn_id"":""old"",""comment"":""old"","
        & """file"":""1.conf"",""sha256"":""" & H64 & """},"
        & "{""seq"":18446744073709551615,""ts"":2,""txn_id"":""max"","
        & """comment"":""max"",""file"":""18446744073709551615.conf"","
        & """sha256"":""" & H64 & """}]");
      Put (US.To_String (S.Hist_Dir) & "/1.conf", "ORIGINAL-ROLLBACK-BLOB");
      declare
         N1 : constant Interfaces.Unsigned_64 := St.Next_Seq (S);
      begin
         Ada.Text_IO.Put_Line ("next-after-max=" & Interfaces.Unsigned_64'Image (N1));
         Append (N1, "0.conf", "ZERO-BLOB");
         declare
            N2 : constant Interfaces.Unsigned_64 := St.Next_Seq (S);
            R : Sys.Read_Result;
         begin
            Ada.Text_IO.Put_Line ("next-after-zero=" & Interfaces.Unsigned_64'Image (N2));
            Append (N2, "1.conf", "REPLACEMENT-BLOB");
            R := St.History_Blob (S, "1.conf");
            Ada.Text_IO.Put_Line ("one-conf=" & US.To_String (R.Content));
         end;
      end;
   elsif Mode = "malformed" then
      Put (Index_Name,
        "[{""seq"":1,""ts"":1,""txn_id"":""one"",""comment"":""one"","
        & """file"":""1.conf"",""sha256"":""" & H64
        & """,""x"":[garbage]}]");
      declare
         H : constant St.Hist_Result := St.History (S);
      begin
         Ada.Text_IO.Put_Line
           ("malformed-history-ok=" & Boolean'Image (H.Ok)
            & " entries=" & Natural'Image (Natural (H.Entries.Length)));
      end;
   elsif Mode = "mismatch" then
      Put (Index_Name,
        "[{""seq"":1,""ts"":1,""txn_id"":""one"",""comment"":""one"","
        & """file"":""1.conf"",""sha256"":""" & H64
        & """,""x"":[}}]");
      declare
         H : constant St.Hist_Result := St.History (S);
      begin
         Ada.Text_IO.Put_Line
           ("mismatch-history-ok=" & Boolean'Image (H.Ok)
            & " entries=" & Natural'Image (Natural (H.Entries.Length)));
      end;
   elsif Mode = "reordered" then
      Put (Index_Name,
        "[{""seq"":2,""ts"":2,""txn_id"":""two"",""comment"":""two"","
        & """file"":""2.conf"",""sha256"":""" & H64 & """},"
        & "{""seq"":1,""ts"":1,""txn_id"":""one"",""comment"":""one"","
        & """file"":""1.conf"",""sha256"":""" & H64 & """}]");
      Put (US.To_String (S.Hist_Dir) & "/2.conf", "ORIGINAL-ROLLBACK-BLOB");
      declare
         N : constant Interfaces.Unsigned_64 := St.Next_Seq (S);
         R : Sys.Read_Result;
      begin
         Ada.Text_IO.Put_Line ("next-after-reordered=" & Interfaces.Unsigned_64'Image (N));
         Append (N, "2.conf", "REPLACEMENT-BLOB");
         R := St.History_Blob (S, "2.conf");
         Ada.Text_IO.Put_Line ("two-conf=" & US.To_String (R.Content));
      end;
   end if;
end Robustness_History_Probe;
