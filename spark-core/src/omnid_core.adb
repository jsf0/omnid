--  omnid_core CLI — proof-harness wrapper (plain Ada, no SPARK_Mode:
--  file I/O is outside the proof boundary; the core it calls is proved).
--
--  Usage:
--    omnid_core redact <input-file> <output-file>
--    omnid_core rbidx  <len> <n>         (prints "OK <idx>" or "REJECT")
--    omnid_core cteq   <fileA> <fileB>  (prints "EQ" or "NE")

with Ada.Command_Line;
with Ada.Direct_IO;
with Ada.Text_IO;
with Omnid.Auth;
with Omnid.History;
with Omnid.Ladder;
with Omnid.Model;
with Omnid.Net;
with Omnid.Redact;

procedure Omnid_Core is

   package Char_IO is new Ada.Direct_IO (Character);
   use type Omnid.Redact.Status_Kind;

   --  Closure anchors: gnatprove analyzes the main's closure, so every
   --  core package is anchored here (each anchor doubles as a
   --  compile-time smoke check of its contract).
   Auth_Anchor   : constant Boolean :=
                     Omnid.Auth.Ct_Equal
                       ((Len => 1, Bytes => (1 => 'x', others => ASCII.NUL)),
                        (Len => 1, Bytes => (1 => 'x', others => ASCII.NUL)))
                     or else
                     Omnid.Auth.Authenticate
                       ((Len => 1, Bytes => (1 => 'x', others => ASCII.NUL)),
                        (Len => 2, Bytes => (1 => 'x', 2 => 'y',
                                             others => ASCII.NUL))).Authenticated;
   Ladder_Anchor : constant Boolean :=
                     Omnid.Ladder.Revert_Reachable
                       ((Phase => Omnid.Ladder.Validate, Verified => False));
   Net_Anchor    : constant Boolean :=
                     Omnid.Net.Ip_In_Prefix
                       (Addr => 16#0a000001#, Net => 16#0a000000#, P => 8)
                     or else Omnid.Net.Parse_Ipv4 ("10.0.0.1").Ok;
   Model_Anchor  : constant Boolean :=
                     Omnid.Model.Normalize_Prefix ("10.0.0.0/8").Ok
                     or else Omnid.Model.Normalize_Ipv4 ("10.0.0.1").Ok
                     or else
                     Omnid.Model.Image_Prefix (16#0a000000#, 8)'Last = 10;
   pragma Unreferenced (Auth_Anchor, Ladder_Anchor, Net_Anchor,
                        Model_Anchor);

   Mode : constant String := Ada.Command_Line.Argument (1);

   procedure Do_Redact is
      In_Name  : constant String := Ada.Command_Line.Argument (2);
      Out_Name : constant String := Ada.Command_Line.Argument (3);
      F        : Char_IO.File_Type;
   begin
      Char_IO.Open (F, Char_IO.In_File, In_Name);
      declare
         N       : constant Natural := Natural (Char_IO.Size (F));
         In_Text : String (1 .. N);
      begin
         for J in In_Text'Range loop
            Char_IO.Read (F, In_Text (J));
         end loop;
         Char_IO.Close (F);

         --  Capacity: the proved worst-case bound from Redact_Text's
         --  contract (input length + 14 per possible line).
         declare
            Out_Buf : String (1 .. (if N = 0 then 1 else 15 * N + 16));
            Out_Len : Natural;
            Status  : Omnid.Redact.Status_Kind;
            O       : Char_IO.File_Type;
         begin
            Omnid.Redact.Redact_Text
              (Input => In_Text, Output => Out_Buf,
               Out_Len => Out_Len, Status => Status);

            if Status = Omnid.Redact.Status_Overflow then
               Ada.Command_Line.Set_Exit_Status (1);
               return;
            end if;

            Char_IO.Create (O, Char_IO.Out_File, Out_Name);
            for J in 1 .. Out_Len loop
               Char_IO.Write (O, Out_Buf (J));
            end loop;
            Char_IO.Close (O);
         end;
      end;
   end Do_Redact;

   procedure Do_Rbidx is
      Len_Txt : constant String := Ada.Command_Line.Argument (2);
      N_Txt   : constant String := Ada.Command_Line.Argument (3);
      Len     : constant Omnid.History.Entry_Count :=
                  Omnid.History.Entry_Count'Value (Len_Txt);
      N       : constant Omnid.History.Seq :=
                  Omnid.History.Seq'Value (N_Txt);
      R       : constant Omnid.History.Rollback_Result :=
                  Omnid.History.Rollback_Index (Len, N);
   begin
      if R.Ok then
         Ada.Text_IO.Put_Line ("OK" & Natural'Image (R.Target_Index));
      else
         Ada.Text_IO.Put_Line ("REJECT");
      end if;
   end Do_Rbidx;

   --  Read up to Max_Token_Length bytes of a file as a Token.
   function Read_Token (Name : String) return Omnid.Auth.Token is
      F : Char_IO.File_Type;
      N : Natural;
      T : Omnid.Auth.Token;
   begin
      Char_IO.Open (F, Char_IO.In_File, Name);
      N := Natural'Min
             (Natural (Char_IO.Size (F)), Omnid.Auth.Max_Token_Length);
      for J in 1 .. N loop
         Char_IO.Read (F, T.Bytes (J));
      end loop;
      Char_IO.Close (F);
      T.Len := N;
      return T;
   end Read_Token;

   procedure Do_Ipv4 is
      R : constant Omnid.Net.Ipv4_Result :=
            Omnid.Net.Parse_Ipv4 (Ada.Command_Line.Argument (2));
   begin
      if R.Ok then
         Ada.Text_IO.Put_Line ("OK" & Omnid.Net.U32'Image (R.Value));
      else
         Ada.Text_IO.Put_Line ("REJECT");
      end if;
   end Do_Ipv4;

   procedure Do_Addrpfx is
      R : constant Omnid.Net.Prefix_Result :=
            Omnid.Net.Parse_Addr_Prefix (Ada.Command_Line.Argument (2));
   begin
      if R.Ok then
         Ada.Text_IO.Put_Line
           ("OK" & Omnid.Net.U32'Image (R.Addr) & Natural'Image (R.Len));
      else
         Ada.Text_IO.Put_Line ("REJECT");
      end if;
   end Do_Addrpfx;

   procedure Do_Inpfx is
      use type Omnid.Net.U32;
      Addr_Txt : constant String := Ada.Command_Line.Argument (2);
      Net_Txt  : constant String := Ada.Command_Line.Argument (3);
      P_Txt    : constant String := Ada.Command_Line.Argument (4);
      Addr     : constant Omnid.Net.Ipv4_Result :=
                   Omnid.Net.Parse_Ipv4 (Addr_Txt);
      Net      : constant Omnid.Net.Ipv4_Result :=
                   Omnid.Net.Parse_Ipv4 (Net_Txt);
      P        : constant Omnid.Net.Ipv4_Result :=
                   Omnid.Net.Parse_Plain (P_Txt);
   begin
      if not Addr.Ok or else not Net.Ok or else not P.Ok or else P.Value > 32
      then
         Ada.Text_IO.Put_Line ("BADARGS");
         return;
      end if;
      if Omnid.Net.Ip_In_Prefix
           (Addr.Value, Net.Value, Natural (P.Value))
      then
         Ada.Text_IO.Put_Line ("IN");
      else
         Ada.Text_IO.Put_Line ("OUT");
      end if;
   end Do_Inpfx;

   procedure Do_Cteq is
      A : constant Omnid.Auth.Token :=
            Read_Token (Ada.Command_Line.Argument (2));
      B : constant Omnid.Auth.Token :=
            Read_Token (Ada.Command_Line.Argument (3));
   begin
      if Omnid.Auth.Ct_Equal (A, B) then
         Ada.Text_IO.Put_Line ("EQ");
      else
         Ada.Text_IO.Put_Line ("NE");
      end if;
   end Do_Cteq;

   --  Model modes (byte-compatible with tests/model_ref.rs):
   --    imgip <u32>        -> "OK <canonical dotted quad>"
   --    normip <s>         -> "OK <canonical>" | "REJECT"
   --    imgpfx <u32> <plen>-> "OK <canonical key>"
   --    normpfx <s>        -> "OK <canonical key>" | "REJECT"
   procedure Do_Imgip is
      V   : constant Omnid.Net.U32 :=
              Omnid.Net.U32'Value (Ada.Command_Line.Argument (2));
      Img : constant String := Omnid.Model.Image_Ipv4 (V);
   begin
      Ada.Text_IO.Put_Line ("OK " & Img);
   end Do_Imgip;

   procedure Do_Normip is
      R : constant Omnid.Model.Key_Result :=
            Omnid.Model.Normalize_Ipv4 (Ada.Command_Line.Argument (2));
   begin
      if R.Ok then
         Ada.Text_IO.Put_Line ("OK " & R.Text);
      else
         Ada.Text_IO.Put_Line ("REJECT");
      end if;
   end Do_Normip;

   procedure Do_Imgpfx is
      A   : constant Omnid.Net.U32 :=
              Omnid.Net.U32'Value (Ada.Command_Line.Argument (2));
      L   : constant Natural :=
              Natural'Value (Ada.Command_Line.Argument (3));
      Img : constant String :=
              Omnid.Model.Image_Prefix (A, Omnid.Net.Plen_T (L));
   begin
      Ada.Text_IO.Put_Line ("OK " & Img);
   end Do_Imgpfx;

   procedure Do_Normpfx is
      R : constant Omnid.Model.Key_Result :=
            Omnid.Model.Normalize_Prefix
              (Ada.Command_Line.Argument (2));
   begin
      if R.Ok then
         Ada.Text_IO.Put_Line ("OK " & R.Text);
      else
         Ada.Text_IO.Put_Line ("REJECT");
      end if;
   end Do_Normpfx;

begin
   if Mode = "rbidx" then
      Do_Rbidx;
   elsif Mode = "cteq" then
      Do_Cteq;
   elsif Mode = "ipv4" then
      Do_Ipv4;
   elsif Mode = "addrpfx" then
      Do_Addrpfx;
   elsif Mode = "inpfx" then
      Do_Inpfx;
   elsif Mode = "imgip" then
      Do_Imgip;
   elsif Mode = "normip" then
      Do_Normip;
   elsif Mode = "imgpfx" then
      Do_Imgpfx;
   elsif Mode = "normpfx" then
      Do_Normpfx;
   else
      Do_Redact;
   end if;
exception
   when others =>
      Ada.Command_Line.Set_Exit_Status (1);
end Omnid_Core;
