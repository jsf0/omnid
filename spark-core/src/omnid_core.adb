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
with Interfaces;
with Omnid.Abi;
with Omnid.Boundary.Digests;
with Omnid.Boundary.Disclosure;
with Omnid.Auth;
with Omnid.Boundary.Artifacts;
with Omnid.Boundary.Restore;
with Omnid.Boundary.Routes;
with Omnid.Boundary.Logs;
with Omnid.Boundary.Directory_Entries;
with Omnid.Boundary.Wireguard;
with Omnid.Boundary.Pf;
with Omnid.Boundary.Public_Values;
with Omnid.Boundary.Rpc_Schema;
with Omnid.Boundary.Observations;
with Omnid.Boundary.Public_Output;
with Omnid.Boundary.Files;
with Omnid.Boundary.Processes;
with Omnid.Boundary.Commands;
with Omnid.Boundary.Control;
with Omnid.Boundary.Fields;
with Omnid.Boundary.Transactions;
with Omnid.Boundary.Ifconfig;
with Omnid.Boundary.Ifconfig.Replies;
with Omnid.Control;
with Omnid.History;
with Omnid.Ladder;
with Omnid.Model;
with Omnid.Net;
with Omnid.Redact;
with Omnid.Sha256;
with Omnid.Valid;

procedure Omnid_Core is

   package Char_IO is new Ada.Direct_IO (Character);
   use type Omnid.Redact.Status_Kind;
   use type Omnid.Control.Decision_Kind;

   --  Closure anchors: gnatprove analyzes the main's closure, so every
   --  core package is anchored here (each anchor doubles as a
   --  compile-time smoke check of its contract).
   Ifconfig_Anchor : constant Boolean := Omnid.Boundary.Ifconfig.Accepted
     (Omnid.Boundary.Ifconfig.Show ("lo0"));
   Credential_Anchor : constant Omnid.Boundary.Control.Credential :=
     Omnid.Boundary.Control.Credential_From ("");
   pragma Unreferenced (Credential_Anchor);
   Observation_Anchor : constant Boolean := Omnid.Boundary.Observations.Pid_List ("1");
   pragma Unreferenced (Observation_Anchor);
   Presentation_Anchor : constant Boolean := Omnid.Boundary.Public_Output.Printable ("ready", Omnid.Boundary.Public_Output.Field);
   pragma Unreferenced (Presentation_Anchor);
   File_Anchor : constant Natural := Omnid.Boundary.Files.Limit (Omnid.Boundary.Files.Wg_Private);
   pragma Unreferenced (File_Anchor);
   Process_Anchor : constant String := Omnid.Boundary.Processes.Executable (Omnid.Boundary.Processes.If_Up);
   pragma Unreferenced (Process_Anchor);
   Op_Anchor : constant Omnid.Boundary.Commands.Verb := Omnid.Boundary.Commands.Lookup ("status");
   pragma Unreferenced (Op_Anchor);
   Restore_Anchor : constant String := Omnid.Boundary.Restore.Filename (1);
   Route_Anchor : constant Omnid.Boundary.Routes.Evidence := Omnid.Boundary.Routes.Unknown;
   Log_Anchor : constant Omnid.Boundary.Logs.Verdict := Omnid.Boundary.Logs.File_Policy (Omnid.Boundary.Logs.Absent);
   Directory_Anchor : constant Boolean := Omnid.Boundary.Directory_Entries.Wal_Name ("t0123456789ab.json");
   Wg_Anchor : constant Boolean := Omnid.Boundary.Wireguard.Valid_Decimal ("25", 25);
   Pf_Anchor : constant Boolean := Omnid.Boundary.Pf.Valid_Txn ("t0123456789ab");
   Public_Value_Anchor : constant Boolean := Omnid.Boundary.Public_Values.Txn_Id ("t0123456789ab");
   Rpc_Anchor : constant Boolean := Omnid.Boundary.Rpc_Schema.Allowed ("IfShow", "iface");
   pragma Unreferenced (Restore_Anchor, Route_Anchor, Log_Anchor, Directory_Anchor,
                        Wg_Anchor, Pf_Anchor, Public_Value_Anchor, Rpc_Anchor);
   Artifact_Anchor : constant Natural := Omnid.Boundary.Artifacts.Bgp_Size (1, True);
   pragma Unreferenced (Artifact_Anchor);
   History_Port_Anchor : constant Boolean := Omnid.Boundary.Transactions.Index_Of (1, 0).Ok;
   pragma Unreferenced (History_Port_Anchor);
   Field_Anchor : constant Boolean := Omnid.Boundary.Fields.Allowed (Omnid.Boundary.Fields.Secret_Name, "peer");
   Digest_Anchor : constant Boolean := Omnid.Boundary.Digests.Hash ("").Ok;
   Disclose_Anchor : constant Boolean := Omnid.Boundary.Disclosure.Supported ("");
   pragma Unreferenced (Ifconfig_Anchor, Field_Anchor, Digest_Anchor, Disclose_Anchor);
   Reply_Anchor : constant Omnid.Boundary.Ifconfig.Replies.Evidence :=
     Omnid.Boundary.Ifconfig.Replies.Inspect ("lo0", False, 1, "", "");
   pragma Unreferenced (Reply_Anchor);
   Abi_Anchor    : constant Boolean :=
                     Omnid.Abi.Read_Count (0, 0).Ok;
   Auth_Anchor   : constant Boolean :=
                     Omnid.Auth.Ct_Equal
                       ((Len => 1, Bytes => (1 => 'x', others => ASCII.NUL)),
                        (Len => 1, Bytes => (1 => 'x', others => ASCII.NUL)))
                     or else
                     Omnid.Auth.Authenticate
                       ((Len => 1, Bytes => (1 => 'x', others => ASCII.NUL)),
                        (Len => 2, Bytes => (1 => 'x', 2 => 'y',
                                             others => ASCII.NUL))).Authenticated;
   Control_Anchor : constant Boolean :=
                     Omnid.Control.Evaluate
                       ("OMNID/1" & ASCII.LF
                        & "16:aaaaaaaaaaaaaaaa,6:status,END" & ASCII.LF,
                        (Len => 16,
                         Bytes => (1 .. 16 => 'a', others => ASCII.NUL)))
                       .Decision = Omnid.Control.Accepted;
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
   Valid_Anchor  : constant Boolean :=
                     Omnid.Valid.Valid_Mac ("01:02:03:04:05:06").Ok
                     or else Omnid.Valid.Valid_Hostname ("edge-1.lan")
                     or else
                     Omnid.Valid.Parse_Endpoint ("10.0.0.1:51820").Ok
                     or else Omnid.Valid.Valid_Secret_Path
                               ("/var/omnid/secrets/wg-peer");
   pragma Unreferenced (Abi_Anchor, Auth_Anchor, Control_Anchor, Ladder_Anchor,
                        Net_Anchor, Model_Anchor, Valid_Anchor);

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

   --  Valid modes (byte-compatible with tests/valid_ref.rs):
   --    vmac <s>      -> "OK <normalized lowercase>" | "REJECT"
   --    vhost <s>     -> "OK" | "REJECT"
   --    vendpoint <s> -> "OK <port>" | "REJECT"
   --    vmd5 <s>      -> "OK" | "REJECT"
   --    vsecname <s>  -> "OK" | "REJECT"
   --    vsecpath <s>  -> "OK" | "REJECT"
   --    vwg <s>       -> "OK" | "REJECT"
   --    vpftab <s>    -> "OK" | "REJECT"
   --    vpnet <s>     -> "OK" | "REJECT"
   procedure Do_Vmac is
      R : constant Omnid.Valid.Mac_Result :=
            Omnid.Valid.Valid_Mac (Ada.Command_Line.Argument (2));
   begin
      if R.Ok then
         Ada.Text_IO.Put_Line ("OK " & R.Text);
      else
         Ada.Text_IO.Put_Line ("REJECT");
      end if;
   end Do_Vmac;

   --  Model leaf-type modes (byte-compatible with the valid_ref
   --  oracle's vmac where they overlap):
   --    imgmac <s>   -> "OK <image of the PARSED BYTES>" | "REJECT"
   --    normmac <s>  -> "OK <canonical key>" | "REJECT"
   --    normendp <s> -> "OK <canonical key>" | "REJECT"
   procedure Do_Imgmac is
      R : constant Omnid.Model.Mac_Value_Result :=
            Omnid.Model.Parse_Mac (Ada.Command_Line.Argument (2));
   begin
      if R.Ok then
         Ada.Text_IO.Put_Line ("OK " & Omnid.Model.Image_Mac (R.Mac));
      else
         Ada.Text_IO.Put_Line ("REJECT");
      end if;
   end Do_Imgmac;

   procedure Do_Normmac is
      R : constant Omnid.Model.Key_Result :=
            Omnid.Model.Normalize_Mac (Ada.Command_Line.Argument (2));
   begin
      if R.Ok then
         Ada.Text_IO.Put_Line ("OK " & R.Text);
      else
         Ada.Text_IO.Put_Line ("REJECT");
      end if;
   end Do_Normmac;

   procedure Do_Normendp is
      R : constant Omnid.Model.Key_Result :=
            Omnid.Model.Normalize_Endpoint
              (Ada.Command_Line.Argument (2));
   begin
      if R.Ok then
         Ada.Text_IO.Put_Line ("OK " & R.Text);
      else
         Ada.Text_IO.Put_Line ("REJECT");
      end if;
   end Do_Normendp;

   --  wgpeer <key> <aips|-> <ep|-> <psk|-> <pskfile|-> <ka|-> <desc|->
   --  -> "OK" | "REJECT" — the per-peer TOML semantics ("-" marks
   --  an absent optional field; aips are comma-separated, "-" is
   --  the empty list; more than 32 aips is the typed model's
   --  recorded BOUND and rejects).  Byte-compatible with the
   --  peer_ref oracle.  NOTE: a field whose value is literally
   --  "-" cannot be expressed in this protocol (a documented
   --  harness limit, not a validator limit).
   procedure Do_Wgpeer is
      use Ada.Command_Line;

      Aps_Str : constant String := Argument (3);
      Ep_Arg  : constant String := Argument (4);
      Psk_Arg : constant String := Argument (5);
      Pf_Arg  : constant String := Argument (6);
      Ka_Arg  : constant String := Argument (7);
      Dsc_Arg : constant String := Argument (8);

      Count  : Natural := 0;
      All_Ok : Boolean := True;

      function Ka_Value return Natural is
         X : Natural := 0;
      begin
         for K in Ka_Arg'Range loop
            if Ka_Arg (K) not in '0' .. '9' then
               return 0;
            end if;
            X := X * 10 + (Character'Pos (Ka_Arg (K)) - Character'Pos ('0'));
            exit when X > 3600;
         end loop;
         return X;
      end Ka_Value;

      Ka_Num : constant Natural := Ka_Value;
   begin
      --  allowed_ips: split on ',' (unproven harness code; each
      --  piece is COPIED to 1-based bounds before the proved
      --  parser sees it — slid slices don't transfer)
      if Aps_Str /= "-" then
         declare
            F : Natural := Aps_Str'First;
         begin
            loop
               declare
                  L : Natural := F - 1;
               begin
                  while L < Aps_Str'Last
                    and then Aps_Str (L + 1) /= ','
                  loop
                     L := L + 1;
                  end loop;
                  Count := Count + 1;
                  if Count > Omnid.Model.Max_Peer_Aps then
                     All_Ok := False;
                  else
                     declare
                        Piece : constant String (1 .. L - F + 1) :=
                          Aps_Str (F .. L);
                     begin
                        if not Omnid.Net.Parse_Addr_Prefix (Piece).Ok then
                           All_Ok := False;
                        end if;
                     end;
                  end if;
                  F := L + 2;
               end;
               exit when not All_Ok or else F > Aps_Str'Last + 1;
            end loop;
         end;
      end if;

      if Count = 0 then
         All_Ok := False;
      end if;

      if All_Ok
        and then Omnid.Model.Peer_Ok
                   (Key          => Argument (2),
                    Ep_Has       => Ep_Arg /= "-",
                    Ep           => Ep_Arg,
                    Psk_Has      => Psk_Arg /= "-",
                    Psk          => Psk_Arg,
                    Psk_File_Has => Pf_Arg /= "-",
                    Psk_File     => Pf_Arg,
                    Ka_Has       => Ka_Arg /= "-",
                    Ka           => Ka_Num,
                    Desc_Has     => Dsc_Arg /= "-",
                    Desc         => Dsc_Arg)
      then
         Ada.Text_IO.Put_Line ("OK");
      else
         Ada.Text_IO.Put_Line ("REJECT");
      end if;
   end Do_Wgpeer;

   --  wgsect <name> <ifaces|-> <priv|-> <privfile|-> <lp|->
   --        <ownpub|-> <peerkeys|->
   --  -> "OK" | "REJECT" — the [wireguard.<name>] SECTION
   --  semantics.  "-" marks absence; ifaces/peerkeys are
   --  comma-separated.  The two shell-supplied lookups: Has_Iface
   --  (computed here from the ifaces list, as the daemon does
   --  against its map) and Own_Pub — the interface's X25519-derived
   --  public key (the DERIVATION is the shell's; the corpus
   --  computes it with `peer_ref derive`).  Peer count >
   --  Max_Section_Peers is the typed model's recorded BOUND and
   --  rejects.  Byte-compatible with the peer_ref wgsect mode.
   procedure Do_Wgsect is
      use Ada.Command_Line;

      Name_Arg  : constant String := Argument (2);
      Ifaces    : constant String := Argument (3);
      Priv_Arg  : constant String := Argument (4);
      Pf_Arg    : constant String := Argument (5);
      Lp_Arg    : constant String := Argument (6);
      Own_Arg   : constant String := Argument (7);
      Keys_Arg  : constant String := Argument (8);

      Has_Iface : Boolean := False;
      Keys      : Omnid.Model.Wg_Key_Array :=
                    (others => (others => ' '));
      N_Peers   : Natural := 0;
      All_Ok    : Boolean := True;

      function Lp_Value return Natural is
         X : Natural := 0;
      begin
         for K in Lp_Arg'Range loop
            if Lp_Arg (K) not in '0' .. '9' then
               return 0;
            end if;
            X := X * 10 + (Character'Pos (Lp_Arg (K)) - Character'Pos ('0'));
            exit when X > 65535;
         end loop;
         return X;
      end Lp_Value;

      Lp_Num : constant Natural := Lp_Value;
   begin
      --  Has_Iface: exact comma-element membership (the daemon's
      --  interfaces map lookup, over the harness list)
      if Ifaces /= "-" then
         declare
            F : Natural := Ifaces'First;
         begin
            loop
               declare
                  L : Natural := F - 1;
               begin
                  while L < Ifaces'Last
                    and then Ifaces (L + 1) /= ','
                  loop
                     L := L + 1;
                  end loop;
                  if L - F + 1 = Name_Arg'Last then
                     declare
                        Piece : constant String (1 .. L - F + 1) :=
                          Ifaces (F .. L);
                     begin
                        if Piece = Name_Arg then
                           Has_Iface := True;
                        end if;
                     end;
                  end if;
                  F := L + 2;
               end;
               exit when Has_Iface or else F > Ifaces'Last + 1;
            end loop;
         end;
      end if;

      --  peer keys: split, validate the form, load the key array
      --  (pieces are COPIED to 1-based bounds)
      if Keys_Arg /= "-" then
         declare
            F : Natural := Keys_Arg'First;
         begin
            loop
               declare
                  L : Natural := F - 1;
               begin
                  while L < Keys_Arg'Last
                    and then Keys_Arg (L + 1) /= ','
                  loop
                     L := L + 1;
                  end loop;
                  N_Peers := N_Peers + 1;
                  if N_Peers > Omnid.Model.Max_Section_Peers then
                     All_Ok := False;
                  else
                     if L - F + 1 = 44 then
                        declare
                           Piece : constant String (1 .. L - F + 1) :=
                             Keys_Arg (F .. L);
                        begin
                           if Omnid.Model.Valid_Wg_Key (Piece) then
                              Keys (N_Peers) := Piece;
                           else
                              All_Ok := False;
                           end if;
                        end;
                     else
                        All_Ok := False;
                     end if;
                  end if;
                  F := L + 2;
               end;
               exit when not All_Ok or else F > Keys_Arg'Last + 1;
            end loop;
         end;
      end if;

      --  N_Peers'Last stored key index must match the count even
      --  on early exit
      if All_Ok
        and then Omnid.Model.Wg_Section_Ok
                   (Name          => Name_Arg,
                    Has_Iface     => Has_Iface,
                    Priv_Has      => Priv_Arg /= "-",
                    Priv          => Priv_Arg,
                    Priv_File_Has => Pf_Arg /= "-",
                    Priv_File     => Pf_Arg,
                    Own_Pub_Has   => Own_Arg /= "-",
                    Own_Pub       => Own_Arg,
                    Lp_Has        => Lp_Arg /= "-",
                    Lp            => Lp_Num,
                    Keys          => Keys,
                    N_Peers       => N_Peers)
      then
         Ada.Text_IO.Put_Line ("OK");
      else
         Ada.Text_IO.Put_Line ("REJECT");
      end if;
   end Do_Wgsect;

   --  dhcphosts <subnets|-> <hosts|->
   --  -> "OK" | "REJECT" — the [dhcpd.hosts] composite: every
   --  reservation (name grammar, parseable MAC, parseable address
   --  inside some subnet) + the section aggregation (no duplicate
   --  MACs — compared as PARSED values, i.e. the normalized form —
   --  and no duplicate addresses).  subnets: comma-separated
   --  prefixes; hosts: comma-separated name|mac|addr triples
   --  (names/macs/addresses never contain '|' or ',').  More than
   --  Max_Hosts reservations is the typed model's recorded BOUND
   --  and rejects.  Byte-compatible with the host_ref oracle.
   procedure Do_Dhcphosts is
      use Ada.Command_Line;

      Subnets_Str : constant String := Argument (2);
      Hosts_Str   : constant String := Argument (3);

      Sub_Addrs : Omnid.Model.Subnet_Addr_Array := (others => 0);
      Sub_Lens  : Omnid.Model.Subnet_Len_Array :=
                    (others => 0);
      N_Subnets : Natural := 0;

      Macs  : Omnid.Model.Host_Mac_Array := (others => (others => 0));
      Addrs : Omnid.Model.Host_Addr_Array := (others => 0);
      N_Hosts : Natural := 0;
      All_Ok   : Boolean := True;
   begin
      --  subnets: split on ',' (pieces COPIED to 1-based bounds)
      if Subnets_Str /= "-" then
         declare
            F : Natural := Subnets_Str'First;
         begin
            loop
               declare
                  L : Natural := F - 1;
               begin
                  while L < Subnets_Str'Last
                    and then Subnets_Str (L + 1) /= ','
                  loop
                     L := L + 1;
                  end loop;
                  if N_Subnets >= Omnid.Model.Max_Subnets then
                     All_Ok := False;
                  else
                     declare
                        Piece : constant String (1 .. L - F + 1) :=
                          Subnets_Str (F .. L);
                        R : constant Omnid.Net.Prefix_Result :=
                              Omnid.Net.Parse_Addr_Prefix (Piece);
                     begin
                        if R.Ok then
                           N_Subnets := N_Subnets + 1;
                           Sub_Addrs (N_Subnets) := R.Addr;
                           Sub_Lens (N_Subnets) := R.Len;
                        else
                           All_Ok := False;
                        end if;
                     end;
                  end if;
                  F := L + 2;
               end;
               exit when not All_Ok
                 or else F > Subnets_Str'Last + 1;
            end loop;
         end;
      end if;

      --  hosts: split on ',' then '|'
      if All_Ok and then Hosts_Str /= "-" then
         declare
            F : Natural := Hosts_Str'First;
         begin
            loop
               declare
                  L : Natural := F - 1;
                  P1 : Natural := 0;
                  P2 : Natural := 0;
               begin
                  while L < Hosts_Str'Last
                    and then Hosts_Str (L + 1) /= ','
                  loop
                     L := L + 1;
                     if P1 = 0 and then Hosts_Str (L) = '|' then
                        P1 := L;
                     elsif P1 > 0 and then P2 = 0
                       and then Hosts_Str (L) = '|'
                     then
                        P2 := L;
                     end if;
                  end loop;
                  if N_Hosts >= Omnid.Model.Max_Hosts
                    or else P1 = 0 or else P2 = 0
                  then
                     All_Ok := False;
                  else
                     declare
                        Nm : constant String (1 .. P1 - F) :=
                               Hosts_Str (F .. P1 - 1);
                        Mc : constant String (1 .. P2 - P1 - 1) :=
                               Hosts_Str (P1 + 1 .. P2 - 1);
                        Ad : constant String (1 .. L - P2) :=
                               Hosts_Str (P2 + 1 .. L);
                     begin
                        if Omnid.Model.Host_Ok
                             (Name      => Nm,
                              Mac       => Mc,
                              Addr      => Ad,
                              Sub_Addrs => Sub_Addrs,
                              Sub_Lens  => Sub_Lens,
                              N_Subnets => N_Subnets)
                        then
                           N_Hosts := N_Hosts + 1;
                           Macs (N_Hosts) :=
                             Omnid.Model.Parse_Mac (Mc).Mac;
                           Addrs (N_Hosts) :=
                             Omnid.Net.Parse_Ipv4 (Ad).Value;
                        else
                           All_Ok := False;
                        end if;
                     end;
                  end if;
                  F := L + 2;
               end;
               exit when not All_Ok
                 or else F > Hosts_Str'Last + 1;
            end loop;
         end;
      end if;

      if All_Ok
        and then Omnid.Model.No_Dup_Host_Macs (Macs, N_Hosts)
        and then Omnid.Model.No_Dup_Host_Addrs (Addrs, N_Hosts)
      then
         Ada.Text_IO.Put_Line ("OK");
      else
         Ada.Text_IO.Put_Line ("REJECT");
      end if;
   end Do_Dhcphosts;

   procedure Do_Boolean_Mode
     (B : Boolean; Extra : String := "") is
   begin
      if B then
         Ada.Text_IO.Put_Line ("OK" & Extra);
      else
         Ada.Text_IO.Put_Line ("REJECT");
      end if;
   end Do_Boolean_Mode;

   procedure Do_Vendpoint is
      R : constant Omnid.Valid.Endpoint_Result :=
            Omnid.Valid.Parse_Endpoint (Ada.Command_Line.Argument (2));
   begin
      if R.Ok then
         Ada.Text_IO.Put_Line
           ("OK" & Omnid.Valid.Port_T'Image (R.Port));
      else
         Ada.Text_IO.Put_Line ("REJECT");
      end if;
   end Do_Vendpoint;

   --  vsubnet <key> <sn|-> <router|-> <rangecount> <lo|-> <hi|->
   --         <dnscount> [dns...]
   --  -> "OK" | "REJECT" — the [dhcpd.subnets."<key>"] record
   --  semantics ("-" marks an absent optional; lo/hi are "-" when
   --  rangecount is not 2).  More than Max_Sub_Dns (8) dns entries
   --  is the typed model's recorded BOUND and rejects here.  A dns
   --  entry longer than 15 bytes is pre-rejected (no IPv4 text
   --  exceeds 15 bytes — both grammars reject such entries).
   --  Byte-compatible with the subnet_ref oracle.
   procedure Do_Vsubnet is
      use Ada.Command_Line;

      Key_Arg    : constant String := Argument (2);
      Sn_Arg     : constant String := Argument (3);
      Router_Arg : constant String := Argument (4);
      Rc_Arg     : constant String := Argument (5);
      Lo_Arg     : constant String := Argument (6);
      Hi_Arg     : constant String := Argument (7);
      Dc_Arg     : constant String := Argument (8);

      function Parse_Count (A : String) return Natural is
         X : Natural := 0;
      begin
         if A'Length = 0 then
            return 1;
         end if;
         for K in A'Range loop
            if A (K) not in '0' .. '9' then
               return 1;
            end if;
            X := X * 10 + (Character'Pos (A (K)) - Character'Pos ('0'));
            exit when X > 99;
         end loop;
         return X;
      end Parse_Count;

      Range_Count : constant Natural := Parse_Count (Rc_Arg);
      Dns_Count   : constant Natural := Parse_Count (Dc_Arg);

      Dns     : Omnid.Model.Sub_Dns_Text_Array :=
                  (others => (others => ' '));
      Dns_Lens : Omnid.Model.Sub_Dns_Len_Array :=
                  (others => 0);
      All_Ok  : Boolean := True;
   begin
      --  the recorded bound: more than Max_Sub_Dns entries is a
      --  typed-layer reject (the harness mirrors the glue)
      if Dns_Count > Omnid.Model.Max_Sub_Dns then
         All_Ok := False;
      end if;

      --  copy the dns entries into the fixed cells; oversize
      --  entries pre-reject (unparseable as IPv4 in BOTH grammars)
      for I in 1 .. Dns_Count loop
         exit when I > Omnid.Model.Max_Sub_Dns or else not All_Ok;
         declare
            E : constant String := Argument (8 + I);
         begin
            if E'Length > Omnid.Model.Max_Ipv4_Image then
               All_Ok := False;
            else
               Dns (I) (1 .. E'Length) := E;
               Dns_Lens (I) := E'Length;
            end if;
         end;
      end loop;

      if All_Ok
        and then Omnid.Model.Subnet_Ok
                   (Key         => Key_Arg,
                    Sn_Has      => Sn_Arg /= "-",
                    Sn          => Sn_Arg,
                    Router_Has  => Router_Arg /= "-",
                    Router      => Router_Arg,
                    Range_Count => Range_Count,
                    Range_Lo    => Lo_Arg,
                    Range_Hi    => Hi_Arg,
                    Dns         => Dns,
                    Dns_Lens    => Dns_Lens,
                    N_Dns       => Dns_Count)
      then
         Ada.Text_IO.Put_Line ("OK");
      else
         Ada.Text_IO.Put_Line ("REJECT");
      end if;
   end Do_Vsubnet;

   --  vdhcpd: the [dhcpd] header composite (model.rs @ 1562-1592).
   --  Protocol mirrors the dhcpd_ref oracle byte-for-byte:
   --    vdhcpd <enabled 1|0> <listen|-> <domain|-> <dns|->
   --           <deflease|-> <maxlease|-> <subnets|->
   --  Oversize listen/dns entries (> 15 bytes) are unparseable in
   --  BOTH grammars and pre-reject in the harness (the fixed cells
   --  cannot carry them); more than Max_Dhcpd_Listen /
   --  Max_Dhcpd_Dns entries is the typed model's recorded BOUND
   --  and rejects.  Lease args are plain decimal u64 or '-'
   --  (junk parses as absent in both harnesses — the protocol
   --  limit, documented in the oracle); a domain/list slot exactly
   --  '-' is the absence marker.
   procedure Do_Vdhcpd is
      use Ada.Command_Line;

      Enabled_S : constant String := Argument (2);
      Listen_S  : constant String := Argument (3);
      Domain_S  : constant String := Argument (4);
      Dns_S     : constant String := Argument (5);
      Def_S     : constant String := Argument (6);
      Max_S     : constant String := Argument (7);
      Subs_S    : constant String := Argument (8);

      use type Omnid.Model.Lease_T;

      Listen : Omnid.Model.Listen_Text_Array :=
                 (others => (others => ' '));
      Listen_Lens : Omnid.Model.Listen_Len_Array := (others => 0);
      N_Listen   : Natural := 0;

      Dns      : Omnid.Model.Dhcpd_Dns_Text_Array :=
                   (others => (others => ' '));
      Dns_Lens : Omnid.Model.Dhcpd_Dns_Len_Array := (others => 0);
      N_Dns    : Natural := 0;

      N_Subnets : Natural := 0;
      All_Ok    : Boolean := True;

      function Has_Lease (A : String) return Boolean is
        (A /= "-" and then A'Length > 0
         and then (for all K in A'Range => A (K) in '0' .. '9'));

      function Parse_Lease (A : String) return Omnid.Model.Lease_T is
         X : Omnid.Model.Lease_T := 0;
      begin
         if not Has_Lease (A) then
            return 0;
         end if;
         for K in A'Range loop
            X := X * 10
                 + Omnid.Model.Lease_T
                     (Character'Pos (A (K)) - Character'Pos ('0'));
         end loop;
         return X;
      end Parse_Lease;

   begin
      --  listen: split on ',' into fixed cells
      if Listen_S /= "-" then
         declare
            F : Natural := Listen_S'First;
         begin
            loop
               declare
                  L : Natural := F - 1;
               begin
                  while L < Listen_S'Last
                    and then Listen_S (L + 1) /= ','
                  loop
                     L := L + 1;
                  end loop;
                  if N_Listen >= Omnid.Model.Max_Dhcpd_Listen then
                     All_Ok := False;
                  elsif L - F + 1 > Omnid.Model.Max_Listen_Name then
                     All_Ok := False;
                  else
                     N_Listen := N_Listen + 1;
                     Listen (N_Listen) (1 .. L - F + 1) :=
                       Listen_S (F .. L);
                     Listen_Lens (N_Listen) := L - F + 1;
                  end if;
                  F := L + 2;
               end;
               exit when not All_Ok or else F > Listen_S'Last + 1;
            end loop;
         end;
      end if;

      --  dns: split on ',' into fixed cells
      if All_Ok and then Dns_S /= "-" then
         declare
            F : Natural := Dns_S'First;
         begin
            loop
               declare
                  L : Natural := F - 1;
               begin
                  while L < Dns_S'Last
                    and then Dns_S (L + 1) /= ','
                  loop
                     L := L + 1;
                  end loop;
                  if N_Dns >= Omnid.Model.Max_Dhcpd_Dns then
                     All_Ok := False;
                  elsif L - F + 1 > Omnid.Model.Max_Ipv4_Image then
                     All_Ok := False;
                  else
                     N_Dns := N_Dns + 1;
                     Dns (N_Dns) (1 .. L - F + 1) := Dns_S (F .. L);
                     Dns_Lens (N_Dns) := L - F + 1;
                  end if;
                  F := L + 2;
               end;
               exit when not All_Ok or else F > Dns_S'Last + 1;
            end loop;
         end;
      end if;

      --  subnets: only the COUNT is consumed (a shell-supplied
      --  fact in the decision-boundary shape)
      if Subs_S /= "-" then
         declare
            F : Natural := Subs_S'First;
         begin
            loop
               declare
                  L : Natural := F - 1;
               begin
                  while L < Subs_S'Last
                    and then Subs_S (L + 1) /= ','
                  loop
                     L := L + 1;
                  end loop;
                  N_Subnets := N_Subnets + 1;
                  F := L + 2;
               end;
               exit when F > Subs_S'Last + 1;
            end loop;
         end;
      end if;

      if All_Ok
        and then Omnid.Model.Dhcpd_Ok
                   (Enabled     => Enabled_S = "1",
                    Listen      => Listen,
                    Listen_Lens  => Listen_Lens,
                    N_Listen    => N_Listen,
                    Domain_Has  => Domain_S /= "-",
                    Domain      => Domain_S,
                    Dns         => Dns,
                    Dns_Lens    => Dns_Lens,
                    N_Dns       => N_Dns,
                    Def_Has     => Has_Lease (Def_S),
                    Def_Lease   => Parse_Lease (Def_S),
                    Max_Has     => Has_Lease (Max_S),
                    Max_Lease   => Parse_Lease (Max_S),
                    N_Subnets   => N_Subnets)
      then
         Ada.Text_IO.Put_Line ("OK");
      else
         Ada.Text_IO.Put_Line ("REJECT");
      end if;
   end Do_Vdhcpd;

   --  The SHA-256 / state-hash slice harness.  File modes read
   --  bytes exactly (Direct_IO over Character — Text_IO line
   --  handling is not byte-exact).  TOOBIG marks the recorded
   --  Max_Hash_Input bound (the Rust side is unbounded).
   procedure Do_Sha256_Arg is
   begin
      Ada.Text_IO.Put_Line
        (Omnid.Sha256.Sha256_Hex (Ada.Command_Line.Argument (2)));
   end Do_Sha256_Arg;

   procedure Do_Sha256_File is
      package CIO is new Ada.Direct_IO (Character);
      use Ada.Command_Line;
      use type CIO.Count;
      Path : constant String := Argument (2);
      F    : CIO.File_Type;
      Size : CIO.Count;
   begin
      CIO.Open (F, CIO.In_File, Path);
      Size := CIO.Size (F);
      if Size > Omnid.Sha256.Max_Hash_Input then
         Ada.Text_IO.Put_Line ("TOOBIG");
         CIO.Close (F);
      else
         declare
            Buf : String (1 .. Natural (Size));
            J   : Natural := 0;
         begin
            while J < Buf'Last loop
               CIO.Read (F, Buf (J + 1));
               J := J + 1;
            end loop;
            CIO.Close (F);
            Ada.Text_IO.Put_Line (Omnid.Sha256.Sha256_Hex (Buf));
         end;
      end if;
   end Do_Sha256_File;

   --  statehash <path>: filter + hash over a pfctl -sr snapshot.
   --  The raw input is bounded one byte below Max_Hash_Input
   --  (a final LF-less line gains one in the filtered text).
   procedure Do_State_Hash_File is
      package CIO is new Ada.Direct_IO (Character);
      use Ada.Command_Line;
      use type CIO.Count;
      Path : constant String := Argument (2);
      F    : CIO.File_Type;
      Size : CIO.Count;
   begin
      CIO.Open (F, CIO.In_File, Path);
      Size := CIO.Size (F);
      if Size > Omnid.Sha256.Max_Hash_Input - 1 then
         Ada.Text_IO.Put_Line ("TOOBIG");
         CIO.Close (F);
      else
         declare
            Buf : String (1 .. Natural (Size));
            J   : Natural := 0;
         begin
            while J < Buf'Last loop
               CIO.Read (F, Buf (J + 1));
               J := J + 1;
            end loop;
            CIO.Close (F);
            Ada.Text_IO.Put_Line (Omnid.Sha256.State_Hash_Hex (Buf));
         end;
      end if;
   end Do_State_Hash_File;

   --  vunbound: the [unbound] composite (model.rs @ 1680-1743).
   --  Protocol mirrors the unbound_ref oracle byte-for-byte:
   --    vunbound <enabled 1|0> <tlsup 1|0> <listen|-> <access|->
   --            <fwcount> [fw...] <reccount> [name addr ...]
   --  Listen/access are comma lists into fixed cells; forwarders
   --  and record pairs are raw argv slots into fixed cells (the
   --  ip#tls split stays inside the core).  Oversize entries are
   --  unparseable in BOTH grammars and pre-reject; counts past
   --  Max_Ub_* are the typed model's recorded BOUNDS and reject.
   --  Count protocol limit (mirrored in the oracle doc): plain
   --  decimal digits only — junk parses as 0 on both sides.
   procedure Do_Vunbound is
      use Ada.Command_Line;

      Enabled_S : constant String := Argument (2);
      Tls_S     : constant String := Argument (3);
      Listen_S  : constant String := Argument (4);
      Access_S  : constant String := Argument (5);

      function Parse_Count (A : String) return Natural is
         X : Natural := 0;
      begin
         if A'Length = 0 or else A = "-" then
            return 0;
         end if;
         for K in A'Range loop
            if A (K) not in '0' .. '9' then
               return 0;
            end if;
            X := X * 10 + (Character'Pos (A (K)) - Character'Pos ('0'));
            exit when X > 999_999;
         end loop;
         return X;
      end Parse_Count;

      Fw_Count   : constant Natural := Parse_Count (Argument (6));
      Rec_Base   : constant Natural := 7 + Fw_Count;
      Rec_Count  : constant Natural :=
                     (if Rec_Base <= Argument_Count
                      then Parse_Count (Argument (Rec_Base))
                      else 0);

      Listen      : Omnid.Model.Listen_Text_Array :=
                      (others => (others => ' '));
      Listen_Lens : Omnid.Model.Listen_Len_Array := (others => 0);
      N_Listen    : Natural := 0;

      Access_Nets : Omnid.Model.Ub_Access_Text_Array :=
                      (others => (others => ' '));
      Access_Lens : Omnid.Model.Ub_Access_Len_Array := (others => 0);
      N_Access    : Natural := 0;

      Fw      : Omnid.Model.Ub_Fw_Text_Array := (others => (others => ' '));
      Fw_Lens : Omnid.Model.Ub_Fw_Len_Array := (others => 0);

      Rec_Names     : Omnid.Model.Ub_Rec_Name_Array :=
                        (others => (others => ' '));
      Rec_Name_Lens : Omnid.Model.Ub_Rec_Name_Len_Array := (others => 0);
      Rec_Addrs     : Omnid.Model.Ub_Rec_Addr_Array :=
                        (others => (others => ' '));
      Rec_Addr_Lens : Omnid.Model.Ub_Rec_Addr_Len_Array := (others => 0);

      All_Ok : Boolean := True;

   begin
      --  listen: split on ',' into fixed cells
      if Listen_S /= "-" then
         declare
            F : Natural := Listen_S'First;
         begin
            loop
               declare
                  L : Natural := F - 1;
               begin
                  while L < Listen_S'Last
                    and then Listen_S (L + 1) /= ','
                  loop
                     L := L + 1;
                  end loop;
                  if N_Listen >= Omnid.Model.Max_Dhcpd_Listen then
                     All_Ok := False;
                  elsif L - F + 1 > Omnid.Model.Max_Listen_Name then
                     All_Ok := False;
                  else
                     N_Listen := N_Listen + 1;
                     Listen (N_Listen) (1 .. L - F + 1) :=
                       Listen_S (F .. L);
                     Listen_Lens (N_Listen) := L - F + 1;
                  end if;
                  F := L + 2;
               end;
               exit when not All_Ok or else F > Listen_S'Last + 1;
            end loop;
         end;
      end if;

      --  access: split on ',' into fixed prefix cells
      if All_Ok and then Access_S /= "-" then
         declare
            F : Natural := Access_S'First;
         begin
            loop
               declare
                  L : Natural := F - 1;
               begin
                  while L < Access_S'Last
                    and then Access_S (L + 1) /= ','
                  loop
                     L := L + 1;
                  end loop;
                  if N_Access >= Omnid.Model.Max_Ub_Access then
                     All_Ok := False;
                  elsif L - F + 1 > Omnid.Model.Max_Prefix_Key then
                     All_Ok := False;
                  else
                     N_Access := N_Access + 1;
                     Access_Nets (N_Access) (1 .. L - F + 1) :=
                       Access_S (F .. L);
                     Access_Lens (N_Access) := L - F + 1;
                  end if;
                  F := L + 2;
               end;
               exit when not All_Ok or else F > Access_S'Last + 1;
            end loop;
         end;
      end if;

      --  forwarders: raw argv slots into fixed cells
      if All_Ok and then Fw_Count > Omnid.Model.Max_Ub_Fw then
         All_Ok := False;
      end if;
      for I in 0 .. Fw_Count - 1 loop
         exit when not All_Ok or else I >= Omnid.Model.Max_Ub_Fw;
         declare
            E : constant String := Argument (7 + I);
         begin
            if E'Length > Omnid.Model.Max_Ub_Fw_Text then
               All_Ok := False;
            else
               Fw (I + 1) (1 .. E'Length) := E;
               Fw_Lens (I + 1) := E'Length;
            end if;
         end;
      end loop;

      --  records: name/addr argv pairs into fixed cells
      if All_Ok and then Rec_Count > Omnid.Model.Max_Ub_Records then
         All_Ok := False;
      end if;
      for J in 0 .. Rec_Count - 1 loop
         exit when not All_Ok or else J >= Omnid.Model.Max_Ub_Records;
         declare
            NM : constant String := Argument (Rec_Base + 1 + 2 * J);
            AD : constant String := Argument (Rec_Base + 2 + 2 * J);
         begin
            if NM'Length > Omnid.Model.Max_Fqdn_Len
              or else AD'Length > Omnid.Model.Max_Ipv4_Image
            then
               All_Ok := False;
            else
               Rec_Names (J + 1) (1 .. NM'Length) := NM;
               Rec_Name_Lens (J + 1) := NM'Length;
               Rec_Addrs (J + 1) (1 .. AD'Length) := AD;
               Rec_Addr_Lens (J + 1) := AD'Length;
            end if;
         end;
      end loop;

      if All_Ok
        and then Omnid.Model.Unbound_Ok
                   (Enabled       => Enabled_S = "1",
                    Tls_Upstream  => Tls_S = "1",
                    Listen        => Listen,
                    Listen_Lens   => Listen_Lens,
                    N_Listen      => N_Listen,
                    Access_Nets   => Access_Nets,
                    Access_Lens   => Access_Lens,
                    N_Access      => N_Access,
                    Fw            => Fw,
                    Fw_Lens       => Fw_Lens,
                    N_Fw          => Fw_Count,
                    Rec_Names     => Rec_Names,
                    Rec_Name_Lens => Rec_Name_Lens,
                    Rec_Addrs     => Rec_Addrs,
                    Rec_Addr_Lens => Rec_Addr_Lens,
                    N_Records     => Rec_Count)
      then
         Ada.Text_IO.Put_Line ("OK");
      else
         Ada.Text_IO.Put_Line ("REJECT");
      end if;
   end Do_Vunbound;

   --  vbgpd: the [bgpd] composite (model.rs @ 1410-1498): header
   --  + neighbors + networks + raw-policy.  Protocol mirrors the
   --  bgpd_ref oracle byte-for-byte:
   --    vbgpd <router_id> <local_as> <networks|->
   --          <ncount> [nblock...] <defcount> [def...] <rulecount> [rule...]
   --  A neighbor block is ten '|'-separated fields:
   --    remote|remote_as|rr|desc|md5key|md5pass|multihop|localaddr|
   --    cluster|extras
   --  (empty field = unset; extras is a comma list).  PROTOCOL
   --  LIMITS, documented as with the unbound split: a field
   --  containing '|' or a valid extra containing ',' cannot be
   --  expressed — both classes are covered by other suites (the
   --  extra/desc lexeme suites cover the char classes; the empty
   --  extra "" is untestable here, covered by the defines suite).
   --  Oversize cells (> 45 remote / > 512 extra / > 64 desc)
   --  pre-reject; counts past the Max_Bgpd_* bounds are the typed
   --  model's recorded BOUNDS and reject.  local_as / remote_as
   --  protocol: plain decimal u32 — junk or overflow parses as 0
   --  on both sides (and 0 rejects).
   procedure Do_Vbgpd is
      use Ada.Command_Line;

      Router_Id_S : constant String := Argument (2);
      Local_As_S  : constant String := Argument (3);
      Nets_S      : constant String := Argument (4);

      function Parse_Count (A : String) return Natural is
         X : Natural := 0;
      begin
         if A'Length = 0 or else A = "-" then
            return 0;
         end if;
         for K in A'Range loop
            if A (K) not in '0' .. '9' then
               return 0;
            end if;
            X := X * 10 + (Character'Pos (A (K)) - Character'Pos ('0'));
            exit when X > 999_999;
         end loop;
         return X;
      end Parse_Count;

      --  decimal u32; junk or overflow -> 0 (Rust unwrap_or(0))
      use type Omnid.Model.U32;
      function Parse_U32 (A : String) return Omnid.Model.U32 is
         X : Omnid.Model.U32 := 0;
      begin
         if A'Length = 0 or else A = "-" then
            return 0;
         end if;
         for K in A'Range loop
            if A (K) not in '0' .. '9' then
               return 0;
            end if;
            declare
               D : constant Omnid.Model.U32 :=
                     Omnid.Model.U32 (Character'Pos (A (K)) - Character'Pos ('0'));
            begin
               if X > (Omnid.Model.U32'Last - D) / 10 then
                  return 0;  --  overflow -> 0, matching Rust's parse
               end if;
               X := X * 10 + D;
            end;
         end loop;
         return X;
      end Parse_U32;

      Nbr_Count  : constant Natural :=
                     (if Argument_Count >= 5
                      then Parse_Count (Argument (5))
                      else 0);
      Def_Base   : constant Natural := 6 + Nbr_Count;
      Def_Count  : constant Natural :=
                     (if Def_Base <= Argument_Count
                      then Parse_Count (Argument (Def_Base))
                      else 0);
      Rule_Base  : constant Natural := Def_Base + 1 + Def_Count;
      Rule_Count : constant Natural :=
                     (if Rule_Base <= Argument_Count
                      then Parse_Count (Argument (Rule_Base))
                      else 0);

      Networks  : Omnid.Model.Bgpd_Net_Text_Array :=
                   (others => (others => ' '));
      Nets_Lens : Omnid.Model.Bgpd_Net_Len_Array := (others => 0);
      N_Nets    : Natural := 0;

      Defines  : Omnid.Model.Bgpd_Line_Array := (others => (others => ' '));
      Def_Lens : Omnid.Model.Bgpd_Line_Len_Array := (others => 0);

      Rules     : Omnid.Model.Bgpd_Line_Array := (others => (others => ' '));
      Rules_Lens : Omnid.Model.Bgpd_Line_Len_Array := (others => 0);

      Neighbors : Omnid.Model.Bgpd_Neighbor_Array :=
                    (others =>
                       (Remote       => (others => ' '),
                        Remote_Len   => 0,
                        Remote_As    => 0,
                        Desc         => (others => ' '),
                        Desc_Len     => 0,
                        Md5_Key      => (others => ' '),
                        Md5_Key_Len  => 0,
                        Md5_Pass     => (others => ' '),
                        Md5_Pass_Len => 0,
                        Multihop_Set => False,
                        Multihop     => 0,
                        Local_Addr   => (others => ' '),
                        Local_Len    => 0,
                        Route_Refl   => False,
                        Cluster      => (others => ' '),
                        Cluster_Len  => 0,
                        Extra        => (others => (others => ' ')),
                        Extra_Lens   => (others => 0),
                        N_Extra      => 0));

      --  field F (1-based) of a '|'-separated block ("" when the
      --  block has fewer fields)
      function Block_Field (B : String; F : Positive) return String is
         Pos   : Natural  := 0;
         Start : Positive := 1;
         Stop  : Natural  := 0;
      begin
         for K in 1 .. F loop
            Start := Pos + 1;
            Stop  := Start - 1;
            if Start <= B'Last then
               while Stop < B'Last
                 and then B (Stop + 1) /= '|'
               loop
                  Stop := Stop + 1;
               end loop;
            end if;
            Pos := Stop + 1;
         end loop;
         if Start > Stop + 1 then
            return "";
         end if;
         return B (Start .. Stop);
      end Block_Field;

      All_Ok : Boolean := True;

   begin
      --  networks: split on ',' into prefix cells
      if Nets_S /= "-" then
         declare
            F : Natural := Nets_S'First;
         begin
            loop
               declare
                  L : Natural := F - 1;
               begin
                  while L < Nets_S'Last
                    and then Nets_S (L + 1) /= ','
                  loop
                     L := L + 1;
                  end loop;
                  if N_Nets >= Omnid.Model.Max_Bgpd_Networks then
                     All_Ok := False;
                  elsif L - F + 1 > Omnid.Model.Max_Prefix_Key then
                     All_Ok := False;
                  else
                     N_Nets := N_Nets + 1;
                     Networks (N_Nets) (1 .. L - F + 1) :=
                       Nets_S (F .. L);
                     Nets_Lens (N_Nets) := L - F + 1;
                  end if;
                  F := L + 2;
               end;
               exit when not All_Ok or else F > Nets_S'Last + 1;
            end loop;
         end;
      end if;

      --  neighbors: '|'-separated blocks into typed cells
      if All_Ok and then Nbr_Count > Omnid.Model.Max_Bgpd_Neighbors then
         All_Ok := False;
      end if;
      for I in 0 .. Nbr_Count - 1 loop
         exit when not All_Ok or else I >= Omnid.Model.Max_Bgpd_Neighbors;
         declare
            Blk : constant String := Argument (6 + I);
            Nbr : Omnid.Model.Bgpd_Neighbor_T renames Neighbors (I + 1);

            procedure Copy_Into
              (Dst : out String; Dst_Len : out Natural;
               Src : String; Max : Positive)
            is
            begin
               Dst_Len := 0;
               if Src'Length > Max then
                  All_Ok := False;
               elsif Src'Length > 0 then
                  Dst (1 .. Src'Length) := Src;
                  Dst_Len := Src'Length;
               end if;
            end Copy_Into;

            F1  : constant String := Block_Field (Blk, 1);
            F2  : constant String := Block_Field (Blk, 2);
            F3  : constant String := Block_Field (Blk, 3);
            F4  : constant String := Block_Field (Blk, 4);
            F5  : constant String := Block_Field (Blk, 5);
            F6  : constant String := Block_Field (Blk, 6);
            F7  : constant String := Block_Field (Blk, 7);
            F8  : constant String := Block_Field (Blk, 8);
            F9  : constant String := Block_Field (Blk, 9);
            F10 : constant String := Block_Field (Blk, 10);
         begin
            Copy_Into (Nbr.Remote, Nbr.Remote_Len, F1,
                       Omnid.Model.Max_Ip46_Text);
            Nbr.Remote_As := Parse_U32 (F2);
            Nbr.Route_Refl := (F3 = "1");
            Copy_Into (Nbr.Desc, Nbr.Desc_Len, F4,
                       Omnid.Model.Max_Nbr_Desc);
            Copy_Into (Nbr.Md5_Key, Nbr.Md5_Key_Len, F5,
                       Omnid.Model.Max_Secret_Path);
            Copy_Into (Nbr.Md5_Pass, Nbr.Md5_Pass_Len, F6,
                       Omnid.Model.Max_Secret_Path);
            Nbr.Multihop_Set := (F7'Length > 0);
            Nbr.Multihop := Parse_U32 (F7);
            Copy_Into (Nbr.Local_Addr, Nbr.Local_Len, F8,
                       Omnid.Model.Max_Ip46_Text);
            Copy_Into (Nbr.Cluster, Nbr.Cluster_Len, F9,
                       Omnid.Model.Max_V4_Text);

            --  extras: comma list into 512-byte cells
            Nbr.N_Extra := 0;
            if F10'Length > 0 then
               declare
                  F : Natural := F10'First;
               begin
                  loop
                     declare
                        L : Natural := F - 1;
                     begin
                        while L < F10'Last
                          and then F10 (L + 1) /= ','
                        loop
                           L := L + 1;
                        end loop;
                        if Nbr.N_Extra >= Omnid.Model.Max_Bgpd_Nbr_Extra then
                           All_Ok := False;
                        elsif L - F + 1 > Omnid.Model.Max_Bgpd_Line then
                           All_Ok := False;
                        else
                           Nbr.N_Extra := Nbr.N_Extra + 1;
                           Nbr.Extra (Nbr.N_Extra) (1 .. L - F + 1) :=
                             F10 (F .. L);
                           Nbr.Extra_Lens (Nbr.N_Extra) := L - F + 1;
                        end if;
                        F := L + 2;
                     end;
                     exit when not All_Ok or else F > F10'Last + 1;
                  end loop;
               end;
            end if;
         end;
      end loop;

      --  defines: raw argv slots into 512-byte cells
      if All_Ok and then Def_Count > Omnid.Model.Max_Bgpd_Defines then
         All_Ok := False;
      end if;
      for I in 0 .. Def_Count - 1 loop
         exit when not All_Ok or else I >= Omnid.Model.Max_Bgpd_Defines;
         declare
            E : constant String := Argument (Def_Base + 1 + I);
         begin
            if E'Length > Omnid.Model.Max_Bgpd_Line then
               All_Ok := False;
            else
               Defines (I + 1) (1 .. E'Length) := E;
               Def_Lens (I + 1) := E'Length;
            end if;
         end;
      end loop;

      --  rules: raw argv slots into 512-byte cells
      if All_Ok and then Rule_Count > Omnid.Model.Max_Bgpd_Rules then
         All_Ok := False;
      end if;
      for I in 0 .. Rule_Count - 1 loop
         exit when not All_Ok or else I >= Omnid.Model.Max_Bgpd_Rules;
         declare
            E : constant String := Argument (Rule_Base + 1 + I);
         begin
            if E'Length > Omnid.Model.Max_Bgpd_Line then
               All_Ok := False;
            else
               Rules (I + 1) (1 .. E'Length) := E;
               Rules_Lens (I + 1) := E'Length;
            end if;
         end;
      end loop;

      if All_Ok
        and then Omnid.Model.Bgpd_Ok
                   (Router_Id  => Router_Id_S,
                    Local_As   => Parse_U32 (Local_As_S),
                    Neighbors   => Neighbors,
                    N_Neighbors => Nbr_Count,
                    Networks   => Networks,
                    Nets_Lens  => Nets_Lens,
                    N_Networks => N_Nets,
                    Defines    => Defines,
                    Def_Lens   => Def_Lens,
                    N_Defines  => Def_Count,
                    Rules      => Rules,
                    Rules_Lens => Rules_Lens,
                    N_Rules    => Rule_Count)
      then
         Ada.Text_IO.Put_Line ("OK");
      else
         Ada.Text_IO.Put_Line ("REJECT");
      end if;
   end Do_Vbgpd;

   procedure Do_Abi is
      use type Interfaces.Integer_64;
      use type Interfaces.Unsigned_64;
      Checks    : Natural := 0;
      Failures  : Natural := 0;

      procedure Check (Condition : Boolean; Name : String) is
      begin
         Checks := Checks + 1;
         if not Condition then
            Failures := Failures + 1;
            Ada.Text_IO.Put_Line ("FAIL abi " & Name);
         end if;
      end Check;

      procedure Check_Read
        (Value : Interfaces.Integer_64; Capacity : Natural)
      is
         R : constant Omnid.Abi.Count_Result :=
           Omnid.Abi.Read_Count (Value, Capacity);
         Expected : constant Boolean :=
           Value >= 0 and then Value <= Interfaces.Integer_64 (Capacity);
      begin
         Check (R.Ok = Expected, "read accept language");
         if R.Ok and then Expected then
            Check (R.Count = Natural (Value), "read result count");
         end if;
      end Check_Read;

      procedure Check_Write
        (Value : Interfaces.Integer_64; Capacity : Natural)
      is
         R : constant Omnid.Abi.Count_Result :=
           Omnid.Abi.Write_Count (Value, Capacity);
         Expected : constant Boolean :=
           Value > 0 and then Value <= Interfaces.Integer_64 (Capacity);
      begin
         Check (R.Ok = Expected, "write accept language");
         if R.Ok and then Expected then
            Check (R.Count = Natural (Value), "write result count");
         end if;
      end Check_Write;

      procedure Check_Request (Request, Capacity : Natural) is
      begin
         Check
           (Omnid.Abi.Request_Ok (Request, Capacity)
              = (Request <= Capacity),
            "request accept language");
      end Check_Request;

      procedure Check_Add
        (Total, Amount, Capacity : Interfaces.Unsigned_64)
      is
         R : constant Omnid.Abi.Total_Result :=
           Omnid.Abi.Add_Within_Cap (Total, Amount, Capacity);
         Expected : constant Boolean :=
           Total <= Capacity and then Amount <= Capacity - Total;
      begin
         Check (R.Ok = Expected, "total accept language");
         if R.Ok and then Expected then
            Check (R.Total = Total + Amount, "total result value");
         end if;
      end Check_Add;

      procedure Check_Size
        (Value : Interfaces.Integer_64; Capacity : Interfaces.Unsigned_64)
      is
         Expected : constant Boolean :=
           Value >= 0
           and then Interfaces.Unsigned_64 (Value) <= Capacity;
      begin
         Check
           (Omnid.Abi.File_Size_Ok (Value, Capacity) = Expected,
            "file-size accept language");
      end Check_Size;
   begin
      for Capacity in 0 .. 16 loop
         for Value in -2 .. 18 loop
            Check_Read (Interfaces.Integer_64 (Value), Capacity);
            Check_Write (Interfaces.Integer_64 (Value), Capacity);
         end loop;
         for Request in 0 .. 18 loop
            Check_Request (Request, Capacity);
         end loop;
      end loop;
      Check_Read (Interfaces.Integer_64'First, 16);
      Check_Read (Interfaces.Integer_64'Last, 16);
      Check_Write (Interfaces.Integer_64'First, 16);
      Check_Write (Interfaces.Integer_64'Last, 16);
      Check_Add (0, 0, 0);
      Check_Add (0, Interfaces.Unsigned_64'Last,
                 Interfaces.Unsigned_64'Last);
      Check_Add (Interfaces.Unsigned_64'Last, 0,
                 Interfaces.Unsigned_64'Last);
      Check_Add (Interfaces.Unsigned_64'Last, 1,
                 Interfaces.Unsigned_64'Last);
      Check_Add (Interfaces.Unsigned_64'Last - 1, 1,
                 Interfaces.Unsigned_64'Last);
      Check_Add (17, 23, 40);
      Check_Add (18, 23, 40);
      Check_Add (41, 0, 40);
      Check_Size (-1, Interfaces.Unsigned_64'Last);
      Check_Size (0, 0);
      Check_Size (1, 0);
      Check_Size (Interfaces.Integer_64'Last,
                  Interfaces.Unsigned_64'Last);
      Ada.Text_IO.Put_Line
        ("abi checks=" & Natural'Image (Checks)
         & " failures=" & Natural'Image (Failures));
      if Failures = 0 then
         Ada.Text_IO.Put_Line ("ABI-VALIDATORS-GREEN");
      else
         Ada.Command_Line.Set_Exit_Status (1);
      end if;
   end Do_Abi;

begin
   if Mode = "abi" then
      Do_Abi;
   elsif Mode = "rbidx" then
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
   elsif Mode = "vmac" then
      Do_Vmac;
   elsif Mode = "imgmac" then
      Do_Imgmac;
   elsif Mode = "normmac" then
      Do_Normmac;
   elsif Mode = "normendp" then
      Do_Normendp;
   elsif Mode = "wgpeer" then
      Do_Wgpeer;
   elsif Mode = "wgsect" then
      Do_Wgsect;
   elsif Mode = "dhcphosts" then
      Do_Dhcphosts;
   elsif Mode = "vendpoint" then
      Do_Vendpoint;
   elsif Mode = "vsubnet" then
      Do_Vsubnet;
   elsif Mode = "vdhcpd" then
      Do_Vdhcpd;
   elsif Mode = "sha256hex" then
      Do_Sha256_Arg;
   elsif Mode = "sha256file" then
      Do_Sha256_File;
   elsif Mode = "statehash" then
      Do_State_Hash_File;
   elsif Mode = "vunbound" then
      Do_Vunbound;
   elsif Mode = "vbgpd" then
      Do_Vbgpd;
   elsif Mode = "vhost" then
      Do_Boolean_Mode
        (Omnid.Valid.Valid_Hostname (Ada.Command_Line.Argument (2)));
   elsif Mode = "vip6" then
      Do_Boolean_Mode
        (Omnid.Net.Parse_Ipv6 (Ada.Command_Line.Argument (2)));
   elsif Mode = "vip46" then
      Do_Boolean_Mode
        (Omnid.Net.Valid_Ip46 (Ada.Command_Line.Argument (2)));
   elsif Mode = "vmd5" then
      Do_Boolean_Mode
        (Omnid.Valid.Valid_Md5_Password (Ada.Command_Line.Argument (2)));
   elsif Mode = "vsecname" then
      Do_Boolean_Mode
        (Omnid.Valid.Valid_Secret_Name (Ada.Command_Line.Argument (2)));
   elsif Mode = "vsecpath" then
      Do_Boolean_Mode
        (Omnid.Valid.Valid_Secret_Path (Ada.Command_Line.Argument (2)));
   elsif Mode = "vwg" then
      Do_Boolean_Mode
        (Omnid.Valid.Valid_Wg_Iface_Name (Ada.Command_Line.Argument (2)));
   elsif Mode = "vpftab" then
      Do_Boolean_Mode
        (Omnid.Valid.Valid_Pf_Table_Entry
           (Ada.Command_Line.Argument (2)));
   elsif Mode = "vpnet" then
      Do_Boolean_Mode
        (Omnid.Valid.Valid_Pf_Net (Ada.Command_Line.Argument (2)));
   else
      Do_Redact;
   end if;
exception
   when others =>
      Ada.Command_Line.Set_Exit_Status (1);
end Omnid_Core;