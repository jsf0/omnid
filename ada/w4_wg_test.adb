--  w4_wg_test — the W4.5.8 differential harness (Ada side).
--
--  Usage: w4_wg_test <fixture-root>
--
--  Fixtures: <root>/ifaces/<name>.txt is the live ifconfig
--  output (missing = the interface does not exist:
--  "ifconfig: device not found"); <root>/samples/*.txt are the
--  parser inputs (driver-seeded, identical both sides); the live
--  variants live in <root>/live/ and each apply case COPYs one
--  in first.  The transient secret handoff files land in
--  <root>/wg-tmp/; recordings NORMALIZE them to their
--  wg-key/wg-psk tag (the timestamp is nondeterministic).
--  wg_key/port/peer_del/peer_add/peer_descr RECORD ONLY (wg(8)
--  and ifconfig are never executed) with the wg-key-fail /
--  wg-port-fail / peer-del-fail / peer-del-err / peer-add-fail /
--  peer-descr-fail script arms.
--
--  Secrets: the REAL /var/omnid/secrets paths (the grammar is
--  fixed); the run_wg.sh driver seeds them — this harness only
--  READS.
with Ada.Command_Line;
with Ada.Directories;
with Ada.Text_IO;
with Ada.Strings.Unbounded;
with Interfaces;
with Omnid.Cfg;
with Omnid.Wg;
with Omnid.Wgcrypt;
with Omnid.Sys;

procedure W4_Wg_Test is

   package US  renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;
   package W   renames Omnid.Wg;
   package Sys renames Omnid.Sys;

   Root : constant String := Ada.Command_Line.Argument (1);
   Tmp  : constant String := Root & "/wg-tmp";
   Ifd  : constant String := Root & "/ifaces";

   Alice_Priv : constant String :=
     "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
   Alice_Pub  : constant String :=
     "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";
   P1 : constant String :=
     "lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA=";
   P2 : constant String :=
     "2KvZx8oJm/QE+1AoQCUeypbUoT4lEVmEHTI4I3mRkzo=";
   P3 : constant String :=
     "3mbmp7C0bOhow5XgYvjq0kM0y6g6Cxq3ePnclVfZ4mA=";
   PsK_Lit : constant String :=
     "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   --  Rust integer Display: no leading space
   function U16_Img (V : Interfaces.Unsigned_16) return String is
      S : constant String := Interfaces.Unsigned_16'Image (V);
   begin
      if S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end U16_Img;

   function U32_Img (V : Interfaces.Unsigned_32) return String is
      S : constant String := Interfaces.Unsigned_32'Image (V);
   begin
      if S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end U32_Img;

   -------------------
   --  case helpers  --
   -------------------
   procedure P (Line : String) is
   begin
      Ada.Text_IO.Put_Line (Line);
   end P;

   procedure Report (Tag : String; R : W.Str_Result) is
   begin
      if R.Ok then
         P (Tag & "=ok");
      else
         P (Tag & "=err:" & US.To_String (R.Err));
      end if;
   end Report;

   procedure Report_Text (Tag : String; R : W.Str_Result) is
   begin
      if R.Ok then
         P (Tag & "=" & US.To_String (R.Err));
      else
         P (Tag & "=err:" & US.To_String (R.Err));
      end if;
   end Report_Text;

   procedure Seed (Path : String; Content : String) is
      W2 : constant Sys.Op_Status :=
        Sys.Atomic_Write (Path, Content, 8#600#);
      pragma Unreferenced (W2);
   begin
      null;
   end Seed;

   procedure Quiet_Delete (Path : String) is
   begin
      begin
         Ada.Directories.Delete_File (Path);
      exception
         when others => null;
      end;
   end Quiet_Delete;

   function Read (Path : String) return String is
   begin
      return US.To_String (Sys.Read_File_Or_Default (Path));
   end Read;

   procedure Copy_Live (Variant : String) is
   begin
      if Ada.Directories.Exists
        (Root & "/live/" & Variant & ".txt")
      then
         Ada.Directories.Copy_File
           (Root & "/live/" & Variant & ".txt",
            Ifd & "/wg0.txt");
      else
         Quiet_Delete (Ifd & "/wg0.txt");
      end if;
   end Copy_Live;

   --  list the tmp dir (sorted, comma-joined; clean if empty)
   function List_Tmp return String is
      Acc : US.Unbounded_String;
      Names : Cfg.Str_Vector.Vector;
   begin
      if not Ada.Directories.Exists (Tmp) then
         return "clean";
      end if;
      declare
         Search : Ada.Directories.Search_Type;
      begin
         Ada.Directories.Start_Search (Search, Tmp, "");
         while Ada.Directories.More_Entries (Search) loop
            declare
               Ent : Ada.Directories.Directory_Entry_Type;
            begin
               Ada.Directories.Get_Next_Entry (Search, Ent);
               declare
                  Nm : constant String :=
                    Ada.Directories.Simple_Name (Ent);
               begin
                  if Nm /= "." and then Nm /= ".." then
                     --  insertion-sorted
                     declare
                        Pos : Positive := 1;
                     begin
                        while Pos <= Natural (Names.Length)
                          and then Names.Element (Pos) < Nm
                        loop
                           Pos := Pos + 1;
                        end loop;
                        Names.Insert (Pos, Nm);
                     end;
                  end if;
               end;
            end;
         end loop;
         Ada.Directories.End_Search (Search);
      exception
         when others => null;
      end;
      if Natural (Names.Length) = 0 then
         return "clean";
      end if;
      for I in 1 .. Natural (Names.Length) loop
         if I > 1 then
            US.Append (Acc, ",");
         end if;
         US.Append (Acc, Names.Element (I));
      end loop;
      return US.To_String (Acc);
   end List_Tmp;

   function Starts_With (S : String; Pre : String) return Boolean is
     (S'Length >= Pre'Length
      and then S (S'First .. S'First + Pre'Length - 1) = Pre);

   --  normalize a secret path for recording: a transient
   --  <root>/wg-tmp/wg-<tag>-<ms> handoff records its
   --  wg-<tag>; persistent paths record verbatim
   function Norm (Path : String) return String is
      Pre : constant String := Tmp & "/";
   begin
      if not Starts_With (Path, Pre) then
         return Path;
      end if;
      declare
         Base : constant String :=
           Path (Pre'Length + 1 .. Path'Last);
      begin
         for I in reverse Base'Range loop
            if Base (I) = '-' then
               return Base (Base'First .. I - 1);
            end if;
         end loop;
         return Base;
      end;
   end Norm;

   ----------------------------
   --  the ops seam (harness) --
   ----------------------------
   function H_If_Show (Name : String) return W.Run_R is
      Path : constant String := Ifd & "/" & Name & ".txt";
   begin
      if not Ada.Directories.Exists (Path) then
         return W.Run_R'
           (Ok   => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +(Name & ": no such interface" & ASCII.LF),
            Rpc  => US.Null_Unbounded_String);
      end if;
      return W.Run_R'
        (Ok   => True, Code => 0,
         Outp => +Read (Path),
         Err  => US.Null_Unbounded_String,
         Rpc  => US.Null_Unbounded_String);
   end H_If_Show;

   function H_Wg_Key (Iface : String; Path : String)
     return W.Run_R
   is
   begin
      Ada.Text_IO.Put_Line
        ("a.wg_key " & Iface & " path=" & Norm (Path));
      if Ada.Directories.Exists (Root & "/wg-key-fail") then
         return W.Run_R'
           (Ok   => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +"harness-scripted failure",
            Rpc  => US.Null_Unbounded_String);
      end if;
      return W.Run_R'
        (Ok   => True, Code => 0,
         Outp => US.Null_Unbounded_String,
         Err  => US.Null_Unbounded_String,
         Rpc  => US.Null_Unbounded_String);
   end H_Wg_Key;

   function H_Wg_Port
     (Iface : String; Port : Interfaces.Unsigned_16)
     return W.Run_R
   is
   begin
      Ada.Text_IO.Put_Line
        ("a.wg_port " & Iface & " " & U16_Img (Port));
      if Ada.Directories.Exists (Root & "/wg-port-fail") then
         return W.Run_R'
           (Ok   => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +"harness-scripted failure",
            Rpc  => US.Null_Unbounded_String);
      end if;
      return W.Run_R'
        (Ok   => True, Code => 0,
         Outp => US.Null_Unbounded_String,
         Err  => US.Null_Unbounded_String,
         Rpc  => US.Null_Unbounded_String);
   end H_Wg_Port;

   function H_Wg_Peer_Del (Iface : String; Peer : String)
     return W.Run_R
   is
   begin
      Ada.Text_IO.Put_Line
        ("a.wg_peer_del " & Iface & " " & Peer);
      if Ada.Directories.Exists (Root & "/peer-del-err") then
         return W.Run_R'
           (Ok   => False, Code => 0,
            Outp => US.Null_Unbounded_String,
            Err  => US.Null_Unbounded_String,
            Rpc  => +"stub refused by harness");
      end if;
      if Ada.Directories.Exists (Root & "/peer-del-fail") then
         return W.Run_R'
           (Ok   => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +"harness-scripted failure",
            Rpc  => US.Null_Unbounded_String);
      end if;
      return W.Run_R'
        (Ok   => True, Code => 0,
         Outp => US.Null_Unbounded_String,
         Err  => US.Null_Unbounded_String,
         Rpc  => US.Null_Unbounded_String);
   end H_Wg_Peer_Del;

   function H_Wg_Peer_Add (A : W.Peer_Add_Args)
     return W.Run_R
   is
      Acc : US.Unbounded_String;
   begin
      US.Append (Acc, "a.wg_peer_add "
        & US.To_String (A.Name) & " " & US.To_String (A.Peer));
      US.Append (Acc, " psk=");
      if A.Psk_Present then
         US.Append (Acc, Norm (US.To_String (A.Psk_Path)));
      else
         US.Append (Acc, "-");
      end if;
      US.Append (Acc, " ep=");
      if A.Ep.Present then
         US.Append (Acc, US.To_String (A.Ep.Host) & ":"
           & U16_Img (A.Ep.Port));
      else
         US.Append (Acc, "-");
      end if;
      US.Append (Acc, " aips=");
      declare
         First : Boolean := True;
      begin
         for I in 1 ..
           Natural (Cfg.Str_Vector.Length (A.Aips))
         loop
            if not First then
               US.Append (Acc, ",");
            end if;
            First := False;
            US.Append (Acc,
              Cfg.Str_Vector.Element (A.Aips, I));
         end loop;
         if First then
            US.Append (Acc, "-");
         end if;
      end;
      US.Append (Acc, " pka=");
      if A.Pka_Present then
         US.Append (Acc, U32_Img (A.Pka));
      else
         US.Append (Acc, "-");
      end if;
      Ada.Text_IO.Put_Line (US.To_String (Acc));
      if Ada.Directories.Exists (Root & "/peer-add-fail") then
         return W.Run_R'
           (Ok   => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +"harness-scripted failure",
            Rpc  => US.Null_Unbounded_String);
      end if;
      return W.Run_R'
        (Ok   => True, Code => 0,
         Outp => US.Null_Unbounded_String,
         Err  => US.Null_Unbounded_String,
         Rpc  => US.Null_Unbounded_String);
   end H_Wg_Peer_Add;

   function H_Wg_Peer_Descr
     (Iface : String; Peer : String; Descr : String)
     return W.Run_R
   is
   begin
      Ada.Text_IO.Put_Line
        ("a.wg_peer_descr " & Iface & " " & Peer & " " & Descr);
      if Ada.Directories.Exists (Root & "/peer-descr-fail") then
         return W.Run_R'
           (Ok   => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +"harness-scripted failure",
            Rpc  => US.Null_Unbounded_String);
      end if;
      return W.Run_R'
        (Ok   => True, Code => 0,
         Outp => US.Null_Unbounded_String,
         Err  => US.Null_Unbounded_String,
         Rpc  => US.Null_Unbounded_String);
   end H_Wg_Peer_Descr;

   -------------------
   --  config builders (field-for-field the oracle's TOML
   --  configs; parse-only cases marked below)
   -------------------
   use type Interfaces.Unsigned_32;

   function Base_Peer (Pub : String) return Cfg.Wg_Peer_T is
      Pe : Cfg.Wg_Peer_T;
   begin
      Pe.Public_Key := +Pub;
      return Pe;
   end Base_Peer;

   function Main_Cfg (Strict : Boolean) return Cfg.Config_T is
      C  : Cfg.Config_T := Cfg.Empty_Config;
      S  : Cfg.Wg_Section_T;
      Pe1 : Cfg.Wg_Peer_T := Base_Peer (P1);
      Pe2 : Cfg.Wg_Peer_T := Base_Peer (P2);
   begin
      S.Present := True;
      S.Private_Key_Present := True;
      S.Private_Key := +Alice_Priv;
      S.Listen_Port_Present := True;
      S.Listen_Port := 51820;
      S.Strict := Strict;
      Pe1.Allowed_Ips.Append ("10.99.2.7/32");
      Pe1.Allowed_Ips.Append ("10.99.1.0/24");
      Pe1.Endpoint_Present := True;
      Pe1.Endpoint := +"203.0.113.10:51820";
      Pe1.Preshared_Key_Present := True;
      Pe1.Preshared_Key := +PsK_Lit;
      Pe1.Keepalive_Present := True;
      Pe1.Keepalive := 25;
      Pe1.Description_Present := True;
      Pe1.Description := +"dc1 uplink";
      Pe2.Allowed_Ips.Append ("10.88.0.0/16");
      S.Peers.Append (Pe1);
      S.Peers.Append (Pe2);
      C.Wireguard.Insert ("wg0", S);
      return C;
   end Main_Cfg;

   --  main + the third peer (the OLD config for managed removal)
   function Main_P3_Cfg return Cfg.Config_T is
      C  : Cfg.Config_T := Main_Cfg (False);
      S  : constant Cfg.Wg_Section_T :=
        C.Wireguard.Element ("wg0");
      Pe3 : Cfg.Wg_Peer_T := Base_Peer (P3);
   begin
      Pe3.Allowed_Ips.Append ("10.77.0.0/16");
      declare
         S2 : Cfg.Wg_Section_T := S;
      begin
         S2.Peers.Append (Pe3);
         C.Wireguard.Replace ("wg0", S2);
      end;
      return C;
   end Main_P3_Cfg;

   function Key_File_Cfg (Path : String) return Cfg.Config_T is
      C : Cfg.Config_T := Main_Cfg (False);
      S : Cfg.Wg_Section_T := C.Wireguard.Element ("wg0");
   begin
      S.Private_Key_Present := False;
      S.Private_Key := US.Null_Unbounded_String;
      S.Private_Key_File_Present := True;
      S.Private_Key_File := +Path;
      C.Wireguard.Replace ("wg0", S);
      return C;
   end Key_File_Cfg;

   function PsK_File_Cfg return Cfg.Config_T is
      C : Cfg.Config_T := Main_Cfg (False);
      S : Cfg.Wg_Section_T := C.Wireguard.Element ("wg0");
      Pe1 : Cfg.Wg_Peer_T :=
        Cfg.Wg_Peer_Vector.Element (S.Peers, 1);
   begin
      Pe1.Preshared_Key_Present := False;
      Pe1.Preshared_Key := US.Null_Unbounded_String;
      Pe1.Preshared_Key_File_Present := True;
      Pe1.Preshared_Key_File :=
        +"/var/omnid/secrets/omnid-wg-pskfile";
      Cfg.Wg_Peer_Vector.Replace_Element (S.Peers, 1, Pe1);
      C.Wireguard.Replace ("wg0", S);
      return C;
   end PsK_File_Cfg;

   function Host_Ep_Cfg return Cfg.Config_T is
      C : Cfg.Config_T := Main_Cfg (False);
      S : Cfg.Wg_Section_T := C.Wireguard.Element ("wg0");
      Pe1 : Cfg.Wg_Peer_T :=
        Cfg.Wg_Peer_Vector.Element (S.Peers, 1);
   begin
      Pe1.Endpoint := +"upstream.example.org:51820";
      Cfg.Wg_Peer_Vector.Replace_Element (S.Peers, 1, Pe1);
      C.Wireguard.Replace ("wg0", S);
      return C;
   end Host_Ep_Cfg;

   function Self_Peer_Cfg return Cfg.Config_T is
      C : Cfg.Config_T :=
        Key_File_Cfg ("/var/omnid/secrets/omnid-wg-privfile");
      S : Cfg.Wg_Section_T := C.Wireguard.Element ("wg0");
      Pe : Cfg.Wg_Peer_T := Base_Peer (Alice_Pub);
   begin
      Pe.Allowed_Ips.Append ("10.66.0.0/16");
      Cfg.Wg_Peer_Vector.Replace_Element (S.Peers, 1, Pe);
      Cfg.Wg_Peer_Vector.Delete (S.Peers, 2);
      C.Wireguard.Replace ("wg0", S);
      return C;
   end Self_Peer_Cfg;

   --  parse-ONLY parity cases (check() rejects them)
   function Neither_Key_Cfg return Cfg.Config_T is
      C : Cfg.Config_T := Main_Cfg (False);
      S : Cfg.Wg_Section_T := C.Wireguard.Element ("wg0");
   begin
      S.Private_Key_Present := False;
      S.Private_Key := US.Null_Unbounded_String;
      C.Wireguard.Replace ("wg0", S);
      return C;
   end Neither_Key_Cfg;

   function Both_Key_Cfg return Cfg.Config_T is
      C : Cfg.Config_T :=
        Key_File_Cfg ("/var/omnid/secrets/omnid-wg-privfile");
      S : Cfg.Wg_Section_T := C.Wireguard.Element ("wg0");
   begin
      S.Private_Key_Present := True;
      S.Private_Key := +Alice_Priv;
      C.Wireguard.Replace ("wg0", S);
      return C;
   end Both_Key_Cfg;

   function PsK_Both_Cfg return Cfg.Config_T is
      C : Cfg.Config_T := Main_Cfg (False);
      S : Cfg.Wg_Section_T := C.Wireguard.Element ("wg0");
      Pe1 : Cfg.Wg_Peer_T :=
        Cfg.Wg_Peer_Vector.Element (S.Peers, 1);
   begin
      Pe1.Preshared_Key_File_Present := True;
      Pe1.Preshared_Key_File :=
        +"/var/omnid/secrets/omnid-wg-pskfile";
      Cfg.Wg_Peer_Vector.Replace_Element (S.Peers, 1, Pe1);
      C.Wireguard.Replace ("wg0", S);
      return C;
   end PsK_Both_Cfg;

   function Bad_Ep_Cfg return Cfg.Config_T is
      C : Cfg.Config_T := Main_Cfg (False);
      S : Cfg.Wg_Section_T := C.Wireguard.Element ("wg0");
      Pe1 : Cfg.Wg_Peer_T :=
        Cfg.Wg_Peer_Vector.Element (S.Peers, 1);
   begin
      Pe1.Endpoint := +"bad";
      Cfg.Wg_Peer_Vector.Replace_Element (S.Peers, 1, Pe1);
      C.Wireguard.Replace ("wg0", S);
      return C;
   end Bad_Ep_Cfg;

   --  two interfaces (the sorted-map iteration-order proof)
   function Two_Iface_Cfg return Cfg.Config_T is
      C  : Cfg.Config_T := Main_Cfg (False);
      S1 : Cfg.Wg_Section_T :=
        C.Wireguard.Element ("wg0");
      S2 : Cfg.Wg_Section_T := S1;
      Pe2 : Cfg.Wg_Peer_T := Base_Peer (P2);
   begin
      Pe2.Allowed_Ips.Append ("10.88.0.0/16");
      S2.Listen_Port := 51822;
      S2.Peers.Clear;
      S2.Peers.Append (Pe2);
      C.Wireguard.Insert ("wg1", S2);
      return C;
   end Two_Iface_Cfg;

begin
   Ada.Directories.Create_Path (Tmp);
   Ada.Directories.Create_Path (Ifd);

   --  p.* : the parser (pure, over driver-seeded samples) ----
   P ("p.sample=" & W.Debug_Image
     (W.Parse_Wg_Output (Read (Root & "/samples/sample.txt"))));
   P ("p.jitter=" & W.Debug_Image
     (W.Parse_Wg_Output (Read (Root & "/samples/jitter.txt"))));
   P ("p.crlf=" & W.Debug_Image
     (W.Parse_Wg_Output (Read (Root & "/samples/crlf.txt"))));
   P ("p.dup=" & W.Debug_Image
     (W.Parse_Wg_Output (Read (Root & "/samples/dup.txt"))));
   P ("p.badpka=" & W.Debug_Image
     (W.Parse_Wg_Output (Read (Root & "/samples/badpka.txt"))));
   P ("p.empty=" & W.Debug_Image
     (W.Parse_Wg_Output ("")));

   --  sl.* : state_line ---------------------------------------
   Copy_Live ("clean");
   P ("sl.present=" & US.To_String (W.State_Line ("wg0", H_If_Show'Access).Err));
   Quiet_Delete (Ifd & "/wg0.txt");
   P ("sl.missing=" & US.To_String (W.State_Line ("wg0", H_If_Show'Access).Err));

   --  v.* : the X25519 derivation (KAT-pinned by the driver) --
   declare
      Pub : String (1 .. 44);
   begin
      if Omnid.Wgcrypt.Wg_Public_From_Private (Alice_Priv, Pub)
      then
         P ("v.pub.alice=" & Pub);
      else
         P ("v.pub.alice=err");
      end if;
      if Omnid.Wgcrypt.Wg_Public_From_Private
        ("not base64!!", Pub)
      then
         P ("v.pub.bad=" & Pub);
      else
         P ("v.pub.bad=err");
      end if;
   end;

   Report ("val.ok", W.Validate (Main_Cfg (False)));

   --  a.* : apply -----------------------------------------------
   --  a.clean: live == want -> nothing recorded
   Copy_Live ("clean");
   Report ("a.clean",
     W.Apply (Main_Cfg (False), Main_Cfg (False), Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));

   --  a.sweep: a leftover tmp file is swept at apply_one start
   Seed (Tmp & "/wg-key-999", "leftover");
   Report ("a.sweep",
     W.Apply (Main_Cfg (False), Main_Cfg (False), Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));
   P ("tmp.after_sweep=" & List_Tmp);

   --  a.keydiff: embedded key -> the transient handoff
   Copy_Live ("keydiff");
   Report ("a.keydiff",
     W.Apply (Main_Cfg (False), Cfg.Empty_Config, Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));

   --  a.keyfile: private_key_file -> the persistent path
   Copy_Live ("keydiff");
   Report ("a.keyfile",
     W.Apply (Key_File_Cfg ("/var/omnid/secrets/omnid-wg-privfile"),
              Cfg.Empty_Config, Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));

   --  a.portdiff: listen port differs
   Copy_Live ("portdiff");
   Report ("a.portdiff",
     W.Apply (Main_Cfg (False), Cfg.Empty_Config, Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));

   --  a.pkachange: peer1 changed -> replace (del+add+descr)
   Copy_Live ("pkachange");
   Report ("a.pkachange",
     W.Apply (Main_Cfg (False), Cfg.Empty_Config, Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));
   P ("tmp.after_pkachange=" & List_Tmp);

   --  a.misspeer: peer2 absent live -> add only
   Copy_Live ("misspeer");
   Report ("a.misspeer",
     W.Apply (Main_Cfg (False), Cfg.Empty_Config, Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));

   --  a.pskfile: preshared_key_file -> the persistent path
   Copy_Live ("pkachange");
   Report ("a.pskfile",
     W.Apply (PsK_File_Cfg, Cfg.Empty_Config, Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));

   --  a.hostep: hostname endpoint -> re-applied EVERY time
   --  (del+add even though port matches)
   Copy_Live ("hostname");
   Report ("a.hostep",
     W.Apply (Host_Ep_Cfg, Cfg.Empty_Config, Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));

   --  a.twoiface: sorted-map iteration order (wg0 then wg1)
   Copy_Live ("keydiff");
   declare
      Text : constant String := Read (Root & "/live/noport.txt");
   begin
      if not Starts_With (Text, "wg0:") then raise Program_Error with "bad WG fixture header"; end if;
      Seed (Ifd & "/wg1.txt", "wg1" & Text (Text'First + 3 .. Text'Last));
   end;
   Report ("a.twoiface",
     W.Apply (Two_Iface_Cfg, Cfg.Empty_Config, Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));
   Quiet_Delete (Ifd & "/wg1.txt");

   --  a.extrarem: strict removes an unmanaged live peer
   Copy_Live ("extrap");
   Report ("a.extrarem",
     W.Apply (Main_Cfg (True), Cfg.Empty_Config, Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));

   --  a.managedrem: the old config managed p3 -> removed
   Copy_Live ("extrap");
   Report ("a.managedrem",
     W.Apply (Main_Cfg (False), Main_P3_Cfg, Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));

   --  a.nomanagedrem: unmanaged, not strict -> left alone
   Copy_Live ("extrap");
   Report ("a.nomanagedrem",
     W.Apply (Main_Cfg (False), Cfg.Empty_Config, Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));

   --  a.teardown: section gone, iface alive -> old peers removed
   Copy_Live ("clean");
   Report ("a.teardown",
     W.Apply (Cfg.Empty_Config, Main_Cfg (False), Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));

   --  a.teardowngone: interface gone -> nothing
   Quiet_Delete (Ifd & "/wg0.txt");
   Report ("a.teardowngone",
     W.Apply (Cfg.Empty_Config, Main_Cfg (False), Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));

   --  a.selfpeer: the resolved self-peer guard
   Copy_Live ("clean");
   Report ("a.selfpeer",
     W.Apply (Self_Peer_Cfg, Cfg.Empty_Config, Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));

   --  a.keyfail
   Copy_Live ("keydiff");
   Seed (Root & "/wg-key-fail", "x");
   Report ("a.keyfail",
     W.Apply (Main_Cfg (False), Cfg.Empty_Config, Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));
   Quiet_Delete (Root & "/wg-key-fail");
   P ("tmp.after_keyfail=" & List_Tmp);

   --  a.keyfilefail
   Copy_Live ("keydiff");
   Seed (Root & "/wg-key-fail", "x");
   Report ("a.keyfilefail",
     W.Apply (Key_File_Cfg ("/var/omnid/secrets/omnid-wg-privfile"),
              Cfg.Empty_Config, Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));
   Quiet_Delete (Root & "/wg-key-fail");

   --  a.portfail
   Copy_Live ("portdiff");
   Seed (Root & "/wg-port-fail", "x");
   Report ("a.portfail",
     W.Apply (Main_Cfg (False), Cfg.Empty_Config, Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));
   Quiet_Delete (Root & "/wg-port-fail");

   --  a.peeraddfail
   Copy_Live ("misspeer");
   Seed (Root & "/peer-add-fail", "x");
   Report ("a.peeraddfail",
     W.Apply (Main_Cfg (False), Cfg.Empty_Config, Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));
   Quiet_Delete (Root & "/peer-add-fail");
   P ("tmp.after_peeraddfail=" & List_Tmp);

   --  a.peerdelerr: the RPC Err arm
   Copy_Live ("pkachange");
   Seed (Root & "/peer-del-err", "x");
   Report ("a.peerdelerr",
     W.Apply (Main_Cfg (False), Cfg.Empty_Config, Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));
   Quiet_Delete (Root & "/peer-del-err");

   --  a.descrfail
   Copy_Live ("pkachange");
   Seed (Root & "/peer-descr-fail", "x");
   Report ("a.descrfail",
     W.Apply (Main_Cfg (False), Cfg.Empty_Config, Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));
   Quiet_Delete (Root & "/peer-descr-fail");

   --  parse-only error arms
   Copy_Live ("clean");
   Report ("a.neither",
     W.Apply (Neither_Key_Cfg, Cfg.Empty_Config, Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));
   Report ("a.bothkey",
     W.Apply (Both_Key_Cfg, Cfg.Empty_Config, Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));
   Report ("a.pskboth",
     W.Apply (PsK_Both_Cfg, Cfg.Empty_Config, Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));
   Report ("a.badep",
     W.Apply (Bad_Ep_Cfg, Cfg.Empty_Config, Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));
   Report ("a.secretmiss",
     W.Apply (Key_File_Cfg ("/var/omnid/secrets/omnid-wg-miss"),
              Cfg.Empty_Config, Tmp,
              H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
              H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
              H_Wg_Peer_Descr'Access));

   --  ver.* : verify --------------------------------------------
   Copy_Live ("clean");
   Report ("ver.ok",
     W.Verify (Main_Cfg (False), H_If_Show'Access));
   Copy_Live ("keydiff");
   Report ("ver.key",
     W.Verify (Main_Cfg (False), H_If_Show'Access));
   Copy_Live ("portdiff");
   Report ("ver.port",
     W.Verify (Main_Cfg (False), H_If_Show'Access));
   Copy_Live ("noport");
   Report ("ver.portnone",
     W.Verify (Main_Cfg (False), H_If_Show'Access));
   Copy_Live ("misspeer");
   Report ("ver.misspeer",
     W.Verify (Main_Cfg (False), H_If_Show'Access));
   Copy_Live ("pkachange");
   Report ("ver.mismatch",
     W.Verify (Main_Cfg (False), H_If_Show'Access));
   Copy_Live ("extrap");
   Report ("ver.strict",
     W.Verify (Main_Cfg (True), H_If_Show'Access));
   Copy_Live ("clean");
   Report ("ver.secret",
     W.Verify (Key_File_Cfg ("/var/omnid/secrets/omnid-wg-miss"),
               H_If_Show'Access));

   --  d.* : drift ------------------------------------------------
   Copy_Live ("clean");
   P ("d.ok=" & W.Drift (Main_Cfg (False), Cfg.Empty_Config,
                         H_If_Show'Access));
   Quiet_Delete (Ifd & "/wg0.txt");
   P ("d.iferr=" & W.Drift (Main_Cfg (False), Cfg.Empty_Config,
                            H_If_Show'Access));
   Copy_Live ("diverged");
   P ("d.issues=" & W.Drift (Main_Cfg (False), Cfg.Empty_Config,
                             H_If_Show'Access));
   Copy_Live ("extrap");
   P ("d.strict=" & W.Drift (Main_Cfg (True), Cfg.Empty_Config,
                             H_If_Show'Access));
   P ("d.emptywg=" & W.Drift (Cfg.Empty_Config, Cfg.Empty_Config,
                              H_If_Show'Access));
end W4_Wg_Test;
