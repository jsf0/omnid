--  w4_iface_test — the W4.5.9 differential harness (Ada side).
--
--  Usage: w4_iface_test <fixture-root>
--
--  Mirrors the oracle's iface_mode (main.rs) case for case: same
--  fixture seeds, same calls, same print formats.  Fixtures:
--  <root>/samples/*.txt (parser inputs, driver-seeded), <root>/
--  ifaces/<name>.txt (live ifconfig output), <root>/
--  ifaces/<name>.HIDDEN (the visibility flag the create-flow
--  consumes; the RECORDING if_create DELETES it — the stub's
--  fixture side-effect, both sides identical), <root>/
--  if-<op>-fail (scripted mutator failures), <root>/artifacts/
--  hostname.<name> (the managed netstart artifacts, REAL
--  read/write on both sides).  ifconfig is NEVER executed.
--
--  Secrets: the REAL /var/omnid/secrets paths — the driver seeds,
--  this harness only READS.
with Ada.Command_Line;
with Ada.Directories;
with Ada.Sequential_IO;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Omnid.Cfg;
with Omnid.Iface;
with Omnid.Sys;

procedure W4_Iface_Test is

   package US    renames Ada.Strings.Unbounded;
   package Cfg   renames Omnid.Cfg;
   package Iface renames Omnid.Iface;
   package Sys   renames Omnid.Sys;

   Root : constant String := Ada.Command_Line.Argument (1);
   Art  : constant String := Root & "/artifacts";
   Ifd  : constant String := Root & "/ifaces";
   Sam  : constant String := Root & "/samples";

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   function Exists (P : String) return Boolean is
     (Ada.Directories.Exists (P));

   ----------------------------------------------------------------
   --  byte-exact file read (samples and ifconfig fixtures carry
   --  raw CR bytes; "" on any error — the oracle's
   --  read_to_string().unwrap_or_default())
   ----------------------------------------------------------------
   package ChIO is new Ada.Sequential_IO (Character);

   function Read_File (Path : String) return String is
      F   : ChIO.File_Type;
      Acc : US.Unbounded_String;
      C   : Character;
   begin
      if not Exists (Path) then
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
         return "";   --  unwrap_or_default (documented above)
   end Read_File;

   procedure Write_File (Path : String; Content : String) is
      W : constant Sys.Op_Status :=
        Sys.Atomic_Write (Path, Content, 8#600#);
      pragma Unreferenced (W);
   begin
      null;
   end Write_File;

   procedure Del_File (Path : String) is
   begin
      if Exists (Path) then
         Ada.Directories.Delete_File (Path);   --  guarded cleanup
      end if;
   end Del_File;

   ----------------------------------------------------------------
   --  print helpers
   ----------------------------------------------------------------
   procedure P (Line : String) is
   begin
      Ada.Text_IO.Put_Line (Line);
   end P;

   procedure Report (Tag : String; R : Iface.Str_Result) is
   begin
      if R.Ok then
         P (Tag & "=ok");
      else
         P (Tag & "=err:" & US.To_String (R.Err));
      end if;
   end Report;

   function U8_Img (V : Interfaces.Unsigned_8) return String is
      S : constant String := Interfaces.Unsigned_8'Image (V);
   begin
      if S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end U8_Img;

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

   function Bool_Img (B : Boolean) return String is
     (if B then "true" else "false");

   --  Rust {:?} Debug of &str (the corpus domain)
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

   ----------------------------------------------------------------
   --  the fixture helpers (identical shapes both sides)
   ----------------------------------------------------------------
   procedure Seed (Name : String; Text : String) is
   begin
      Write_File (Ifd & "/" & Name & ".txt", Text);
   end Seed;

   procedure Hide (Name : String) is
   begin
      Write_File (Ifd & "/" & Name & ".HIDDEN", "");
   end Hide;

   procedure Unhide (Name : String) is
   begin
      Del_File (Ifd & "/" & Name & ".HIDDEN");
   end Unhide;

   procedure Flag (Op : String) is
   begin
      Write_File (Root & "/if-" & Op & "-fail", "");
   end Flag;

   procedure Unflag (Op : String) is
   begin
      Del_File (Root & "/if-" & Op & "-fail");
   end Unflag;

   function Art_Path (Name : String) return String is
     (Art & "/hostname." & Name);

   procedure Art_Del (Name : String) is
   begin
      Del_File (Art_Path (Name));
   end Art_Del;

   procedure Artcat (Case_Tag : String; Name : String) is
      Content : constant US.Unbounded_String :=
        Sys.Read_File_Or_Default (Art_Path (Name));
   begin
      P ("a." & Case_Tag & ".art="
         & Dq (US.To_String (Content)));
   end Artcat;

   ----------------------------------------------------------------
   --  the ops seam callbacks (the StubOps mirror)
   ----------------------------------------------------------------
   function Fail_Err (Op : String) return Boolean is
     (Exists (Root & "/if-" & Op & "-fail"));

   function Run_Ok return Iface.Run_R is
     (Ok => True, Code => 0,
      Outp => US.Null_Unbounded_String,
      Err  => US.Null_Unbounded_String);

   function Run_Fail return Iface.Run_R is
     (Ok => True, Code => 1,
      Outp => US.Null_Unbounded_String,
      Err  => +"harness-scripted failure");

   function H_If_Show (N : String) return Iface.Run_R is
   begin
      if Exists (Ifd & "/" & N & ".HIDDEN") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err  => +(N & ": no such interface" & ASCII.LF));
      end if;
      declare
         Text : constant String :=
           Read_File (Ifd & "/" & N & ".txt");
      begin
         if Text'Length = 0 and then not Exists
           (Ifd & "/" & N & ".txt")
         then
            return (Ok => True, Code => 1,
                    Outp => US.Null_Unbounded_String,
                    Err  => +(N & ": no such interface" & ASCII.LF));
         end if;
         return (Ok => True, Code => 0,
                 Outp => +Text,
                 Err  => US.Null_Unbounded_String);
      end;
   end H_If_Show;

   function H_If_Create (N : String) return Iface.Run_R is
   begin
      P ("a.if_create " & N);
      Unhide (N);   --  the fixture side-effect both sides share
      if Fail_Err ("create") then
         return Run_Fail;
      end if;
      return Run_Ok;
   end H_If_Create;

   function H_If_Destroy (N : String) return Iface.Run_R is
   begin
      P ("a.if_destroy " & N);
      if Fail_Err ("destroy") then
         return Run_Fail;
      end if;
      return Run_Ok;
   end H_If_Destroy;

   function H_If_Up (N : String) return Iface.Run_R is
   begin
      P ("a.if_up " & N);
      if Fail_Err ("up") then
         return Run_Fail;
      end if;
      return Run_Ok;
   end H_If_Up;

   function H_If_Down (N : String) return Iface.Run_R is
   begin
      P ("a.if_down " & N);
      if Fail_Err ("down") then
         return Run_Fail;
      end if;
      return Run_Ok;
   end H_If_Down;

   function H_If_Alias
     (N      : String;
      Addr   : String;
      Prefix : Interfaces.Unsigned_8) return Iface.Run_R
   is
   begin
      P ("a.if_alias " & N & " " & Addr & " " & U8_Img (Prefix));
      if Fail_Err ("alias") then
         return Run_Fail;
      end if;
      return Run_Ok;
   end H_If_Alias;

   function H_If_Del_Addr (N : String; Addr : String)
     return Iface.Run_R is
   begin
      P ("a.if_del_addr " & N & " " & Addr);
      if Fail_Err ("deladdr") then
         return Run_Fail;
      end if;
      return Run_Ok;
   end H_If_Del_Addr;

   function H_If_Mtu (N : String; Mtu : Interfaces.Unsigned_32)
     return Iface.Run_R is
   begin
      P ("a.if_mtu " & N & " " & U32_Img (Mtu));
      if Fail_Err ("mtu") then
         return Run_Fail;
      end if;
      return Run_Ok;
   end H_If_Mtu;

   function H_If_Desc (N : String; Desc : String)
     return Iface.Run_R is
   begin
      P ("a.if_desc " & N & " " & Desc);
      if Fail_Err ("desc") then
         return Run_Fail;
      end if;
      return Run_Ok;
   end H_If_Desc;

   function H_If_Autoconf (N : String; On : Boolean)
     return Iface.Run_R is
   begin
      P ("a.if_autoconf " & N & " " & (if On then "1" else "0"));
      if Fail_Err ("autoconf") then
         return Run_Fail;
      end if;
      return Run_Ok;
   end H_If_Autoconf;

   function Strip_Root (Path : String) return String is
   begin
      if Path'Length > Root'Length
        and then Path (Path'First .. Path'First + Root'Length - 1)
                   = Root
      then
         return Path (Path'First + Root'Length .. Path'Last);
      end if;
      return Path;
   end Strip_Root;

   function H_If_Wlan_Apply (N : String; Path : String)
     return Iface.Run_R is
   begin
      P ("a.wlan_apply " & N & " " & Strip_Root (Path));
      if Fail_Err ("wlanapply") then
         return Run_Fail;
      end if;
      return Run_Ok;
   end H_If_Wlan_Apply;

   ----------------------------------------------------------------
   --  the case wrappers (every seam wired)
   ----------------------------------------------------------------
   use type Cfg.Config_T;

   function Apply_Case
     (C   : Cfg.Config_T;
      Old : Cfg.Config_T) return Iface.Str_Result
   is
   begin
      return Iface.Apply
        (C, Old, Art,
         H_If_Show'Access,
         H_If_Create'Access,
         H_If_Destroy'Access,
         H_If_Up'Access,
         H_If_Down'Access,
         H_If_Alias'Access,
         H_If_Del_Addr'Access,
         H_If_Mtu'Access,
         H_If_Desc'Access,
         H_If_Autoconf'Access,
         H_If_Wlan_Apply'Access);
   end Apply_Case;

   function Verify_Case (C : Cfg.Config_T) return Iface.Str_Result is
   begin
      return Iface.Verify (C, Art, H_If_Show'Access);
   end Verify_Case;

   function Drift_Case
     (C   : Cfg.Config_T;
      Old : Cfg.Config_T) return String is
   begin
      return Iface.Drift (C, Old, Art, H_If_Show'Access);
   end Drift_Case;

   ----------------------------------------------------------------
   --  config builders
   ----------------------------------------------------------------
   function Cfg_New return Cfg.Config_T is
     ((others => <>));

   function IC return Cfg.Iface_T is
     ((others => <>));

   procedure Add_Ip (I : in out Cfg.Iface_T; Ip : String) is
   begin
      Cfg.Str_Vector.Append (I.Ips, Ip);
   end Add_Ip;

   procedure Put_Iface (C : in out Cfg.Config_T;
                        Name : String; I : Cfg.Iface_T) is
   begin
      Cfg.Iface_Maps.Insert (C.Interfaces, Name, I);
   end Put_Iface;

   --  "-" is the absent marker (no corpus value is "-")
   function WC (Nwid        : String;
                Wpakey      : String;
                Wpakey_File : String;
                Chan        : Interfaces.Unsigned_16;
                Mode        : String;
                Hostap      : Boolean) return Cfg.Wireless_Cfg_T
   is
      W : Cfg.Wireless_Cfg_T := (others => <>);
   begin
      W.Nwid := +Nwid;
      if Wpakey /= "-" then
         W.Wpakey_Present := True;
         W.Wpakey := +Wpakey;
      end if;
      if Wpakey_File /= "-" then
         W.Wpakey_File_Present := True;
         W.Wpakey_File := +Wpakey_File;
      end if;
      W.Chan := Chan;
      if Mode /= "-" then
         W.Mode_Present := True;
         W.Mode := +Mode;
      end if;
      W.Hostap := Hostap;
      return W;
   end WC;

   function Opt_Str_Img (Present : Boolean; S : US.Unbounded_String)
     return String is
     (if Present then "Some(" & Dq (US.To_String (S)) & ")"
      else "None");

   --  the Rust {:?} of model.rs WirelessCfg
   function Wc_Debug (W : Cfg.Wireless_Cfg_T) return String is
     ("WirelessCfg { nwid: " & Dq (US.To_String (W.Nwid))
      & ", wpakey: " & Opt_Str_Img (W.Wpakey_Present, W.Wpakey)
      & ", wpakey_file: "
      & Opt_Str_Img (W.Wpakey_File_Present, W.Wpakey_File)
      & ", chan: " & U16_Img (W.Chan)
      & ", mode: " & Opt_Str_Img (W.Mode_Present, W.Mode)
      & ", hostap: " & Bool_Img (W.Hostap) & " }");

   procedure Report_Resolve (Tag : String;
                             R : Iface.Resolve_Result) is
   begin
      if R.Ok then
         P (Tag & "=Ok(" & Wc_Debug (R.W) & ")");
      else
         P (Tag & "=Err(" & Dq (US.To_String (R.Err)) & ")");
      end if;
   end Report_Resolve;

   procedure Report_Text (Tag : String; R : Iface.Str_Result) is
   begin
      if R.Ok then
         P (Tag & "=Ok(" & Dq (US.To_String (R.Err)) & ")");
      else
         P (Tag & "=Err(" & Dq (US.To_String (R.Err)) & ")");
      end if;
   end Report_Text;

   ----------------------------------------------------------------
   --  shared config shapes (the a.*/v.*/d.* cases)
   ----------------------------------------------------------------
   Hdr : constant String :=
     "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST>"
     & " mtu 1500" & ASCII.LF;
   Down_Hdr : constant String :=
     "em0: flags=8802<BROADCAST,SIMPLEX,MULTICAST>"
     & " mtu 1500" & ASCII.LF;

   --  cstrict / cmtu / cdesc / cup / cdown / cdhcp / iwl /
   --  vwl / vfile / ioldwl — built in the declare part below.

   C_Simple : Cfg.Config_T;
   C_Strict : Cfg.Config_T;
   C_Mtu    : Cfg.Config_T;
   C_Desc   : Cfg.Config_T;
   C_Up     : Cfg.Config_T;
   C_Down   : Cfg.Config_T;
   C_Dhcp   : Cfg.Config_T;
   C_Create : Cfg.Config_T;
   I_Wl     : Cfg.Iface_T;
   I_Old_Wl : Cfg.Iface_T;
   I_V_Wl   : Cfg.Iface_T;
   I_V_File : Cfg.Iface_T;
   W_Full   : Cfg.Wireless_Cfg_T;

begin

   --  the shared configs (order-free declarations)
   declare
      I : Cfg.Iface_T := IC;
   begin
      Add_Ip (I, "192.168.1.1/24");
      Put_Iface (C_Simple, "em0", I);
   end;
   declare
      I : Cfg.Iface_T := IC;
   begin
      Add_Ip (I, "192.168.1.1/24");
      I.Strict := True;
      Put_Iface (C_Strict, "em0", I);
   end;
   declare
      I : Cfg.Iface_T := IC;
   begin
      I.Mtu_Present := True;
      I.Mtu := 8000;
      Put_Iface (C_Mtu, "em0", I);
   end;
   declare
      I : Cfg.Iface_T := IC;
   begin
      I.Description_Present := True;
      I.Description := +"edge link";
      Put_Iface (C_Desc, "em0", I);
   end;
   declare
      I : Cfg.Iface_T := IC;
   begin
      I.Up_Present := True;
      I.Up := True;
      Put_Iface (C_Up, "em0", I);
   end;
   declare
      I : Cfg.Iface_T := IC;
   begin
      I.Up_Present := True;
      I.Up := False;
      Put_Iface (C_Down, "em0", I);
   end;
   declare
      I : Cfg.Iface_T := IC;
   begin
      I.Dhcp := True;
      Put_Iface (C_Dhcp, "em0", I);
   end;
   declare
      I : Cfg.Iface_T := IC;
   begin
      Add_Ip (I, "10.9.0.1/32");
      I.Create := True;
      Put_Iface (C_Create, "em9", I);
   end;
   I_Wl := IC;
   I_Wl.Wireless_Present := True;
   I_Wl.Wireless := WC ("AP", "12345678", "-", 6, "-", False);
   I_Old_Wl := IC;
   I_Old_Wl.Wireless_Present := True;
   I_Old_Wl.Wireless := WC ("AP", "12345678", "-", 6, "-", False);
   I_V_Wl := IC;
   I_V_Wl.Wireless_Present := True;
   I_V_Wl.Wireless := WC ("AP", "12345678", "-", 6, "11n", True);
   I_V_File := IC;
   I_V_File.Wireless_Present := True;
   I_V_File.Wireless :=
     WC ("AP", "-", "/var/omnid/secrets/omnid-if-miss",
         6, "-", False);
   W_Full := WC ("AP", "VeryLongPassword", "-", 6, "11n", True);

   --  ---- p.* : the parser corpus
   declare
      type Case_List is array (Positive range 1 .. 22)
        of String (1 .. 12);
      Cases : constant Case_List :=
        ("sample      ", "vio         ", "wlan        ",
         "nwidq       ", "nesc        ", "nwidqopen   ",
         "nwidchan    ", "nwidcut     ", "ptp         ",
         "hostile     ", "crlf        ", "noncontig   ",
         "zeromask    ", "mediaonly   ", "medianoval  ",
         "chandrop    ", "mtuzero     ", "mtuover     ",
         "mtunone     ", "descempty   ", "uponly      ",
         "wlan2       ");
   begin
      for K in Cases'Range loop
         declare
            function Case_Img (S : String) return String;
            function Case_Img (S : String) return String is
            begin
               for J in S'Range loop
                  if S (J) = ' ' then
                     return S (S'First .. J - 1);
                  end if;
               end loop;
               return S;
            end Case_Img;
            Name : constant String := Case_Img (Cases (K));
         begin
            P ("p." & Name & "="
               & Iface.Debug_Image
                 (Iface.Parse_Ifconfig_Output
                    (Read_File (Sam & "/" & Name & ".txt"))));
         end;
      end loop;
   end;
   P ("p.empty="
      & Iface.Debug_Image (Iface.Parse_Ifconfig_Output ("")));

   --  ---- h.* : state_line
   Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
     & "MULTICAST> mtu 1500" & ASCII.LF
     & ASCII.HT & "inet 10.0.0.1 netmask 0xffffff00" & ASCII.LF
     & ASCII.HT & "inet 10.0.0.2 netmask 0xffffff00" & ASCII.LF);
   Seed ("ax0", "ax0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
     & "MULTICAST,AUTOCONF4> mtu 1500" & ASCII.LF
     & ASCII.HT & "inet 45.1.2.3 netmask 0xfffffe00" & ASCII.LF
     & ASCII.HT & "inet 45.9.8.7 netmask 0xfffffe00" & ASCII.LF);
   Seed ("ath0", "ath0: flags=8943<UP,BROADCAST,RUNNING,SIMPLEX,"
     & "MULTICAST> mtu 1500" & ASCII.LF
     & ASCII.HT & "media: IEEE802.11 autoselect mode 11n hostap"
     & ASCII.LF
     & ASCII.HT & "ieee80211: nwid AP chan 6 wpakey" & ASCII.LF);
   Art_Del ("em0");
   P ("h.static=" & US.To_String (Iface.State_Line ("em0", Art,
                                      H_If_Show'Access).Err));
   P ("h.auto=" & US.To_String (Iface.State_Line ("ax0", Art,
                                    H_If_Show'Access).Err));
   P ("h.wlan=" & US.To_String (Iface.State_Line ("ath0", Art,
                                    H_If_Show'Access).Err));
   Write_File (Art_Path ("em0"), "inet 10.0.0.5/24" & ASCII.LF);
   P ("h.art=" & US.To_String (Iface.State_Line ("em0", Art,
                                   H_If_Show'Access).Err));
   P ("h.miss=" & US.To_String (Iface.State_Line ("em8", Art,
                                     H_If_Show'Access).Err));
   Art_Del ("em0");

   --  ---- g.* : generate_hostname (RESOLVED configs)
   Report_Text ("g.full", Iface.Generate_Hostname (W_Full));
   declare
      Gp : constant Cfg.Wireless_Cfg_T :=
        WC ("x", "12345678", "-", 1, "-", False);
   begin
      Report_Text ("g.plain", Iface.Generate_Hostname (Gp));
   end;
   declare
      Gu : constant Cfg.Wireless_Cfg_T :=
        WC ("x", "-", "-", 1, "-", False);
   begin
      Report_Text ("g.unres", Iface.Generate_Hostname (Gu));
   end;

   --  ---- s.* : resolve_wireless
   Report_Resolve ("s.literal", Iface.Resolve_Wireless (W_Full));
   declare
      Sf : constant Cfg.Wireless_Cfg_T :=
        WC ("AP", "-", "/var/omnid/secrets/omnid-if-wpakey",
            6, "-", False);
   begin
      Report_Resolve ("s.file", Iface.Resolve_Wireless (Sf));
   end;
   declare
      Sb : constant Cfg.Wireless_Cfg_T :=
        WC ("AP", "a1234567",
            "/var/omnid/secrets/omnid-if-wpakey", 6, "-", False);
   begin
      Report_Resolve ("s.both", Iface.Resolve_Wireless (Sb));
   end;
   declare
      Sn : constant Cfg.Wireless_Cfg_T :=
        WC ("AP", "-", "-", 6, "-", False);
   begin
      Report_Resolve ("s.neither", Iface.Resolve_Wireless (Sn));
   end;
   declare
      Ss : constant Cfg.Wireless_Cfg_T :=
        WC ("AP", "-", "/var/omnid/secrets/omnid-if-short",
            6, "-", False);
   begin
      Report_Resolve ("s.short", Iface.Resolve_Wireless (Ss));
   end;
   declare
      Sl : constant Cfg.Wireless_Cfg_T :=
        WC ("AP", "-", "/var/omnid/secrets/omnid-if-long",
            6, "-", False);
   begin
      Report_Resolve ("s.long", Iface.Resolve_Wireless (Sl));
   end;
   declare
      Sp : constant Cfg.Wireless_Cfg_T :=
        WC ("AP", "-", "/var/omnid/secrets/omnid-if-space",
            6, "-", False);
   begin
      Report_Resolve ("s.space", Iface.Resolve_Wireless (Sp));
   end;
   declare
      Sm : constant Cfg.Wireless_Cfg_T :=
        WC ("AP", "-", "/var/omnid/secrets/omnid-if-miss",
            6, "-", False);
   begin
      Report_Resolve ("s.miss", Iface.Resolve_Wireless (Sm));
   end;
   declare
      Sd : constant Cfg.Wireless_Cfg_T :=
        WC ("AP", "-", "/etc/passwd", 6, "-", False);
   begin
      Report_Resolve ("s.badpath", Iface.Resolve_Wireless (Sd));
   end;

   --  ---- val.* : validate (em9 fixture-backed + HIDDEN)
   Report ("val.ok", Iface.Validate (C_Simple,
                                     H_If_Show'Access));
   declare
      C9 : Cfg.Config_T := Cfg_New;
      I  : Cfg.Iface_T := IC;
   begin
      Add_Ip (I, "10.9.0.1/32");
      Put_Iface (C9, "em9", I);
      Report ("val.nocreate", Iface.Validate (C9,
                                              H_If_Show'Access));
   end;
   Report ("val.create", Iface.Validate (C_Create,
                                         H_If_Show'Access));

   --  ---- a.* : the apply matrix
   Seed ("em0", Hdr);
   Art_Del ("em0");
   Report ("a.add", Apply_Case (C_Simple, Cfg_New));

   Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
     & "MULTICAST> mtu 1500" & ASCII.LF
     & ASCII.HT & "inet 192.168.1.1 netmask 0xffffff00" & ASCII.LF);
   Report ("a.nochange", Apply_Case (C_Simple, Cfg_New));

   Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
     & "MULTICAST> mtu 1500" & ASCII.LF
     & ASCII.HT & "inet 10.0.0.1 netmask 0xffffff00" & ASCII.LF
     & ASCII.HT & "inet 192.168.1.1 netmask 0xffffff00" & ASCII.LF);
   declare
      Old : Cfg.Config_T := Cfg_New;
      I   : Cfg.Iface_T := IC;
   begin
      Add_Ip (I, "10.0.0.1/24");
      Put_Iface (Old, "em0", I);
      Report ("a.rem", Apply_Case (C_Simple, Old));
   end;

   Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
     & "MULTICAST> mtu 1500" & ASCII.LF
     & ASCII.HT & "inet 192.168.1.1 netmask 0xffffff00" & ASCII.LF
     & ASCII.HT & "inet 10.9.9.9 netmask 0xffffff00" & ASCII.LF);
   Report ("a.strict", Apply_Case (C_Strict, Cfg_New));
   Report ("a.keep", Apply_Case (C_Simple, Cfg_New));

   Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
     & "MULTICAST> mtu 1500" & ASCII.LF
     & ASCII.HT & "inet 192.168.1.1 netmask 0xfffffe00" & ASCII.LF);
   Report ("a.readd", Apply_Case (C_Simple, Cfg_New));

   Hide ("em9");
   Report ("a.create", Apply_Case (C_Create, Cfg_New));

   Hide ("em9");
   Flag ("create");
   Report ("a.createfail", Apply_Case (C_Create, Cfg_New));
   Unflag ("create");

   declare
      C8 : Cfg.Config_T := Cfg_New;
      I  : Cfg.Iface_T := IC;
   begin
      Add_Ip (I, "10.8.0.1/32");
      Put_Iface (C8, "em8", I);
      Report ("a.nocreate", Apply_Case (C8, Cfg_New));
   end;

   Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
     & "MULTICAST> mtu 1500" & ASCII.LF
     & ASCII.HT & "inet 10.0.0.1 netmask 0xffffff00" & ASCII.LF);
   Flag ("deladdr");
   declare
      C0 : Cfg.Config_T := Cfg_New;
      Old : Cfg.Config_T := Cfg_New;
      I  : Cfg.Iface_T := IC;
      Io : Cfg.Iface_T := IC;
   begin
      Put_Iface (C0, "em0", I);
      Add_Ip (Io, "10.0.0.1/24");
      Put_Iface (Old, "em0", Io);
      Report ("a.delfail", Apply_Case (C0, Old));
   end;
   Unflag ("deladdr");

   Seed ("em0", Hdr);
   Flag ("alias");
   Report ("a.addfail", Apply_Case (C_Simple, Cfg_New));
   Unflag ("alias");

   Seed ("em0", Hdr);
   Report ("a.mtu", Apply_Case (C_Mtu, Cfg_New));
   Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
     & "MULTICAST> mtu 8000" & ASCII.LF);
   Report ("a.mtusame", Apply_Case (C_Mtu, Cfg_New));

   Seed ("em0", Hdr);
   Report ("a.desc", Apply_Case (C_Desc, Cfg_New));
   Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
     & "MULTICAST> mtu 1500" & ASCII.LF
     & ASCII.HT & "description: edge link" & ASCII.LF);
   Report ("a.descsame", Apply_Case (C_Desc, Cfg_New));

   Seed ("em0", Down_Hdr);
   Report ("a.up", Apply_Case (C_Up, Cfg_New));
   Seed ("em0", Hdr);
   Report ("a.down", Apply_Case (C_Down, Cfg_New));
   Seed ("em0", Hdr);
   declare
      C0 : Cfg.Config_T := Cfg_New;
      I  : Cfg.Iface_T := IC;
   begin
      Put_Iface (C0, "em0", I);
      Report ("a.upnone", Apply_Case (C0, Cfg_New));
   end;
   Seed ("em0", Hdr);
   Report ("a.upok", Apply_Case (C_Up, Cfg_New));

   Seed ("em0", Hdr);
   Report ("a.dhcparm", Apply_Case (C_Dhcp, Cfg_New));

   Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
     & "MULTICAST,AUTOCONF4> mtu 1500" & ASCII.LF);
   declare
      C0  : Cfg.Config_T := Cfg_New;
      Old : Cfg.Config_T := Cfg_New;
      I   : Cfg.Iface_T := IC;
      Io  : Cfg.Iface_T := IC;
   begin
      Put_Iface (C0, "em0", I);
      Io.Dhcp := True;
      Put_Iface (Old, "em0", Io);
      Report ("a.dhcpdis", Apply_Case (C0, Old));
   end;
   Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
     & "MULTICAST,AUTOCONF4> mtu 1500" & ASCII.LF);
   declare
      C0 : Cfg.Config_T := Cfg_New;
      I  : Cfg.Iface_T := IC;
   begin
      Put_Iface (C0, "em0", I);
      Report ("a.dhcpkeep", Apply_Case (C0, Cfg_New));
   end;

   --  the wireless block
   declare
      C0 : Cfg.Config_T := Cfg_New;
   begin
      Put_Iface (C0, "em0", I_Wl);
      Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
        & "MULTICAST> mtu 1500" & ASCII.LF
        & ASCII.HT & "ieee80211: nwid other chan 1 wpakey"
        & ASCII.LF);
      Art_Del ("em0");
      Report ("a.wlanapply", Apply_Case (C0, Cfg_New));
      Artcat ("wlanapply", "em0");

      Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
        & "MULTICAST> mtu 1500" & ASCII.LF
        & ASCII.HT & "ieee80211: nwid AP chan 6 wpakey" & ASCII.LF);
      declare
         Wok : constant Cfg.Wireless_Cfg_T :=
           WC ("AP", "12345678", "-", 6, "-", False);
         Rr : constant Iface.Resolve_Result :=
           Iface.Resolve_Wireless (Wok);
      begin
         if Rr.Ok then
            declare
               G : constant Iface.Str_Result :=
                 Iface.Generate_Hostname (Rr.W);
            begin
               if G.Ok then
                  Write_File (Art_Path ("em0"),
                              US.To_String (G.Err));
               end if;
            end;
         end if;
      end;
      Report ("a.wlansame", Apply_Case (C0, Cfg_New));
      Artcat ("wlansame", "em0");

      Seed ("em0", Hdr);
      Art_Del ("em0");
      Report ("a.wlannonradio", Apply_Case (C0, Cfg_New));
      Artcat ("wlannonradio", "em0");

      Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
        & "MULTICAST> mtu 1500" & ASCII.LF
        & ASCII.HT & "ieee80211: nwid other chan 1 wpakey"
        & ASCII.LF);
      Art_Del ("em0");
      Flag ("wlanapply");
      Report ("a.wlanfail", Apply_Case (C0, Cfg_New));
      Unflag ("wlanapply");
   end;

   declare
      C0  : Cfg.Config_T := Cfg_New;
      Old : Cfg.Config_T := Cfg_New;
      I   : Cfg.Iface_T := IC;
   begin
      Put_Iface (C0, "em0", I);
      Put_Iface (Old, "em0", I_Old_Wl);
      Seed ("em0", Hdr);
      Write_File (Art_Path ("em0"), "stale bytes" & ASCII.LF);
      Report ("a.wlanteardown", Apply_Case (C0, Old));
      Artcat ("wlanteardown", "em0");
   end;

   --  the leaving-config block
   Seed ("lo9", "lo9: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST>"
     & " mtu 32768" & ASCII.LF);
   declare
      Old : Cfg.Config_T := Cfg_New;
      I9  : Cfg.Iface_T := IC;
   begin
      Add_Ip (I9, "10.1.0.1/32");
      I9.Create := True;
      Put_Iface (Old, "lo9", I9);
      Report ("a.leavecreate", Apply_Case (Cfg_New, Old));
   end;

   Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
     & "MULTICAST,AUTOCONF4> mtu 1500" & ASCII.LF
     & ASCII.HT & "inet 10.0.0.1 netmask 0xffffff00" & ASCII.LF);
   declare
      Old : Cfg.Config_T := Cfg_New;
      Ik  : Cfg.Iface_T := IC;
   begin
      Add_Ip (Ik, "10.0.0.1/24");
      Ik.Dhcp := True;
      Put_Iface (Old, "em0", Ik);
      Report ("a.leavekeep", Apply_Case (Cfg_New, Old));
   end;

   declare
      Old : Cfg.Config_T := Cfg_New;
      I7  : Cfg.Iface_T := IC;
   begin
      Add_Ip (I7, "10.7.0.1/32");
      Put_Iface (Old, "em7", I7);
      Report ("a.leavegone", Apply_Case (Cfg_New, Old));
   end;

   Seed ("em0", Hdr);
   Write_File (Art_Path ("em0"), "stale bytes" & ASCII.LF);
   declare
      Old : Cfg.Config_T := Cfg_New;
   begin
      Put_Iface (Old, "em0", I_Old_Wl);
      Report ("a.leavewlan", Apply_Case (Cfg_New, Old));
      Artcat ("leavewlan", "em0");
   end;

   Seed ("em0", Hdr);
   Seed ("eth5", "eth5: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
     & "MULTICAST> mtu 1500" & ASCII.LF);
   declare
      C0 : Cfg.Config_T := Cfg_New;
      I0 : Cfg.Iface_T := IC;
      I5 : Cfg.Iface_T := IC;
   begin
      Add_Ip (I5, "10.0.0.2/24");
      Put_Iface (C0, "eth5", I5);
      Add_Ip (I0, "10.0.0.1/24");
      Put_Iface (C0, "em0", I0);
      Report ("a.order", Apply_Case (C0, Cfg_New));
   end;

   Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
     & "MULTICAST> mtu 1500" & ASCII.LF
     & ASCII.HT & "inet 10.0.0.1 netmask 0xffffff00" & ASCII.LF);
   Seed ("eth5", "eth5: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
     & "MULTICAST> mtu 1500" & ASCII.LF
     & ASCII.HT & "inet 10.0.0.2 netmask 0xffffff00" & ASCII.LF);
   declare
      Old : Cfg.Config_T := Cfg_New;
      I0 : Cfg.Iface_T := IC;
      I5 : Cfg.Iface_T := IC;
   begin
      Add_Ip (I5, "10.0.0.2/24");
      Put_Iface (Old, "eth5", I5);
      Add_Ip (I0, "10.0.0.1/24");
      Put_Iface (Old, "em0", I0);
      Report ("a.leaveorder", Apply_Case (Cfg_New, Old));
   end;

   --  ---- v.* : verify
   Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
     & "MULTICAST> mtu 1500" & ASCII.LF
     & ASCII.HT & "inet 192.168.1.1 netmask 0xffffff00" & ASCII.LF);
   Report ("v.ok", Verify_Case (C_Simple));

   Seed ("em0", Hdr);
   Report ("v.missaddr", Verify_Case (C_Simple));

   Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
     & "MULTICAST> mtu 1500" & ASCII.LF
     & ASCII.HT & "inet 192.168.1.1 netmask 0xffffff00" & ASCII.LF
     & ASCII.HT & "inet 10.9.9.9 netmask 0xffffff00" & ASCII.LF);
   Report ("v.strict", Verify_Case (C_Strict));

   Seed ("em0", Hdr);
   Report ("v.mtu", Verify_Case (C_Mtu));

   Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
     & "MULTICAST> mtu 1500" & ASCII.LF
     & ASCII.HT & "description: old text" & ASCII.LF);
   Report ("v.desc", Verify_Case (C_Desc));

   Seed ("em0", Down_Hdr);
   Report ("v.linkup", Verify_Case (C_Up));

   Seed ("em0", Hdr);
   Report ("v.linkdown", Verify_Case (C_Down));

   Seed ("em0", Hdr);
   Report ("v.dhcp", Verify_Case (C_Dhcp));

   declare
      Cw : Cfg.Config_T := Cfg_New;
   begin
      Put_Iface (Cw, "em0", I_V_Wl);
      Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
        & "MULTICAST> mtu 1500" & ASCII.LF
        & ASCII.HT & "ieee80211: nwid AP chan 6 wpakey" & ASCII.LF);
      Write_File (Art_Path ("em0"), "wrong artifact" & ASCII.LF);
      Report ("v.wlanart", Verify_Case (Cw));

      declare
         Rr : constant Iface.Resolve_Result :=
           Iface.Resolve_Wireless (I_V_Wl.Wireless);
      begin
         if Rr.Ok then
            declare
               G : constant Iface.Str_Result :=
                 Iface.Generate_Hostname (Rr.W);
            begin
               if G.Ok then
                  Write_File (Art_Path ("em0"),
                              US.To_String (G.Err));
               end if;
            end;
         end if;
      end;
      Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
        & "MULTICAST> mtu 1500" & ASCII.LF
        & ASCII.HT & "ieee80211: nwid other chan 1 wpakey"
        & ASCII.LF);
      Report ("v.wlanstate", Verify_Case (Cw));
   end;

   declare
      C8 : Cfg.Config_T := Cfg_New;
      I  : Cfg.Iface_T := IC;
   begin
      Add_Ip (I, "10.8.0.1/32");
      Put_Iface (C8, "em8", I);
      Report ("v.gone", Verify_Case (C8));
   end;

   declare
      Cf : Cfg.Config_T := Cfg_New;
   begin
      Put_Iface (Cf, "em0", I_V_File);
      Seed ("em0", Hdr);
      Art_Del ("em0");
      Report ("v.wlanfile", Verify_Case (Cf));
   end;

   --  ---- d.* : drift
   Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
     & "MULTICAST> mtu 1500" & ASCII.LF
     & ASCII.HT & "inet 192.168.1.1 netmask 0xffffff00" & ASCII.LF);
   P ("d.ok=" & Drift_Case (C_Simple, Cfg_New));

   declare
      C8 : Cfg.Config_T := Cfg_New;
      I  : Cfg.Iface_T := IC;
   begin
      Add_Ip (I, "10.8.0.1/32");
      Put_Iface (C8, "em8", I);
      P ("d.iferr=" & Drift_Case (C8, Cfg_New));
   end;

   Seed ("em0", Hdr);
   declare
      Cm : Cfg.Config_T := Cfg_New;
      I  : Cfg.Iface_T := IC;
   begin
      Add_Ip (I, "192.168.1.1/24");
      Add_Ip (I, "10.0.0.1/24");
      Put_Iface (Cm, "em0", I);
      P ("d.missaddr=" & Drift_Case (Cm, Cfg_New));
   end;

   P ("d.mtumismatch=" & Drift_Case (C_Mtu, Cfg_New));

   Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
     & "MULTICAST> mtu 1500" & ASCII.LF
     & ASCII.HT & "description: old text" & ASCII.LF);
   P ("d.desco=" & Drift_Case (C_Desc, Cfg_New));

   Seed ("em0", Hdr);
   declare
      Cc : Cfg.Config_T := Cfg_New;
      I  : Cfg.Iface_T := IC;
   begin
      Add_Ip (I, "192.168.1.1/24");
      Add_Ip (I, "10.0.0.1/24");
      I.Mtu_Present := True;
      I.Mtu := 8000;
      Put_Iface (Cc, "em0", I);
      P ("d.combo=" & Drift_Case (Cc, Cfg_New));
   end;

   P ("d.dhcp=" & Drift_Case (C_Dhcp, Cfg_New));

   declare
      Cw : Cfg.Config_T := Cfg_New;
   begin
      Put_Iface (Cw, "em0", I_V_Wl);
      Write_File (Art_Path ("em0"), "wrong artifact" & ASCII.LF);
      P ("d.wlandrift=" & Drift_Case (Cw, Cfg_New));

      declare
         Rr : constant Iface.Resolve_Result :=
           Iface.Resolve_Wireless (I_V_Wl.Wireless);
      begin
         if Rr.Ok then
            declare
               G : constant Iface.Str_Result :=
                 Iface.Generate_Hostname (Rr.W);
            begin
               if G.Ok then
                  Write_File (Art_Path ("em0"),
                              US.To_String (G.Err));
               end if;
            end;
         end if;
      end;
      Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
        & "MULTICAST> mtu 1500" & ASCII.LF
        & ASCII.HT & "ieee80211: nwid other chan 1 wpakey"
        & ASCII.LF);
      P ("d.wlanstate=" & Drift_Case (Cw, Cfg_New));
   end;

   declare
      Cf : Cfg.Config_T := Cfg_New;
   begin
      Put_Iface (Cf, "em0", I_V_File);
      P ("d.wlansecret=" & Drift_Case (Cf, Cfg_New));
   end;

   declare
      C0  : Cfg.Config_T := Cfg_New;
      Old : Cfg.Config_T := Cfg_New;
      I   : Cfg.Iface_T := IC;
   begin
      Put_Iface (C0, "em0", I);
      Put_Iface (Old, "em0", I_Old_Wl);
      Write_File (Art_Path ("em0"), "stale bytes" & ASCII.LF);
      P ("d.torn=" & Drift_Case (C0, Old));
   end;

   Seed ("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,"
     & "MULTICAST> mtu 1500" & ASCII.LF
     & ASCII.HT & "ieee80211: nwid AP chan 6 wpakey" & ASCII.LF);
   declare
      Cw : Cfg.Config_T := Cfg_New;
   begin
      Put_Iface (Cw, "em0", I_V_Wl);
      declare
         Rr : constant Iface.Resolve_Result :=
           Iface.Resolve_Wireless (I_V_Wl.Wireless);
      begin
         if Rr.Ok then
            declare
               G : constant Iface.Str_Result :=
                 Iface.Generate_Hostname (Rr.W);
            begin
               if G.Ok then
                  Write_File (Art_Path ("em0"),
                              US.To_String (G.Err));
               end if;
            end;
         end if;
      end;
      P ("d.cleanart=" & Drift_Case (Cw, Cfg_New));
   end;

   Unhide ("em9");

end W4_Iface_Test;
