--  w4_txn_test — the W4.6.2 txn differential harness (Ada side).
--  Mirrors the oracle's txn_oracle bin case for case: the parse_cfg
--  corpus (txn_corpus.txt), the redact corpora, and the FULL
--  transactional pipeline over a real store fixture — commit /
--  commit-confirm / expiry / rollback / crash recovery / audit /
--  repair / quarantine — with time-derived values masked IN-MODE
--  (identical algorithm on both sides: ts, deadlines, durations,
--  txn ids, quarantine stash names).  The ops bundle reuses the
--  registry suite's proven callbacks; H_Pf_Load additionally
--  simulates the kernel load (the loaded artifact's marker rules
--  become the live ruleset) so verify passes with time-derived
--  txn ids exactly like a real pfctl -f.
with Ada.Command_Line;
with Ada.Directories;
with Ada.Sequential_IO;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Omnid.Bgpd;
with Omnid.Cfg;
with Omnid.Dhcpd;
with Omnid.Diff;
with Omnid.Event;
with Omnid.Iface;
with Omnid.Jsonx;
with Omnid.Iked;
with Omnid.Pf;
with Omnid.Registry;
with Omnid.Resolver;
with Omnid.Route;
with Omnid.Store;
with Omnid.Sys;
with Omnid.Sysctl;
with Omnid.Toml;
with Omnid.Txn;
with Omnid.Unbound;
with Omnid.Wg;

procedure W4_Txn_Test is

   package US      renames Ada.Strings.Unbounded;
   package Cfg     renames Omnid.Cfg;
   package Reg     renames Omnid.Registry;
   package Sysctl  renames Omnid.Sysctl;
   package Iface   renames Omnid.Iface;
   package Wg      renames Omnid.Wg;
   package Route   renames Omnid.Route;
   package Pf      renames Omnid.Pf;
   package Dhcpd   renames Omnid.Dhcpd;
   package Unbound renames Omnid.Unbound;
   package Bgpd    renames Omnid.Bgpd;
   package Iked    renames Omnid.Iked;
   package Resolver renames Omnid.Resolver;
   package St      renames Omnid.Store;
   package Sys     renames Omnid.Sys;
   package Txn     renames Omnid.Txn;
   package Jx      renames Omnid.Jsonx;
   package Ev     renames Omnid.Event;
   package Df      renames Omnid.Diff;

   use type US.Unbounded_String;
   use type Sys.Read_Kind;

   Root : constant String := Ada.Command_Line.Argument (1);

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   function Txt (U : US.Unbounded_String) return String
     renames US.To_String;

   function Exists (P : String) return Boolean is
     (Ada.Directories.Exists (P));

   procedure P (Line : String) is
   begin
      Ada.Text_IO.Put_Line (Line);
   end P;

   procedure Report (Tag : String; R : Reg.Str_Result) is
   begin
      if R.Ok then
         P (Tag & "=ok");
      else
         P (Tag & "=err:" & Txt (R.Err));
      end if;
   end Report;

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

   --  the {:?} of a Vec<String>: ["a", "b"]
   function Vec_Debug (V : Cfg.Str_Vector.Vector) return String is
      Acc : US.Unbounded_String;
      use Cfg.Str_Vector;
      C : Cursor := First (V);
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
   end Vec_Debug;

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
         Ada.Directories.Delete_File (Path);
      end if;
   end Del_File;

   procedure Flag (Name : String) is
   begin
      Write_File (Root & "/" & Name, "");
   end Flag;

   procedure Unflag (Name : String) is
   begin
      Del_File (Root & "/" & Name);
   end Unflag;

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
         return "";
   end Read_File;

   function Read_Or_Empty (Path : String) return String is
      C : constant US.Unbounded_String := Sys.Read_File_Or_Default (Path);
   begin
      return Txt (C);
   end Read_Or_Empty;

   function U16_Img (V : Interfaces.Unsigned_16) return String is
      S : constant String := Interfaces.Unsigned_16'Image (V);
   begin
      if S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end U16_Img;

   function U8_Img (V : Interfaces.Unsigned_8) return String is
      S : constant String := Interfaces.Unsigned_8'Image (V);
   begin
      if S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end U8_Img;

   function U32_Img (V : Interfaces.Unsigned_32) return String is
      S : constant String := Interfaces.Unsigned_32'Image (V);
   begin
      if S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end U32_Img;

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

   function Starts_With (S : String; Lit : String) return Boolean is
     (S'Length >= Lit'Length
        and then S (S'First .. S'First + Lit'Length - 1) = Lit);

   --  the wg transient normalizer: the wg-tmp tag form, plus the
   --  generic wg-key-*/wg-psk-* basename case (the registry hands
   --  wg its OWN tmp dir) — both strip the -<ms> suffix
   function Norm (Path : String) return String is
      Pre : constant String := Root & "/wg-tmp/";
   begin
      if Path'Length > Pre'Length
        and then Path (Path'First .. Path'First + Pre'Length - 1)
                   = Pre
      then
         declare
            Base : constant String :=
              Path (Path'First + Pre'Length .. Path'Last);
            Last_Dash : Integer := 0;
         begin
            for I in reverse Base'Range loop
               if Base (I) = '-' then
                  Last_Dash := I;
                  exit;
               end if;
            end loop;
            if Last_Dash > 0 then
               return Base (Base'First .. Last_Dash - 1);
            end if;
            return Base;
         end;
      end if;
      --  generic basename case
      for I in reverse Path'Range loop
         if Path (I) = '/' then
            declare
               Base : constant String :=
                 Path (I + 1 .. Path'Last);
            begin
               if Starts_With (Base, "wg-key-")
                 or else Starts_With (Base, "wg-psk-")
               then
                  declare
                     Last_Dash : Integer := 0;
                  begin
                     for J in reverse Base'Range loop
                        if Base (J) = '-' then
                           Last_Dash := J;
                           exit;
                        end if;
                     end loop;
                     if Last_Dash > 0 then
                        return Path (Path'First .. I)
                          & Base (Base'First .. Last_Dash - 1);
                     end if;
                     return Path;
                  end;
               end if;
            end;
            return Path;
         end if;
      end loop;
      return Path;
   end Norm;

   function Trim_Space (S : String) return String is
      F : Integer := S'First;
      L : Integer := S'Last;
   begin
      while F <= L
        and then (S (F) = ' ' or else S (F) = ASCII.HT
                  or else S (F) = ASCII.LF or else S (F) = ASCII.CR)
      loop
         F := F + 1;
      end loop;
      while L >= F
        and then (S (L) = ' ' or else S (L) = ASCII.HT
                  or else S (L) = ASCII.LF or else S (L) = ASCII.CR)
      loop
         L := L - 1;
      end loop;
      return S (F .. L);
   end Trim_Space;

   function Replace_Slash (S : String) return String is
      R : String (S'Range) := S;
   begin
      for I in R'Range loop
         if R (I) = '/' then
            R (I) := '_';
         end if;
      end loop;
      return R;
   end Replace_Slash;

   --  insertion sort into a sorted vector (Rust Vec::sort)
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

   ----------------------------------------------------------------
   --  the ops seam callbacks (the StubOps mirror)
   ----------------------------------------------------------------
   --  sysctl
   function H_Sysctl_Show (Name : String) return Sysctl.Show_R is
   begin
      if Starts_With (Name, "stub.err.") then
         return (Ok => False, Found => False,
                 Value => US.Null_Unbounded_String,
                 Err => +"sysctl " & Name & ": refused by harness");
      end if;
      declare
         R : constant Sys.Read_Result := Sys.Sysctl_Get (Name);
      begin
         if R.Kind = Sys.Read_Ok then
            return (Ok => True, Found => True,
                    Value => R.Content,
                    Err => US.Null_Unbounded_String);
         elsif R.Kind = Sys.Read_Absent then
            return (Ok => True, Found => False,
                    Value => US.Null_Unbounded_String,
                    Err => US.Null_Unbounded_String);
         end if;
         return (Ok => False, Found => False,
                 Value => US.Null_Unbounded_String,
                 Err => +"sysctl " & Name & ": read error ("
                         & Sys.Read_Kind'Image (R.Kind) & ")");
      end;
   end H_Sysctl_Show;

   function H_Sysctl_Set (Name : String; Want : String)
     return Sysctl.Set_R is
   begin
      P ("a.set " & Name & "=" & Want);
      if Starts_With (Name, "stub.fail.") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"sysctl " & Name
                         & ": harness-scripted failure",
                 Rpc => US.Null_Unbounded_String);
      end if;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Sysctl_Set;

   --  iface (11) — Iface.Run_R has no Rpc component
   function H_If_Show (N : String) return Iface.Run_R is
   begin
      if Exists (Root & "/ifaces/" & N & ".HIDDEN") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +(N & ": no such interface" & ASCII.LF));
      end if;
      if not Exists (Root & "/ifaces/" & N & ".txt") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +(N & ": no such interface" & ASCII.LF));
      end if;
      return (Ok => True, Code => 0,
              Outp => +Read_File (Root & "/ifaces/" & N & ".txt"),
              Err => US.Null_Unbounded_String);
   end H_If_Show;

   function Run_Ok_I return Iface.Run_R is
     (Ok => True, Code => 0,
      Outp => US.Null_Unbounded_String,
      Err => US.Null_Unbounded_String);

   function Run_Fail_I return Iface.Run_R is
     (Ok => True, Code => 1,
      Outp => US.Null_Unbounded_String,
      Err => +"harness-scripted failure");

   function H_If_Create (N : String) return Iface.Run_R is
   begin
      P ("a.if_create " & N);
      Del_File (Root & "/ifaces/" & N & ".HIDDEN");
      if Exists (Root & "/if-create-fail") then
         return Run_Fail_I;
      end if;
      return Run_Ok_I;
   end H_If_Create;

   function H_If_Destroy (N : String) return Iface.Run_R is
   begin
      P ("a.if_destroy " & N);
      if Exists (Root & "/if-destroy-fail") then
         return Run_Fail_I;
      end if;
      return Run_Ok_I;
   end H_If_Destroy;

   function H_If_Up (N : String) return Iface.Run_R is
   begin
      P ("a.if_up " & N);
      if Exists (Root & "/if-up-fail") then
         return Run_Fail_I;
      end if;
      return Run_Ok_I;
   end H_If_Up;

   function H_If_Down (N : String) return Iface.Run_R is
   begin
      P ("a.if_down " & N);
      if Exists (Root & "/if-down-fail") then
         return Run_Fail_I;
      end if;
      return Run_Ok_I;
   end H_If_Down;

   function H_If_Alias (N : String; Addr : String;
                        Prefix : Interfaces.Unsigned_8)
                        return Iface.Run_R is
   begin
      P ("a.if_alias " & N & " " & Addr & " " & U8_Img (Prefix));
      if Exists (Root & "/if-alias-fail") then
         return Run_Fail_I;
      end if;
      return Run_Ok_I;
   end H_If_Alias;

   function H_If_Del_Addr (N : String; Addr : String)
     return Iface.Run_R is
   begin
      P ("a.if_del_addr " & N & " " & Addr);
      if Exists (Root & "/if-deladdr-fail") then
         return Run_Fail_I;
      end if;
      return Run_Ok_I;
   end H_If_Del_Addr;

   function H_If_Mtu (N : String; Mtu : Interfaces.Unsigned_32)
     return Iface.Run_R is
   begin
      P ("a.if_mtu " & N & " " & U32_Img (Mtu));
      if Exists (Root & "/if-mtu-fail") then
         return Run_Fail_I;
      end if;
      return Run_Ok_I;
   end H_If_Mtu;

   function H_If_Desc (N : String; Desc : String)
     return Iface.Run_R is
   begin
      P ("a.if_desc " & N & " " & Desc);
      if Exists (Root & "/if-desc-fail") then
         return Run_Fail_I;
      end if;
      return Run_Ok_I;
   end H_If_Desc;

   function H_If_Autoconf (N : String; On : Boolean)
     return Iface.Run_R is
   begin
      P ("a.if_autoconf " & N & " " & (if On then "1" else "0"));
      if Exists (Root & "/if-autoconf-fail") then
         return Run_Fail_I;
      end if;
      return Run_Ok_I;
   end H_If_Autoconf;

   function H_If_Wlan_Apply (N : String; Path : String)
     return Iface.Run_R is
   begin
      P ("a.wlan_apply " & N & " " & Strip_Root (Path));
      if Exists (Root & "/if-wlanapply-fail") then
         return Run_Fail_I;
      end if;
      return Run_Ok_I;
   end H_If_Wlan_Apply;

   --  wg (its own Run_R, with Rpc)
   function H_Wg_If_Show (N : String) return Wg.Run_R is
   begin
      if Exists (Root & "/ifaces/" & N & ".HIDDEN") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +(N & ": no such interface" & ASCII.LF),
                 Rpc => US.Null_Unbounded_String);
      end if;
      if not Exists (Root & "/ifaces/" & N & ".txt") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +(N & ": no such interface" & ASCII.LF),
                 Rpc => US.Null_Unbounded_String);
      end if;
      return (Ok => True, Code => 0,
              Outp => +Read_File (Root & "/ifaces/" & N & ".txt"),
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Wg_If_Show;

   function Run_Ok_W return Wg.Run_R is
     (Ok => True, Code => 0,
      Outp => US.Null_Unbounded_String,
      Err => US.Null_Unbounded_String,
      Rpc => US.Null_Unbounded_String);

   function H_Wg_Key (Iface_Name : String; Path : String)
     return Wg.Run_R is
   begin
      P ("a.wg_key " & Iface_Name & " path=" & Norm (Path));
      if Exists (Root & "/wg-key-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted failure",
                 Rpc => US.Null_Unbounded_String);
      end if;
      return Run_Ok_W;
   end H_Wg_Key;

   function H_Wg_Port (Iface_Name : String;
                       Port : Interfaces.Unsigned_16) return Wg.Run_R is
   begin
      P ("a.wg_port " & Iface_Name & " " & U16_Img (Port));
      if Exists (Root & "/wg-port-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted failure",
                 Rpc => US.Null_Unbounded_String);
      end if;
      return Run_Ok_W;
   end H_Wg_Port;

   function H_Wg_Peer_Del (Iface_Name : String; Peer : String)
     return Wg.Run_R is
   begin
      P ("a.wg_peer_del " & Iface_Name & " " & Peer);
      if Exists (Root & "/peer-del-err") then
         return (Ok => False, Code => 0,
                 Outp => US.Null_Unbounded_String,
                 Err => US.Null_Unbounded_String,
                 Rpc => +"stub refused by harness");
      end if;
      if Exists (Root & "/peer-del-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted failure",
                 Rpc => US.Null_Unbounded_String);
      end if;
      return Run_Ok_W;
   end H_Wg_Peer_Del;

   function H_Wg_Peer_Add (A : Wg.Peer_Add_Args) return Wg.Run_R is
      Acc : US.Unbounded_String;
   begin
      US.Append (Acc, "a.wg_peer_add "
        & Txt (A.Name) & " " & Txt (A.Peer));
      US.Append (Acc, " psk=");
      if A.Psk_Present then
         US.Append (Acc, Norm (Txt (A.Psk_Path)));
      else
         US.Append (Acc, "-");
      end if;
      US.Append (Acc, " ep=");
      if A.Ep.Present then
         US.Append (Acc, Txt (A.Ep.Host) & ":"
                    & U16_Img (A.Ep.Port));
      else
         US.Append (Acc, "-");
      end if;
      US.Append (Acc, " aips=");
      declare
         F : Boolean := True;
      begin
         for I in 1 .. Natural (Cfg.Str_Vector.Length (A.Aips)) loop
            if not F then
               US.Append (Acc, ",");
            end if;
            F := False;
            US.Append (Acc,
              Cfg.Str_Vector.Element (A.Aips, I));
         end loop;
         if F then
            US.Append (Acc, "-");
         end if;
      end;
      US.Append (Acc, " pka=");
      if A.Pka_Present then
         US.Append (Acc, U32_Img (A.Pka));
      else
         US.Append (Acc, "-");
      end if;
      P (US.To_String (Acc));
      if Exists (Root & "/peer-add-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted failure",
                 Rpc => US.Null_Unbounded_String);
      end if;
      return Run_Ok_W;
   end H_Wg_Peer_Add;

   function H_Wg_Peer_Descr (Iface_Name : String; Peer : String;
                              Descr : String) return Wg.Run_R is
   begin
      P ("a.wg_peer_descr " & Iface_Name & " " & Peer & " "
         & Descr);
      if Exists (Root & "/peer-descr-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted failure",
                 Rpc => US.Null_Unbounded_String);
      end if;
      return Run_Ok_W;
   end H_Wg_Peer_Descr;

   --  route (its own Run_R with Rpc; Iface_R = addr strings)
   function H_Route_Get (Q : String) return Route.Run_R is
      Enc : constant String :=
        Root & "/routes/" & Replace_Slash (Q) & ".txt";
   begin
      if not Exists (Enc) then
         return (Ok => True, Code => 1,
                 Outp => +"route: not in table" & ASCII.LF,
                 Err => US.Null_Unbounded_String,
                 Rpc => US.Null_Unbounded_String);
      end if;
      declare
         Text : constant String := Read_File (Enc);
         Sep  : constant Integer := Find_Sub (Text, "---");
      begin
         if Sep = 0 then
            return (Ok => True, Code => 1,
                    Outp => +"route: not in table" & ASCII.LF,
                    Err => US.Null_Unbounded_String,
                    Rpc => US.Null_Unbounded_String);
         end if;
         declare
            Code_Line : constant String :=
              Text (Text'First .. Sep - 1);
            Rest : constant String :=
              Text (Sep + 3 .. Text'Last);
            Sep2 : constant Integer := Find_Sub (Rest, "---");
            Code : Integer := 1;
         begin
            if Starts_With (Code_Line, "code=") then
               declare
                  D : constant String :=
                    Trim_Space (Code_Line
                      (Code_Line'First + 5 .. Code_Line'Last));
               begin
                  Code := Integer'Value (D);
               exception
                  when others => Code := 1;
               end;
            end if;
            if Sep2 = 0 then
               return (Ok => True, Code => Code,
                       Outp => +Rest,
                       Err => US.Null_Unbounded_String,
                       Rpc => US.Null_Unbounded_String);
            end if;
            return (Ok => True, Code => Code,
                    Outp => +Rest (Rest'First .. Sep2 - 1),
                    Err => +Rest (Sep2 + 3 .. Rest'Last),
                    Rpc => US.Null_Unbounded_String);
         end;
      end;
   end H_Route_Get;

   function H_Route_Add (Q : String; Gw : String;
                         Iface : Boolean) return Route.Run_R is
   begin
      P ("a.route_add " & Q & " gw=" & Gw & " iface="
         & (if Iface then "true" else "false"));
      if Find_Sub (Gw, "stub-fail.") > 0
        or else Find_Sub (Q, "stub-fail.") > 0
      then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted failure",
                 Rpc => US.Null_Unbounded_String);
      end if;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Route_Add;

   function H_Route_Del (Q : String) return Route.Run_R is
   begin
      P ("a.route_del " & Q);
      if Find_Sub (Q, "stub-fail.") > 0 then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted failure",
                 Rpc => US.Null_Unbounded_String);
      end if;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Route_Del;

   --  the adapters' internal iface-state stub (W4_ROUTE_ROOT
   --  "addr " lines; missing = device not found)
   function Stub_Iface_Addrs (N : String)
     return Cfg.Str_Vector.Vector is
      V : Cfg.Str_Vector.Vector;
   begin
      if not Exists (Root & "/ifaces/" & N & ".txt") then
         return V;
      end if;
      declare
         Text : constant String :=
           Read_File (Root & "/ifaces/" & N & ".txt");
         Pos  : Integer := Text'First;
      begin
         while Pos <= Text'Last loop
            declare
               Endl : Integer := Pos;
            begin
               while Endl <= Text'Last
                 and then Text (Endl) /= ASCII.LF
               loop
                  Endl := Endl + 1;
               end loop;
               declare
                  L : constant String :=
                    Trim_Space (Text (Pos .. Endl - 1));
               begin
                  if Starts_With (L, "addr ") then
                     Cfg.Str_Vector.Append
                       (V, Trim_Space
                          (L (L'First + 5 .. L'Last)));
                  end if;
               end;
               Pos := Endl + 1;
            end;
         end loop;
      end;
      return V;
   end Stub_Iface_Addrs;

   function H_Route_Iface (Ifn : String) return Route.Iface_R is
   begin
      if not Exists (Root & "/ifaces/" & Ifn & ".txt") then
         return (Ok => False,
                 Addrs => Cfg.Ipv4_Vector.Empty_Vector,
                 Err => +"ifconfig " & Ifn
                         & ": device not found");
      end if;
      return (Ok => True,
              Addrs => Stub_Iface_Addrs (Ifn),
              Err => US.Null_Unbounded_String);
   end H_Route_Iface;

   function H_Unbound_Iface (Ifn : String) return Unbound.Iface_R is
   begin
      if not Exists (Root & "/ifaces/" & Ifn & ".txt") then
         return (Ok => False,
                 Addrs => Cfg.Str_Vector.Empty_Vector,
                 Err => +"ifconfig " & Ifn
                         & ": device not found");
      end if;
      return (Ok => True,
              Addrs => Stub_Iface_Addrs (Ifn),
              Err => US.Null_Unbounded_String);
   end H_Unbound_Iface;

   --  pf (4) — Pf.Run_R has no Rpc
   function H_Pf_Validate (Path : String) return Pf.Run_R is
   begin
      P ("a.pf_validate " & Strip_Root (Path));
      if Exists (Root & "/pf-validate-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted rejection");
      end if;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String);
   end H_Pf_Validate;

   function H_Pf_Load (Path : String) return Pf.Run_R is
   begin
      P ("a.pf_load " & Strip_Root (Path));
      if Exists (Root & "/pf-load-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted failure");
      end if;
      --  kernel-load simulation: the loaded artifact's marker
      --  rules become the live ruleset (the oracle's txn stub
      --  does the identical update).  state_hash FILTERS
      --  omnid_m lines, so the hash stays deterministic.
      declare
         Text : constant String := Read_Or_Empty (Path);
         Acc  : US.Unbounded_String;
         I    : Natural := Text'First;
         First_Line : Boolean := True;
      begin
         while I <= Text'Last loop
            declare
               J : Natural := I;
            begin
               while J <= Text'Last
                 and then Text (J) /= ASCII.LF
               loop
                  J := J + 1;
               end loop;
               if J > I
                 and then Find_Sub (Text (I .. J - 1),
                                    "omnid_m_") > 0
               then
                  if not First_Line then
                     US.Append (Acc, ASCII.LF);
                  end if;
                  US.Append (Acc, Text (I .. J - 1));
                  First_Line := False;
               end if;
               I := J + 1;
            end;
         end loop;
         Write_File (Root & "/pf-rules.txt",
                     US.To_String (Acc));
      end;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String);
   end H_Pf_Load;

   function H_Pf_Rules return Pf.Run_R is
   begin
      if Exists (Root & "/pf-rules-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted failure");
      end if;
      return (Ok => True, Code => 0,
              Outp => +Read_Or_Empty (Root & "/pf-rules.txt"),
              Err => US.Null_Unbounded_String);
   end H_Pf_Rules;

   function H_Pf_Info return Pf.Run_R is
   begin
      if Exists (Root & "/pf-info-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted failure");
      end if;
      return (Ok => True, Code => 0,
              Outp => +Read_Or_Empty (Root & "/pf-info.txt"),
              Err => US.Null_Unbounded_String);
   end H_Pf_Info;

   --  the service seams (dhcpd/unbound/bgpd/iked): shared shapes
   function Checkconf_Text return String is
     (Read_Or_Empty (Root & "/checkconf-result.txt"));

   procedure Split_Checkconf
     (T    : String;
      Code : out Integer;
      Outp : out US.Unbounded_String;
      Err  : out US.Unbounded_String;
      Rpc  : out US.Unbounded_String;
      Errd : out Boolean)
   is
   begin
      Code := 0;
      Outp := US.Null_Unbounded_String;
      Err := US.Null_Unbounded_String;
      Rpc := US.Null_Unbounded_String;
      Errd := False;
      if Starts_With (T, "err:") then
         Errd := True;
         Rpc := +T (T'First + 4 .. T'Last);
      elsif Starts_With (T, "failout:") then
         Code := 1;
         Outp := +T (T'First + 8 .. T'Last);
      elsif Starts_With (T, "fail:") then
         Code := 1;
         Err := +T (T'First + 5 .. T'Last);
      end if;
   end Split_Checkconf;

   function Svc_Running return Boolean is
     (not Exists (Root & "/svc-down"));

   --  dhcpd
   function H_Dhcpd_Test (Path : String) return Dhcpd.Run_R is
      pragma Unreferenced (Path);
      Code : Integer;
      Outp, Err, Rpc : US.Unbounded_String;
      Errd : Boolean;
   begin
      Split_Checkconf (Checkconf_Text, Code, Outp, Err, Rpc, Errd);
      return (Ok => not Errd, Code => Code,
              Outp => Outp, Err => Err, Rpc => Rpc);
   end H_Dhcpd_Test;

   function H_Dhcpd_Running return Dhcpd.Bool_R is
   begin
      return (Ok => True, Value => Svc_Running,
              Err => US.Null_Unbounded_String);
   end H_Dhcpd_Running;

   function H_Dhcpd_Stop return Dhcpd.Run_R is
   begin
      P ("a.svc_stop dhcpd");
      if Exists (Root & "/stop-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted failure",
                 Rpc => US.Null_Unbounded_String);
      end if;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Dhcpd_Stop;

   function H_Dhcpd_Start (Listen : Cfg.Str_Vector.Vector)
     return Dhcpd.Run_R is
      Acc : US.Unbounded_String;
   begin
      US.Append (Acc, "a.svc_start dhcpd listen=");
      for I in 1 .. Natural (Cfg.Str_Vector.Length (Listen)) loop
         if I > 1 then
            US.Append (Acc, ",");
         end if;
         US.Append (Acc, Cfg.Str_Vector.Element (Listen, I));
      end loop;
      P (US.To_String (Acc));
      if Exists (Root & "/start-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted failure",
                 Rpc => US.Null_Unbounded_String);
      end if;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Dhcpd_Start;

   --  unbound
   function H_Unbound_Test (Path : String) return Unbound.Run_R is
      pragma Unreferenced (Path);
      Code : Integer;
      Outp, Err, Rpc : US.Unbounded_String;
      Errd : Boolean;
   begin
      Split_Checkconf (Checkconf_Text, Code, Outp, Err, Rpc, Errd);
      return (Ok => not Errd, Code => Code,
              Outp => Outp, Err => Err, Rpc => Rpc);
   end H_Unbound_Test;

   function H_Unbound_Running return Unbound.Bool_R is
   begin
      return (Ok => True, Value => Svc_Running,
              Err => US.Null_Unbounded_String);
   end H_Unbound_Running;

   function H_Unbound_Stop return Unbound.Run_R is
   begin
      P ("a.svc_stop unbound");
      if Exists (Root & "/stop-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted failure",
                 Rpc => US.Null_Unbounded_String);
      end if;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Unbound_Stop;

   function H_Unbound_Start return Unbound.Run_R is
   begin
      P ("a.svc_start unbound");
      if Exists (Root & "/start-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted failure",
                 Rpc => US.Null_Unbounded_String);
      end if;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Unbound_Start;

   --  bgpd
   function H_Bgpd_Test (Path, Content : String) return Bgpd.Run_R is
      pragma Unreferenced (Content);
      pragma Unreferenced (Path);
      Code : Integer;
      Outp, Err, Rpc : US.Unbounded_String;
      Errd : Boolean;
   begin
      Split_Checkconf (Checkconf_Text, Code, Outp, Err, Rpc, Errd);
      return (Ok => not Errd, Code => Code,
              Outp => Outp, Err => Err, Rpc => Rpc);
   end H_Bgpd_Test;

   function H_Bgpd_Running return Bgpd.Bool_R is
   begin
      return (Ok => True, Value => Svc_Running,
              Err => US.Null_Unbounded_String);
   end H_Bgpd_Running;

   function H_Bgpd_Stop return Bgpd.Run_R is
   begin
      P ("a.svc_stop bgpd");
      if Exists (Root & "/stop-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted failure",
                 Rpc => US.Null_Unbounded_String);
      end if;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Bgpd_Stop;

   function H_Bgpd_Start return Bgpd.Run_R is
   begin
      P ("a.svc_start bgpd");
      if Exists (Root & "/start-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted failure",
                 Rpc => US.Null_Unbounded_String);
      end if;
      --  the daemon came up: flip the running flag away
      if not Exists (Root & "/no-come-up") then
         Del_File (Root & "/svc-down");
      end if;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Bgpd_Start;

   function H_Bgpd_Reload return Bgpd.Run_R is
   begin
      P ("a.svc_reload bgpd");
      if Exists (Root & "/reload-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted failure",
                 Rpc => US.Null_Unbounded_String);
      end if;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Bgpd_Reload;

   function H_Bgpd_Neighbor_Reset (Peer : String)
     return Bgpd.Run_R is
   begin
      P ("a.neighbor_reset " & Peer);
      if Exists (Root & "/reset-err") then
         return (Ok => False, Code => 0,
                 Outp => US.Null_Unbounded_String,
                 Err => US.Null_Unbounded_String,
                 Rpc => +"stub refused by harness");
      end if;
      if Exists (Root & "/reset-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted failure",
                 Rpc => US.Null_Unbounded_String);
      end if;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Bgpd_Neighbor_Reset;

   --  iked
   function H_Iked_Test (Text : String) return Iked.Run_R is
      pragma Unreferenced (Text);
      Code : Integer;
      Outp, Err, Rpc : US.Unbounded_String;
      Errd : Boolean;
   begin
      Split_Checkconf (Checkconf_Text, Code, Outp, Err, Rpc, Errd);
      return (Ok => not Errd, Code => Code,
              Outp => Outp, Err => Err, Rpc => Rpc);
   end H_Iked_Test;

   function H_Iked_Running return Iked.Bool_R is
   begin
      return (Ok => True, Value => Svc_Running,
              Err => US.Null_Unbounded_String);
   end H_Iked_Running;

   function H_Iked_Show return Iked.Show_R is
   begin
      if Exists (Root & "/iked-artifact.conf") then
         return (Ok => True, Present => True,
                 Content => +Read_Or_Empty
                   (Root & "/iked-artifact.conf"),
                 Err => US.Null_Unbounded_String,
                 Rpc => US.Null_Unbounded_String);
      end if;
      --  the live ops maps any read error to None
      return (Ok => True, Present => False,
              Content => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Iked_Show;

   function H_Iked_Deploy (Text : String) return Iked.Run_R is
   begin
      P ("a.iked_deploy");
      if Exists (Root & "/deploy-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted failure",
                 Rpc => US.Null_Unbounded_String);
      end if;
      declare
         W : constant Sys.Op_Status :=
           Sys.Atomic_Write (Root & "/iked-artifact.conf",
                             Text, 8#600#);
      begin
         if W.Ok then
            return (Ok => True, Code => 0,
                    Outp => US.Null_Unbounded_String,
                    Err => US.Null_Unbounded_String,
                    Rpc => US.Null_Unbounded_String);
         end if;
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => W.Err,
                 Rpc => US.Null_Unbounded_String);
      end;
   end H_Iked_Deploy;

   function H_Iked_Stop return Iked.Run_R is
   begin
      P ("a.svc_stop iked");
      if Exists (Root & "/stop-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted failure",
                 Rpc => US.Null_Unbounded_String);
      end if;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Iked_Stop;

   function H_Iked_Start return Iked.Run_R is
   begin
      P ("a.svc_start iked");
      if Exists (Root & "/start-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted failure",
                 Rpc => US.Null_Unbounded_String);
      end if;
      if not Exists (Root & "/no-come-up") then
         Del_File (Root & "/svc-down");
      end if;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Iked_Start;

   function H_Iked_Reload return Iked.Run_R is
   begin
      P ("a.svc_reload iked");
      if Exists (Root & "/reload-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted failure",
                 Rpc => US.Null_Unbounded_String);
      end if;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Iked_Reload;

   --  resolver
   function H_Resolv_Show return Resolver.Show_R is
   begin
      --  the stub returns Ok(Some(content)) always
      return (Ok => True, Found => True,
              Value => +Read_Or_Empty
                (Root & "/live-resolv.conf"),
              Err => US.Null_Unbounded_String);
   end H_Resolv_Show;

   function H_Resolv_Running return Resolver.Bool_R is
   begin
      return (Ok => True,
              Value => not Exists (Root & "/dhcpleased-down"),
              Err => US.Null_Unbounded_String);
   end H_Resolv_Running;

   function H_Resolv_Deploy (Path : String)
     return Resolver.Deploy_R is
   begin
      P ("a.deploy " & Path);
      if Find_Sub (Path, "stub-fail.") > 0 then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err => +"harness-scripted failure",
                 Rpc => US.Null_Unbounded_String);
      end if;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_Resolv_Deploy;

   ----------------------------------------------------------------
   --  the ops bundle (the registry suite's wiring, verbatim)
   ----------------------------------------------------------------
   Ops : constant Reg.Ops_Bundle :=
     (Sysctl_Show    => H_Sysctl_Show'Unrestricted_Access,
      Sysctl_Set     => H_Sysctl_Set'Unrestricted_Access,
      Iface_If_Show  => H_If_Show'Unrestricted_Access,
      If_Create      => H_If_Create'Unrestricted_Access,
      If_Destroy     => H_If_Destroy'Unrestricted_Access,
      If_Up          => H_If_Up'Unrestricted_Access,
      If_Down        => H_If_Down'Unrestricted_Access,
      If_Alias       => H_If_Alias'Unrestricted_Access,
      If_Del_Addr    => H_If_Del_Addr'Unrestricted_Access,
      If_Mtu         => H_If_Mtu'Unrestricted_Access,
      If_Desc        => H_If_Desc'Unrestricted_Access,
      If_Autoconf    => H_If_Autoconf'Unrestricted_Access,
      If_Wlan_Apply  => H_If_Wlan_Apply'Unrestricted_Access,
      Wg_If_Show     => H_Wg_If_Show'Unrestricted_Access,
      Wg_Key         => H_Wg_Key'Unrestricted_Access,
      Wg_Port        => H_Wg_Port'Unrestricted_Access,
      Wg_Peer_Del    => H_Wg_Peer_Del'Unrestricted_Access,
      Wg_Peer_Add    => H_Wg_Peer_Add'Unrestricted_Access,
      Wg_Peer_Descr  => H_Wg_Peer_Descr'Unrestricted_Access,
      Route_Get      => H_Route_Get'Unrestricted_Access,
      Route_Add      => H_Route_Add'Unrestricted_Access,
      Route_Del      => H_Route_Del'Unrestricted_Access,
      Route_Iface    => H_Route_Iface'Unrestricted_Access,
      Pf_Validate    => H_Pf_Validate'Unrestricted_Access,
      Pf_Load        => H_Pf_Load'Unrestricted_Access,
      Pf_Rules       => H_Pf_Rules'Unrestricted_Access,
      Pf_Info        => H_Pf_Info'Unrestricted_Access,
      Dhcpd_Test     => H_Dhcpd_Test'Unrestricted_Access,
      Dhcpd_Running  => H_Dhcpd_Running'Unrestricted_Access,
      Dhcpd_Stop     => H_Dhcpd_Stop'Unrestricted_Access,
      Dhcpd_Start    => H_Dhcpd_Start'Unrestricted_Access,
      Unbound_Test   => H_Unbound_Test'Unrestricted_Access,
      Unbound_Running => H_Unbound_Running'Unrestricted_Access,
      Unbound_Iface  => H_Unbound_Iface'Unrestricted_Access,
      Unbound_Stop   => H_Unbound_Stop'Unrestricted_Access,
      Unbound_Start  => H_Unbound_Start'Unrestricted_Access,
      Unbound_File_Publish => H_Unbound_Test'Unrestricted_Access,
      Unbound_File_Delete => H_Unbound_Test'Unrestricted_Access,
      Bgpd_Test      => H_Bgpd_Test'Unrestricted_Access,
      Bgpd_Running   => H_Bgpd_Running'Unrestricted_Access,
      Bgpd_Stop      => H_Bgpd_Stop'Unrestricted_Access,
      Bgpd_Start     => H_Bgpd_Start'Unrestricted_Access,
      Bgpd_Reload    => H_Bgpd_Reload'Unrestricted_Access,
      Bgpd_Neighbor_Reset => H_Bgpd_Neighbor_Reset'Unrestricted_Access,
      Iked_Test      => H_Iked_Test'Unrestricted_Access,
      Iked_Running   => H_Iked_Running'Unrestricted_Access,
      Iked_Show      => H_Iked_Show'Unrestricted_Access,
      Iked_Deploy    => H_Iked_Deploy'Unrestricted_Access,
      Iked_Stop      => H_Iked_Stop'Unrestricted_Access,
      Iked_Start     => H_Iked_Start'Unrestricted_Access,
      Iked_Reload    => H_Iked_Reload'Unrestricted_Access,
      Resolv_Show    => H_Resolv_Show'Unrestricted_Access,
      Resolv_Running => H_Resolv_Running'Unrestricted_Access,
      Resolv_Deploy  => H_Resolv_Deploy'Unrestricted_Access);

   ----------------------------------------------------------------
   --  the W4.6.2 additions: the store, the masker, the corpus
   ----------------------------------------------------------------
   DB : constant St.Store_T := St.At_Root (Root);

   Repo : constant String := Ada.Command_Line.Argument (3);
   --  spark-core/tests (redact corpora)
   Check_Corpus_Path : constant String :=
     Ada.Command_Line.Argument (2);

   function Is_Hex_Lower (C : Character) return Boolean is
     ((C in '0' .. '9') or else (C in 'a' .. 'f'));

   --  the in-mode masker — IDENTICAL algorithm on the oracle side
   function Mask (Line : String) return String is
      Acc : US.Unbounded_String;
      I   : Natural := Line'First;
   begin
      while I <= Line'Last loop
         --  "KEY": <num> for the time-derived keys
         if Line (I) = '"' then
            declare
               Match_Key : String (1 .. 0) := "";
               pragma Unreferenced (Match_Key);
               Rest : constant String :=
                 Line (I .. Line'Last);
               Key  : Natural := 0;
            begin
               if Starts_With (Rest, """ts"":")
                 or else Starts_With (Rest, """deadline"":")
                 or else Starts_With (Rest,
                   """confirm_deadline"":")
                 or else Starts_With (Rest,
                   """was_deadline"":")
                 or else Starts_With (Rest,
                   """seconds_remaining"":")
                 or else Starts_With (Rest,
                   """duration_s"":")
                 or else Starts_With (Rest,
                   """want_sha"":")
               then
                  while Key <= Rest'Last
                    and then Rest (Rest'First + Key) /= ':'
                  loop
                     Key := Key + 1;
                  end loop;
                  US.Append (Acc,
                    Rest (Rest'First .. Rest'First + Key));
                  I := I + Key + 1;
                  --  skip spaces, then mask a numeric value
                  --  OR a quoted value (the event log's rfc3339
                  --  ts is a string)
                  while I <= Line'Last
                    and then (Line (I) = ' '
                              or else Line (I) = ASCII.HT)
                  loop
                     US.Append (Acc, (1 => Line (I)));
                     I := I + 1;
                  end loop;
                  if I <= Line'Last
                    and then Line (I) = '"'
                  then
                     I := I + 1;
                     while I <= Line'Last
                       and then Line (I) /= '"'
                     loop
                        I := I + 1;
                     end loop;
                     if I <= Line'Last then
                        I := I + 1;
                     end if;
                     US.Append (Acc, "M");
                  else
                     while I <= Line'Last
                       and then (Line (I) in '0' .. '9'
                                 or else Line (I) = '.')
                     loop
                        I := I + 1;
                     end loop;
                     US.Append (Acc, "M");
                  end if;
               else
                  US.Append (Acc, (1 => '"'));
                  I := I + 1;
               end if;
            end;
         --  bare txn id: t + 12 lowercase hex digits
         elsif Line (I) = 't'
           and then I + 12 <= Line'Last
           and then (for all K in 1 .. 12 =>
                       Is_Hex_Lower
                         (Line (I + K)))
           and then
             (I + 13 > Line'Last
              or else not Is_Hex_Lower (Line (I + 13)))
         then
            US.Append (Acc, "TID");
            I := I + 13;
         --  quarantine stash name: quarantine/<digits>.conf
         elsif Starts_With (Line (I .. Line'Last),
                            "quarantine/")
         then
            US.Append (Acc, "quarantine/");
            I := I + 12;
            while I <= Line'Last
              and then Line (I) in '0' .. '9'
            loop
               I := I + 1;
            end loop;
            US.Append (Acc, "Q");
         --  " in X.Xs" (the commit duration in messages)
         elsif Starts_With (Line (I .. Line'Last), " in ")
           and then I + 5 <= Line'Last
           and then Line (I + 4) in '0' .. '9'
         then
            declare
               J : Natural := I + 4;
               Saw_Dot : Boolean := False;
            begin
               while J <= Line'Last
                 and then (Line (J) in '0' .. '9'
                           or else Line (J) = '.')
               loop
                  if Line (J) = '.' then
                     Saw_Dot := True;
                  end if;
                  J := J + 1;
               end loop;
               if Saw_Dot and then J <= Line'Last
                 and then Line (J) = 's'
               then
                  US.Append (Acc, " in M.Ms");
                  I := J + 1;
               else
                  US.Append (Acc, " in ");
                  I := I + 4;
               end if;
            end;
         else
            US.Append (Acc, (1 => Line (I)));
            I := I + 1;
         end if;
      end loop;
      return US.To_String (Acc);
   end Mask;

   procedure PM (Line : String) is
   begin
      Ada.Text_IO.Put_Line (Mask (Line));
   end PM;

   --  print a JSON document (masked, pretty, indented)
   procedure PJ (Tag : String; V : Jx.Json_Value) is
      Txt_All : constant String := Jx.To_Pretty (V);
      I : Natural := Txt_All'First;
      J : Natural;
   begin
      PM ("t." & Tag);
      while I <= Txt_All'Last loop
         J := I;
         while J <= Txt_All'Last
           and then Txt_All (J) /= ASCII.LF
         loop
            J := J + 1;
         end loop;
         PM ("  " & Txt_All (I .. J - 1));
         I := J + 1;
      end loop;
   end PJ;

   --  flatten a multi-line text for one-line printing
   function Flat (S : String) return String is
      Acc : US.Unbounded_String;
   begin
      for I in S'Range loop
         if S (I) = ASCII.LF then
            US.Append (Acc, "\n");
         else
            US.Append (Acc, (1 => S (I)));
         end if;
      end loop;
      return US.To_String (Acc);
   end Flat;

   ----------------------------------------------------------------
   --  the parse_cfg corpus (txn_corpus.txt; both sides read it)
   ----------------------------------------------------------------
   procedure Run_Check_Corpus is
      Text : constant String :=
        Read_Or_Empty (Check_Corpus_Path);
      I    : Natural := Text'First;
      Labelv : US.Unbounded_String := +"";
      Case_Text  : US.Unbounded_String;
      In_Case : Boolean := False;
   begin
      while I <= Text'Last loop
         declare
            J : Natural := I;
         begin
            while J <= Text'Last
              and then Text (J) /= ASCII.LF
            loop
               J := J + 1;
            end loop;
            declare
               L : constant String := Text (I .. J - 1);
            begin
               if Starts_With (L, "### ") then
                  Labelv := +L (L'First + 4 .. L'Last);
                  Case_Text := +"";
                  In_Case := True;
               elsif L = "@@@" then
                  if In_Case then
                     declare
                        R : constant Txn.Parse_Cfg_R :=
                          Txn.Parse_Cfg (Txt (Case_Text));
                     begin
                        if R.Ok then
                           PM ("t.chk."
                               & Txt (Labelv) & "=ok");
                        else
                           PM ("t.chk."
                             & Txt (Labelv)
                             & "=err:"
                             & Flat (Txt (R.Err)));
                        end if;
                     end;
                     In_Case := False;
                  end if;
               else
                  if In_Case then
                     if US.Length (Case_Text) > 0 then
                        US.Append (Case_Text, ASCII.LF);
                     end if;
                     US.Append (Case_Text, L);
                  end if;
               end if;
            end;
            I := J + 1;
         end;
      end loop;
   end Run_Check_Corpus;

   ----------------------------------------------------------------
   --  the redact corpora: spark-core/tests/corpus (byte-parity)
   --  and corpus-diverge (asserted L3 divergences, per side)
   ----------------------------------------------------------------
   procedure Run_Redact_One (Path : String;
                             Name : String) is
      Text : constant String := Read_Or_Empty (Path);
      Outv : constant String :=
        Txn.Redact_Secrets (Text);
   begin
      PM ("t.redact." & Name & "=" & Flat (Outv));
   end Run_Redact_One;

   procedure Run_Redact_Corpus is
      procedure Each (Dir : String;
                      Div : Boolean);
      procedure Each (Dir : String; Div : Boolean) is
         Search : Ada.Directories.Search_Type;
         Names  : Cfg.Str_Vector.Vector;
         use type Cfg.Str_Vector.Vector;
      begin
         --  collect, then SORT (the oracle sorts the names)
         Ada.Directories.Start_Search
           (Search, Repo & "/" & Dir, "");
         while Ada.Directories.More_Entries (Search) loop
            declare
               Ent : Ada.Directories.Directory_Entry_Type;
            begin
               Ada.Directories.Get_Next_Entry (Search, Ent);
               declare
                  Name : constant String :=
                    Ada.Directories.Simple_Name (Ent);
               begin
                  if Name'Length > 3
                    and then Name
                      (Name'Last - 2 .. Name'Last) = ".in"
                  then
                     Insert_Sorted
                       (Names,
                        Name (Name'First .. Name'Last - 3));
                  end if;
               end;
            end;
         end loop;
         Ada.Directories.End_Search (Search);
         declare
            C : Cfg.Str_Vector.Cursor :=
              Cfg.Str_Vector.First (Names);
            use type Cfg.Str_Vector.Cursor;
         begin
            while C /= Cfg.Str_Vector.No_Element loop
               declare
                  Stem : constant String :=
                    Cfg.Str_Vector.Element (C);
                  Full : constant String :=
                    Repo & "/" & Dir & "/" & Stem & ".in";
               begin
                  if Div then
                     --  the v2 golden must hold for the
                     --  PROVED core (assert; marker line)
                     declare
                        Got : constant String :=
                          Txn.Redact_Secrets
                            (Read_Or_Empty (Full));
                        Want : constant String :=
                          Read_Or_Empty
                            (Repo & "/expected/"
                             & Stem & ".out");
                     begin
                        if Got = Want then
                           PM ("t.redactd."
                             & Stem
                             & "=divergent(L3)");
                        else
                           PM ("t.redactd."
                             & Stem
                             & "=GOLDEN-MISMATCH");
                        end if;
                     end;
                  else
                     Run_Redact_One (Full, Stem);
                  end if;
               end;
               Cfg.Str_Vector.Next (C);
            end loop;
         end;
      end Each;
   begin
      Each ("corpus", False);
      Each ("corpus-diverge", True);
   end Run_Redact_Corpus;

   ----------------------------------------------------------------
   --  the event-log tail (masked; ts and durations via Mask)
   ----------------------------------------------------------------
   procedure Print_Event_Tail is
      T : constant Ev.Tail_Result :=
        Ev.Tail (300, Ev.Debug, True);
      Txt_All : constant String := Txt (T.Lines);
      I : Natural := Txt_All'First;
      N : Natural := 0;
   begin
      while I <= Txt_All'Last loop
         declare
            J : Natural := I;
         begin
            while J <= Txt_All'Last
              and then Txt_All (J) /= ASCII.LF
            loop
               J := J + 1;
            end loop;
            N := N + 1;
            PM ("t.ev." & U32_Img (Interfaces.Unsigned_32 (N))
                & " " & Txt_All (I .. J - 1));
            I := J + 1;
         end;
      end loop;
   end Print_Event_Tail;

   ----------------------------------------------------------------
   --  the configs
   ----------------------------------------------------------------
   CFG_A : constant String :=
     "[firewall]" & ASCII.LF
     & "rules = [""block all""]" & ASCII.LF;
   CFG_B : constant String :=
     "[firewall]" & ASCII.LF
     & "rules = [""block log all""]" & ASCII.LF;
   CFG_C : constant String :=
     "[firewall]" & ASCII.LF
     & "rules = [""block all"", ""pass out quick""]"
     & ASCII.LF;
   CFG_E : constant String :=
     "[firewall]" & ASCII.LF
     & "rules = [""block log all""]" & ASCII.LF
     & "[firewall.tables.badguys]" & ASCII.LF
     & "addrs = [""192.0.2.1""]" & ASCII.LF;
   CFG_F : constant String :=
     "[firewall]" & ASCII.LF
     & "rules = [""block all""]" & ASCII.LF;
   CFG_G : constant String :=
     "[firewall]" & ASCII.LF
     & "rules = [""pass out""]" & ASCII.LF;
   CFG_H : constant String :=
     "[firewall]" & ASCII.LF
     & "rules = [""block in log""]" & ASCII.LF;
   CFG_I : constant String :=
     "[interfaces.em0]" & ASCII.LF
     & "ips = [""192.168.1.1/24""]" & ASCII.LF
     & "up = true" & ASCII.LF;
   CFG_U : constant String :=
     "[firewall]" & ASCII.LF
     & "rules = [""block all""]" & ASCII.LF
     & "[unbound]" & ASCII.LF
     & "enabled = true" & ASCII.LF
     & "forwarders = [""1.1.1.1""]" & ASCII.LF
     & "listen = [""em0""]" & ASCII.LF;
   CFG_D2 : constant String :=
     "[firewall]" & ASCII.LF
     & "rules = [""block all""]" & ASCII.LF
     & "[dhcpd]" & ASCII.LF
     & "enabled = true" & ASCII.LF
     & "listen = [""em0""]" & ASCII.LF
     & "[dhcpd.subnets.""192.168.1.0/24""]" & ASCII.LF
     & "range = [""192.168.1.100"","
     & " ""192.168.1.200""]" & ASCII.LF;

begin
   ----------------------------------------------------------------
   --  seed the fixture surface
   ----------------------------------------------------------------
   Ada.Directories.Create_Path (Root & "/ifaces");
   Ada.Directories.Create_Path (Root & "/log");
   Write_File (Root & "/ifaces/em0.txt",
     "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST>"
     & " mtu 1500" & ASCII.LF
     & ASCII.HT
     & "inet 192.168.1.1 netmask 0xffffff00" & ASCII.LF);
   Write_File (Root & "/pf-info.txt",
               "Status: Enabled" & ASCII.LF);
   Write_File (Root & "/checkconf-result.txt", "OK" & ASCII.LF);
   St.Ensure (DB);

   ----------------------------------------------------------------
   --  part 1: the corpora
   ----------------------------------------------------------------
   Run_Check_Corpus;
   Run_Redact_Corpus;

   --  txn id shape (the table-safe property; boolean only)
   declare
      Id : constant String := Txn.New_Txn_Id;
      Alnum : Boolean := Id'Length <= 63;
   begin
      for I in Id'Range loop
         if not (Id (I) in 'a' .. 'z'
                 or else Id (I) in '0' .. '9')
         then
            Alnum := False;
         end if;
      end loop;
      if Alnum and then Id'Length = 13 then
         PM ("t.txnid.shape=true");
      else
         PM ("t.txnid.shape=false");
      end if;
   end;

   --  rescue blob byte parity (multi-line flattened)
   PM ("t.rescue=" & Flat (Txn.Rescue_Blob));

   ----------------------------------------------------------------
   --  part 2: the empty-store matrix
   ----------------------------------------------------------------
   PJ ("load.empty", Txn.Load (DB, ""));
   PJ ("load.bad", Txn.Load (DB, "not toml ["));
   PJ ("check.nocand", Txn.Check (DB, Ops));
   PJ ("diff.nocand", Txn.Diff (DB));
   PJ ("status.empty", Txn.Status (DB, Ops));
   PJ ("hist.empty", Txn.History (DB));
   PJ ("commit.nocand",
       Txn.Commit (DB, Ops, False, 0, "none"));
   PJ ("confirm.nopend", Txn.Confirm (DB));
   PJ ("rollback.nopend",
       Txn.Rollback (DB, Ops, False, 0));
   PJ ("rollback.nohist",
       Txn.Rollback (DB, Ops, True, 0));
   PJ ("expiry.nopend", Txn.Expiry_Revert (DB, Ops));
   PJ ("crash.nowal", Txn.Crash_Recovery (DB, Ops));
   PJ ("quar.none", Txn.Quarantine_Canonical (DB));
   PJ ("audit.nocommitted", Txn.Audit (DB, Ops, False));
   PJ ("repair.nocommitted",
       Txn.Repair_If_Drift (DB, Ops));

   ----------------------------------------------------------------
   --  part 3: commit A (no confirm)
   ----------------------------------------------------------------
   PJ ("load.a", Txn.Load (DB, CFG_A));
   PJ ("check.a", Txn.Check (DB, Ops));
   PJ ("diff.a", Txn.Diff (DB));
   PJ ("commit.a",
       Txn.Commit (DB, Ops, False, 0, "first"));
   PJ ("status.a", Txn.Status (DB, Ops));
   PJ ("hist.a", Txn.History (DB));
   PJ ("check.same", Txn.Check (DB, Ops));
   PJ ("diff.same", Txn.Diff (DB));
   PJ ("quar.equal", Txn.Quarantine_Canonical (DB));
   PJ ("audit.clean", Txn.Audit (DB, Ops, False));
   PJ ("repair.none", Txn.Repair_If_Drift (DB, Ops));

   --  crash recovery: a leftover WAL file, then a planted
   --  *.json DIRECTORY (v0.13.3: not crash evidence)
   Write_File (Txt (DB.Wal) & "/tfeed0000face.json",
               "{}" & ASCII.LF);
   PJ ("crash.wal", Txn.Crash_Recovery (DB, Ops));
   Ada.Directories.Create_Path
     (Txt (DB.Wal) & "/dir.json");
   PJ ("crash.dir", Txn.Crash_Recovery (DB, Ops));

   ----------------------------------------------------------------
   --  part 4: the commit-confirm lifecycle
   ----------------------------------------------------------------
   PJ ("load.b", Txn.Load (DB, CFG_B));
   PJ ("commit.b",
       Txn.Commit (DB, Ops, True, 60, "second"));
   PJ ("status.pending", Txn.Status (DB, Ops));
   PJ ("expiry.notdue", Txn.Expiry_Revert (DB, Ops));
   PJ ("confirm.ok", Txn.Confirm (DB));
   PJ ("confirm.again", Txn.Confirm (DB));
   PJ ("expiry.afterconfirm", Txn.Expiry_Revert (DB, Ops));

   ----------------------------------------------------------------
   --  part 5: expiry revert (the verified success path)
   ----------------------------------------------------------------
   PJ ("load.c", Txn.Load (DB, CFG_C));
   PJ ("commit.c",
       Txn.Commit (DB, Ops, True, 1, "third"));
   delay 2.0;
   PJ ("expiry.due", Txn.Expiry_Revert (DB, Ops));
   PJ ("status.afterexpiry", Txn.Status (DB, Ops));

   ----------------------------------------------------------------
   --  part 6: expiry failure -> the terminal ladder (v1.0.2)
   ----------------------------------------------------------------
   PJ ("load.e", Txn.Load (DB, CFG_E));
   PJ ("commit.e",
       Txn.Commit (DB, Ops, True, 1, "fifth"));
   Flag ("pf-load-fail");
   delay 2.0;
   PJ ("expiry.hostile", Txn.Expiry_Revert (DB, Ops));
   PJ ("expiry.cleared", Txn.Expiry_Revert (DB, Ops));
   Unflag ("pf-load-fail");

   ----------------------------------------------------------------
   --  part 7: commit failure -> auto-revert (the previous rung)
   ----------------------------------------------------------------
   PJ ("load.f", Txn.Load (DB, CFG_F));
   Flag ("pf-validate-fail");
   PJ ("commit.f",
       Txn.Commit (DB, Ops, False, 0, "sixth"));
   Unflag ("pf-validate-fail");
   PJ ("status.afterrevert", Txn.Status (DB, Ops));

   ----------------------------------------------------------------
   --  part 8: rollback
   ----------------------------------------------------------------
   PJ ("rollback.pendingnone",
       Txn.Rollback (DB, Ops, False, 0));
   PJ ("load.g", Txn.Load (DB, CFG_G));
   PJ ("commit.g",
       Txn.Commit (DB, Ops, False, 0, "seventh"));
   PJ ("load.h", Txn.Load (DB, CFG_H));
   PJ ("commit.h",
       Txn.Commit (DB, Ops, True, 1, "eighth"));
   PJ ("rollback.pending",
       Txn.Rollback (DB, Ops, False, 0));
   PJ ("rollback.n0", Txn.Rollback (DB, Ops, True, 0));
   PJ ("rollback.n1", Txn.Rollback (DB, Ops, True, 1));
   PJ ("rollback.oob",
       Txn.Rollback (DB, Ops, True,
                     Interfaces.Unsigned_64'Last));
   PJ ("rollback.big", Txn.Rollback (DB, Ops, True, 999));

   ----------------------------------------------------------------
   --  part 9: managed iface drift + audit --fix
   ----------------------------------------------------------------
   PJ ("load.i", Txn.Load (DB, CFG_I));
   PJ ("commit.i",
       Txn.Commit (DB, Ops, False, 0, "iface commit"));
   --  iface drift: the live fixture loses the managed address
   Write_File (Root & "/ifaces/em0.txt",
     "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST>"
     & " mtu 1500" & ASCII.LF);
   PJ ("audit.ifacedrift", Txn.Audit (DB, Ops, False));
   Write_File (Root & "/ifaces/em0.txt",
     "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST>"
     & " mtu 1500" & ASCII.LF
     & ASCII.HT
     & "inet 192.168.1.1 netmask 0xffffff00" & ASCII.LF);
   --  pf file drift + a successful --fix
   Write_File (Txt (DB.Artifacts) & "/pf-boot.conf",
               "tampered" & ASCII.LF);
   PJ ("audit.filedrift", Txn.Audit (DB, Ops, False));
   PJ ("audit.fixok", Txn.Audit (DB, Ops, True));
   --  running drift: a foreign rule in the live ruleset
   Write_File (Root & "/pf-rules.txt",
               "pass in on em0" & ASCII.LF);
   PJ ("audit.runningdrift", Txn.Audit (DB, Ops, False));
   PJ ("audit.fixrun", Txn.Audit (DB, Ops, True));

   ----------------------------------------------------------------
   --  part 10: repair_if_drift arms
   ----------------------------------------------------------------
   PJ ("repair.none2", Txn.Repair_If_Drift (DB, Ops));
   Write_File (Txt (DB.Artifacts) & "/pf-boot.conf",
               "tampered again" & ASCII.LF);
   PJ ("repair.pf", Txn.Repair_If_Drift (DB, Ops));
   --  the unbound managed artifact
   PJ ("load.u", Txn.Load (DB, CFG_U));
   PJ ("commit.u",
       Txn.Commit (DB, Ops, False, 0, "unbound commit"));
   Write_File (Txt (DB.Artifacts) & "/unbound.conf",
               "tampered unbound" & ASCII.LF);
   PJ ("repair.unbound", Txn.Repair_If_Drift (DB, Ops));
   --  the dhcpd managed artifact
   PJ ("load.d2", Txn.Load (DB, CFG_D2));
   PJ ("commit.d2",
       Txn.Commit (DB, Ops, False, 0, "dhcpd commit"));
   Write_File (Txt (DB.Artifacts) & "/dhcpd.conf",
               "tampered dhcpd" & ASCII.LF);
   PJ ("repair.dhcpd", Txn.Repair_If_Drift (DB, Ops));

   ----------------------------------------------------------------
   --  part 11: quarantine of a hand-edited canonical file
   ----------------------------------------------------------------
   Write_File (Txt (DB.Conf),
               "hand-edited content" & ASCII.LF);
   PJ ("quar.stash", Txn.Quarantine_Canonical (DB));
   if Read_Or_Empty (Txt (DB.Conf))
        = Read_Or_Empty (Txt (DB.Committed))
   then
      PM ("t.quar.restored=true");
   else
      PM ("t.quar.restored=false");
   end if;

   ----------------------------------------------------------------
   --  part 12: history observation states.  These reads share one
   --  committed/live fixture, so every non-history status field must
   --  remain identical.  The oversized comment is legacy data, not a
   --  newly accepted commit comment.
   ----------------------------------------------------------------
   PJ ("status.history_control", Txn.Status (DB, Ops));
   Write_File (Txt (DB.Hist_Dir) & "/index.json", "[]");
   PJ ("status.history_empty_index", Txn.Status (DB, Ops));
   declare
      Legacy_Comment : constant String (1 .. 100_000) := (others => 'A');
      Legacy_Hash    : constant String (1 .. 64) := (others => 'a');
   begin
      Write_File
        (Txt (DB.Hist_Dir) & "/index.json",
         "[{""seq"":1,""ts"":1,""txn_id"":""t000000000001"",""comment"":"""
         & Legacy_Comment
         & """,""file"":""1.conf"",""sha256"":""" & Legacy_Hash & """}]");
      PJ ("status.history_oversized", Txn.Status (DB, Ops));
   end;

   ----------------------------------------------------------------
   --  part 13: the masked event-log tail
   ----------------------------------------------------------------
   Print_Event_Tail;

end W4_Txn_Test;
