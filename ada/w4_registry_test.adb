--  w4_registry_test — the W4.5.10b registry differential harness
--  (Ada side).  Mirrors the oracle's registry_mode case for case;
--  the dependency ORDER of the recorded RPC calls is the proof.
--  Every ops seam of every adapter is wired (the Ops_Bundle);
--  the callbacks mirror the StubOps exactly.  The sysctl knob
--  is read via the REAL sysctl(8) on both sides (the sysctl-suite
--  precedent).  Root-relative prints where the stub is; the
--  driver sed-scrubs both roots for the raw-path prints
--  (a.deploy).
with Ada.Command_Line;
with Ada.Directories;
with Ada.Sequential_IO;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Omnid.Bgpd;
with Omnid.Cfg;
with Omnid.Dhcpd;
with Omnid.Iface;
with Omnid.Iked;
with Omnid.Pf;
with Omnid.Registry;
with Omnid.Resolver;
with Omnid.Route;
with Omnid.Sys;
with Omnid.Sysctl;
with Omnid.Unbound;
with Omnid.Wg;

procedure W4_Registry_Test is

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
   package Sys     renames Omnid.Sys;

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
   --  the ops bundle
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
   --  config builders (the Config::parse values, as records)
   ----------------------------------------------------------------
   Alice_Priv : constant String :=
     "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
   Peer1 : constant String :=
     "lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA=";

   procedure Add_Rule (C : in out Cfg.Config_T; R : String) is
   begin
      Cfg.Str_Vector.Append (C.Firewall.Rules, R);
   end Add_Rule;

   procedure Default_Mgmt (C : in out Cfg.Config_T) is
   begin
      C.Management.Protect := True;
      Cfg.U16_Vector.Append (C.Management.Ports, 22);
      Cfg.Str_Vector.Append (C.Management.Nets, "0.0.0.0/0");
      Cfg.Str_Vector.Append (C.Management.Nets, "::/0");
   end Default_Mgmt;

   procedure Put_Iface (C : in out Cfg.Config_T;
                        Name : String; I : Cfg.Iface_T) is
   begin
      Cfg.Iface_Maps.Insert (C.Interfaces, Name, I);
   end Put_Iface;

   --  [wireguard.wg0] — private key + port + one peer
   procedure Put_Wg0 (C : in out Cfg.Config_T) is
      W  : Cfg.Wg_Section_T := (others => <>);
      Pr : Cfg.Wg_Peer_T := (others => <>);
   begin
      W.Present := True;
      W.Private_Key_Present := True;
      W.Private_Key := +Alice_Priv;
      W.Listen_Port_Present := True;
      W.Listen_Port := 51820;
      Pr.Public_Key := +Peer1;
      Cfg.Str_Vector.Append (Pr.Allowed_Ips, "10.99.1.0/24");
      Pr.Endpoint_Present := True;
      Pr.Endpoint := +"203.0.113.10:51820";
      Cfg.Wg_Peer_Vector.Append (W.Peers, Pr);
      Cfg.Wg_Maps.Insert (C.Wireguard, "wg0", W);
   end Put_Wg0;

   procedure Put_Route (C : in out Cfg.Config_T;
                        Prefix, Gw : String) is
      R : Cfg.Static_Route_T := (others => <>);
   begin
      R.Gateway_Present := True;
      R.Gateway := +Gw;
      Cfg.Route_Maps.Insert (C.Routing.Static_Routes,
                             Prefix, R);
   end Put_Route;

   Composite : Cfg.Config_T := (others => <>);
   Old       : Cfg.Config_T := (others => <>);

   Paths : constant Reg.Store_Paths_T :=
     (Artifacts             => +Root & "/artifacts",
      Boot_Artifact         => +Root & "/artifacts/pf-boot.conf",
      Dhcpd_Boot_Artifact   => +Root & "/artifacts/dhcpd.conf",
      Unbound_Boot_Artifact => +Root & "/artifacts/unbound.conf",
      Bgpd_Boot_Artifact    => +Root & "/artifacts/bgpd.conf",
      Iked_Boot_Artifact    => +Root & "/artifacts/iked.conf",
      Sysctl_Boot_Artifact  => +Root & "/artifacts/sysctl.boot",
      Dhcpleased_Artifact   => +Root & "/artifacts/dhcpleased.conf",
      Resolv_Artifact       => +Root & "/artifacts/resolv.conf",
      Resolv_Seed           => +Root & "/resolv-seed",
      Tmp                   => +Root & "/tmp");

   procedure Seed_Ifaces is
   begin
      Ada.Directories.Create_Path (Root & "/ifaces");
      Write_File (Root & "/ifaces/em0.txt",
        "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST>"
        & " mtu 1500" & ASCII.LF);
      Write_File (Root & "/ifaces/wg0.txt",
        "wg0: flags=8082<BROADCAST,NOARP,MULTICAST> mtu 1420"
        & ASCII.LF);
      Write_File (Root & "/ifaces/wg0.HIDDEN", "");
   end Seed_Ifaces;

begin
   Ada.Directories.Create_Path (Root & "/artifacts");
   Ada.Directories.Create_Path (Root & "/tmp");
   Ada.Directories.Create_Path (Root & "/routes");

   --  the composite config
   Cfg.Knob_Maps.Insert (Composite.Sysctl,
     "net.inet.ip.forwarding", "1");
   Default_Mgmt (Composite);
   declare
      I : Cfg.Iface_T := (others => <>);
   begin
      Cfg.Str_Vector.Append (I.Ips, "192.168.1.1/24");
      I.Up_Present := True;
      I.Up := True;
      Put_Iface (Composite, "em0", I);
   end;
   declare
      I : Cfg.Iface_T := (others => <>);
   begin
      I.Create := True;
      I.Up_Present := True;
      I.Up := True;
      Put_Iface (Composite, "wg0", I);
   end;
   Put_Wg0 (Composite);
   Add_Rule (Composite, "block all");
   Put_Route (Composite, "10.99.0.0/24", "10.99.7.2");

   --  the old config (lo9 + wg0 + a different prefix)
   Default_Mgmt (Old);
   declare
      I : Cfg.Iface_T := (others => <>);
   begin
      Cfg.Str_Vector.Append (I.Ips, "10.9.0.1/32");
      I.Up_Present := True;
      I.Up := True;
      Put_Iface (Old, "lo9", I);
   end;
   declare
      I : Cfg.Iface_T := (others => <>);
   begin
      I.Create := True;
      I.Up_Present := True;
      I.Up := True;
      Put_Iface (Old, "wg0", I);
   end;
   Put_Wg0 (Old);
   Put_Route (Old, "10.88.0.0/16", "10.88.7.2");

   --  ---- r.universe
   declare
      U : constant Reg.Universe_T :=
        Reg.Universe (Composite, Old);
   begin
      P ("r.universe=(" & Vec_Debug (U.Ifaces) & ", "
         & Vec_Debug (U.Wgs) & ", "
         & Vec_Debug (U.Prefixes) & ")");
   end;

   --  ---- r.apply : the dependency-ordered composite
   Seed_Ifaces;
   Report ("r.apply", Reg.Apply (Composite,
     (others => <>), "txn0123", Paths, Ops));

   --  ---- r.applyerr : pf fails mid-sequence
   Seed_Ifaces;
   Flag ("pf-load-fail");
   Report ("r.applyerr", Reg.Apply (Composite,
     (others => <>), "txn0123", Paths, Ops));
   Unflag ("pf-load-fail");

   --  ---- r.validate / r.validateerr
   Seed_Ifaces;
   Report ("r.validate",
     Reg.Validate (Composite, Root & "/tmp", Ops));
   Flag ("pf-validate-fail");
   Report ("r.validateerr",
     Reg.Validate (Composite, Root & "/tmp", Ops));
   Unflag ("pf-validate-fail");

   --  ---- r.verifyempty : an empty config verifies clean
   Write_File (Root & "/pf-info.txt",
               "Status: Enabled" & ASCII.LF);
   Write_File (Root & "/pf-rules.txt",
     "pass quick from <omnid_m_empty00>"
     & " to <omnid_m_empty00>" & ASCII.LF);
   Report ("r.verifyempty", Reg.Verify
     ((others => <>), "empty00", Paths, Ops));

   --  ---- r.verifyerr : em0 missing its address
   Seed_Ifaces;
   Report ("r.verifyerr", Reg.Verify
     (Composite, "txn0123", Paths, Ops));

   --  ---- r.hashpre / r.hash
   Seed_Ifaces;
   declare
      U  : constant Reg.Universe_T :=
        Reg.Universe (Composite, Old);
      Pre : constant Reg.Str_Result :=
        Reg.Hash_Universe_Preimage
          (U.Ifaces, U.Wgs, U.Prefixes, Paths, Ops);
      H   : constant Reg.Str_Result :=
        Reg.Combined_Hash_Universe
          (U.Ifaces, U.Wgs, U.Prefixes, Paths, Ops);
   begin
      if Pre.Ok then
         P ("r.hashpre=Ok(" & Dq (Txt (Pre.Err)) & ")");
      else
         P ("r.hashpre=Err(" & Dq (Txt (Pre.Err)) & ")");
      end if;
      if H.Ok then
         P ("r.hash=Ok(" & Dq (Txt (H.Err)) & ")");
      else
         P ("r.hash=Err(" & Dq (Txt (H.Err)) & ")");
      end if;
   end;

   --  ---- r.drift
   Seed_Ifaces;
   P ("r.drift=" & Reg.Drift_Report (Composite, Old,
                                     Paths, Ops));

   --  ---- r.prune : the audit-M10 archive sweep
   declare
      Art : constant String := Root & "/artifacts";
   begin
      Write_File (Art & "/pf-t00dead.conf", "x" & ASCII.LF);
      Write_File (Art & "/dhcpd-tff.conf", "x" & ASCII.LF);
      Write_File (Art & "/unbound-t1234567890abcdef.conf",
                  "x" & ASCII.LF);
      Write_File (Art & "/pf-tX.conf", "x" & ASCII.LF);
      Write_File (Art & "/pf-t0.conf", "x" & ASCII.LF);
      Write_File (Art & "/pf-boot.conf", "x" & ASCII.LF);
      Write_File (Art & "/unbound-t2G.conf", "x" & ASCII.LF);
      Reg.Prune_Txn_Archives (Art);
      --  the remaining names, SORTED (Vec<String> Debug)
      declare
         Names : Cfg.Str_Vector.Vector;
         use Ada.Directories;
         Search : Search_Type;
         Ent : Directory_Entry_Type;
      begin
         Start_Search (Search, Art, "");
         while More_Entries (Search) loop
            Get_Next_Entry (Search, Ent);
            --  Rust's read_dir yields no "." / ".." entries
            if Simple_Name (Ent) /= "."
              and then Simple_Name (Ent) /= ".."
            then
               Cfg.Str_Vector.Append (Names, Simple_Name (Ent));
            end if;
         end loop;
         End_Search (Search);
         --  insertion sort (Rust left.sort())
         declare
            Sorted : Cfg.Str_Vector.Vector;
         begin
            declare
               use Cfg.Str_Vector;
               C : Cursor := First (Names);
            begin
               while Has_Element (C) loop
                  Insert_Sorted (Sorted, Element (C));
                  C := Next (C);
               end loop;
            end;
            P ("r.prune=" & Vec_Debug (Sorted));
         end;
      end;
   end;

end W4_Registry_Test;
