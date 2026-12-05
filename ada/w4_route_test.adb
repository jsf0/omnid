--  w4_route_test — the W4.5.3 differential harness (Ada side).
--
--  Usage: w4_route_test <fixture-root>
--
--  Same case script as the oracle's route mode.  Seams:
--  route_get reads fixture files (<root>/routes/<enc>.txt:
--  "code=N --- stdout --- stderr"); route_add/route_delete
--  RECORD (never executes route(8)) with a scripted "stub-fail"
--  failure arm; iface_state reads <root>/ifaces/<name>.txt
--  ("addr <ip>" lines; a missing file = the interface does not
--  exist).
with Ada.Command_Line;
with Ada.Directories;
with Ada.Text_IO;
with Ada.Strings.Unbounded;
with Omnid.Cfg;
with Omnid.Route;
with Omnid.Sys;

procedure W4_Route_Test is

   package US  renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;
   package Rt  renames Omnid.Route;
   package Sys renames Omnid.Sys;

   Root : constant String := Ada.Command_Line.Argument (1);

   function "+" (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   function Encode (Prefix : String) return String is
      Acc : US.Unbounded_String;
   begin
      for I in Prefix'Range loop
         if Prefix (I) = '/' then
            US.Append (Acc, "_");
         else
            US.Append (Acc, (1 => Prefix (I)));
         end if;
      end loop;
      return US.To_String (Acc);
   end Encode;

   -------------------
   --  case helpers  --
   -------------------
   procedure P (Line : String) is
   begin
      Ada.Text_IO.Put_Line (Line);
   end P;

   function Line_End (Text : String; From : Positive)
     return Natural is
   begin
      for I in From .. Text'Last loop
         if Text (I) = ASCII.LF then
            return I;
         end if;
      end loop;
      return Text'Last + 1;
   end Line_End;

   function Index (Haystack : String; Needle : String)
     return Natural is
   begin
      if Haystack'Length < Needle'Length then
         return 0;
      end if;
      for I in Haystack'First
        .. Haystack'Last - Needle'Length + 1 loop
         if Haystack (I .. I + Needle'Length - 1) = Needle then
            return I;
         end if;
      end loop;
      return 0;
   end Index;

   function Trim_Ascii (S : String) return String is
      First : Positive := S'First;
      Last  : Natural  := S'Last;
   begin
      while First <= Last
        and then (S (First) = ' ' or else S (First) = ASCII.HT
                  or else S (First) = ASCII.LF
                  or else S (First) = ASCII.CR)
      loop
         First := First + 1;
      end loop;
      while Last >= First
        and then (S (Last) = ' ' or else S (Last) = ASCII.HT
                  or else S (Last) = ASCII.LF
                  or else S (Last) = ASCII.CR)
      loop
         Last := Last - 1;
      end loop;
      if First > Last then
         return "";
      end if;
      return S (First .. Last);
   end Trim_Ascii;

   procedure Seed_Route (Prefix : String; Code : Integer;
                         Stdout : String; Stderr : String) is
      W : constant Sys.Op_Status :=
        Sys.Atomic_Write
          (Root & "/routes/" & Encode (Prefix) & ".txt",
           "code=" & Integer'Image (Code) & ASCII.LF
           & "---" & ASCII.LF & Stdout
           & "---" & Stderr, 8#600#);
      pragma Unreferenced (W);
   begin
      null;
   end Seed_Route;

   procedure Seed_Iface (Name : String; Addrs : String) is
      W : constant Sys.Op_Status :=
        Sys.Atomic_Write
          (Root & "/ifaces/" & Name & ".txt",
           Addrs, 8#600#);
      pragma Unreferenced (W);
   begin
      null;
   end Seed_Iface;

   procedure Report (Tag : String; R : Rt.Str_Result) is
   begin
      if R.Ok then
         P (Tag & "=ok");
      else
         P (Tag & "=err:" & US.To_String (R.Err));
      end if;
   end Report;

   function Show_Get (R : Rt.Get_R) return String is
   begin
      if not R.Ok then
         return "err:" & US.To_String (R.Err);
      end if;
      if not R.Present then
         return "absent";
      end if;
      return "present,gw="
        & (if R.Gateway_Present
           then US.To_String (R.Gateway) else "-")
        & ",if=" & US.To_String (R.Ifc)
        & ",ifa="
        & (if R.If_Addr_Present
           then US.To_String (R.If_Addr) else "-");
   end Show_Get;

   --  config builders

   ----------------------------
   --  the ops seam (harness) --
   ----------------------------
   function H_Route_Get (Prefix : String) return Rt.Run_R is
      use type US.Unbounded_String;
      Path : constant String :=
        Root & "/routes/" & Encode (Prefix) & ".txt";
      Text : constant String :=
        US.To_String (Sys.Read_File_Or_Default (Path));
   begin
      --  parse "code=N\n---\n<stdout>---\n<stderr>"
      declare
         Mark1 : constant Natural := Index (Text, "---");
         Rest  : constant String :=
           (if Mark1 = 0 then ""
            else Text (Mark1 + 3 .. Text'Last));
         Mark2 : constant Natural :=
           (if Mark1 = 0 then 0 else Index (Rest, "---"));
         Code_Line : constant String :=
           Trim_Ascii (Text (Text'First
             .. (if Mark1 = 0 then Text'Last else Mark1 - 1)));
         Code : Integer := 1;
      begin
         if Code_Line'Length > 5
           and then Code_Line (Code_Line'First
             .. Code_Line'First + 4) = "code="
         then
            Code := Integer'Value
              (Code_Line (Code_Line'First + 5 .. Code_Line'Last));
         end if;
         if Mark1 = 0 then
            --  unseeded prefix: the canonical absence
            return Rt.Run_R'
              (Ok => True, Code => 1,
               Outp => +"route: not in table" & ASCII.LF,
               Err  => US.Null_Unbounded_String,
               Rpc  => US.Null_Unbounded_String);
         end if;
         return Rt.Run_R'
           (Ok   => True,
            Code => Code,
            Outp => +Rest (Rest'First .. Mark2 - 1),
            Err  => (if Mark2 = 0
                     then US.Null_Unbounded_String
                     else +Rest (Mark2 + 3 .. Rest'Last)),
            Rpc  => US.Null_Unbounded_String);
      end;
   end H_Route_Get;

   function Has_Stub_Fail (S : String) return Boolean is
   begin
      for I in S'First .. S'Last - 9 loop
         if S (I .. I + 9) = "stub-fail." then
            return True;
         end if;
      end loop;
      return False;
   end Has_Stub_Fail;

   function H_Route_Add (Prefix : String; Gw : String;
                         Iface : Boolean) return Rt.Run_R is
   begin
      Ada.Text_IO.Put_Line ("a.route_add " & Prefix
        & " gw=" & Gw & " iface="
        & (if Iface then "true" else "false"));
      if Has_Stub_Fail (Gw) or else Has_Stub_Fail (Prefix) then
         return Rt.Run_R'
           (Ok => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +"harness-scripted failure",
            Rpc  => US.Null_Unbounded_String);
      end if;
      return Rt.Run_R'
        (Ok => True, Code => 0,
         Outp => US.Null_Unbounded_String,
         Err  => US.Null_Unbounded_String,
         Rpc  => US.Null_Unbounded_String);
   end H_Route_Add;

   function H_Route_Del (Prefix : String) return Rt.Run_R is
   begin
      Ada.Text_IO.Put_Line ("a.route_del " & Prefix);
      if Has_Stub_Fail (Prefix) then
         return Rt.Run_R'
           (Ok => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +"harness-scripted failure",
            Rpc  => US.Null_Unbounded_String);
      end if;
      return Rt.Run_R'
        (Ok => True, Code => 0,
         Outp => US.Null_Unbounded_String,
         Err  => US.Null_Unbounded_String,
         Rpc  => US.Null_Unbounded_String);
   end H_Route_Del;

   function H_Iface_State (Ifn : String) return Rt.Iface_R is
      Path : constant String :=
        Root & "/ifaces/" & Ifn & ".txt";
   begin
      if not Ada.Directories.Exists (Path) then
         return Rt.Iface_R'
           (Ok    => False,
            Addrs => Cfg.Ipv4_Vector.Empty_Vector,
            Err   => +("ifconfig " & Ifn
              & ": device not found"));
      end if;
      declare
         Text : constant String :=
           US.To_String (Sys.Read_File_Or_Default (Path));
         Addrs : Cfg.Ipv4_Vector.Vector;
         Pos   : Positive := Text'First;
      begin
         while Pos <= Text'Last + 1 loop
            declare
               E : constant Natural :=
                 (if Pos > Text'Last then Text'Last + 1
                  else Line_End (Text, Pos));
               Lin : constant String :=
                 Trim_Ascii (Text (Pos .. E - 1));
            begin
               if Lin'Length > 5
                 and then Lin (Lin'First .. Lin'First + 4) = "addr "
               then
                  Addrs.Append
                    (Lin (Lin'First + 5 .. Lin'Last));
               end if;
               exit when E > Text'Last;
               Pos := E + 1;
            end;
         end loop;
         return Rt.Iface_R'
           (Ok => True, Addrs => Addrs,
            Err => US.Null_Unbounded_String);
      end;
   end H_Iface_State;

   --  config builders

   function Add_Gw_Route (C : Cfg.Config_T; Prefix, Gw : String)
     return Cfg.Config_T is
      R : Cfg.Config_T := C;
   begin
      R.Routing.Static_Routes.Insert (Prefix,
        (Gateway_Present   => True,
         Gateway           => +Gw,
         Interface_Present => False,
         Ifn              => US.Null_Unbounded_String));
      return R;
   end Add_Gw_Route;

   function Add_If_Route (C : Cfg.Config_T; Prefix, Ifn : String)
     return Cfg.Config_T is
      R : Cfg.Config_T := C;
   begin
      R.Routing.Static_Routes.Insert (Prefix,
        (Gateway_Present   => False,
         Gateway           => US.Null_Unbounded_String,
         Interface_Present => True,
         Ifn         => +Ifn));
      return R;
   end Add_If_Route;

   function Add_Iface (C : Cfg.Config_T; Name : String;
                       Create : Boolean; Ips : String)
     return Cfg.Config_T is
      R : Cfg.Config_T := C;
      V : Cfg.Ipv4_Vector.Vector;
      Pos : Positive := Ips'First;
   begin
      if Ips'Length > 0 then
         loop
            declare
               Semi : Natural := Pos;
               Done : Boolean := False;
            begin
               while Semi <= Ips'Last and then Ips (Semi) /= ';' loop
                  Semi := Semi + 1;
               end loop;
               if Semi > Ips'Last then
                  Done := True;
               end if;
               V.Append
                 (Ips (Pos .. (if Done then Ips'Last else Semi - 1)));
               exit when Done;
               Pos := Semi + 1;
            end;
         end loop;
      end if;
      R.Interfaces.Insert (Name,
        (Dhcp => False, Create => Create, Ips => V,
         others => <>));   --  W4.5.9 grew Iface_T; defaults = old
      return R;
   end Add_Iface;

begin
   --  g.* : get ------------------------------------------------------
   Seed_Route ("10.98.0.0/24", 0,
     "   route to: 10.98.0.0" & ASCII.LF
     & "destination: 10.98.0.0" & ASCII.LF
     & "       mask: 255.255.255.0" & ASCII.LF
     & "    gateway: 127.0.1.1" & ASCII.LF
     & "  interface: lo1" & ASCII.LF, "");
   P ("get.gateway=" & Show_Get
        (Rt.Get ("10.98.0.0/24", H_Route_Get'Access)));
   declare
      R : constant Rt.Str_Result :=
        Rt.Get_Line ("10.98.0.0/24", H_Route_Get'Access);
   begin
      P ("get_line.gateway=" & US.To_String (R.Err));
   end;

   Seed_Route ("10.99.0.0/24", 0,
     "   route to: 10.99.1.0" & ASCII.LF
     & "destination: 10.99.1.0" & ASCII.LF
     & "       mask: 255.255.255.0" & ASCII.LF
     & "  interface: wg0" & ASCII.LF
     & " if address: 10.99.9.1" & ASCII.LF
     & "   priority: 8 (static)" & ASCII.LF
     & "      flags: <UP,DONE,STATIC>" & ASCII.LF, "");
   P ("get.iface=" & Show_Get
        (Rt.Get ("10.99.0.0/24", H_Route_Get'Access)));
   declare
      R : constant Rt.Str_Result :=
        Rt.Get_Line ("10.99.0.0/24", H_Route_Get'Access);
   begin
      P ("get_line.iface=" & US.To_String (R.Err));
   end;

   Seed_Route ("10.96.0.0/24", 1,
     "route: not in table" & ASCII.LF, "");
   P ("get.absent_stdout=" & Show_Get
        (Rt.Get ("10.96.0.0/24", H_Route_Get'Access)));

   Seed_Route ("10.95.0.0/24", 1,
     "", "route: not in table" & ASCII.LF);
   P ("get.absent_stderr=" & Show_Get
        (Rt.Get ("10.95.0.0/24", H_Route_Get'Access)));

   --  /32 host-form fall-through guard
   Seed_Route ("10.99.7.1/32", 0,
     "   route to: default" & ASCII.LF
     & "destination: default" & ASCII.LF
     & "    gateway: 1.2.3.4" & ASCII.LF
     & "  interface: em0" & ASCII.LF, "");
   P ("get.host_fallthrough=" & Show_Get
        (Rt.Get ("10.99.7.1/32", H_Route_Get'Access)));

   Seed_Route ("10.99.7.2/32", 0,
     "   route to: 10.99.7.2" & ASCII.LF
     & "destination: 10.99.7.2" & ASCII.LF
     & "    gateway: 127.0.1.1" & ASCII.LF
     & "  interface: lo1" & ASCII.LF, "");
   P ("get.host_exact=" & Show_Get
        (Rt.Get ("10.99.7.2/32", H_Route_Get'Access)));

   Seed_Route ("10.94.0.0/24", -1, "", "");
   P ("get.signal=" & Show_Get
        (Rt.Get ("10.94.0.0/24", H_Route_Get'Access)));

   Seed_Route ("10.93.0.0/24", 2, "",
     "route: writing to routing socket: something" & ASCII.LF);
   P ("get.baderr=" & Show_Get
        (Rt.Get ("10.93.0.0/24", H_Route_Get'Access)));

   --  u.* : union_prefixes ---------------------------------------------
   declare
      C   : Cfg.Config_T := Cfg.Empty_Config;
      Old : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C := Add_Gw_Route (C, "10.98.0.0/24", "127.0.1.1");
      C := Add_If_Route (C, "10.99.0.0/24", "wg0");
      C := Add_Gw_Route (C, "10.99.7.1/32", "127.0.1.1");
      Old := Add_Gw_Route (Old, "10.98.0.0/24", "127.0.1.1");
      Old := Add_Gw_Route (Old, "10.97.0.0/24", "127.0.1.1");
      P ("u.union=" & Rt.Union_Prefixes (C, Old));
   end;

   --  iface fixtures
   Seed_Iface ("wg0", "addr 10.99.9.1" & ASCII.LF);
   Seed_Iface ("wg-noaddr", "");

   --  v.* : validate ----------------------------------------------------
   declare
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C := Add_If_Route (C, "10.99.0.0/24", "wg0");
      Report ("v.ok", Rt.Validate (C, H_Iface_State'Access));
   end;

   declare
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C := Add_If_Route (C, "10.98.1.0/24", "wg-new");
      C := Add_Iface (C, "wg-new", True, "10.99.9.9/32");
      Report ("v.will_exist", Rt.Validate (C, H_Iface_State'Access));
   end;

   declare
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C := Add_If_Route (C, "10.98.2.0/24", "wg-noaddr");
      Report ("v.noaddr", Rt.Validate (C, H_Iface_State'Access));
   end;

   declare
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C := Add_If_Route (C, "10.98.3.0/24", "wg-missing");
      Report ("v.nosuch", Rt.Validate (C, H_Iface_State'Access));
   end;

   --  a.* : apply ---------------------------------------------------------
   --  a.matched: no add/del lines
   declare
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C := Add_Gw_Route (C, "10.98.0.0/24", "127.0.1.1");
      Report ("a.matched",
        Rt.Apply (C, Cfg.Empty_Config,
                  H_Route_Get'Access, H_Route_Add'Access,
                  H_Route_Del'Access, H_Iface_State'Access));
   end;

   --  a.mismatch: replace (del + add)
   Seed_Route ("10.91.0.0/24", 0,
     "destination: 10.91.0.0" & ASCII.LF
     & "    gateway: 9.9.9.9" & ASCII.LF
     & "  interface: lo1" & ASCII.LF, "");
   declare
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C := Add_Gw_Route (C, "10.91.0.0/24", "127.0.1.1");
      Report ("a.mismatch",
        Rt.Apply (C, Cfg.Empty_Config,
                  H_Route_Get'Access, H_Route_Add'Access,
                  H_Route_Del'Access, H_Iface_State'Access));
   end;

   --  a.iface_renumber: stale ifa -> replace via the new address
   Seed_Route ("10.90.0.0/24", 0,
     "destination: 10.90.0.0" & ASCII.LF
     & "  interface: wg0" & ASCII.LF
     & " if address: 10.99.9.2" & ASCII.LF, "");
   Seed_Iface ("wg0-renum", "addr 10.99.9.1" & ASCII.LF);
   declare
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C := Add_If_Route (C, "10.90.0.0/24", "wg0");
      Report ("a.iface_renumber",
        Rt.Apply (C, Cfg.Empty_Config,
                  H_Route_Get'Access, H_Route_Add'Access,
                  H_Route_Del'Access, H_Iface_State'Access));
   end;

   --  a.absent_add
   declare
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C := Add_Gw_Route (C, "10.89.0.0/24", "127.0.1.1");
      Report ("a.absent_add",
        Rt.Apply (C, Cfg.Empty_Config,
                  H_Route_Get'Access, H_Route_Add'Access,
                  H_Route_Del'Access, H_Iface_State'Access));
   end;

   --  a.removed: old-only present -> del; old-only absent -> nothing
   Seed_Route ("10.88.0.0/24", 0,
     "destination: 10.88.0.0" & ASCII.LF
     & "    gateway: 127.0.1.1" & ASCII.LF
     & "  interface: lo1" & ASCII.LF, "");
   declare
      Old : Cfg.Config_T := Cfg.Empty_Config;
   begin
      Old := Add_Gw_Route (Old, "10.88.0.0/24", "127.0.1.1");
      Old := Add_Gw_Route (Old, "10.87.0.0/24", "127.0.1.1");
      Report ("a.removed",
        Rt.Apply (Cfg.Empty_Config, Old,
                  H_Route_Get'Access, H_Route_Add'Access,
                  H_Route_Del'Access, H_Iface_State'Access));
   end;

   --  a.add_fail: the scripted route_add failure (gateway token)
   declare
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C := Add_Gw_Route (C, "10.86.0.0/24", "stub-fail.gw");
      Report ("a.add_fail",
        Rt.Apply (C, Cfg.Empty_Config,
                  H_Route_Get'Access, H_Route_Add'Access,
                  H_Route_Del'Access, H_Iface_State'Access));
   end;

   --  a.del_fail: the scripted route_delete failure (prefix)
   Seed_Route ("stub-fail.0.0.0/24", 0,
     "destination: stub" & ASCII.LF
     & "  interface: lo1" & ASCII.LF, "");
   declare
      C   : Cfg.Config_T := Cfg.Empty_Config;
      Old : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C := Add_Gw_Route (C, "stub-fail.0.0.0/24", "127.0.1.1");
      --  present-but-mismatched -> the replace-path delete fails
      Report ("a.del_fail",
        Rt.Apply (Cfg.Empty_Config, C,
                  H_Route_Get'Access, H_Route_Add'Access,
                  H_Route_Del'Access, H_Iface_State'Access));
   end;

   --  ver.* : verify ---------------------------------------------------
   Seed_Route ("10.85.0.0/24", 0,
     "destination: 10.85.0.0" & ASCII.LF
     & "    gateway: 127.0.1.1" & ASCII.LF
     & "  interface: lo1" & ASCII.LF, "");
   declare
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C := Add_Gw_Route (C, "10.85.0.0/24", "127.0.1.1");
      Report ("ver.ok",
        Rt.Verify (C, H_Route_Get'Access, H_Iface_State'Access));
   end;

   declare
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C := Add_Gw_Route (C, "10.85.0.0/24", "9.9.9.9");
      Report ("ver.mismatch",
        Rt.Verify (C, H_Route_Get'Access, H_Iface_State'Access));
   end;

   declare
      C : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C := Add_Gw_Route (C, "10.84.0.0/24", "127.0.1.1");
      Report ("ver.missing",
        Rt.Verify (C, H_Route_Get'Access, H_Iface_State'Access));
   end;

   --  d.* : drift ---------------------------------------------------------
   --  10.83: desired present, live absent -> entry
   --  10.82: old-only, live present -> entry (desired null)
   --  10.81: old-only, live absent -> (None, None), no entry
   --  10.85: matched -> no entry
   Seed_Route ("10.82.0.0/24", 0,
     "destination: 10.82.0.0" & ASCII.LF
     & "  interface: lo1" & ASCII.LF, "");
   declare
      C   : Cfg.Config_T := Cfg.Empty_Config;
      Old : Cfg.Config_T := Cfg.Empty_Config;
   begin
      C := Add_Gw_Route (C, "10.83.0.0/24", "127.0.1.1");
      C := Add_Gw_Route (C, "10.85.0.0/24", "127.0.1.1");
      Old := Add_If_Route (Old, "10.82.0.0/24", "lo1");
      Old := Add_Gw_Route (Old, "10.81.0.0/24", "127.0.1.1");
      P ("d.drift=" & Rt.Drift (C, Old,
           H_Route_Get'Access, H_Iface_State'Access));
   end;
end W4_Route_Test;
