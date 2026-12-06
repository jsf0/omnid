--  w4_pf_test — the W4.5.10 pf differential harness (Ada side).
--  Mirrors the oracle's pf_mode case for case.  pfctl is NEVER
--  executed; pf_validate/pf_load record, pf_rules/pf_info read
--  fixtures under <root>.
with Ada.Command_Line;
with Ada.Directories;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Omnid.Cfg;
with Omnid.Pf;
with Omnid.Sys;

procedure W4_Pf_Test is

   package US  renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;
   package Pf  renames Omnid.Pf;
   package Sys renames Omnid.Sys;

   Root : constant String := Ada.Command_Line.Argument (1);
   Tmp  : constant String := Root & "/tmp";
   Art  : constant String := Root & "/artifacts";
   Boot : constant String := Art & "/pf-boot.conf";

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   procedure P (Line : String) is
   begin
      Ada.Text_IO.Put_Line (Line);
   end P;

   procedure Report (Tag : String; R : Pf.Str_Result) is
   begin
      if R.Ok then
         P (Tag & "=ok");
      else
         P (Tag & "=err:" & US.To_String (R.Err));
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

   function Exists (P : String) return Boolean is
     (Ada.Directories.Exists (P));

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

   function Read_Or_Empty (Path : String) return String is
      Content : constant US.Unbounded_String :=
        Sys.Read_File_Or_Default (Path);
   begin
      return US.To_String (Content);
   end Read_Or_Empty;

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

   ----------------------------------------------------------------
   --  the ops seam callbacks (the StubOps mirror)
   ----------------------------------------------------------------
   function H_Pf_Validate (Path : String) return Pf.Run_R is
   begin
      P ("a.pf_validate " & Strip_Root (Path));
      if Exists (Root & "/pf-validate-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err  => +"harness-scripted rejection");
      end if;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err  => US.Null_Unbounded_String);
   end H_Pf_Validate;

   function H_Pf_Load (Path : String) return Pf.Run_R is
   begin
      P ("a.pf_load " & Strip_Root (Path));
      if Exists (Root & "/pf-load-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err  => +"harness-scripted failure");
      end if;
      return (Ok => True, Code => 0,
              Outp => US.Null_Unbounded_String,
              Err  => US.Null_Unbounded_String);
   end H_Pf_Load;

   function H_Pf_Rules return Pf.Run_R is
   begin
      if Exists (Root & "/pf-rules-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err  => +"harness-scripted failure");
      end if;
      return (Ok => True, Code => 0,
              Outp => +Read_Or_Empty (Root & "/pf-rules.txt"),
              Err  => US.Null_Unbounded_String);
   end H_Pf_Rules;

   function H_Pf_Info return Pf.Run_R is
   begin
      if Exists (Root & "/pf-info-fail") then
         return (Ok => True, Code => 1,
                 Outp => US.Null_Unbounded_String,
                 Err  => +"harness-scripted failure");
      end if;
      return (Ok => True, Code => 0,
              Outp => +Read_Or_Empty (Root & "/pf-info.txt"),
              Err  => US.Null_Unbounded_String);
   end H_Pf_Info;

   ----------------------------------------------------------------
   --  config builders (the Config::parse values, as records)
   ----------------------------------------------------------------
   procedure Add_Rule (C : in out Cfg.Config_T; R : String) is
   begin
      Cfg.Str_Vector.Append (C.Firewall.Rules, R);
   end Add_Rule;

   procedure Add_Port (C : in out Cfg.Config_T;
                       V : Interfaces.Unsigned_16) is
   begin
      Cfg.U16_Vector.Append (C.Management.Ports, V);
   end Add_Port;

   procedure Add_Net (C : in out Cfg.Config_T; N : String) is
   begin
      Cfg.Str_Vector.Append (C.Management.Nets, N);
   end Add_Net;

   --  the Management serde defaults (model.rs default_ports/
   --  default_nets) — the Ada record defaults stay empty, so the
   --  harness seeds them explicitly wherever the TOML side uses
   --  the defaults
   procedure Default_Mgmt (C : in out Cfg.Config_T) is
   begin
      C.Management.Protect := True;
      Add_Port (C, 22);
      Add_Net (C, "0.0.0.0/0");
      Add_Net (C, "::/0");
   end Default_Mgmt;

   C_Rules  : Cfg.Config_T := (others => <>);
   C_Tables : Cfg.Config_T := (others => <>);
   C_Mgmt   : Cfg.Config_T := (others => <>);
   C_One    : Cfg.Config_T := (others => <>);
   C_Np     : Cfg.Config_T := (others => <>);
   C_Def    : Cfg.Config_T := (others => <>);

begin
   Ada.Directories.Create_Path (Tmp);
   Ada.Directories.Create_Path (Art);

   --  the shared configs (Config::parse values)
   Default_Mgmt (C_Rules);
   Add_Rule (C_Rules, "block all");
   Add_Rule (C_Rules, "pass out quick on egress");

   Default_Mgmt (C_Tables);
   Add_Rule (C_Tables, "block all");
   declare
      Vec : Cfg.Str_Vector.Vector;
   begin
      Cfg.Str_Vector.Append (Vec, "10.0.0.0/8");
      Cfg.Str_Vector.Append (Vec, "192.168.0.0/16");
      Cfg.Table_Maps.Insert (C_Tables.Firewall.Tables,
                             "martians", Vec);
      declare
         V2 : Cfg.Str_Vector.Vector;
      begin
         Cfg.Str_Vector.Append (V2, "192.168.0.0/16");
         Cfg.Table_Maps.Insert (C_Tables.Firewall.Tables,
                               "rfc1918", V2);
      end;
   end;

   Default_Mgmt (C_Mgmt);
   C_Mgmt.Management.Ports := Cfg.U16_Vector.Empty_Vector;
   C_Mgmt.Management.Nets := Cfg.Str_Vector.Empty_Vector;
   Add_Port (C_Mgmt, 22);
   Add_Port (C_Mgmt, 2222);
   Add_Net (C_Mgmt, "10.0.0.0/8");
   Add_Net (C_Mgmt, "192.168.0.0/16");

   Default_Mgmt (C_One);
   C_One.Management.Ports := Cfg.U16_Vector.Empty_Vector;
   C_One.Management.Nets := Cfg.Str_Vector.Empty_Vector;
   Add_Port (C_One, 443);
   Add_Net (C_One, "10.1.0.0/16");

   Default_Mgmt (C_Np);
   C_Np.Management.Protect := False;

   Default_Mgmt (C_Def);

   --  ---- g.* : generate (the oracle prints the {:?} of the
   --  bare String)
   P ("g.rules=" & Dq (Pf.Generate (C_Rules, "dead0000beef")));
   P ("g.tables=" & Dq (Pf.Generate (C_Tables, "ab12")));
   P ("g.mgmt=" & Dq (Pf.Generate (C_Mgmt, "cd34")));
   P ("g.one=" & Dq (Pf.Generate (C_One, "ef56")));
   P ("g.noprotect=" & Dq (Pf.Generate (C_Np, "0078")));
   P ("g.defaults=" & Dq (Pf.Generate (C_Def, "default00")));

   --  ---- v.* : validate
   declare
      Text : constant String :=
        Pf.Generate (C_Rules, "dead0000beef");
   begin
      Report ("v.ok", Pf.Validate (Text, Tmp,
                                   H_Pf_Validate'Access));
      Flag ("pf-validate-fail");
      Report ("v.reject", Pf.Validate (Text, Tmp,
                                        H_Pf_Validate'Access));
      Unflag ("pf-validate-fail");

      --  ---- sh.* : state_hash
      Write_File (Root & "/pf-rules.txt",
        "pass quick from <omnid_m_dead0000beef>"
        & " to <omnid_m_dead0000beef>" & ASCII.LF
        & "block drop out on egress" & ASCII.LF
        & "pass in quick proto tcp" & ASCII.LF);
      declare
         H : constant Pf.Str_Result :=
           Pf.State_Hash (H_Pf_Rules'Access);
      begin
         if H.Ok then
            P ("sh.ok=" & US.To_String (H.Err));
         else
            P ("sh.ok=err:" & US.To_String (H.Err));
         end if;
      end;
      Flag ("pf-rules-fail");
      declare
         H : constant Pf.Str_Result :=
           Pf.State_Hash (H_Pf_Rules'Access);
      begin
         if H.Ok then
            P ("sh.fail=Ok(" & Dq (US.To_String (H.Err)) & ")");
         else
            P ("sh.fail=Err(" & Dq (US.To_String (H.Err)) & ")");
         end if;
      end;
      Unflag ("pf-rules-fail");

      --  ---- e.* : is_enabled
      Write_File (Root & "/pf-info.txt",
        "Status: Enabled" & ASCII.LF
        & "Since: 2026-12-05 00:00:00" & ASCII.LF);
      declare
         E : constant Pf.Bool_R :=
           Pf.Is_Enabled (H_Pf_Info'Access);
      begin
         if E.Ok then
            P ("e.on=" & (if E.Value then "true" else "false"));
         end if;
      end;
      Write_File (Root & "/pf-info.txt", "Status: Disabled" & ASCII.LF);
      declare
         E : constant Pf.Bool_R :=
           Pf.Is_Enabled (H_Pf_Info'Access);
      begin
         if E.Ok then
            P ("e.off=" & (if E.Value then "true" else "false"));
         end if;
      end;
      Flag ("pf-info-fail");
      declare
         E : constant Pf.Bool_R :=
           Pf.Is_Enabled (H_Pf_Info'Access);
      begin
         if E.Ok then
            P ("e.fail=" & (if E.Value then "true" else "false"));
         else
            P ("e.fail=Err(" & Dq (US.To_String (E.Err)) & ")");
         end if;
      end;
      Unflag ("pf-info-fail");

      --  ---- a.* : apply
      Report ("a.ok", Pf.Apply_Cfg (C_Rules, "dead0000beef", Boot,
                                     H_Pf_Load'Access));
      P ("a.ok.art=" & Dq (Read_Or_Empty (Boot)));
      Flag ("pf-load-fail");
      Report ("a.fail", Pf.Apply_Cfg (C_Rules, "dead0000beef",
                                       Boot, H_Pf_Load'Access));
      Unflag ("pf-load-fail");

      --  ---- ver.* : verify
      Write_File (Root & "/pf-info.txt", "Status: Enabled" & ASCII.LF);
      Write_File (Root & "/pf-rules.txt",
        "block drop out on egress" & ASCII.LF
        & "pass quick from <omnid_m_dead0000beef>"
        & " to <omnid_m_dead0000beef>" & ASCII.LF);
      Report ("ver.ok", Pf.Verify ("dead0000beef",
                                   H_Pf_Info'Access,
                                   H_Pf_Rules'Access));
      Write_File (Root & "/pf-info.txt",
                  "Status: Disabled" & ASCII.LF);
      Report ("ver.disabled", Pf.Verify ("dead0000beef",
                                          H_Pf_Info'Access,
                                          H_Pf_Rules'Access));
      Write_File (Root & "/pf-info.txt", "Status: Enabled" & ASCII.LF);
      Write_File (Root & "/pf-rules.txt", "block drop all" & ASCII.LF);
      Report ("ver.nomarker", Pf.Verify ("dead0000beef",
                                          H_Pf_Info'Access,
                                          H_Pf_Rules'Access));
      Flag ("pf-rules-fail");
      Report ("ver.srfail", Pf.Verify ("dead0000beef",
                                        H_Pf_Info'Access,
                                        H_Pf_Rules'Access));
      Unflag ("pf-rules-fail");
      Unflag ("pf-rules.txt");
   end;

end W4_Pf_Test;
