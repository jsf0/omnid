--  Focused audit-fix probes for transaction state transitions.
--  Run on OpenBSD/r1 with a fresh private root; no live services are used.
with Ada.Command_Line;
with Ada.Directories;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Omnid.Bgpd;
with Omnid.Dhcpd;
with Omnid.Event;
with Omnid.Iked;
with Omnid.Jsonx;
with Omnid.Pf;
with Omnid.Public_Wire;
with Omnid.Boundary.Commands;
with Omnid.Registry;
with Omnid.Resolver;
with Omnid.Store;
with Omnid.Sys;
with Omnid.Txn;
with Omnid.Unbound;

procedure Audit_Fix_Txn_State is
   package US  renames Ada.Strings.Unbounded;
   package St  renames Omnid.Store;
   package Sys renames Omnid.Sys;
   package Txn renames Omnid.Txn;
   package Jx  renames Omnid.Jsonx;
   package Reg renames Omnid.Registry;
   package Pf  renames Omnid.Pf;

   use type US.Unbounded_String;
   use type Sys.Read_Kind;
   use type Interfaces.Unsigned_64;

   Root : constant String := Ada.Command_Line.Argument (1);
   Mode : constant String := Ada.Command_Line.Argument (2);
   S    : constant St.Store_T := St.At_Root (Root);
   LF   : constant Character := ASCII.LF;
   CFG_A : constant String :=
     "[firewall]" & LF & "rules = [""block all""]" & LF;
   CFG_B : constant String :=
     "[firewall]" & LF & "rules = [""block log all""]" & LF;
   ZERO_HASH : constant String (1 .. 64) := (others => '0');

   function "+" (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;
   function Text (U : US.Unbounded_String) return String
     renames US.To_String;
   function Bool_Text (B : Boolean) return String
     is (if B then "true" else "false");

   procedure Seed (Path, Content : String) is
      W : constant Sys.Op_Status := Sys.Atomic_Write (Path, Content, 8#600#);
   begin
      if not W.Ok then
         raise Program_Error with "seed failed: " & Text (W.Err);
      end if;
   end Seed;

   procedure Print_JSON (Tag : String; V : Jx.Json_Value) is
   begin
      Ada.Text_IO.Put_Line (Tag & "=" & Jx.To_Compact (V));
   end Print_JSON;

   --  A small fixture ops bundle.  A firewall-only configuration needs no
   --  live interface/route/sysctl callbacks; PF and service observations are
   --  simulated entirely inside the private fixture root.
   Pf_Live : US.Unbounded_String;
   Pending_Injection_Armed : Boolean := False;
   Wal_Injection_Armed : Boolean := False;

   function Pf_Check (Path : String) return Pf.Run_R is
      pragma Unreferenced (Path);
   begin
      return (Ok => True, Code => 0, others => <>);
   end Pf_Check;

   function Pf_Load (Path : String) return Pf.Run_R is
   begin
      if Pending_Injection_Armed then
         Pending_Injection_Armed := False;
         --  Replace a valid pending record with a directory during apply.
         --  The commit has already read the record, but Clear_Pending must
         --  still fail and the new commit must be reverted.
         if Ada.Directories.Exists (Text (S.Pending_Path)) then
            Ada.Directories.Delete_File (Text (S.Pending_Path));
         end if;
         Ada.Directories.Create_Directory (Text (S.Pending_Path));
      end if;
      if Wal_Injection_Armed then
         Wal_Injection_Armed := False;
         --  Replace the listed WAL with a directory during the verified
         --  recovery apply, forcing the final recovery unlink to fail.
         if Ada.Directories.Exists (Text (S.Wal) & "/tfeed0000face.json") then
            Ada.Directories.Delete_File (Text (S.Wal) & "/tfeed0000face.json");
         end if;
         Ada.Directories.Create_Directory
           (Text (S.Wal) & "/tfeed0000face.json");
      end if;
      Pf_Live := Sys.Read_File_Or_Default (Path);
      return (Ok => True, Code => 0, others => <>);
   end Pf_Load;

   function Pf_Rules return Pf.Run_R is
   begin
      return (Ok => True, Code => 0, Outp => Pf_Live, others => <>);
   end Pf_Rules;

   function Fail_Pf_Rules return Pf.Run_R is
   begin
      return (Ok => True, Code => 1,
              Outp => US.Null_Unbounded_String,
              Err => +"injected pf-rules failure");
   end Fail_Pf_Rules;

   function Pf_Info return Pf.Run_R is
   begin
      return (Ok => True, Code => 0,
              Outp => +"Status: Enabled", others => <>);
   end Pf_Info;

   function Dhcpd_Stopped return Omnid.Dhcpd.Bool_R is
     ((Ok => True, Value => False, others => <>));
   function Unbound_Stopped return Omnid.Unbound.Bool_R is
     ((Ok => True, Value => False, others => <>));
   function Bgpd_Stopped return Omnid.Bgpd.Bool_R is
     ((Ok => True, Value => False, others => <>));
   function Iked_Stopped return Omnid.Iked.Bool_R is
     ((Ok => True, Value => False, others => <>));
   function Iked_Absent return Omnid.Iked.Show_R is
     ((Ok => True, Present => False, others => <>));
   function Resolver_Stopped return Omnid.Resolver.Bool_R is
     ((Ok => True, Value => False, others => <>));

   Ops : Reg.Ops_Bundle := (others => <>);
begin
   St.Ensure (S);
   Omnid.Event.Set_Log_Path (Root & "/events.jsonl");
   Ops.Pf_Validate := Pf_Check'Unrestricted_Access;
   Ops.Pf_Load := Pf_Load'Unrestricted_Access;
   Ops.Pf_Rules := Pf_Rules'Unrestricted_Access;
   Ops.Pf_Info := Pf_Info'Unrestricted_Access;
   Ops.Dhcpd_Running := Dhcpd_Stopped'Unrestricted_Access;
   Ops.Unbound_Running := Unbound_Stopped'Unrestricted_Access;
   Ops.Bgpd_Running := Bgpd_Stopped'Unrestricted_Access;
   Ops.Iked_Running := Iked_Stopped'Unrestricted_Access;
   Ops.Iked_Show := Iked_Absent'Unrestricted_Access;
   Ops.Resolv_Running := Resolver_Stopped'Unrestricted_Access;

   if Mode = "l4" then
      Seed (Text (S.Committed), CFG_A);
      Seed (Text (S.Wal) & "/tfeed0000face.json", "{}" & LF);
      Ops.Pf_Rules := Fail_Pf_Rules'Unrestricted_Access;
      declare
         V : Jx.Json_Value := Txn.Crash_Recovery (S, Ops);
      begin
         Print_JSON ("result", V);
         Jx.Free_Json (V);
      end;
      Ada.Text_IO.Put_Line
        ("wal_exists=" & Bool_Text
           (Ada.Directories.Exists (Text (S.Wal) & "/tfeed0000face.json")));
   elsif Mode = "l4unlink" then
      Seed (Text (S.Committed), CFG_A);
      Seed (Text (S.Wal) & "/tfeed0000face.json", "{}" & LF);
      Wal_Injection_Armed := True;
      declare
         V : Jx.Json_Value := Txn.Crash_Recovery (S, Ops);
      begin
         Print_JSON ("result", V);
         Jx.Free_Json (V);
      end;
      Ada.Text_IO.Put_Line
        ("wal_exists=" & Bool_Text
           (Ada.Directories.Exists (Text (S.Wal) & "/tfeed0000face.json")));
   elsif Mode = "l4exception" then
      Seed (Text (S.Committed), CFG_A);
      Seed (Text (S.Wal) & "/tfeed0000face.json", "{}" & LF);
      Ops.Pf_Rules := null;
      declare
         V : Jx.Json_Value := Txn.Crash_Recovery (S, Ops);
      begin
         Print_JSON ("result", V);
         Jx.Free_Json (V);
      end;
      Ada.Text_IO.Put_Line
        ("wal_exists=" & Bool_Text
           (Ada.Directories.Exists (Text (S.Wal) & "/tfeed0000face.json")));
   elsif Mode = "l5" then
      Seed (Text (S.Pending_Path), "{");
      Seed (Text (S.Candidate), CFG_A);
      declare
         V : Jx.Json_Value := Txn.Status (S, Ops);
      begin
         Print_JSON ("status", V);
         Ada.Text_IO.Put_Line
           ("status_wire_valid=" & Bool_Text
              (Omnid.Public_Wire.Valid_Reply
                 (Omnid.Boundary.Commands.V_Status, V)));
         Jx.Free_Json (V);
      end;
      declare
         V : Jx.Json_Value := Txn.Commit (S, Ops, True, 60, "audit-l5");
      begin
         Print_JSON ("commit", V);
         Jx.Free_Json (V);
      end;
      declare
         R : constant Sys.Read_Result := St.Read_Committed (S);
      begin
         Ada.Text_IO.Put_Line
           ("committed_present=" &
              Bool_Text (R.Kind = Sys.Read_Ok));
      end;
   elsif Mode = "l5rollback" then
      Seed (Text (S.Pending_Path), "{");
      Seed (Text (S.Committed), CFG_B);
      declare
         H : constant Sys.Hash_Result := Sys.Sha256_Hex (CFG_A);
         E : constant St.Hist_Entry_T :=
           (Seq => 1, Ts => 1, Txn_Id => +"t000000000001",
            Comment => +"old", File => +"1.conf", Sha256 => +H.Hex);
         W : constant Sys.Op_Status := St.Append_History (S, E, CFG_A);
      begin
         if not H.Ok or else not W.Ok then
            raise Program_Error with "history fixture failed";
         end if;
      end;
      declare
         V : Jx.Json_Value := Txn.Rollback (S, Ops, True, 0);
      begin
         Print_JSON ("result", V);
         Jx.Free_Json (V);
      end;
      Ada.Text_IO.Put_Line
        ("pending_exists=" & Bool_Text
           (Ada.Directories.Exists (Text (S.Pending_Path))));
      declare
         R : constant Sys.Read_Result := St.Read_Committed (S);
      begin
         Ada.Text_IO.Put_Line
           ("committed_unchanged=" &
              Bool_Text (R.Kind = Sys.Read_Ok and then Text (R.Content) = CFG_B));
      end;
   elsif Mode = "l6" then
      Seed (Text (S.Committed), CFG_A);
      Seed (Text (S.Candidate), CFG_B);
      --  Start with a valid older timer.  Pf_Load replaces it with a
      --  directory during apply, forcing the real Clear_Pending to fail.
      declare
         P : constant St.Pending_T :=
           (Txn_Id => +"t000000000001",
            Deadline => Sys.Now + Interfaces.Unsigned_64 (3600),
            Prev_State_Hash => +ZERO_HASH,
            Prev_Blob => +CFG_A,
            Ts => Sys.Now);
         W : constant Sys.Op_Status := St.Write_Pending (S, P);
      begin
         if not W.Ok then
            raise Program_Error with "pending fixture failed: " & Text (W.Err);
         end if;
      end;
      Pending_Injection_Armed := True;
      declare
         V : Jx.Json_Value := Txn.Commit (S, Ops, False, 0, "audit-l6");
      begin
         Print_JSON ("result", V);
         Jx.Free_Json (V);
      end;
      declare
         R : constant Sys.Read_Result := St.Read_Committed (S);
         Is_Old : constant Boolean :=
           R.Kind = Sys.Read_Ok and then Text (R.Content) = CFG_A;
         Is_New : constant Boolean :=
           R.Kind = Sys.Read_Ok and then Text (R.Content) = CFG_B;
      begin
         Ada.Text_IO.Put_Line ("committed_old=" & Bool_Text (Is_Old));
         Ada.Text_IO.Put_Line ("committed_new=" & Bool_Text (Is_New));
      end;
   else
      raise Program_Error with "unknown audit-fix mode: " & Mode;
   end if;
end Audit_Fix_Txn_State;
