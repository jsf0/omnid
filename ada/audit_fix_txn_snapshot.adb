--  Deterministic C5 probe: a reader must not enter any multi-file read
--  while another worker holds the store mutation lock.
with Ada.Command_Line;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Omnid.Daemon;
with Omnid.Jsonx;
with Omnid.Pf;
with Omnid.Proto;
with Omnid.Registry;
with Omnid.Store;
with Omnid.Sys;
with Omnid.Txn;

procedure Audit_Fix_Txn_Snapshot is
   package US  renames Ada.Strings.Unbounded;
   package St  renames Omnid.Store;
   package Sys renames Omnid.Sys;
   package Txn renames Omnid.Txn;
   package Jx  renames Omnid.Jsonx;
   package Proto renames Omnid.Proto;
   package Reg renames Omnid.Registry;
   package Pf  renames Omnid.Pf;

   use type Jx.Json_Kind;
   use type Proto.Field_Kind;
   use type Sys.Read_Kind;

   Root : constant String := Ada.Command_Line.Argument (1);
   Mode : constant String := Ada.Command_Line.Argument (2);
   S    : constant St.Store_T := St.At_Root (Root);
   LF   : constant Character := ASCII.LF;
   CFG_A : constant String :=
     "[firewall]" & LF & "rules = [""block all""]" & LF;
   BAD_A : constant String := "not toml committed";
   BAD_B : constant String := "not toml candidate";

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

   function Pf_Info return Pf.Run_R is
   begin
      return (Ok => True, Code => 0,
              Outp => +"Status: Enabled", others => <>);
   end Pf_Info;

   Ops : Reg.Ops_Bundle := (others => <>);
   Reader_Done : Boolean := False with Atomic;
   Reader_Ok   : Boolean := False with Atomic;
   Observed_During_Lock : Boolean := False;

   task type Reader_T is
      entry Start;
      entry Go;
      entry Join;
   end Reader_T;

   task body Reader_T is
      V : Jx.Json_Value;
   begin
      accept Start do
         null;
      end Start;
      accept Go do
         null;
      end Go;
      if Mode = "diff" then
         V := Txn.Diff (S);
      elsif Mode = "status" then
         V := Txn.Status (S, Ops);
      else
         declare
            Request : constant String :=
              (if Mode = "config" then "{""op"":""config""}"
               else "{""op"":""debug_hash""}");
            Parsed : Jx.Parse_Result := Jx.Parse_Ok (Request);
         begin
            if Parsed.Ok then
               V := Omnid.Daemon.Dispatch (Parsed.Value, S);
               Jx.Free_Json (Parsed.Value);
            else
               raise Program_Error with "snapshot request parse failed";
            end if;
         end;
      end if;
      Reader_Ok := V.Kind = Jx.J_Obj;
      Jx.Free_Json (V);
      Reader_Done := True;
      accept Join do
         null;
      end Join;
   end Reader_T;

   R : Reader_T;

   procedure Hold_Lock is
   begin
      R.Go;
      delay 0.20;
      Observed_During_Lock := Reader_Done;
   end Hold_Lock;
begin
   St.Ensure (S);
   Ops.Pf_Info := Pf_Info'Unrestricted_Access;
   if Mode = "diff" or else Mode = "config" then
      Seed (Text (S.Committed), CFG_A);
      Seed (Text (S.Candidate), CFG_A);
   else
      Seed (Text (S.Committed), BAD_A);
      Seed (Text (S.Candidate), BAD_B);
   end if;
   R.Start;
   declare
      Locked : constant Sys.Op_Status := St.With_Lock (S, Hold_Lock'Access);
   begin
      if not Locked.Ok then
         raise Program_Error with "could not hold fixture lock: " & Text (Locked.Err);
      end if;
   end;
   R.Join;
   Ada.Text_IO.Put_Line
     ("mode=" & Mode &
      " observed_during_lock=" & Bool_Text (Observed_During_Lock) &
      " reader_ok=" & Bool_Text (Reader_Ok));
   if Observed_During_Lock or else not Reader_Ok then
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Audit_Fix_Txn_Snapshot;
