--  w4_sysctl_test — the W4.5.1 differential harness (Ada side).
--
--  Usage: w4_sysctl_test <fixture-root>
--
--  Runs the same case script as the oracle's sysctl mode and
--  prints identical "case=value" lines (stdout diffed by
--  run_sysctl.sh).  The ops seam: Show = the real W4.1
--  Sys.Sysctl_Get read path (read-only live reads) + a scripted
--  refusal prefix; Set = a RECORDING stub (never executes
--  sysctl(8) writes) with a scripted failure prefix — both
--  behaving identically to the Rust oracle's ops stub.
with Ada.Command_Line;
with Ada.Text_IO;
with Ada.Strings.Unbounded;
with Interfaces;
with Omnid.Cfg;
with Omnid.Sysctl;
with Omnid.Sys;

procedure W4_Sysctl_Test is

   package US  renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;
   package Sc  renames Omnid.Sysctl;
   package Sys renames Omnid.Sys;
   use type Interfaces.Unsigned_64;

   Root : constant String := Ada.Command_Line.Argument (1);

   function "+" (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   ----------------------------
   --  the ops seam (harness) --
   ----------------------------

   --  sysctl_show: real read-only live reads, plus the scripted
   --  RPC refusal for the stub.err. prefix (identical to the
   --  oracle's ops stub)
   function H_Show (Name : String) return Sc.Show_R is
      use type US.Unbounded_String;
   begin
      if Name'Length >= 9 and then Name (Name'First .. Name'First + 8)
        = "stub.err."
      then
         return Sc.Show_R'
           (Ok => False, Found => False,
            Value => US.Null_Unbounded_String,
            Err  => +("sysctl " & Name & ": refused by harness"));
      end if;
      declare
         R : constant Sys.Read_Result := Sys.Sysctl_Get (Name);
      begin
         case R.Kind is
            when Sys.Read_Ok =>
               return Sc.Show_R'(Ok => True, Found => True,
                                 Value => R.Content,
                                 Err => US.Null_Unbounded_String);
            when Sys.Read_Absent =>
               return Sc.Show_R'
                 (Ok => True, Found => False,
                  Value => US.Null_Unbounded_String,
                  Err  => US.Null_Unbounded_String);
            when others =>
               --  the exec-err shape; not reachable in the harness
               return Sc.Show_R'
                 (Ok => False, Found => False,
                  Value => US.Null_Unbounded_String,
                  Err  => +("sysctl " & Name & ": exec failed"));
         end case;
      end;
   end H_Show;

   --  sysctl_set: RECORDING ONLY (never executes); scripted
   --  failure for the stub.fail. prefix (identical to the oracle)
   function H_Set (Name : String; Want : String) return Sc.Set_R is
   begin
      Ada.Text_IO.Put_Line ("a.set " & Name & "=" & Want);
      if Name'Length >= 10
        and then Name (Name'First .. Name'First + 9) = "stub.fail."
      then
         return Sc.Set_R'
           (Ok => True, Code => 1,
            Outp => US.Null_Unbounded_String,
            Err  => +("sysctl " & Name
              & ": harness-scripted failure"),
            Rpc  => US.Null_Unbounded_String);
      end if;
      return Sc.Set_R'
        (Ok => True, Code => 0,
         Outp => US.Null_Unbounded_String,
         Err  => US.Null_Unbounded_String,
         Rpc  => US.Null_Unbounded_String);
   end H_Set;

   -------------------
   --  case helpers  --
   -------------------

   function Escape (S : String) return String is
      Acc : US.Unbounded_String;
   begin
      for I in S'Range loop
         if S (I) = ASCII.LF then
            US.Append (Acc, "\n");
         elsif S (I) = '\' then
            US.Append (Acc, "\\");
         else
            US.Append (Acc, (1 => S (I)));
         end if;
      end loop;
      return US.To_String (Acc);
   end Escape;

   function T (S : String) return String is
      --  strip the 'Image leading space
   begin
      if S'Length > 0 and then S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end T;

   procedure P (Line : String) is
   begin
      Ada.Text_IO.Put_Line (Line);
   end P;

   procedure Report (Tag : String; R : Sc.Str_Result) is
   begin
      if R.Ok then
         P (Tag & "=ok");
      else
         P (Tag & "=err:" & US.To_String (R.Err));
      end if;
   end Report;

   procedure Seed_File (Path : String; Content : String) is
      W : constant Sys.Op_Status :=
        Sys.Atomic_Write (Path, Content, 8#600#);
      pragma Unreferenced (W);
   begin
      null;
   end Seed_File;

   function Read_Artifact return String is
   begin
      return US.To_String
        (Sys.Read_File_Or_Default (Root & "/sysctl-artifact.conf"));
   end Read_Artifact;

   --  live values for building deterministic configs
   Live_Somaxconn : constant Sc.Show_R := H_Show ("kern.somaxconn");
   Live_Fwd       : constant Sc.Show_R :=
     H_Show ("net.inet.ip.forwarding");
   Somax_Live     : constant String :=
     (if Live_Somaxconn.Found
      then US.To_String (Live_Somaxconn.Value) else "512");
   Fwd_Live       : constant String :=
     (if Live_Fwd.Found
      then US.To_String (Live_Fwd.Value) else "1");
   Somax_Next     : constant String :=
     T (Interfaces.Unsigned_64'Image
          (Interfaces.Unsigned_64'Value (Somax_Live) + 1));

   Artifact : constant String := Root & "/sysctl-artifact.conf";

begin
   --  g.empty: unmanaged -> empty
   P ("g.empty=" & Escape (Sc.Generate (Cfg.Empty_Config)));

   --  g.two: header + sorted lines (insert out of order)
   declare
      M : Cfg.Knob_Maps.Map;
   begin
      M.Insert ("kern.somaxconn", "2048");
      M.Insert ("net.inet.ip.forwarding", "1");
      M.Insert ("net.inet.ip.redirect", "0");
      P ("g.two=" & Escape (Sc.Generate (Cfg.Sysctl_Config (M))));
   end;

   --  g.det: deterministic
   declare
      M : Cfg.Knob_Maps.Map;
   begin
      M.Insert ("net.inet.ip.forwarding", "1");
      declare
         A : constant String :=
           Sc.Generate (Cfg.Sysctl_Config (M));
         B : constant String :=
           Sc.Generate (Cfg.Sysctl_Config (M));
      begin
         if A = B then
            P ("g.det=eq");
         else
            P ("g.det=ne");
         end if;
      end;
   end;

   --  v.ok: real knobs, values matching live
   declare
      M : Cfg.Knob_Maps.Map;
   begin
      M.Insert ("kern.somaxconn", Somax_Live);
      M.Insert ("net.inet.ip.forwarding", Fwd_Live);
      Report ("v.ok",
        Sc.Validate (Cfg.Sysctl_Config (M), H_Show'Access));
   end;

   --  v.missing: a knob that does not exist
   declare
      M : Cfg.Knob_Maps.Map;
   begin
      M.Insert ("kern.definitelynotaknob999", "1");
      Report ("v.missing",
        Sc.Validate (Cfg.Sysctl_Config (M), H_Show'Access));
   end;

   --  v.refused: the scripted RPC refusal
   declare
      M : Cfg.Knob_Maps.Map;
   begin
      M.Insert ("stub.err.x", "1");
      Report ("v.refused",
        Sc.Validate (Cfg.Sysctl_Config (M), H_Show'Access));
   end;

   --  a.apply1: one knob differs (set recorded), one in sync
   --  (skipped), artifact installed
   declare
      M : Cfg.Knob_Maps.Map;
      R : Sc.Str_Result;
   begin
      M.Insert ("kern.somaxconn", Somax_Next);
      M.Insert ("net.inet.ip.forwarding", Fwd_Live);
      R := Sc.Apply (Cfg.Sysctl_Config (M), Cfg.Empty_Config,
                     Artifact, H_Show'Access, H_Set'Access);
      Report ("a.apply1", R);
      P ("a.artifact1=" & Escape (Read_Artifact));
   end;

   --  a.never: both sections absent -> the seeded artifact is
   --  left alone
   declare
      R : Sc.Str_Result;
   begin
      Seed_File (Root & "/seed-artifact.conf",
                "SENTINEL" & ASCII.LF);
      R := Sc.Apply (Cfg.Empty_Config, Cfg.Empty_Config,
                     Root & "/seed-artifact.conf", H_Show'Access, H_Set'Access);
      Report ("a.never", R);
      P ("a.artifact2=" & Escape
        (US.To_String
          (Sys.Read_File_Or_Default
             (Root & "/seed-artifact.conf"))));
   end;

   --  a.emptied: section emptied after managing -> artifact
   --  regenerated empty
   declare
      Old : Cfg.Knob_Maps.Map;
      R  : Sc.Str_Result;
   begin
      Old.Insert ("kern.somaxconn", "1");
      Seed_File (Artifact, "OLD" & ASCII.LF);
      R := Sc.Apply (Cfg.Empty_Config,
                     Cfg.Sysctl_Config (Old), Artifact, H_Show'Access, H_Set'Access);
      Report ("a.emptied", R);
      P ("a.artifact3=" & Escape (Read_Artifact));
   end;

   --  ver.ok: all in sync + artifact matches
   declare
      M : Cfg.Knob_Maps.Map;
      R : Sc.Str_Result;
   begin
      M.Insert ("kern.somaxconn", Somax_Live);
      M.Insert ("net.inet.ip.forwarding", Fwd_Live);
      R := Sc.Apply (Cfg.Sysctl_Config (M), Cfg.Empty_Config,
                     Artifact, H_Show'Access, H_Set'Access);
      Report ("a.insync", R);   --  no a.set lines: all skipped
      Report ("ver.ok", Sc.Verify (Cfg.Sysctl_Config (M),
                                   Artifact, H_Show'Access));
   end;

   --  ver.drift: live differs from want
   declare
      M : Cfg.Knob_Maps.Map;
   begin
      M.Insert ("kern.somaxconn", Somax_Next);
      Report ("ver.drift",
        Sc.Verify (Cfg.Sysctl_Config (M), Artifact, H_Show'Access));
   end;

   --  ver.artifact: artifact tampered
   declare
      M : Cfg.Knob_Maps.Map;
   begin
      M.Insert ("kern.somaxconn", Somax_Live);
      Seed_File (Artifact, "TAMPER");
      Report ("ver.artifact",
        Sc.Verify (Cfg.Sysctl_Config (M), Artifact, H_Show'Access));
   end;

   --  sl.seeded: installer-seed tolerant state line
   declare
      Seed : constant String :=
        "# installer seed" & ASCII.LF
        & ASCII.LF
        & "kern.somaxconn=" & Somax_Live & ASCII.LF
        & "kern.definitelynotaknob999=1" & ASCII.LF
        & "malformedline" & ASCII.LF
        & "stub.err.x=1" & ASCII.LF;
      R  : Sc.Str_Result;
   begin
      Seed_File (Artifact, Seed);
      R := Sc.State_Line (Artifact, H_Show'Access);
      P ("sl.seeded=" & US.To_String (R.Err));
   end;

   --  d.drift: in-sync + drifted + error entries
   declare
      M : Cfg.Knob_Maps.Map;
   begin
      M.Insert ("net.inet.ip.forwarding", Fwd_Live);
      M.Insert ("kern.somaxconn", Somax_Next);
      M.Insert ("stub.err.x", "1");
      Seed_File (Artifact,
        Sc.Generate (Cfg.Sysctl_Config (M)));
      P ("d.drift=" & Sc.Drift (Cfg.Sysctl_Config (M),
                                Artifact, H_Show'Access));
   end;

   --  d.artifact: artifact mismatch entry only
   declare
      M : Cfg.Knob_Maps.Map;
   begin
      M.Insert ("kern.somaxconn", Somax_Live);
      Seed_File (Artifact, "TAMPER");
      P ("d.artifact=" & Sc.Drift (Cfg.Sysctl_Config (M),
                                   Artifact, H_Show'Access));
   end;

   --  a.setfail: scripted sysctl-set failure
   declare
      M : Cfg.Knob_Maps.Map;
   begin
      M.Insert ("stub.fail.knob", "1");
      Report ("a.setfail",
        Sc.Apply (Cfg.Sysctl_Config (M), Cfg.Empty_Config,
                  Artifact, H_Show'Access, H_Set'Access));
   end;
end W4_Sysctl_Test;
