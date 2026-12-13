--  Focused conformance for non-secret, externally materialized Unbound files.
with Ada.Command_Line;
with Ada.Directories;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Omnid.Cfg;
with Omnid.Privsep;
with Omnid.Rpc;
with Omnid.Toml;
with Omnid.Unbound;
with Omnid.Sys;

procedure Unbound_File_Test is
   package US renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;
   package Priv renames Omnid.Privsep;
   package Rpc renames Omnid.Rpc;
   package Ub renames Omnid.Unbound;
   package Sys renames Omnid.Sys;

   LF : constant Character := ASCII.LF;
   Failures : Natural := 0;

   function Contains (Text, Needle : String) return Boolean is
   begin
      if Needle'Length = 0 then
         return True;
      end if;
      if Text'Length < Needle'Length then
         return False;
      end if;
      for I in Text'First .. Text'Last - Needle'Length + 1 loop
         if Text (I .. I + Needle'Length - 1) = Needle then
            return True;
         end if;
      end loop;
      return False;
   end Contains;

   procedure Fail (Detail : String) is
   begin
      Failures := Failures + 1;
      Ada.Text_IO.Put_Line ("FAIL " & Detail);
      Ada.Command_Line.Set_Exit_Status (1);
   end Fail;

   Root : constant String := Ada.Command_Line.Argument (1);

   function H_Test (Path : String) return Ub.Run_R is
   begin
      return
        (Ok => True, Code => 0, Outp => US.Null_Unbounded_String,
         Err => US.Null_Unbounded_String, Rpc => US.Null_Unbounded_String);
   end H_Test;

   function H_Iface (Ifn : String) return Ub.Iface_R is
   begin
      return
        (Ok => False, Addrs => Cfg.Str_Vector.Empty_Vector,
         Err => US.To_Unbounded_String ("not used by native mode"));
   end H_Iface;

   function Read (Path : String) return String is
   begin
      return US.To_String (Sys.Read_File_Or_Default (Path));
   end Read;

   function H_Running return Ub.Bool_R is
   begin
      return
        (Ok => True, Value => False, Err => US.Null_Unbounded_String);
   end H_Running;

   function H_Run return Ub.Run_R is
   begin
      return
        (Ok => True, Code => 0, Outp => US.Null_Unbounded_String,
         Err => US.Null_Unbounded_String, Rpc => US.Null_Unbounded_String);
   end H_Run;

   function H_Publish (Name : String) return Ub.Run_R is
      W : constant Sys.Op_Status := Sys.Atomic_Write
        (Root & "/published/unbound-file-" & Name,
         Read (Root & "/unbound-file-" & Name), 8#644#);
   begin
      if not W.Ok then
         return
           (Ok => False, Code => 1, Outp => US.Null_Unbounded_String,
            Err => W.Err, Rpc => W.Err);
      end if;
      return H_Run;
   end H_Publish;

   function H_Delete (Name : String) return Ub.Run_R is
      Path : constant String := Root & "/published/unbound-file-" & Name;
   begin
      if Ada.Directories.Exists (Path) then
         Ada.Directories.Delete_File (Path);
      end if;
      return H_Run;
   end H_Delete;

   Input : constant String :=
     "[unbound]" & LF
     & "enabled = false" & LF
     & "mode = ""native""" & LF
     & "config = '''" & LF
     & "server:" & LF
     & "    interface: 127.0.0.1" & LF
     & "auth-zone:" & LF
     & "    name: ""edge.lan.""" & LF
     & "    zonefile: ""{{file:edge-zone}}""" & LF
     & "'''" & LF
     & "[unbound.files]" & LF
     & "edge-zone = '''" & LF
     & "$TTL 60" & LF
     & "@ IN SOA ns.edge.lan. hostmaster.edge.lan. 1 3600 600 86400 60" & LF
     & "printer IN A 10.10.0.50" & LF
     & "'''" & LF
     & "empty-zone = """"" & LF;

   No_File_Input : constant String :=
     "[unbound]" & LF
     & "enabled = false" & LF
     & "mode = 'native'" & LF
     & "config = '''" & LF
     & "server:" & LF
     & "    interface: 127.0.0.1" & LF
     & "'''" & LF;

begin
   declare
      P : constant Omnid.Toml.Parse_Result_T := Omnid.Toml.Parse (Input);
   begin
      if not P.Ok then
         Fail ("external file parse: " & US.To_String (P.Err));
         return;
      end if;
      declare
         V : constant Cfg.Check_Result_T := Cfg.Check (P.Conf);
      begin
         if not V.Ok then
            Fail ("external file model check: " & US.To_String (V.Err));
            return;
         end if;
      end;
      declare
         G : constant Ub.Str_Result := Ub.Generate (P.Conf);
      begin
         if not G.Ok then
            Fail ("external file generation: " & US.To_String (G.Err));
            return;
         end if;
         declare
            Text : constant String := US.To_String (G.Err);
         begin
            if not Contains
              (Text, "zonefile: ""/var/unbound/etc/unbound-file-edge-zone""")
            then
               Fail ("external file placeholder did not become its runtime path");
               return;
            end if;
            if Contains (Text, "{{file:") or else Contains (Text, "$TTL") then
               Fail ("external file content leaked into the primary artifact");
               return;
            end if;
         end;
      end;
      declare
         V : constant Ub.Str_Result :=
           Ub.Validate (P.Conf, Root, H_Test'Access, H_Iface'Access);
      begin
         if not V.Ok then
            Fail ("external file staged validation: " & US.To_String (V.Err));
            return;
         end if;
      end;
      if not Contains
        (Read (Root & "/unbound-validate.conf"),
         "zonefile: """ & Root & "/unbound-file-edge-zone""")
      then
         Fail ("validation did not use the staged file path");
         return;
      end if;
      if not Contains (Read (Root & "/unbound-file-edge-zone"), "$TTL 60") then
         Fail ("validation did not stage the candidate file content");
         return;
      end if;
      declare
         Q : constant Omnid.Toml.Parse_Result_T :=
           Omnid.Toml.Parse (Omnid.Toml.Render (P.Conf));
         Want : constant Ub.Str_Result := Ub.Generate (P.Conf);
         Got  : constant Ub.Str_Result := Ub.Generate (Q.Conf);
      begin
         if not Q.Ok then
            Fail ("external file canonical reparse");
            return;
         end if;
         if not Got.Ok
           or else US.To_String (Got.Err) /= US.To_String (Want.Err)
         then
            Fail ("external file changed during canonical round-trip");
            return;
         end if;
      end;
      declare
         Old_Config : Cfg.Config_T := P.Conf;
         A : constant Ub.Str_Result := Ub.Apply_With_Files
           (P.Conf, Old_Config, Root & "/unbound-artifact.conf",
            Root & "/published", H_Running'Access, H_Run'Access,
            H_Run'Access, H_Publish'Access, H_Delete'Access);
      begin
         if not A.Ok then
            Fail ("external file apply: " & US.To_String (A.Err));
            return;
         end if;
         if not Contains
           (Read (Root & "/published/unbound-file-edge-zone"), "$TTL 60")
         then
            Fail ("apply did not publish the external file");
            return;
         end if;
         if not Ada.Directories.Exists
           (Root & "/published/unbound-file-empty-zone")
         then
            Fail ("apply did not create a declared empty external file");
            return;
         end if;
         declare
            V : constant Ub.Str_Result := Ub.Verify_Files
              (P.Conf, Root & "/unbound-artifact.conf", Root & "/published",
               H_Running'Access);
            D : constant String := Ub.Drift_Files
              (P.Conf, Old_Config, Root & "/unbound-artifact.conf",
               Root & "/published", H_Running'Access);
            S : constant String := Ub.State_Line_Resources
              (P.Conf, Root & "/unbound-artifact.conf", Root & "/published",
               H_Running'Access);
         begin
            if not V.Ok then
               Fail ("post-apply verify: " & US.To_String (V.Err));
               return;
            end if;
            if D /= "[]" then
               Fail ("post-apply drift was not empty: " & D);
               return;
            end if;
            if not Contains (S, ",file:edge-zone:") then
               Fail ("state line omitted the external file hash");
               return;
            end if;
         end;
         declare
            W : constant Sys.Op_Status := Sys.Atomic_Write
              (Root & "/published/unbound-file-edge-zone", "broken", 8#644#);
         begin
            if not W.Ok then
               Fail ("could not inject published-file drift");
               return;
            end if;
         end;
         declare
            V : constant Ub.Str_Result := Ub.Verify_Files
              (P.Conf, Root & "/unbound-artifact.conf", Root & "/published",
               H_Running'Access);
            D : constant String := Ub.Drift_Files
              (P.Conf, Old_Config, Root & "/unbound-artifact.conf",
               Root & "/published", H_Running'Access);
         begin
            if V.Ok then
               Fail ("verify accepted corrupted published content");
               return;
            end if;
            if not Contains (D, "unbound-file-edge-zone") then
               Fail ("drift omitted corrupted published content");
               return;
            end if;
         end;
         declare
            R : constant Ub.Str_Result := Ub.Apply_With_Files
              (P.Conf, Old_Config, Root & "/unbound-artifact.conf",
               Root & "/published", H_Running'Access, H_Run'Access,
               H_Run'Access, H_Publish'Access, H_Delete'Access);
            D : constant String := Ub.Drift_Files
              (P.Conf, Old_Config, Root & "/unbound-artifact.conf",
               Root & "/published", H_Running'Access);
         begin
            if not R.Ok or else D /= "[]" then
               Fail ("apply did not repair published-file drift");
               return;
            end if;
         end;
         declare
            N : constant Omnid.Toml.Parse_Result_T :=
              Omnid.Toml.Parse (No_File_Input);
         begin
            if not N.Ok then
               Fail ("no-file fixture parse failed");
               return;
            end if;
            declare
               R : constant Ub.Str_Result := Ub.Apply_With_Files
                 (N.Conf, Old_Config, Root & "/unbound-artifact.conf",
                  Root & "/published", H_Running'Access, H_Run'Access,
                  H_Run'Access, H_Publish'Access, H_Delete'Access);
               D : constant String := Ub.Drift_Files
                 (N.Conf, Old_Config, Root & "/unbound-artifact.conf",
                  Root & "/published", H_Running'Access);
            begin
               if not R.Ok then
                  Fail ("stale-file removal: " & US.To_String (R.Err));
                  return;
               end if;
               if Ada.Directories.Exists
                 (Root & "/published/unbound-file-edge-zone")
                 or else Ada.Directories.Exists
                   (Root & "/unbound-file-edge-zone")
                 or else Ada.Directories.Exists
                   (Root & "/published/unbound-file-empty-zone")
                 or else Ada.Directories.Exists
                   (Root & "/unbound-file-empty-zone")
               then
                  Fail ("stale external files were not deleted");
                  return;
               end if;
               if D /= "[]" then
                  Fail ("stale-file removal left drift: " & D);
                  return;
               end if;
            end;
         end;
      end;
   end;
   declare
      Pub : constant Priv.Req_T :=
        (Kind => Priv.Rq_UnboundFilePublish,
         Name => US.To_Unbounded_String ("edge-zone"), others => <>);
      Del : constant Priv.Req_T :=
        (Kind => Priv.Rq_UnboundFileDelete,
         Name => US.To_Unbounded_String ("edge-zone"), others => <>);
      Bad : Priv.Req_T := Pub;
      Pub_Round : constant Rpc.Req_Result :=
        Rpc.Decode_Req (Rpc.Encode_Req (Pub));
      Del_Round : constant Rpc.Req_Result :=
        Rpc.Decode_Req (Rpc.Encode_Req (Del));
      Missing : constant Rpc.Req_Result :=
        Rpc.Decode_Req ("{""UnboundFilePublish"":{}}");
      use type Priv.Req_Kind;
   begin
      Bad.Name := US.To_Unbounded_String ("../escape");
      if not Priv.Validate (Pub) or else not Priv.Validate (Del) then
         Fail ("privileged validator rejected a valid file operation");
         return;
      end if;
      if Priv.Validate (Bad) then
         Fail ("privileged validator accepted file-name traversal");
         return;
      end if;
      if not Pub_Round.Ok
        or else Pub_Round.Req.Kind /= Priv.Rq_UnboundFilePublish
        or else US.To_String (Pub_Round.Req.Name) /= "edge-zone"
      then
         Fail ("publish RPC round-trip failed");
         return;
      end if;
      if not Del_Round.Ok
        or else Del_Round.Req.Kind /= Priv.Rq_UnboundFileDelete
        or else US.To_String (Del_Round.Req.Name) /= "edge-zone"
      then
         Fail ("delete RPC round-trip failed");
         return;
      end if;
      if Missing.Ok then
         Fail ("RPC decoder accepted a file operation without a name");
         return;
      end if;
   end;
   Ada.Text_IO.Put_Line
     ("PASS unbound external files: render, stage, apply, verify, drift, "
      & "delete, RPC, and path fence");
end Unbound_File_Test;
