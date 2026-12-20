with Ada.Command_Line; with Ada.Directories; with Ada.Text_IO; with Ada.Strings.Unbounded;
with Ada.Containers;
with Interfaces; with Interfaces.C;
with Omnid.Sys; with Omnid.Csys; with Omnid.Boundary.Directory_Entries;
procedure Boundary_Managed_Files_Test is
   package US renames Ada.Strings.Unbounded; package IC renames Interfaces.C;
   package Sys renames Omnid.Sys; package Csys renames Omnid.Csys;
   use type IC.int; use type IC.long; use type US.Unbounded_String; use type Ada.Containers.Count_Type;
   use type Csys.Open_Flags_T;
   Root : constant String := Ada.Command_Line.Argument (1);
   Long_Name : constant String (1 .. 48) := (others => 'a');
   Outside : constant String := Root & "/outside/owned";
   procedure Require (Ok : Boolean; Message : String) is
   begin if not Ok then raise Program_Error with Message; end if; end Require;
   function Content (Path : String) return String is
     (US.To_String (Sys.Read_Regfile_Capped (Path, Sys.Config_Read_Cap).Content));
   procedure Remove (Path : String) is
   begin if Csys.C_Unlink_Rc (IC.To_C (Path)) /= 0 then null; end if; end Remove;
begin
   Require (Ada.Directories.Exists (Root), "private fixture root must be supplied");
   Ada.Directories.Create_Path (Root & "/safe"); Ada.Directories.Create_Path (Root & "/outside");
   Require (Sys.Atomic_Write (Root & "/safe/one", "first", 8#600#).Ok, "initial anchored write");
   Require (Sys.Atomic_Write (Root & "/safe/one", "second", 8#600#).Ok, "atomic replacement");
   Require (Content (Root & "/safe/one") = "second", "replacement bytes");
   Require (Sys.Atomic_Write (Root & "/safe/" & Long_Name, "secret", 8#600#).Ok, "long secret temp name");
   declare L : constant Sys.Directory_Result := Sys.List_Managed (Root & "/safe", Omnid.Boundary.Directory_Entries.Secret_Listing); begin
      Require (L.Ok and then L.Entries.Length = 2 and then L.Entries.Contains (Long_Name), "validated secret listing");
   end;
   Require (Sys.Atomic_Write (Outside, "outside-original", 8#600#).Ok, "outside fixture");
   declare Fd : constant IC.int := Sys.Open_Watched_File (Root & "/safe/one"); begin
      Require (Fd >= 0, "regular watched file"); Csys.C_Close (Fd);
   end;
   Require (Csys.C_Symlink (IC.To_C (Outside), IC.To_C (Root & "/safe/watch-link")) = 0, "plant watched-file symlink");
   Require (Sys.Open_Watched_File (Root & "/safe/watch-link") < 0, "watched-file symlink followed");
   Remove (Root & "/safe/watch-link");
   Csys.C_Mkfifo (IC.To_C (Root & "/safe/watch-fifo"), 8#600#);
   Require (Sys.Open_Watched_File (Root & "/safe/watch-fifo") < 0, "watched-file FIFO accepted");
   Remove (Root & "/safe/watch-fifo");
   Require (Csys.C_Symlink (IC.To_C (Outside), IC.To_C (Root & "/safe/bad")) = 0, "plant entry symlink");
   Require (not Sys.List_Managed (Root & "/safe", Omnid.Boundary.Directory_Entries.Secret_Listing).Ok, "entry symlink listed");
   Remove (Root & "/safe/bad");
   Csys.C_Mkfifo (IC.To_C (Root & "/safe/fifo"), 8#600#);
   Require (not Sys.List_Managed (Root & "/safe", Omnid.Boundary.Directory_Entries.Secret_Listing).Ok, "FIFO listed");
   Remove (Root & "/safe/fifo");
   Require (Sys.Atomic_Write (Root & "/safe/bad name", "x", 8#600#).Ok, "invalid secret-name fixture");
   Require (not Sys.List_Managed (Root & "/safe", Omnid.Boundary.Directory_Entries.Secret_Listing).Ok, "invalid secret name listed");
   Remove (Root & "/safe/bad name");
   Require (Csys.C_Symlink (IC.To_C (Root & "/outside"), IC.To_C (Root & "/linked")) = 0, "plant parent symlink");
   Require (not Sys.Atomic_Write (Root & "/linked/target", "must not land", 8#600#).Ok, "parent symlink write");
   Require (not Sys.Unlink_Durable (Root & "/linked/owned").Ok, "parent symlink unlink");
   Require (Content (Outside) = "outside-original" and then not Ada.Directories.Exists (Root & "/outside/target"), "outside mutation");
   Require (Sys.Ensure_Managed_Directory (Root & "/new/log"), "anchored directory creation");
   Require (Sys.Append_Managed (Root & "/new/log/events.jsonl", "one" & ASCII.LF).Ok, "first log append");
   Require (Sys.Append_Managed (Root & "/new/log/events.jsonl", "two" & ASCII.LF).Ok, "second log append");
   Require (Content (Root & "/new/log/events.jsonl") = "one" & ASCII.LF & "two" & ASCII.LF, "append bytes");
   Require (Sys.Rename_Managed (Root & "/new/log/events.jsonl", Root & "/new/log/events.jsonl.1").Ok, "anchored rotation");
   Require (Sys.Managed_Size (Root & "/new/log/events.jsonl.1") = IC.long'Value("8"), "managed size");
   Ada.Directories.Create_Path (Root & "/wal");
   Require (Sys.Atomic_Write (Root & "/wal/t0123456789ab.json", "{}", 8#600#).Ok, "valid WAL");
   Require (Sys.Atomic_Write (Root & "/wal/anything.json", "{}", 8#600#).Ok, "invalid WAL fixture");
   Require (not Sys.List_Managed (Root & "/wal", Omnid.Boundary.Directory_Entries.Wal_Recovery).Ok, "invalid WAL accepted");
   Remove (Root & "/wal/anything.json");
   Ada.Directories.Create_Path (Root & "/temporary");
   declare
      Fd : IC.int := Csys.C_Open (IC.To_C (Root & "/temporary/" & Long_Name & ".tmpnew-12-0"), Csys.O_Wronly or Csys.O_Creat or Csys.O_Excl, 8#600#);
   begin Require (Fd >= 0, "create long temporary fixture"); Csys.C_Close (Fd); end;
   Require (Csys.C_Symlink (IC.To_C (Outside), IC.To_C (Root & "/temporary/link.tmpnew-12-1")) = 0, "plant cleanup link");
   Require (Sys.Atomic_Write (Root & "/temporary/keep", "keep", 8#600#).Ok, "unrelated file");
   Require (Sys.Cleanup_Managed (Root & "/temporary").Ok, "anchored cleanup");
   Require (not Ada.Directories.Exists (Root & "/temporary/link.tmpnew-12-1") and then
            not Ada.Directories.Exists (Root & "/temporary/" & Long_Name & ".tmpnew-12-0") and then
            Ada.Directories.Exists (Root & "/temporary/keep") and then Content (Outside) = "outside-original", "cleanup scope");
   Ada.Text_IO.Put_Line ("PASS anchored managed writes, safe listings, logs, WAL grammar and cleanup");
end Boundary_Managed_Files_Test;