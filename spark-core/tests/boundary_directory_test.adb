with Omnid.Boundary.Directory_Entries;
with Ada.Text_IO;
procedure Boundary_Directory_Test is
   package DE renames Omnid.Boundary.Directory_Entries;
   use type DE.Decision;
   Long_Name : constant String (1 .. 48) := (others => 'a');
   Long_Temp : constant String := Long_Name & ".tmpnew-12-0";
   Link_Temp : constant String := "link.tmpnew-12-1";
   procedure Require (Ok : Boolean; Message : String) is
   begin if not Ok then raise Program_Error with Message; end if; end Require;
begin
   Require (DE.Temp_Name (Long_Temp), "long temporary name");
   Require (DE.Temp_Name (Link_Temp), "temporary cleanup link name");
   Require (not DE.Temp_Name ("a.tmpnew-12"), "single suffix is not a completed temporary name");
   Require (not DE.Temp_Name ("a.tmpnew-12-0-x"), "non-decimal suffix");
   Require (DE.Classify (DE.Temporary_Cleanup, Long_Temp, DE.Regular) = DE.Delete_Regular,
            "long regular temporary cleanup");
   Require (DE.Classify (DE.Temporary_Cleanup, Link_Temp, DE.Symlink) = DE.Delete_Link,
            "temporary symlink cleanup");
   Require (DE.Classify (DE.Temporary_Cleanup, "keep", DE.Regular) = DE.Ignore,
            "unrelated cleanup file");
   Require (DE.Classify (DE.Secret_Listing, "unknown", DE.Regular) = DE.Include,
            "ordinary secret name");
   Require (DE.Classify (DE.Secret_Listing, Long_Name, DE.Regular) = DE.Include,
            "maximum-length secret name");
   Require (DE.Classify (DE.Secret_Listing, "bad name", DE.Regular) = DE.Refuse,
            "space in secret name");
   Require (DE.Classify (DE.Secret_Listing, Long_Temp, DE.Regular) = DE.Ignore,
            "temporary secret file");
   Require (DE.Classify (DE.Secret_Listing, "one", DE.Symlink) = DE.Refuse,
            "secret symlink");
   Require (DE.Classify (DE.Wal_Recovery, "t0123456789ab.json", DE.Regular) = DE.Include,
            "WAL name");
   Require (DE.Classify (DE.Wal_Recovery, "anything.json", DE.Regular) = DE.Refuse,
            "invalid WAL name");
   Require (DE.Sweep_Name ("wg-key-", "wg-key-12"), "WireGuard sweep name");
   Ada.Text_IO.Put_Line ("PASS directory-entry grammar, temporary cleanup and invalid-name refusal");
end Boundary_Directory_Test;
