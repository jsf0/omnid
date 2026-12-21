with Ada.Text_IO; use Ada.Text_IO;
with Omnid.Boundary.Processes; with Omnid.Boundary.Paths;
procedure Boundary_Effect_Test is
   package B renames Omnid.Boundary.Processes; package F renames Omnid.Boundary.Paths;
   Work : B.Plan (256);
   Stops : B.Offsets := (others => 0);
   Raw : String := "em0descriptionuplink";
   procedure Check (K : B.Action; S : String; Count : B.Arity; Ends : B.Offsets; Good : Boolean) is
   begin
      B.Seal (K, S, Ends, Count, Work);
      if B.Accepted (Work) /= Good then raise Program_Error with B.Action'Image (K); end if;
      if not Good and then (B.Program (Work) /= "" or else B.Count (Work) /= 0 or else B.Arg (Work, 1) /= "") then
         raise Program_Error with "rejection exposed an executable";
      end if;
   end Check;
begin
   Stops (1 .. 3) := (3, 14, Raw'Length);
   Check (B.If_Description, Raw, 3, Stops, True); Raw := (others => 'x');
   if B.Arg (Work, 3) /= "uplink" or else B.Program (Work) /= "/sbin/ifconfig" then raise Program_Error; end if;
   Check (B.If_Up, "em0down", 2, (1 => 3, 2 => 7, others => 0), False);
   Check (B.If_Up, "em0up", 2, (1 => 3, 2 => 5, others => 0), True);
   Check (B.Wg_Port, "setwg0listen-port65536", 4, (3,6,17,22,others => 0), False);
   Check (B.Route_Add, "-nadd-host192.0.2.1192.0.2.2", 5, (2,5,10,19,28,others => 0), True);
   Check (B.Bgp_Test, "-n-f/var/omnid/staged", 3, (2,4,21,others => 0), False);
   Check (B.Bgp_Start, "unused", 0, (others => 0), False);
   Check (B.Bgp_Start, "", 0, (others => 0), True);
   Check (B.If_Up, "em0up", 2, (1 => 4, 2 => 3, others => 0), False);
   Check (B.Chown_Tree, "-R_omnid:_omnid/var/omnid/etc/omnid", 4, (2, 15, 25, 35, others => 0), True);
   Check (B.Chown_Tree, "-R_omnid:_omnid/var/other/etc/omnid", 4, (2, 15, 25, 35, others => 0), False);
   Check (B.Chown_Iked, "root:wheel/var/omnid/artifacts/iked.conf", 2, (10, 40, others => 0), True);
   Check (B.Chown_Gnmi, "root:wheel/var/omnid/gnmi-token", 2, (10, 31, others => 0), True);
   if B.Program (Work) /= "/usr/sbin/chown" then raise Program_Error with "chown executable"; end if;
   Check (B.History_Prune, "--history/var/omnid/history--archive/root/history-archive--committed/var/omnid/committed.conf--lock/var/omnid/lock--owner_omnid:_omnid--keep20--recovery/var/omnid-priv/history-retention.json", 14,
     (9, 27, 36, 57, 68, 93, 99, 114, 121, 134, 140, 142, 152, 190, others => 0), True);
   Check (B.History_Prune, "--history/var/omnid/history--archive/root/history-archive--committed/var/omnid/committed.conf--lock/var/omnid/lock--owner_omnid:_omnid--keep20--recovery/var/omnid-priv/history-retention.json--check", 15,
     (9, 27, 36, 57, 68, 93, 99, 114, 121, 134, 140, 142, 152, 190, 197, others => 0), True);
   Check (B.History_Restore, "--history/var/omnid/history--archive/root/history-archive--lock/var/omnid/lock--owner_omnid:_omnid--replaced/root/replaced-history--recovery/var/omnid-priv/history-retention.json--restore", 13,
     (9, 27, 36, 57, 63, 78, 85, 98, 108, 130, 140, 178, 187, others => 0), True);
   Check (B.History_Prune, "--history/var/omnid/history--archive/root/../history-archive--committed/var/omnid/committed.conf--lock/var/omnid/lock--owner_omnid:_omnid--keep20--recovery/var/omnid-priv/history-retention.json", 14,
     (9, 27, 36, 60, 71, 96, 102, 117, 124, 137, 143, 145, 155, 193, others => 0), False);
   Check (B.History_Prune, "", 0, (others => 0), False);
   declare A : constant F.Admission := F.Admit (F.Managed_File, "/var/omnid/test.conf"); begin
      if not F.Accepted (A) or else F.Bytes (A) /= "/var/omnid/test.conf" or else
        F.Accepted (F.Admit (F.Managed_File, "/etc/other")) or else F.Accepted (F.Admit (F.Knob, "net..test")) then
         raise Program_Error with "file/knob admission"; end if;
   end;
   Put_Line ("PASS exact process/role grammar, independent owned argv and file admissions");
end Boundary_Effect_Test;
