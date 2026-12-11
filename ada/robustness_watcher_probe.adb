with Ada.Text_IO;
with Interfaces;
with Omnid.Store;
with Omnid.Sys;
with Omnid.Watcher;

procedure Robustness_Watcher_Probe is
   package St renames Omnid.Store;
   package Sys renames Omnid.Sys;
   use type Interfaces.Unsigned_64;
   Iterations : Natural := 0;
   Stop_Watcher : exception;

   function Drift (S : St.Store_T) return Boolean is
      pragma Unreferenced (S);
   begin
      Iterations := Iterations + 1;
      if Iterations >= 1000 then
         raise Stop_Watcher;
      end if;
      return False;
   end Drift;

   procedure Quarantine (S : St.Store_T) is
      pragma Unreferenced (S);
   begin
      null;
   end Quarantine;

   procedure Audit (S : St.Store_T) is
      pragma Unreferenced (S);
   begin
      null;
   end Audit;

   procedure Emit
     (Sev : Omnid.Watcher.Sev_T; Code, Msg : String)
   is
      pragma Unreferenced (Sev, Code, Msg);
   begin
      null;
   end Emit;

   S : constant St.Store_T := St.At_Root ("/tmp/unused-watcher-fixture");
   T0 : constant Interfaces.Unsigned_64 := Sys.Monotonic_Ms;
begin
   Omnid.Watcher.Watcher_Loop
     (S, Drift'Access, Quarantine'Access, Audit'Access, Emit'Access);
   Ada.Text_IO.Put_Line
     ("watcher-returned iterations=" & Natural'Image (Iterations)
      & " elapsed-ms=" & Interfaces.Unsigned_64'Image
        (Sys.Monotonic_Ms - T0));
exception
   when Stop_Watcher =>
      Ada.Text_IO.Put_Line
        ("watcher-iterations=" & Natural'Image (Iterations)
         & " elapsed-ms=" & Interfaces.Unsigned_64'Image
           (Sys.Monotonic_Ms - T0));
end Robustness_Watcher_Probe;
