--  w4_watcher_test — the W4.4 differential harness (Ada side).
--
--  Usage: w4_watcher_test <fixture-root> <logfile>
--
--  Runs Omnid.Watcher.Watcher_Loop with RECORDING callbacks
--  (the txn/event seams) that append one line per call to the
--  logfile (flush per line — the process is SIGKILLed by the
--  harness driver):
--    w.emit=<CODE>                     (event::emit seam)
--    w.call=<repair|quarantine|audit> t=<unix-ms>   (txn seams)
--  run_watcher.sh post-processes both sides' logs into
--  first/fast/slow gap buckets and diffs them; the touch schedule
--  is identical on both sides.
with Ada.Command_Line;
with Ada.Text_IO;
with Interfaces.C;
with Omnid.Store;
with Omnid.Sys;
with Omnid.Watcher;

procedure W4_Watcher_Test is

   package IC    renames Interfaces.C;
   package St    renames Omnid.Store;
   package Sys   renames Omnid.Sys;
   package W     renames Omnid.Watcher;
   use type W.Sev_T;

   Root : constant String := Ada.Command_Line.Argument (1);
   Logf : constant String := Ada.Command_Line.Argument (2);
   S    : constant St.Store_T := St.At_Root (Root);

   --  recording seams ------------------------------------------------

   procedure Log_Line (Line : String) is
      F : Ada.Text_IO.File_Type;
   begin
      Ada.Text_IO.Open (F, Ada.Text_IO.Append_File, Logf);
      Ada.Text_IO.Put_Line (F, Line);
      Ada.Text_IO.Flush (F);
      Ada.Text_IO.Close (F);
   exception
      when others =>
         begin
            Ada.Text_IO.Create (F, Ada.Text_IO.Out_File, Logf);
            Ada.Text_IO.Put_Line (F, Line);
            Ada.Text_IO.Flush (F);
            Ada.Text_IO.Close (F);
         exception
            when others => null;
         end;
   end Log_Line;

   procedure Rec_Emit (Sev : W.Sev_T; Code : String; Msg : String) is
   begin
      if Sev = W.Warn then
         Log_Line ("w.emit=" & Code & ",warn");
      else
         Log_Line ("w.emit=" & Code & ",info");
      end if;
   end Rec_Emit;

   function Rec_Drift (S : St.Store_T) return Boolean is
      pragma Unreferenced (S);
   begin
      Log_Line ("w.call=repair t="
                & Interfaces.Unsigned_64'Image (Sys.Now_Ms));
      return True;
   end Rec_Drift;

   procedure Rec_Quarantine (S : St.Store_T) is
      pragma Unreferenced (S);
   begin
      Log_Line ("w.call=quarantine t="
                & Interfaces.Unsigned_64'Image (Sys.Now_Ms));
   end Rec_Quarantine;

   procedure Rec_Audit (S : St.Store_T) is
      pragma Unreferenced (S);
   begin
      Log_Line ("w.call=audit t="
                & Interfaces.Unsigned_64'Image (Sys.Now_Ms));
   end Rec_Audit;

begin
   W.Watcher_Loop
     (S,
      Drift      => Rec_Drift'Access,
      Quarantine => Rec_Quarantine'Access,
      Audit      => Rec_Audit'Access,
      Emit       => Rec_Emit'Access);
end W4_Watcher_Test;
