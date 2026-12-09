with Ada.Command_Line;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces.C;
with Omnid;
with Omnid.Csys;
with Omnid.Sys;

procedure Security_Privfile_Test is
   package US renames Ada.Strings.Unbounded;
   use type Omnid.Sys.Read_Kind;
   use type Interfaces.C.unsigned;
   use type Interfaces.C.int;
   Failures : Natural := 0;

   procedure Check (Condition : Boolean; Name : String) is
   begin
      if Condition then
         Ada.Text_IO.Put_Line ("PASS " & Name);
      else
         Ada.Text_IO.Put_Line ("FAIL " & Name);
         Failures := Failures + 1;
      end if;
   end Check;

   Base : constant String := Ada.Command_Line.Argument (1);
   Stage_Dir : constant String := Ada.Command_Line.Argument (2);

   procedure Expect_Read
     (Leaf : String; Root_Secret : Boolean; Want_Ok : Boolean; Name : String)
   is
      R : constant Omnid.Sys.Read_Result :=
        Omnid.Sys.Read_Privileged_Capped
          (Base & "/" & Leaf, 64, Root_Secret);
   begin
      Check ((R.Kind = Omnid.Sys.Read_Ok) = Want_Ok, Name);
   end Expect_Read;

begin
   Expect_Read ("good", False, True, "priv-read-regular");
   Expect_Read ("fifo", False, False, "priv-read-fifo-rejected");
   Expect_Read ("symlink", False, False, "priv-read-symlink-rejected");
   Expect_Read ("linkdir/good", False, False, "priv-read-parent-symlink-rejected");
   Expect_Read ("hardlink", False, False, "priv-read-hardlink-rejected");
   Expect_Read ("overcap", False, False, "priv-read-overcap-rejected");
   Expect_Read ("secret-good", True, True, "priv-read-root-secret-good");
   Expect_Read ("secret-mode", True, False, "priv-read-root-secret-mode-rejected");
   Expect_Read ("secret-child", True, False, "priv-read-root-secret-owner-rejected");

   declare
      S : constant Omnid.Sys.Stage_Result :=
        Omnid.Sys.Stage_Privileged_At
          (Base & "/good", Stage_Dir, "staged.conf", 64);
   begin
      Check (S.Ok, "priv-stage-regular");
      if S.Ok then
         declare
            R : constant Omnid.Sys.Read_Result :=
              Omnid.Sys.Read_Privileged_Capped
                (Omnid.Sys.US.To_String (S.Path), 64, False);
            St : Omnid.Csys.Stat_T;
         begin
            Check (R.Kind = Omnid.Sys.Read_Ok
              and then Omnid.Sys.US.To_String (R.Content)
                = ("good-content" & ASCII.LF),
              "priv-stage-content");
            Check (Omnid.Csys.C_Lstat
              (Interfaces.C.To_C (Omnid.Sys.US.To_String (S.Path)), St) = 0
              and then St.Nlink = 1
              and then (St.Mode and 8#1777#) = 8#600#,
              "priv-stage-single-link-0600");
         end;
      end if;
   end;
   declare
      S : constant Omnid.Sys.Stage_Result :=
        Omnid.Sys.Stage_Privileged_At
          (Base & "/symlink", Stage_Dir, "bad.conf", 64);
   begin
      Check (not S.Ok, "priv-stage-symlink-rejected");
   end;

   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Security_Privfile_Test;
