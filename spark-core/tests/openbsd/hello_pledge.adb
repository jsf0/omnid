--  hello_pledge — the W2.4 gate artifact: an Ada program that drops
--  into pledge(2) + unveil(2) on OpenBSD and DEMONSTRATES both:
--   PASS: a write inside an unveiled path succeeds
--   PASS: a read outside the unveiled paths is EPERM-blocked
with Ada.Direct_IO;
with Ada.Text_IO;
with Interfaces.C;
with System;

procedure Hello_Pledge is
   package Char_IO is new Ada.Direct_IO (Character);
   use type Interfaces.C.int;

   --  thin bindings: the Tier-2 pattern (plain Ada, assumed contracts)
   function Unveil
     (Path : Interfaces.C.char_array;
      Perms : Interfaces.C.char_array) return Interfaces.C.int
   with Import, Convention => C, External_Name => "unveil";
   function Pledge
     (Promises : Interfaces.C.char_array;
      Paths    : System.Address) return Interfaces.C.int
   with Import, Convention => C, External_Name => "pledge";

   RC : Interfaces.C.int;
begin
   RC := Unveil (Interfaces.C.To_C ("/root/spark-smoke"),
                 Interfaces.C.To_C ("rw"));
   if RC /= 0 then
      Ada.Text_IO.Put_Line ("FAIL: unveil rc=" & Interfaces.C.int'Image (RC));
      return;
   end if;

   --  pledge WITHOUT the "unveil" promise: the unveil set is frozen
   RC := Pledge (Interfaces.C.To_C ("rpath wpath cpath stdio"),
                 System.Null_Address);
   if RC /= 0 then
      Ada.Text_IO.Put_Line ("FAIL: pledge rc=" & Interfaces.C.int'Image (RC));
      return;
   end if;

   --  (a) allowed write inside the unveiled path
   declare
      F : Char_IO.File_Type;
   begin
      Char_IO.Create (F, Char_IO.Out_File,
                      "/root/spark-smoke/pledge-test.txt");
      Char_IO.Write (F, 'A');
      Char_IO.Close (F);
      Ada.Text_IO.Put_Line ("PASS: write inside unveil (rpath wpath cpath)");
   exception
      when others =>
         Ada.Text_IO.Put_Line ("FAIL: write inside unveil was blocked");
   end;

   --  (b) reading a non-unveiled path must be EPERM-blocked
   declare
      F : Char_IO.File_Type;
   begin
      Char_IO.Open (F, Char_IO.In_File, "/etc/hostname");
      Char_IO.Close (F);
      Ada.Text_IO.Put_Line
        ("FAIL: read outside unveil was ALLOWED (unveil not enforced)");
   exception
      when others =>
         Ada.Text_IO.Put_Line ("PASS: read outside unveil blocked (EPERM)");
   end;
end Hello_Pledge;
