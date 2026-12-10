with Ada.Command_Line;
with Ada.Text_IO;
with Omnid.Sha256;
with Omnid.Sys;

procedure Security_Sha_Test is
   package Sys renames Omnid.Sys;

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

   Big  : String (1 .. Sys.Max_Hash_Input) := (others => 'a');
   Over : String (1 .. Sys.Max_Hash_Input + 1) := (others => 'a');

   task type Worker_T is
      entry Start;
   end Worker_T;

   task body Worker_T is
   begin
      accept Start do
         null;
      end Start;
      declare
         A : constant Sys.Hash_Result := Sys.Sha256_Hex ("abc");
      begin
         Check
           (A.Ok
            and then A.Hex =
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "sha-tasked-abc-known-vector");
      end;
      declare
         Bad : Natural := 0;
      begin
         for Len in 0 .. 129 loop
            declare
               S : String (1 .. Len) := (others => 'a');
               A : constant Sys.Hash_Result := Sys.Sha256_Hex (S);
               Expected : constant String := Omnid.Sha256.Sha256_Hex (S);
            begin
               if not A.Ok or else A.Hex /= Expected then
                  Bad := Bad + 1;
                  Ada.Text_IO.Put_Line
                    ("FAIL sha-padding-boundary length" & Integer'Image (Len));
               end if;
            end;
         end loop;
         Check (Bad = 0, "sha-padding-and-full-block-lengths-0-through-129");
      end;
      declare
         B : constant Sys.Hash_Result := Sys.Sha256_Hex (Big);
      begin
         Check
           (B.Ok
            and then B.Hex =
              "9bc1b2a288b26af7257a36277ae3816a7d4f16e89c1e7e77d0a5c48bad62b360",
            "sha-tasked-one-mib-no-stack-exhaustion");
      end;
      declare
         O : constant Sys.Hash_Result := Sys.Sha256_Hex (Over);
      begin
         Check (not O.Ok, "sha-tasked-over-limit-rejected-without-copy");
      end;
      if Failures > 0 then
         Ada.Command_Line.Set_Exit_Status (1);
      end if;
   end Worker_T;

   Worker : Worker_T;
begin
   Worker.Start;
end Security_Sha_Test;
