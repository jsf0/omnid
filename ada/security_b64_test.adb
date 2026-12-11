with Ada.Command_Line;
with Ada.Text_IO;
with Omnid.Wgcrypt;

procedure Security_B64_Test is
   package Wg renames Omnid.Wgcrypt;
   Failures : Natural := 0;
   Alice_Priv : constant String :=
     "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
   Alice_Pub : constant String :=
     "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";

   procedure Check (Condition : Boolean; Name : String) is
   begin
      if Condition then
         Ada.Text_IO.Put_Line ("PASS " & Name);
      else
         Ada.Text_IO.Put_Line ("FAIL " & Name);
         Failures := Failures + 1;
      end if;
   end Check;

   Pub : String (1 .. 44);
   N   : Natural;
begin
   Check (Wg.Wg_Public_From_Private (Alice_Priv, Pub)
          and then Pub = Alice_Pub,
          "b64 published public-key control");
   declare
      Raw : String (1 .. 32);
   begin
      Check (Wg.B64_Decode (Alice_Priv, Raw, N) and then N = 32,
             "b64 direct valid decode control");
   end;
   declare
      Small : String (1 .. 31);
   begin
      Check (not Wg.B64_Decode (Alice_Priv, Small, N),
             "b64 direct destination too small rejected");
   end;
   declare
      Input : constant String (1 .. 132) := (others => 'A');
      Raw96 : String (1 .. 96);
      Raw99 : String (1 .. 99);
   begin
      Check (not Wg.B64_Decode (Input, Raw96, N),
             "b64 direct 99 into 96 rejected");
      Check (Wg.B64_Decode (Input, Raw99, N) and then N = 99,
             "b64 direct 99 into 99 accepted");
      Check (not Wg.Wg_Public_From_Private (Input, Pub),
             "b64 public-key 132 rejected without exception");
   end;
   declare
      Input : constant String (1 .. 128) := (others => 'A');
   begin
      Check (not Wg.Wg_Public_From_Private (Input, Pub),
             "b64 public-key 128 rejected without exception");
   end;
   declare
      Input : constant String (1 .. 4096) := (others => 'A');
   begin
      Check (not Wg.Wg_Public_From_Private (Input, Pub),
             "b64 public-key 4096 rejected without exception");
   end;
   declare
      Input : constant String (1 .. 44) := (others => 'A');
   begin
      Check (not Wg.Wg_Public_From_Private (Input, Pub),
             "b64 public-key 44 non-32-byte rejected");
   end;
   declare
      Short_Pub : String (1 .. 43);
   begin
      Check (not Wg.Wg_Public_From_Private (Alice_Priv, Short_Pub),
             "b64 public output destination capacity rejected");
   end;
   declare
      Based_Output : String (2 .. 33);
   begin
      Check (Wg.B64_Decode (Alice_Priv, Based_Output, N) and then N = 32,
             "b64 two-based output accepted");
   end;
   declare
      Based_Pub : String (2 .. 45);
   begin
      Check (Wg.Wg_Public_From_Private (Alice_Priv, Based_Pub)
             and then Based_Pub = Alice_Pub,
             "b64 two-based public output accepted");
   end;
   if Failures = 0 then
      Ada.Text_IO.Put_Line ("SECURITY-B64-GREEN");
   else
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Security_B64_Test;
