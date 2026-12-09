with Ada.Command_Line;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Omnid;
with Omnid.Toml;

procedure Security_Toml_Test is
   package US renames Ada.Strings.Unbounded;
   use type US.Unbounded_String;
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

   function Nested (Depth : Natural; Close : Boolean) return String is
      S : US.Unbounded_String := US.To_Unbounded_String ("x = ");
   begin
      for I in 1 .. Depth loop
         US.Append (S, "[");
      end loop;
      US.Append (S, "0");
      if Close then
         for I in 1 .. Depth loop
            US.Append (S, "]");
         end loop;
      end if;
      US.Append (S, ASCII.LF);
      return US.To_String (S);
   end Nested;

   procedure Depth_Case
     (Depth : Natural; Close : Boolean; Want_Ok : Boolean; Name : String)
   is
      R : constant Omnid.Toml.Parse_Result_T :=
        Omnid.Toml.Parse (Nested (Depth, Close));
   begin
      Check (R.Ok = Want_Ok, Name);
   end Depth_Case;

   Mode : constant String := Ada.Command_Line.Argument (1);
begin
   if Mode = "depth" then
      Depth_Case (64, True, True, "toml-depth-64-accepted");
      Depth_Case (65, True, False, "toml-depth-65-rejected");
   elsif Mode = "deep" then
      Depth_Case (5000, True, False, "toml-deep-hostile-rejected-safely");
      Depth_Case (5000, False, False, "toml-deep-malformed-rejected-safely");
   elsif Mode = "valid-loop" or else Mode = "malformed-loop" then
      declare
         Count : constant Positive := Positive'Value (Ada.Command_Line.Argument (2));
         Text : constant String := Nested (32, Mode = "valid-loop");
         Bad : Natural := 0;
      begin
         for I in 1 .. Count loop
            declare
               R : constant Omnid.Toml.Parse_Result_T := Omnid.Toml.Parse (Text);
            begin
               if R.Ok /= (Mode = "valid-loop") then
                  Bad := Bad + 1;
               end if;
            end;
         end loop;
         Check (Bad = 0, Mode & "-all-results");
      end;
   elsif Mode = "error-race" then
      declare
         A_Text : constant String := "x = [";
         B_Text : constant String := "y = @";
         A_Base : constant Omnid.Toml.Parse_Result_T := Omnid.Toml.Parse (A_Text);
         B_Base : constant Omnid.Toml.Parse_Result_T := Omnid.Toml.Parse (B_Text);
         Workers : constant Positive := 4;
         Per_Worker : constant Positive := 10000;

         protected Monitor is
            procedure Finish (Bad : Natural);
            entry Wait_All;
            function Failure_Count return Natural;
         private
            Done : Natural := 0;
            Bad_Results : Natural := 0;
         end Monitor;

         protected body Monitor is
            procedure Finish (Bad : Natural) is
            begin
               Done := Done + 1;
               Bad_Results := Bad_Results + Bad;
            end Finish;
            entry Wait_All when Done = Workers is
            begin
               null;
            end Wait_All;
            function Failure_Count return Natural is (Bad_Results);
         end Monitor;

         task type Worker (Id : Positive);
         task body Worker is
            Bad : Natural := 0;
         begin
            for I in 1 .. Per_Worker loop
               declare
                  R : constant Omnid.Toml.Parse_Result_T :=
                    Omnid.Toml.Parse ((if Id mod 2 = 1 then A_Text else B_Text));
               begin
                  if R.Ok then
                     Bad := Bad + 1;
                  elsif Id mod 2 = 1 then
                     if A_Base.Ok or else R.Err /= A_Base.Err then
                        Bad := Bad + 1;
                     end if;
                  elsif B_Base.Ok or else R.Err /= B_Base.Err then
                     Bad := Bad + 1;
                  end if;
               end;
            end loop;
            Monitor.Finish (Bad);
         end Worker;

         W1 : Worker (1); W2 : Worker (2); W3 : Worker (3); W4 : Worker (4);
      begin
         Check (not A_Base.Ok and then not B_Base.Ok, "toml-error-baselines-invalid");
         Monitor.Wait_All;
         Check (Monitor.Failure_Count = 0, "toml-concurrent-errors-match-baseline");
      end;
   else
      Check (False, "known-mode");
   end if;
   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Security_Toml_Test;
