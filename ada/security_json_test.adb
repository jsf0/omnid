with Ada.Command_Line;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Omnid;
with Omnid.Jsonx;
with Omnid.Privsep;
with Omnid.Rpc;

procedure Security_Json_Test is
   package US renames Ada.Strings.Unbounded;
   package Jx renames Omnid.Jsonx;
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

   function Nested (Depth : Natural) return String is
      S : US.Unbounded_String;
   begin
      for I in 1 .. Depth loop
         US.Append (S, "[");
      end loop;
      US.Append (S, "0");
      for I in 1 .. Depth loop
         US.Append (S, "]");
      end loop;
      return US.To_String (S);
   end Nested;

   function Wide (Count : Natural) return String is
      S : US.Unbounded_String := US.To_Unbounded_String ("[");
   begin
      for I in 1 .. Count loop
         if I > 1 then
            US.Append (S, ",");
         end if;
         US.Append (S, "0");
      end loop;
      US.Append (S, "]");
      return US.To_String (S);
   end Wide;

   procedure Depth_Case (Depth : Natural; Want_Ok : Boolean; Name : String) is
      R : constant Jx.Parse_Result := Jx.Parse_Ok (Nested (Depth));
   begin
      Check (R.Ok = Want_Ok, Name);
      if R.Ok then
         declare
            V : Jx.Json_Value := R.Value;
         begin
            Jx.Free_Json (V);
         end;
      end if;
   end Depth_Case;

   Mode : constant String := Ada.Command_Line.Argument (1);
begin
   if Mode = "depth" then
      Depth_Case (64, True, "json-depth-64-accepted");
      Depth_Case (65, False, "json-depth-65-rejected");
   elsif Mode = "deep" then
      Depth_Case (5000, False, "json-deep-hostile-rejected-safely");
   elsif Mode = "duplicates" then
      declare
         R : constant Jx.Parse_Result :=
           Jx.Parse_Ok ("{""a"":1,""a"":2}");
      begin
         Check (not R.Ok, "json-duplicate-key-rejected");
         if R.Ok then
            declare
               V : Jx.Json_Value := R.Value;
            begin
               Jx.Free_Json (V);
            end;
         end if;
      end;
   elsif Mode = "valid-loop" or else Mode = "malformed-loop" then
      declare
         Count : constant Positive := Positive'Value (Ada.Command_Line.Argument (2));
         Base : constant String := Wide (100);
         Text : constant String :=
           (if Mode = "valid-loop" then Base else Base & " trailing");
         Bad : Natural := 0;
      begin
         for I in 1 .. Count loop
            declare
               R : constant Jx.Parse_Result := Jx.Parse_Ok (Text);
            begin
               if Mode = "valid-loop" then
                  if not R.Ok then
                     Bad := Bad + 1;
                  else
                     declare
                        V : Jx.Json_Value := R.Value;
                     begin
                        Jx.Free_Json (V);
                     end;
                  end if;
               elsif R.Ok then
                  Bad := Bad + 1;
               end if;
            end;
         end loop;
         Check (Bad = 0, Mode & "-all-results");
      end;
   elsif Mode = "wide" then
      declare
         R : constant Jx.Parse_Result := Jx.Parse_Ok (Wide (10_000));
      begin
         Check (R.Ok, "json-wide-10000-accepted");
         if R.Ok then
            declare
               V : Jx.Json_Value := R.Value;
            begin
               Jx.Free_Json (V);
            end;
         end if;
      end;
   elsif Mode = "rpc-loop" or else Mode = "rpc-ping-loop" then
      declare
         Count : constant Positive := Positive'Value (Ada.Command_Line.Argument (2));
         R : Omnid.Privsep.Req_T;
         Bad : Natural := 0;
      begin
         R.Kind := Omnid.Privsep.Rq_Ping;
         if Mode = "rpc-loop" then
            R.Iface := US.To_Unbounded_String ("wg0");
            R.Peer := US.To_Unbounded_String ("peer");
            for I in 1 .. 100 loop
               R.Aips.Append ("10.0.0.0/32");
               R.Ifaces.Append ("vlan0");
            end loop;
         end if;
         for I in 1 .. Count loop
            if Mode = "rpc-loop" then
               R.Kind :=
                 (if I mod 2 = 0
                  then Omnid.Privsep.Rq_WgSetPeer
                  else Omnid.Privsep.Rq_DhcpdStart);
            end if;
            declare
               Wire : constant String := Omnid.Rpc.Encode_Req (R);
            begin
               if Wire'Length = 0 then
                  Bad := Bad + 1;
               end if;
            end;
         end loop;
         Check (Bad = 0, Mode & "-all-results");
      end;
   else
      Check (False, "known-mode");
   end if;
   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Security_Json_Test;
