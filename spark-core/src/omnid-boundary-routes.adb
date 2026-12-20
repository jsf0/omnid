with Interfaces;
with Omnid.Boundary.Ifconfig;
package body Omnid.Boundary.Routes with SPARK_Mode is
   use type Interfaces.Unsigned_32;
   function Space (C : Character) return Boolean is (C in ' ' | ASCII.HT | ASCII.CR | ASCII.LF);
   function Prefix_Bits (Addr : Interfaces.Unsigned_32) return Natural is
      Mask : Interfaces.Unsigned_32 := Addr;
      Plen : Natural := 0;
      Zero_Seen : Boolean := False;
   begin
      for I in 1 .. 32 loop
         pragma Loop_Invariant (Plen < I);
         if (Mask and 16#8000_0000#) /= 0 then
            if Zero_Seen then return 33; end if;
            Plen := Plen + 1;
         else Zero_Seen := True; end if;
         Mask := Interfaces.Shift_Left (Mask, 1);
      end loop;
      return Plen;
   end Prefix_Bits;

   function Trim (S : String) return String is
      V : constant String (1 .. S'Length) := S;
      First : Natural := 1;
      Last : Natural := V'Length;
   begin
      if V'Length > Max_Output then return ""; end if;
      while First <= Last and then Space (V (First)) loop
         pragma Loop_Invariant (First in 1 .. Last + 1);
         First := First + 1;
      end loop;
      while Last >= First and then Space (V (Last)) loop
         pragma Loop_Invariant (Last in 0 .. V'Last);
         Last := Last - 1;
      end loop;
      return V (First .. Last);
   end Trim;

   function Absent_Diagnostic (Requested, Text : String) return Boolean is
      T : constant String := Trim (Text);
   begin
      if Requested'Length not in 7 .. 18 or else Text'Length > Max_Output then return False; end if;
      if T = "route: not in table" or else T = "route: " & Requested & " not in table" then return True; end if;
      if Requested'Length >= 3 and then Requested (Requested'Last - 2 .. Requested'Last) = "/32" then
         return T = "route: " & Requested (Requested'First .. Requested'Last - 3) & " not in table";
      end if;
      return False;
   end Absent_Diagnostic;
   procedure Decode (Requested : String; Transport_Ok : Boolean; Code : Integer;
                     Output, Diagnostic : String; R : in out Reply) is
      Req : constant Fields.Prefix_Result := Fields.Parse_Addr_Prefix (Requested);
      Pos : Natural := 1;
   begin
      R.K := Unknown; R.Matches_Request := False; R.Mask_Seen := False;
      R.Dest := (0,0); R.Gw := (0,0); R.Ifn := (0,0); R.Ifa := (0,0); R.Mask := 0;
      R.Buf := (others => ASCII.NUL);
      if not Transport_Ok then return; end if;
      if Code /= 0 then
         if Absent_Diagnostic (Requested, Output) or else Absent_Diagnostic (Requested, Diagnostic) then R.K := Absent; end if;
         return;
      end if;
      if Diagnostic'Length /= 0 or else Output'Length = 0 or else Output'Length > Max_Output
        or else Output'Length > R.Capacity or else Output'First /= 1 or else not Req.Ok then return; end if;
      R.K := Malformed;
      while Pos <= Output'Last loop
         pragma Loop_Invariant (Pos in Output'Range);
         pragma Loop_Invariant (R.K = Malformed and then not R.Matches_Request);
         declare
            Stop : Natural := Pos;
            First : Natural;
            Field : Natural;
         begin
            while Stop <= Output'Last and then Output (Stop) /= ASCII.LF loop
               pragma Loop_Invariant (Stop >= Pos and then Stop <= Output'Last + 1);
               Stop := Stop + 1;
            end loop;
            First := Pos;
            while First < Stop and then Space (Output (First)) loop First := First + 1; end loop;
            Field := First;
            while Field < Stop and then Output (Field) /= ':' loop Field := Field + 1; end loop;
            if Field < Stop and then Field > First then
               declare
                  Key : constant String := Output (First .. Field - 1);
                  V_First : Natural := Field + 1;
                  Recognized : Boolean := Key in "destination" | "gateway" | "interface" | "if address" | "mask";
               begin
                  while V_First < Stop and then Space (Output (V_First)) loop V_First := V_First + 1; end loop;
                  if Recognized and then V_First >= Stop then return; end if;
                  if Recognized then
                     declare
                        Len : constant Natural := Stop - V_First;
                        Spn : constant Span := (V_First, Len);
                     begin
                        if Key = "destination" then
                           if Output (V_First .. Stop - 1) = "default" then R.K := Absent; return; end if;
                           if R.Dest.Len /= 0 or else not Ifconfig.Valid_Address (Output (V_First .. Stop - 1)) then return; end if;
                           R.Dest := Spn;
                        elsif Key = "mask" then
                           declare
                              Parsed : constant Fields.Ipv4_Result := Fields.Parse_Ipv4 (Output (V_First .. Stop - 1));
                           begin
                              if R.Dest.Len = 0 or else not Parsed.Ok then return; end if;
                              declare Plen : constant Natural := Prefix_Bits (Parsed.Value); begin
                                 if Plen > 32 then return; end if;
                                 R.Mask := Plen; R.Mask_Seen := True;
                              end;
                           end;
                        elsif Key = "gateway" then
                           if R.Gw.Len /= 0 or else not Ifconfig.Valid_Address (Output (V_First .. Stop - 1)) then return; end if;
                           R.Gw := Spn;
                        elsif Key = "interface" then
                           if R.Ifn.Len /= 0 or else not Ifconfig.Valid_Name (Output (V_First .. Stop - 1)) then return; end if;
                           R.Ifn := Spn;
                        elsif Key = "if address" then
                           if R.Ifa.Len /= 0 or else not Ifconfig.Valid_Address (Output (V_First .. Stop - 1)) then return; end if;
                           R.Ifa := Spn;
                        end if;
                     end;
                  end if;
               end;
            end if;
            Pos := Stop + 1;
         end;
      end loop;
      if R.Dest.Len = 0 then return; end if;
      if not R.Mask_Seen then
         if Req.Len /= 32 then return; end if;
         R.Mask := 32; R.Mask_Seen := True;
      end if;
      if R.Mask /= Req.Len then R.K := Absent; return; end if;
      R.Buf (1 .. Output'Length) := Output;
      R.K := Present;
      declare Parsed_Destination : constant Fields.Ipv4_Result := Fields.Parse_Ipv4 (Destination (R)); begin
         if not Parsed_Destination.Ok or else Parsed_Destination.Value /= Req.Addr then
            R.K := Absent; R.Buf := (others => ASCII.NUL); return;
         end if;
      end;
      R.Matches_Request := True; R.K := Present;
   end Decode;
end Omnid.Boundary.Routes;