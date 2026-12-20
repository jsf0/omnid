package body Omnid.Boundary.Disclosure with SPARK_Mode is
   procedure Emit_Line (Line : String; Output : in out String; Last : out Natural; Ok : out Boolean) is
   begin
      Last := 0; Ok := False;
      if not Supported (Line) or else Output'First /= 1 then return; end if;
      declare
         Eq : constant Natural := Redact.Eq_Pos (Line);
      begin
         if Eq /= 0 and then Redact.Is_Secret (Line) then
            declare Kept : constant Natural := Eq - Line'First + 1; begin
               if Kept + Extra > Output'Length then return; end if;
               Output (1 .. Kept) := Line (Line'First .. Eq);
               Output (Kept + 1 .. Kept + Extra) := Redact.Redaction_Suffix;
               Last := Kept + Extra;
            end;
         else
            if Line'Length > Output'Length then return; end if;
            Output (1 .. Line'Length) := Line;
            Last := Line'Length;
         end if;
         Ok := True;
      end;
   end Emit_Line;
end Omnid.Boundary.Disclosure;
