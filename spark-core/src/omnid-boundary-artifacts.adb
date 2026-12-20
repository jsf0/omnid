package body Omnid.Boundary.Artifacts with SPARK_Mode is
   procedure Render_Bgp (Doc : String; Output : in out String; N : out Natural; Ok : out Boolean) is
      Size : constant Natural := Required (Doc);
   begin
      if Size = 0 or else Output'First /= 1 or else Size > Output'Length then
         N := 0; Ok := False; return;
      end if;
      Output (1 .. Bgp_Banner'Length) := Bgp_Banner;
      Output (Bgp_Banner'Length + 1 .. Bgp_Banner'Length + Doc'Length) := Doc;
      if Doc (Doc'Last) /= ASCII.LF then Output (Size) := ASCII.LF; end if;
      N := Size; Ok := True;
   end Render_Bgp;
end Omnid.Boundary.Artifacts;
