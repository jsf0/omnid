package body Omnid.Boundary.Files with SPARK_Mode is
   function Authorize (K : Role; Name : String) return Plan is
   begin
      if not Valid (K, Name) then return (False, K, 0, (others => ' ')); end if;
      declare P : Plan := (True, K, Name'Length, (others => ' ')); begin
         P.Name (1 .. P.L) := Name; return P;
      end;
   end Authorize;
   procedure Payload (P : Plan; Input : String; Output : in out String; N : out Natural; Ok : out Boolean) is
   begin
      Ok := May_Write (P, Input'Length) and then Output'First = 1 and then Input'Length <= Output'Length;
      if Ok then N := Input'Length; Output (1 .. N) := Input; else N := 0; end if;
   end Payload;
end Omnid.Boundary.Files;
