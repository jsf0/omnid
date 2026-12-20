package body Omnid.Boundary.Pf with SPARK_Mode is
   function Marker_Line (Line : String) return Boolean is
      Prefix_Table : constant String := "table <omnid_m_";
      Prefix_Pass : constant String := "pass quick from <omnid_m_";
   begin
      if Line'Length > 256 then return False; end if;
      if Line'Length >= Prefix_Table'Length + 13
        and then Line (Line'First .. Line'First + Prefix_Table'Length - 1) = Prefix_Table
      then
         declare T : constant String := Line (Line'First + Prefix_Table'Length .. Line'First + Prefix_Table'Length + 12); begin
            return Valid_Txn (T) and then Line = Table_Marker (T);
         end;
      elsif Line'Length >= Prefix_Pass'Length + 13
        and then Line (Line'First .. Line'First + Prefix_Pass'Length - 1) = Prefix_Pass
      then
         declare T : constant String := Line (Line'First + Prefix_Pass'Length .. Line'First + Prefix_Pass'Length + 12); begin
            return Valid_Txn (T) and then Line = Pass_Marker (T);
         end;
      end if;
      return False;
   end Marker_Line;
   function Marker_Present (Text, Txn : String) return Boolean is
      V : constant String (1 .. Text'Length) := Text;
      Pos : Natural := 1;
      Table_Seen, Pass_Seen : Boolean := False;
   begin
      if V'Length = 0 or else V'Length > 16 * 2**20 then return False; end if;
      while Pos <= V'Last loop
         pragma Loop_Invariant (Pos in V'Range);
         declare
            E : Natural := Pos;
         begin
            while E <= V'Last and then V (E) /= ASCII.LF loop
               pragma Loop_Invariant (E in Pos .. V'Last + 1);
               E := E + 1;
            end loop;
            declare Line : constant String := V (Pos .. E - 1); begin
               if Line = Table_Marker (Txn) then Table_Seen := True; end if;
               if Line = Pass_Marker (Txn) then Pass_Seen := True; end if;
            end;
            Pos := E + 1;
         end;
      end loop;
      return Table_Seen and then Pass_Seen;
   end Marker_Present;
end Omnid.Boundary.Pf;