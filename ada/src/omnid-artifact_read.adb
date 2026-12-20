package body Omnid.Artifact_Read is
   use type US.Unbounded_String;
   use type Sys.Read_Kind;
   function Read (Path : String) return Result is
      R : constant Sys.Read_Result := Sys.Read_Regfile_Capped (Path, Sys.Artifact_Read_Cap);
   begin
      case R.Kind is
         when Sys.Read_Ok => return (Present, R.Content);
         when Sys.Read_Absent => return (Absent, US.Null_Unbounded_String);
         when others => return (Unreadable, US.Null_Unbounded_String);
      end case;
   end Read;
   function Compare (Path, Expected : String) return Comparison is
      R : constant Result := Read (Path);
   begin
      if R.State = Unreadable then return Unknown; end if;
      if R.Text = Expected then return Same; else return Differs; end if;
   end Compare;
end Omnid.Artifact_Read;