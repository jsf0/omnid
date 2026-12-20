with Omnid.Toml;
with Omnid.Sys;
package body Omnid.Checked_Config is
   function Decode (Text : String; Strict_Fields : Boolean := False) return Admission is
   begin
      if Text'Length > Sys.Config_Read_Cap then
         return (False, US.To_Unbounded_String ("config exceeds the 1 MiB blob identity bound"));
      end if;
      declare P : constant Toml.Parse_Result_T := Toml.Parse (Text, Strict_Fields); begin
         if not P.Ok then return (False, P.Err); end if;
         declare C : constant Cfg.Check_Result_T := Cfg.Check (P.Conf); begin
            if not C.Ok then return (False, C.Err); end if;
            return (True, (P.Conf, US.To_Unbounded_String (Text)));
         end;
      end;
   end Decode;
end Omnid.Checked_Config;
