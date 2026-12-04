with Ada.Strings.Unbounded;

package body Omnid.Jsonx is

   package US renames Ada.Strings.Unbounded;

   function Jstr (S : String) return String is
      Acc : US.Unbounded_String;
   begin
      US.Append (Acc, """");
      for I in S'Range loop
         declare
            C : constant Character := S (I);
         begin
            case C is
               when '"' =>
                  US.Append (Acc, "\""");   --  backslash + quote
               when ASCII.SO =>
                  US.Append (Acc, "\b");
               when ASCII.FF =>
                  US.Append (Acc, "\f");
               when ASCII.LF =>
                  US.Append (Acc, "\n");
               when ASCII.CR =>
                  US.Append (Acc, "\r");
               when ASCII.HT =>
                  US.Append (Acc, "\t");
               when '\' =>
                  US.Append (Acc, "\");
               when others =>
                  if Character'Pos (C) < 16#20# then
                     US.Append (Acc,
                       "\u00" & Hex2 (Character'Pos (C)));
                  else
                     US.Append (Acc, (1 => C));
                  end if;
            end case;
         end;
      end loop;
      US.Append (Acc, """");
      return US.To_String (Acc);
   end Jstr;

   function Hex2 (V : Natural) return String is
      Hex : constant String := "0123456789abcdef";
   begin
      return (1 => Hex (V / 16 + 1), 2 => Hex (V mod 16 + 1));
   end Hex2;

end Omnid.Jsonx;
