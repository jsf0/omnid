with Omnid.Net;
with Omnid.Valid;
with Omnid.Model;
package body Omnid.Boundary.Fields with SPARK_Mode is
   function Allowed (K : Field_Kind; S : String) return Boolean is
   begin
      if S'Length not in 1 .. Limit (K) then return False; end if;
      declare T : constant String (1 .. S'Length) := S; begin
         case K is
            when Secret_Name => return Valid.Valid_Secret_Name (T);
            when Secret_Path => return Valid.Valid_Secret_Path (T);
            when Hostname => return Valid.Valid_Hostname (T);
            when Wg_Name => return Valid.Valid_Wg_Iface_Name (T);
            when Wg_Key => return Model.Valid_Wg_Key (T);
            when Bgp_Password => return Valid.Valid_Md5_Password (T);
            when Pf_Entry => return Valid.Valid_Pf_Table_Entry (T);
            when Pf_Network => return Valid.Valid_Pf_Net (T);
            when Ip46 => return Net.Valid_Ip46 (T);
         end case;
      end;
   end Allowed;
   function Admit (K : Field_Kind; S : String) return Admission is
   begin
      if not Allowed (K, S) then return (False, K); end if;
      declare R : Admission := (True, K, S'Length, (others => ' ')); begin
         R.Buf (1 .. R.N) := S;
         return R;
      end;
   end Admit;
   function Parse_Ipv4 (S : String) return Ipv4_Result is
   begin
      if S'Length not in 7 .. 15 then return (Ok => False); end if;
      declare T : constant String (1 .. S'Length) := S;
              R : constant Net.Ipv4_Result := Net.Parse_Ipv4 (T); begin
         if not R.Ok then return (Ok => False); end if;
         return (True, R.Value);
      end;
   end Parse_Ipv4;
   function Parse_Addr_Prefix (S : String) return Prefix_Result is
   begin
      if S'Length not in 7 .. 18 then return (Ok => False); end if;
      declare T : constant String (1 .. S'Length) := S;
              R : constant Net.Prefix_Result := Net.Parse_Addr_Prefix (T); begin
         if not R.Ok then return (Ok => False); end if;
         return (True, R.Addr, R.Len);
      end;
   end Parse_Addr_Prefix;
   function Mac_Image (S : String) return String is
   begin
      if S'Length /= 17 then return ""; end if;
      declare T : constant String (1 .. 17) := S;
              R : constant Valid.Mac_Result := Valid.Valid_Mac (T); begin
         if R.Ok then return R.Text; end if;
         return "";
      end;
   end Mac_Image;
   function Parse_Endpoint (S : String) return Endpoint_Result is
   begin
      if S'Length not in 3 .. 259 then return (Ok => False); end if;
      declare T : constant String (1 .. S'Length) := S;
              R : constant Valid.Endpoint_Result := Valid.Parse_Endpoint (T); begin
         if not R.Ok or else R.Colon not in 2 .. 254 then return (Ok => False); end if;
         declare
            E : Endpoint_Result := (True, R.Colon - 1, (others => ' '), Positive (R.Port));
         begin
            E.Text (1 .. E.Count) := T (1 .. E.Count);
            return E;
         end;
      end;
   end Parse_Endpoint;
end Omnid.Boundary.Fields;
