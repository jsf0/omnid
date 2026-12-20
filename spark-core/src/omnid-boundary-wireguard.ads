with Interfaces;
with Omnid.Boundary.Fields;
with Omnid.Boundary.Public_Output;
package Omnid.Boundary.Wireguard with SPARK_Mode is
   type Detail_Kind is (Peer_Key, Public_Key, Port, Endpoint, Allowed_Ip, Keepalive, Description);
   function Valid_Decimal (S : String; Maximum : Interfaces.Unsigned_32) return Boolean;
   function Valid (K : Detail_Kind; S : String) return Boolean is
     (case K is
        when Peer_Key | Public_Key => Fields.Allowed (Fields.Wg_Key, S),
        when Port => Valid_Decimal (S, 65_535),
        when Endpoint => Fields.Parse_Endpoint (S).Ok,
        when Allowed_Ip => Fields.Parse_Addr_Prefix (S).Ok,
        when Keepalive => Valid_Decimal (S, Interfaces.Unsigned_32'Last),
        when Description => S'Length <= 64 and then Public_Output.Printable (S, Public_Output.Field));
end Omnid.Boundary.Wireguard;
