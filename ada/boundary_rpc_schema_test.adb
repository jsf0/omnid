with Ada.Text_IO; with Omnid.Rpc;
procedure Boundary_Rpc_Schema_Test is
   procedure Reject_Req (S : String) is
   begin if Omnid.Rpc.Decode_Req (S).Ok then raise Program_Error with "unknown request field accepted"; end if; end Reject_Req;
begin
   if not Omnid.Rpc.Decode_Req ("{""IfShow"":{""iface"":""em0""}}").Ok then raise Program_Error with "valid request"; end if;
   Reject_Req ("{""IfShow"":{""iface"":""em0"",""extra"":1}}");
   Reject_Req ("{""RouteAdd"":{""prefix"":""10.0.0.0/24"",""gw"":""192.0.2.1"",""iface"":true,""peer"":""x""}}");
   Reject_Req ("{""WgSetPeer"":{""iface"":""wg0"",""peer"":""k"",""aips"":[],""unknown"":null}}");
   Reject_Req ("{""BgpdTest"":{""path"":""/var/omnid/tmp/p"",""extra"":""x""}}");
   if not Omnid.Rpc.Decode_Rsp ("{""Output"":{""code"":0,""stdout"":""ok"",""stderr"":""""}}").Ok then raise Program_Error with "valid response"; end if;
   if Omnid.Rpc.Decode_Rsp ("{""Output"":{""code"":0,""stdout"":""ok"",""stderr"":"""",""extra"":1}}").Ok then raise Program_Error with "unknown response field"; end if;
   Ada.Text_IO.Put_Line ("PASS closed privileged request and response field schemas");
end Boundary_Rpc_Schema_Test;
