with Omnid.Boundary.Paths;
package Omnid.Boundary.Files with SPARK_Mode is
   type Role is (Pf_Input, Dhcp_Input, Unbound_Input, Bgp_Input, Wg_Private, Wg_Psk,
                 Wlan_Input, Resolver_Input, Unbound_Publish, Unbound_Delete,
                 Bgp_Bytes, Ike_Check, Ike_Write, Resolver_Write);
   subtype Staged is Role range Pf_Input .. Wg_Psk;
   subtype Named_Source is Role range Pf_Input .. Resolver_Input;
   function Valid (K : Role; S : String) return Boolean is
     (case K is when Named_Source => Paths.Allowed (Paths.Managed_File, S),
       when Unbound_Publish | Unbound_Delete => Paths.Allowed (Paths.Resource, S),
       when others => S'Length = 0);
   function Source_Name (K : Role; S : String) return String is
     (case K is when Named_Source => S, when Unbound_Publish => "/var/omnid/artifacts/unbound-file-" & S,
       when others => "") with Pre => S'First = 1 and then S'Length <= 128;
   function Target (K : Role; S : String) return String is
     (case K is when Unbound_Publish | Unbound_Delete => "/var/unbound/etc/unbound-file-" & S,
       when Bgp_Bytes => "/var/omnid-priv/bgpd.conf", when Ike_Check => "/var/omnid-priv/iked-validate.conf",
       when Ike_Write => "/var/omnid/artifacts/iked.conf", when Resolver_Write => "/etc/resolv.conf", when others => "")
     with Pre => S'First = 1 and then S'Length <= 128;
   function Stage_Name (K : Role) return String is (case K is when Pf_Input => "pf.conf", when Dhcp_Input => "dhcpd.conf",
     when Unbound_Input => "unbound.conf", when Bgp_Input => "bgpd.conf", when Wg_Private => "wg-private.key",
     when Wg_Psk => "wg-peer.psk", when others => "");
   function Limit (K : Role) return Natural is (case K is when Wg_Private | Wg_Psk => 4096,
      when Wlan_Input | Resolver_Input | Ike_Check | Ike_Write | Resolver_Write => 64 * 1024,
      when Unbound_Publish => 16 * 2**20, when Unbound_Delete => 0, when others => 4 * 2**20);
   type Plan (<>) is private;
   function Accepted (P : Plan) return Boolean;
   function Source (P : Plan) return String;
   function Destination (P : Plan) return String;
   function Leaf (P : Plan) return String;
   function Budget (P : Plan) return Natural;
   function Mode (P : Plan) return Natural;
   function Kind (P : Plan) return Role;
   function Authorize (K : Role; Name : String) return Plan with
     Post => Accepted (Authorize'Result) = Valid (K, Name) and then Kind (Authorize'Result) = K and then
       (if Accepted (Authorize'Result) then Leaf (Authorize'Result) = Stage_Name (K) and then Budget (Authorize'Result) = Limit (K)
        and then (if K in Named_Source then Source (Authorize'Result) = Name)
        and then (if K = Unbound_Publish then Source (Authorize'Result) = "/var/omnid/artifacts/unbound-file-" & Name)
        and then (if K in Unbound_Publish | Unbound_Delete then Destination (Authorize'Result) = "/var/unbound/etc/unbound-file-" & Name)
        else Source (Authorize'Result) = "" and then Destination (Authorize'Result) = "" and then Budget (Authorize'Result) = 0);
   function May_Write (P : Plan; N : Natural) return Boolean is
     (Accepted (P) and then Kind (P) in Bgp_Bytes | Ike_Check | Ike_Write | Resolver_Write | Unbound_Publish
      and then (if Kind (P) = Bgp_Bytes then N > 0) and then N <= Budget (P));
   procedure Payload (P : Plan; Input : String; Output : in out String; N : out Natural; Ok : out Boolean)
     with Post => Ok = (May_Write (P, Input'Length) and then Output'First = 1 and then Input'Length <= Output'Length)
      and then (if Ok then N = Input'Length and then Output (1 .. N) = Input else N = 0);
private
   type Plan (Ok : Boolean) is record K : Role; L : Natural range 0 .. 128; Name : String (1 .. 128); end record;
   function Accepted (P : Plan) return Boolean is (P.Ok);
   function Kind (P : Plan) return Role is (P.K);
   function Leaf (P : Plan) return String is (if P.Ok then Stage_Name (P.K) else "");
   function Budget (P : Plan) return Natural is (if P.Ok then Limit (P.K) else 0);
   function Mode (P : Plan) return Natural is (if not P.Ok then 0 elsif P.K = Unbound_Publish then 8#644# else 8#600#);
   function Source (P : Plan) return String is
     (if P.Ok then Source_Name (P.K, P.Name (1 .. P.L)) else "");
   function Destination (P : Plan) return String is (if P.Ok then Target (P.K, P.Name (1 .. P.L)) else "");
end Omnid.Boundary.Files;
