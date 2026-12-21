package Omnid.Boundary.Processes with SPARK_Mode is
   --  The parent supplies an argument vector, never an executable name.
   --  Offsets are inclusive ends in one packed byte string, not separators.
   type Action is (If_Create, If_Destroy, If_Up, If_Down, If_Delete_Address, If_Mtu, If_Description, If_Autoconf, If_Wlan, Wg_Description,
      Route_Get, Route_Add, Route_Delete,
      Wg_Key, Wg_Port, Wg_Peer, Wg_Remove,
      Pf_Test, Pf_Load, Pf_Enable, Pf_Rules, Pf_Info,
      Dhcp_Test, Dhcp_Start,
      Unbound_Test,
      Unbound_Start,
      Bgp_Test, Bgp_Start,
      Bgp_Reset,
      Ike_Test, Ike_Start,
      Ike_Reload,
      Service_Probe,
      Service_Term, Service_Kill, Bgp_Reload,
      Knob_Get, Knob_Set, Chown_Tree, Chown_Iked, Chown_Gnmi, History_Prune, History_Restore);
   function Executable (K : Action) return String is
     (case K is when If_Create | If_Destroy | If_Up | If_Down | If_Delete_Address | If_Mtu | If_Description | If_Autoconf | If_Wlan | Wg_Description => "/sbin/ifconfig",
       when Route_Get | Route_Add | Route_Delete => "/sbin/route",
       when Wg_Key | Wg_Port | Wg_Peer | Wg_Remove => "/usr/local/bin/wg",
       when Pf_Test | Pf_Load | Pf_Enable | Pf_Rules | Pf_Info => "/sbin/pfctl",
       when Dhcp_Test | Dhcp_Start => "/usr/sbin/dhcpd",
       when Unbound_Test => "/usr/sbin/unbound-checkconf",
       when Unbound_Start => "/usr/sbin/unbound",
       when Bgp_Test | Bgp_Start => "/usr/sbin/bgpd",
       when Bgp_Reset => "/usr/sbin/bgpctl",
       when Ike_Test | Ike_Start => "/sbin/iked",
       when Ike_Reload => "/sbin/ikectl",
       when Service_Probe => "/usr/bin/pgrep",
       when Service_Term | Service_Kill | Bgp_Reload => "/usr/bin/pkill",
       when Knob_Get | Knob_Set => "/sbin/sysctl",
       when Chown_Tree | Chown_Iked | Chown_Gnmi => "/usr/sbin/chown",
       when History_Prune | History_Restore => "/usr/local/libexec/omnid/history-retention");
   Max_Bytes : constant := 4 * 2**20;
   subtype Size is Natural range 0 .. Max_Bytes;
   subtype Arity is Natural range 0 .. 33;
   subtype Slot is Positive range 1 .. Arity'Last;
   type Offsets is array (Slot) of Size;
   function Element (Data : String; Ends : Offsets; I : Slot) return String;
   function Allowed (K : Action; Data : String; Ends : Offsets; N : Arity) return Boolean with
     Post => (if Allowed'Result then Data'First = 1 and then Data'Length <= Max_Bytes);
   type Plan (Capacity : Size) is limited private;
   function Accepted (P : Plan) return Boolean;
   function Count (P : Plan) return Arity;
   function Program (P : Plan) return String;
   function Arg (P : Plan; I : Slot) return String;
   procedure Seal (K : Action; Data : String; Ends : Offsets; N : Arity; P : in out Plan) with
     Post => Accepted (P) = (Data'Length <= P.Capacity and then Allowed (K, Data, Ends, N)) and then
       (if Accepted (P) then Program (P) = Executable (K) and then Count (P) = N and then
          (for all I in Slot => (if I <= N then Arg (P, I) = Element (Data, Ends, I)))
        else Program (P) = "" and then Count (P) = 0 and then (for all I in Slot => Arg (P, I) = ""));
private
   type Plan (Capacity : Size) is limited record
      Ok : Boolean := False; Op : Action := If_Up; N : Arity := 0;
      Used : Size := 0;
      Stops : Offsets := (others => 0);
      Buf : String (1 .. Capacity) := (others => ASCII.NUL);
   end record;
   function Accepted (P : Plan) return Boolean is (P.Ok);
   function Count (P : Plan) return Arity is (if P.Ok then P.N else 0);
   function Program (P : Plan) return String is (if P.Ok then Executable (P.Op) else "");
   function Element (Data : String; Ends : Offsets; I : Slot) return String is
     (if Data'First /= 1 or else Ends (I) > Data'Length then ""
      elsif I = 1 then Data (1 .. Ends (I))
      elsif Ends (I - 1) < Ends (I) then Data (Ends (I - 1) + 1 .. Ends (I)) else "");
   function Arg (P : Plan; I : Slot) return String is
     (if P.Ok and then I <= P.N and then P.Used <= P.Capacity then Element (P.Buf (1 .. P.Used), P.Stops, I) else "");
end Omnid.Boundary.Processes;
