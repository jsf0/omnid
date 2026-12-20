package Omnid.Boundary.Rpc_Schema with SPARK_Mode is
   function Allowed (Operation, Field : String) return Boolean is
     ((Operation = "BgpdTest" and then Field in "path" | "content") or else
      (Operation in "PfValidate" | "PfLoad" | "DhcpdTest" | "UnboundTest" | "ResolvDeploy" and then Field = "path") or else
      (Operation in "IfShow" | "IfCreate" | "IfDestroy" | "IfUp" | "IfDown" and then Field = "iface") or else
      (Operation = "IfAlias" and then Field in "iface" | "addr" | "prefix") or else
      (Operation = "IfDelAddr" and then Field in "iface" | "addr") or else
      (Operation = "IfMtu" and then Field in "iface" | "mtu") or else
      (Operation = "IfDesc" and then Field in "iface" | "desc") or else
      (Operation in "RouteGet" | "RouteDelete" and then Field = "prefix") or else
      (Operation = "RouteAdd" and then Field in "prefix" | "gw" | "iface") or else
      (Operation = "WgSetKey" and then Field in "iface" | "path") or else
      (Operation = "WgSetPort" and then Field in "iface" | "port") or else
      (Operation = "WgSetPeer" and then Field in "iface" | "peer" | "psk_path" | "endpoint" | "aips" | "pka") or else
      (Operation = "WgPeerRemove" and then Field in "iface" | "peer") or else
      (Operation = "WgSetDescr" and then Field in "iface" | "peer" | "descr") or else
      (Operation = "DhcpdStart" and then Field = "ifaces") or else
      (Operation = "BgpdNeighborReset" and then Field = "peer") or else
      (Operation in "IkedTest" | "IkedDeploy" and then Field = "content") or else
      (Operation = "SysctlSet" and then Field in "name" | "value") or else
      (Operation = "SysctlShow" and then Field = "name") or else
      (Operation in "UnboundFilePublish" | "UnboundFileDelete" and then Field = "name") or else
      (Operation = "IfAutoconf" and then Field in "iface" | "on") or else
      (Operation = "IfWlanApply" and then Field in "iface" | "path"));
   function Response_Allowed (Variant, Field : String) return Boolean is
     ((Variant = "Bootstrap" and then Field in "uid" | "gid") or else
      (Variant = "Output" and then Field in "code" | "stdout" | "stderr") or else
      (Variant = "Error" and then Field = "detail"));
end Omnid.Boundary.Rpc_Schema;
