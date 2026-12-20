with Ada.Containers;
with Interfaces;
with Omnid.Jsonx;
with Omnid.Proto;
with Omnid.Sys;
with Omnid.Boundary.Rpc_Schema;

package body Omnid.Rpc is
   package Jx renames Omnid.Jsonx;
   package Pr renames Omnid.Proto;

   use type Interfaces.Unsigned_64;
   use type Interfaces.Integer_32;
   use type Jx.Json_Ref;
   use type Jx.Json_Kind;
   use type Ada.Containers.Count_Type;
   use type Pr.Field_Kind;

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;
   function Txt (U : US.Unbounded_String) return String
     renames US.To_String;

   function Req_Name (K : P.Req_Kind) return String is
     (case K is
        when P.Rq_Bootstrap => "Bootstrap",
        when P.Rq_Ping => "Ping",
        when P.Rq_PfValidate => "PfValidate",
        when P.Rq_PfLoad => "PfLoad",
        when P.Rq_PfRules => "PfRules",
        when P.Rq_PfInfo => "PfInfo",
        when P.Rq_IfShow => "IfShow",
        when P.Rq_IfCreate => "IfCreate",
        when P.Rq_IfDestroy => "IfDestroy",
        when P.Rq_IfUp => "IfUp",
        when P.Rq_IfDown => "IfDown",
        when P.Rq_IfAlias => "IfAlias",
        when P.Rq_IfDelAddr => "IfDelAddr",
        when P.Rq_IfMtu => "IfMtu",
        when P.Rq_IfDesc => "IfDesc",
        when P.Rq_RouteGet => "RouteGet",
        when P.Rq_RouteAdd => "RouteAdd",
        when P.Rq_RouteDelete => "RouteDelete",
        when P.Rq_WgSetKey => "WgSetKey",
        when P.Rq_WgSetPort => "WgSetPort",
        when P.Rq_WgSetPeer => "WgSetPeer",
        when P.Rq_WgPeerRemove => "WgPeerRemove",
        when P.Rq_WgSetDescr => "WgSetDescr",
        when P.Rq_DhcpdTest => "DhcpdTest",
        when P.Rq_DhcpdRunning => "DhcpdRunning",
        when P.Rq_DhcpdStop => "DhcpdStop",
        when P.Rq_DhcpdStart => "DhcpdStart",
        when P.Rq_UnboundTest => "UnboundTest",
        when P.Rq_UnboundRunning => "UnboundRunning",
        when P.Rq_UnboundStop => "UnboundStop",
        when P.Rq_UnboundStart => "UnboundStart",
        when P.Rq_BgpdTest => "BgpdTest",
        when P.Rq_BgpdRunning => "BgpdRunning",
        when P.Rq_BgpdStop => "BgpdStop",
        when P.Rq_BgpdStart => "BgpdStart",
        when P.Rq_BgpdReload => "BgpdReload",
        when P.Rq_BgpdNeighborReset => "BgpdNeighborReset",
        when P.Rq_IkedTest => "IkedTest",
        when P.Rq_IkedDeploy => "IkedDeploy",
        when P.Rq_IkedShow => "IkedShow",
        when P.Rq_IkedRunning => "IkedRunning",
        when P.Rq_IkedStop => "IkedStop",
        when P.Rq_IkedStart => "IkedStart",
        when P.Rq_IkedReload => "IkedReload",
        when P.Rq_SysctlSet => "SysctlSet",
        when P.Rq_SysctlShow => "SysctlShow",
        when P.Rq_IfAutoconf => "IfAutoconf",
        when P.Rq_IfWlanApply => "IfWlanApply",
        when P.Rq_DhcpLeasedRunning => "DhcpLeasedRunning",
        when P.Rq_ResolvDeploy => "ResolvDeploy",
        when P.Rq_ResolvShow => "ResolvShow",
        when P.Rq_UnboundFilePublish => "UnboundFilePublish",
        when P.Rq_UnboundFileDelete => "UnboundFileDelete");

   function Is_Unit (K : P.Req_Kind) return Boolean is
     (case K is
        when P.Rq_Bootstrap | P.Rq_Ping | P.Rq_PfRules | P.Rq_PfInfo
           | P.Rq_DhcpdRunning | P.Rq_DhcpdStop
           | P.Rq_UnboundRunning | P.Rq_UnboundStop | P.Rq_UnboundStart
           | P.Rq_BgpdRunning | P.Rq_BgpdStop | P.Rq_BgpdStart
           | P.Rq_BgpdReload | P.Rq_IkedShow | P.Rq_IkedRunning
           | P.Rq_IkedStop | P.Rq_IkedStart | P.Rq_IkedReload
           | P.Rq_DhcpLeasedRunning | P.Rq_ResolvShow => True,
        when others => False);

   procedure Add_Field
     (Acc : in out US.Unbounded_String; First : in out Boolean;
      Key, Json : String) is
   begin
      if not First then
         US.Append (Acc, ",");
      end if;
      First := False;
      US.Append (Acc, Jx.Jstr (Key) & ":" & Json);
   end Add_Field;

   function String_Array (V : P.String_Vector) return String is
      A : Jx.Json_Value := Jx.Jarrv;
      C : Omnid.Sys.String_Vectors.Cursor := Omnid.Sys.String_Vectors.First (V);
   begin
      while Omnid.Sys.String_Vectors.Has_Element (C) loop
         Jx.Append (A, Jx.Jstrv (Omnid.Sys.String_Vectors.Element (C)));
         Omnid.Sys.String_Vectors.Next (C);
      end loop;
      declare
         Text : constant String := Jx.To_Compact (A);
      begin
         Jx.Free_Json (A);
         return Text;
      end;
   end String_Array;

   function U64_Json (N : Interfaces.Unsigned_64) return String is
     (Jx.To_Compact (Jx.Jintv (N)));
   function Bool_Json (B : Boolean) return String is
     (if B then "true" else "false");

   function Encode_Req (R : P.Req_T) return String is
      Name  : constant String := Req_Name (R.Kind);
      Acc   : US.Unbounded_String;
      First : Boolean := True;
   begin
      if Is_Unit (R.Kind) then
         return Jx.Jstr (Name);
      end if;
      US.Append (Acc, "{" & Jx.Jstr (Name) & ":{");
      case R.Kind is
         when P.Rq_BgpdTest =>
            if US.Length (R.Path) /= 0 or else US.Length (R.Content) = 0 then
               Add_Field (Acc, First, "path", Jx.Jstr (Txt (R.Path)));
            end if;
            if US.Length (R.Content) /= 0 then Add_Field (Acc, First, "content", Jx.Jstr (Txt (R.Content))); end if;
         when P.Rq_PfValidate | P.Rq_PfLoad | P.Rq_DhcpdTest
            | P.Rq_UnboundTest | P.Rq_ResolvDeploy =>
            Add_Field (Acc, First, "path", Jx.Jstr (Txt (R.Path)));
         when P.Rq_IfShow | P.Rq_IfCreate | P.Rq_IfDestroy | P.Rq_IfUp
            | P.Rq_IfDown =>
            Add_Field (Acc, First, "iface", Jx.Jstr (Txt (R.Iface)));
         when P.Rq_IfAlias =>
            Add_Field (Acc, First, "iface", Jx.Jstr (Txt (R.Iface)));
            Add_Field (Acc, First, "addr", Jx.Jstr (Txt (R.Addr)));
            Add_Field (Acc, First, "prefix",
              U64_Json (Interfaces.Unsigned_64 (R.Prefix_Len)));
         when P.Rq_IfDelAddr =>
            Add_Field (Acc, First, "iface", Jx.Jstr (Txt (R.Iface)));
            Add_Field (Acc, First, "addr", Jx.Jstr (Txt (R.Addr)));
         when P.Rq_IfMtu =>
            Add_Field (Acc, First, "iface", Jx.Jstr (Txt (R.Iface)));
            Add_Field (Acc, First, "mtu",
              U64_Json (Interfaces.Unsigned_64 (R.Mtu)));
         when P.Rq_IfDesc =>
            Add_Field (Acc, First, "iface", Jx.Jstr (Txt (R.Iface)));
            Add_Field (Acc, First, "desc", Jx.Jstr (Txt (R.Descr)));
         when P.Rq_RouteGet | P.Rq_RouteDelete =>
            Add_Field (Acc, First, "prefix", Jx.Jstr (Txt (R.Addr)));
         when P.Rq_RouteAdd =>
            Add_Field (Acc, First, "prefix", Jx.Jstr (Txt (R.Addr)));
            Add_Field (Acc, First, "gw", Jx.Jstr (Txt (R.Gw)));
            Add_Field (Acc, First, "iface", Bool_Json (R.Iface_Route));
         when P.Rq_WgSetKey =>
            Add_Field (Acc, First, "iface", Jx.Jstr (Txt (R.Iface)));
            Add_Field (Acc, First, "path", Jx.Jstr (Txt (R.Path)));
         when P.Rq_WgSetPort =>
            Add_Field (Acc, First, "iface", Jx.Jstr (Txt (R.Iface)));
            Add_Field (Acc, First, "port",
              U64_Json (Interfaces.Unsigned_64 (R.Port)));
         when P.Rq_WgSetPeer =>
            Add_Field (Acc, First, "iface", Jx.Jstr (Txt (R.Iface)));
            Add_Field (Acc, First, "peer", Jx.Jstr (Txt (R.Peer)));
            if R.Has_Psk then
               Add_Field (Acc, First, "psk_path", Jx.Jstr (Txt (R.Psk_Path)));
            else
               Add_Field (Acc, First, "psk_path", "null");
            end if;
            if R.Has_Endpoint then
               Add_Field (Acc, First, "endpoint",
                 "[" & Jx.Jstr (Txt (R.Ep_Host)) & ","
                 & U64_Json (Interfaces.Unsigned_64 (R.Port)) & "]");
            else
               Add_Field (Acc, First, "endpoint", "null");
            end if;
            Add_Field (Acc, First, "aips", String_Array (R.Aips));
            if R.Has_Pka then
               Add_Field (Acc, First, "pka",
                 U64_Json (Interfaces.Unsigned_64 (R.Pka)));
            else
               Add_Field (Acc, First, "pka", "null");
            end if;
         when P.Rq_WgPeerRemove =>
            Add_Field (Acc, First, "iface", Jx.Jstr (Txt (R.Iface)));
            Add_Field (Acc, First, "peer", Jx.Jstr (Txt (R.Peer)));
         when P.Rq_WgSetDescr =>
            Add_Field (Acc, First, "iface", Jx.Jstr (Txt (R.Iface)));
            Add_Field (Acc, First, "peer", Jx.Jstr (Txt (R.Peer)));
            Add_Field (Acc, First, "descr", Jx.Jstr (Txt (R.Descr)));
         when P.Rq_DhcpdStart =>
            Add_Field (Acc, First, "ifaces", String_Array (R.Ifaces));
         when P.Rq_BgpdNeighborReset =>
            Add_Field (Acc, First, "peer", Jx.Jstr (Txt (R.Addr)));
         when P.Rq_IkedTest | P.Rq_IkedDeploy =>
            Add_Field (Acc, First, "content", Jx.Jstr (Txt (R.Content)));
         when P.Rq_SysctlSet =>
            Add_Field (Acc, First, "name", Jx.Jstr (Txt (R.Name)));
            Add_Field (Acc, First, "value", Jx.Jstr (Txt (R.Value)));
         when P.Rq_SysctlShow =>
            Add_Field (Acc, First, "name", Jx.Jstr (Txt (R.Name)));
         when P.Rq_UnboundFilePublish | P.Rq_UnboundFileDelete =>
            Add_Field (Acc, First, "name", Jx.Jstr (Txt (R.Name)));
         when P.Rq_IfAutoconf =>
            Add_Field (Acc, First, "iface", Jx.Jstr (Txt (R.Iface)));
            Add_Field (Acc, First, "on", Bool_Json (R.On));
         when P.Rq_IfWlanApply =>
            Add_Field (Acc, First, "iface", Jx.Jstr (Txt (R.Iface)));
            Add_Field (Acc, First, "path", Jx.Jstr (Txt (R.Path)));
         when others =>
            null;
      end case;
      US.Append (Acc, "}}");
      return Txt (Acc);
   end Encode_Req;

   function Encode_Rsp (R : P.Rsp_T) return String is
      Acc   : US.Unbounded_String;
      First : Boolean := True;
   begin
      case R.Kind is
         when P.Rsp_Ok =>
            return Jx.Jstr ("Ok");
         when P.Rsp_Bootstrap =>
            US.Append (Acc, "{" & Jx.Jstr ("Bootstrap") & ":{");
            Add_Field (Acc, First, "uid",
              U64_Json (Interfaces.Unsigned_64 (R.Uid)));
            Add_Field (Acc, First, "gid",
              U64_Json (Interfaces.Unsigned_64 (R.Gid)));
         when P.Rsp_Output =>
            US.Append (Acc, "{" & Jx.Jstr ("Output") & ":{");
            if R.Code < 0 then
               Add_Field (Acc, First, "code",
                 Jx.To_Compact
                   (Jx.Jsintv (Interfaces.Integer_64 (R.Code))));
            else
               Add_Field (Acc, First, "code",
                 U64_Json (Interfaces.Unsigned_64 (R.Code)));
            end if;
            Add_Field (Acc, First, "stdout", Jx.Jstr (Txt (R.Stdout)));
            Add_Field (Acc, First, "stderr", Jx.Jstr (Txt (R.Stderr)));
         when P.Rsp_Error =>
            US.Append (Acc, "{" & Jx.Jstr ("Error") & ":{");
            Add_Field (Acc, First, "detail", Jx.Jstr (Txt (R.Detail)));
      end case;
      US.Append (Acc, "}}");
      return Txt (Acc);
   end Encode_Rsp;

   function Bad_Req (M : String) return Req_Result is
     (Ok => False, Req => (others => <>), Err => +M);
   function Bad_Rsp (M : String) return Rsp_Result is
     (Ok => False, Rsp => (others => <>), Err => +M);

   function Name_Kind (Name : String; Found : out Boolean)
     return P.Req_Kind is
   begin
      Found := True;
      if Name = "Bootstrap" then return P.Rq_Bootstrap;
      elsif Name = "Ping" then return P.Rq_Ping;
      elsif Name = "PfValidate" then return P.Rq_PfValidate;
      elsif Name = "PfLoad" then return P.Rq_PfLoad;
      elsif Name = "PfRules" then return P.Rq_PfRules;
      elsif Name = "PfInfo" then return P.Rq_PfInfo;
      elsif Name = "IfShow" then return P.Rq_IfShow;
      elsif Name = "IfCreate" then return P.Rq_IfCreate;
      elsif Name = "IfDestroy" then return P.Rq_IfDestroy;
      elsif Name = "IfUp" then return P.Rq_IfUp;
      elsif Name = "IfDown" then return P.Rq_IfDown;
      elsif Name = "IfAlias" then return P.Rq_IfAlias;
      elsif Name = "IfDelAddr" then return P.Rq_IfDelAddr;
      elsif Name = "IfMtu" then return P.Rq_IfMtu;
      elsif Name = "IfDesc" then return P.Rq_IfDesc;
      elsif Name = "RouteGet" then return P.Rq_RouteGet;
      elsif Name = "RouteAdd" then return P.Rq_RouteAdd;
      elsif Name = "RouteDelete" then return P.Rq_RouteDelete;
      elsif Name = "WgSetKey" then return P.Rq_WgSetKey;
      elsif Name = "WgSetPort" then return P.Rq_WgSetPort;
      elsif Name = "WgSetPeer" then return P.Rq_WgSetPeer;
      elsif Name = "WgPeerRemove" then return P.Rq_WgPeerRemove;
      elsif Name = "WgSetDescr" then return P.Rq_WgSetDescr;
      elsif Name = "DhcpdTest" then return P.Rq_DhcpdTest;
      elsif Name = "DhcpdRunning" then return P.Rq_DhcpdRunning;
      elsif Name = "DhcpdStop" then return P.Rq_DhcpdStop;
      elsif Name = "DhcpdStart" then return P.Rq_DhcpdStart;
      elsif Name = "UnboundTest" then return P.Rq_UnboundTest;
      elsif Name = "UnboundRunning" then return P.Rq_UnboundRunning;
      elsif Name = "UnboundStop" then return P.Rq_UnboundStop;
      elsif Name = "UnboundStart" then return P.Rq_UnboundStart;
      elsif Name = "UnboundFilePublish" then return P.Rq_UnboundFilePublish;
      elsif Name = "UnboundFileDelete" then return P.Rq_UnboundFileDelete;
      elsif Name = "BgpdTest" then return P.Rq_BgpdTest;
      elsif Name = "BgpdRunning" then return P.Rq_BgpdRunning;
      elsif Name = "BgpdStop" then return P.Rq_BgpdStop;
      elsif Name = "BgpdStart" then return P.Rq_BgpdStart;
      elsif Name = "BgpdReload" then return P.Rq_BgpdReload;
      elsif Name = "BgpdNeighborReset" then return P.Rq_BgpdNeighborReset;
      elsif Name = "IkedTest" then return P.Rq_IkedTest;
      elsif Name = "IkedDeploy" then return P.Rq_IkedDeploy;
      elsif Name = "IkedShow" then return P.Rq_IkedShow;
      elsif Name = "IkedRunning" then return P.Rq_IkedRunning;
      elsif Name = "IkedStop" then return P.Rq_IkedStop;
      elsif Name = "IkedStart" then return P.Rq_IkedStart;
      elsif Name = "IkedReload" then return P.Rq_IkedReload;
      elsif Name = "SysctlSet" then return P.Rq_SysctlSet;
      elsif Name = "SysctlShow" then return P.Rq_SysctlShow;
      elsif Name = "IfAutoconf" then return P.Rq_IfAutoconf;
      elsif Name = "IfWlanApply" then return P.Rq_IfWlanApply;
      elsif Name = "DhcpLeasedRunning" then return P.Rq_DhcpLeasedRunning;
      elsif Name = "ResolvDeploy" then return P.Rq_ResolvDeploy;
      elsif Name = "ResolvShow" then return P.Rq_ResolvShow;
      end if;
      Found := False;
      return P.Rq_Ping;
   end Name_Kind;

   function Need_Str
     (V : Jx.Json_Value; Key : String; D : out US.Unbounded_String)
     return Boolean is
      F : constant Pr.String_Field := Pr.Get_String (V, Key);
   begin
      if F.Kind /= Pr.Field_Ok then
         return False;
      end if;
      D := F.Value;
      return True;
   end Need_Str;

   function Need_U64
     (V : Jx.Json_Value; Key : String;
      D : out Interfaces.Unsigned_64) return Boolean is
      F : constant Pr.U64_Field := Pr.Get_U64 (V, Key);
   begin
      if F.Kind /= Pr.Field_Ok then
         return False;
      end if;
      D := F.Value;
      return True;
   end Need_U64;

   function Need_Bool
     (V : Jx.Json_Value; Key : String; D : out Boolean) return Boolean is
      F : constant Pr.Bool_Field := Pr.Get_Bool (V, Key);
   begin
      if F.Kind /= Pr.Field_Ok then
         return False;
      end if;
      D := F.Value;
      return True;
   end Need_Bool;

   function Req_Done
     (Parsed : in out Jx.Parse_Result; R : Req_Result) return Req_Result is
   begin
      Jx.Free_Json (Parsed.Value);
      return R;
   end Req_Done;

   function Rsp_Done
     (Parsed : in out Jx.Parse_Result; R : Rsp_Result) return Rsp_Result is
   begin
      Jx.Free_Json (Parsed.Value);
      return R;
   end Rsp_Done;

   function Decode_Req (Wire : String) return Req_Result is
      Parsed : Jx.Parse_Result := Jx.Parse_Ok (Pr.Trim (Wire));
      R      : Req_Result;
   begin
      if not Parsed.Ok then
         return Bad_Req ("bad request json");
      end if;
      if Parsed.Value.Kind = Jx.J_Str then
         declare
            Found : Boolean;
            K     : P.Req_Kind;
         begin
            K := Name_Kind (Txt (Parsed.Value.S), Found);
            if not Found or else not Is_Unit (K) then
               return Req_Done (Parsed, Bad_Req ("unknown unit request"));
            end if;
            R := (Ok => True, Req => (Kind => K, others => <>),
                  Err => US.Null_Unbounded_String);
            return Req_Done (Parsed, R);
         end;
      end if;
      if Parsed.Value.Kind /= Jx.J_Obj
        or else Jx.Json_Object_Maps.Length (Parsed.Value.O) /= 1
      then
         return Req_Done (Parsed, Bad_Req ("request must be one tagged object"));
      end if;
      declare
         C : constant Jx.Json_Object_Maps.Cursor :=
           Jx.Json_Object_Maps.First (Parsed.Value.O);
         Name : constant String := Jx.Json_Object_Maps.Key (C);
         Payload : constant Jx.Json_Ref := Jx.Json_Object_Maps.Element (C);
         Found : Boolean;
         K     : P.Req_Kind;
      begin
         K := Name_Kind (Name, Found);
         if not Found or else Is_Unit (K) then
            return Req_Done (Parsed, Bad_Req ("unknown structured request"));
         end if;
         if Payload = null or else Payload.Kind /= Jx.J_Obj then
            return Req_Done (Parsed, Bad_Req ("request fields must be an object"));
         end if;
         declare
            Field_C : Jx.Json_Object_Maps.Cursor := Payload.O.First;
         begin
            while Jx.Json_Object_Maps.Has_Element (Field_C) loop
               if not Omnid.Boundary.Rpc_Schema.Allowed (Req_Name (K), Jx.Json_Object_Maps.Key (Field_C)) then
                  return Req_Done (Parsed, Bad_Req ("unknown field for privileged operation"));
               end if;
               Jx.Json_Object_Maps.Next (Field_C);
            end loop;
         end;
         R := (Ok => True, Req => (Kind => K, others => <>),
               Err => US.Null_Unbounded_String);
         case K is
            when P.Rq_BgpdTest =>
               if Pr.Obj_Field (Payload.all, "content") /= null then
                  if Pr.Obj_Field (Payload.all, "path") /= null or else
                    not Need_Str (Payload.all, "content", R.Req.Content) or else
                    US.Length (R.Req.Content) not in 1 .. 4 * 1024 * 1024 then
                     return Req_Done (Parsed, Bad_Req ("bad BGP artifact field"));
                  end if;
               elsif not Need_Str (Payload.all, "path", R.Req.Path) then
                  return Req_Done (Parsed, Bad_Req ("bad path field"));
               end if;
            when P.Rq_PfValidate | P.Rq_PfLoad | P.Rq_DhcpdTest
               | P.Rq_UnboundTest | P.Rq_ResolvDeploy =>
               if not Need_Str (Payload.all, "path", R.Req.Path) then
                  return Req_Done (Parsed, Bad_Req ("bad path field"));
               end if;
            when P.Rq_IfShow | P.Rq_IfCreate | P.Rq_IfDestroy | P.Rq_IfUp
               | P.Rq_IfDown =>
               if not Need_Str (Payload.all, "iface", R.Req.Iface) then
                  return Req_Done (Parsed, Bad_Req ("bad iface field"));
               end if;
            when P.Rq_IfAlias =>
               declare N : Interfaces.Unsigned_64; begin
                  if not Need_Str (Payload.all, "iface", R.Req.Iface)
                    or else not Need_Str (Payload.all, "addr", R.Req.Addr)
                    or else not Need_U64 (Payload.all, "prefix", N)
                    or else N > 255
                  then
                     return Req_Done (Parsed, Bad_Req ("bad IfAlias fields"));
                  end if;
                  R.Req.Prefix_Len := Natural (N);
               end;
            when P.Rq_IfDelAddr =>
               if not Need_Str (Payload.all, "iface", R.Req.Iface)
                 or else not Need_Str (Payload.all, "addr", R.Req.Addr)
               then
                  return Req_Done (Parsed, Bad_Req ("bad IfDelAddr fields"));
               end if;
            when P.Rq_IfMtu =>
               declare N : Interfaces.Unsigned_64; begin
                  if not Need_Str (Payload.all, "iface", R.Req.Iface)
                    or else not Need_U64 (Payload.all, "mtu", N)
                    or else N > Interfaces.Unsigned_64
                                      (Interfaces.Unsigned_32'Last)
                  then
                     return Req_Done (Parsed, Bad_Req ("bad IfMtu fields"));
                  end if;
                  R.Req.Mtu := Interfaces.Unsigned_32 (N);
               end;
            when P.Rq_IfDesc =>
               if not Need_Str (Payload.all, "iface", R.Req.Iface)
                 or else not Need_Str (Payload.all, "desc", R.Req.Descr)
               then
                  return Req_Done (Parsed, Bad_Req ("bad IfDesc fields"));
               end if;
            when P.Rq_RouteGet | P.Rq_RouteDelete =>
               if not Need_Str (Payload.all, "prefix", R.Req.Addr) then
                  return Req_Done (Parsed, Bad_Req ("bad prefix field"));
               end if;
            when P.Rq_RouteAdd =>
               if not Need_Str (Payload.all, "prefix", R.Req.Addr)
                 or else not Need_Str (Payload.all, "gw", R.Req.Gw)
                 or else not Need_Bool
                   (Payload.all, "iface", R.Req.Iface_Route)
               then
                  return Req_Done (Parsed, Bad_Req ("bad RouteAdd fields"));
               end if;
               R.Req.Has_Gw := True;
            when P.Rq_WgSetKey =>
               if not Need_Str (Payload.all, "iface", R.Req.Iface)
                 or else not Need_Str (Payload.all, "path", R.Req.Path)
               then
                  return Req_Done (Parsed, Bad_Req ("bad WgSetKey fields"));
               end if;
            when P.Rq_WgSetPort =>
               declare N : Interfaces.Unsigned_64; begin
                  if not Need_Str (Payload.all, "iface", R.Req.Iface)
                    or else not Need_U64 (Payload.all, "port", N) or else N > 65535
                  then
                     return Req_Done (Parsed, Bad_Req ("bad WgSetPort fields"));
                  end if;
                  R.Req.Port := Natural (N);
               end;
            when P.Rq_WgSetPeer =>
               if not Need_Str (Payload.all, "iface", R.Req.Iface)
                 or else not Need_Str (Payload.all, "peer", R.Req.Peer)
               then
                  return Req_Done (Parsed, Bad_Req ("bad WgSetPeer identity"));
               end if;
               declare
                  Psk : constant Pr.String_Field :=
                    Pr.Get_String (Payload.all, "psk_path");
               begin
                  if Psk.Kind = Pr.Field_Ok then
                     R.Req.Has_Psk := True;
                     R.Req.Psk_Path := Psk.Value;
                  elsif Psk.Kind = Pr.Field_Wrong then
                     return Req_Done (Parsed, Bad_Req ("bad psk_path"));
                  end if;
               end;
               declare
                  Ep : constant Jx.Json_Ref := Pr.Obj_Field (Payload.all, "endpoint");
                  use type Jx.Json_Vectors.Cursor;
               begin
                  if Ep /= null and then Ep.Kind /= Jx.J_Null then
                     if Ep.Kind /= Jx.J_Arr
                       or else Jx.Json_Vectors.Length (Ep.A) /= 2
                     then
                        return Req_Done (Parsed, Bad_Req ("bad endpoint"));
                     end if;
                     declare
                        H : constant Jx.Json_Ref :=
                          Jx.Json_Vectors.Element
                            (Jx.Json_Vectors.First (Ep.A));
                        Nref : constant Jx.Json_Ref :=
                          Jx.Json_Vectors.Element
                            (Jx.Json_Vectors.Next
                               (Jx.Json_Vectors.First (Ep.A)));
                     begin
                        if H = null or else Nref = null
                          or else H.Kind /= Jx.J_Str
                          or else Nref.Kind /= Jx.J_Int
                          or else Nref.N > 65535
                        then
                           return Req_Done (Parsed, Bad_Req ("bad endpoint values"));
                        end if;
                        R.Req.Has_Endpoint := True;
                        R.Req.Ep_Host := H.S;
                        R.Req.Port := Natural (Nref.N);
                     end;
                  end if;
               end;
               declare
                  Av : constant Jx.Json_Ref := Pr.Obj_Field (Payload.all, "aips");
                  C  : Jx.Json_Vectors.Cursor;
               begin
                  if Av = null or else Av.Kind /= Jx.J_Arr then
                     return Req_Done (Parsed, Bad_Req ("bad aips"));
                  end if;
                  C := Jx.Json_Vectors.First (Av.A);
                  while Jx.Json_Vectors.Has_Element (C) loop
                     declare
                        E : constant Jx.Json_Ref := Jx.Json_Vectors.Element (C);
                     begin
                        if E = null or else E.Kind /= Jx.J_Str then
                           return Req_Done (Parsed, Bad_Req ("bad aips element"));
                        end if;
                        R.Req.Aips.Append (Txt (E.S));
                     end;
                     Jx.Json_Vectors.Next (C);
                  end loop;
               end;
               declare
                  Pka : constant Pr.U64_Field := Pr.Get_U64 (Payload.all, "pka");
               begin
                  if Pka.Kind = Pr.Field_Ok then
                     if Pka.Value > Interfaces.Unsigned_64
                                      (Interfaces.Unsigned_32'Last)
                     then
                        return Req_Done (Parsed, Bad_Req ("bad pka"));
                     end if;
                     R.Req.Has_Pka := True;
                     R.Req.Pka := Natural (Pka.Value);
                  elsif Pka.Kind = Pr.Field_Wrong then
                     return Req_Done (Parsed, Bad_Req ("bad pka"));
                  end if;
               end;
            when P.Rq_WgPeerRemove =>
               if not Need_Str (Payload.all, "iface", R.Req.Iface)
                 or else not Need_Str (Payload.all, "peer", R.Req.Peer)
               then
                  return Req_Done (Parsed, Bad_Req ("bad WgPeerRemove fields"));
               end if;
            when P.Rq_WgSetDescr =>
               if not Need_Str (Payload.all, "iface", R.Req.Iface)
                 or else not Need_Str (Payload.all, "peer", R.Req.Peer)
                 or else not Need_Str (Payload.all, "descr", R.Req.Descr)
               then
                  return Req_Done (Parsed, Bad_Req ("bad WgSetDescr fields"));
               end if;
            when P.Rq_DhcpdStart =>
               declare
                  Av : constant Jx.Json_Ref := Pr.Obj_Field (Payload.all, "ifaces");
                  C  : Jx.Json_Vectors.Cursor;
               begin
                  if Av = null or else Av.Kind /= Jx.J_Arr then
                     return Req_Done (Parsed, Bad_Req ("bad ifaces"));
                  end if;
                  C := Jx.Json_Vectors.First (Av.A);
                  while Jx.Json_Vectors.Has_Element (C) loop
                     declare
                        E : constant Jx.Json_Ref := Jx.Json_Vectors.Element (C);
                     begin
                        if E = null or else E.Kind /= Jx.J_Str then
                           return Req_Done (Parsed, Bad_Req ("bad iface element"));
                        end if;
                        R.Req.Ifaces.Append (Txt (E.S));
                     end;
                     Jx.Json_Vectors.Next (C);
                  end loop;
               end;
            when P.Rq_BgpdNeighborReset =>
               if not Need_Str (Payload.all, "peer", R.Req.Addr) then
                  return Req_Done (Parsed, Bad_Req ("bad peer field"));
               end if;
            when P.Rq_IkedTest | P.Rq_IkedDeploy =>
               if not Need_Str (Payload.all, "content", R.Req.Content) then
                  return Req_Done (Parsed, Bad_Req ("bad content field"));
               end if;
            when P.Rq_SysctlSet =>
               if not Need_Str (Payload.all, "name", R.Req.Name)
                 or else not Need_Str (Payload.all, "value", R.Req.Value)
               then
                  return Req_Done (Parsed, Bad_Req ("bad SysctlSet fields"));
               end if;
            when P.Rq_SysctlShow =>
               if not Need_Str (Payload.all, "name", R.Req.Name) then
                  return Req_Done (Parsed, Bad_Req ("bad name field"));
               end if;
            when P.Rq_UnboundFilePublish | P.Rq_UnboundFileDelete =>
               if not Need_Str (Payload.all, "name", R.Req.Name) then
                  return Req_Done (Parsed, Bad_Req ("bad name field"));
               end if;
            when P.Rq_IfAutoconf =>
               if not Need_Str (Payload.all, "iface", R.Req.Iface)
                 or else not Need_Bool (Payload.all, "on", R.Req.On)
               then
                  return Req_Done (Parsed, Bad_Req ("bad IfAutoconf fields"));
               end if;
            when P.Rq_IfWlanApply =>
               if not Need_Str (Payload.all, "iface", R.Req.Iface)
                 or else not Need_Str (Payload.all, "path", R.Req.Path)
               then
                  return Req_Done (Parsed, Bad_Req ("bad IfWlanApply fields"));
               end if;
            when others =>
               return Req_Done (Parsed, Bad_Req ("unit variant has fields"));
         end case;
         return Req_Done (Parsed, R);
      end;
   end Decode_Req;

   function Decode_Rsp (Wire : String) return Rsp_Result is
      Parsed : Jx.Parse_Result := Jx.Parse_Ok (Pr.Trim (Wire));
      R      : Rsp_Result;
   begin
      if not Parsed.Ok then
         return Bad_Rsp ("bad response json");
      end if;
      if Parsed.Value.Kind = Jx.J_Str then
         if Txt (Parsed.Value.S) = "Ok" then
            R := (Ok => True, Rsp => (Kind => P.Rsp_Ok, others => <>),
                  Err => US.Null_Unbounded_String);
            return Rsp_Done (Parsed, R);
         end if;
         return Rsp_Done (Parsed, Bad_Rsp ("unknown unit response"));
      end if;
      if Parsed.Value.Kind /= Jx.J_Obj
        or else Jx.Json_Object_Maps.Length (Parsed.Value.O) /= 1
      then
         return Rsp_Done (Parsed, Bad_Rsp ("response must be one tagged object"));
      end if;
      declare
         C : constant Jx.Json_Object_Maps.Cursor :=
           Jx.Json_Object_Maps.First (Parsed.Value.O);
         Name : constant String := Jx.Json_Object_Maps.Key (C);
         Payload : constant Jx.Json_Ref := Jx.Json_Object_Maps.Element (C);
      begin
         if Payload = null or else Payload.Kind /= Jx.J_Obj then
            return Rsp_Done (Parsed, Bad_Rsp ("response fields must be an object"));
         end if;
         declare
            Field_C : Jx.Json_Object_Maps.Cursor := Payload.O.First;
         begin
            while Jx.Json_Object_Maps.Has_Element (Field_C) loop
               if not Omnid.Boundary.Rpc_Schema.Response_Allowed (Name, Jx.Json_Object_Maps.Key (Field_C)) then
                  return Rsp_Done (Parsed, Bad_Rsp ("unknown privileged response field"));
               end if;
               Jx.Json_Object_Maps.Next (Field_C);
            end loop;
         end;
         if Name = "Bootstrap" then
            declare U, G : Interfaces.Unsigned_64; begin
               if not Need_U64 (Payload.all, "uid", U)
                 or else not Need_U64 (Payload.all, "gid", G)
                 or else U > Interfaces.Unsigned_64 (Interfaces.Unsigned_32'Last)
                 or else G > Interfaces.Unsigned_64 (Interfaces.Unsigned_32'Last)
               then
                  return Rsp_Done (Parsed, Bad_Rsp ("bad Bootstrap response"));
               end if;
               R := (Ok => True,
                     Rsp => (Kind => P.Rsp_Bootstrap,
                             Uid => Interfaces.Unsigned_32 (U),
                             Gid => Interfaces.Unsigned_32 (G), others => <>),
                     Err => US.Null_Unbounded_String);
            end;
         elsif Name = "Output" then
            declare
               Code : constant Pr.Int32_Field := Pr.Get_Int32 (Payload.all, "code");
            begin
               if Code.Kind /= Pr.Field_Ok then
                  return Rsp_Done (Parsed, Bad_Rsp ("bad response code"));
               end if;
               R := (Ok => True,
                     Rsp => (Kind => P.Rsp_Output, Code => Integer (Code.Value),
                             others => <>),
                     Err => US.Null_Unbounded_String);
               if not Need_Str (Payload.all, "stdout", R.Rsp.Stdout)
                 or else not Need_Str (Payload.all, "stderr", R.Rsp.Stderr)
               then
                  return Rsp_Done (Parsed, Bad_Rsp ("bad response output"));
               end if;
            end;
         elsif Name = "Error" then
            R := (Ok => True, Rsp => (Kind => P.Rsp_Error, others => <>),
                  Err => US.Null_Unbounded_String);
            if not Need_Str (Payload.all, "detail", R.Rsp.Detail) then
               return Rsp_Done (Parsed, Bad_Rsp ("bad error detail"));
            end if;
         else
            return Rsp_Done (Parsed, Bad_Rsp ("unknown response variant"));
         end if;
         return Rsp_Done (Parsed, R);
      end;
   end Decode_Rsp;
end Omnid.Rpc;