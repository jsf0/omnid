with Ada.Unchecked_Deallocation; with Interfaces.C;
package body Omnid.File_Bridge is
   package US renames Ada.Strings.Unbounded;
   use type F.Role;
   function Stage (P : F.Plan) return Sys.Stage_Result is
   begin
      if not F.Accepted (P) or else F.Kind (P) not in F.Staged then
         return (False, US.Null_Unbounded_String, US.To_Unbounded_String ("refused stage plan")); end if;
      return Sys.Stage_Privileged (F.Source (P), F.Leaf (P), Interfaces.Unsigned_64 (F.Budget (P)));
   end Stage;
   function Read_Source (P : F.Plan) return Sys.Read_Result is
   begin
      if not F.Accepted (P) or else F.Kind (P) not in F.Wlan_Input | F.Resolver_Input | F.Unbound_Publish then
         return (Kind => Sys.Read_Bad_Path, others => <>); end if;
      return Sys.Read_Privileged_Capped (F.Source (P), Interfaces.Unsigned_64 (F.Budget (P)), False);
   end Read_Source;
   generic
      type Result is private;
      with function Consume (P : F.Plan; Data : String) return Result;
      with function Refused return Result;
   function Transfer (P : F.Plan; Content : Bytes) return Result;
   function Transfer (P : F.Plan; Content : Bytes) return Result is
      type Buffer is access String;
      procedure Free is new Ada.Unchecked_Deallocation (String, Buffer);
      Buf : Buffer; Ok : Boolean; N : Natural;
   begin
      if not F.May_Write (P, US.Length (Content)) then return Refused; end if;
      Buf := new String (1 .. US.Length (Content));
      F.Payload (P, US.To_String (Content), Buf.all, N, Ok);
      if not Ok then Free (Buf); return Refused; end if;
      declare R : constant Result := Consume (P, Buf (1 .. N)); begin Free (Buf); return R; end;
   exception when others => Free (Buf); raise;
   end Transfer;
   function Bad_Stage return Sys.Stage_Result is ((False, US.Null_Unbounded_String, US.To_Unbounded_String ("invalid BGP stage")));
   function Stage_Raw (P : F.Plan; Data : String) return Sys.Stage_Result is
     (if F.Kind (P) = F.Bgp_Bytes then Sys.Stage_Bgpd_Bytes (Data) else Bad_Stage);
   function Stage_Bgp (P : F.Plan; Content : Bytes) return Sys.Stage_Result is
      function Send is new Transfer (Sys.Stage_Result, Stage_Raw, Bad_Stage);
   begin return Send (P, Content); end Stage_Bgp;
   function Bad_Write return Sys.Op_Status is ((False, US.To_Unbounded_String ("invalid file plan")));
   function Commit_Bytes (P : F.Plan; Data : String) return Sys.Op_Status is
   begin
      case F.Kind (P) is
         when F.Unbound_Publish => return Sys.Atomic_Write (F.Destination (P), Data, Interfaces.C.unsigned (F.Mode (P)));
         when F.Ike_Check => return Sys.Iked_Validate_Write (Data);
         when F.Ike_Write => return Sys.Iked_Artifact_Write (Data);
         when F.Resolver_Write => return Sys.Resolv_Write (Data);
         when others => return Bad_Write;
      end case;
   end Commit_Bytes;
   function Write (P : F.Plan; Content : Bytes) return Sys.Op_Status is
      function Send is new Transfer (Sys.Op_Status, Commit_Bytes, Bad_Write);
   begin return Send (P, Content); end Write;
   function Delete (P : F.Plan) return Sys.Op_Status is
     (if F.Accepted (P) and then F.Kind (P) = F.Unbound_Delete then Sys.Unlink_Durable (F.Destination (P)) else Bad_Write);
end Omnid.File_Bridge;
