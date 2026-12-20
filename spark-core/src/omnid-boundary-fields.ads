with Interfaces;
package Omnid.Boundary.Fields with SPARK_Mode is
   --  Public scalar admission has NO preconditions on the caller's bytes.
   --  Bound first, rebase only a grammar-sized value, then call the domain.
   type Field_Kind is (Secret_Name, Secret_Path, Hostname, Wg_Name, Wg_Key,
                       Bgp_Password, Pf_Entry, Pf_Network, Ip46);
   subtype Field_Size is Natural range 0 .. 255;
   function Limit (K : Field_Kind) return Field_Size is
     (case K is when Secret_Name => 48, when Secret_Path => 67,
       when Hostname => 253, when Wg_Name => 15, when Wg_Key => 44,
       when Bgp_Password => 80, when Pf_Entry => 255, when Pf_Network => 64,
       when Ip46 => 45);
   function Allowed (K : Field_Kind; S : String) return Boolean with
     Post => (if Allowed'Result then S'Length in 1 .. Limit (K));
   type Admission (<>) is private;
   function Accepted (R : Admission) return Boolean;
   function Class (R : Admission) return Field_Kind;
   function Bytes (R : Admission) return String with Pre => Accepted (R);
   function Admit (K : Field_Kind; S : String) return Admission with
     Post => Accepted (Admit'Result) = Allowed (K, S) and then Class (Admit'Result) = K
       and then (if Accepted (Admit'Result) then Bytes (Admit'Result) = S
                 and then Bytes (Admit'Result)'Length in 1 .. Limit (K));

   type Ipv4_Result (Ok : Boolean := False) is record
      case Ok is when True => Value : Interfaces.Unsigned_32; when False => null; end case;
   end record;
   type Prefix_Result (Ok : Boolean := False) is record
      case Ok is when True => Addr : Interfaces.Unsigned_32; Len : Natural range 0 .. 32;
                 when False => null; end case;
   end record;
   function Parse_Ipv4 (S : String) return Ipv4_Result with
     Post => (if Parse_Ipv4'Result.Ok then S'Length in 7 .. 15);
   function Parse_Addr_Prefix (S : String) return Prefix_Result with
     Post => (if Parse_Addr_Prefix'Result.Ok then S'Length in 7 .. 18);
   function Mac_Image (S : String) return String with
     Post => Mac_Image'Result'Length in 0 | 17
       and then (if Mac_Image'Result'Length = 17 then S'Length = 17);
   subtype Host_Length is Positive range 1 .. 253;
   subtype Port_Number is Positive range 1 .. 65535;
   type Endpoint_Result (Ok : Boolean := False) is record
      case Ok is
         when True => Count : Host_Length; Text : String (1 .. 253); Port : Port_Number;
         when False => null;
      end case;
   end record;
   function Host (E : Endpoint_Result) return String is (E.Text (1 .. E.Count)) with Pre => E.Ok;
   function Parse_Endpoint (S : String) return Endpoint_Result with
     Post => (if Parse_Endpoint'Result.Ok then S'Length in 3 .. 259
       and then Parse_Endpoint'Result.Count < S'Length
       and then Host (Parse_Endpoint'Result) = S (S'First .. S'First + (Parse_Endpoint'Result.Count - 1))
       and then S (S'First + Parse_Endpoint'Result.Count) = ':');
private
   type Admission (Ok : Boolean) is record
      K : Field_Kind;
      case Ok is
         when True => N : Field_Size; Buf : String (1 .. 255);
         when False => null;
      end case;
   end record;
   function Accepted (R : Admission) return Boolean is (R.Ok);
   function Class (R : Admission) return Field_Kind is (R.K);
   function Bytes (R : Admission) return String is (R.Buf (1 .. R.N));
end Omnid.Boundary.Fields;
