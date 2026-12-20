with Omnid.Boundary.Fields;
package Omnid.Boundary.Routes with SPARK_Mode is
   Max_Output : constant := 64 * 1024;
   type Evidence is (Present, Absent, Malformed, Unknown);
   type Reply (Capacity : Natural) is limited private;
   function Kind (R : Reply) return Evidence;
   function Requested_Match (R : Reply) return Boolean;
   function Destination (R : Reply) return String;
   function Gateway (R : Reply) return String;
   function Iface (R : Reply) return String;
   function Address (R : Reply) return String;
   function Has_Address (R : Reply) return Boolean;
   function Mask_Length (R : Reply) return Natural;
   procedure Decode (Requested : String; Transport_Ok : Boolean; Code : Integer;
                     Output, Diagnostic : String; R : in out Reply) with
     Pre => Output'Length <= R.Capacity,
     Post => (Kind (R) = Present) = (Transport_Ok and then Code = 0 and then Diagnostic'Length = 0
       and then Output'Length <= Max_Output and then Requested_Match (R))
       and then (if Kind (R) /= Present then Destination (R)'Length = 0 and then Gateway (R)'Length = 0
         and then Iface (R)'Length = 0 and then Address (R)'Length = 0 and then Mask_Length (R) = 0);
   type Route_Kind is (Gateway_Route, Interface_Route);
   function Requires_Address (K : Route_Kind) return Boolean is (K = Interface_Route);
   function Matches (K : Route_Kind; Route_State, Expected_Address, Live_Address : Evidence) return Boolean is
     (Route_State = Present and then (not Requires_Address (K) or else
        (Expected_Address = Present and then Live_Address = Present)));
private
   type Span is record First, Len : Natural := 0; end record;
   type Reply (Capacity : Natural) is limited record
      K : Evidence := Unknown;
      Matches_Request, Mask_Seen : Boolean := False;
      Dest, Gw, Ifn, Ifa : Span;
      Mask : Natural := 0;
      Buf : String (1 .. Capacity) := (others => ASCII.NUL);
   end record;
   function Kind (R : Reply) return Evidence is (R.K);
   function Requested_Match (R : Reply) return Boolean is (R.Matches_Request);
   function Get (R : Reply; S : Span) return String is
     (if R.K = Present and then S.First in 1 .. R.Capacity and then S.Len <= R.Capacity - S.First
      then R.Buf (S.First .. S.First + S.Len - 1) else "");
   function Destination (R : Reply) return String is (Get (R, R.Dest));
   function Gateway (R : Reply) return String is (Get (R, R.Gw));
   function Iface (R : Reply) return String is (Get (R, R.Ifn));
   function Address (R : Reply) return String is (Get (R, R.Ifa));
   function Has_Address (R : Reply) return Boolean is (R.K = Present and then R.Ifa.Len > 0);
   function Mask_Length (R : Reply) return Natural is (if R.K = Present then R.Mask else 0);
end Omnid.Boundary.Routes;