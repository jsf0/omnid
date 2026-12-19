with Interfaces;
package Omnid.Boundary.Ifconfig.Replies with SPARK_Mode is
   Max_Output : constant := 16 * 2**20;
   type Observation_Kind is (Present, Absent, Unknown);
   type Evidence (<>) is private;
   function Kind (E : Evidence) return Observation_Kind;
   function Body_First (E : Evidence) return Positive;
   function Is_Up (E : Evidence) return Boolean;
   function Is_Autoconf (E : Evidence) return Boolean;
   function Has_Mtu (E : Evidence) return Boolean;
   function Mtu (E : Evidence) return Interfaces.Unsigned_32;

   --  Only OpenBSD's exact *named* diagnostic establishes absence.
   function No_Device (Name, Diagnostic : String) return Boolean;
   function Named_Header (Name, Output : String) return Boolean is
     (Valid_Name (Name) and then Output'Length <= Max_Output
      and then Output'Last <= Integer'Last - 128
      and then Output'Length >= Name'Length + 8
      and then Output (Output'First .. Output'First + Name'Length - 1) = Name
      and then Output (Output'First + Name'Length .. Output'First + Name'Length + 7) = ": flags=");
   function Inspect (Name : String; Transport_Ok : Boolean; Code : Integer;
                     Output, Diagnostic : String) return Evidence with
     Post => (Kind (Inspect'Result) = Absent) =
       (Transport_Ok and then Code = 1 and then Output'Length = 0
        and then No_Device (Name, Diagnostic)) and then
       (if Kind (Inspect'Result) = Present then Transport_Ok and then Code = 0
        and then Diagnostic'Length = 0 and then Named_Header (Name, Output)
        and then Body_First (Inspect'Result) in Output'First .. Output'Last + 1);

   type Row_Kind is (Other, Malformed, Inet);
   type Inet_Row (<>) is private;
   function Row_Status (R : Inet_Row) return Row_Kind;
   function Address (R : Inet_Row) return String;
   function Prefix (R : Inet_Row) return Prefix_Length;
   function Decode_Inet (Line : String) return Inet_Row with
     Post => (if Row_Status (Decode_Inet'Result) = Inet then
                 Valid_Address (Address (Decode_Inet'Result)));
private
   type Evidence is record
      K : Observation_Kind := Unknown;
      Next : Positive := 1;
      Up, Auto, Mtu_Set : Boolean := False;
      M : Interfaces.Unsigned_32 := 0;
   end record;
   function Kind (E : Evidence) return Observation_Kind is (E.K);
   function Body_First (E : Evidence) return Positive is (E.Next);
   function Is_Up (E : Evidence) return Boolean is (E.Up);
   function Is_Autoconf (E : Evidence) return Boolean is (E.Auto);
   function Has_Mtu (E : Evidence) return Boolean is (E.Mtu_Set);
   function Mtu (E : Evidence) return Interfaces.Unsigned_32 is (E.M);
   type Inet_Row is record
      K : Row_Kind := Malformed;
      Len : Natural range 0 .. 15 := 0;
      Buf : String (1 .. 15) := (others => ' ');
      Plen : Prefix_Length := 0;
   end record;
   function Row_Status (R : Inet_Row) return Row_Kind is (R.K);
   function Address (R : Inet_Row) return String is (R.Buf (1 .. R.Len));
   function Prefix (R : Inet_Row) return Prefix_Length is (R.Plen);
end Omnid.Boundary.Ifconfig.Replies;
