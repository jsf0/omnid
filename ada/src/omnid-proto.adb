with System;
with Omnid.Csys;

package body Omnid.Proto is
   use type Interfaces.Unsigned_64;
   use type Interfaces.Integer_64;
   use type IC.int;
   use type IC.unsigned;
   use type Jx.Json_Ref;
   use type Jx.Json_Kind;

   function Obj_Field (V : Jx.Json_Value; Key : String)
     return Jx.Json_Ref is
      use type Jx.Json_Object_Maps.Cursor;
      C : Jx.Json_Object_Maps.Cursor;
   begin
      if V.Kind /= Jx.J_Obj then
         return null;
      end if;
      C := Jx.Json_Object_Maps.Find (V.O, Key);
      if C = Jx.Json_Object_Maps.No_Element then
         return null;
      end if;
      return Jx.Json_Object_Maps.Element (C);
   end Obj_Field;

   function Get_String (V : Jx.Json_Value; Key : String)
     return String_Field is
      R : constant Jx.Json_Ref := Obj_Field (V, Key);
   begin
      if R = null then
         return (Kind => Field_Missing, others => <>);
      elsif R.Kind = Jx.J_Null then
         return (Kind => Field_Null, others => <>);
      elsif R.Kind /= Jx.J_Str then
         return (Kind => Field_Wrong, others => <>);
      end if;
      return (Kind => Field_Ok, Value => R.S);
   end Get_String;

   function Get_U64 (V : Jx.Json_Value; Key : String) return U64_Field is
      R : constant Jx.Json_Ref := Obj_Field (V, Key);
   begin
      if R = null then
         return (Kind => Field_Missing, others => <>);
      elsif R.Kind = Jx.J_Null then
         return (Kind => Field_Null, others => <>);
      elsif R.Kind /= Jx.J_Int then
         return (Kind => Field_Wrong, others => <>);
      end if;
      return (Kind => Field_Ok, Value => R.N);
   end Get_U64;

   function Get_Bool (V : Jx.Json_Value; Key : String) return Bool_Field is
      R : constant Jx.Json_Ref := Obj_Field (V, Key);
   begin
      if R = null then
         return (Kind => Field_Missing, others => <>);
      elsif R.Kind = Jx.J_Null then
         return (Kind => Field_Null, others => <>);
      elsif R.Kind /= Jx.J_Bool then
         return (Kind => Field_Wrong, others => <>);
      end if;
      return (Kind => Field_Ok, Value => R.B);
   end Get_Bool;

   function Get_Int32 (V : Jx.Json_Value; Key : String)
     return Int32_Field is
      R : constant Jx.Json_Ref := Obj_Field (V, Key);
   begin
      if R = null then
         return (Kind => Field_Missing, others => <>);
      elsif R.Kind = Jx.J_Null then
         return (Kind => Field_Null, others => <>);
      elsif R.Kind = Jx.J_Int then
         if R.N > Interfaces.Unsigned_64 (Interfaces.Integer_32'Last) then
            return (Kind => Field_Wrong, others => <>);
         end if;
         return (Kind => Field_Ok,
                 Value => Interfaces.Integer_32 (R.N));
      elsif R.Kind = Jx.J_Sint then
         if R.SN < Interfaces.Integer_64 (Interfaces.Integer_32'First)
           or else R.SN > Interfaces.Integer_64 (Interfaces.Integer_32'Last)
         then
            return (Kind => Field_Wrong, others => <>);
         end if;
         return (Kind => Field_Ok,
                 Value => Interfaces.Integer_32 (R.SN));
      end if;
      return (Kind => Field_Wrong, others => <>);
   end Get_Int32;

   function Trim (S : String) return String is
      F : Integer := S'First;
      L : Integer := S'Last;
   begin
      while F <= L
        and then S (F) in ' ' | ASCII.HT | ASCII.CR | ASCII.LF
      loop
         F := F + 1;
      end loop;
      while L >= F
        and then S (L) in ' ' | ASCII.HT | ASCII.CR | ASCII.LF
      loop
         L := L - 1;
      end loop;
      return S (F .. L);
   end Trim;

   function Write_Line (Fd : IC.int; S : String) return Sys.Op_Status is
      Done : Natural := 0;
      N    : IC.long;
      use type IC.long;
   begin
      while Done < S'Length loop
         N := Csys.C_Write
           (Fd, S (S'First + Done)'Address,
            IC.size_t (S'Length - Done));
         if N <= 0 then
            return (Ok => False,
                    Err => US.To_Unbounded_String ("write failed"));
         end if;
         Done := Done + Integer (N);
      end loop;
      declare
         LF : constant Character := ASCII.LF;
      begin
         N := Csys.C_Write (Fd, LF'Address, 1);
      end;
      if N /= 1 then
         return (Ok => False,
                 Err => US.To_Unbounded_String ("write newline failed"));
      end if;
      return (Ok => True, Err => US.Null_Unbounded_String);
   end Write_Line;

   procedure Fill_Sockaddr (Sa : out Csys.Sockaddr_Un_T; Path : String) is
   begin
      Sa.Len := IC.unsigned_char (Csys.Sockaddr_Un_T'Size / 8);
      Sa.Family := IC.unsigned_char (Csys.Af_Unix);
      Sa.Path := (others => ASCII.NUL);
      if Path'Length > 0 then
         Sa.Path (1 .. Path'Length) := Path;
      end if;
   end Fill_Sockaddr;

   function Bind_Unix (Path : String) return IC.int is
      Sa : Csys.Sockaddr_Un_T;
      Fd : IC.int;
   begin
      if Path'Length = 0 or else Path'Length > Sa.Path'Length then
         return -1;
      end if;
      Fill_Sockaddr (Sa, Path);
      Fd := Csys.C_Socket (Csys.Af_Unix, Csys.Sock_Stream, 0);
      if Fd < 0 then
         return -1;
      end if;
      if Csys.C_Bind
           (Fd, Sa'Address, Csys.Sockaddr_Un_T'Size / 8) /= 0
        or else Csys.C_Listen (Fd, 128) /= 0
      then
         Csys.C_Close (Fd);
         return -1;
      end if;
      return Fd;
   end Bind_Unix;

   function Connect_Unix (Path : String) return IC.int is
      Sa : Csys.Sockaddr_Un_T;
      Fd : IC.int;
   begin
      if Path'Length = 0 or else Path'Length > Sa.Path'Length then
         return -1;
      end if;
      Fill_Sockaddr (Sa, Path);
      Fd := Csys.C_Socket (Csys.Af_Unix, Csys.Sock_Stream, 0);
      if Fd < 0 then
         return -1;
      end if;
      if Csys.C_Connect
           (Fd, Sa'Address, Csys.Sockaddr_Un_T'Size / 8) /= 0
      then
         Csys.C_Close (Fd);
         return -1;
      end if;
      return Fd;
   end Connect_Unix;

   function Accept_Unix (Listener : IC.int) return IC.int is
   begin
      return Csys.C_Accept (Listener, System.Null_Address, 0);
   end Accept_Unix;
end Omnid.Proto;
