with Interfaces;
with Omnid.Boundary.Abi;

package body Omnid.Abiio is
   package Abi renames Omnid.Boundary.Abi;
   package Csys renames Omnid.Csys;
   use type IC.int;
   use type IC.long;

   function Read_Chunk
     (Fd : IC.int; Buffer : in out String; Request : Natural)
      return Chunk_Result
   is
   begin
      if Request > Buffer'Length or else Request > Abi.Max_Capacity then
         return (Kind => Io_Bad_Request, Count => 0);
      elsif Fd < 0 then
         return (Kind => Io_Error, Count => 0);
      elsif Request = 0 then
         return (Kind => Io_Ok, Count => 0);
      end if;
      declare
         N : constant IC.long :=
           Csys.C_Read (Fd, Buffer'Address, IC.size_t (Request));
         R : constant Abi.Count_Result :=
           Abi.Read_Count (Interfaces.Integer_64 (N), Request);
      begin
         if R.Ok then
            return (Kind => Io_Ok, Count => R.Count);
         end if;
         return (Kind => Io_Error, Count => 0);
      end;
   end Read_Chunk;

   function Read
     (Fd : IC.int; Buffer : in out String; Request : Natural)
      return IC.long
   is
      R : constant Chunk_Result := Read_Chunk (Fd, Buffer, Request);
   begin
      if R.Kind = Io_Ok then
         return IC.long (R.Count);
      end if;
      return -1;
   end Read;

   function Write
     (Fd : IC.int; Content : String; Done : Natural) return IC.long
   is
   begin
      if Done >= Content'Length then
         return 0;
      end if;
      declare
         Remaining : constant Natural := Content'Length - Done;
      begin
         if Fd < 0 or else Remaining > Abi.Max_Capacity then
            return 0;
         end if;
         declare
            N : constant IC.long := Csys.C_Write
              (Fd, Content (Content'First + Done)'Address,
               IC.size_t (Remaining));
            R : constant Abi.Count_Result :=
              Abi.Write_Count (Interfaces.Integer_64 (N), Remaining);
         begin
            if R.Ok then
               return IC.long (R.Count);
            end if;
            return 0;
         end;
      end;
   end Write;

   function Write_All (Fd : IC.int; Content : String) return Boolean is
      Done : Natural := 0;
      N    : IC.long;
   begin
      while Done < Content'Length loop
         N := Write (Fd, Content, Done);
         if N <= 0 then
            return False;
         end if;
         Done := Done + Integer (N);
      end loop;
      return True;
   end Write_All;

   function Write_Byte (Fd : IC.int; Byte : Character) return Boolean is
      B : String (1 .. 1);
   begin
      B (1) := Byte;
      return Write_All (Fd, B);
   end Write_Byte;

   function Kevent_Add
     (Kq : IC.int; Change : Csys.Kevent_T) return Boolean
   is
      Copy : aliased Csys.Kevent_T := Change;
   begin
      if Kq < 0 then
         return False;
      end if;
      return Csys.C_Kevent (Kq, Copy'Access, 1, null, 0, null) = 0;
   end Kevent_Add;

   function Kevent_Read
     (Kq      : IC.int;
      Events  : in out Kevent_Array;
      Request : Natural;
      Timeout : access Csys.Timespec_T) return Chunk_Result
   is
   begin
      if Request > Events'Length or else Request > Abi.Max_Capacity then
         return (Kind => Io_Bad_Request, Count => 0);
      elsif Kq < 0 then
         return (Kind => Io_Error, Count => 0);
      end if;
      declare
         N : constant IC.int := Csys.C_Kevent
           (Kq, null, 0,
            (if Request = 0 then null else Events (Events'First)'Access),
            IC.int (Request), Timeout);
         R : constant Abi.Count_Result :=
           Abi.Read_Count (Interfaces.Integer_64 (N), Request);
      begin
         if R.Ok then
            return (Kind => Io_Ok, Count => R.Count);
         end if;
         return (Kind => Io_Error, Count => 0);
      end;
   end Kevent_Read;

end Omnid.Abiio;
