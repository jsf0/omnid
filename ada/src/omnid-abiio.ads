with Interfaces.C;
with Omnid.Csys;

package Omnid.Abiio is
   package IC renames Interfaces.C;

   --  Only this package performs raw address-based variable-length I/O.
   --  Every request and external result is range-checked before an Ada
   --  slice, offset increment, or event-list access can use it.
   type Io_Status is (Io_Ok, Io_Error, Io_Bad_Request);
   type Chunk_Result is record
      Kind  : Io_Status := Io_Error;
      Count : Natural := 0;
   end record;

   function Read_Chunk
     (Fd : IC.int; Buffer : in out String; Request : Natural)
      return Chunk_Result;

   --  Compatibility form for existing long/short-read loops. Invalid
   --  requests and invalid C results become -1; valid EOF remains 0.
   function Read
     (Fd : IC.int; Buffer : in out String; Request : Natural)
      return IC.long;

   --  One validated write attempt starting at Done. No-progress or
   --  over-remaining results return 0 and never advance the caller.
   function Write
     (Fd : IC.int; Content : String; Done : Natural) return IC.long;

   function Write_All (Fd : IC.int; Content : String) return Boolean;
   function Write_Byte (Fd : IC.int; Byte : Character) return Boolean;

   type Kevent_Array is array (Natural range 0 .. 3) of aliased Csys.Kevent_T;
   pragma Convention (C, Kevent_Array);

   function Kevent_Add
     (Kq : IC.int; Change : Csys.Kevent_T) return Boolean;

   function Kevent_Read
     (Kq      : IC.int;
      Events  : in out Kevent_Array;
      Request : Natural;
      Timeout : access Csys.Timespec_T) return Chunk_Result;

end Omnid.Abiio;
