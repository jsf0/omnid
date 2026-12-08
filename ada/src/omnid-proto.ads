--  Omnid.Proto — JSON-lines protocol helpers shared by the W4.6.3
--  CLI, unprivileged child, privileged parent, and sysctl-setter.
--  Plain Ada Tier-2 shell.  Typed field readers never raise on wire
--  input and preserve missing/null/wrong-type distinctions.
with Ada.Strings.Unbounded;
with Interfaces;
with Interfaces.C;
with Omnid.Jsonx;
with Omnid.Sys;

package Omnid.Proto is
   package US renames Ada.Strings.Unbounded;
   package Jx renames Omnid.Jsonx;
   package IC renames Interfaces.C;
   package Sys renames Omnid.Sys;

   type Field_Kind is (Field_Missing, Field_Null, Field_Wrong, Field_Ok);

   type String_Field is record
      Kind  : Field_Kind := Field_Missing;
      Value : US.Unbounded_String;
   end record;
   type U64_Field is record
      Kind  : Field_Kind := Field_Missing;
      Value : Interfaces.Unsigned_64 := 0;
   end record;
   type Bool_Field is record
      Kind  : Field_Kind := Field_Missing;
      Value : Boolean := False;
   end record;
   type Int32_Field is record
      Kind  : Field_Kind := Field_Missing;
      Value : Interfaces.Integer_32 := 0;
   end record;

   --  A reference owned by V.  The caller must keep V alive and must
   --  not free the returned member independently.
   function Obj_Field (V : Jx.Json_Value; Key : String)
     return Jx.Json_Ref;
   function Get_String (V : Jx.Json_Value; Key : String)
     return String_Field;
   function Get_U64 (V : Jx.Json_Value; Key : String) return U64_Field;
   function Get_Bool (V : Jx.Json_Value; Key : String) return Bool_Field;
   function Get_Int32 (V : Jx.Json_Value; Key : String) return Int32_Field;

   function Trim (S : String) return String;

   --  write_all + flush equivalent for a JSON line.  The stream is a
   --  Unix fd; no stdio buffering is involved.
   function Write_Line (Fd : IC.int; S : String) return Sys.Op_Status;

   --  Unix domain sockets using the probe-verified OpenBSD sockaddr_un
   --  layout.  Bind_Unix includes listen(2); failures close the fd.
   function Bind_Unix (Path : String) return IC.int;
   function Connect_Unix (Path : String) return IC.int;
   function Accept_Unix (Listener : IC.int) return IC.int;
end Omnid.Proto;
