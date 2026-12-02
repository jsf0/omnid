with Interfaces.C;
with Omnid.History;
with Omnid.Redact;
with System;
with System.Address_To_Access_Conversions;
with System.Storage_Elements;

package body Omnid.Capi is

   use type System.Address;
   use type System.Storage_Elements.Storage_Offset;
   use type Interfaces.C.size_t;
   use type Interfaces.C.unsigned_long_long;
   use type Interfaces.C.int;
   use type Omnid.Redact.Status_Kind;

   package Char_Acc is
     new System.Address_To_Access_Conversions (Character);
   package Size_Acc is
     new System.Address_To_Access_Conversions (Interfaces.C.size_t);
   package U64_Acc is
     new System.Address_To_Access_Conversions
           (Interfaces.C.unsigned_long_long);

   -------------------
   -- Omnid_Redact --
   -------------------

   function Omnid_Redact
     (In_Buf  : System.Address;
      In_Len  : Interfaces.C.size_t;
      Out_Buf : System.Address;
      Out_Cap : Interfaces.C.size_t;
      Out_Len : access Interfaces.C.size_t) return Interfaces.C.int
   is
   begin
      --  Validate arguments BEFORE touching the core: sizes beyond the
      --  core's proved bounds are caller bugs, reported, never wrapped.
      if In_Buf = System.Null_Address
        or else Out_Buf = System.Null_Address
        or else Out_Len = null
        or else In_Len > Interfaces.C.size_t (Omnid.Redact.Max_Input)
        or else Out_Cap > Interfaces.C.size_t (Omnid.Redact.Max_Input)
      then
         return -1;
      end if;

      declare
         N   : constant Natural := Natural (In_Len);
         Cap : constant Natural := Natural (Out_Cap);
         In_Text  : String (1 .. N);
         Out_Text : String (1 .. Cap);
         for Out_Text'Address use Out_Buf;
         Out_N  : Natural;
         Status : Omnid.Redact.Status_Kind;
      begin
         --  Byte-exact copy in; the proved core runs in between.
         for J in 1 .. N loop
            In_Text (J) :=
              Char_Acc.To_Pointer
                (In_Buf + System.Storage_Elements.Storage_Offset (J - 1)).all;
         end loop;

         Omnid.Redact.Redact_Text
           (Input => In_Text, Output => Out_Text,
            Out_Len => Out_N, Status => Status);

         if Status = Omnid.Redact.Status_Overflow then
            Out_Len.all := 0;
            return 1;
         end if;
         Out_Len.all := Interfaces.C.size_t (Out_N);
         return 0;
      end;
   end Omnid_Redact;

   ----------------------------
   -- Omnid_Rollback_Index --
   ----------------------------

   function Omnid_Rollback_Index
     (Len    : Interfaces.C.unsigned_long_long;
      N      : Interfaces.C.unsigned_long_long;
      Target : access Interfaces.C.unsigned_long_long)
     return Interfaces.C.int
   is
   begin
      if Target = null
        or else Len > Interfaces.C.unsigned_long_long
                                     (Omnid.History.Max_Entries)
      then
         return -1;
      end if;

      --  Len <= Max_Entries <= 2**27, so Entry_Count (Len) is safe and
      --  Seq (N) mirrors the u64 comparison exactly.
      declare
         R : constant Omnid.History.Rollback_Result :=
               Omnid.History.Rollback_Index
                 (Omnid.History.Entry_Count (Len), Omnid.History.Seq (N));
      begin
         if R.Ok then
            Target.all :=
              Interfaces.C.unsigned_long_long (R.Target_Index);
            return 0;
         else
            return 1;
         end if;
      end;
   end Omnid_Rollback_Index;

end Omnid.Capi;
