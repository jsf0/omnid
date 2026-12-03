with Interfaces.C;
with Omnid.History;
with Omnid.Redact;
with Omnid.Valid;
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

   -------------------------
   --  Validator exports --
   -------------------------

   --  Byte-exact copy-in from the C buffer (the same discipline as
   --  Omnid_Redact: the proved core never sees the overlay).
   procedure Copy_In (In_Buf : System.Address; S : out String) is
   begin
      for J in S'Range loop
         S (J) :=
           Char_Acc.To_Pointer
             (In_Buf + System.Storage_Elements.Storage_Offset (J - 1)).all;
      end loop;
   end Copy_In;

   --  Shared arg gate: null buffer or a length beyond the core's
   --  proved bound (Max_Input) is a caller bug — reported as
   --  "outside the proved domain", never wrapped.
   function Args_Ok (In_Buf : System.Address;
                     In_Len : Interfaces.C.size_t) return Boolean is
     (In_Buf /= System.Null_Address
      and then In_Len <= Interfaces.C.size_t (Omnid.Valid.Max_Input));

   function To_Decision (Ok : Boolean) return Interfaces.C.int is
     ((if Ok then 1 else 0));

   --  Valid_Mac: 17 = the fixed MAC layout length (6 pairs, 5
   --  colons) — the canonical image the core returns on accept.
   function Omnid_Valid_Mac
     (In_Buf  : System.Address;
      In_Len  : Interfaces.C.size_t;
      Out_Buf : System.Address;
      Out_Cap : Interfaces.C.size_t) return Interfaces.C.int
   is
   begin
      if not Args_Ok (In_Buf, In_Len)
        or else Out_Buf = System.Null_Address
        or else Out_Cap < 17
      then
         return -1;
      end if;

      declare
         N : constant Natural := Natural (In_Len);
         S : String (1 .. N);
      begin
         Copy_In (In_Buf, S);
         declare
            R : constant Omnid.Valid.Mac_Result :=
                  Omnid.Valid.Valid_Mac (S);
         begin
            if R.Ok then
               for J in 1 .. 17 loop
                  Char_Acc.To_Pointer
                    (Out_Buf
                     + System.Storage_Elements.Storage_Offset (J - 1)).all
                    := R.Text (J);
               end loop;
               return 1;
            else
               return 0;
            end if;
         end;
      end;
   end Omnid_Valid_Mac;

   function Omnid_Valid_Hostname
     (In_Buf : System.Address;
      In_Len : Interfaces.C.size_t) return Interfaces.C.int
   is
   begin
      if not Args_Ok (In_Buf, In_Len) then
         return -1;
      end if;
      declare
         N : constant Natural := Natural (In_Len);
         S : String (1 .. N);
      begin
         Copy_In (In_Buf, S);
         return To_Decision (Omnid.Valid.Valid_Hostname (S));
      end;
   end Omnid_Valid_Hostname;

   --  Colon/Port are 0-based C-side offsets/values: Colon is the byte
   --  offset of the LAST ':' in the input (host = in[..Colon]).
   function Omnid_Parse_Endpoint
     (In_Buf : System.Address;
      In_Len : Interfaces.C.size_t;
      Colon  : access Interfaces.C.unsigned_long_long;
      Port   : access Interfaces.C.unsigned_long_long)
     return Interfaces.C.int
   is
   begin
      if not Args_Ok (In_Buf, In_Len)
        or else Colon = null
        or else Port = null
      then
         return -1;
      end if;
      declare
         N : constant Natural := Natural (In_Len);
         S : String (1 .. N);
      begin
         Copy_In (In_Buf, S);
         declare
            R : constant Omnid.Valid.Endpoint_Result :=
                  Omnid.Valid.Parse_Endpoint (S);
         begin
            if R.Ok then
               Colon.all :=
                 Interfaces.C.unsigned_long_long (R.Colon - 1);
               Port.all :=
                 Interfaces.C.unsigned_long_long (R.Port);
               return 1;
            else
               return 0;
            end if;
         end;
      end;
   end Omnid_Parse_Endpoint;

   function Omnid_Valid_Md5_Password
     (In_Buf : System.Address;
      In_Len : Interfaces.C.size_t) return Interfaces.C.int
   is
   begin
      if not Args_Ok (In_Buf, In_Len) then
         return -1;
      end if;
      declare
         N : constant Natural := Natural (In_Len);
         S : String (1 .. N);
      begin
         Copy_In (In_Buf, S);
         return To_Decision (Omnid.Valid.Valid_Md5_Password (S));
      end;
   end Omnid_Valid_Md5_Password;

   function Omnid_Valid_Secret_Name
     (In_Buf : System.Address;
      In_Len : Interfaces.C.size_t) return Interfaces.C.int
   is
   begin
      if not Args_Ok (In_Buf, In_Len) then
         return -1;
      end if;
      declare
         N : constant Natural := Natural (In_Len);
         S : String (1 .. N);
      begin
         Copy_In (In_Buf, S);
         return To_Decision (Omnid.Valid.Valid_Secret_Name (S));
      end;
   end Omnid_Valid_Secret_Name;

   function Omnid_Valid_Secret_Path
     (In_Buf : System.Address;
      In_Len : Interfaces.C.size_t) return Interfaces.C.int
   is
   begin
      if not Args_Ok (In_Buf, In_Len) then
         return -1;
      end if;
      declare
         N : constant Natural := Natural (In_Len);
         S : String (1 .. N);
      begin
         Copy_In (In_Buf, S);
         return To_Decision (Omnid.Valid.Valid_Secret_Path (S));
      end;
   end Omnid_Valid_Secret_Path;

   function Omnid_Valid_Wg_Iface_Name
     (In_Buf : System.Address;
      In_Len : Interfaces.C.size_t) return Interfaces.C.int
   is
   begin
      if not Args_Ok (In_Buf, In_Len) then
         return -1;
      end if;
      declare
         N : constant Natural := Natural (In_Len);
         S : String (1 .. N);
      begin
         Copy_In (In_Buf, S);
         return To_Decision (Omnid.Valid.Valid_Wg_Iface_Name (S));
      end;
   end Omnid_Valid_Wg_Iface_Name;

   function Omnid_Valid_Pf_Table_Entry
     (In_Buf : System.Address;
      In_Len : Interfaces.C.size_t) return Interfaces.C.int
   is
   begin
      if not Args_Ok (In_Buf, In_Len) then
         return -1;
      end if;
      declare
         N : constant Natural := Natural (In_Len);
         S : String (1 .. N);
      begin
         Copy_In (In_Buf, S);
         return To_Decision (Omnid.Valid.Valid_Pf_Table_Entry (S));
      end;
   end Omnid_Valid_Pf_Table_Entry;

   function Omnid_Valid_Pf_Net
     (In_Buf : System.Address;
      In_Len : Interfaces.C.size_t) return Interfaces.C.int
   is
   begin
      if not Args_Ok (In_Buf, In_Len) then
         return -1;
      end if;
      declare
         N : constant Natural := Natural (In_Len);
         S : String (1 .. N);
      begin
         Copy_In (In_Buf, S);
         return To_Decision (Omnid.Valid.Valid_Pf_Net (S));
      end;
   end Omnid_Valid_Pf_Net;

end Omnid.Capi;
