package body Omnid.Auth with SPARK_Mode is

   type Byte is mod 256;

   -------------
   -- Ct_Equal --
   -------------

   --  v2.0 (L5): NO data-dependent branch at all.  A fixed 256-
   --  iteration loop over the full padded buffer; per-position XOR
   --  folded with OR (monotone — no cancellation), and the length
   --  difference folded in as one more OR term (constant per call,
   --  entering only as data).  Ghost counter D mirrors the
   --  accumulator's zero-ness for the prover.
   function Ct_Equal (A, B : Token) return Boolean is
      X     : Byte := 0;
      D     : Natural := 0;
      Ldiff : constant Byte := (if A.Len = B.Len then 0 else 1);
   begin
      --  Length difference enters BEFORE the loop as pure data —
      --  the loop then has no data-dependent control flow at all.
      X := Ldiff;
      D := Natural (Ldiff);
      for J in 1 .. Max_Token_Length loop
         pragma Loop_Invariant (D <= 255);
         pragma Loop_Invariant ((X = 0) = (D = 0));
         pragma Loop_Invariant
           ((D = 0)
            = (A.Len = B.Len
               and then
               (for all K in 1 .. J - 1 => A.Bytes (K) = B.Bytes (K))));
         X := X
           or (Byte (Character'Pos (A.Bytes (J)))
               xor Byte (Character'Pos (B.Bytes (J))))
           or Ldiff;
         --  Ghost copy for the prover: numeric conversion only, with no
         --  token-dependent branch in the emitted comparison loop.
         D := Natural (X);
      end loop;
      return X = 0;
   end Ct_Equal;

   ------------------
   -- Authenticate --
   ------------------

   --  v2.0 (L4): one form — the token.
   function Authenticate (Presented, Stored : Token) return Ctx is
   begin
      return (Authenticated => Ct_Equal (Presented, Stored));
   end Authenticate;

   ---------------
   -- Apply_Set --
   ---------------

   procedure Apply_Set
     (C   : Ctx;
      Blob : String;
      S    : in out Committed)
   is
      pragma Unreferenced (C);   --  the gate is the precondition
   begin
      S.Len := Blob'Length;
      for J in Blob'Range loop
         pragma Loop_Invariant
           (for all K in Blob'Range =>
              (if K < J then S.Bytes (K) = Blob (K)));
         S.Bytes (J) := Blob (J);
      end loop;
   end Apply_Set;

   ---------------------
   -- Handle_Request --
   ---------------------

   --  Dispatcher: the denied path physically cannot reach the
   --  mutator — Apply_Set's precondition is only dischargeable with
   --  an authenticated ctx, so the v0.14.0 property is structural.
   procedure Handle_Request
     (Presented : Token;
      Stored    : Token;
      Blob      : String;
      S         : in out Committed;
      Resp      : out Response)
   is
      C : constant Ctx := Authenticate (Presented, Stored);
   begin
      if C.Authenticated then
         Apply_Set (C, Blob, S);
         Resp := Applied;
      else
         Resp := Denied;
      end if;
   end Handle_Request;

end Omnid.Auth;
