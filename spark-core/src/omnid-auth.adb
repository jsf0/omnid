package body Omnid.Auth with SPARK_Mode is

   type Byte is mod 256;

   -------------
   -- Ct_Equal --
   -------------

   --  Verbatim port of gateway ct_eq: one data-dependent branch on
   --  LENGTH (as in the Rust original), then a uniform loop over all
   --  meaningful positions with a monotone OR-accumulator — no early
   --  exit on content. Ghost counter D mirrors the accumulator's
   --  zero-ness for the prover.
   function Ct_Equal (A, B : Token) return Boolean is
      X : Byte := 0;                        --  the accumulator (OR-fold)
      D : Natural := 0;                     --  ghost: contamination count
   begin
      if A.Len /= B.Len then
         return False;                       --  length gate (as in Rust)
      end if;
      for J in 1 .. A.Len loop
         pragma Loop_Invariant (D <= J - 1);
         pragma Loop_Invariant ((X = 0) = (D = 0));
         pragma Loop_Invariant
           ((D = 0)
            = (for all K in 1 .. J - 1 => A.Bytes (K) = B.Bytes (K)));
         if A.Bytes (J) /= B.Bytes (J) then
            X := X
              or (Byte (Character'Pos (A.Bytes (J)))
                  xor Byte (Character'Pos (B.Bytes (J))));
            D := D + 1;
         end if;
      end loop;
      return X = 0;
   end Ct_Equal;

   ------------------
   -- Authenticate --
   ------------------

   function Authenticate (Cred : Credential; Stored : Token) return Ctx is
   begin
      return (Authenticated =>
                (case Cred.Form is
                    when Bearer =>
                       Ct_Equal (Cred.Secret, Stored),
                    when User_Pass =>
                       Ct_Equal (Cred.User, Omnid_User)
                       and then Ct_Equal (Cred.Secret, Stored)));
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
     (Cred   : Credential;
      Stored : Token;
      Blob   : String;
      S      : in out Committed;
      Resp   : out Response)
   is
      C : constant Ctx := Authenticate (Cred, Stored);
   begin
      if C.Authenticated then
         Apply_Set (C, Blob, S);
         Resp := Applied;
      else
         Resp := Denied;
      end if;
   end Handle_Request;

end Omnid.Auth;
