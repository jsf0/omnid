--  Omnid.Auth — the authorization gate of the (post-gNMI) control
--  interface.  v2.0 (plan SS1.5 liberties L4/L5): ONE credential form
--  (the token — the v1.x omnid+password alias existed for gnmic flags
--  and is gone), and constant-time comparison with NO data-dependent
--  branch anywhere: a uniform compare over the full fixed-size padded
--  buffer with the length difference folded in as one more
--  contamination (v1.x ct_eq leaked token LENGTH via an early return).
--
--  THE PROVED PROPERTY (the v0.14.0 CRITICAL finding, dead by
--  construction): Handle_Request — the dispatcher model — satisfies
--    "if the response is Denied, Committed state is bit-for-bit
--     identical to its previous value"
--  for every token, every payload. The unauth Set
--  that once changed the committed config cannot exist here.
--
--  Constant-time note: the compare is a fixed 256-iteration loop over
--  the padded buffer — control flow independent of content AND
--  length; the length difference enters only as data. GNATprove
--  proves the FUNCTIONAL contract; the timing shape holds by
--  construction, which is documented, not proved — proofs do not
--  speak about time.

package Omnid.Auth with SPARK_Mode is

   Max_Token_Length : constant := 256;

   type Token is record
      Len   : Natural range 0 .. Max_Token_Length := 0;
      Bytes : String (1 .. Max_Token_Length) := (others => ASCII.NUL);
   end record
   with Dynamic_Predicate =>
     --  Fixed padding: every position past Len is NUL.  This is what
     --  lets the uniform full-buffer compare equal the token-equality
     --  spec in both directions.
     (for all J in Len + 1 .. Max_Token_Length => Bytes (J) = ASCII.NUL);

   --  Result: TRUE iff lengths equal and every meaningful byte equal
   --  — the v1.x ct_eq semantics, now without the length leak.
   function Ct_Equal (A, B : Token) return Boolean
   with
     Post =>
       Ct_Equal'Result
         = (A.Len = B.Len
            and then (for all J in 1 .. A.Len => A.Bytes (J) = B.Bytes (J)));

   type Ctx is record
      Authenticated : Boolean := False;
   end record;

   --  v2.0 (L4): the single authentication decision — presented
   --  token vs stored token, total characterization.
   function Authenticate (Presented, Stored : Token) return Ctx
   with
     Post => Authenticate'Result.Authenticated = Ct_Equal (Presented, Stored);

   Max_Blob : constant := 2**16;             --  committed config blob

   type Committed is record
      Len   : Natural range 0 .. Max_Blob := 0;
      Bytes : String (1 .. Max_Blob) := (others => ASCII.NUL);
   end record;

   --  Mutating entry point: ONLY an authenticated ctx can call it —
   --  GNATprove enforces the precondition at every call site.
   procedure Apply_Set
     (C   : Ctx;
      Blob : String;
      S    : in out Committed)
   with
     Pre  => C.Authenticated
             and then Blob'First = 1
             and then Blob'Length <= Max_Blob,
     Post => S.Len = Blob'Length
             and then S.Bytes (1 .. Blob'Length) = Blob;

   type Response is (Denied, Applied);

   --  Dispatcher model of one token-gated Set against committed
   --  state.  The postcondition IS the v0.14.0 fix, as a theorem over
   --  all inputs.
   procedure Handle_Request
     (Presented : Token;
      Stored    : Token;
      Blob      : String;
      S         : in out Committed;
      Resp      : out Response)
   with
     Pre  => Blob'First = 1 and then Blob'Length <= Max_Blob,
     Post =>
       (if Resp = Denied then S = S'Old);      --  the CRITICAL class, dead

end Omnid.Auth;
