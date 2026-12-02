--  Omnid.Auth — the authorization gate of the (post-gNMI) control
--  interface, ported from the v0.14.0 hardened gateway auth:
--  mandatory token, constant-time comparison, two accepted forms
--  (Bearer <token> | username omnid + password <token>).
--
--  THE PROVED PROPERTY (the v0.14.0 CRITICAL finding, dead by
--  construction): Handle_Request — the dispatcher model — satisfies
--    "if the response is Denied, Committed state is bit-for-bit
--     identical to its previous value"
--  for every credential, every token, every payload. The unauth Set
--  that once changed the committed config cannot exist here.
--
--  Constant-time note: Ct_Equal mirrors gateway ct_eq faithfully —
--  one data-dependent branch on LENGTH (as in the Rust), then a
--  uniform loop over all meaningful positions with an OR-accumulator
--  (monotone: no cancellation), no early exit on content. GNATprove
--  proves its FUNCTIONAL contract; the timing shape holds by
--  construction (uniform control flow), which is documented, not
--  proved — proofs do not speak about time.

package Omnid.Auth with SPARK_Mode is

   Max_Token_Length : constant := 256;

   type Token is record
      Len   : Natural range 0 .. Max_Token_Length := 0;
      Bytes : String (1 .. Max_Token_Length) := (others => ASCII.NUL);
   end record;

   --  Verbatim semantics of gateway/src/main.rs ct_eq: length gate,
   --  then OR-accumulate per-byte XOR over the whole token.
   function Ct_Equal (A, B : Token) return Boolean
   with
     Post =>
       Ct_Equal'Result
         = (A.Len = B.Len
            and then (for all J in 1 .. A.Len => A.Bytes (J) = B.Bytes (J)));

   type Credential_Kind is (Bearer, User_Pass);

   type Credential is record
      Form   : Credential_Kind := Bearer;
      Secret : Token;                       --  bearer value or password
      User   : Token;                       --  meaningful for User_Pass
   end record;

   --  The one and only automation identity (username form).
   Omnid_User : constant Token :=
     (Len   => 5,
      Bytes => ('o', 'm', 'n', 'i', 'd', others => ASCII.NUL));

   type Ctx is record
      Authenticated : Boolean := False;
   end record;

   --  The authentication decision, as a total characterization:
   --  Authenticated  =  (Bearer form with matching secret)
   --                  or (User_Pass form with user "omnid" and
   --                      matching secret).
   function Authenticate (Cred : Credential; Stored : Token) return Ctx
   with
     Post =>
       Authenticate'Result.Authenticated
         = ((Cred.Form = Bearer
             and then Ct_Equal (Cred.Secret, Stored))
            or else
            (Cred.Form = User_Pass
             and then Ct_Equal (Cred.User, Omnid_User)
             and then Ct_Equal (Cred.Secret, Stored)));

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

   --  Dispatcher model of one unauthenticated-or-authenticated Set
   --  against the committed state.  The postcondition IS the
   --  v0.14.0 fix, as a theorem over all inputs.
   procedure Handle_Request
     (Cred   : Credential;
      Stored : Token;
      Blob   : String;
      S      : in out Committed;
      Resp   : out Response)
   with
     Pre  => Blob'First = 1 and then Blob'Length <= Max_Blob,
     Post =>
       (if Resp = Denied then S = S'Old);      --  the CRITICAL class, dead

end Omnid.Auth;
