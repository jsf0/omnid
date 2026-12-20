with Interfaces;
with Omnid.Control;
private with Omnid.Auth;
package Omnid.Boundary.Control with SPARK_Mode is
   use type Interfaces.Unsigned_64;
   Max_Frame_Length : constant := Omnid.Control.Max_Frame_Length;
   subtype Capacity_T is Natural range 0 .. Max_Frame_Length;
   subtype Slot is Positive range 1 .. 4;
   type Operation is (Op_Unknown, Op_Status, Op_Check, Op_Load, Op_Rollback, Op_Commit, Op_Confirm, Op_Diff, Op_History, Op_Debug_Hash, Op_Secret_Ls, Op_Secret_Rm, Op_Secret_Set, Op_Audit, Op_Log);
   type Decision_Kind is (Accepted, Denied, Rejected);
   type Credential is private; -- default is unusable
   function Ready (K : Credential) return Boolean;
   function Credential_From (S : String) return Credential with
     Post => (if Ready (Credential_From'Result) then S'Length in 16 .. 256);
   --  Caller-owned bounded storage, allocated on the listener heap. No
   --  pointers into the socket frame and no public authority constructor.
   type Request (Capacity : Capacity_T) is limited private;
   function Verdict (Q : Request) return Decision_Kind;
   function Verb (Q : Request) return Operation;
   function Bad_Text (Q : Request) return Boolean;
   function Has_Number (Q : Request) return Boolean;
   function Number (Q : Request) return Interfaces.Unsigned_64;
   function Flag (Q : Request; I : Slot) return Boolean;
   function Arg (Q : Request; I : Slot) return String;
   function From_Frame (Q : Request; Frame : String) return Boolean with Ghost;
   procedure Decode (Frame : String; Stored : Credential; Q : in out Request) with
     Post => (if Verdict (Q) = Accepted then Ready (Stored) and then Verb (Q) /= Op_Unknown
                 and then Frame'First = 1 and then Frame'Length <= Q.Capacity and then From_Frame (Q, Frame)
              else not Has_Number (Q) and then Number (Q) = 0 and then
                 (for all I in Slot => Arg (Q, I)'Length = 0 and then not Flag (Q, I)));
private
   type Credential is record
      Valid : Boolean := False;
      T : Omnid.Auth.Token;
   end record;
   type Span is record First, Len : Capacity_T := 0; end record;
   type Spans is array (Slot) of Span;
   type Flags is array (Slot) of Boolean;
   type Request (Capacity : Capacity_T) is limited record
      D : Decision_Kind := Rejected;
      Op : Operation := Op_Unknown;
      Invalid_Text, Has_N : Boolean := False;
      N : Interfaces.Unsigned_64 := 0;
      F : Flags := (others => False);
      A : Spans := (others => (0, 0));
      Buf : String (1 .. Capacity) := (others => ASCII.NUL);
   end record;
   function Ready (K : Credential) return Boolean is (K.Valid);
   function Verdict (Q : Request) return Decision_Kind is (Q.D);
   function Verb (Q : Request) return Operation is (Q.Op);
   function Bad_Text (Q : Request) return Boolean is (Q.Invalid_Text);
   function Has_Number (Q : Request) return Boolean is (Q.D = Accepted and then Q.Has_N);
   function Number (Q : Request) return Interfaces.Unsigned_64 is (if Q.D = Accepted then Q.N else 0);
   function Flag (Q : Request; I : Slot) return Boolean is (Q.D = Accepted and then Q.F (I));
   function Arg (Q : Request; I : Slot) return String is
     (if Q.D = Accepted and then Q.A (I).First > 0 and then Q.A (I).Len > 0 and then
         Q.A (I).First + Q.A (I).Len - 1 <= Q.Capacity then
       Q.Buf (Q.A (I).First .. Q.A (I).First + Q.A (I).Len - 1) else "");
   function From_Frame (Q : Request; Frame : String) return Boolean is
     (Frame'First = 1 and then Frame'Length <= Q.Capacity and then
      (for all I in Slot => (if Q.A (I).Len > 0 then Q.A (I).First > 0 and then
       Q.A (I).First + Q.A (I).Len - 1 <= Frame'Length and then
       Arg (Q, I) = Frame (Q.A (I).First .. Q.A (I).First + Q.A (I).Len - 1))));
end Omnid.Boundary.Control;
