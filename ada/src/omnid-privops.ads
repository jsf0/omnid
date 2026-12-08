--  Omnid.Privops — the W4.6.3 child-side implementation of ops.rs's
--  PrivOps surface.  Every operation is a typed Omnid.Rpc request over
--  the protected child->parent channel; no DirectOps fallback exists in
--  the resident daemon.  A protected object supplies RpcOps's mutex
--  semantics across Ada tasks.
with Ada.Strings.Unbounded;
with Interfaces;
with Interfaces.C;
with Omnid.Registry;

package Omnid.Privops is
   type Bootstrap_R is record
      Ok  : Boolean := False;
      Uid : Interfaces.Unsigned_32 := 0;
      Gid : Interfaces.Unsigned_32 := 0;
      Err : Ada.Strings.Unbounded.Unbounded_String;
   end record;

   procedure Init (Fd : Interfaces.C.int);
   function Bootstrap return Bootstrap_R;
   function Ping return Boolean;

   --  Library-level callback implementations behind every adapter seam.
   function Ops_Bundle return Omnid.Registry.Ops_Bundle;
end Omnid.Privops;
