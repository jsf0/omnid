--  Omnid.Pf body — see omnid-pf.ads for the port map.
with Ada.Strings.Unbounded;
with Interfaces;
with Interfaces.C;
with Omnid.Cfg;
with Omnid.Boundary.Pf;
with Omnid.Csys;
with Omnid.Sys;

package body Omnid.Pf is

   package Sys renames Omnid.Sys;

   use type US.Unbounded_String;
   use type Interfaces.Unsigned_64;
   use type Interfaces.C.int;
   use type Omnid.Csys.Open_Flags_T;

   --  Validation pathnames are inputs to the privileged parent.  A
   --  process-unique counter and PID keep concurrent invocations from
   --  replacing one another's final leaf, even when they start in the
   --  same millisecond.
   protected Validation_Name_Lock is
      procedure Next (Slot : out Interfaces.Unsigned_64);
   private
      Counter : Interfaces.Unsigned_64 := 0;
   end Validation_Name_Lock;

   protected body Validation_Name_Lock is
      procedure Next (Slot : out Interfaces.Unsigned_64) is
      begin
         Slot := Counter;
         Counter := Counter + 1;
      end Next;
   end Validation_Name_Lock;

   function Img (N : Interfaces.Unsigned_64) return String is
      S : constant String := N'Image;
   begin
      if S'Length > 0 and then S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end Img;

   function Img (N : Interfaces.C.int) return String is
      S : constant String := N'Image;
   begin
      if S'Length > 0 and then S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end Img;

   function Validation_Path (Tmpdir : String) return String is
      Slot : Interfaces.Unsigned_64;
      Pid : constant Interfaces.C.int := Omnid.Csys.C_Getpid;
   begin
      Validation_Name_Lock.Next (Slot);
      return Tmpdir & "/validate-" & Img (Sys.Now_Ms) & "-"
        & Img (Pid) & "-" & Img (Slot) & ".conf";
   end Validation_Path;

   procedure Cleanup_Validation_File (P : US.Unbounded_String) is
   begin
      declare
         W : constant Sys.Op_Status := Sys.Unlink_Durable (US.To_String (P));
         pragma Unreferenced (W);
      begin
         null;
      end;
   exception
      --  Cleanup is best effort.  In particular, path conversion or unlink
      --  failure must never prevent the caller from releasing its lock.
      when others => null;
   end Cleanup_Validation_File;

   --  The legacy pathname is used only by the lock holder.  If another
   --  validation already holds the directory lock, this invocation uses
   --  its unique leaf instead of waiting (which also permits nesting).
   function Acquire_Validation_Lock
     (Tmpdir : String; Fd : out Interfaces.C.int; Unique : out Boolean)
     return Sys.Op_Status
   is
      Rc : Interfaces.C.int;
   begin
      Fd := -1;
      Unique := False;
      if Tmpdir'Length = 0 then
         return (Ok => False,
                 Err => US.To_Unbounded_String ("empty validation directory"));
      end if;
      Fd := Omnid.Csys.C_Open
        (Interfaces.C.To_C (Tmpdir),
         Omnid.Csys.O_Rdonly or Omnid.Csys.O_Nofollow
           or Omnid.Csys.O_Nonblock,
         0);
      if Fd < 0 then
         return (Ok => False,
                 Err => US.To_Unbounded_String
                   ("cannot open validation directory"));
      end if;
      Rc := Omnid.Csys.C_Flock (Fd, Omnid.Csys.Lock_Ex_Nb);
      if Rc = 0 then
         return (Ok => True, Err => US.Null_Unbounded_String);
      elsif Omnid.Csys.C_Errno.all = Omnid.Csys.E_Again then
         Omnid.Csys.C_Close (Fd);
         Fd := -1;
         Unique := True;
         return (Ok => True, Err => US.Null_Unbounded_String);
      end if;
      Omnid.Csys.C_Close (Fd);
      Fd := -1;
      return (Ok => False,
              Err => US.To_Unbounded_String
                ("cannot lock validation directory"));
   exception
      when others =>
         if Fd >= 0 then
            Omnid.Csys.C_Close (Fd);
            Fd := -1;
         end if;
         raise;
   end Acquire_Validation_Lock;

   procedure Release_Validation_Lock (Fd : in out Interfaces.C.int) is
      Old : constant Interfaces.C.int := Fd;
   begin
      --  Mark the caller descriptor closed before doing any C call.  A
      --  subsequent cleanup exception therefore cannot cause a double release.
      Fd := -1;
      if Old >= 0 then
         if Omnid.Csys.C_Flock (Old, Omnid.Csys.Lock_Un) /= 0 then
            null;
         end if;
         Omnid.Csys.C_Close (Old);
      end if;
   exception
      when others =>
         if Old >= 0 then
            begin
               Omnid.Csys.C_Close (Old);
            exception
               when others => null;
            end;
         end if;
   end Release_Validation_Lock;

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   function Has_Sub (S : String; Lit : String) return Boolean is
   begin
      if S'Length < Lit'Length then
         return False;
      end if;
      for I in S'First .. S'Last - Lit'Length + 1 loop
         if S (I .. I + Lit'Length - 1) = Lit then
            return True;
         end if;
      end loop;
      return False;
   end Has_Sub;

   function Trim (S : String) return String is
      F : Integer := S'First;
      L : Integer := S'Last;
   begin
      while F <= L
        and then (S (F) = ' ' or else S (F) = ASCII.HT
                  or else S (F) = ASCII.LF or else S (F) = ASCII.CR)
      loop
         F := F + 1;
      end loop;
      while L >= F
        and then (S (L) = ' ' or else S (L) = ASCII.HT
                  or else S (L) = ASCII.LF or else S (L) = ASCII.CR)
      loop
         L := L - 1;
      end loop;
      return S (F .. L);
   end Trim;

   function U16_Img (V : Interfaces.Unsigned_16) return String is
      S : constant String := Interfaces.Unsigned_16'Image (V);
   begin
      if S (S'First) = ' ' then
         return S (S'First + 1 .. S'Last);
      end if;
      return S;
   end U16_Img;

   --  one_or_many (pf.rs:25)
   function One_Or_Many (Items : Cfg.Str_Vector.Vector) return String is
      use Cfg.Str_Vector;
      Acc : US.Unbounded_String;
      C   : Cursor := First (Items);
      N   : constant Natural := Natural (Length (Items));
   begin
      if N = 1 then
         return Element (Items, 1);
      end if;
      US.Append (Acc, "{ ");
      while Has_Element (C) loop
         if C /= First (Items) then
            US.Append (Acc, ", ");
         end if;
         US.Append (Acc, Element (C));
         C := Next (C);
      end loop;
      US.Append (Acc, " }");
      return US.To_String (Acc);
   end One_Or_Many;

   --  ports_literal (pf.rs:33): u16 -> decimal strings
   function Ports_Literal (Ports : Cfg.U16_Vector.Vector)
     return Cfg.Str_Vector.Vector
   is
      use Cfg.U16_Vector;
      V : Cfg.Str_Vector.Vector;
      C : Cursor := First (Ports);
   begin
      while Has_Element (C) loop
         Cfg.Str_Vector.Append (V, U16_Img (Element (C)));
         C := Next (C);
      end loop;
      return V;
   end Ports_Literal;

   ----------------------------------------------------------------
   --  generate (pf.rs:37)
   ----------------------------------------------------------------
   function Generate (C : Cfg.Config_T; Txn_Id : String)
     return String
   is
      S : US.Unbounded_String;
   begin
      US.Append (S, "# GENERATED BY omnid -- DO NOT EDIT. Hand edits"
        & " are detected by" & ASCII.LF);
      US.Append (S, "# `omnid audit` and reverted with"
        & " `omnid audit --fix`." & ASCII.LF);
      US.Append (S, "# omnid txn " & Txn_Id & ASCII.LF);
      US.Append (S, "set skip on lo" & ASCII.LF);
      US.Append (S, "table <omnid_m_" & Txn_Id
        & "> const { 127.0.0.127 }" & ASCII.LF);
      US.Append (S, "pass quick from <omnid_m_" & Txn_Id
        & "> to <omnid_m_" & Txn_Id & ">" & ASCII.LF);
      declare
         use Cfg.Table_Maps;
         Csr : Cursor := First (C.Firewall.Tables);
      begin
         while Has_Element (Csr) loop
            declare
               Name  : constant String := Key (Csr);
               Addrs : constant Cfg.Str_Vector.Vector := Element (Csr);
               Acc  : US.Unbounded_String;
               A    : Cfg.Str_Vector.Cursor :=
                 Cfg.Str_Vector.First (Addrs);
               Fst  : Boolean := True;
            begin
               while Cfg.Str_Vector.Has_Element (A) loop
                  if not Fst then
                     US.Append (Acc, ", ");
                  end if;
                  Fst := False;
                  US.Append (Acc, Cfg.Str_Vector.Element (A));
                  A := Cfg.Str_Vector.Next (A);
               end loop;
               US.Append (S, "table <" & Name & "> const { "
                 & US.To_String (Acc) & " }" & ASCII.LF);
            end;
            Csr := Next (Csr);
         end loop;
      end;
      if C.Management.Protect then
         declare
            Nets  : constant String :=
              One_Or_Many (C.Management.Nets);
            Ports : constant String :=
              One_Or_Many (Ports_Literal (C.Management.Ports));
         begin
            US.Append (S, "# -- management protection (injected;"
              & " [management] in omnid.conf) --" & ASCII.LF);
            US.Append (S, "pass in quick on egress proto tcp from "
              & Nets & " to (egress) port " & Ports
              & " flags S/SA keep state" & ASCII.LF);
         end;
      end if;
      US.Append (S, "# -- operator rules --" & ASCII.LF);
      declare
         use Cfg.Str_Vector;
         Csr : Cursor := First (C.Firewall.Rules);
      begin
         while Has_Element (Csr) loop
            US.Append (S, Element (Csr));
            US.Append (S, (1 => ASCII.LF));
            Csr := Next (Csr);
         end loop;
      end;
      return US.To_String (S);
   end Generate;

   ----------------------------------------------------------------
   --  validate (pf.rs:76)
   ----------------------------------------------------------------
   function Validate
     (Text   : String;
      Tmpdir : String;
      Pf_Validate : access function (Path : String) return Run_R)
     return Str_Result
   is
      Fd : Interfaces.C.int := -1;
      Unique : Boolean := False;
      P : US.Unbounded_String := US.Null_Unbounded_String;
      L : Sys.Op_Status;
      W : Sys.Op_Status;
   begin
      L := Acquire_Validation_Lock (Tmpdir, Fd, Unique);
      if not L.Ok then
         return (Ok => False, Err => L.Err);
      end if;
      begin
         if Unique then
            P := +Validation_Path (Tmpdir);
         else
            P := +(Tmpdir & "/validate.conf");
         end if;
         W := Sys.Atomic_Write (US.To_String (P), Text, 8#600#);
         if not W.Ok then
            Release_Validation_Lock (Fd);
            if Unique then
               Cleanup_Validation_File (P);
            end if;
            return (Ok => False, Err => W.Err);
         end if;
         declare
            function Run_Validation return Str_Result is
               R : constant Run_R := Pf_Validate (US.To_String (P));
            begin
               if not R.Ok then
                  return (Ok => False, Err => R.Err);
               end if;
               if R.Code = 0 then
                  return (Ok => True, Err => US.Null_Unbounded_String);
               end if;
               return (Ok => False,
                 Err => +"pfctl -n rejected ruleset: "
                         & Trim (US.To_String (R.Err)));
            end Run_Validation;
            R : Str_Result;
         begin
            R := Run_Validation;
            --  Preserve the legacy lock-holder artifact for read-back;
            --  remove only the contender's private file.
            Release_Validation_Lock (Fd);
            if Unique then
               Cleanup_Validation_File (P);
            end if;
            return R;
         end;
      exception
         when others =>
            --  Path construction and Atomic_Write are inside this handler:
            --  every exception after lock acquisition releases the descriptor.
            Release_Validation_Lock (Fd);
            if Unique and then P /= US.Null_Unbounded_String then
               Cleanup_Validation_File (P);
            end if;
            raise;
      end;
   end Validate;

   ----------------------------------------------------------------
   --  state_hash (pf.rs:91): marker lines filtered, PROVED hash
   ----------------------------------------------------------------
   function State_Hash
     (Pf_Rules : access function return Run_R)
     return Str_Result
   is
      R : constant Run_R := Pf_Rules.all;
   begin
      if not R.Ok then
         return (Ok => False, Err => R.Err);
      end if;
      if R.Code /= 0 then
         return (Ok => False,
           Err => +"pfctl -sr failed: "
                   & Trim (US.To_String (R.Err)));
      end if;
      declare
         Out_Text : constant String := US.To_String (R.Outp);
         Acc : US.Unbounded_String;
         Pos : Integer := Out_Text'First;
      begin
         while Pos <= Out_Text'Last loop
            declare
               Endl : Integer := Pos;
            begin
               while Endl <= Out_Text'Last
                 and then Out_Text (Endl) /= ASCII.LF
               loop
                  Endl := Endl + 1;
               end loop;
               declare
                  Raw : constant String := Out_Text (Pos .. Endl - 1);
                  Core : constant String :=
                    (if Raw'Length > 0
                       and then Raw (Raw'Last) = ASCII.CR
                     then Raw (Raw'First .. Raw'Last - 1)
                     else Raw);
               begin
                  --  .filter(|l| !l.contains("omnid_m_"))
                  if not Omnid.Boundary.Pf.Marker_Line (Core) then
                     US.Append (Acc, Core);
                     US.Append (Acc, (1 => ASCII.LF));
                  end if;
               end;
               Pos := Endl + 1;
            end;
         end loop;
         declare
            H : constant Sys.Hash_Result :=
              Sys.Sha256_Hex (US.To_String (Acc));
         begin
            if H.Ok then
               return (Ok => True, Err => +H.Hex);
            else
               --  the recorded bound (artifact-scale dumps only)
               return (Ok => False,
                 Err => +"sha256: input exceeds the recorded bound");
            end if;
         end;
      end;
   end State_Hash;

   ----------------------------------------------------------------
   --  is_enabled (pf.rs:108)
   ----------------------------------------------------------------
   function Is_Enabled
     (Pf_Info : access function return Run_R)
     return Bool_R
   is
      R : constant Run_R := Pf_Info.all;
   begin
      if not R.Ok then
         return (Ok => False, Value => False, Err => R.Err);
      end if;
      if R.Code /= 0 then
         return (Ok => False, Value => False,
           Err => +"pfctl -si failed: "
                   & Trim (US.To_String (R.Err)));
      end if;
      return (Ok => True,
              Value => Has_Sub (US.To_String (R.Outp),
                                "Status: Enabled"),
              Err => US.Null_Unbounded_String);
   end Is_Enabled;

   ----------------------------------------------------------------
   --  apply_cfg / apply (pf.rs:119, :131)
   ----------------------------------------------------------------
   function Apply
     (Text         : String;
      Boot_Artifact : String;
      Pf_Load      : access function (Path : String) return Run_R)
     return Str_Result
   is
      W : constant Sys.Op_Status :=
        Sys.Atomic_Write (Boot_Artifact, Text, 8#600#);
   begin
      if not W.Ok then
         return (Ok => False, Err => W.Err);
      end if;
      declare
         R : constant Run_R := Pf_Load (Boot_Artifact);
      begin
         if not R.Ok then
            return (Ok => False, Err => R.Err);
         end if;
         if R.Code /= 0 then
            return (Ok => False,
              Err => +"pfctl -f failed: "
                      & Trim (US.To_String (R.Err)));
         end if;
         return (Ok => True, Err => US.Null_Unbounded_String);
      end;
   end Apply;

   function Apply_Cfg
     (C            : Cfg.Config_T;
      Txn_Id       : String;
      Boot_Artifact : String;
      Pf_Load      : access function (Path : String) return Run_R)
     return Str_Result is
   begin
      return Apply (Generate (C, Txn_Id), Boot_Artifact, Pf_Load);
   end Apply_Cfg;

   ----------------------------------------------------------------
   --  verify (pf.rs:143)
   ----------------------------------------------------------------
   function Verify
     (Txn_Id  : String;
      Pf_Info : access function return Run_R;
      Pf_Rules : access function return Run_R)
     return Str_Result
   is
      En : constant Bool_R := Is_Enabled (Pf_Info);
   begin
      if not En.Ok then
         return (Ok => False, Err => En.Err);
      end if;
      if not En.Value then
         return (Ok => False, Err => +"pf is not enabled");
      end if;
      declare
         R : constant Run_R := Pf_Rules.all;
      begin
         if not R.Ok then
            return (Ok => False, Err => R.Err);
         end if;
         if R.Code /= 0 then
            return (Ok => False, Err => +"pfctl -sr failed");
         end if;
         if not Has_Sub (US.To_String (R.Outp),
                         "omnid_m_" & Txn_Id)
         then
            return (Ok => False,
              Err => +"marker rule for this transaction not present"
                      & " in live ruleset");
         end if;
         return (Ok => True, Err => US.Null_Unbounded_String);
      end;
   end Verify;

end Omnid.Pf;