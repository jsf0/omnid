--  Omnid.Registry body — see omnid-registry.ads for the port map.
with Ada.Directories;
with Ada.Strings.Unbounded;
with Omnid.Bgpd;
with Omnid.Cfg;
with Omnid.Dhcpd;
with Omnid.Iface;
with Omnid.Iked;
with Omnid.Pf;
with Omnid.Resolver;
with Omnid.Route;
with Omnid.Sys;
with Omnid.Sysctl;
with Omnid.Unbound;
with Omnid.Wg;

package body Omnid.Registry is

   package Sysctl  renames Omnid.Sysctl;
   package Iface   renames Omnid.Iface;
   package Wg      renames Omnid.Wg;
   package Route   renames Omnid.Route;
   package Pf      renames Omnid.Pf;
   package Dhcpd   renames Omnid.Dhcpd;
   package Unbound renames Omnid.Unbound;
   package Bgpd    renames Omnid.Bgpd;
   package Iked    renames Omnid.Iked;
   package Resolver renames Omnid.Resolver;

   use type US.Unbounded_String;

   function "+"
     (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   function Txt (U : US.Unbounded_String) return String
     renames US.To_String;

   --  the per-package Str_Result -> registry Str_Result bridge
   --  (identical shapes, distinct types)
   function To_Reg_Sysctl  (R : Sysctl.Str_Result) return Str_Result
     is ((Ok => R.Ok, Err => R.Err));
   function To_Reg_Iface    (R : Iface.Str_Result) return Str_Result
     is ((Ok => R.Ok, Err => R.Err));
   function To_Reg_Wg       (R : Wg.Str_Result) return Str_Result
     is ((Ok => R.Ok, Err => R.Err));
   function To_Reg_Route    (R : Route.Str_Result) return Str_Result
     is ((Ok => R.Ok, Err => R.Err));
   function To_Reg_Pf       (R : Pf.Str_Result) return Str_Result
     is ((Ok => R.Ok, Err => R.Err));
   function To_Reg_Dhcpd    (R : Dhcpd.Str_Result) return Str_Result
     is ((Ok => R.Ok, Err => R.Err));
   function To_Reg_Unbound  (R : Unbound.Str_Result) return Str_Result
     is ((Ok => R.Ok, Err => R.Err));
   function To_Reg_Bgpd     (R : Bgpd.Str_Result) return Str_Result
     is ((Ok => R.Ok, Err => R.Err));
   function To_Reg_Iked     (R : Iked.Str_Result) return Str_Result
     is ((Ok => R.Ok, Err => R.Err));
   function To_Reg_Resolver (R : Resolver.Str_Result) return Str_Result
     is ((Ok => R.Ok, Err => R.Err));

   ----------------------------------------------------------------
   --  apply (mod.rs:33) — the dependency order IS the semantics
   ----------------------------------------------------------------
   function Apply
     (C      : Cfg.Config_T;
      Old    : Cfg.Config_T;
      Txn_Id : String;
      Paths  : Store_Paths_T;
      Ops    : Ops_Bundle) return Str_Result
   is
      R : Str_Result;
   begin
      R := To_Reg_Sysctl
        (Sysctl.Apply (C, Old, Txt (Paths.Sysctl_Boot_Artifact),
                       Ops.Sysctl_Show, Ops.Sysctl_Set));
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Iface
        (Iface.Apply (C, Old, Txt (Paths.Artifacts),
                      Ops.Iface_If_Show,
                      Ops.If_Create,
                      Ops.If_Destroy,
                      Ops.If_Up,
                      Ops.If_Down,
                      Ops.If_Alias,
                      Ops.If_Del_Addr,
                      Ops.If_Mtu,
                      Ops.If_Desc,
                      Ops.If_Autoconf,
                      Ops.If_Wlan_Apply));
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Wg
        (Wg.Apply (C, Old, Txt (Paths.Tmp),
                   Ops.Wg_If_Show,
                   Ops.Wg_Key,
                   Ops.Wg_Port,
                   Ops.Wg_Peer_Del,
                   Ops.Wg_Peer_Add,
                   Ops.Wg_Peer_Descr));
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Route
        (Route.Apply (C, Old,
                      Ops.Route_Get, Ops.Route_Add, Ops.Route_Del,
                      Ops.Route_Iface));
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Pf
        (Pf.Apply_Cfg (C, Txn_Id, Txt (Paths.Boot_Artifact),
                       Ops.Pf_Load));
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Dhcpd
        (Dhcpd.Apply (C, Old, Txt (Paths.Dhcpd_Boot_Artifact),
                      Ops.Dhcpd_Running, Ops.Dhcpd_Stop,
                      Ops.Dhcpd_Start));
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Unbound
        (Unbound.Apply_With_Files
          (C, Old, Txt (Paths.Unbound_Boot_Artifact), "/var/unbound/etc",
           Ops.Unbound_Running, Ops.Unbound_Stop, Ops.Unbound_Start,
           Ops.Unbound_File_Publish, Ops.Unbound_File_Delete));
      if not R.Ok then
         return R;
      end if;
      --  bgpd after the resolver: it installs learned routes into
      --  the FIB, so resolution should already be converged.
      --  (The registry calls the adapters in this order; the
      --  comment carries the source's reasoning.)
      R := To_Reg_Bgpd
        (Bgpd.Apply (C, Old, Txt (Paths.Bgpd_Boot_Artifact),
                     Ops.Bgpd_Running, Ops.Bgpd_Stop,
                     Ops.Bgpd_Start, Ops.Bgpd_Reload,
                     Ops.Bgpd_Neighbor_Reset));
      if not R.Ok then
         return R;
      end if;
      --  iked after bgpd: IPsec SAs/flows via PF_KEY, same
      --  reasoning.
      R := To_Reg_Iked
        (Iked.Apply (C, Old, Txt (Paths.Iked_Boot_Artifact),
                    Ops.Iked_Running, Ops.Iked_Show,
                    Ops.Iked_Deploy, Ops.Iked_Stop,
                    Ops.Iked_Start, Ops.Iked_Reload));
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Resolver
        (Resolver.Apply (C, Old,
                         Txt (Paths.Dhcpleased_Artifact),
                         Txt (Paths.Resolv_Artifact),
                         Txt (Paths.Resolv_Seed),
                         Ops.Resolv_Show, Ops.Resolv_Running,
                         Ops.Resolv_Deploy));
      return R;
   end Apply;

   ----------------------------------------------------------------
   --  prune_txn_archives (mod.rs:66)
   ----------------------------------------------------------------
   function Is_Hex_Digit (C : Character) return Boolean is
     (C in '0' .. '9' or else C in 'a' .. 'f' or else C in 'A' .. 'F');

   procedure Prune_Txn_Archives (Artifacts : String) is
      use Ada.Directories;
      use Cfg.Str_Vector;
      Names : Cfg.Str_Vector.Vector;
      Search : Search_Type;

      function Starts_With (S : String; Lit : String) return Boolean is
        (S'Length >= Lit'Length
           and then S (S'First .. S'First + Lit'Length - 1) = Lit);

   begin
      begin
         Start_Search (Search, Artifacts, "");
      exception
         when Name_Error =>
            return;   --  read_dir Err: nothing to prune
      end;
      while More_Entries (Search) loop
         declare
            Ent : Directory_Entry_Type;
         begin
            Get_Next_Entry (Search, Ent);
            Append (Names, Simple_Name (Ent));
         end;
      end loop;
      End_Search (Search);

      declare
         C : Cursor := First (Names);
      begin
         while Has_Element (C) loop
            declare
               Name : constant String := Element (C);
               Rest : constant String :=
                 (if Starts_With (Name, "pf-")
                  then Name (Name'First + 3 .. Name'Last)
                  elsif Starts_With (Name, "dhcpd-")
                  then Name (Name'First + 6 .. Name'Last)
                  elsif Starts_With (Name, "unbound-")
                  then Name (Name'First + 8 .. Name'Last)
                  else "");
               Is_Txn : constant Boolean :=
                 (Rest'Length >= 6
                    and then Rest (Rest'First) = 't'
                    and then Rest (Rest'Last - 4 .. Rest'Last)
                               = ".conf"
                    and then Rest'Length - 5 >= 2);
               --  Id = Rest minus ".conf": len >= 2, starts 't',
               --  Id (2 ..) all hex
               Id : constant String :=
                 (if Rest'Length >= 6
                    and then Rest (Rest'Last - 4 .. Rest'Last)
                               = ".conf"
                  then Rest (Rest'First .. Rest'Last - 5)
                  else "");
               Id_Ok : constant Boolean :=
                 (Id'Length >= 2
                    and then Id (Id'First) = 't'
                    and then (for all J in Id'First + 1 .. Id'Last =>
                                Is_Hex_Digit (Id (J))));
            begin
               pragma Unreferenced (Is_Txn);
               if Rest'Length > 0 and then Id_Ok then
                  --  the remove is best-effort (the `let _ =`)
                  if Exists (Artifacts & "/" & Name) then
                     Delete_File (Artifacts & "/" & Name);
                  end if;
               end if;
            end;
            C := Next (C);
         end loop;
      end;
   end Prune_Txn_Archives;

   ----------------------------------------------------------------
   --  validate (mod.rs:91)
   ----------------------------------------------------------------
   function Validate
     (C       : Cfg.Config_T;
      Tmp_Dir : String;
      Ops     : Ops_Bundle) return Str_Result
   is
      R : Str_Result;
   begin
      R := To_Reg_Iface (Iface.Validate (C, Ops.Iface_If_Show));
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Wg (Wg.Validate (C));
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Route (Route.Validate (C, Ops.Route_Iface));
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Sysctl (Sysctl.Validate (C, Ops.Sysctl_Show));
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Resolver
        (Resolver.Validate (C, Ops.Resolv_Show,
                            Ops.Resolv_Running));
      if not R.Ok then
         return R;
      end if;
      declare
         Text : constant String := Pf.Generate (C, "validate00");
      begin
         R := To_Reg_Pf
           (Pf.Validate (Text, Tmp_Dir, Ops.Pf_Validate));
      end;
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Dhcpd (Dhcpd.Validate (C, Tmp_Dir,
                                         Ops.Dhcpd_Test));
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Unbound
        (Unbound.Validate (C, Tmp_Dir, Ops.Unbound_Test,
                           Ops.Unbound_Iface));
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Bgpd (Bgpd.Validate (C, Tmp_Dir, Ops.Bgpd_Test));
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Iked (Iked.Validate (C, Ops.Iked_Test));
      return R;
   end Validate;

   ----------------------------------------------------------------
   --  verify (mod.rs:107)
   ----------------------------------------------------------------
   function Verify
     (C      : Cfg.Config_T;
      Txn_Id : String;
      Paths  : Store_Paths_T;
      Ops    : Ops_Bundle) return Str_Result
   is
      R : Str_Result;
   begin
      R := To_Reg_Iface
        (Iface.Verify (C, Txt (Paths.Artifacts),
                       Ops.Iface_If_Show));
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Wg (Wg.Verify (C, Ops.Wg_If_Show));
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Route
        (Route.Verify (C, Ops.Route_Get, Ops.Route_Iface));
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Sysctl
        (Sysctl.Verify (C, Txt (Paths.Sysctl_Boot_Artifact),
                        Ops.Sysctl_Show));
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Pf
        (Pf.Verify (Txn_Id, Ops.Pf_Info, Ops.Pf_Rules));
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Dhcpd
        (Dhcpd.Verify (C, Txt (Paths.Dhcpd_Boot_Artifact),
                       Ops.Dhcpd_Running));
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Unbound
        (Unbound.Verify_Files
          (C, Txt (Paths.Unbound_Boot_Artifact), "/var/unbound/etc",
           Ops.Unbound_Running));
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Bgpd
        (Bgpd.Verify (C, Txt (Paths.Bgpd_Boot_Artifact),
                      Ops.Bgpd_Running));
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Iked
        (Iked.Verify (C, Txt (Paths.Iked_Boot_Artifact),
                      Ops.Iked_Running, Ops.Iked_Show));
      if not R.Ok then
         return R;
      end if;
      R := To_Reg_Resolver
        (Resolver.Verify (C, Txt (Paths.Dhcpleased_Artifact),
                         Txt (Paths.Resolv_Seed),
                         Ops.Resolv_Show, Ops.Resolv_Running));
      return R;
   end Verify;

   ----------------------------------------------------------------
   --  universe (mod.rs:128)
   ----------------------------------------------------------------
   --  ordered-map iteration is already sorted; inserting the
   --  old-only keys in order keeps the vector sorted (the merge
   --  of two sorted key sets — Rust's sort() is a no-op here)
   procedure Insert_Sorted (V : in out Cfg.Str_Vector.Vector;
                            S : String)
   is
      use Cfg.Str_Vector;
      C   : Cursor := First (V);
      Pos : Positive := 1;
   begin
      while Has_Element (C) and then Element (C) < S loop
         C := Next (C);
         Pos := Pos + 1;
      end loop;
      if Has_Element (C) and then Element (C) = S then
         return;   --  already present
      end if;
      Insert (V, Pos, S);
   end Insert_Sorted;

   function Universe (C : Cfg.Config_T; Old : Cfg.Config_T)
     return Universe_T
   is
      U : Universe_T;
   begin
      declare
         use Cfg.Iface_Maps;
         Csr : Cursor := First (C.Interfaces);
      begin
         while Has_Element (Csr) loop
            Cfg.Str_Vector.Append (U.Ifaces, Key (Csr));
            Csr := Next (Csr);
         end loop;
      end;
      declare
         use Cfg.Iface_Maps;
         Csr : Cursor := First (Old.Interfaces);
      begin
         while Has_Element (Csr) loop
            Insert_Sorted (U.Ifaces, Key (Csr));
            Csr := Next (Csr);
         end loop;
      end;
      declare
         use Cfg.Wg_Maps;
         Csr : Cursor := First (C.Wireguard);
      begin
         while Has_Element (Csr) loop
            Cfg.Str_Vector.Append (U.Wgs, Key (Csr));
            Csr := Next (Csr);
         end loop;
      end;
      declare
         use Cfg.Wg_Maps;
         Csr : Cursor := First (Old.Wireguard);
      begin
         while Has_Element (Csr) loop
            Insert_Sorted (U.Wgs, Key (Csr));
            Csr := Next (Csr);
         end loop;
      end;
      declare
         use Cfg.Route_Maps;
         Csr : Cursor := First (C.Routing.Static_Routes);
      begin
         while Has_Element (Csr) loop
            Cfg.Str_Vector.Append (U.Prefixes, Key (Csr));
            Csr := Next (Csr);
         end loop;
      end;
      declare
         use Cfg.Route_Maps;
         Csr : Cursor := First (Old.Routing.Static_Routes);
      begin
         while Has_Element (Csr) loop
            Insert_Sorted (U.Prefixes, Key (Csr));
            Csr := Next (Csr);
         end loop;
      end;
      return U;
   end Universe;

   ----------------------------------------------------------------
   --  hash_universe_preimage (mod.rs:169) / combined hashes
   ----------------------------------------------------------------
   function Hash_Universe_Preimage
     (Ifaces   : Cfg.Str_Vector.Vector;
      Wgs      : Cfg.Str_Vector.Vector;
      Prefixes : Cfg.Str_Vector.Vector;
      Paths    : Store_Paths_T;
      Ops      : Ops_Bundle) return Str_Result
   is
      S : US.Unbounded_String;
      use Cfg.Str_Vector;
      C : Cursor;
   begin
      declare
         PH : constant Pf.Str_Result :=
           Pf.State_Hash (Ops.Pf_Rules);
      begin
         if not PH.Ok then
            return (Ok => False, Err => PH.Err);
         end if;
         US.Append (S, "pf=" & Txt (PH.Err) & ASCII.LF);
      end;
      C := First (Ifaces);
      while Has_Element (C) loop
         declare
            Line : constant Iface.Str_Result := Iface.State_Line (Element (C),
                                        Txt (Paths.Artifacts),
                                        Ops.Iface_If_Show);
         begin
            if not Line.Ok then return (Ok => False, Err => Line.Err); end if;
            US.Append (S, "if:" & Element (C) & "=" & Txt (Line.Err) & ASCII.LF);
         end;
         C := Next (C);
      end loop;
      C := First (Wgs);
      while Has_Element (C) loop
         declare
            Line : constant Wg.Str_Result := Wg.State_Line (Element (C),
                                    Ops.Wg_If_Show);
         begin
            if not Line.Ok then return (Ok => False, Err => Line.Err); end if;
            US.Append (S, "wg:" & Element (C) & "=" & Txt (Line.Err) & ASCII.LF);
         end;
         C := Next (C);
      end loop;
      C := First (Prefixes);
      while Has_Element (C) loop
         declare
            GL : constant Route.Str_Result :=
              Route.Get_Line (Element (C), Ops.Route_Get);
         begin
            if not GL.Ok then
               return (Ok => False, Err => GL.Err);
            end if;
            US.Append (S, "rt:" & Element (C) & "="
                       & Txt (GL.Err) & ASCII.LF);
         end;
         C := Next (C);
      end loop;
      US.Append (S, "dhcpd="
                 & Dhcpd.State_Line (Txt (Paths.Dhcpd_Boot_Artifact),
                                     Ops.Dhcpd_Running)
                 & ASCII.LF);
      US.Append (S, "unbound="
                 & Unbound.State_Line
                     (Txt (Paths.Unbound_Boot_Artifact),
                      Ops.Unbound_Running)
                 & ASCII.LF);
      US.Append (S, "bgpd="
                 & Bgpd.State_Line (Txt (Paths.Bgpd_Boot_Artifact),
                                    Ops.Bgpd_Running)
                 & ASCII.LF);
      US.Append (S, "iked="
                 & Iked.State_Line (Txt (Paths.Iked_Boot_Artifact),
                                    Ops.Iked_Running,
                                    Ops.Iked_Show)
                 & ASCII.LF);
      declare
         SL : constant Sysctl.Str_Result :=
           Sysctl.State_Line (Txt (Paths.Sysctl_Boot_Artifact),
                              Ops.Sysctl_Show);
      begin
         if not SL.Ok then
            return (Ok => False, Err => SL.Err);
         end if;
         US.Append (S, "sysctl=" & Txt (SL.Err) & ASCII.LF);
      end;
      US.Append (S, "resolver="
                 & Resolver.State_Line (Txt (Paths.Resolv_Artifact),
                                        Ops.Resolv_Running)
                 & ASCII.LF);
      return (Ok => True, Err => S);
   end Hash_Universe_Preimage;

   function Hash_Universe_Preimage
     (C        : Cfg.Config_T;
      Ifaces   : Cfg.Str_Vector.Vector;
      Wgs      : Cfg.Str_Vector.Vector;
      Prefixes : Cfg.Str_Vector.Vector;
      Paths    : Store_Paths_T;
      Ops      : Ops_Bundle) return Str_Result
   is
      Base : constant Str_Result :=
        Hash_Universe_Preimage (Ifaces, Wgs, Prefixes, Paths, Ops);
   begin
      if not Base.Ok then
         return Base;
      end if;
      return
        (Ok => True,
         Err => Base.Err
           & Unbound.State_File_Lines (C, "/var/unbound/etc"));
   end Hash_Universe_Preimage;

   function Hash_State_Preimage (Pre : Str_Result) return Str_Result is
   begin
      if not Pre.Ok then
         return Pre;
      end if;
      declare
         H : constant Omnid.Sys.Hash_Result :=
           Omnid.Sys.Sha256_Hex (Txt (Pre.Err));
      begin
         if H.Ok then
            return (Ok => True, Err => +H.Hex);
         end if;
         return (Ok => False,
           Err => +"sha256: input exceeds the recorded bound");
      end;
   end Hash_State_Preimage;

   function Combined_Hash_Universe
     (Ifaces   : Cfg.Str_Vector.Vector;
      Wgs      : Cfg.Str_Vector.Vector;
      Prefixes : Cfg.Str_Vector.Vector;
      Paths    : Store_Paths_T;
      Ops      : Ops_Bundle) return Str_Result
   is
   begin
      return Hash_State_Preimage
        (Hash_Universe_Preimage (Ifaces, Wgs, Prefixes, Paths, Ops));
   end Combined_Hash_Universe;

   function Combined_Hash_Universe
     (C        : Cfg.Config_T;
      Ifaces   : Cfg.Str_Vector.Vector;
      Wgs      : Cfg.Str_Vector.Vector;
      Prefixes : Cfg.Str_Vector.Vector;
      Paths    : Store_Paths_T;
      Ops      : Ops_Bundle) return Str_Result
   is
   begin
      return Hash_State_Preimage
        (Hash_Universe_Preimage (C, Ifaces, Wgs, Prefixes, Paths, Ops));
   end Combined_Hash_Universe;

   function Combined_Hash
     (C     : Cfg.Config_T;
      Old   : Cfg.Config_T;
      Paths : Store_Paths_T;
      Ops   : Ops_Bundle) return Str_Result
   is
      U : constant Universe_T := Universe (C, Old);
   begin
      return Combined_Hash_Universe
        (C, U.Ifaces, U.Wgs, U.Prefixes, Paths, Ops);
   end Combined_Hash;

   ----------------------------------------------------------------
   --  drift_report (mod.rs:226) — SORTED keys (serde_json)
   ----------------------------------------------------------------
   function Drift_Report
     (C     : Cfg.Config_T;
      Old   : Cfg.Config_T;
      Paths : Store_Paths_T;
      Ops   : Ops_Bundle) return String
   is
   begin
      --  alphabetical: bgpd, dhcpd, iked, interfaces, resolver,
      --  routes, sysctl, unbound, wireguard
      return "{"
        & """bgpd"":" & Bgpd.Drift (C, Old,
                                    Txt (Paths.Bgpd_Boot_Artifact),
                                    Ops.Bgpd_Running)
        & ",""dhcpd"":" & Dhcpd.Drift (C, Old,
                                        Txt (Paths.Dhcpd_Boot_Artifact),
                                        Ops.Dhcpd_Running)
        & ",""iked"":" & Iked.Drift (C, Old,
                                      Txt (Paths.Iked_Boot_Artifact),
                                      Ops.Iked_Running,
                                      Ops.Iked_Show)
        & ",""interfaces"":" & Iface.Drift (C, Old,
                                             Txt (Paths.Artifacts),
                                             Ops.Iface_If_Show)
        & ",""resolver"":" & Resolver.Drift
                               (C,
                                Txt (Paths.Dhcpleased_Artifact),
                                Txt (Paths.Resolv_Seed),
                                Ops.Resolv_Show,
                                Ops.Resolv_Running)
        & ",""routes"":" & Route.Drift (C, Old,
                                         Ops.Route_Get,
                                         Ops.Route_Iface)
        & ",""sysctl"":" & Sysctl.Drift (C,
                                          Txt (Paths.Sysctl_Boot_Artifact),
                                          Ops.Sysctl_Show)
        & ",""unbound"":" & Unbound.Drift_Files (C, Old,
                                             Txt (Paths.Unbound_Boot_Artifact),
                                             "/var/unbound/etc",
                                            Ops.Unbound_Running)
        & ",""wireguard"":" & Wg.Drift (C, Old,
                                        Ops.Wg_If_Show)
        & "}";
   end Drift_Report;

end Omnid.Registry;
