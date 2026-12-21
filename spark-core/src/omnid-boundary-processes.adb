with Omnid.Boundary.Fields; with Omnid.Boundary.Ifconfig; with Omnid.Boundary.Paths;
package body Omnid.Boundary.Processes with SPARK_Mode is
   function Decimal (S : String; Max : Positive) return Boolean is
      V : Natural := 0;
   begin
      if S'Length not in 1 .. 10 or else S (S'First) = '0' then return False; end if;
      for C of S loop
         pragma Loop_Invariant (V <= Max);
         if C not in '0' .. '9' then return False; end if;
         declare D : constant Natural := Character'Pos (C) - Character'Pos ('0'); begin
            if D > Max or else V > (Max - D) / 10 then return False; end if;
            V := V * 10 + D;
         end;
      end loop;
      return True;
   end Decimal;
   function Graphic (S : String; Low, High : Positive) return Boolean is
     (S'Length in Low .. High and then S (S'First) /= '-' and then (for all C of S => C in '!' .. '~'));
   function Operator_Path (S : String) return Boolean is
   begin
      if S'Length not in 1 .. 4096 or else S (S'First) /= '/'
        or else not Graphic (S, 1, 4096)
      then
         return False;
      end if;
      for I in S'First .. S'Last - 1 loop
         if S (I) = '/' and then S (I + 1) = '/' then return False; end if;
         if I <= S'Last - 2 and then S (I) = '/' and then S (I + 1) = '.'
           and then S (I + 2) = '.'
         then
            if I = S'Last - 2 or else S (I + 3) = '/' then
               return False;
            end if;
         end if;
      end loop;
      return True;
   end Operator_Path;
   function Prefix_List (S : String) return Boolean is
      First : Positive;
   begin
      if S'Length = 0 or else S'Last = Integer'Last then return False; end if;
      First := S'First;
      for I in S'Range loop
         pragma Loop_Invariant (First in S'First .. I);
         if S (I) = ',' then
            if not Fields.Parse_Addr_Prefix (S (First .. I - 1)).Ok then return False; end if;
            First := I + 1;
         end if;
      end loop;
      return Fields.Parse_Addr_Prefix (S (First .. S'Last)).Ok;
   end Prefix_List;
   function Allowed (K : Action; Data : String; Ends : Offsets; N : Arity) return Boolean is
      function A (I : Slot) return String is (Element (Data, Ends, I));
   begin
      if Data'First /= 1 or else Data'Length > Max_Bytes or else
         (if N = 0 then Data'Length /= 0 else Ends (N) /= Data'Length) or else
         (for some I in 1 .. N => Ends (I) = 0 or else (I > 1 and then Ends (I) <= Ends (I - 1))) then return False; end if;
      case K is
         when If_Create =>
            return N = 2 and then
              Ifconfig.Valid_Name (A (1)) and then
              A (2) = "create";
         when If_Destroy =>
            return N = 2 and then
              Ifconfig.Valid_Name (A (1)) and then
              A (2) = "destroy";
         when If_Up =>
            return N = 2 and then
              Ifconfig.Valid_Name (A (1)) and then
              A (2) = "up";
         when If_Down =>
            return N = 2 and then
              Ifconfig.Valid_Name (A (1)) and then
              A (2) = "down";
         when If_Delete_Address =>
            return N = 4 and then
              Ifconfig.Valid_Name (A (1)) and then
              A (2) = "inet" and then
              Ifconfig.Valid_Address (A (3)) and then
              A (4) = "delete";
         when If_Mtu =>
            return N = 3 and then
              Ifconfig.Valid_Name (A (1)) and then
              A (2) = "mtu" and then
              Decimal (A (3), 1_000_000);
         when If_Description =>
            return N = 3 and then
              Ifconfig.Valid_Name (A (1)) and then
              A (2) = "description" and then
              Paths.Allowed (Paths.Description, A (3));
         when If_Autoconf =>
            return N = 3 and then
              Ifconfig.Valid_Name (A (1)) and then
              A (2) = "inet" and then
              A (3) in "autoconf" | "-autoconf";
         when Wg_Description =>
            return N = 5 and then
              Ifconfig.Valid_Name (A (1)) and then
              A (2) = "wgpeer" and then
              Fields.Allowed (Fields.Wg_Key, A (3)) and then
              A (4) = "wgdescr" and then
              Paths.Allowed (Paths.Description, A (5));
         when Wg_Key =>
            return N = 4 and then
              A (1) = "set" and then
              Ifconfig.Valid_Name (A (2)) and then
              A (3) = "private-key" and then
              A (4) = "/var/omnid-priv/wg-private.key";
         when Wg_Port =>
            return N = 4 and then
              A (1) = "set" and then
              Ifconfig.Valid_Name (A (2)) and then
              A (3) = "listen-port" and then
              Decimal (A (4), 65_535);
         when Wg_Remove =>
            return N = 5 and then
              A (1) = "set" and then
              Ifconfig.Valid_Name (A (2)) and then
              A (3) = "peer" and then
              Fields.Allowed (Fields.Wg_Key, A (4)) and then
              A (5) = "remove";
         when Pf_Test =>
            return N = 3 and then
              A (1) = "-n" and then
              A (2) = "-f" and then
              A (3) = "/var/omnid-priv/pf.conf";
         when Pf_Load =>
            return N = 2 and then
              A (1) = "-f" and then
              A (2) = "/var/omnid-priv/pf.conf";
         when Pf_Enable =>
            return N = 1 and then
              A (1) = "-e";
         when Pf_Rules =>
            return N = 1 and then
              A (1) = "-sr";
         when Pf_Info =>
            return N = 1 and then
              A (1) = "-si";
         when Chown_Tree =>
            return N = 4 and then
              A (1) = "-R" and then
              A (2) = "_omnid:_omnid" and then
              A (3) = "/var/omnid" and then
              A (4) = "/etc/omnid";
         when Chown_Iked =>
            return N = 2 and then
              A (1) = "root:wheel" and then
              A (2) = "/var/omnid/artifacts/iked.conf";
         when Chown_Gnmi =>
            return N = 2 and then
              A (1) = "root:wheel" and then
              A (2) = "/var/omnid/gnmi-token";
         when History_Prune =>
            return N in 14 .. 15 and then
              A (1) = "--history" and then A (2) = "/var/omnid/history" and then
              A (3) = "--archive" and then Operator_Path (A (4)) and then
              A (5) = "--committed" and then A (6) = "/var/omnid/committed.conf" and then
              A (7) = "--lock" and then A (8) = "/var/omnid/lock" and then
              A (9) = "--owner" and then A (10) = "_omnid:_omnid" and then
              A (11) = "--keep" and then Decimal (A (12), 1_000_000) and then
              A (13) = "--recovery" and then A (14) = "/var/omnid-priv/history-retention.json" and then
              (N = 14 or else A (15) = "--check");
         when History_Restore =>
            return N = 13 and then
              A (1) = "--history" and then A (2) = "/var/omnid/history" and then
              A (3) = "--archive" and then Operator_Path (A (4)) and then
              A (5) = "--lock" and then A (6) = "/var/omnid/lock" and then
              A (7) = "--owner" and then A (8) = "_omnid:_omnid" and then
              A (9) = "--replaced" and then Operator_Path (A (10)) and then
              A (11) = "--recovery" and then A (12) = "/var/omnid-priv/history-retention.json" and then
              A (13) = "--restore";
         when Dhcp_Test =>
            return N = 3 and then
              A (1) = "-n" and then
              A (2) = "-c" and then
              A (3) = "/var/omnid-priv/dhcpd.conf";
         when Unbound_Test =>
            return N = 1 and then
              A (1) = "/var/omnid-priv/unbound.conf";
         when Unbound_Start =>
            return N = 2 and then
              A (1) = "-c" and then
              A (2) = "/var/unbound/etc/unbound.conf";
         when Bgp_Test =>
            return N = 3 and then
              A (1) = "-n" and then
              A (2) = "-f" and then
              A (3) = "/var/omnid-priv/bgpd.conf";
         when Bgp_Start =>
            return N = 0;
         when Bgp_Reset =>
            return N = 3 and then
              A (1) = "neighbor" and then
              Fields.Allowed (Fields.Ip46, A (2)) and then
              A (3) = "clear";
         when Ike_Test =>
            return N = 3 and then
              A (1) = "-n" and then
              A (2) = "-f" and then
              A (3) = "/var/omnid-priv/iked-validate.conf";
         when Ike_Start =>
            return N = 0;
         when Ike_Reload =>
            return N = 1 and then
              A (1) = "reload";
         when Service_Probe =>
            return N = 2 and then
              A (1) = "-x" and then
              A (2) in "dhcpd" | "dhcpleased" | "unbound" | "bgpd" | "iked";
         when Service_Term =>
            return N = 2 and then
              A (1) = "-x" and then
              A (2) in "dhcpd" | "unbound" | "bgpd" | "iked";
         when Service_Kill =>
            return N = 3 and then
              A (1) = "-9" and then
              A (2) = "-x" and then
              A (3) in "dhcpd" | "unbound" | "bgpd" | "iked";
         when Bgp_Reload =>
            return N = 3 and then
              A (1) = "-HUP" and then
              A (2) = "-x" and then
              A (3) = "bgpd";
         when Knob_Get =>
            return N = 2 and then
              A (1) = "-n" and then
              Paths.Allowed (Paths.Knob, A (2));
         when Dhcp_Start =>
            return N in 1 .. 8 and then (for all I in 1 .. N => Ifconfig.Valid_Name (A (I)) and then
              (for all J in 1 .. I - 1 => A (I) /= A (J)) );
         when Knob_Set =>
            if N /= 1 then return False; end if;
            declare S : constant String := A (1); begin
               for I in S'Range loop
                  if S (I) = '=' then
                     return Paths.Allowed (Paths.Knob, S (S'First .. I - 1)) and then
                       Paths.Allowed (Paths.Knob_Value, S (I + 1 .. S'Last));
                  end if;
               end loop;
               return False;
            end;
         when If_Wlan =>
            -- Only the production hostname.if WLAN grammar, not an arbitrary ifconfig command.
            if N not in 10 | 12 | 14 or else not Ifconfig.Valid_Name (A (1)) or else A (2) /= "nwid"
              or else not Graphic (A (3), 1, 32) or else A (4) /= "wpakey" or else not Graphic (A (5), 8, 63)
              or else A (6) /= "chan" or else not Decimal (A (7), 65_535) or else A (8) /= "media"
              or else A (9) /= "autoselect" or else A (N) /= "up" then return False; end if;
            if N = 10 then return True; end if;
            if N = 12 and then A (10) = "mediaopt" then return A (11) = "hostap"; end if;
            return A (10) = "mode" and then Graphic (A (11), 1, 32) and then
              (N = 12 or else (A (12) = "mediaopt" and then A (13) = "hostap"));
         when Route_Get | Route_Add | Route_Delete =>
            if N not in 4 .. 6 or else A (1) /= "-n" or else A (2) /=
               (case K is when Route_Add => "add", when Route_Get => "get", when others => "delete") then return False; end if;
            declare I : constant Slot := (if A (3) = "-iface" then 4 else 3); begin
               return (if K /= Route_Add then I = 3 and then N = 4) and then N in I + 1 .. I + 2 and then
                 ((A (I) = "-host" and then Ifconfig.Valid_Address (A (I + 1))) or else
                  (A (I) = "-net" and then Fields.Parse_Addr_Prefix (A (I + 1)).Ok)) and then
                 (if N = I + 2 then Ifconfig.Valid_Address (A (N)));
            end;
         when Wg_Peer =>
            if N not in 6 .. 12 or else A (1) /= "set" or else not Ifconfig.Valid_Name (A (2))
              or else A (3) /= "peer" or else not Fields.Allowed (Fields.Wg_Key, A (4)) then return False; end if;
            declare I : Positive range 5 .. 13 := 5; begin
               if A (I) = "preshared-key" then
                  if A (I + 1) /= "/var/omnid-priv/wg-peer.psk" then return False; end if; I := I + 2;
               end if;
               if A (I) = "endpoint" then
                  if not Fields.Parse_Endpoint (A (I + 1)).Ok then return False; end if; I := I + 2;
               end if;
               if I + 1 > N or else A (I) /= "allowed-ips" or else not Prefix_List (A (I + 1)) then return False; end if;
               I := I + 2;
               return I = N + 1 or else (I + 1 = N and then A (I) = "persistent-keepalive" and then Decimal (A (I + 1), 3600));
            end;
      end case;
   end Allowed;
   procedure Seal (K : Action; Data : String; Ends : Offsets; N : Arity; P : in out Plan) is
   begin
      P.Ok := Data'Length <= P.Capacity and then Allowed (K, Data, Ends, N);
      if P.Ok then
         P.Op := K; P.N := N; P.Stops := Ends; P.Used := Data'Length;
         P.Buf (1 .. P.Used) := Data;
         pragma Assert (Data'First = 1 and then (if P.Used > 0 then Data'Last = P.Used)
                        and then P.Buf (1 .. P.Used) = Data);
      end if;
   end Seal;
end Omnid.Boundary.Processes;
