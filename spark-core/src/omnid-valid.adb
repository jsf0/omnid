package body Omnid.Valid with SPARK_Mode is

   ---------------
   -- Valid_Mac --
   ---------------

   --  Straight-line: the layout is fixed, so one pass both checks
   --  the grammar and builds the normalized image.
   function Valid_Mac (S : String) return Mac_Result is
   begin
      if S'Length /= 17 then
         return (Ok => False);
      end if;

      declare
         T : String (1 .. 17) := (others => ' ');
      begin
         for K in 1 .. 17 loop
            pragma Loop_Invariant
              (for all J in 1 .. K - 1 =>
                 (if J in 3 | 6 | 9 | 12 | 15
                  then T (J) = ':'
                  else T (J)
                       = (if S (S'First + J - 1) in 'A' .. 'F'
                          then Character'Val
                                 (Character'Pos (S (S'First + J - 1))
                                  + 32)
                          else S (S'First + J - 1))));
            pragma Loop_Invariant
              (for all P in S'First .. S'First + K - 2 =>
                 (if P in S'First + 2 | S'First + 5 | S'First + 8
                     | S'First + 11 | S'First + 14
                  then S (P) = ':'
                  else Is_Hex (S (P))));
            if K in 3 | 6 | 9 | 12 | 15 then
               if S (S'First + K - 1) /= ':' then
                  return (Ok => False);
               end if;
               T (K) := ':';
            elsif not Is_Hex (S (S'First + K - 1)) then
               return (Ok => False);
            elsif S (S'First + K - 1) in 'A' .. 'F' then
               T (K) := Character'Val
                          (Character'Pos (S (S'First + K - 1)) + 32);
            else
               T (K) := S (S'First + K - 1);
            end if;
         end loop;

         --  T is the lowercase image: a canonical form
         pragma Assert (Mac_Layout (T));
         pragma Assert
           (for all K in 1 .. 17 => T (K) not in 'A' .. 'F');
         return (Ok => True, Text => T);
      end;
   end Valid_Mac;

   --------------------
   -- Valid_Hostname --
   --------------------

   --  Pass 1: the pointwise label grammar.  Each iteration checks
   --  the PREVIOUS position's condition (its neighbors are all
   --  already known — checking position J's condition would read
   --  the unchecked S (J + 1)); the last position is checked after
   --  the loop.
   --  Pass 2: the 63-byte label bound as a run-length scan.
   function Valid_Hostname (S : String) return Boolean is
   begin
      if S'Length = 0 or else S'Length > 253 then
         return False;
      end if;

      if S'Length >= 2 then
         for J in S'First + 1 .. S'Last loop
            pragma Loop_Invariant
              (for all K in S'First .. J - 2 =>
                 (if S (K) = '.'
                  then K > S'First
                       and then Is_Alnum (S (K - 1))
                       and then Is_Alnum (S (K + 1))
                  elsif K = S'First or else S (K - 1) = '.'
                  then Is_Alnum (S (K))
                  elsif S (K + 1) = '.'
                  then Is_Alnum (S (K))
                  else Is_Alnum (S (K)) or else S (K) = '-'));
            --  the condition at J - 1 (neighbors <= J, all known)
            if S (J - 1) = '.' then
               if J - 1 = S'First
                 or else not Is_Alnum (S (J - 2))
                 or else not Is_Alnum (S (J))
               then
                  return False;
               end if;
            elsif J - 1 = S'First or else S (J - 2) = '.' then
               if not Is_Alnum (S (J - 1)) then
                  return False;
               end if;
            elsif S (J) = '.' then
               if not Is_Alnum (S (J - 1)) then
                  return False;
               end if;
            elsif not (Is_Alnum (S (J - 1))
                       or else S (J - 1) = '-')
            then
               return False;
            end if;
         end loop;
      end if;

      --  the LAST position: a dot is always invalid there, and the
      --  label-end rule requires alnum in every remaining case
      if S (S'Last) = '.' or else not Is_Alnum (S (S'Last)) then
         return False;
      end if;

      --  Pass 2: no run of 64 dot-free bytes (label <= 63)
      declare
         Run : Natural := 0;
      begin
         for J in S'Range loop
            pragma Loop_Invariant (Run <= 63);
            pragma Loop_Invariant
              (for all P in J - Run .. J - 1 => S (P) /= '.');
            pragma Loop_Invariant
              (Run = J - S'First
               or else (S (J - 1 - Run) = '.' and then J - 1 - Run
                        >= S'First));
            pragma Loop_Invariant
              (for all K in S'First .. J - 1 =>
                 (if K + 63 <= J - 1
                  then (for some P in K .. K + 63 => S (P) = '.')));
            if S (J) = '.' then
               Run := 0;
            else
               Run := Run + 1;
               if Run > 63 then
                  return False;
               end if;
            end if;
         end loop;
      end;

      return True;
   end Valid_Hostname;

   ----------------
   -- Parse_Port --
   ----------------

   --  The Omnid.Net.Parse_Octet pattern, generalized: the case-fold
   --  invariant (0..5 completed digits), the 65535 cap, and the
   --  survival invariant excluding length >= 6 with a nonzero lead.
   function Parse_Port (S : String) return Omnid.Net.Ipv4_Result is
      V    : Omnid.Net.U32 := 0;
   begin
      if S'Length = 0 then
         return (Ok => False);
      end if;

      for J in S'Range loop
         pragma Loop_Invariant (V <= 65535);
         pragma Loop_Invariant
           (for all K in S'First .. J - 1 => Omnid.Net.Is_Digit (S (K)));
         pragma Loop_Invariant
           (case J - S'First is
               when 0 =>
                  V = 0,
               when 1 =>
                  V = Omnid.Net.Digit_Val (S (S'First)),
               when 2 =>
                  V = 10 * Omnid.Net.Digit_Val (S (S'First))
                      + Omnid.Net.Digit_Val (S (S'First + 1)),
               when 3 =>
                  V = 100 * Omnid.Net.Digit_Val (S (S'First))
                      + 10 * Omnid.Net.Digit_Val (S (S'First + 1))
                      + Omnid.Net.Digit_Val (S (S'First + 2)),
               when 4 =>
                  V = 1000 * Omnid.Net.Digit_Val (S (S'First))
                      + 100 * Omnid.Net.Digit_Val (S (S'First + 1))
                      + 10 * Omnid.Net.Digit_Val (S (S'First + 2))
                      + Omnid.Net.Digit_Val (S (S'First + 3)),
               when 5 =>
                  V = 10000 * Omnid.Net.Digit_Val (S (S'First))
                      + 1000 * Omnid.Net.Digit_Val (S (S'First + 1))
                      + 100 * Omnid.Net.Digit_Val (S (S'First + 2))
                      + 10 * Omnid.Net.Digit_Val (S (S'First + 3))
                      + Omnid.Net.Digit_Val (S (S'First + 4)),
               when others =>
                  True);
         pragma Loop_Invariant
           --  survival: passing the 6th digit means the lead is '0'
           --  (a lead of '1'..'9' forces V >= 10000 at the 6th
           --  update, which the > 65535 check rejects inside the
           --  loop)
           (if J - S'First >= 6 then S (S'First) = '0');
         if Omnid.Net.Is_Digit (S (J)) then
            V := V * 10
                  + (Character'Pos (S (J)) - Character'Pos ('0'));
            if V > 65535 then
               return (Ok => False);
            end if;
         else
            return (Ok => False);
         end if;
      end loop;

      --  L1 strict grammar + the nonzero port: the first digit is
      --  '1'..'9' (kills leading zeros and the zero port together)
      if S (S'First) not in '1' .. '9' then
         return (Ok => False);
      end if;
      return (Ok => True, Value => V);
   end Parse_Port;

   -------------------
   -- Parse_Endpoint --
   -------------------

   --  rsplit_once(':'): find the LAST colon, then check host and
   --  port against it.
   function Parse_Endpoint (S : String) return Endpoint_Result is
      Q : Natural := 0;
   begin
      if S'Length = 0 then
         return (Ok => False);
      end if;

      for J in S'Range loop
         pragma Loop_Invariant
           (Q = 0
            or else (Q >= S'First and then Q <= J - 1
                     and then S (Q) = ':'));
         pragma Loop_Invariant
           (if Q = 0 then
              (for all K in S'First .. J - 1 => S (K) /= ':')
            else
              (for all K in Q + 1 .. J - 1 => S (K) /= ':'));
         if S (J) = ':' then
            Q := J;
         end if;
      end loop;

      if Q = 0 then
         --  no colon at all
         return (Ok => False);
      end if;

      --  the host (before the LAST colon)
      declare
         Host : constant String := S (S'First .. Q - 1);
      begin
         if not (Omnid.Net.Parse_Ipv4 (Host).Ok
                 or else Valid_Hostname (Host))
         then
            return (Ok => False);
         end if;

         --  the port (after the LAST colon)
         declare
            PR : constant Omnid.Net.Ipv4_Result :=
                   Parse_Port (S (Q + 1 .. S'Last));
         begin
            if not PR.Ok then
               return (Ok => False);
            end if;
            return (Ok => True,
                    Colon => Q,
                    Port  => Port_T (Natural (PR.Value)));
         end;
      end;
   end Parse_Endpoint;

   ------------------------
   -- Valid_Md5_Password --
   ------------------------

   function Valid_Md5_Password (S : String) return Boolean is
   begin
      if S'Length = 0 or else S'Length > 80 then
         return False;
      end if;
      for J in S'Range loop
         pragma Loop_Invariant
           (for all K in S'First .. J - 1 =>
              (Is_Graphic (S (K))
               and then S (K) /= '"'
               and then S (K) /= '\'));
         if not Is_Graphic (S (J))
           or else S (J) = '"'
           or else S (J) = '\'
         then
            return False;
         end if;
      end loop;
      return True;
   end Valid_Md5_Password;

   ----------------------
   -- Valid_Secret_Name --
   ----------------------

   function Valid_Secret_Name (S : String) return Boolean is
   begin
      if S'Length = 0 or else S'Length > 48 then
         return False;
      end if;
      if not Is_Alnum (S (S'First)) then
         return False;
      end if;
      for J in S'Range loop
         pragma Loop_Invariant
           (for all K in S'First .. J - 1 =>
              (Is_Alnum (S (K))
               or else S (K) = '.'
               or else S (K) = '-'
               or else S (K) = '_'));
         pragma Loop_Invariant
           (for all K in S'First .. J - 2 =>
              (not (S (K) = '.' and then S (K + 1) = '.')));
         if not (Is_Alnum (S (J))
                 or else S (J) = '.'
                 or else S (J) = '-'
                 or else S (J) = '_')
         then
            return False;
         end if;
         if J > S'First
           and then S (J - 1) = '.'
           and then S (J) = '.'
         then
            return False;
         end if;
      end loop;
      return True;
   end Valid_Secret_Name;

   ----------------------
   -- Valid_Secret_Path --
   ----------------------

   function Valid_Secret_Path (S : String) return Boolean is
   begin
      if S'Length < Secrets_Dir'Length + 2 then
         return False;
      end if;
      if S (S'First .. S'First + Secrets_Dir'Length - 1)
        /= Secrets_Dir
      then
         return False;
      end if;
      if S (S'First + Secrets_Dir'Length) /= '/' then
         return False;
      end if;
      return
        Valid_Secret_Name
          (S (S'First + Secrets_Dir'Length + 1 .. S'Last));
   end Valid_Secret_Path;

   ------------------------
   -- Valid_Wg_Iface_Name --
   ------------------------

   function Valid_Wg_Iface_Name (S : String) return Boolean is
   begin
      if S'Length < 3 or else S'Length > 15 then
         return False;
      end if;
      if S (S'First) /= 'w' or else S (S'First + 1) /= 'g' then
         return False;
      end if;
      for J in S'First + 2 .. S'Last loop
         pragma Loop_Invariant
           (for all K in S'First + 2 .. J - 1 =>
              Omnid.Net.Is_Digit (S (K)));
         if not Omnid.Net.Is_Digit (S (J)) then
            return False;
         end if;
      end loop;
      return True;
   end Valid_Wg_Iface_Name;

   --------------------------
   -- Valid_Pf_Table_Entry --
   --------------------------

   function Valid_Pf_Table_Entry (S : String) return Boolean is
   begin
      if S'Length = 0 or else S'Length > 255 then
         return False;
      end if;
      for J in S'Range loop
         pragma Loop_Invariant
           (for all K in S'First .. J - 1 =>
              (Is_Alnum (S (K))
               or else S (K) = '.'
               or else S (K) = ':'
               or else S (K) = '/'
               or else S (K) = '-'
               or else S (K) = '_'));
         if not (Is_Alnum (S (J))
                 or else S (J) = '.'
                 or else S (J) = ':'
                 or else S (J) = '/'
                 or else S (J) = '-'
                 or else S (J) = '_')
         then
            return False;
         end if;
      end loop;
      return True;
   end Valid_Pf_Table_Entry;

   ------------------
   -- Valid_Pf_Net --
   ------------------

   function Valid_Pf_Net (S : String) return Boolean is
   begin
      if S'Length = 0 or else S'Length > 64 then
         return False;
      end if;
      for J in S'Range loop
         pragma Loop_Invariant
           (for all K in S'First .. J - 1 =>
              (Is_Alnum (S (K))
               or else S (K) = '.'
               or else S (K) = ':'
               or else S (K) = '/'));
         if not (Is_Alnum (S (J))
                 or else S (J) = '.'
                 or else S (J) = ':'
                 or else S (J) = '/')
         then
            return False;
         end if;
      end loop;
      return True;
   end Valid_Pf_Net;

end Omnid.Valid;
