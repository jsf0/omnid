with Omnid.Boundary.Text;
package body Omnid.Boundary.Control with SPARK_Mode is
   package Core renames Omnid.Control;
   use type Core.Decision_Kind;
   function Credential_From (S : String) return Credential is
      R : Credential;
   begin
      if S'Length in 16 .. 256 and then Text.Valid_Utf8 (S) then
         R.T.Len := S'Length;
         R.T.Bytes (1 .. S'Length) := S;
         R.Valid := True;
      end if;
      return R;
   end Credential_From;
   function External_Op (O : Core.Operation) return Operation is
     (case O is
         when Core.Op_Unknown => Op_Unknown,
         when Core.Op_Status => Op_Status,
         when Core.Op_Check => Op_Check,
         when Core.Op_Load => Op_Load,
         when Core.Op_Rollback => Op_Rollback,
         when Core.Op_Commit => Op_Commit,
         when Core.Op_Confirm => Op_Confirm,
         when Core.Op_Diff => Op_Diff,
         when Core.Op_History => Op_History,
         when Core.Op_Debug_Hash => Op_Debug_Hash,
         when Core.Op_Secret_Ls => Op_Secret_Ls,
         when Core.Op_Secret_Rm => Op_Secret_Rm,
         when Core.Op_Secret_Set => Op_Secret_Set,
         when Core.Op_Audit => Op_Audit,
         when Core.Op_Log => Op_Log);
   procedure Decode (Frame : String; Stored : Credential; Q : in out Request) is
      First_Byte : Natural := Max_Frame_Length + 1;
   begin
      Q.D := Rejected; Q.Op := Op_Unknown; Q.Invalid_Text := False;
      Q.Has_N := False; Q.N := 0; Q.F := (others => False);
      Q.A := (others => (0, 0)); Q.Buf := (others => ASCII.NUL);
      if Frame'First /= 1 or else Frame'Last < 0 or else Frame'Length > Q.Capacity then return; end if;
      if not Ready (Stored) then Q.D := Denied; return; end if;
      declare
         E : constant Core.Evaluation := Core.Evaluate (Frame, Stored.T);
      begin
         Q.Op := External_Op (E.Op);
         if E.Decision = Core.Denied then Q.D := Denied; return;
         elsif E.Decision /= Core.Accepted then return; end if;
         for I in Slot loop
            pragma Loop_Invariant (First_Byte in 1 .. Max_Frame_Length + 1);
            pragma Loop_Invariant (for all J in Slot =>
              (if Q.A (J).Len > 0 then Q.A (J).First >= First_Byte and then
                Q.A (J).First + Q.A (J).Len - 1 <= Frame'Length));
            declare S : constant Core.Field_Span := E.Args (I); begin
               if S.Ok and then S.Len > 0 then
                  --  Scalars were decoded by the original scan. Public text is
                  --  validated before copying; no re-scan or aliased raw payload.
                  if ((Q.Op = Op_Commit and then I = 2) or else
                      Q.Op in Op_Secret_Set | Op_Secret_Rm | Op_Load) and then
                    not Text.Valid_Utf8 (Frame (S.First .. S.First + S.Len - 1)) then
                     Q.Invalid_Text := True; return;
                  end if;
                  Q.A (I) := (S.First, S.Len);
                  First_Byte := Natural'Min (First_Byte, S.First);
               end if;
               Q.F (I) := E.Flags (I);
            end;
         end loop;
         if First_Byte <= Frame'Length then
            Q.Buf (First_Byte .. Frame'Length) := Frame (First_Byte .. Frame'Length);
         end if;
         Q.Has_N := E.Has_Number; Q.N := E.Number; Q.D := Accepted;
      end;
   end Decode;
end Omnid.Boundary.Control;
