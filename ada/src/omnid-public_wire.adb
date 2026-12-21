with Omnid.Boundary.Public_Output; with Omnid.Boundary.Text; with Omnid.Proto;
with Ada.Strings.Unbounded; with Interfaces;
with Omnid.Boundary.Public_Values; with Omnid.Public_Event;
package body Omnid.Public_Wire is
   package O renames Omnid.Boundary.Public_Output; package B renames Omnid.Boundary.Commands;
   package J renames Omnid.Jsonx; package P renames Omnid.Proto; package US renames Ada.Strings.Unbounded;
   package PV renames Omnid.Boundary.Public_Values;
   use type J.Json_Kind; use type J.Json_Ref; use type O.Atom;
   function Token (V : J.Json_Value) return O.Atom is
     (case V.Kind is when J.J_Bool => O.Bit, when J.J_Null => O.Null_Kind, when J.J_Str => O.Str,
       when J.J_Int => O.UInt, when J.J_Obj => O.Obj, when J.J_Arr => O.Arr, when others => O.Other_Kind);
   type Row is (Entry_Row, Secret_Row, Pending_Row, Revert_Row, Fix_Row);
   function Valid_Row_Text (R : Row; K, S : String) return Boolean is
   begin
      case R is
         when Entry_Row =>
            return (if K = "txn_id" then PV.Txn_Id (S) elsif K = "sha256" then PV.Hash (S)
                    elsif K = "comment" then PV.Comment (S) else True);
         when Secret_Row =>
            return K /= "name" or else PV.Value (O.F_Name, S);
         when Pending_Row =>
            return K /= "txn_id" or else PV.Txn_Id (S);
         when Revert_Row =>
            return (if K = "txn_id" then PV.Txn_Id (S) elsif K = "state_hash" then PV.Hash (S)
                    elsif K = "detail" then O.Printable (S, O.Report)
                    elsif K = "rung" then O.Printable (S, O.Field) else True);
         when Fix_Row =>
            return K /= "live_hash_after_fix" or else PV.Hash (S);
      end case;
   end Valid_Row_Text;

   function Valid_Row (R : Row; V : J.Json_Value) return Boolean is
      use type P.Field_Kind;
   begin
      if V.Kind /= J.J_Obj then return False; end if;
      for C in V.O.Iterate loop
         declare K : constant String := J.Json_Object_Maps.Key (C);
                 Item : constant J.Json_Ref := J.Json_Object_Maps.Element (C);
                 T : constant O.Atom := Token (Item.all); begin
            if Item.Kind = J.J_Str and then not Valid_Row_Text (R, K, US.To_String (Item.S)) then return False; end if;
            if not (case R is
              when Entry_Row => (K in "seq" | "ts" and then T = O.UInt) or else (K in "txn_id" | "sha256" | "comment" and then T = O.Str),
              when Secret_Row => (K = "name" and then T = O.Str) or else (K = "bytes" and then T = O.UInt),
              when Pending_Row => (K in "seconds_remaining" | "deadline" and then T = O.UInt) or else (K = "txn_id" and then T = O.Str),
              when Revert_Row => (K = "ok" and then T = O.Bit) or else (K = "seq" and then T = O.UInt) or else
                    (K in "rung" | "txn_id" | "state_hash" | "detail" and then T = O.Str),
              when Fix_Row => (K = "fixed" and then T = O.Bit) or else (K = "live_hash_after_fix" and then T = O.Str)) then return False; end if;
         end;
      end loop;
      return (case R is when Secret_Row => P.Get_String (V, "name").Kind = P.Field_Ok and then P.Get_U64 (V, "bytes").Kind = P.Field_Ok,
        when Entry_Row => P.Get_U64 (V, "seq").Kind = P.Field_Ok and then P.Get_String (V, "txn_id").Kind = P.Field_Ok,
        when Pending_Row => P.Get_String (V, "txn_id").Kind = P.Field_Ok and then P.Get_U64 (V, "seconds_remaining").Kind = P.Field_Ok,
        when Revert_Row => P.Get_Bool (V, "ok").Kind = P.Field_Ok, when Fix_Row => P.Get_Bool (V, "fixed").Kind = P.Field_Ok);
   end Valid_Row;
   function Valid_Reply (Operation : B.Verb; Reply : J.Json_Value) return Boolean is
      S : O.Shape := (others => O.Missing);
      use type O.Field_Id; use type P.Field_Kind; use type B.Verb;
      use type Interfaces.Unsigned_64;
   begin
      if Reply.Kind /= J.J_Obj then return False; end if;
      for C in Reply.O.Iterate loop
         declare K : constant String := J.Json_Object_Maps.Key (C);
                 R : constant access constant J.Json_Value := J.Json_Object_Maps.Element (C);
                 Known : Boolean := False; begin
            for F in O.Field_Id loop
               if K = O.Key (F) then
                  Known := True; S (F) := Token (R.all);
                  if R.Kind = J.J_Str and then not PV.Value (F, US.To_String (R.S)) then return False; end if;
                  if F = O.F_Operation and then (R.Kind /= J.J_Str or else US.To_String (R.S) /= B.Wire (Operation)) then return False; end if;
                  if F in O.F_Entries | O.F_Secrets | O.F_Lines and then R.Kind = J.J_Arr then
                     declare Pos : J.Json_Vectors.Cursor := R.A.First; begin
                     while J.Json_Vectors.Has_Element (Pos) loop
                        declare Item : constant J.Json_Ref := J.Json_Vectors.Element (Pos); begin
                        if F = O.F_Lines then
                           if Item.Kind /= J.J_Str or else not O.Printable (US.To_String (Item.S), O.Field) then return False; end if;
                        elsif not Valid_Row ((if F = O.F_Secrets then Secret_Row else Entry_Row), Item.all) then return False;
                        end if;
                        end;
                        J.Json_Vectors.Next (Pos);
                     end loop;
                     end;
                  elsif R.Kind = J.J_Obj and then F in O.F_Fixed | O.F_Revert | O.F_Pending then
                     if not Valid_Row ((case F is when O.F_Fixed => Fix_Row, when O.F_Revert => Revert_Row, when others => Pending_Row), R.all) then return False; end if;
                  elsif F = O.F_Adapters and then R.Kind = J.J_Obj then
                     declare It : J.Json_Object_Maps.Cursor := R.O.First; begin
                     while J.Json_Object_Maps.Has_Element (It) loop
                        if J.Json_Object_Maps.Element (It).Kind /= J.J_Arr then return False; end if;
                        declare A : J.Json_Vectors.Cursor := J.Json_Object_Maps.Element (It).A.First; begin
                           while J.Json_Vectors.Has_Element (A) loop
                              declare Item : constant J.Json_Ref := J.Json_Vectors.Element (A); begin
                                 if Item.Kind = J.J_Str then
                                    if not PV.Comment (US.To_String (Item.S)) then return False; end if;
                                 elsif not Omnid.Public_Event.Acceptable_Data (J.To_Compact (Item.all)) then return False; end if;
                              end;
                              J.Json_Vectors.Next (A);
                           end loop;
                        end;
                        J.Json_Object_Maps.Next (It);
                     end loop;
                     end;
                  end if;
                  exit;
               end if;
            end loop;
            if not Known then return False; end if;
         end;
      end loop;
      declare Success : constant P.Bool_Field := P.Get_Bool (Reply, "ok"); begin
         if Success.Kind = P.Field_Ok and then Success.Value and then Operation = B.V_Status then
            declare HS : constant P.String_Field := P.Get_String (Reply, "history_status"); begin
               if HS.Kind /= P.Field_Ok then return False; end if;
               if US.To_String (HS.Value) = "unreadable" then
                  if S (O.F_History_Len) /= O.Null_Kind then return False; end if;
               elsif US.To_String (HS.Value) = "present" then
                  if S (O.F_History_Len) /= O.UInt then return False; end if;
               elsif US.To_String (HS.Value) = "absent" then
                  declare Len : constant P.U64_Field := P.Get_U64 (Reply, "history_len"); begin
                     if Len.Kind /= P.Field_Ok or else Len.Value /= 0 then return False; end if;
                  end;
               else
                  return False;
               end if;
            end;
         end if;
         return Success.Kind = P.Field_Ok and then O.Admits (Operation, S, Success.Value, False);
      end;
   end Valid_Reply;
end Omnid.Public_Wire;