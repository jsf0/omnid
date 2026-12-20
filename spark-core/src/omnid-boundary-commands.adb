package body Omnid.Boundary.Commands with SPARK_Mode is
   function Lookup (Name : String) return Verb is
   begin
      for V in V_Commit .. Verb'Last loop
         if Name = Wire (V) then return V; end if;
      end loop;
      return Unknown;
   end Lookup;
   function Admit (Op : Verb; S : Shape; Extra : Boolean; N, C, M, Sev : String;
                   Timer_N, Count_N : U64; Fix_Bit, Json_Bit : Boolean) return Plan is
      P : Plan;
   begin
      if not Shape_Ok (Op, S, Extra) or else not Values_Ok (Op, N, C, M, Sev) then return P; end if;
      P.V := Op;
      P.F := Op = V_Audit and then S (Fix) = Good and then Fix_Bit;
      P.J := Op = V_Log and then S (Json) = Good and then Json_Bit;
      if Op = V_Commit and then S (Timer) = Good then P.Has_N := True; P.Num := Timer_N;
      elsif Op in V_Log | V_Rollback and then S (Count) = Good then P.Has_N := True; P.Num := Count_N; end if;
      return P;
   end Admit;
end Omnid.Boundary.Commands;
