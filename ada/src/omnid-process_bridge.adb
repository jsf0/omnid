with Ada.Containers; with Ada.Unchecked_Deallocation;
package body Omnid.Process_Bridge is
   use type Ada.Containers.Count_Type;
   function Execute (P : B.Plan) return Reply is
      Args : Sys.String_Vector;
   begin
      if not B.Accepted (P) then return Refused; end if;
      for I in 1 .. B.Count (P) loop Args.Append (B.Arg (P, I)); end loop;
      return Run (B.Program (P), Args);
   end Execute;
   function Submit (K : B.Action; Arguments : Sys.String_Vector) return Reply is
      type Data_Access is access String;
      type Plan_Access is access B.Plan;
      procedure Free is new Ada.Unchecked_Deallocation (String, Data_Access);
      procedure Free is new Ada.Unchecked_Deallocation (B.Plan, Plan_Access);
      Data : Data_Access; P : Plan_Access;
      Last : B.Size := 0; Ends : B.Offsets := (others => 0);
   begin
      if Arguments.Length > Ada.Containers.Count_Type (B.Arity'Last) then return Refused; end if;
      for I in 1 .. Natural (Arguments.Length) loop
         declare N : constant Natural := Arguments.Constant_Reference (I).Element'Length; begin
            if N > B.Max_Bytes - Last then return Refused; end if;
            Last := Last + N; Ends (I) := Last;
         end;
      end loop;
      -- The upper bound is a limit, not an allocation on a daemon worker's stack.
      Data := new String (1 .. Last); P := new B.Plan (Last); Last := 0;
      for I in 1 .. Natural (Arguments.Length) loop
         Data (Last + 1 .. Ends (I)) := Arguments.Constant_Reference (I).Element.all;
         Last := Ends (I);
      end loop;
      B.Seal (K, Data.all, Ends, Natural (Arguments.Length), P.all); Free (Data);
      declare R : constant Reply := Execute (P.all); begin Free (P); return R; end;
   exception when others => Free (Data); Free (P); raise;
   end Submit;
end Omnid.Process_Bridge;
