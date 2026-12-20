package Omnid.Boundary.Text with SPARK_Mode is
   function Seq_Len (B : Character) return Natural with Post => Seq_Len'Result <= 4;
   function Is_Cont (B : Character) return Boolean;
   function Valid_At (S : String; I : Natural) return Natural with Pre => I in S'Range,
     Post => Valid_At'Result <= 4 and then Valid_At'Result <= S'Last - I + 1;
   function Valid_Utf8 (S : String) return Boolean;
end Omnid.Boundary.Text;
