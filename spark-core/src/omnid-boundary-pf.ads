package Omnid.Boundary.Pf with SPARK_Mode is
   function Valid_Txn (S : String) return Boolean is
     (S'Length = 13 and then S (S'First) = 't'
      and then (for all I in S'First + 1 .. S'Last => S (I) in '0' .. '9' | 'a' .. 'f'));
   function Table_Marker (Txn : String) return String is
     ("table <omnid_m_" & Txn & "> const { 127.0.0.127 }") with Pre => Valid_Txn (Txn);
   function Pass_Marker (Txn : String) return String is
     ("pass quick from <omnid_m_" & Txn & "> to <omnid_m_" & Txn & ">") with Pre => Valid_Txn (Txn);
   function Marker_Line (Line : String) return Boolean;
   function Marker_Present (Text, Txn : String) return Boolean with
     Pre => Valid_Txn (Txn);
end Omnid.Boundary.Pf;