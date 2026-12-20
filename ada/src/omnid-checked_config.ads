with Ada.Strings.Unbounded;
with Omnid.Cfg;
package Omnid.Checked_Config is
   --  TOML parsing and container-wide Cfg.Check remain a trusted Ada decoder.
   --  The API distinguishes raw/potentially invalid data from an admitted
   --  snapshot, and binds the parsed model to the exact original bytes.
   type Snapshot (<>) is private;
   type Admission (<>) is private;
   function Decode (Text : String; Strict_Fields : Boolean := False) return Admission;
   function Accepted (A : Admission) return Boolean;
   function Value (A : Admission) return Snapshot with Pre => Accepted (A);
   function Error (A : Admission) return Ada.Strings.Unbounded.Unbounded_String with Pre => not Accepted (A);
   function Model (S : Snapshot) return Cfg.Config_T;
   function Bytes (S : Snapshot) return String;
private
   package US renames Ada.Strings.Unbounded;
   type Snapshot is record C : Cfg.Config_T; Source : US.Unbounded_String; end record;
   type Admission (Ok : Boolean) is record
      case Ok is when True => S : Snapshot; when False => Err : US.Unbounded_String; end case;
   end record;
   function Accepted (A : Admission) return Boolean is (A.Ok);
   function Value (A : Admission) return Snapshot is (A.S);
   function Error (A : Admission) return US.Unbounded_String is (A.Err);
   function Model (S : Snapshot) return Cfg.Config_T is (S.C);
   function Bytes (S : Snapshot) return String is (US.To_String (S.Source));
end Omnid.Checked_Config;
