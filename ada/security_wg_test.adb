with Ada.Command_Line;
with Ada.Directories;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;
with Omnid;
with Omnid.Cfg;
with Omnid.Wg;

procedure Omnid_Wg_Psk_Probe is
   package US renames Ada.Strings.Unbounded;
   package Cfg renames Omnid.Cfg;
   package W renames Omnid.Wg;

   function "+" (S : String) return US.Unbounded_String
     renames US.To_Unbounded_String;

   Alice_Priv : constant String :=
     "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
   Alice_Pub : constant String :=
     "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";
   Peer_Key : constant String :=
     "lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA=";
   Other_Key : constant String :=
     "2KvZx8oJm/QE+1AoQCUeypbUoT4lEVmEHTI4I3mRkzo=";
   Old_Psk : constant String :=
     "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

   Live : constant String :=
     "wg0: flags=8082<BROADCAST,NOARP,MULTICAST> mtu 1420" & ASCII.LF
     & ASCII.HT & "wgport 51820" & ASCII.LF
     & ASCII.HT & "wgpubkey " & Alice_Pub & ASCII.LF
     & ASCII.HT & "wgpeer " & Peer_Key & ASCII.LF
     & ASCII.HT & ASCII.HT & "wgdescr: dc1 uplink" & ASCII.LF
     & ASCII.HT & ASCII.HT & "wgpsk (present)" & ASCII.LF
     & ASCII.HT & ASCII.HT & "wgpka 25 (sec)" & ASCII.LF
     & ASCII.HT & ASCII.HT
     & "wgendpoint 203.0.113.10 51820" & ASCII.LF
     & ASCII.HT & ASCII.HT & "wgaip 10.99.1.0/24" & ASCII.LF
     & ASCII.HT & ASCII.HT & "wgaip 10.99.2.7/32" & ASCII.LF;

   Del_Calls : Natural := 0;
   Add_Calls : Natural := 0;
   Descr_Calls : Natural := 0;

   function Ok_Run return W.Run_R is
     (Ok => True, Code => 0, Outp => US.Null_Unbounded_String,
      Err => US.Null_Unbounded_String, Rpc => US.Null_Unbounded_String);

   function H_If_Show (Name : String) return W.Run_R is
      pragma Unreferenced (Name);
   begin
      return (Ok => True, Code => 0, Outp => +Live,
              Err => US.Null_Unbounded_String,
              Rpc => US.Null_Unbounded_String);
   end H_If_Show;

   function H_Wg_Key (Iface : String; Path : String) return W.Run_R is
      pragma Unreferenced (Iface, Path);
   begin
      return Ok_Run;
   end H_Wg_Key;

   function H_Wg_Port
     (Iface : String; Port : Interfaces.Unsigned_16) return W.Run_R
   is
      pragma Unreferenced (Iface, Port);
   begin
      return Ok_Run;
   end H_Wg_Port;

   function H_Wg_Peer_Del
     (Iface : String; Peer : String) return W.Run_R
   is
      pragma Unreferenced (Iface, Peer);
   begin
      Del_Calls := Del_Calls + 1;
      return Ok_Run;
   end H_Wg_Peer_Del;

   function H_Wg_Peer_Add (A : W.Peer_Add_Args) return W.Run_R is
      pragma Unreferenced (A);
   begin
      Add_Calls := Add_Calls + 1;
      return Ok_Run;
   end H_Wg_Peer_Add;

   function H_Wg_Peer_Descr
     (Iface : String; Peer : String; Descr : String) return W.Run_R
   is
      pragma Unreferenced (Iface, Peer, Descr);
   begin
      Descr_Calls := Descr_Calls + 1;
      return Ok_Run;
   end H_Wg_Peer_Descr;

   function Make_Cfg
     (Psk : String; Keepalive : Interfaces.Unsigned_32 := 25)
      return Cfg.Config_T
   is
      C : Cfg.Config_T := Cfg.Empty_Config;
      S : Cfg.Wg_Section_T;
      P : Cfg.Wg_Peer_T;
   begin
      S.Present := True;
      S.Private_Key_Present := True;
      S.Private_Key := +Alice_Priv;
      S.Listen_Port_Present := True;
      S.Listen_Port := 51820;
      P.Public_Key := +Peer_Key;
      P.Allowed_Ips.Append ("10.99.2.7/32");
      P.Allowed_Ips.Append ("10.99.1.0/24");
      P.Endpoint_Present := True;
      P.Endpoint := +"203.0.113.10:51820";
      P.Preshared_Key_Present := True;
      P.Preshared_Key := +Psk;
      P.Keepalive_Present := True;
      P.Keepalive := Keepalive;
      P.Description_Present := True;
      P.Description := +"dc1 uplink";
      S.Peers.Append (P);
      C.Wireguard.Insert ("wg0", S);
      return C;
   end Make_Cfg;

   procedure Reset_Counters is
   begin
      Del_Calls := 0;
      Add_Calls := 0;
      Descr_Calls := 0;
   end Reset_Counters;

   Failures : Natural := 0;
   procedure Check (Condition : Boolean; Name : String) is
   begin
      if Condition then
         Ada.Text_IO.Put_Line ("PASS " & Name);
      else
         Ada.Text_IO.Put_Line ("FAIL " & Name);
         Failures := Failures + 1;
      end if;
   end Check;

   procedure Report (Tag : String; R : W.Str_Result) is
   begin
      Ada.Text_IO.Put_Line
        (Tag & ": ok=" & Boolean'Image (R.Ok)
         & " del=" & Natural'Image (Del_Calls)
         & " add=" & Natural'Image (Add_Calls)
         & " descr=" & Natural'Image (Descr_Calls)
         & " err=" & US.To_String (R.Err));
   end Report;

   Root : constant String := Ada.Command_Line.Argument (1);
   Old_C : constant Cfg.Config_T := Make_Cfg (Old_Psk);
   New_Psk_C : constant Cfg.Config_T := Make_Cfg (Other_Key);
   Control_C : constant Cfg.Config_T := Make_Cfg (Other_Key, 26);
begin
   Ada.Directories.Create_Path (Root);

   Reset_Counters;
   declare
      R : constant W.Str_Result :=
        W.Apply (New_Psk_C, Old_C, Root,
                 H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
                 H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
                 H_Wg_Peer_Descr'Access);
   begin
      Report ("psk-only-rotation", R);
      Check (R.Ok and then Del_Calls = 1 and then Add_Calls = 1
        and then Descr_Calls = 1,
        "wireguard-psk-rotation-reapplies-peer");
   end;
   Ada.Text_IO.Put_Line
     ("verify-after-psk-only-rotation: ok="
      & Boolean'Image (W.Verify (New_Psk_C, H_If_Show'Access).Ok));
   Ada.Text_IO.Put_Line
     ("drift-after-psk-only-rotation="
      & W.Drift (New_Psk_C, Old_C, H_If_Show'Access));

   Reset_Counters;
   declare
      R : constant W.Str_Result :=
        W.Apply (Control_C, Old_C, Root,
                 H_If_Show'Access, H_Wg_Key'Access, H_Wg_Port'Access,
                 H_Wg_Peer_Del'Access, H_Wg_Peer_Add'Access,
                 H_Wg_Peer_Descr'Access);
   begin
      Report ("positive-control-keepalive-change", R);
      Check (R.Ok and then Del_Calls = 1 and then Add_Calls = 1
        and then Descr_Calls = 1,
        "wireguard-keepalive-positive-control");
   end;
   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Omnid_Wg_Psk_Probe;
