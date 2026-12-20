with Ada.Text_IO; use Ada.Text_IO;
with Omnid.Boundary.Routes;
procedure Boundary_Route_Test is
   package R renames Omnid.Boundary.Routes;
   use type R.Evidence;
   A : R.Reply (512);
   procedure Read (Output : String; Code : Integer := 0; Err : String := "") is
   begin R.Decode ("10.0.0.0/24", True, Code, Output, Err, A); end Read;
   procedure Expect (K : R.Evidence) is
   begin if R.Kind (A) /= K then raise Program_Error with R.Evidence'Image (R.Kind (A)); end if; end Expect;
begin
   Read ("route to: 10.0.0.0" & ASCII.LF & "destination: 10.0.0.0" & ASCII.LF & "mask: 255.255.255.0" & ASCII.LF & "interface: em0" & ASCII.LF & "if address: 192.0.2.1" & ASCII.LF);
   Expect (R.Present);
   if R.Destination (A) /= "10.0.0.0" or else R.Iface (A) /= "em0" or else not R.Has_Address (A) or else R.Address (A) /= "192.0.2.1" then raise Program_Error; end if;
   Read ("destination: 10.0.0.0" & ASCII.LF & "mask: 255.255.255.0" & ASCII.LF & "interface: em0" & ASCII.LF);
   Expect (R.Present);
   if R.Has_Address (A) then raise Program_Error; end if;
   Read ("interface: em0" & ASCII.LF & "if address: 192.0.2.1" & ASCII.LF); Expect (R.Malformed);
   Read ("destination: 10.0.0.1" & ASCII.LF & "mask: 255.255.255.0" & ASCII.LF); Expect (R.Absent);
   Read ("destination: 10.0.0.0" & ASCII.LF & "gateway: nonsense" & ASCII.LF); Expect (R.Malformed);
   Read ("route: 10.0.0.0/24 not in table" & ASCII.LF, 1); Expect (R.Absent);
   Read ("route: bogus not in table" & ASCII.LF, 1); Expect (R.Unknown);
   Read ("route: not in table" & ASCII.LF, 1); Expect (R.Absent);
   declare
      Host : R.Reply (512);
   begin
      R.Decode ("10.99.7.2/32", True, 0,
        "destination: 10.99.7.2" & ASCII.LF & "gateway: 127.0.1.1" & ASCII.LF & "interface: lo1" & ASCII.LF, "", Host);
      if R.Kind (Host) /= R.Present or else R.Mask_Length (Host) /= 32 then
         raise Program_Error with "exact host route without a mask line";
      end if;
      R.Decode ("10.99.7.1/32", True, 0,
        "destination: default" & ASCII.LF & "gateway: 1.2.3.4" & ASCII.LF & "interface: em0" & ASCII.LF, "", Host);
      if R.Kind (Host) /= R.Absent then raise Program_Error with "default route is not the requested host"; end if;
   end;
   Read ("", 1); Expect (R.Unknown);
   if not R.Requires_Address (R.Interface_Route) or else R.Requires_Address (R.Gateway_Route) then raise Program_Error; end if;
   if R.Matches (R.Interface_Route, R.Present, R.Unknown, R.Unknown) then raise Program_Error with "missing expected/live address compared equal"; end if;
   if not R.Matches (R.Interface_Route, R.Present, R.Present, R.Present) then raise Program_Error; end if;
   Put_Line ("PASS typed route reply, required destination and explicit address evidence");
end Boundary_Route_Test;