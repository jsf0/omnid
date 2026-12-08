--  omnidd — Ada resident daemon entry point (W4.6.3).
with Omnid.Daemon;

procedure Omnidd is
begin
   Omnid.Daemon.Run;
end Omnidd;
