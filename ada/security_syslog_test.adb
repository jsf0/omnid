with Omnid;
with Omnid.Sys;

procedure Security_Syslog_Test is
begin
   Omnid.Sys.Syslog (6, "literal %s %n %%");
end Security_Syslog_Test;
