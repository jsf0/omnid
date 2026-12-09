#!/usr/bin/env python3
import os
import pwd
import sys

u = pwd.getpwnam('_omnid')
os.setgroups([])
os.setgid(u.pw_gid)
os.setuid(u.pw_uid)
os.execv(sys.argv[1], sys.argv[1:])
