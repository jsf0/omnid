#!/usr/bin/env python3
import os
import pwd
import resource
import sys

binary = sys.argv[1]
u = pwd.getpwnam('_omnid')
os.setgroups([])
os.setgid(u.pw_gid)
os.setuid(u.pw_uid)
resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))
os.execv(binary, [binary, 'fork-failure'])
