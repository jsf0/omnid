#!/usr/bin/env python3
"""Safely stage and install unbound's RFC5011 root anchor.

The anchor directory is intentionally writable by the unprivileged service
account. Never chown an inode selected through that directory: it may have
additional hardlinks outside it. Existing content is read through a no-follow
descriptor and must be regular and single-linked; installation uses a fresh
root-staged inode and rename, which replaces rather than follows a final link.
"""

import os
import pwd
import shutil
import stat
import subprocess
import sys
import tempfile

MAX_ANCHOR_BYTES = 1024 * 1024
GENERATOR_TIMEOUT_SECS = 120


def abort(message):
    raise SystemExit(f"ERROR: unbound anchor: {message}")


def require_directory(path, *, root_owned=False):
    try:
        info = os.lstat(path)
    except OSError as exc:
        abort(f"cannot inspect directory {path}: {exc}")
    if not stat.S_ISDIR(info.st_mode):
        abort(f"not a real directory: {path}")
    if root_owned and info.st_uid != 0:
        abort(f"staging directory must be root-owned: {path}")
    if root_owned and info.st_mode & 0o022:
        abort(f"staging directory must not be group/other-writable: {path}")


def read_existing(path):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        abort(f"refusing unsafe source open for {path}: {exc}")
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            abort(f"source must be a regular single-link file: {path}")
        if info.st_size > MAX_ANCHOR_BYTES:
            abort(f"source exceeds {MAX_ANCHOR_BYTES} bytes: {path}")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, MAX_ANCHOR_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_ANCHOR_BYTES:
                abort(f"source exceeds {MAX_ANCHOR_BYTES} bytes: {path}")
        return b"".join(chunks)
    finally:
        os.close(fd)


def fsync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def main():
    if len(sys.argv) != 3:
        abort("usage: install_unbound_anchor.py /var/unbound/db/root.key _unbound")
    anchor = os.path.abspath(sys.argv[1])
    account = pwd.getpwnam(sys.argv[2])
    db_dir = os.path.dirname(anchor)
    stage_dir = os.path.dirname(db_dir)
    if os.path.basename(anchor) != "root.key":
        abort(f"unexpected anchor basename: {anchor}")
    require_directory(stage_dir, root_owned=True)
    require_directory(db_dir)

    content = read_existing(anchor)
    generated = content is None
    fd, stage = tempfile.mkstemp(prefix=".omnid-root.key.", dir=stage_dir)
    os.close(fd)
    try:
        if generated:
            generator = shutil.which("unbound-anchor")
            offline = os.environ.get("OMNID_ALLOW_OFFLINE_ANCHOR") == "1"
            if generator is None:
                if offline:
                    print("WARNING: unbound-anchor not found; continuing in explicit offline mode")
                    print("DNSSEC commits will fail until the anchor is installed.")
                    return 0
                abort("unbound-anchor not found; install it or set OMNID_ALLOW_OFFLINE_ANCHOR=1 for offline installation")
            try:
                result = subprocess.run(
                    [generator, "-a", stage], timeout=GENERATOR_TIMEOUT_SECS, check=False
                )
            except subprocess.TimeoutExpired:
                result = None
            if result is None or result.returncode != 0:
                if offline:
                    print("WARNING: unbound-anchor failed; continuing in explicit offline mode")
                    print("DNSSEC commits will fail until the anchor is installed.")
                    return 0
                abort("unbound-anchor failed; install it, restore network access, or set OMNID_ALLOW_OFFLINE_ANCHOR=1 for offline installation")
        else:
            fd = os.open(stage, os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
            try:
                view = memoryview(content)
                written = 0
                while written < len(view):
                    written += os.write(fd, view[written:])
            finally:
                os.close(fd)

        info = os.lstat(stage)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            abort("staged anchor is not a regular single-link file")
        if info.st_size > MAX_ANCHOR_BYTES:
            abort(f"staged anchor exceeds {MAX_ANCHOR_BYTES} bytes")
        fd = os.open(stage, os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            checked = os.fstat(fd)
            if not stat.S_ISREG(checked.st_mode) or checked.st_nlink != 1:
                abort("staged anchor changed before ownership normalization")
            os.fchmod(fd, 0o600)
            os.fchown(fd, account.pw_uid, account.pw_gid)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(stage, anchor)
        fsync_directory(db_dir)
        fsync_directory(stage_dir)
        print(f"{'seeded' if generated else 'refreshed'} DNSSEC root anchor ({anchor})")
        return 0
    finally:
        if os.path.lexists(stage):
            os.unlink(stage)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, KeyError) as exc:
        abort(str(exc))
