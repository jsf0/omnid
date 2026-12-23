#!/usr/bin/env python3
"""Focused C2 probes; run with the audit_fix_store_probe executable."""
import fcntl
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

BINARY = Path(sys.argv[1]).resolve()
BASE = Path(sys.argv[2]).resolve()


def run(mode, root):
    return subprocess.run(
        [str(BINARY), mode, str(root)],
        capture_output=True,
        text=True,
        timeout=35,
        check=False,
    )


def wait_for(path, process, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return True
        if process.poll() is not None:
            return False
        time.sleep(0.02)
    return False


def replacement_probe():
    root = BASE / "replacement"
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir(parents=True)
    hold = subprocess.Popen(
        [str(BINARY), "lock-hold", str(root)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if not wait_for(root / "hold-entered", hold):
        out, err = hold.communicate(timeout=2)
        print(f"replacement-setup=FAILED rc={hold.returncode} out={out.strip()} err={err.strip()}")
        return 1
    lock = root / "var/omnid/lock"
    replacement = root / "var/omnid/lock.replacement"
    replacement.write_text("replacement\n")
    os.replace(replacement, lock)
    second = subprocess.Popen(
        [str(BINARY), "lock-try", str(root)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    time.sleep(1.0)
    early = (root / "try-entered").exists()
    print(f"replacement-second-entered-while-first-held={early}")
    (root / "release").touch()
    hold_out, hold_err = hold.communicate(timeout=35)
    second_out, second_err = second.communicate(timeout=35)
    print(f"replacement-hold-rc={hold.returncode} second-rc={second.returncode}")
    if hold_out.strip():
        print(hold_out.strip())
    if second_out.strip():
        print(second_out.strip())
    if hold_err.strip():
        print(hold_err.strip())
    if second_err.strip():
        print(second_err.strip())
    return 1 if early or hold.returncode != 0 or second.returncode != 0 else 0


def file_contention_probe():
    root = BASE / "file-contention"
    shutil.rmtree(root, ignore_errors=True)
    var = root / "var/omnid"
    var.mkdir(parents=True)
    lock = var / "lock"
    fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    process = subprocess.Popen(
        [str(BINARY), "lock-once", str(root)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    time.sleep(1.0)
    blocked = process.poll() is None
    fcntl.flock(fd, fcntl.LOCK_UN)
    os.close(fd)
    out, err = process.communicate(timeout=35)
    print(f"legacy-file-contention-blocked={blocked} rc={process.returncode} "
          f"out={out.strip()} err={err.strip()}")
    return 1 if not blocked or process.returncode != 0 else 0


def object_probe(kind):
    root = BASE / kind
    shutil.rmtree(root, ignore_errors=True)
    var = root / "var/omnid"
    var.mkdir(parents=True)
    lock = var / "lock"
    if kind == "symlink":
        target = root / "target"
        target.write_text("target\n")
        lock.symlink_to(target)
    else:
        lock.write_text("lock\n")
        os.link(lock, var / "lock-alias")
    result = run("lock-once", root)
    print(f"lock-object-{kind}-rc={result.returncode} "
          f"out={result.stdout.strip()} err={result.stderr.strip()}")
    return 1 if result.returncode == 0 else 0


if __name__ == "__main__":
    mode = sys.argv[3] if len(sys.argv) > 3 else "replacement"
    if mode == "replacement":
        raise SystemExit(replacement_probe())
    if mode == "file-contention":
        raise SystemExit(file_contention_probe())
    if mode in ("symlink", "hardlink"):
        raise SystemExit(object_probe(mode))
    raise SystemExit(2)
