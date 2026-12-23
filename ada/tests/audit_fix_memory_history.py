#!/usr/bin/env python3
"""Focused MR-3/MR-4 regressions for the real history helper module."""
import fcntl
import importlib.util
import os
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock
from pathlib import Path
import stat

TOOL = Path(__file__).resolve().parents[2] / "tools" / "history_retention.py"


def load_module():
    spec = importlib.util.spec_from_file_location("history_retention_audit", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def child(mode, root):
    module = load_module()
    root = Path(root)
    try:
        if mode == "regular":
            data, _ = module.read_regular(root / "index.json")
            print(f"ok bytes={len(data)}")
        elif mode == "final-fifo":
            module.read_regular(root / "index.json")
            print("unexpected-open")
        elif mode == "intermediate-fifo":
            module.read_regular(root / "planted" / "good")
            print("unexpected-open")
        elif mode == "directory-fifo":
            module.open_directory(root / "planted")
            print("unexpected-open")
        elif mode == "locked-final-fifo":
            with module.lock_context(root / "store.lock", True):
                module.read_regular(root / "index.json")
            print("unexpected-open")
        elif mode == "lock-context":
            with module.lock_context(root / "store.lock", True):
                print("entered")
        else:
            raise SystemExit(2)
    except (OSError, ValueError) as exc:
        print(f"rejected {type(exc).__name__}")


class HistoryResourceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="omnid-memory-history-")
        self.root = Path(self.temp.name)
        self.root.chmod(0o700)
        (self.root / "index.json").write_bytes(b"[]")
        (self.root / "store.lock").touch()

    def tearDown(self):
        self.temp.cleanup()

    def run_child(self, mode, timeout=2):
        try:
            result = subprocess.run(
                [sys.executable, str(Path(__file__)), "--child", mode, str(self.root)],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            self.fail(f"{mode} blocked instead of rejecting/returning")
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def test_regular_read_control(self):
        self.assertEqual(self.run_child("regular"), "ok bytes=2")

    def test_final_fifo_is_nonblocking(self):
        os.unlink(self.root / "index.json")
        os.mkfifo(self.root / "index.json")
        self.assertTrue(self.run_child("final-fifo").startswith("rejected "))

    def test_intermediate_fifo_is_nonblocking(self):
        os.mkfifo(self.root / "planted")
        (self.root / "good").write_bytes(b"ok")
        self.assertTrue(self.run_child("intermediate-fifo").startswith("rejected "))

    def test_directory_component_fifo_is_nonblocking(self):
        os.mkfifo(self.root / "planted")
        self.assertTrue(self.run_child("directory-fifo").startswith("rejected "))

    def test_lock_held_final_fifo_is_nonblocking(self):
        os.unlink(self.root / "index.json")
        os.mkfifo(self.root / "index.json")
        self.assertTrue(self.run_child("locked-final-fifo").startswith("rejected "))

    def test_directory_lock_survives_lock_file_replacement(self):
        directory_fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        proc = None
        try:
            fcntl.flock(directory_fd, fcntl.LOCK_EX)
            replacement = self.root / "store.lock.replacement"
            replacement.write_text("replacement\\n")
            os.replace(replacement, self.root / "store.lock")
            proc = subprocess.Popen(
                [sys.executable, str(Path(__file__)), "--child", "lock-context", str(self.root)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            time.sleep(0.2)
            self.assertIsNone(
                proc.poll(),
                "lock file replacement bypassed the parent-directory mutex",
            )
            fcntl.flock(directory_fd, fcntl.LOCK_UN)
            stdout, stderr = proc.communicate(timeout=5)
            self.assertEqual(proc.returncode, 0, stderr)
            self.assertEqual(stdout.strip(), "entered")
        finally:
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.communicate()
            os.close(directory_fd)

    def test_managed_lock_ownership_matches_root_policy(self):
        module = load_module()
        real_fstat = os.fstat

        def run_lock(euid, file_uid):
            def fake_fstat(fd):
                st = real_fstat(fd)
                if stat.S_ISREG(st.st_mode):
                    owner_uid = file_uid
                else:
                    # Keep directory ancestry checks independent of the EUID
                    # being simulated for the lock-file policy under test.
                    owner_uid = euid
                return SimpleNamespace(
                    st_mode=st.st_mode,
                    st_nlink=st.st_nlink,
                    st_uid=owner_uid,
                    st_dev=st.st_dev,
                    st_ino=st.st_ino,
                )

            with mock.patch.object(module.os, "geteuid", return_value=euid), \
                 mock.patch.object(module.os, "fstat", side_effect=fake_fstat):
                with module.lock_context(self.root / "store.lock", True):
                    pass

        # Omnid.Sys.Managed_Owner trusts root for managed objects, including
        # the _omnid-owned lock created by Chown_Exec.Tree.
        run_lock(0, 1001)
        # A non-root caller must still require its effective UID.
        with self.assertRaisesRegex(ValueError, "regular single-link"):
            run_lock(1000, 1001)
        run_lock(1000, 1000)

    def test_nested_row_and_depth_budgets(self):
        module = load_module()
        raw = b'[null,null,{"a":null,"b":[]},{"b":{"c":"\\\\u1234"},"a":"x","c":[]}]'
        module.MAX_JSON_ROWS = 3
        with self.assertRaisesRegex(ValueError, "budget"):
            module.check_json_budget(raw)
        module.MAX_JSON_ROWS = 4
        module.check_json_budget(raw)
        with mock.patch.object(module, "MAX_JSON_DEPTH", 4, create=True):
            with self.assertRaisesRegex(ValueError, "budget"):
                module.check_json_budget(b"[" * 5 + b"]" * 5)

    def test_row_budget_is_enforced_while_decoding(self):
        module = load_module()
        count = getattr(module, "MAX_JSON_ROWS", 10_000) + 1
        payload = ("[" + ",".join("{}" for _ in range(count)) + "]").encode()
        (self.root / "index.json").write_bytes(payload)
        with self.assertRaisesRegex(ValueError, "budget"):
            module.load_rows(self.root)

    def test_node_budget_is_enforced_while_decoding(self):
        module = load_module()
        (self.root / "index.json").write_bytes(b'[{"a":1}]')
        with mock.patch.object(module, "MAX_JSON_NODES", 2, create=True):
            with self.assertRaisesRegex(ValueError, "budget"):
                module.load_rows(self.root)

    def test_aggregate_budget_is_enforced_while_decoding(self):
        module = load_module()
        (self.root / "index.json").write_bytes(b'["123456789012345678901234567890"]')
        with mock.patch.object(module, "MAX_JSON_AGGREGATE", 16, create=True):
            with self.assertRaisesRegex(ValueError, "budget"):
                module.load_rows(self.root)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--child":
        child(sys.argv[2], sys.argv[3])
    else:
        unittest.main()
