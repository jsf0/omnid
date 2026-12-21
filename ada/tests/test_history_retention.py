#!/usr/bin/env python3
"""Regression tests for the supported omnid history-retention operation."""
import fcntl
import hashlib
import json
import os
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[2] / "tools" / "history_retention.py"


def invoke(args, expect=0, env=None):
    result = subprocess.run(
        ["python3", str(TOOL), *map(str, args)],
        capture_output=True,
        check=False,
        text=True,
        env=env,
        timeout=20,
    )
    if result.returncode != expect:
        raise AssertionError((result.returncode, result.stdout, result.stderr))
    return result


class RetentionFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="omnid-retention-")
        self.root = Path(self.temp.name)
        self.root.chmod(0o700)
        self.history = self.root / "history"
        self.history.mkdir(mode=0o750)
        self.rows = []
        self.blobs = {}
        for seq in range(1, 6):
            blob = f"configuration-{seq}\n".encode()
            self.blobs[seq] = blob
            (self.history / f"{seq}.conf").write_bytes(blob)
            self.rows.append({
                "seq": seq,
                "ts": 1000 + seq,
                "txn_id": f"t{seq:012x}",
                "comment": "x" * 100_000 if seq == 2 else f"revision-{seq}",
                "file": f"{seq}.conf",
                "sha256": hashlib.sha256(blob).hexdigest(),
            })
        self.original_index = (json.dumps(self.rows, indent=2) + "\n").encode()
        (self.history / "index.json").write_bytes(self.original_index)
        self.committed = self.root / "committed.conf"
        self.committed.write_bytes(self.blobs[5])
        self.lock = self.root / "store.lock"
        self.lock.touch()
        self.archive = self.root / "archived-history"
        self.replaced = self.root / "replaced-history"
        self.recovery = self.root / ".omnid-history-recovery.json"
        self.common = [
            "--history", self.history,
            "--archive", self.archive,
            "--committed", self.committed,
            "--lock", self.lock,
            "--keep", 2,
        ]

    def tearDown(self):
        self.temp.cleanup()

    def test_prune_restore_preserves_complete_original_generation(self):
        result = invoke([*self.common, "--check"])
        checked = json.loads(result.stdout)
        self.assertEqual(checked["total_entries"], 5)
        result = invoke(self.common)
        summary = json.loads(result.stdout)
        self.assertEqual(summary["original_entries"], 5)
        self.assertEqual(summary["retained_entries"], 2)
        self.assertEqual(summary["archived_entries"], 3)
        retained = json.loads((self.history / "index.json").read_text())
        self.assertEqual([row["seq"] for row in retained], [4, 5])
        self.assertEqual((self.archive / "index.json").read_bytes(), self.original_index)
        for seq, blob in self.blobs.items():
            self.assertEqual((self.archive / f"{seq}.conf").read_bytes(), blob)
        self.assertEqual(stat.S_IMODE(self.archive.stat().st_mode), 0o700)
        invoke([*self.common, "--check"])
        invoke([
            "--history", self.history,
            "--archive", self.archive,
            "--lock", self.lock,
            "--restore",
            "--replaced", self.replaced,
        ])
        self.assertEqual((self.history / "index.json").read_bytes(), self.original_index)
        for seq, blob in self.blobs.items():
            self.assertEqual((self.history / f"{seq}.conf").read_bytes(), blob)
        self.assertEqual(len(json.loads((self.replaced / "index.json").read_text())), 2)
        self.assertEqual(stat.S_IMODE(self.replaced.stat().st_mode), 0o700)

    def restore_common(self):
        return [
            "--history", self.history,
            "--archive", self.archive,
            "--lock", self.lock,
            "--restore",
            "--replaced", self.replaced,
        ]

    def crash_at(self, args, phase):
        marker = self.root / f"pause-{phase}"
        env = dict(
            os.environ,
            OMNID_HISTORY_TEST_PAUSE=phase,
            OMNID_HISTORY_TEST_MARKER=str(marker),
        )
        proc = subprocess.Popen(
            ["python3", str(TOOL), *map(str, args)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        deadline = time.monotonic() + 5
        while not marker.exists() and proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        if not marker.exists():
            stdout, stderr = proc.communicate(timeout=1)
            self.fail(f"helper never reached {phase}: rc={proc.returncode}, out={stdout}, err={stderr}")
        proc.kill()
        proc.communicate(timeout=2)

    def assert_original_history(self):
        self.assertEqual((self.history / "index.json").read_bytes(), self.original_index)
        for seq, blob in self.blobs.items():
            self.assertEqual((self.history / f"{seq}.conf").read_bytes(), blob)
        self.assertFalse(self.recovery.exists())

    def test_recovers_prepared_prune_without_changes(self):
        self.crash_at(self.common, "prepared")
        result = json.loads(invoke(self.common).stdout)
        self.assertEqual(result["result"], "recovered")
        self.assertEqual(result["completion"], "rolled_back")
        self.assert_original_history()
        self.assertFalse(self.archive.exists())

    def test_recovers_displaced_prune_by_restoring_original(self):
        self.crash_at(self.common, "displaced")
        self.assertFalse(self.history.exists())
        self.assertTrue(self.archive.is_dir())
        result = json.loads(invoke(self.common).stdout)
        self.assertEqual(result["result"], "recovered")
        self.assertEqual(result["completion"], "rolled_back")
        self.assert_original_history()
        self.assertFalse(self.archive.exists())

    def test_recovers_installed_prune_as_complete(self):
        self.crash_at(self.common, "installed")
        result = json.loads(invoke(self.common).stdout)
        self.assertEqual(result["result"], "recovered")
        self.assertEqual(result["completion"], "installed")
        self.assertEqual([row["seq"] for row in json.loads((self.history / "index.json").read_text())], [4, 5])
        self.assertEqual((self.archive / "index.json").read_bytes(), self.original_index)
        self.assertFalse(self.recovery.exists())

    def test_recovers_displaced_restore_without_losing_archive(self):
        invoke(self.common)
        self.crash_at(self.restore_common(), "displaced")
        result = json.loads(invoke(self.restore_common()).stdout)
        self.assertEqual(result["result"], "recovered")
        self.assertEqual(result["completion"], "rolled_back")
        self.assertEqual(len(json.loads((self.history / "index.json").read_text())), 2)
        self.assertEqual((self.archive / "index.json").read_bytes(), self.original_index)
        self.assertFalse(self.replaced.exists())
        self.assertFalse(self.recovery.exists())

    def test_recovers_installed_restore_as_complete(self):
        invoke(self.common)
        self.crash_at(self.restore_common(), "installed")
        result = json.loads(invoke(self.restore_common()).stdout)
        self.assertEqual(result["result"], "recovered")
        self.assertEqual(result["completion"], "installed")
        self.assert_original_history()
        self.assertEqual(len(json.loads((self.replaced / "index.json").read_text())), 2)
        self.assertFalse(self.archive.exists())

    def test_check_refuses_pending_recovery_without_mutation(self):
        self.crash_at(self.common, "displaced")
        invoke([*self.common, "--check"], expect=1)
        self.assertFalse(self.history.exists())
        self.assertTrue(self.archive.is_dir())
        self.assertTrue(self.recovery.is_file())
        result = json.loads(invoke(self.common).stdout)
        self.assertEqual(result["completion"], "rolled_back")
        self.assert_original_history()

    def test_forced_post_archive_failure_rolls_back(self):
        invoke([*self.common, "--test-fail-after-archive"], expect=1)
        self.assert_original_history()
        self.assertFalse(self.archive.exists())

    def test_retained_blob_tamper_is_refused(self):
        before = (self.history / "index.json").read_bytes()
        (self.history / "5.conf").write_bytes(b"tampered")
        invoke(self.common, expect=1)
        self.assertEqual((self.history / "index.json").read_bytes(), before)
        self.assertFalse(self.archive.exists())
        self.assertFalse(self.recovery.exists())

    def test_retained_blob_hardlink_is_refused(self):
        os.link(self.history / "5.conf", self.root / "linked.conf")
        invoke(self.common, expect=1)
        self.assertFalse(self.archive.exists())
        self.assertFalse(self.recovery.exists())

    def test_archive_tamper_is_refused_before_restore(self):
        invoke(self.common)
        (self.archive / "5.conf").write_bytes(b"tampered archive")
        invoke(self.restore_common(), expect=1)
        self.assertEqual([row["seq"] for row in json.loads((self.history / "index.json").read_text())], [4, 5])
        self.assertTrue(self.archive.is_dir())
        self.assertFalse(self.replaced.exists())
        self.assertFalse(self.recovery.exists())

    def test_concurrent_writer_is_excluded_until_lock_release(self):
        fd = os.open(self.lock, os.O_RDWR | os.O_NOFOLLOW)
        fcntl.flock(fd, fcntl.LOCK_EX)
        proc = subprocess.Popen(
            ["python3", str(TOOL), *map(str, self.common)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            time.sleep(0.2)
            self.assertIsNone(proc.poll(), "prune did not wait for the exclusive store lock")
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)
        stdout, stderr = proc.communicate(timeout=10)
        self.assertEqual((proc.returncode, stderr), (0, ""))
        self.assertEqual(json.loads(stdout)["retained_entries"], 2)

    @unittest.skipIf(os.geteuid() == 0, "non-root refusal is not applicable to root")
    def test_production_store_requires_root(self):
        result = invoke([
            "--history", "/var/omnid/history",
            "--archive", self.archive,
            "--committed", "/var/omnid/committed.conf",
            "--lock", "/var/omnid/lock",
            "--keep", 2,
        ], expect=1)
        self.assertIn("requires root", result.stderr)

    def test_rejects_noop_prune_without_touching_generation(self):
        for row in self.rows:
            row["comment"] = f"revision-{row['seq']}"
        self.original_index = (json.dumps(self.rows, indent=2) + "\n").encode()
        (self.history / "index.json").write_bytes(self.original_index)
        before = {p.name: p.read_bytes() for p in self.history.iterdir()}
        invoke([
            "--history", self.history,
            "--archive", self.archive,
            "--committed", self.committed,
            "--lock", self.lock,
            "--keep", 5,
        ], expect=1)
        after = {p.name: p.read_bytes() for p in self.history.iterdir()}
        self.assertEqual(after, before)
        self.assertFalse(self.archive.exists())

    def test_rejects_writable_archive_parent(self):
        self.root.chmod(0o777)
        try:
            invoke(self.common, expect=1)
        finally:
            self.root.chmod(0o700)
        self.assertTrue((self.history / "index.json").exists())
        self.assertFalse(self.archive.exists())

    def test_rejects_symlink_ancestor_in_archive_path(self):
        real = self.root / "real-archive-root"
        real.mkdir(mode=0o700)
        alias = self.root / "archive-alias"
        alias.symlink_to(real, target_is_directory=True)
        (real / "nested").mkdir()
        archive = alias / "nested" / "history"
        invoke([
            "--history", self.history,
            "--archive", archive,
            "--committed", self.committed,
            "--lock", self.lock,
            "--keep", 2,
        ], expect=1)
        self.assertEqual((self.history / "index.json").read_bytes(), self.original_index)
        self.assertFalse((real / "nested" / "history").exists())


if __name__ == "__main__":
    unittest.main()
