#!/usr/bin/env python3
"""Golden file-input keys must not depend on the checkout path."""

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "golden_oracle.py"


def digest(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}:{len(data)}"


def golden_key(args: list[str]) -> str:
    return json.dumps(
        {"args": args, "stdin": None},
        sort_keys=True,
        separators=(",", ":"),
    )


def write_map(store: Path, program: str, args: list[str]) -> None:
    entry = {
        "stdout_b64": base64.b64encode(b"ok").decode("ascii"),
        "stderr_b64": "",
        "exit": 0,
    }
    data = {
        "version": 1,
        "program": program,
        "entries": {golden_key(args): entry},
    }
    (store / f"{program}.json").write_text(
        json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n"
    )


def replay(store: Path, program: str, args: list[str]) -> subprocess.CompletedProcess:
    env = dict(os.environ, GOLDEN_STORE=str(store), GOLDEN_MODE="replay")
    return subprocess.run(
        [sys.executable, str(SCRIPT), program, *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        check=False,
    )


class GoldenOraclePathTest(unittest.TestCase):
    def test_omnid_load_hashes_file_content(self):
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            content = b'private_key = "fixture"\n'
            paths = []
            for name in ("first", "second"):
                path = base / name / "input.conf"
                path.parent.mkdir()
                path.write_bytes(content)
                paths.append(path)
            store = base / "store"
            store.mkdir()
            write_map(store, "omnid", ["load", digest(content)])
            for path in paths:
                with self.subTest(path=path):
                    result = replay(store, "omnid", ["load", str(path)])
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout, b"ok")

    def test_sys_oracle_hashes_corpus_files(self):
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            corpus = b"rpc corpus\n"
            invalid = b"invalid corpus\n"
            stores = []
            for name in ("first", "second"):
                directory = base / name
                directory.mkdir()
                (directory / "rpc.txt").write_bytes(corpus)
                (directory / "invalid.txt").write_bytes(invalid)
                stores.append(directory)
            store = base / "store"
            store.mkdir()
            write_map(store, "sys_oracle", ["rpc", digest(corpus), digest(invalid)])
            for directory in stores:
                with self.subTest(directory=directory):
                    result = replay(
                        store,
                        "sys_oracle",
                        [
                            "rpc",
                            str(directory / "rpc.txt"),
                            str(directory / "invalid.txt"),
                        ],
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout, b"ok")


if __name__ == "__main__":
    unittest.main()
