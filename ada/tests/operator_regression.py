"""Installed-style CLI and production Txn.Diff against private fixtures."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

cli, diff = (Path(a).resolve() for a in sys.argv[1:])
failures = []


def check(label, result, evidence):
    print(f"{'ok' if result else 'not ok'} operator {label}: {evidence}")
    if not result:
        failures.append(label)


with tempfile.TemporaryDirectory(prefix="omnid-ops-") as tmp:
    root = Path(tmp)
    env = dict(os.environ, OMNID_SOCKET=str(root / "absent.sock"))
    for op in ("check", "status", "diff", "history", "confirm", "debug-hash"):
        args = [str(cli), op]
        plain = subprocess.run(args, env=env, capture_output=True, text=True,
                               timeout=5, check=False)
        extra = subprocess.run(args + ["stray.conf"], env=env, capture_output=True,
                               text=True, timeout=5, check=False)
        hint = op != "check" or ("load" in extra.stderr and "candidate" in extra.stderr)
        check(f"{op} rejects extra arguments before connecting",
              plain.returncode == 3 and extra.returncode == 2 and not extra.stdout
              and op in extra.stderr and hint,
              f"bare rc={plain.returncode}, extra rc={extra.returncode}, stderr={extra.stderr.strip()!r}")

    store = root / "var" / "omnid"
    store.mkdir(parents=True)
    committed = store / "committed.conf"
    candidate = root / "etc" / "omnid" / "omnid.conf.candidate"
    candidate.parent.mkdir(parents=True)

    def config(extra=""):
        return ('[management]\nprotect = true\nports = [22]\n'
                f'nets = ["0.0.0.0/0", "::/0"{extra}]\n'
                '[firewall]\nrules = ["block all"]\n')

    def response(before, after):
        committed.write_text(before)
        candidate.write_text(after)
        run = subprocess.run([diff, root], capture_output=True, text=True, timeout=5, check=True)
        return json.loads(run.stdout)

    base = config()
    more = config(', "192.0.2.0/24"')
    same = response(base, base)
    check("identical config still reports no changes",
          same.get("ok") is True and same.get("changed") is False
          and same.get("detail", "").strip() == "(no changes)", same)
    for label, prefix in (("comment", "# comment only\n"), ("UTF-8 BOM", "\ufeff")):
        same = response(base, prefix + base)
        check(f"{label}-only diff explains different candidate bytes",
              same.get("ok") is True and same.get("changed") is False
              and "candidate text differs" in same.get("detail", "")
              and "normalized configuration matches" in same.get("detail", ""), same)
    for before, after, marker in ((more, base, "-"), (base, more, "+")):
        change = response(before, after)
        check(f"management.nets {marker} change is visible",
              change.get("ok") is True and change.get("changed") is True
              and any(line.lstrip().startswith(marker) and "192.0.2.0/24" in line
                      for line in change.get("detail", "").splitlines()), change)

    marker = response(base, base.replace("block all", "block all # (no changes)"))
    check("a no-change phrase in configuration is not a result flag",
          marker.get("ok") is True and marker.get("changed") is True
          and "block all # (no changes)" in marker.get("detail", ""), marker)

raise SystemExit(bool(failures))